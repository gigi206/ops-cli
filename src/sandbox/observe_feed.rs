//! In-supervisor observation — the host-side half of process and filesystem observation.
//!
//! When observation is on, the launch is forced onto a supervised path (a parent that outlives the
//! cage), and observation runs from there. The **exec lens** (this module's [`ExecObserver`]) polls the
//! cage's process set from `/proc` on a short interval, diffs successive snapshots, and for each
//! newly-seen process, or one that runs another program in place, pushes an event into the exec
//! ring — read out-of-band by `sbx proc logs` — and,
//! on the foreground non-tty path, also echoes a `[sbx:exec] <cmd>` line to stderr inline with the run.
//! The **filesystem lens** ([`super::fs_watch`]) watches the project tree with inotify and pushes each
//! write into the fs ring, read by `sbx fs logs`.
//!
//! The exec lens roots on the supervisor's own pid (`std::process::id()`): the cage's processes are its
//! descendants in host pid-space (the same vantage point [`crate::observe`] and `sbx proc ls` use),
//! so a `/proc` walk from that root sees the whole tree. No privilege, no cage cooperation.
//!
//! [`Observation`] assembles both lenses — each with its own ring, control socket + serve thread,
//! and observer — and unlinks the sockets on drop; it is the observe analogue of the egress guard,
//! and enforcement stands on rings and sockets of the same kind, which it builds itself. The two
//! lenses degrade **independently**: a failure to stand one up warns and leaves the other running.
//!
//! Honest limit: the exec poll only sees a process that outlives a tick, so very short-lived
//! commands are missed. Precise, per-`execve` capture, and the blocking that rides on it, is the
//! seccomp user-notification path's ([`super::proc_enforce`]); these feeds are the cheap,
//! unprivileged ones.

use std::collections::{BTreeMap, BTreeSet};
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::JoinHandle;
use std::time::Duration;

use super::fs_control::{self, FS_RING_CAP, FsRing, fs_control_dir, fs_control_socket};
use super::fs_watch::FsWatcher;
use super::notify_sink::Needles;
use super::proc_control::{self, EXEC_RING_CAP, ExecRing, proc_control_dir, proc_control_socket};
use crate::observe::{self, ProcInfo, is_plumbing};

/// How often the observer polls `/proc` for new cage processes. Short enough to catch most of what an
/// agent spawns, long enough that the walk's cost is negligible; a command shorter than this between
/// ticks is missed (the polling limit, closed by the seccomp user-notification path).
pub(crate) const OBSERVE_POLL_INTERVAL: Duration = Duration::from_millis(300);

/// The descendant pids of `root` (excluding `root`) from a flat process table. Pure and
/// cycle-safe, so the diff logic is unit-tested without touching `/proc`.
fn descendant_pids(table: &BTreeMap<u32, ProcInfo>, root: u32) -> Vec<u32> {
    let mut kids: BTreeMap<u32, Vec<u32>> = BTreeMap::new();
    for (&pid, info) in table {
        if pid != info.ppid {
            kids.entry(info.ppid).or_default().push(pid);
        }
    }
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    seen.insert(root); // never re-add the root itself via a back-edge in a malformed graph
    let mut stack = vec![root];
    while let Some(p) = stack.pop() {
        if let Some(cs) = kids.get(&p) {
            for &c in cs {
                if seen.insert(c) {
                    out.push(c);
                    stack.push(c);
                }
            }
        }
    }
    out
}

/// The command shown for a process ([`observe::command_line`]). Sanitised before it leaves here — the value feeds both the
/// line-based control wire and the stderr feed, so control characters (an argv carrying a newline)
/// are replaced with a space, and the result is length-capped, so a hostile argv can neither inject a
/// forged event line nor bloat the ring.
fn command_of(info: &ProcInfo) -> String {
    sanitize(&observe::command_line(&info.comm, &info.cmdline.args()))
}

/// The most characters [`sanitize`] keeps of a value; a longer one keeps one fewer and ends in `…`.
pub(crate) const SANITIZED_CHARS: usize = 512;

/// Whether [`sanitize`] turns `c` into a space: a control character, one that reorders a line
/// ([`crate::diag::reorders`]), or a line or paragraph separator
/// ([`crate::diag::separates_lines`]).
pub(crate) fn blanked(c: char) -> bool {
    c.is_control() || crate::diag::reorders(c) || crate::diag::separates_lines(c)
}

/// Replace ASCII/Unicode control characters with a space and cap the length (on a char boundary), so
/// the value is safe on the line-based control wire, the stderr feed, and any terminal reading
/// either. A Linux filename may carry a newline exactly as a hostile argv can. The characters that
/// reorder a line ([`crate::diag::reorders`]) become spaces too: none is a control character, and
/// each would let a name the cage chose turn around the words a reader sees beside it. So do the
/// line and paragraph separators ([`crate::diag::separates_lines`]), at which a reader that lays the
/// text out by Unicode's line-breaking rules, an editor or a page showing a log, starts a line.
///
/// # What now depends on this, and why it must not be narrowed
///
/// It began as the exec lens's own and is now the crate's one answer to a value the cage chooses.
/// Nine sinks reach it, and on each one it is the only filter between a name the cage picked and a
/// line somebody reads:
///
/// - [`command_of`], for the exec feed's inline stderr echo;
/// - [`super::fs_control::FsRing::push`], the door every event of the file lens enters by, for a
///   project-relative path;
/// - [`super::proc_control::ExecRing::push_verdict`], the door every exec event enters by —
///   including the seccomp supervisor's, whose target path is read out of the calling process's own
///   memory and whose caller is a `/proc/<pid>/exe` link;
/// - [`super::notify_sink`], for every announcement on its way to any sink: the summary and the
///   body a desktop's daemon lays out, the session label it shows beside them, and the stderr
///   fallback's line, which a detached session leaves in the log `sbx logs` reads;
/// - [`super::egress_stats`], for a destination host in a tab-delimited row;
/// - [`super::lens::sanitize_detail`], which cuts it shorter for the free-text field of every lens
///   event, a plugin manifest's text on `sbx plugins`, and an ssh key's comment at launch and in
///   the confirmation prompt;
/// - `crate::observe`, outside this module through the [`super::sanitize`] re-export, for the
///   `sbx proc ls` tree;
/// - `netns::stopped_said`, for what the capture tap's cage or a throwaway bwrap wrote to its
///   standard error, quoted in the warning that the tap did not come up and in the probe's answer;
/// - and [`relay_lines`], for the caged egress proxy's standard error (`proxy::child`), the task
///   tool pool's install cage (`taskpool`) and the cages that build an image (`distro::build`), which
///   write to the supervisor's terminal or session log without a parser in between.
///
/// Each of those is a place where a caged process could otherwise write a line of its own:
/// narrowing what this replaces, or moving it somewhere a caller stops finding it, opens all of
/// them at once and nothing will fail to say so — a forged line is well-formed by construction.
///
/// One more caller depends on the cut rather than on the cleaning: [`crate::notify::Block::key`]
/// builds the notifier's repeat memory, kept for the whole session, from a refusal's subject and
/// reason as this leaves them, so a cap that went away would let each of its keys grow back to
/// whatever length a lens let through.
pub(crate) fn sanitize(s: &str) -> String {
    super::lens::cut(&blank(s), SANITIZED_CHARS)
}

/// `s` with each character [`blanked`] names made a space, at its full length: what [`sanitize`]
/// shows of a value before it cuts it.
pub(crate) fn blank(s: &str) -> String {
    s.replace(blanked, " ")
}

/// The most bytes of one line [`relay_lines`] reads at a time; a longer line is relayed in pieces,
/// so a writer that never ends a line holds no more than this in the reader. It is the length
/// [`sanitize`] keeps whole, in bytes, which are never fewer than the characters they spell: no
/// piece is cut short on its way out.
pub(crate) const RELAY_LINE_MAX: u64 = SANITIZED_CHARS as u64;

/// Copy `input` to `out` a line at a time until `input` ends, each line through [`sanitize`].
///
/// For a process less trusted than the one reading it, whose output reaches a terminal or a session
/// log with no parser in between: the caged egress proxy's standard error (`proxy::child`), the task
/// tool pool's install cage (`taskpool`), where mise and the registries it fetches from write, and the
/// cages that build an image (`distro::build`), where package managers do. What such a process writes
/// is treated as a value the cage chose: control characters and the characters that reorder a line
/// cannot reach a terminal, and a line is read in pieces of at most [`RELAY_LINE_MAX`] bytes, so a
/// writer that never ends one holds no more than that in the reader. Each piece is written whole, as
/// a line of its own; a character whose bytes a piece boundary splits is written as U+FFFD. A write
/// that fails (the invoker gone) is dropped and reading goes on: a relay that stopped reading would
/// fill the pipe and stall the writer on its next line.
pub(crate) fn relay_lines(input: impl std::io::Read, mut out: impl std::io::Write) {
    use std::io::{BufRead as _, Read as _};
    let mut reader = std::io::BufReader::new(input);
    let mut line = Vec::new();
    // Whether the last piece filled the bound without ending its line: the end that then arrives
    // alone belongs to it, and is not a line of its own.
    let mut cut = false;
    loop {
        line.clear();
        match (&mut reader)
            .take(RELAY_LINE_MAX)
            .read_until(b'\n', &mut line)
        {
            Ok(0) => return,
            Ok(_) if cut && line == b"\n" => cut = false,
            Ok(_) => {
                cut = !line.ends_with(b"\n");
                let text = String::from_utf8_lossy(&line);
                let text = text.strip_suffix('\n').unwrap_or(&text);
                let _ = writeln!(out, "{}", sanitize(text));
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(_) => return,
        }
    }
}

/// A running exec-activity observer. The thread pushes each newly-seen cage process into the shared
/// exec ring and, on the foreground non-tty path, also echoes it to stderr. It stops and is joined
/// on drop (mirroring the relay guards), so it never outlives the supervised wait.
pub(crate) struct ExecObserver {
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl ExecObserver {
    /// Start observing the cage rooted at `root` (the supervisor's own pid), pushing each new
    /// process into `ring`. With `inline`, each event is also written to stderr (the foreground
    /// non-tty feed), where the launch's credentials it holds are named ([`shown_inline`]); an
    /// interactive or detached session leaves it `None` and reads the ring out-of-band instead.
    ///
    /// An error when the thread cannot start (the user at the limit of the processes it may run,
    /// or no memory for its stack), rather than the panic in the supervisor `std::thread::spawn`
    /// raises: observation is best-effort, and the caller warns.
    pub(crate) fn start(
        root: u32,
        interval: Duration,
        ring: Arc<ExecRing>,
        inline: Option<Needles>,
    ) -> std::io::Result<Self> {
        let stop = Arc::new(AtomicBool::new(false));
        let flag = stop.clone();
        let color = inline.is_some() && std::io::IsTerminal::is_terminal(&std::io::stderr());
        let handle = std::thread::Builder::new()
            .name("sbx-exec-feed".to_string())
            .spawn(move || run_loop(root, interval, &flag, color, &ring, inline.as_ref()))?;
        Ok(ExecObserver {
            stop,
            handle: Some(handle),
        })
    }
}

impl Drop for ExecObserver {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

/// The descendants of `root` in `table` that one tick reports: each one that is new since the
/// last tick, or that now runs another program, and is not of the launch itself. `seen` holds what
/// the last tick saw, each live pid with the name it ran under, and is brought up to `table`.
///
/// Two readings say what is of the launch, and either is enough. A name does wherever it is met
/// ([`is_plumbing`]), a relay the command's own shell starts included. A process that runs sbx
/// itself does by where it stands and what it runs ([`observe::own`], which `own` answers for the
/// table): the launch's helpers have no name of their own, one started from a descriptor being
/// named for its number.
///
/// A process that runs another program in place (`execve`, as `exec -- "$@"` in a wrapper does)
/// keeps its pid, and the kernel renames it after the program: its `comm` is what tells the two
/// apart, where a pid alone would report the wrapper and never the program it became. The name,
/// rather than the command line, because a process that has exited and is not yet reaped has no
/// command line left, and would read as another program on every tick it is caught in that state. A
/// name that could not be read is no change either: [`observe::read_proc_table`] leaves it empty
/// for a process that went between the listing and the read. A program that runs another under the
/// same name in place is not told apart, and neither is a process that renames itself
/// (`prctl(PR_SET_NAME)`), which is reported again under the name it took.
///
/// `seen` holds only the pids still alive at the last tick, not every pid ever observed. Two
/// reasons, and the first is the one that costs correctness: a pid the kernel reuses after its
/// first holder exits would otherwise be remembered forever and its `execve` never reported, a gap
/// the observed workload can arrange by churning short-lived processes until the counter wraps
/// onto a number the lens has already retired. The second is that a long run's map would grow
/// without bound. Retaining against the live set costs one pass over a collection whose size is
/// the cage's process count.
///
/// A pid is recorded whatever it is named, plumbing included, so a launch process that runs the
/// agent's command in place is reported once it does.
fn newly_running<'t>(
    table: &'t BTreeMap<u32, ProcInfo>,
    root: u32,
    seen: &mut BTreeMap<u32, String>,
    own: impl FnOnce() -> BTreeSet<u32>,
) -> Vec<(u32, &'t ProcInfo)> {
    let live = descendant_pids(table, root);
    let live_set: BTreeSet<u32> = live.iter().copied().collect();
    seen.retain(|pid, _| live_set.contains(pid));
    let mut fresh = Vec::new();
    for pid in live {
        let Some(info) = table.get(&pid) else {
            continue;
        };
        if seen
            .get(&pid)
            .is_some_and(|comm| info.comm.is_empty() || *comm == info.comm)
        {
            continue;
        }
        seen.insert(pid, info.comm.clone());
        if !is_plumbing(&info.comm) {
            fresh.push((pid, info));
        }
    }
    // Asked for when something is new alone: it reads which file each process of the launch runs.
    if !fresh.is_empty() {
        let own = own();
        fresh.retain(|(pid, _)| !own.contains(pid));
    }
    fresh
}

/// The poll loop: each tick, snapshot the cage's descendants, record each process
/// [`newly_running`] reports (into the ring, and to stderr with `inline`), then sleep in short
/// slices so a stop is honoured promptly.
fn run_loop(
    root: u32,
    interval: Duration,
    stop: &AtomicBool,
    color: bool,
    ring: &ExecRing,
    inline: Option<&Needles>,
) {
    let pal = crate::style::Palette::for_stream(color);
    let mut seen: BTreeMap<u32, String> = BTreeMap::new();
    while !stop.load(Ordering::Relaxed) {
        let table = observe::read_proc_table();
        let own = || observe::own(&table, root, |pid| observe::runs_the_file_of(pid, root));
        for (pid, info) in newly_running(&table, root, &mut seen, own) {
            let cmd = command_of(info);
            ring.push(pid, &cmd);
            if let Some(needles) = inline {
                // One `\n`-terminated line per event. Inline runs only on the non-tty foreground
                // path (an interactive terminal reads `sbx proc logs`/`live` instead), so no
                // raw-mode `\r` framing is needed — plain newlines are correct here.
                // Verbatim, never through the span painter: `cmd` is the agent's own argv, and a
                // backtick pair inside it is command text, not markup.
                let cmd = shown_inline(&cmd, needles);
                errln!("{}[sbx:exec]{} {}", pal.dim, pal.reset, cmd);
            }
        }
        sleep_interruptible(interval, stop);
    }
}

/// `cmd` as the inline feed writes it: a value of `needles` is named in its place, as in the
/// session's record ([`super::lens::Recorder`]). This feed is written where standard error goes,
/// which on the one path it takes is often a file or the log of a build, kept and read by others.
fn shown_inline(cmd: &str, needles: &Needles) -> String {
    let needles = super::locks::read_locked(needles);
    let plain = super::redact::Placeholder::Plain;
    super::redact::redact_cut_string(cmd, &needles, &plain).0
}

/// An assembled observation session: both lenses (exec and filesystem), each with its ring, control
/// socket + serve thread, and observer, wired together and held for a supervised cage's lifetime.
/// Enabled when observation is on (any launch path where a parent sbx survives the cage), it unlinks
/// the sockets on drop and stops the observers — the observe analogue of the egress guard.
pub(crate) struct Observation {
    /// Stops and joins the exec poll thread on drop, or `None` when the exec lens is off — either it
    /// was not requested, or the launch is *enforcing* (`[proc] mode = enforce|ask`), in which case the
    /// seccomp user-notification supervisor is the exec source and owns the proc control socket, so the
    /// poll observer must not also bind it. Held (not read) for the drop effect.
    _observer: Option<ExecObserver>,
    /// The bound exec control socket to unlink on drop, or `None` when it could not be bound (degraded
    /// to the inline feed only).
    exec_socket: Option<PathBuf>,
    /// Stops and joins the inotify thread on drop, or `None` when the filesystem lens could not start
    /// (degraded to the exec lens only); held (not read) for the drop effect.
    _fs_watcher: Option<FsWatcher>,
    /// The bound filesystem control socket to unlink on drop, or `None` when the lens is off / it could
    /// not be bound.
    fs_socket: Option<PathBuf>,
}

impl Observation {
    /// Enable observation for the current supervisor: stand up the exec lens (an exec ring served
    /// on a `<data>/proc/` socket, plus a `/proc` poll rooted on this process's own pid) and the
    /// filesystem lens (an fs ring served on a `<data>/fs/` socket, plus an inotify watch of
    /// `project`). `inline`, the launch's credentials, echoes each *exec* event to stderr (the
    /// foreground non-tty feed), each of them named there ([`shown_inline`]); the out-of-band rings
    /// and sockets are populated regardless, so `sbx proc logs`/`sbx fs logs` watch any observed
    /// session — including a detached one, which has no terminal for an inline feed at all. The
    /// filesystem feed is never inline (it is far too chatty for a run's stderr).
    ///
    /// Best-effort and lens-independent: observation is not a security boundary here (that is the later
    /// seccomp user-notification path), so a failure to stand up one lens warns and leaves the other
    /// running — the launch never fails for it.
    pub(crate) fn start(
        data_dir: &Path,
        project: &Path,
        exec_poll: bool,
        fs: bool,
        inline: Option<Needles>,
        record: Option<&super::lens::RecordWiring>,
    ) -> Self {
        let pid = std::process::id();

        // Exec lens (the cheap `/proc` poll). Skipped when the launch is enforcing — the seccomp
        // user-notification supervisor is the exec source then, and owns the proc control socket.
        let (observer, exec_socket) = if exec_poll {
            let exec_ring = Arc::new(ExecRing::new(EXEC_RING_CAP).with_record(
                super::lens::open_record(record, &proc_control_dir(data_dir)),
            ));
            match ExecObserver::start(pid, OBSERVE_POLL_INTERVAL, exec_ring.clone(), inline) {
                Ok(observer) => (Some(observer), bind_control(data_dir, pid, &exec_ring)),
                Err(e) => {
                    crate::diag::warn(&format!(
                        "could not start process observation ({e}) — `sbx proc logs` will not \
                         see this session"
                    ));
                    (None, None)
                }
            }
        } else {
            (None, None)
        };

        // Filesystem lens (independent: a failure here leaves exec observation running).
        let (fs_watcher, fs_socket) = if fs {
            start_fs(data_dir, pid, project, record)
        } else {
            (None, None)
        };

        Observation {
            _observer: observer,
            exec_socket,
            _fs_watcher: fs_watcher,
            fs_socket,
        }
    }
}

impl Drop for Observation {
    fn drop(&mut self) {
        // Unlink both sockets so `sbx proc logs`/`sbx fs logs` see the session end. The `_observer` and
        // `_fs_watcher` fields' own Drops stop and join their threads. Each serve thread is left blocked
        // on `accept` and is reaped when the supervisor exits — the egress control thread has the same
        // lifetime. A `SIGKILL` skips this drop, so the pre-bind stale-socket removal in `bind_control`/
        // `bind_fs_control` is what rescues an orphaned socket at the next launch that reuses the pid.
        for socket in [&self.exec_socket, &self.fs_socket].into_iter().flatten() {
            let _ = std::fs::remove_file(socket);
        }
    }
}

/// Stand up the filesystem lens (best-effort, independent of the exec lens): create the fs ring, watch
/// the project tree with inotify, and bind + serve the fs control socket. A failure to create the
/// inotify instance warns and yields `None` (the exec lens is untouched); a watcher that starts but
/// whose socket cannot be bound is still held (harmless) so its own Drop tears it down cleanly.
fn start_fs(
    data_dir: &Path,
    pid: u32,
    project: &Path,
    record: Option<&super::lens::RecordWiring>,
) -> (Option<FsWatcher>, Option<PathBuf>) {
    let ring = Arc::new(
        FsRing::new(FS_RING_CAP).with_record(super::lens::open_record(
            record,
            &super::fs_control::fs_control_dir(data_dir),
        )),
    );
    let watcher = match FsWatcher::start(project, ring.clone()) {
        Ok(w) => w,
        Err(e) => {
            crate::diag::warn(&format!(
                "could not start filesystem observation ({e}) — `sbx fs logs` will not see this session"
            ));
            return (None, None);
        }
    };
    let socket = bind_fs_control(data_dir, pid, &ring);
    (Some(watcher), socket)
}

/// Stand up one observation lens's control socket: create its owner-only directory under the data
/// dir, then bind and serve the socket on a detached thread. Returns the socket path when bound (so
/// the guard can unlink it), or `None` when it could not be.
///
/// Either failure is warned and never fatal: the observation itself is already running, and a lens
/// with no reader is a far smaller loss than a launch that refused to start. `lens` names the
/// observation in prose and `reader` names the command that would have read it, so the warning says
/// which of the two feeds went quiet — with both stood up, an unqualified one would not.
fn bind_lens(
    dir: &Path,
    socket: PathBuf,
    lens: &str,
    reader: &str,
    serve: impl FnOnce(UnixListener) -> std::io::Result<()> + Send + 'static,
) -> Option<PathBuf> {
    if let Err(e) = super::lens::ensure_control_dir(dir) {
        crate::diag::warn(&format!(
            "could not create the {lens} directory ({e}) — `{reader}` will not see this session"
        ));
        return None;
    }
    if let Err(e) = super::lens::bind_and_serve(&socket, serve) {
        crate::diag::warn(&format!(
            "could not bind the {lens} socket ({e}) — `{reader}` will not see this session"
        ));
        return None;
    }
    Some(socket)
}

/// Stand up the exec lens's control socket, so `sbx proc logs` can read the ring the observer pushes
/// to.
fn bind_control(data_dir: &Path, pid: u32, ring: &Arc<ExecRing>) -> Option<PathBuf> {
    let serve_ring = ring.clone();
    bind_lens(
        &proc_control_dir(data_dir),
        proc_control_socket(data_dir, pid),
        "process-observation",
        "sbx proc logs",
        move |l| proc_control::serve(l, serve_ring),
    )
}

/// Stand up the filesystem lens's control socket, so `sbx fs logs` can read the ring the watcher
/// pushes to.
fn bind_fs_control(data_dir: &Path, pid: u32, ring: &Arc<FsRing>) -> Option<PathBuf> {
    let serve_ring = ring.clone();
    bind_lens(
        &fs_control_dir(data_dir),
        fs_control_socket(data_dir, pid),
        "filesystem-observation",
        "sbx fs logs",
        move |l| fs_control::serve(l, serve_ring),
    )
}

/// Sleep up to `interval`, waking early (in ~50 ms slices) if a stop is requested, so `drop` joins
/// promptly instead of blocking for a whole tick.
fn sleep_interruptible(interval: Duration, stop: &AtomicBool) {
    let slice = Duration::from_millis(50);
    let mut left = interval;
    while left > Duration::ZERO && !stop.load(Ordering::Relaxed) {
        let nap = left.min(slice);
        std::thread::sleep(nap);
        left = left.saturating_sub(nap);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn info(ppid: u32, comm: &str, args: &[&str]) -> ProcInfo {
        ProcInfo {
            ppid,
            comm: comm.to_string(),
            cmdline: observe::Cmdline::of(args),
        }
    }

    /// One tick of [`newly_running`] over `rows`, under root 1: the pids it reports.
    fn tick(seen: &mut BTreeMap<u32, String>, rows: &[(u32, ProcInfo)]) -> Vec<u32> {
        let table: BTreeMap<u32, ProcInfo> = rows.iter().cloned().collect();
        newly_running(&table, 1, seen, BTreeSet::new)
            .into_iter()
            .map(|(pid, _)| pid)
            .collect()
    }

    /// A process that runs another program in place keeps its pid, and is reported again under
    /// the program it became: the kernel renames it after that program.
    #[test]
    fn a_process_that_runs_another_program_in_place_is_reported_again() {
        let mut seen = BTreeMap::new();
        let wrapper = info(1, "sh", &["sh", "-c", "sleep 0.9; exec sleep 1.5"]);
        assert_eq!(tick(&mut seen, &[(7, wrapper.clone())]), vec![7]);
        assert_eq!(tick(&mut seen, &[(7, wrapper)]), Vec::<u32>::new());
        assert_eq!(
            tick(&mut seen, &[(7, info(1, "sleep", &["sleep", "1.5"]))]),
            vec![7],
            "the program the wrapper became is never reported"
        );
    }

    /// A launch process, first seen under a plumbing name and left out of the feed, is reported
    /// once it runs the agent's command in place.
    #[test]
    fn plumbing_that_runs_the_command_in_place_is_reported_then() {
        let mut seen = BTreeMap::new();
        assert_eq!(
            tick(&mut seen, &[(7, info(1, "bwrap", &["bwrap"]))]),
            Vec::<u32>::new()
        );
        assert_eq!(
            tick(&mut seen, &[(7, info(1, "node", &["node", "agent"]))]),
            vec![7]
        );
    }

    /// What a launch runs of sbx beside the command is named for a descriptor or for sbx, so no name
    /// leaves it out: where it stands does, and the command is reported from under it.
    #[test]
    fn what_the_launch_runs_of_sbx_itself_is_not_reported() {
        let holder = ["/proc/self/fd/38", "__netns-holder", "--exe-fd", "38"];
        let table: BTreeMap<u32, ProcInfo> = [
            (1, info(0, "sbx", &["sbx", "run"])),
            (7, info(1, "38", &holder)),
            (8, info(7, "bwrap", &["bwrap"])),
            (9, info(8, "sbx", &["/sbx", "__net-tap", "/egress.sock"])),
            (10, info(8, "node", &["node", "agent"])),
        ]
        .into();
        let own = || observe::own(&table, 1, |pid| [7, 9].contains(&pid));
        let fresh = newly_running(&table, 1, &mut BTreeMap::new(), own);
        assert_eq!(fresh.iter().map(|(pid, _)| *pid).collect::<Vec<_>>(), [10]);
    }

    /// A process that has exited and is not yet reaped has no command line left, and keeps its
    /// name: it is not reported again on the ticks that catch it so.
    #[test]
    fn an_exited_process_not_yet_reaped_is_not_reported_again() {
        let mut seen = BTreeMap::new();
        assert_eq!(
            tick(&mut seen, &[(7, info(1, "sleep", &["sleep", "0.1"]))]),
            vec![7]
        );
        assert_eq!(
            tick(&mut seen, &[(7, info(1, "sleep", &[]))]),
            Vec::<u32>::new()
        );
    }

    /// A pid gone at one tick and held again at the next belongs to another process, reported
    /// though it runs under the same name.
    #[test]
    fn a_pid_held_again_after_a_tick_without_it_is_reported() {
        let mut seen = BTreeMap::new();
        let sleeping = info(1, "sleep", &["sleep", "1"]);
        assert_eq!(tick(&mut seen, &[(7, sleeping.clone())]), vec![7]);
        assert_eq!(tick(&mut seen, &[]), Vec::<u32>::new());
        assert_eq!(tick(&mut seen, &[(7, sleeping)]), vec![7]);
    }

    /// A process whose name could not be read, gone between the listing and the read, is not
    /// reported again: the empty name is no other program.
    #[test]
    fn a_name_that_could_not_be_read_is_no_other_program() {
        let mut seen = BTreeMap::new();
        assert_eq!(
            tick(&mut seen, &[(7, info(1, "sleep", &["sleep", "1"]))]),
            vec![7]
        );
        assert_eq!(tick(&mut seen, &[(7, info(1, "", &[]))]), Vec::<u32>::new());
    }

    /// The first event in `ring` that `wanted` accepts, failing the test naming `what` when none has
    /// come within ten seconds.
    fn event_in(
        ring: &ExecRing,
        what: &str,
        wanted: impl Fn(&super::super::proc_control::ExecEvent) -> bool,
    ) -> super::super::proc_control::ExecEvent {
        let started = std::time::Instant::now();
        loop {
            let events = ring.snapshot(None).events;
            if let Some(event) = events.iter().find(|e| wanted(e)) {
                return event.clone();
            }
            assert!(
                started.elapsed() < Duration::from_secs(10),
                "{what}: {events:?}"
            );
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    /// Driven through a real observer over real processes: a wrapper that runs `sleep` in place
    /// once the test has seen it, under a parent of the test's own so no other test's processes
    /// reach the ring. The wrapper waits for a file the test writes after the wrapper's own event,
    /// and the program it becomes outlives many ticks, so neither form depends on when a tick lands.
    /// The wait is bounded, so a test that fails before the release leaves nothing waiting for good.
    #[test]
    fn the_observer_reports_the_program_a_wrapper_runs_in_place() {
        let dir = crate::testutil::TmpDir::new();
        let released = dir.join("released");
        let wrapper_script = "i=0; while [ ! -e \"$0\" ] && [ $i -lt 400 ]; do sleep 0.05; \
                              i=$((i+1)); done; exec sleep 30";
        let mut parent = std::process::Command::new("sh")
            .args(["-c", "sh -c \"$1\" \"$2\"; true", "parent", wrapper_script])
            .arg(&released)
            .spawn()
            .expect("sh runs");
        let ring = Arc::new(ExecRing::new(EXEC_RING_CAP));
        let observer =
            ExecObserver::start(parent.id(), OBSERVE_POLL_INTERVAL, Arc::clone(&ring), None)
                .expect("the observer starts");
        // The parent's one child is the wrapper, listed before its own children, so the first
        // event is the wrapper's, under whichever command line the tick caught: between the fork
        // and the exec of the inner shell it already runs as `sh`, with the parent's.
        let wrapper = event_in(&ring, "the wrapper is reported", |_| true).pid;
        std::fs::write(&released, b"").expect("the wrapper is released");
        let became = event_in(
            &ring,
            "the program the wrapper runs in place is reported",
            |e| e.pid == wrapper && e.command == "sleep 30",
        );
        drop(observer);
        // SAFETY: a signal to the wrapper, a process this test started and has just seen running.
        unsafe { libc::kill(became.pid as libc::pid_t, libc::SIGKILL) };
        parent.wait().expect("the parent is reaped");
    }

    /// The inline feed names a credential the launch knows, whole or cut short by the length a line
    /// is held to, and shows everything else as it is.
    #[test]
    fn the_inline_feed_names_a_credential_in_its_place() {
        let needles = Needles::default();
        let line = "curl -H 'X-Key: sk-abcdefghijklmnop' https://a.test";
        assert_eq!(shown_inline(line, &needles), line);
        let known =
            crate::sandbox::proxy::SecretNeedle::named("API_KEY", b"sk-abcdefghijklmnop".to_vec());
        super::super::notify_sink::publish_needles(&needles, &[known]);
        let named = "curl -H 'X-Key: ${API_KEY}' https://a.test";
        assert_eq!(shown_inline(line, &needles), named);
        let cut = format!("curl sk-abcdefg{}", super::super::lens::CUT);
        let shown = shown_inline(&cut, &needles);
        assert_eq!(
            shown,
            format!("curl ${{API_KEY}}{}", super::super::lens::CUT)
        );
    }

    /// Observation stood up where no thread can start, and a lens socket served there, run alone
    /// by [`a_lens_whose_thread_cannot_start_is_warned_of_and_the_launch_goes_on`]; anywhere else
    /// it does nothing. The process limit is set to none, which stops every thread this process
    /// would start after it; where the limit does not bind (root, or a capability that lifts it)
    /// it says so and stops there.
    #[test]
    #[ignore = "run alone by the test that reads what it wrote"]
    fn observation_where_no_thread_starts() {
        crate::testutil::when_run_alone(|dir| {
            let dir = Path::new(dir);
            let project = dir.join("project");
            std::fs::create_dir(&project)?;
            let mut limit = libc::rlimit {
                rlim_cur: 0,
                rlim_max: 0,
            };
            // SAFETY: `limit` is a live struct for the kernel to fill.
            if unsafe { libc::getrlimit(libc::RLIMIT_NPROC, &mut limit) } != 0 {
                return Err(std::io::Error::last_os_error());
            }
            limit.rlim_cur = 0;
            // SAFETY: as above, read by the kernel; the hard limit is left as it was.
            if unsafe { libc::setrlimit(libc::RLIMIT_NPROC, &limit) } != 0 {
                return Err(std::io::Error::last_os_error());
            }
            if std::thread::Builder::new().spawn(|| ()).is_ok() {
                eprintln!("sbx-alone: the process limit does not bind here");
                return Ok(());
            }
            drop(Observation::start(
                &dir.join("data"),
                &project,
                true,
                true,
                None,
                None,
            ));
            let socket = dir.join("lens.sock");
            match super::super::lens::bind_and_serve(&socket, |_| Ok(())) {
                Ok(()) => {
                    eprintln!("sbx-alone: a lens served with no thread");
                    return Err(std::io::Error::other("a lens served with no thread"));
                }
                Err(e) => eprintln!("sbx-alone: bind_and_serve: {e}"),
            }
            if socket.exists() {
                eprintln!("sbx-alone: the socket nothing serves is left at its name");
                return Err(std::io::Error::other(
                    "the socket nothing serves is left at its name",
                ));
            }
            Ok(())
        });
    }

    /// A lens whose thread cannot start is warned of, and the launch goes on: observation is
    /// best-effort, where `std::thread::spawn` raises a panic in the supervisor. Read from
    /// what the observation wrote, in a process of its own, since the limit it sets would stop
    /// every other test's threads.
    #[test]
    fn a_lens_whose_thread_cannot_start_is_warned_of_and_the_launch_goes_on() {
        let ran = crate::testutil::run_alone(concat!(
            module_path!(),
            "::observation_where_no_thread_starts"
        ));
        if ran.stderr.contains("the process limit does not bind here") {
            skip_incapable!(
                "skipping: the process limit does not stop a thread here (root, or a capability \
                 that lifts it)"
            );
            return;
        }
        assert!(ran.ended_well(), "{}{}", ran.stdout, ran.stderr);
        for said in [
            "could not start process observation",
            "could not start filesystem observation",
            "bind_and_serve: no thread to serve it",
        ] {
            assert!(ran.stderr.contains(said), "{said}: {}", ran.stderr);
        }
    }

    #[test]
    fn descendant_pids_collects_the_whole_subtree_excluding_root() {
        // 100 -> 200 -> {300, 301 -> 400}; 999 unrelated.
        let table: BTreeMap<u32, ProcInfo> = [
            (100, info(1, "bwrap", &["bwrap"])),
            (200, info(100, "node", &["node", "agent"])),
            (300, info(200, "rg", &["rg", "x"])),
            (301, info(200, "sh", &["sh"])),
            (400, info(301, "git", &["git", "log"])),
            (999, info(1, "other", &["other"])),
        ]
        .into_iter()
        .collect();
        let mut d = descendant_pids(&table, 100);
        d.sort();
        assert_eq!(d, vec![200, 300, 301, 400]);
        // 999 is not under 100.
        assert!(!d.contains(&999));
    }

    #[test]
    fn descendant_pids_is_cycle_safe() {
        // A malformed parent graph must terminate, not loop.
        let table: BTreeMap<u32, ProcInfo> = [(5, info(6, "a", &["a"])), (6, info(5, "b", &["b"]))]
            .into_iter()
            .collect();
        let d = descendant_pids(&table, 5);
        assert_eq!(d, vec![6]); // 6 once; the back-edge to 5 does not re-add it
    }

    #[test]
    fn command_of_uses_argv_and_falls_back_to_comm() {
        assert_eq!(
            command_of(&info(1, "rg", &["rg", "--json", "x"])),
            "rg --json x"
        );
        assert_eq!(command_of(&info(1, "kworker", &[])), "[kworker]");
    }

    #[test]
    fn command_of_strips_control_characters_so_an_argv_cannot_forge_a_line() {
        // An argv arg carrying a newline (and a CR/tab) must not survive into the value: it feeds a
        // line-based wire and stderr, where a raw `\n` could inject a second, forged event line.
        let out = command_of(&info(1, "sh", &["sh", "-c", "a\nevil cmd=x\tb\rc"]));
        assert!(!out.contains('\n') && !out.contains('\r') && !out.contains('\t'));
        assert_eq!(out, "sh -c a evil cmd=x b c");
    }

    /// A name the cage chose cannot reorder the line it is shown on: a right-to-left override in a
    /// path would otherwise show `/api/` followed by its tail reversed, and the operator approving
    /// it reads a destination the request does not name. The letters of a right-to-left script are
    /// text, and stay.
    #[test]
    fn sanitize_leaves_no_character_that_reorders_the_line() {
        let out = sanitize("/api/\u{202e}gnp.x\u{202c} \u{2067}a\u{2069}\u{200e} \u{05d0}");
        assert!(!out.chars().any(crate::diag::reorders), "{out:?}");
        assert_eq!(out, "/api/ gnp.x   a   \u{05d0}");
    }

    /// A name the cage chose cannot end the line it is shown on where Unicode's rules lay the text
    /// out: the line and paragraph separators become spaces, as a newline does.
    #[test]
    fn sanitize_leaves_no_line_or_paragraph_separator() {
        let out = sanitize("a\u{2028}sbx: note: forged\u{2029}b");
        assert!(!out.chars().any(crate::diag::separates_lines), "{out:?}");
        assert_eq!(out, "a sbx: note: forged b");
    }

    #[test]
    fn sanitize_caps_a_pathological_length() {
        let long = "x".repeat(5000);
        let out = sanitize(&long);
        assert_eq!(out.chars().count(), 512);
        assert!(out.ends_with('…'));
    }

    /// The relay writes each line with its control characters neutralised, so an escape sequence
    /// the writer sends never reaches a terminal as one.
    #[test]
    fn the_relay_writes_each_line_with_its_controls_neutralised() {
        let mut out = Vec::new();
        relay_lines(&b"first\n\x1b[2Jcleared\rover\nlast"[..], &mut out);
        assert_eq!(
            String::from_utf8(out).unwrap(),
            "first\n [2Jcleared over\nlast\n"
        );
    }

    /// A line longer than the relay reads at once is relayed in pieces, none cut short: joined, they
    /// give the line back, so a long diagnostic loses nothing on its way to the terminal.
    #[test]
    fn a_long_line_is_relayed_in_pieces_that_lose_nothing() {
        let line = format!("LONG{}END", "0".repeat(1000));
        let mut out = Vec::new();
        relay_lines(format!("{line}\n").as_bytes(), &mut out);
        let text = String::from_utf8(out).unwrap();
        let pieces: Vec<&str> = text.lines().collect();
        assert!(pieces.len() > 1, "{pieces:?}");
        assert!(
            pieces
                .iter()
                .all(|p| p.len() <= RELAY_LINE_MAX as usize && !p.ends_with('…'))
        );
        assert_eq!(pieces.concat(), line);
    }

    /// A line exactly as long as one piece, then its end, is one line: the end that arrives alone
    /// in the next read is not relayed as an empty line of its own. A line the writer leaves empty
    /// still is.
    #[test]
    fn a_line_of_exactly_one_piece_is_not_followed_by_an_empty_one() {
        let line = "x".repeat(RELAY_LINE_MAX as usize);
        let mut out = Vec::new();
        relay_lines(format!("{line}\n\nafter\n").as_bytes(), &mut out);
        assert_eq!(
            String::from_utf8(out).unwrap(),
            format!("{line}\n\nafter\n")
        );
    }

    /// A write that fails does not stop the relay: it keeps reading, so the writer is never left
    /// writing into a full pipe once its invoker has gone.
    #[test]
    fn a_failed_write_does_not_stop_the_relay_reading() {
        use std::io::{self, Write};
        /// Refuses its first write, then keeps what it is given.
        struct FailsOnce(bool, Vec<u8>);
        impl Write for FailsOnce {
            fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
                if !self.0 {
                    self.0 = true;
                    return Err(io::Error::from(io::ErrorKind::BrokenPipe));
                }
                self.1.extend_from_slice(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let mut out = FailsOnce(false, Vec::new());
        relay_lines(&b"lost\nkept\n"[..], &mut out);
        assert_eq!(String::from_utf8(out.1).unwrap(), "kept\n");
    }
}

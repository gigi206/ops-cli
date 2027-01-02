//! The `--detach` daemon and the format of the log it leaves behind: the fork, the `setsid`, the
//! readiness pipe, the session-log header, and the trust-drop notes.
//!
//! Self-contained process plumbing. The split across a fork is structural rather than stylistic —
//! the cage's host-side filtering proxy runs on a thread, and a thread does not survive a fork, so
//! the daemon has to build its own cage after forking — and the readiness pipe is what lets the
//! caller's shell return only once that cage is standing.
//!
//! The log's writer and its reader are deliberately side by side: they share one format, and the
//! way that format breaks is a `writeln!` on one side of the tree that quietly stops matching a
//! parser on the other.

use super::build::build;
use super::cage::{Beside, exec, register, run_status};
use super::*;

/// The byte the detached child writes to the readiness pipe once the cage is built and recorded and
/// its log is open — the parent treats any outcome but this byte or [`DETACH_READY_UNRECORDED`] (a
/// closed pipe, no byte) as failure.
const DETACH_READY: u8 = 1;

/// The readiness byte of a daemon whose session could not be recorded: it runs, but `sbx session`
/// can neither list, attach to nor stop it, so the parent's announcement does not offer those
/// verbs.
const DETACH_READY_UNRECORDED: u8 = 2;

/// Launch the cage as a background daemon and return to the caller's shell once it is ready.
///
/// The work is split across a `fork` for one structural reason: under a network allowlist the
/// cage's host filtering proxy runs on a thread, and a thread does not survive `fork` — only the
/// forking thread does. So the daemon must call [`build()`] (which spawns that thread) *itself*,
/// after the fork. The process is single-threaded at this point (nothing before [`build()`] spawns
/// a thread), which is what makes it safe for the child to run arbitrary code before `exec`.
///
/// A readiness pipe makes the handoff honest rather than blind: the child reports success only
/// after the cage is built, registered, and its log opened, so the parent returns a real session
/// id — not "started" for a daemon that then failed to provision with no terminal to show it. Any
/// setup error is printed to the caller's terminal (the child keeps it until success) before the
/// daemon redirects its output to the log.
pub(super) fn launch_detached(
    prep: Prepared,
    runtime: binds::Runtime,
    kind: Kind,
    cmd: Vec<OsString>,
    label: &str,
    observe: bool,
) -> ExitCode {
    // The daemon runs ordinary code before any `exec`, allocation included, which is sound only when
    // no other thread could hold a lock at the fork: a daemon that inherited one held would wait on
    // it for good, before it ever wrote the readiness byte or closed the pipe its parent reads.
    // Nothing before [`build()`] starts a thread; this checks it rather than assuming it.
    if let Err(e) = crate::sandbox::netns::single_threaded() {
        crate::diag::error(&format!("sbx: cannot start the detached session: {e}"));
        return ExitCode::FAILURE;
    }
    let mut fds = [0 as libc::c_int; 2];
    // SAFETY: `pipe2` fills the two-element array; `O_CLOEXEC` so neither end leaks into the
    // eventual `exec` of bwrap.
    if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
        crate::diag::error(&format!(
            "sbx: cannot create the detach pipe: {}",
            io::Error::last_os_error()
        ));
        return ExitCode::FAILURE;
    }
    let (read_fd, write_fd) = (fds[0], fds[1]);

    // SAFETY: the process is single-threaded here (checked above), so the child may safely run code
    // (allocate, build the cage, spawn the proxy thread) before any `exec`.
    match unsafe { libc::fork() } {
        -1 => {
            // SAFETY: `fork` failed, so no second process shares them: both ends are the ones
            // `pipe2` returned above and this is their only close.
            unsafe {
                libc::close(read_fd);
                libc::close(write_fd);
            }
            crate::diag::error(&format!(
                "sbx: cannot start the detached session: {}",
                io::Error::last_os_error()
            ));
            ExitCode::FAILURE
        }
        0 => {
            // Child: the parent's read end is not ours.
            // SAFETY: the child has its own descriptor table across the `fork`, so it closes its
            // own copy of the pipe's read end and leaves the parent's untouched.
            unsafe { libc::close(read_fd) };
            detached_child(prep, runtime, kind, cmd, write_fd, observe)
        }
        child => {
            // Parent: the child's write end is not ours.
            // SAFETY: the parent's descriptor table is its own across the `fork`; this closes the
            // parent's copy of the write end, which nothing else here holds.
            unsafe { libc::close(write_fd) };
            detach_parent(read_fd, child, prep.layout.data_dir(), label)
        }
    }
}

/// Have `command` run away from the terminal of the process that runs it, in a session of its own:
/// nothing it starts can ask a question there, and an interrupt typed there does not reach it.
pub(crate) fn away_from_the_terminal(command: &mut std::process::Command) {
    use std::os::unix::process::CommandExt as _;
    // SAFETY: `setsid` is async-signal-safe and is all the closure calls: it neither allocates nor
    // takes a lock between the fork and the exec.
    unsafe {
        command.pre_exec(|| match libc::setsid() {
            -1 => Err(io::Error::last_os_error()),
            _ => Ok(()),
        });
    }
}

/// The daemon body. Detaches from the controlling terminal, builds and registers the cage with
/// its output still on the terminal (so setup errors are visible), signals readiness, then
/// redirects to the session log and runs the cage. Never returns: every path ends in `exec`
/// (which replaces the process) or [`std::process::exit`], so the parent's tail logic can never
/// run a second time in the child. With observation on — the `--observe` flag *or* a
/// config-declared `[proc] mode = "observe"` — it also stands up the process observer, which, like
/// a guard, forces the supervised (fork+wait) path so a live parent outlives the cage.
fn detached_child(
    prep: Prepared,
    runtime: binds::Runtime,
    kind: Kind,
    cmd: Vec<OsString>,
    write_fd: libc::c_int,
    observe: bool,
) -> ! {
    // A new session with no controlling terminal: closing the launching terminal will not SIGHUP
    // the daemon, and it is no longer in that terminal's foreground process group.
    // SAFETY: `setsid` in the freshly forked child.
    unsafe { libc::setsid() };
    // The daemon reads no input; take stdin off the terminal now. stdout/stderr stay on the
    // terminal through build/register so provisioning progress and any error are seen live.
    redirect_stdin_to_null();

    let (spec, guard, feeds, store_lock) = match build(&prep, runtime, cmd) {
        Ok(v) => v,
        // `build` already printed the cause to the terminal; close the pipe (no readiness byte)
        // so the parent reports failure.
        Err(_) => fail_detached(write_fd, None),
    };
    let recorded = register(
        prep.layout.data_dir(),
        &spec,
        kind,
        runtime,
        true,
        store_lock,
    )
    .is_some();

    // Open the session log before signalling ready: a daemon whose output we cannot capture is
    // not ready. Its name is keyed by this process's pid — the session id the parent reports.
    let log_path = detach_log_path(prep.layout.data_dir(), std::process::id());
    let log = match open_detach_log(&log_path, Launched::here(&prep.cwd, runtime).as_ref()) {
        Ok(f) => f,
        Err(e) => {
            crate::diag::error(&unopened_log(&log_path, &e));
            fail_detached(write_fd, guard);
        }
    };

    // What the launch dropped or withheld for want of trust went to the launching terminal, which
    // this session is about to lose. Note it in the log while the warnings are still in hand and
    // before the agent's own output starts, so the record survives the terminal that carried the
    // announcement.
    note_trust_drops(
        &log,
        &super::build::trust_drops(&prep.cfg, prep.equips),
        guard.as_ref().and_then(|g| g.notify_sink.as_deref()),
    );

    // The streams go to the log **before** the parent is told, so a failure to move them is still
    // a failure this daemon can report: afterwards the parent has printed the session id and
    // returned, and a daemon whose stdout is still the launching terminal writes an agent's output
    // over whatever the operator does next, with nothing left to say so. Both calls sit after
    // `build`/`register` either way, so provisioning progress and any error were seen live, which
    // is what the ordering is really for.
    if !redirect_to_log(&log) {
        crate::diag::error("sbx: cannot hand the detached session's output to its log file.");
        fail_detached(write_fd, guard);
    }
    // Ready: tell the parent, and drop the pipe. A parent that is gone was interrupted while the
    // launch was being prepared, which this daemon, in a session of its own since the start, was
    // not: the command is not run, as it would not be in the foreground. Said in the session log,
    // which is where the streams now go.
    if !signal_detach_ready(write_fd, recorded) {
        crate::diag::error(
            "sbx: the launch was interrupted before its session started, so its command was not run.",
        );
        fail_detached(write_fd, guard);
    }
    // SAFETY: the readiness byte has been written and this daemon has been the write end's only
    // owner since the fork, so this is its single close.
    unsafe { libc::close(write_fd) };
    // The log fd is now duplicated onto 1/2; the owning handle is no longer needed.
    drop(log);

    // Enable process observation (best-effort). A detached session has no terminal for an inline
    // feed, so the ring + control socket `sbx proc logs` reads are the ONLY way to watch it — and,
    // like a guard, the observer needs a live parent, so it forces the supervised path below even
    // with no guard (a would-be exec-replace becomes fork+wait). `inline` is not given: nothing
    // streams to the redirected stderr (the session log).
    let (exec_poll, fs) = observation_flags(&prep.cfg, observe);
    let observer = (exec_poll || fs).then(|| {
        crate::sandbox::observe_feed::Observation::start(
            prep.layout.data_dir(),
            &spec.workdir,
            exec_poll,
            fs,
            None,
            feeds.record.as_ref(),
        )
    });

    // Taken now, before the cage runs; what it finds goes to the session log.
    let git_watch = start_git_watch(&prep);
    let mut beside = Beside::start(&spec);

    match guard {
        None if may_exec_replace(
            &prep.cfg,
            observe,
            git_watch.is_some() || beside.needs_this_process(),
        ) =>
        {
            // exec-replace: bwrap (pid 1 of the cage's namespace) inherits the redirected stdio.
            //
            // This is the one launch that must not carry `--die-with-parent`. Replacing the daemon
            // leaves bwrap parented to the launcher, which exits as soon as it has printed the
            // session id — the exact process `--detach` exists to outlive. See
            // [`crate::sandbox::spec::SandboxSpec::dies_with_launcher`] for the measurement.
            let spec = spec.outliving_its_launcher();
            let err = exec(&prep.bwrap, &spec, &prep.cfg.limits);
            crate::diag::error(&format!("sbx: failed to launch the sandbox: {err}"));
            std::process::exit(1);
        }
        maybe_guard => {
            // Supervise: this daemon is the long-lived parent the proxy/forwarder threads, the
            // observer, and bwrap (`--die-with-parent`) hang from. Drop the guard and observer
            // explicitly before exiting — a bare `process::exit` runs no destructors, so their
            // sockets would otherwise leak even on a clean exit.
            let code = run_status(&prep.bwrap, &spec, &prep.cfg.limits, &mut beside);
            drop(observer);
            drop(put_away(maybe_guard, beside, git_watch));
            std::process::exit(code);
        }
    }
}

/// Wait for the daemon's readiness byte, then report. On success the daemon is reparented to init
/// and runs on; the parent must *not* `waitpid` it (that would block until the agent exits and
/// defeat detaching). On failure the daemon has already exited after printing its error, so reap
/// it to avoid a zombie.
fn detach_parent(
    read_fd: libc::c_int,
    child: libc::pid_t,
    data_dir: &Path,
    label: &str,
) -> ExitCode {
    // A `File` over the owned read end: dropping it closes the fd.
    // SAFETY: `read_fd` is a fresh fd we own and do not use elsewhere.
    let mut pipe = unsafe { File::from_raw_fd(read_fd) };
    let mut byte = [0u8; 1];
    use std::io::Read;
    // `read_exact`, which goes on after `EINTR` where `read` returns it: an interrupted read taken
    // for a failed start would wait below for a daemon that is running.
    let read = pipe.read_exact(&mut byte);
    if let Some(recorded) = readiness(read.is_ok().then_some(byte[0])) {
        let log = detach_log_path(data_dir, child as u32);
        crate::diag::error(&started_announcement(label, child, &log));
        crate::diag::hint(&started_hint(child, recorded));
        ExitCode::SUCCESS
    } else {
        // The daemon closed the pipe without signalling success: it failed before launch. Reap it,
        // and keep how it ended, which says where the cause is ([`failed_start`]).
        //
        // Retried on `EINTR`, in the form `pty::reap` uses. sbx installs no signal handler in this
        // process, and a signal under its default disposition does not interrupt the wait, so the
        // loop is there for a handler added to it later: an interrupted wait would return without
        // reaping, and [`failed_start`] would lose how the daemon ended. The child has already
        // exited, so the loop turns at most once more.
        let mut status: libc::c_int = 0;
        let reaped = loop {
            // SAFETY: `waitpid` on our own child, which nothing else in this process reaps, into a
            // status word this frame owns.
            let r = unsafe { libc::waitpid(child, &mut status, 0) };
            if r < 0 && io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                continue;
            }
            break r == child;
        };
        crate::diag::error(&failed_start(reaped.then_some(status)));
        ExitCode::FAILURE
    }
}

/// Whether the daemon is ready, from the byte it wrote to the readiness pipe (`None` when it wrote
/// none): `Some` of whether its session was recorded, `None` for a daemon that is not ready.
fn readiness(byte: Option<u8>) -> Option<bool> {
    match byte {
        Some(DETACH_READY) => Some(true),
        Some(DETACH_READY_UNRECORDED) => Some(false),
        _ => None,
    }
}

/// The readiness byte for a daemon whose session was `recorded`, or not.
fn ready_byte(recorded: bool) -> u8 {
    if recorded {
        DETACH_READY
    } else {
        DETACH_READY_UNRECORDED
    }
}

/// What the daemon says when the session log at `path` cannot be opened, for the reason `e`.
///
/// The log is under the data directory, which the environment names (`SBX_DATA_DIR`,
/// `XDG_DATA_HOME` or `HOME`), so its path is written the way [`crate::diag::visible_path`]
/// writes it: a line break in it would start a line that reads as sbx's own.
fn unopened_log(path: &Path, e: &io::Error) -> String {
    format!(
        "sbx: cannot open the session log {}: {e}",
        crate::diag::visible_path(path)
    )
}

/// What the parent says once detached session `child` runs `label`, its output going to `log`.
///
/// `log` is under the data directory, and is written the way [`unopened_log`] writes it.
fn started_announcement(label: &str, child: libc::pid_t, log: &Path) -> String {
    format!(
        "sbx: started `{label}` as detached session {child} (logs: {})",
        crate::diag::visible_path(log)
    )
}

/// The pid [`started_announcement`] names in `said`, what a detached launch wrote on its way to a
/// session. The launcher writes it once the session runs, after all else, so the last one is read.
pub(crate) fn announced_session(said: &str) -> Option<u32> {
    said.lines().rev().find_map(|line| {
        let (_, session) = line
            .strip_prefix("sbx: started `")?
            .split_once("` as detached session ")?;
        session.split_once(" (logs: ")?.0.parse().ok()
    })
}

/// The verbs the parent names after announcing detached session `child`.
///
/// `sbx session logs` takes the id explicitly and the registry drops a session's record the moment
/// it dies, so this line is the one place the id and the way to read its output appear together —
/// name the log verb here or a session that fails overnight leaves the user with a path they must
/// reconstruct by hand. A session that could not be `recorded` is one `sbx session` does not know:
/// its log is still read by id, but the other verbs would not find it and a follow would stop at
/// once, so the line says so rather than offer them.
fn started_hint(child: libc::pid_t, recorded: bool) -> String {
    if recorded {
        format!(
            "sbx: `sbx session logs {child}` shows its output (`-f` to follow), \
             `sbx session attach {child}` opens a shell inside its live cage, \
             `sbx session stop {child}` ends it; `sbx session ls` lists it."
        )
    } else {
        format!(
            "sbx: `sbx session logs {child}` shows its output so far; the session could not be \
             recorded, so `sbx session` will not list, attach to or stop it, nor follow its log."
        )
    }
}

/// What the parent says of a daemon that closed the readiness pipe without the ready byte, given the
/// wait status it was reaped with (`None` when it could not be reaped).
///
/// A daemon that failed on its own printed the cause to this terminal before closing the pipe. One a
/// signal ended printed nothing, and the signal is then the only cause there is to report.
fn failed_start(status: Option<libc::c_int>) -> String {
    match status {
        Some(status) if libc::WIFSIGNALED(status) => format!(
            "sbx: the detached session was killed by signal {} before it was ready.",
            libc::WTERMSIG(status)
        ),
        _ => "sbx: the detached session failed to start (see the error above).".to_string(),
    }
}

/// The detached session's log file: `<data>/logs/<pid>.log`, keyed by the daemon's pid (the
/// session id). The one derivation shared by every party: the daemon that writes it, the parent
/// that reports its path, and `sbx session logs` that reads it — so a reader can never look
/// somewhere the writer does not write.
pub(crate) fn detach_log_path(data_dir: &Path, pid: u32) -> PathBuf {
    data_dir.join("logs").join(format!("{pid}.log"))
}

/// The opening and closing text of a session header line, written once per detached launch:
/// `=== sbx session <pid> started=<epoch-seconds> ticks=<n> app=<name> project=<path> ===`, or what
/// comes before `ticks=` alone for a session [`Launched`] cannot name.
///
/// The log is opened in append mode, so a pid the kernel later reuses writes into the file its
/// predecessor left behind. This line is what separates the two, letting a reader show only the
/// current session's output by default rather than presenting a dead session's as this one's.
const SESSION_LOG_HEADER_OPEN: &str = "=== sbx session ";
const SESSION_LOG_HEADER_CLOSE: &str = " ===";

/// The opening text of a trust-drop note, written into a detached session's log once per security
/// field the trust gate dropped: `=== sbx trust-drop: <warning> ===`.
///
/// It closes on [`SESSION_LOG_HEADER_CLOSE`] and opens on something a session header can never
/// start with, so [`parse_session_header`] rejects it and a note can never be mistaken for the line
/// that splits one session's output from the next.
const SESSION_LOG_TRUST_DROP_OPEN: &str = "=== sbx trust-drop: ";

/// One session header line, as [`open_detach_log`] writes it.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct SessionHeader {
    pub(crate) pid: u32,
    /// Wall-clock start of that session, in seconds since the epoch.
    pub(crate) started: u64,
    /// Which session of that pid it is and what it ran in, when the header says so.
    pub(crate) launched: Option<Launched>,
}

/// Which session a log's header opens, for a reader that finds the log once the registry has
/// forgotten the session: a pid alone names every session that was ever given it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Launched {
    /// The start time of its process, which with the pid is what the registry and a lens's record
    /// name a session by.
    pub(crate) ticks: u64,
    pub(crate) app: Option<String>,
    /// The key of its project ([`crate::sandbox::egress_stats::project_key`]).
    pub(crate) project: String,
}

impl Launched {
    /// This process, as the session it launches from `cwd`; `None` for a project no key names.
    fn here(cwd: &Path, runtime: binds::Runtime) -> Option<Self> {
        let (_, canonical) = binds::project_identity(cwd).ok()?;
        Some(Launched {
            ticks: crate::session::current_start_ticks()?,
            app: runtime.app().map(str::to_string),
            project: crate::sandbox::egress_stats::project_key(&canonical)?.to_string(),
        })
    }

    /// The part of a header that names this session, for [`Launched::parse`] to read back, or
    /// nothing for one it cannot carry: `sbx session logs --all` copies the line to a terminal as
    /// it is, so a name that would break the line or act on the terminal is left out.
    fn told(&self) -> String {
        let app = self.app.as_ref().map(|app| format!(" app={app}"));
        let told = format!(
            " ticks={}{} project={}",
            self.ticks,
            app.unwrap_or_default(),
            self.project
        );
        match told.chars().any(crate::diag::alters_its_line) {
            true => String::new(),
            false => told,
        }
    }

    /// The session `text`, the end of a header, names. The project comes last and is all that is
    /// left, whatever its path is made of.
    fn parse(text: &str) -> Option<Self> {
        let (ticks, rest) = text.strip_prefix("ticks=")?.split_once(' ')?;
        let (app, project) = match rest.strip_prefix("app=") {
            Some(rest) => {
                let (app, project) = rest.split_once(" project=")?;
                (Some(app.to_string()), project)
            }
            None => (None, rest.strip_prefix("project=")?),
        };
        Some(Launched {
            ticks: ticks.parse().ok()?,
            app,
            project: project.to_string(),
        })
    }
}

/// The header line of the session `pid`, without its line break: what [`parse_session_header`]
/// reads.
pub(crate) fn session_header(pid: u32, started: u64, launched: Option<&Launched>) -> String {
    let told = launched.map(Launched::told).unwrap_or_default();
    format!("{SESSION_LOG_HEADER_OPEN}{pid} started={started}{told}{SESSION_LOG_HEADER_CLOSE}")
}

/// Parse a session header line, or `None` for any other line.
///
/// Deliberately placed beside the writer rather than with the reader that calls it: the two halves
/// share one format, and splitting them across modules is how a change to the `writeln!` above
/// silently stops matching — leaving a reader that quietly attributes an old session's output to
/// the current one instead of failing loudly.
///
/// The pid and the start must parse, so an agent line that merely resembles a header is not mistaken
/// for one. What names the session after them may be absent or unreadable, and the line is a header
/// all the same: where one session's output stops must not depend on it. The converse is not defended and cannot be: the log holds the agent's own output, so an
/// agent that prints a well-formed header hides its earlier output from the default view. That is
/// self-concealment within its own log, not a boundary — `--all` still shows the whole file.
pub(crate) fn parse_session_header(line: &[u8]) -> Option<SessionHeader> {
    let text = std::str::from_utf8(line).ok()?;
    let rest = text
        .strip_prefix(SESSION_LOG_HEADER_OPEN)?
        .strip_suffix(SESSION_LOG_HEADER_CLOSE)?;
    let (pid, rest) = rest.split_once(" started=")?;
    let (started, launched) = rest.split_once(' ').unwrap_or((rest, ""));
    Some(SessionHeader {
        pid: pid.parse().ok()?,
        started: started.parse().ok()?,
        launched: Launched::parse(launched),
    })
}

/// The pid of each detached session that has a log under `data_dir`, in order, or why the logs
/// cannot be listed. None yet is none, and a file not named as [`detach_log_path`] names one is not
/// a log.
pub(crate) fn logged_pids(data_dir: &Path) -> io::Result<Vec<u32>> {
    // Only the directory is wanted of it, which every pid shares.
    let any = detach_log_path(data_dir, 0);
    let logs = match std::fs::read_dir(any.parent().unwrap_or(data_dir)) {
        Ok(logs) => logs,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e),
    };
    let mut pids = Vec::new();
    for log in logs {
        let path = log?.path();
        let named = path
            .file_stem()
            .and_then(|name| name.to_str()?.parse().ok());
        pids.extend(named.filter(|pid| path == detach_log_path(data_dir, *pid)));
    }
    pids.sort_unstable();
    Ok(pids)
}

/// The most of a log read for its first line: a header with the longest path there is.
const SESSION_LOG_HEAD_MAX: u64 = 8 * 1024;

/// The session each log under `data_dir` was opened for, by the header it starts with, and when the
/// log was last written to.
///
/// No other header of a log is read. The first one is there before anything the session prints; a
/// later one, in the log of a pid that was given again, may be a line some session printed, and a
/// cage could then have itself listed in a project it never ran in. A log that cannot be read, that
/// starts with no header, or whose name is not that session's is left out.
pub(crate) fn logged_sessions(data_dir: &Path) -> Vec<(SessionHeader, std::time::SystemTime)> {
    use std::io::Read as _;
    // Only the directory is wanted of it, which every pid shares.
    let any = detach_log_path(data_dir, 0);
    let Some(logs) = any.parent().and_then(|dir| std::fs::read_dir(dir).ok()) else {
        return Vec::new();
    };
    let opened_for = |path: PathBuf| {
        let log = File::open(&path).ok()?;
        let written = log.metadata().ok()?.modified().ok()?;
        let mut head = Vec::new();
        log.take(SESSION_LOG_HEAD_MAX).read_to_end(&mut head).ok()?;
        let line = &head[..head.iter().position(|b| *b == b'\n')?];
        let header = parse_session_header(line)?;
        (path == detach_log_path(data_dir, header.pid)).then_some((header, written))
    };
    logs.flatten()
        .filter_map(|log| opened_for(log.path()))
        .collect()
}

/// The most detached-session logs kept in `<data>/logs`, counting the one a launch is opening.
///
/// A session's log outlives its session on purpose, so `sbx session logs <id>` can still read it
/// after the session is gone. Nothing else ever removes one, so without a ceiling the directory
/// grows by a file per detached launch for as long as the host is used. The ceiling only ever
/// reclaims a finished session's log: a live session's is never counted out (see
/// [`reap_old_logs`]), so the directory may exceed this bound while more sessions than that are
/// running at once.
const MAX_KEPT_LOGS: usize = 100;

/// Remove the oldest logs beyond [`MAX_KEPT_LOGS`], keeping the newest by modification time.
///
/// Called where a new log is opened, which is the only moment the directory grows, so the bound is
/// enforced by the same act that would breach it.
///
/// `opening` is never removed: it is this launch's own log, and it is counted as one of the kept,
/// which is why the others are trimmed to one fewer. Neither is the log of a process that still
/// runs: nothing heartbeats these files, so a session that has simply been quiet for hours has an
/// old mtime and would otherwise sort into the tail — and unlinking it leaves its daemon appending
/// to a nameless inode while `sbx session logs <id>`, which resolves the very path
/// [`detach_log_path`] keyed on that pid, finds nothing for the rest of the session's life.
///
/// The process is asked about, and not the registry: a session whose record could not be written
/// runs all the same, and a registry that cannot be read says nothing of any. A pid the kernel gave
/// to something else keeps the log it named for as long as that runs, past the bound.
///
/// Best-effort throughout — a directory that cannot be read, a file whose age cannot be told or
/// that cannot be removed, all cost a bounded directory and never a session that was otherwise
/// ready to run, nor a live session's log.
fn reap_old_logs(dir: &Path, opening: &Path) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    let mut logs: Vec<(std::time::SystemTime, PathBuf)> = entries
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| p != opening && p.extension().is_some_and(|x| x == "log"))
        .filter(|p| {
            // The file name is the session id, as `detach_log_path` writes it.
            !p.file_stem()
                .and_then(|s| s.to_str())
                .and_then(|s| s.parse::<u32>().ok())
                .is_some_and(crate::session::pid_is_live)
        })
        .filter_map(|p| Some((p.metadata().ok()?.modified().ok()?, p)))
        .collect();
    // Newest first, so what falls past the ceiling is the tail. Ties break on the path, so two
    // logs written within one filesystem timestamp are still ordered the same way twice.
    logs.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
    for (_, path) in logs.into_iter().skip(MAX_KEPT_LOGS - 1) {
        let _ = std::fs::remove_file(path);
    }
}

/// Open (creating, owner-only, appending) the detached session's log, making `<data>/logs` if
/// absent, and mark the start of this session's output with a header line that names it `launched`.
///
/// Append rather than truncate so a reused pid's log is added to rather than destroying a
/// still-relevant one; the header is what keeps that append unambiguous. Writing it here, in the
/// same function that opens the file, is deliberate — a header written by a separate caller could
/// be forgotten on a new launch path, and a log whose incarnations cannot be told apart is worse
/// than one with no header at all (the reader would silently attribute old output to this session).
fn open_detach_log(path: &Path, launched: Option<&Launched>) -> io::Result<File> {
    use std::fs::{DirBuilder, OpenOptions};
    use std::io::Write as _;
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
    if let Some(parent) = path.parent() {
        DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(parent)?;
        reap_old_logs(parent, path);
    }
    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .open(path)?;
    let started = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    // A session stopped in the middle of a line leaves it open, and a header is read only as a line
    // of its own.
    let own_line = if ends_inside_a_line(path) { "\n" } else { "" };
    // Best-effort: a header that cannot be written costs the reader its session split, which is a
    // degraded listing — never a reason to refuse a session that is otherwise ready to run.
    let header = session_header(std::process::id(), started, launched);
    let _ = writeln!(file, "{own_line}{header}");
    Ok(file)
}

/// Whether the log at `path` ends on a line that is not finished. One that cannot be read is taken
/// for one that does: an empty line is the lesser fault.
///
/// It is read through a handle of its own. The one [`open_detach_log`] returns becomes the
/// session's output, inside the cage, and must not let it read what an earlier session printed.
fn ends_inside_a_line(path: &Path) -> bool {
    use std::os::unix::fs::FileExt as _;
    let last = || {
        let log = File::open(path)?;
        let Some(at) = log.metadata()?.len().checked_sub(1) else {
            return Ok(b'\n');
        };
        let mut last = [0];
        log.read_exact_at(&mut last, at)?;
        io::Result::Ok(last[0])
    };
    last().map_or(true, |byte| byte != b'\n')
}

/// Note in a detached session's log what the trust gate dropped from its launch.
///
/// [`build()`] already put these warnings on the launching terminal, and that ordering is deliberate:
/// stdout/stderr stay there through build and register so provisioning progress and any startup
/// error are seen live, and [`redirect_to_log`] only runs afterwards. The cost is that a detached
/// launch states its dropped security fields to a terminal it is about to lose, and keeps no record
/// — which is the one warning whose symptom arrives much later and in disguise, as a cage that is
/// not shaped the way its config plainly reads. A foreground launch needs none of this: its
/// warnings go to a stderr its invoker owns.
///
/// The redaction is [`trust_drop_notes`]'; see there for what the needle set is for.
///
/// Best-effort, like the header above it: a note that cannot be written costs a reader context,
/// never a session that is otherwise ready to run.
fn note_trust_drops(
    log: &File,
    warnings: &[String],
    wiring: Option<&crate::sandbox::notify_sink::NotifyWiring>,
) {
    use std::io::Write as _;
    let mut sink = log;
    for note in trust_drop_notes(warnings, wiring.map(|w| &w.needles)) {
        // Filtered for the same reason the terminal sites are ([`crate::diag::warn_config`]): a
        // detached session's log is read back by `sbx logs`, which is a terminal too, and the note
        // carries a key an untrusted project spelled.
        let note = crate::sandbox::sanitize(&note);
        let _ = writeln!(
            sink,
            "{SESSION_LOG_TRUST_DROP_OPEN}{note}{SESSION_LOG_HEADER_CLOSE}"
        );
    }
}

/// The trust-drop warnings of a launch, redacted, in the order they were produced.
///
/// `needles` redacts each note the way [`crate::sandbox::notify_sink`] redacts the very same string
/// on its way to the desktop. A trust-drop warning quotes what the project file spells: a bind's
/// path, the name of an `env` key, of a bundle, of a package, of a `nix:` tool, of a `[broker.*]`
/// or `[plugin.*]` table. The project tree is writable from the cage, so a note can repeat whatever
/// the cage wrote there, and the redaction keeps a credential of the needle set out of the log as
/// it keeps it out of the notification. [`crate::config::is_trust_drop`] matches on the remedy a
/// warning closes on rather than on any one reason's wording, so a producer added later flows into
/// this writer without anyone revisiting it. A launch that needs no guard carries no needle set,
/// and then the note goes out as the terminal already had it.
///
/// The lock is taken through [`crate::sandbox::locks::read_locked`], not `read().ok()`. This is one
/// of several readers of the set ([`Needles`](crate::sandbox::notify_sink::Needles)), and a panic
/// on a thread that writes to it poisons the `RwLock` for this one. `read().ok()` would turn that
/// into `None` — the branch that writes the warning **unredacted** — so the one event most likely
/// to leave a half-finished credential set behind would also be the event that stops redacting
/// against it. Recovering the set is what the rest of the crate does with a poisoned lock, and it
/// is the fail-closed reading here: a set filled by a thread that later panicked still names real
/// credentials.
fn trust_drop_notes(
    warnings: &[String],
    needles: Option<&crate::sandbox::notify_sink::Needles>,
) -> Vec<String> {
    let needles = needles.map(|n| crate::sandbox::locks::read_locked(n));
    warnings
        .iter()
        .filter(|w| crate::config::is_trust_drop(w))
        .map(|warning| match needles.as_deref() {
            Some(n) => {
                crate::sandbox::redact::redact_string(
                    warning,
                    n,
                    &crate::sandbox::redact::Placeholder::Plain,
                )
                .0
            }
            None => warning.clone(),
        })
        .collect()
}

/// Close the readiness pipe without a success byte and exit non-zero — the daemon failed to set
/// up. The parent sees the pipe close as failure.
///
/// The launch's guard is handed in and dropped first, as the supervised exit drops it: a bare
/// `process::exit` runs no destructors, so a failure after `build` would otherwise leave the
/// proxy's sockets, the CA and the other runtime files in place until a later launch sweeps them by
/// pid.
fn fail_detached(write_fd: libc::c_int, guard: Option<LaunchGuard>) -> ! {
    drop(guard);
    // SAFETY: `write_fd` is the readiness pipe's write end, owned by this daemon since the fork and
    // not yet closed; the process exits on the next line, so nothing can use it afterwards.
    unsafe { libc::close(write_fd) };
    std::process::exit(1);
}

/// Write the readiness byte to the pipe ([`ready_byte`], which tells the parent whether the session
/// was `recorded`), and answer whether it was. One byte into a fresh pipe nothing else writes fails
/// only when the reading end is gone (`EPIPE`), that is when the parent is no longer there: a
/// parent that were still reading would take the closed pipe for a failure to start and wait for
/// this daemon, so a daemon the byte did not leave must end rather than run on.
fn signal_detach_ready(write_fd: libc::c_int, recorded: bool) -> bool {
    let byte = [ready_byte(recorded)];
    loop {
        // SAFETY: writing one byte to a pipe end we own.
        let written = unsafe { libc::write(write_fd, byte.as_ptr() as *const libc::c_void, 1) };
        if written < 0 && io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
            continue;
        }
        return written == 1;
    }
}

/// Point stdin at `/dev/null` (best-effort): the daemon reads no input.
fn redirect_stdin_to_null() {
    // SAFETY: open `/dev/null` read-only and dup it onto fd 0; a failure leaves the inherited fd.
    unsafe {
        let null = libc::open(c"/dev/null".as_ptr(), libc::O_RDONLY);
        if null >= 0 {
            libc::dup2(null, 0);
            if null != 0 {
                libc::close(null);
            }
        }
    }
}

/// Point stdout and stderr at the open log file: the daemon's runtime output goes there. Answers
/// whether both descriptors were moved.
///
/// Checked rather than best-effort, unlike its `/dev/null` sibling. A failure to redirect **stdin**
/// leaves the daemon with a terminal it never reads; a failure to redirect stdout or stderr leaves
/// the agent's output on a terminal the caller has been told it no longer holds, and leaves
/// `sbx session logs` with an empty file for a session that is running and talking. The two are not
/// the same kind of best-effort, and the caller ends the launch on this one.
fn redirect_to_log(log: &File) -> bool {
    let fd = log.as_raw_fd();
    // SAFETY: dup the log fd onto stdout and stderr; both return -1 on failure without touching
    // anything else.
    unsafe { libc::dup2(fd, 1) >= 0 && libc::dup2(fd, 2) >= 0 }
}

#[cfg(test)]
mod tests;

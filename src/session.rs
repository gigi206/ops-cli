//! The on-disk session registry (no daemon).
//!
//! Each running sandbox writes a small record under `<data>/sessions/`; `sbx session ls`
//! reads them back. Without a daemon nothing guarantees a record is removed when
//! its sandbox dies, so a record is a **liveness-validated hint**, never trusted
//! to be cleaned up: [`Registry::list`] re-checks every record and prunes the
//! dead ones. A clean exit removes its own record eagerly through [`RecordGuard`]
//! (a best-effort fast path), but correctness rests entirely on the liveness
//! check, which is also what makes a crash or `SIGKILL` self-healing.
//!
//! Liveness uses the `(pid, start_ticks)` pair, not the pid alone: a bare pid is
//! ambiguous because the kernel reuses pids. The process start time (clock ticks
//! since boot, from `/proc/<pid>/stat`) pins one *incarnation* of a pid, so a
//! reused pid no longer masquerades as a live session. The start time survives
//! `execve`, so registering just before `sbx run` execs into bubblewrap is safe:
//! the record keeps matching the same pid after it becomes the sandbox.
//!
//! The recorded project path is the **canonical** project root (the same path the
//! sandbox binds and the same one the per-project runtime id is derived from), so
//! the registry and the on-disk runtime never disagree about a project's identity.
//!
//! Security: the registry lives at `<data>/sessions`, outside every sandbox bind
//! (a sandbox only ever sees its own `<data>/projects/<id>/home`, never `<data>`
//! itself), so a sandboxed — possibly untrusted — process can neither read nor
//! tamper with it. It adds no new attack surface inside the cage.

use std::collections::HashMap;
use std::ffi::OsString;
use std::io;
use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// What kind of sandbox a record describes. Both are tracked: a command launch (`sbx run
/// <cmd>`) is the autonomous-agent path (the sandboxes the registry most needs to surface)
/// and a shell (`sbx run` with no command) the interactive one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Kind {
    Run,
    Shell,
}

impl Kind {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Kind::Run => "run",
            Kind::Shell => "shell",
        }
    }

    fn from_str(s: &str) -> Option<Self> {
        match s {
            "run" => Some(Kind::Run),
            "shell" => Some(Kind::Shell),
            _ => None,
        }
    }
}

/// Which persistent home a session runs in. A plain `sbx run` uses the project's default home
/// (`Project`); an `sbx app` uses its own isolated home, keyed by the app name and its scope
/// (`GlobalApp` shared across projects, `ProjectApp` per project). A record carries it so a listing
/// can name the app a session runs as, a verb can be narrowed to one app's sessions, and the cage's
/// name is derived the way the launch derived it. `sbx session attach` reproduces nothing from it:
/// it joins the running cage's namespaces. Owned (unlike the borrowing launch-side `Runtime`), so a
/// record outlives the launch that wrote it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum SessionRuntime {
    Project,
    GlobalApp(String),
    ProjectApp(String),
}

impl SessionRuntime {
    /// Serialise to a single token: `project`, `global-app:<name>`, or `project-app:<name>`. An
    /// app name is a validated single component (`[A-Za-z0-9._-]`), so it carries no `:` or newline
    /// to confuse the framing.
    fn serialize(&self) -> String {
        match self {
            SessionRuntime::Project => "project".to_string(),
            SessionRuntime::GlobalApp(name) => format!("global-app:{name}"),
            SessionRuntime::ProjectApp(name) => format!("project-app:{name}"),
        }
    }

    /// Parse the token form. An unrecognised or absent value is the project default — back-compat
    /// with records written before this field, and fail-safe: an unknown runtime attaches as a
    /// plain project shell rather than as an app it cannot identify.
    ///
    /// An app name is unrecognised unless it is one [`crate::config::is_valid_app_name`] admits,
    /// the only kind a launch can run as. The record is read back from a file, and its reader cannot
    /// know who wrote it: a name carrying a newline or an escape would reach every surface that
    /// names the session, a listing, a stop's outcome, the attach banner, as text a terminal acts on,
    /// and a `--json` document as a value no app has.
    fn parse(value: &str) -> Self {
        let app = |prefix: &str| {
            value
                .strip_prefix(prefix)
                .filter(|name| crate::config::is_valid_app_name(name))
                .map(str::to_string)
        };
        if let Some(name) = app("global-app:") {
            SessionRuntime::GlobalApp(name)
        } else if let Some(name) = app("project-app:") {
            SessionRuntime::ProjectApp(name)
        } else {
            SessionRuntime::Project
        }
    }
}

/// What [`Session::stop`] did to a session's process.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum StopOutcome {
    /// Nothing was signalled: the process had already exited, or its pid had been
    /// reused by a different incarnation (so signalling it would hit the wrong process).
    AlreadyGone,
    /// SIGTERM was enough — the process exited within the grace window.
    Terminated,
    /// The process outlived the grace window and was forced down with SIGKILL.
    Killed,
    /// SIGKILL was sent and the process had still not ended [`KILLED_WITHIN`] later, held in the
    /// kernel by a call that does not return. The cage may be up, so the caller neither claims a
    /// stop nor drops the session's record.
    StillRunning,
    /// Nothing was signalled and the session may well still be running: opening a handle on its
    /// process failed for a reason other than that process being absent. Carries the `errno`, so
    /// the report can name it — and so a caller knows it must neither claim a stop nor drop the
    /// session's record.
    NotSignalled(i32),
}

/// One registered sandbox. The `(pid, start_ticks)` pair identifies the live
/// process; `project` is the canonical project root (display and identity); `runtime` is the home
/// it runs in, which names the app it runs as.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Session {
    pub(crate) project: PathBuf,
    pub(crate) pid: u32,
    /// Process start time in clock ticks since boot (`/proc/<pid>/stat` field 22).
    ///
    /// Pins the pid to one incarnation, defeating pid reuse.
    pub(crate) start_ticks: u64,
    pub(crate) kind: Kind,
    pub(crate) runtime: SessionRuntime,
    /// Whether the session runs as a background daemon (`--detach`) rather than in the
    /// launching terminal. It is the bit that decides where the session's output went: a
    /// detached session's stdout/stderr is redirected to a log file, so it is the only kind
    /// `sbx session logs` can read; a foreground one writes to the terminal that started it.
    pub(crate) detached: bool,
}

impl Session {
    /// Describe the *current* process as a session for `project`. Reads this
    /// process's own start time so the record can later be matched against it.
    ///
    /// Foreground by default: the detached launch marks its own record with
    /// [`Session::detached`], so a caller that forgets cannot claim a log that does not exist.
    pub(crate) fn current(
        project: PathBuf,
        kind: Kind,
        runtime: SessionRuntime,
    ) -> io::Result<Self> {
        let pid = std::process::id();
        let start_ticks = read_start_ticks(pid)
            .ok_or_else(|| io::Error::other("cannot read this process's start time"))?;
        Ok(Self {
            project,
            pid,
            start_ticks,
            kind,
            runtime,
            detached: false,
        })
    }

    /// Mark this record as a detached (background daemon) session.
    pub(crate) fn detached(mut self) -> Self {
        self.detached = true;
        self
    }

    /// The record's stable file name: unique per process *incarnation*, so two
    /// sessions — even ones that happen to reuse a pid — never collide.
    fn file_name(&self) -> String {
        format!("{}-{}", self.pid, self.start_ticks)
    }

    /// A short label for display: the kind (`run`/`shell`) for a project session, or `app:<name>`
    /// for an app — so a listing or a stop message tells agents apart from plain shells.
    pub(crate) fn label(&self) -> String {
        match &self.runtime {
            SessionRuntime::Project => self.kind.as_str().to_string(),
            SessionRuntime::GlobalApp(name) | SessionRuntime::ProjectApp(name) => {
                format!("app:{name}")
            }
        }
    }

    /// The app this session runs as (`sbx app <name>`), or `None` for a plain project shell/run — so
    /// a listing or an action can be scoped to one app's session(s).
    pub(crate) fn app(&self) -> Option<&str> {
        match &self.runtime {
            SessionRuntime::Project => None,
            SessionRuntime::GlobalApp(name) | SessionRuntime::ProjectApp(name) => Some(name),
        }
    }

    /// Whether the process this record names still runs, as the incarnation it recorded: the test
    /// the registry lists by ([`is_alive`]), for a reader that holds a session past the listing.
    /// One that has ended answers no while its pid is still in `/proc`, a zombie nothing has
    /// reaped, and so does a process that has taken the pid since.
    pub(crate) fn is_running(&self) -> bool {
        is_alive(self)
    }

    /// Whether `id` names this session, by either of the two things a listing shows for it.
    ///
    /// `sbx session ls` leads with NAME, the cage's own `sbx-<slug>`, and carries PID further
    /// along. A verb that took only the pid refused the column its own listing put first, and
    /// answered by pointing back at that listing — so the operator read the name, was told no
    /// such session existed, and was sent to the place they had just read it from.
    ///
    /// The name is derived rather than stored: it is what [`crate::sandbox::cage_name`] makes of
    /// this session's app and project, which is the same call the listing renders. Deriving it in
    /// one place is what keeps the two from drifting into naming a session differently.
    ///
    /// A pid is unique among live processes, so matching one is a 0-or-1 affair. A cage name is
    /// not: it is derived from the app or the project's basename, so two sessions of one project —
    /// or of two projects that share a basename — answer to the same name. A caller that resolves
    /// an operator-supplied id through this must therefore weigh every match rather than take the
    /// first, which is what [`crate::resolve_session_target`] does.
    pub(crate) fn answers_to(&self, id: &str) -> bool {
        self.pid.to_string() == id || crate::sandbox::cage_name(self.app(), &self.project) == id
    }

    /// This session as one line of the list a refusal prints when several sessions answer: the pid
    /// that tells them apart, the label, and the project, written out because a directory name
    /// may carry a line break or an escape sequence.
    pub(crate) fn choice_line(&self) -> String {
        format!(
            "       {}  [{}]  {}",
            self.pid,
            self.label(),
            crate::diag::visible_path(&self.project)
        )
    }

    /// Stop this session: [`Session::ask_to_end`], then [`Ending::within`] `grace`.
    pub(crate) fn stop(&self, grace: Duration) -> StopOutcome {
        match self.ask_to_end() {
            Ok(ending) => ending.within(grace),
            Err(outcome) => outcome,
        }
    }

    /// Send SIGTERM to what runs in this session's cage, and to nothing else. The recorded process
    /// is left alone: the cage dies with it, at once, so signalled too it would leave the agent no
    /// time to end. The cage's forwarders are left alone as well, so that an agent that ends by
    /// saving over the network still can ([`crate::sandbox::members`]).
    ///
    /// The `Err` is the outcome of a stop that has nothing more to do.
    pub(crate) fn ask_to_end(&self) -> Result<Ending, StopOutcome> {
        let held = Held::open(self.pid, self.start_ticks)?;
        let pids = held.cage.iter().map(|&(pid, _)| pid).collect();
        let members = crate::sandbox::members(pids, &self.project);
        // With the start time read before the process was found to be in the cage: a pid reused
        // since names another incarnation, and is not signalled.
        let of = |pids: Vec<u32>| -> Vec<(u32, u64)> {
            let listed = held.cage.iter().filter(|(pid, _)| pids.contains(pid));
            listed.copied().collect()
        };
        let (commands, forwarders) = (of(members.commands), of(members.forwarders));
        signal_each(&commands, libc::SIGTERM);
        Ok(Ending {
            held,
            commands,
            forwarders,
            asked: Instant::now(),
        })
    }
}

/// A session whose cage was asked to end ([`Session::ask_to_end`]).
pub(crate) struct Ending {
    held: Held,
    /// What was asked. Empty when nothing of the session's ran in its cage: one still being made
    /// ready, or whose command has just ended.
    commands: Vec<(u32, u64)>,
    forwarders: Vec<(u32, u64)>,
    asked: Instant,
}

/// How often a stop looks whether what is left of a cage waits for its terminal to close
/// ([`waits_for_its_terminal`]).
const TERMINALS_LOOKED_AT: Duration = Duration::from_millis(100);

/// How long the process that supervises a cage has, once the cage was killed, to put away what the
/// session left on the host and to say what it found there.
pub(crate) const PUT_AWAY_WITHIN: Duration = Duration::from_secs(5);

/// How long that process has after a SIGTERM of its own, on which it gives a terminal back.
const GIVEN_BACK_WITHIN: Duration = Duration::from_secs(1);

impl Ending {
    /// Wait for the session to end, up to `grace` from when it was asked, then kill its cage.
    ///
    /// The cage goes first and the process that supervises it is left to end by itself, whichever
    /// way the cage ended: it puts away what the session has on the host, and tells what changed
    /// there. Only one that does not is stopped as [`stop_process`] stops any other.
    pub(crate) fn within(self, grace: Duration) -> StopOutcome {
        let left = grace.saturating_sub(self.asked.elapsed());
        if self.commands.is_empty() {
            return self.held.stop(left);
        }
        if self.ended(left) {
            // What outlived the command, in a cage that does not die with its parent.
            kill_cage(&self.held.cage);
            return StopOutcome::Terminated;
        }
        let outcome = match self.running().next() {
            Some(_) => StopOutcome::Killed,
            // The cage ended in time, and only its supervisor has still to.
            None => StopOutcome::Terminated,
        };
        kill_cage(&self.commands);
        kill_cage(&self.forwarders);
        if wait_for_exit(self.held.pidfd.as_raw_fd(), PUT_AWAY_WITHIN) {
            kill_cage(&self.held.cage);
            return outcome;
        }
        match self.held.stop(GIVEN_BACK_WITHIN) {
            StopOutcome::StillRunning => StopOutcome::StillRunning,
            _ => StopOutcome::Killed,
        }
    }

    /// What was asked to end and has not.
    fn running(&self) -> impl Iterator<Item = u32> {
        let listed = self.commands.iter();
        listed
            .filter(|&&(pid, start)| incarnation_is_live(pid, start))
            .map(|&(pid, _)| pid)
    }

    /// Whether the session ended within `left`. An interactive shell ignores SIGTERM, so one that
    /// is all that is left of what was asked is told that its terminal closes, which ends it. Not
    /// before: a shell passes that signal on to its jobs, and would cut short one that is ending.
    /// Told once, whatever it does of it.
    fn ended(&self, left: Duration) -> bool {
        let deadline = Instant::now().checked_add(left);
        let mut told = false;
        loop {
            // No representable end: nothing is taken from the window ([`wait_for_exit`]).
            let left = deadline.map_or(left, |end| end.saturating_duration_since(Instant::now()));
            if wait_for_exit(self.held.pidfd.as_raw_fd(), left.min(TERMINALS_LOOKED_AT)) {
                return true;
            }
            if left <= TERMINALS_LOOKED_AT {
                return false;
            }
            let waits =
                |pid| read_stat(pid).is_ok_and(|stat| waits_for_its_terminal(&stat) == Some(true));
            if !told && self.running().all(waits) {
                signal_each(&self.commands, libc::SIGHUP);
                told = true;
            }
        }
    }
}

/// Whether the process whose `/proc/<pid>/stat` reads `stat` ignores SIGTERM and has a terminal, as
/// an interactive shell does: fields 33, the signals ignored, and 7.
fn waits_for_its_terminal(stat: &str) -> Option<bool> {
    let fields: Vec<&str> = stat[stat.rfind(')')? + 1..].split_whitespace().collect();
    let field = |n: usize| fields.get(n - 3)?.parse::<i64>().ok();
    Some(field(33)? & (1 << (libc::SIGTERM - 1)) != 0 && field(7)? != 0)
}

/// Stop the process `pid` started at `start_ticks`, and the cage it runs: SIGTERM, then SIGKILL if
/// it has not exited within `grace`.
///
/// Signalling goes through a **pidfd**, not a bare pid, for two reasons that matter here. A
/// pidfd pins one exact process: the pid is read once after opening to confirm it is the
/// incarnation we recorded (the same `(pid, start_ticks)` guard the registry uses), and from
/// then on the kernel cannot reuse that pid behind our back, so a stop can never signal an
/// unrelated process. And a pidfd becomes *readable* when its process terminates, so the grace
/// window is a `poll` on that descriptor rather than a poll of `/proc`: the exit is reported as
/// it happens, for the pinned process alone.
///
/// The cage is torn down by killing not only the recorded process but its whole descendant subtree.
/// Killing the recorded pid alone is *not* reliable: on the allowlist path it is a supervisor whose
/// death cascades to bubblewrap through `--die-with-parent`, and bubblewrap arms that signal on the
/// cage's init only at the end of the init's setup, so a supervisor killed in the first moments of
/// a launch leaves the agent running. So the stop snapshots the subtree first and SIGKILLs any
/// survivor directly — killing bubblewrap (pid 1 of the cage's pid namespace) makes the kernel reap
/// everything left inside it. The exec path (recorded pid == bubblewrap) is covered by the same
/// sweep.
///
/// A session is stopped by [`Session::stop`], which leaves its agent the time to end. Here the
/// process recorded is signalled at once, which suits one that is not the supervisor of a session:
/// a verb of sbx's, whose cages have nobody's work in them.
pub(crate) fn stop_process(pid: u32, start_ticks: u64, grace: Duration) -> StopOutcome {
    match Held::open(pid, start_ticks) {
        Ok(held) => held.stop(grace),
        Err(outcome) => outcome,
    }
}

/// A process pinned by its pidfd, and the cages it ran when it was.
struct Held {
    pidfd: OwnedFd,
    cage: Vec<(u32, u64)>,
}

impl Held {
    /// Pin the process `pid` started at `start_ticks`, or the outcome of a stop that cannot.
    fn open(pid: u32, start_ticks: u64) -> Result<Self, StopOutcome> {
        Self::open_with(pid, start_ticks, scope_members)
    }

    /// [`Held::open`], with what lists the members of the scopes `pid` made ([`scope_members`]).
    fn open_with(
        pid: u32,
        start_ticks: u64,
        scoped: impl FnOnce(u32) -> Vec<(u32, u64)>,
    ) -> Result<Self, StopOutcome> {
        // Only `ESRCH` says the process is gone. Every other refusal means this stop could not get
        // a handle on a process that may still be running, and reporting "already gone" there
        // would be both a false statement and a lost session: the caller drops the record of a
        // session it is told is gone, so a live cage would stop being listable — or nameable to a
        // second attempt. This is the rule [`pid_is_live`] already states for `kill(2)` (an unexpected
        // errno is inconclusive, never "dead"), applied to the one liveness answer in this module
        // that read every failure as absence.
        let pidfd = match open_pidfd(pid) {
            // SAFETY: a descriptor just opened, which nothing else owns.
            Ok(fd) => unsafe { OwnedFd::from_raw_fd(fd) },
            Err(libc::ESRCH) => return Err(StopOutcome::AlreadyGone),
            Err(errno) => return Err(StopOutcome::NotSignalled(errno)),
        };
        // Confirm the pinned process is the one we recorded: the pid could have been reused
        // between listing and the open. Once confirmed, the held fd keeps it pinned.
        //
        // A start time that cannot be read counts as gone here, and only here: the pidfd is proof
        // the process existed a moment ago, so `/proc/<pid>/stat` being absent now means it exited
        // and was reaped — not that this stop failed to look. The residual is an entry that exists
        // but cannot be opened (descriptors exhausted between the two calls); it stays folded into
        // "gone" because the open a line above just succeeded, and telling it apart would need an
        // outcome of its own for a window one syscall wide.
        if read_start_ticks(pid) != Some(start_ticks) {
            return Err(StopOutcome::AlreadyGone);
        }
        // Snapshot the cage members now, while the recorded process is still pinned. Two sources,
        // unioned: the ppid subtree of the recorded process, and — the reliable one — the members of
        // the cage's transient systemd scope, read from its cgroup. The subtree alone is racy: the
        // resource-limit scope can reparent the cage out of the launcher's subtree (onto the systemd
        // user manager), so `descendants` may miss it and leave the agent running after the launcher
        // is signalled. The scope's cgroup lists exactly the cage's processes regardless of parentage.
        let cage = union_cage_members(descendants(pid), scoped(pid));
        Ok(Self { pidfd, cage })
    }

    /// SIGTERM to all of it, then SIGKILL past `grace` ([`stop_pinned`]).
    fn stop(&self, grace: Duration) -> StopOutcome {
        stop_pinned(self.pidfd.as_raw_fd(), &self.cage, grace, wait_for_exit)
    }
}

/// The one live session `id` names, or `Err` with the ones it could have meant.
///
/// Every session is weighed rather than the first match taken, because [`Session::answers_to`]
/// matches a derived cage name as well as a pid, and a cage name is not unique among live
/// sessions. An empty `Err` means nothing answered to `id`.
///
/// The verbs that take an id from the operator resolve through this, so that `attach`, `stop`,
/// `logs` and the `proc` family agree on which session a given string names — and, more to the
/// point, agree on refusing rather than guessing when it names several.
pub(crate) fn answering<'a>(
    sessions: &'a [Session],
    id: &str,
) -> Result<&'a Session, Vec<&'a Session>> {
    let mut matched = sessions.iter().filter(|s| s.answers_to(id));
    match (matched.next(), matched.next()) {
        (Some(one), None) => Ok(one),
        (None, _) => Err(Vec::new()),
        (Some(first), Some(second)) => Err(std::iter::once(first)
            .chain(std::iter::once(second))
            .chain(matched)
            .collect()),
    }
}

/// Print the guidance for an id several live sessions answer to: how many, and the pid of each,
/// which is the one thing that tells them apart.
///
/// `verb` is the command as the operator typed it, so the line reads back as their own invocation.
pub(crate) fn report_ambiguous_id(verb: &str, id: &str, many: &[&Session]) {
    errln!(
        "sbx: {verb}: {} live sessions answer to '{id}' — name one by its PID:",
        many.len()
    );
    for s in many {
        errln!("{}", s.choice_line());
    }
}

/// Merge the two cage-member sources — the launcher's ppid subtree and the scope cgroup — into one
/// list, dropping a member that appears in both. The scope members are the load-bearing half: when
/// the resource-limit scope has reparented the cage off the launcher, the ppid subtree is empty or
/// partial and only the scope cgroup still names the cage, so a teardown that dropped them would
/// leave the agent running.
///
/// A member is the **pair**, not the pid. The two sources are read a moment apart, so the same
/// number can name two different processes across them — the kernel recycled it between the walk
/// and the cgroup read — and deduplicating on the number alone kept whichever was seen first and
/// dropped the other. What the sweep does with the pair is ask `signal_if_match` whether the
/// process still is that incarnation, so carrying both costs one refused signal and carrying one
/// can cost a live cage member its `SIGKILL`.
fn union_cage_members(mut subtree: Vec<(u32, u64)>, scope: Vec<(u32, u64)>) -> Vec<(u32, u64)> {
    for member in scope {
        if !subtree.contains(&member) {
            subtree.push(member);
        }
    }
    subtree
}

/// The members of every transient resource-limit scope this launcher stood up, as
/// `(pid, start_ticks)`.
///
/// The launch wraps each cage in a systemd user scope whose unit name ends on the launcher's pid —
/// `sbx-<slug>-<n>-<pid>.scope`, the same pid the session record pins — and each scope's subtree
/// holds exactly that cage's processes. Reading them gives a teardown a reliable member set even
/// when the ppid subtree does not (a scope can reparent a cage off the launcher). Empty when no
/// scope was created (the best-effort degraded launch on a host without a usable systemd user
/// manager), in which case the ppid subtree is the only source and covers that case.
///
/// **Every** such scope, not one of them. A launch owns more than one cage: the session's, and one
/// apiece for the helpers it stands up (a declared operation, a pool install, a userland build, a
/// resolve command, a plugin), and a plugin's lives as long as the session does. They are told
/// apart only by their slug, so singling one out would mean reading some arbitrary cage's
/// processes and calling them the session's. They are also all this launcher's own, and this
/// launcher is the process being stopped, so taking them together is what the teardown means.
fn scope_members(pid: u32) -> Vec<(u32, u64)> {
    scope_cgroup_procs(pid)
        .iter()
        .flat_map(|procs| procs.split_whitespace())
        .filter_map(|s| s.parse::<u32>().ok())
        .filter_map(|p| read_start_ticks(p).map(|start| (p, start)))
        .collect()
}

/// Whether a cgroup directory name is one of `pid`'s cage scopes — `sbx-<slug>-<n>-<pid>.scope`.
/// The trailing `-<pid>` segment is dash-delimited, so a longer pid ending in the same digits (or a
/// counter ending in them) cannot match by accident; the name is parsed by the module that builds
/// it, so this property and the sweep's both rest on one reading of the format.
///
/// One launcher owns several, and the question is deliberately about the launcher rather than about
/// which of its cages a name belongs to: see [`scope_members`] for why the teardown wants them all.
fn is_cage_scope(name: &str, pid: u32) -> bool {
    crate::sandbox::cgroup::scope_launcher_pid(name) == Some(pid)
}

/// The processes of every cage scope this launcher owns, each scope read through its whole subtree
/// ([`crate::sandbox::cgroup::subtree_procs`]) so a cage that moved into a cgroup below its scope's
/// is still a member. Empty when it created none (a launch degraded to no scope), and a scope whose
/// cgroup cannot be read is left out rather than aborting the rest — a partial member set still
/// tears down what it names.
fn scope_cgroup_procs(pid: u32) -> Vec<String> {
    scope_cgroup_procs_among(crate::sandbox::cgroup::cage_scope_dirs(), pid)
}

/// [`scope_cgroup_procs`] over an explicit list of scope directories, so the member read is
/// exercised against a written tree rather than only against the host's cgroupfs.
fn scope_cgroup_procs_among(dirs: Vec<std::path::PathBuf>, pid: u32) -> Vec<String> {
    dirs.into_iter()
        .filter(|d| {
            d.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| is_cage_scope(n, pid))
        })
        .filter_map(|d| crate::sandbox::cgroup::subtree_procs(&d).map(|(procs, _)| procs))
        .collect()
}

/// Open a pidfd for `pid`, or the `errno` the kernel refused with.
///
/// Shared with the resolver runner, which arms a deadline on a plugin process the same way a stop
/// pins a session's: these three calls are the one place the syscalls are spelled, so a second
/// caller cannot end up pinning a process by a rule of its own.
///
/// The errno is carried out instead of being folded into "gone", because only `ESRCH` means the
/// process has exited. `pidfd_open` also refuses a pid no process can hold (`EINVAL`), reports the
/// syscall as unavailable (`ENOSYS`, on a kernel older than 5.3 or under a filter that hides it),
/// and fails when *this* process is out of descriptors or memory (`EMFILE`, `ENFILE`, `ENOMEM`) —
/// none of which say anything about whether the target is alive.
pub(crate) fn open_pidfd(pid: u32) -> Result<libc::c_int, i32> {
    // SAFETY: `pidfd_open` only reads `pid`; it returns a new fd, or -1 with `errno` set.
    let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid as libc::pid_t, 0) };
    if fd >= 0 {
        return Ok(fd as libc::c_int);
    }
    // `last_os_error` reads the `errno` the failed syscall just set and always carries one; the
    // fallback exists only to keep the signature total.
    Err(io::Error::last_os_error()
        .raw_os_error()
        .unwrap_or(libc::EIO))
}

pub(crate) fn close_fd(fd: libc::c_int) {
    // SAFETY: closing a fd we opened.
    unsafe { libc::close(fd) };
}

/// Send `signal` to the process a pidfd pins. Returns whether the kernel accepted it (a failure
/// means the process has already exited).
///
/// Unlike the *open*, this failure is not read errno by errno, deliberately: the fd already pins
/// one live-or-zombie process, so the refusals [`open_pidfd`] must tell apart — no such syscall,
/// a pid no process can hold, no descriptor left — cannot arise once it has succeeded, and what
/// remains is the target being reaped between the open and the signal. A caller that ever holds a
/// pidfd it did not open itself, or signals across a user boundary (`EPERM`), leaves that ground
/// and would have to discriminate here too.
pub(crate) fn send_signal(pidfd: libc::c_int, signal: libc::c_int) -> bool {
    // SAFETY: `pidfd_send_signal` with a null `siginfo` sends `signal` as if by `kill`.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_pidfd_send_signal,
            pidfd,
            signal,
            std::ptr::null::<libc::siginfo_t>(),
            0,
        )
    };
    rc == 0
}

/// Wait up to `timeout` for the pinned process to terminate. A pidfd is readable once its process
/// exits, so a positive poll means it is gone; returns `true` in that case.
///
/// `EINTR` resumes against the original deadline rather than being reported as "still running".
/// `poll` is interrupted by any signal the waiting process handles — a `SIGWINCH` from a resized
/// terminal is enough — and the caller ([`stop_pinned`]) reads a `false` as the grace having run
/// out, so a single stray signal would cut the shutdown window short and `SIGKILL` an agent that
/// was still cleaning up. Every other failure still returns `false`: the descriptor is ours and
/// the process is pinned, so nothing else is recoverable by waiting longer.
pub(crate) fn wait_for_exit(pidfd: libc::c_int, timeout: Duration) -> bool {
    let mut pfd = libc::pollfd {
        fd: pidfd,
        events: libc::POLLIN,
        revents: 0,
    };
    // `Instant::now() + timeout` panics when the sum is not representable, and this function is
    // reached from a duration a user writes (`sbx session stop --delay`). That door refuses a value
    // above `config::DURATION_MAX_SECS`, so `None` is not reachable through it; it stays answered
    // here because a panic in a teardown path would leave the cage the stop exists to collect.
    // With no representable end, the window is never narrowed: each `poll` waits the whole of it.
    let deadline = std::time::Instant::now().checked_add(timeout);
    let mut remaining = timeout;
    loop {
        // Rounded up: `poll` counts whole milliseconds, and a remainder under one rounded down to
        // zero returns at once with the process still running, which reads as the window over.
        let ms = remaining
            .as_nanos()
            .div_ceil(1_000_000)
            .min(i32::MAX as u128) as libc::c_int;
        // SAFETY: polling one fd we own.
        let rc = unsafe { libc::poll(&mut pfd, 1, ms) };
        if rc > 0 {
            return true;
        }
        if rc == 0 || io::Error::last_os_error().raw_os_error() != Some(libc::EINTR) {
            return false;
        }
        // Interrupted: what is left of the original window, or nothing if it elapsed meanwhile.
        if let Some(deadline) = deadline {
            remaining = deadline.saturating_duration_since(std::time::Instant::now());
            if remaining.is_zero() {
                return false;
            }
        }
    }
}

/// How long a process sent SIGKILL has to end before the stop says it has not. The signal cannot be
/// caught, so only a call the kernel does not return from holds a process that long.
pub(crate) const KILLED_WITHIN: Duration = Duration::from_secs(5);

/// SIGTERM the pinned process and the cage subtree, then SIGKILL whatever outlives `grace`. A
/// `grace` of zero escalates immediately (SIGTERM, then SIGKILL with no wait). The cage members are
/// always SIGKILLed at the end — even when the recorded process exited cleanly — so a stop is
/// deterministic regardless of how the agent, bubblewrap, or the resource-limit scope behaved.
///
/// `ends_within` is [`wait_for_exit`], for a test to stand in for a process SIGKILL does not end,
/// which none can start.
fn stop_pinned(
    pidfd: libc::c_int,
    cage: &[(u32, u64)],
    grace: Duration,
    ends_within: impl Fn(libc::c_int, Duration) -> bool,
) -> StopOutcome {
    if !send_signal(pidfd, libc::SIGTERM) {
        // The recorded process exited between the open and now; still sweep any cage leftovers.
        kill_cage(cage);
        return StopOutcome::AlreadyGone;
    }
    // The cage's own processes too, and not just the recorded parent, instead of relying on a
    // parent-death signal that may not arrive.
    signal_each(cage, libc::SIGTERM);
    let exited = ends_within(pidfd, grace);
    if !exited {
        // A SIGKILL on an already-exited process is harmless, so a late voluntary exit only
        // confirms it is gone.
        let _ = send_signal(pidfd, libc::SIGKILL);
    }
    // Force down any surviving cage member, so the agent never outlives the stop.
    kill_cage(cage);
    if exited {
        StopOutcome::Terminated
    } else if ends_within(pidfd, KILLED_WITHIN) {
        StopOutcome::Killed
    } else {
        StopOutcome::StillRunning
    }
}

/// SIGKILL every still-present member of a subtree [`descendants`] listed (reuse-guarded by start
/// time). For a cage's subtree this tears the namespace down: killing bubblewrap (pid 1 of the
/// cage's pid namespace) makes the kernel reap everything left inside it.
pub(crate) fn kill_cage(cage: &[(u32, u64)]) {
    signal_each(cage, libc::SIGKILL);
}

/// Send `signal` to every one of `processes` that is still the incarnation listed
/// ([`signal_if_match`]).
fn signal_each(processes: &[(u32, u64)], signal: libc::c_int) {
    for &(pid, start) in processes {
        signal_if_match(pid, start, signal);
    }
}

/// Send `signal` to `pid` only if it is still the incarnation `start_ticks` recorded — the same
/// reuse guard the registry applies, so a cage member whose pid the kernel has since recycled is
/// never signalled by mistake.
///
/// The pidfd is opened **first**, and that ordering is the guard rather than an optimisation. A
/// bare `kill` behind a start-time check leaves a window: between reading `/proc/<pid>/stat` and the
/// call, the process can exit and the kernel hand its number to something else, which is then
/// signalled in its place. Holding a pidfd keeps the number reserved for as long as it is open, so
/// the start time read after it describes the process the signal will reach — the same pinning the
/// recorded process already had, extended to the cage members it was not covering.
///
/// A pidfd that cannot be opened means nothing is signalled: without it the identity cannot be held
/// still, and this is a sweep of things that are already meant to be dying, not a step a launch
/// depends on.
pub(crate) fn signal_if_match(pid: u32, start_ticks: u64, signal: libc::c_int) {
    let Ok(pidfd) = open_pidfd(pid) else {
        return;
    };
    if read_start_ticks(pid) == Some(start_ticks) {
        let _ = send_signal(pidfd, signal);
    }
    close_fd(pidfd);
}

/// The transitive descendants of `root` (excluding `root` itself), each paired with its start time,
/// as a snapshot of `/proc` at this instant. Built from one pass over `/proc`: a `parent -> children`
/// map, then a walk down from `root`. The start times let a later kill skip a pid the kernel has
/// since reused.
pub(crate) fn descendants(root: u32) -> Vec<(u32, u64)> {
    let mut children: HashMap<u32, Vec<u32>> = HashMap::new();
    let mut start_of: HashMap<u32, u64> = HashMap::new();
    if let Ok(entries) = std::fs::read_dir("/proc") {
        for entry in entries.flatten() {
            let Some(pid) = entry
                .file_name()
                .to_str()
                .and_then(|s| s.parse::<u32>().ok())
            else {
                continue;
            };
            let Ok(stat) = read_stat(pid) else {
                continue;
            };
            let (Some(ppid), Some(start)) = (parse_ppid(&stat), parse_start_ticks(&stat)) else {
                continue;
            };
            children.entry(ppid).or_default().push(pid);
            start_of.insert(pid, start);
        }
    }
    walk_descendants(&children, &start_of, root)
}

/// The graph half of [`descendants`]: walk `root`'s subtree of a `parent -> children` map, pairing
/// each pid with its start time. Split out because the `/proc` half cannot be exercised in a test —
/// a cycle in the parent graph is not something a test can arrange on a live kernel — and the walk
/// is where the termination guarantee lives.
fn walk_descendants(
    children: &HashMap<u32, Vec<u32>>,
    start_of: &HashMap<u32, u64>,
    root: u32,
) -> Vec<(u32, u64)> {
    let mut out = Vec::new();
    // The visited set both sibling walkers carry (`observe::descendants_of` and
    // `sandbox::observe_feed::descendant_pids`), for the reason they state: `/proc` is read pid by
    // pid without a consistent snapshot, so a process that exits and whose pid is reused mid-walk
    // can produce a parent edge pointing back into the part already walked. Following that edge
    // walks the same subtree again, and a full cycle never terminates — in `sbx session stop`, a
    // hang with signals still to deliver. The root is seeded so a back-edge onto it is refused too.
    let mut seen = std::collections::BTreeSet::new();
    seen.insert(root);
    let mut stack = vec![root];
    while let Some(parent) = stack.pop() {
        let Some(kids) = children.get(&parent) else {
            continue;
        };
        for &kid in kids {
            if let Some(&start) = start_of.get(&kid)
                && seen.insert(kid)
            {
                out.push((kid, start));
                stack.push(kid);
            }
        }
    }
    out
}

/// Extract field 4 (parent pid) from the contents of `/proc/<pid>/stat`. Like
/// [`parse_start_ticks`], it reads the clean tail after the final `)`: there field 3 (state) is the
/// first token and field 4 (ppid) the second.
fn parse_ppid(stat: &str) -> Option<u32> {
    let after = &stat[stat.rfind(')')? + 1..];
    after.split_whitespace().nth(1)?.parse().ok()
}

/// The session registry rooted at `<data>/sessions`. Holds no I/O itself; each
/// method touches the filesystem on demand.
pub(crate) struct Registry {
    dir: PathBuf,
}

impl Registry {
    /// The registry under sbx's data directory.
    pub(crate) fn at(data_dir: &Path) -> Self {
        Self {
            dir: data_dir.join("sessions"),
        }
    }

    /// Write `session`'s record atomically and return its path. The directory is
    /// created owner-only if absent (and tightened if it existed looser). The
    /// write is a temp-file-then-rename so a concurrent [`list`](Self::list)
    /// never observes a half-written record.
    pub(crate) fn register(&self, session: &Session) -> io::Result<PathBuf> {
        use std::fs::{DirBuilder, Permissions};
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};

        DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&self.dir)?;
        std::fs::set_permissions(&self.dir, Permissions::from_mode(0o700))?;

        let name = session.file_name();
        let final_path = self.dir.join(&name);
        // Staged and renamed by [`crate::sandbox::atomicfile`], whose temp is a dotfile — `list`
        // skips dotfiles, so an in-flight registration is never parsed or pruned by a concurrent
        // lister — and carries the pid and a per-call counter. A temp named for the record alone
        // would be shared by any two writers of that record: the second would truncate the inode
        // the first is still filling, and the rename would then publish one writer's head over the
        // other's tail.
        crate::sandbox::atomicfile::write_atomic(&final_path, serialize(session).as_bytes())?;
        Ok(final_path)
    }

    /// The live sessions, sorted for stable display — the live half of
    /// [`housekeep`](Self::housekeep), which also prunes the dead records as a side effect.
    pub(crate) fn list(&self) -> io::Result<Vec<Session>> {
        self.housekeep().map(|(live, _)| live)
    }

    /// The same answer, without touching the directory: for a caller that is *asking*, not tidying.
    ///
    /// The two are separated because most callers only ever wanted the question. `sbx net pending`
    /// cross-references a pid against the registry; `sbx session logs --follow` asks whether the
    /// session it is following is still there, four times a second for the whole of an agent's run.
    /// Going through [`list`](Self::list) made each of those a full reclamation pass — a readdir, a
    /// parse, a `kill` and a `/proc` read per record, and an unlink for every record that had died —
    /// which is not what the caller asked for and not what `FOLLOW_POLL` was costed against. It also
    /// quietly took the work `sbx gc` reports, so the count gc prints was whatever a concurrent
    /// reader had left it.
    ///
    /// Reclaiming stays with the verbs that mean it: `sbx session ls`, `sbx session stop`, `sbx gc`.
    pub(crate) fn live(&self) -> io::Result<Vec<Session>> {
        self.scan(false).map(|(live, _)| live)
    }

    /// The ids of the projects a live session holds, read as [`live`](Self::live) reads them: each
    /// recorded canonical path hashed as [`crate::sandbox::project_id`] hashes a launch's, so an
    /// id names the project's runtime tree.
    pub(crate) fn live_project_ids(&self) -> io::Result<std::collections::BTreeSet<String>> {
        Ok(self
            .live()?
            .iter()
            .map(|s| crate::sandbox::project_id(&s.project))
            .collect())
    }

    /// Re-validate every record against its running process: return the live sessions (sorted for
    /// stable display) and the count of dead or unparseable records reaped. Pruning happens only
    /// here, so the directory is bounded by how often this runs: an interactive `sbx run` self-cleans on exit via
    /// [`RecordGuard`], an `sbx run` record (no post-exec hook) lingers until the next `sbx session ls` or
    /// `sbx gc` reaps it. `sbx gc` calls this directly to report the prune; `sbx session ls` and the gc
    /// reaper take the live half through [`list`](Self::list).
    pub(crate) fn housekeep(&self) -> io::Result<(Vec<Session>, usize)> {
        self.scan(true)
    }

    /// One walk over the records, with `prune` deciding whether a dead or unparseable one is
    /// removed or merely left out of the answer. Written once so the two readings can never
    /// disagree on what "live" means — which is the whole reason a caller that only asks is allowed
    /// to skip the tidying.
    fn scan(&self, prune: bool) -> io::Result<(Vec<Session>, usize)> {
        self.scan_read_by(prune, |dir| std::fs::read_dir(dir), record_bytes)
    }

    /// [`scan`](Self::scan), with `read_dir` listing the records and `read` reading one: where a
    /// test cuts the listing short, or fails a read, which no filesystem a test can set up does for
    /// every user it may run as.
    fn scan_read_by<I>(
        &self,
        prune: bool,
        read_dir: impl Fn(&Path) -> io::Result<I>,
        read: impl Fn(&Path) -> io::Result<Option<Vec<u8>>>,
    ) -> io::Result<(Vec<Session>, usize)>
    where
        I: Iterator<Item = io::Result<std::fs::DirEntry>>,
    {
        // No sessions directory yet means no sessions — not an error.
        let Some(entries) = crate::sandbox::gc::listed(&read_dir, self.dir.clone())? else {
            return Ok((Vec::new(), 0));
        };
        // Listed whole before a record is read or removed. A listing that fails part of the way
        // through gives nothing after the failure, so the records it did give are not all of them,
        // and a caller's live-session guard (`sbx gc` skips a project with a running session) would
        // read the missing ones as sessions that ended. Every such caller refuses on the error.
        let entries: Vec<_> = entries.collect::<io::Result<_>>()?;

        let mut live = Vec::new();
        let mut pruned = 0;
        for entry in entries {
            let path = entry.path();
            // Skip dotfiles (in-flight temp records).
            let is_dotfile = path
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with('.'));
            if is_dotfile {
                continue;
            }
            let record = match read(&path).and_then(|bytes| {
                bytes
                    .map(|bytes| {
                        parse_record(&bytes)
                            .ok_or_else(|| io::Error::other("not a session record of this sbx"))
                    })
                    .transpose()
            }) {
                Ok(None) => continue,
                Ok(Some(session)) => Some(session),
                // Its session ended since the listing, and took the record with it.
                Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                // What it records is unknown, which is not nothing: a session that runs would go
                // missing from what a guard in front of a deletion reads, and from the registry for
                // good. One that ended is reclaimed, or its record would fail every walk to come.
                Err(e) if names_a_live_session(&path) => {
                    return Err(crate::sandbox::gc::unreadable(&path, e));
                }
                Err(_) => None,
            };
            match record {
                Some(session) if is_alive(&session) => live.push(session),
                // Dead or corrupt: reclaim it, if reclaiming is what this walk is for.
                _ => {
                    if prune && std::fs::remove_file(&path).is_ok() {
                        pruned += 1;
                    }
                }
            }
        }

        live.sort_by(|a, b| a.project.cmp(&b.project).then(a.pid.cmp(&b.pid)));
        Ok((live, pruned))
    }

    /// Remove a specific session's record (best-effort), so a session just stopped leaves no record
    /// behind. Only the record: a detached session's log survives the stop by design, which is what
    /// `sbx session logs` reads afterwards.
    ///
    /// What it buys is the file, not the listing: [`scan`](Self::scan) filters every record it
    /// reads through liveness, so a stopped session is absent from `sbx session ls` whether or not
    /// this ran, and an unremoved record only waits for the next walk that reclaims
    /// ([`housekeep`](Self::housekeep)). A missing record is fine; liveness pruning remains the
    /// real cleanup.
    pub(crate) fn reap(&self, session: &Session) {
        let _ = std::fs::remove_file(self.dir.join(session.file_name()));
    }
}

/// Removes a session record when dropped — the eager, best-effort cleanup for a
/// supervised session (an interactive `sbx run`). It covers normal/error/panic exits; a
/// `SIGKILL` skips it, which is exactly why [`Registry::list`] does not rely on
/// it and prunes by liveness instead.
pub(crate) struct RecordGuard {
    path: PathBuf,
}

impl RecordGuard {
    pub(crate) fn new(path: PathBuf) -> Self {
        Self { path }
    }
}

impl Drop for RecordGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

/// Serialise a record as newline-separated `key=value` lines. The project path is
/// hex-encoded from its raw bytes, so a non-UTF-8 or newline-bearing path round
/// trips exactly; the other fields are ASCII.
fn serialize(s: &Session) -> String {
    format!(
        "kind={}\npid={}\nstart={}\nruntime={}\ndetached={}\nproject={}\n",
        s.kind.as_str(),
        s.pid,
        s.start_ticks,
        s.runtime.serialize(),
        u8::from(s.detached),
        to_hex(s.project.as_os_str().as_bytes()),
    )
}

/// The bytes of the record at `path`, or `None` for what is there and is not a plain file. A path
/// whose type cannot be told is an error: it may well be a record.
fn record_bytes(path: &Path) -> io::Result<Option<Vec<u8>>> {
    if !std::fs::metadata(path)?.is_file() {
        return Ok(None);
    }
    std::fs::read(path).map(Some)
}

/// Whether the name of the record at `path` ([`Session::file_name`]) is that of a session still
/// running, for a record that cannot be read, or parsed, to say so.
fn names_a_live_session(path: &Path) -> bool {
    let name = path.file_name().and_then(|n| n.to_str());
    let Some((pid, ticks)) = name.and_then(|n| n.split_once('-')) else {
        return false;
    };
    match (pid.parse(), ticks.parse()) {
        (Ok(pid), Ok(ticks)) => incarnation_is_live(pid, ticks),
        _ => false,
    }
}

/// Parse a record's bytes back into a [`Session`], or `None` if any field is missing
/// or malformed. Such a record is never trusted, and is prunable once the session its name gives has
/// ended ([`names_a_live_session`]).
fn parse_record(bytes: &[u8]) -> Option<Session> {
    let content = std::str::from_utf8(bytes).ok()?;
    let (mut kind, mut pid, mut start, mut project) = (None, None, None, None);
    // Absent in records written before the field; defaults to the project home (back-compat).
    let mut runtime = SessionRuntime::Project;
    // Likewise absent in older records, and likewise fail-safe: an unmarked record reads as a
    // foreground session, so a listing never promises a log file that was never written.
    let mut detached = false;
    for line in content.lines() {
        if line.is_empty() {
            continue;
        }
        let (key, value) = line.split_once('=')?;
        match key {
            "kind" => kind = Kind::from_str(value),
            "pid" => pid = value.parse::<u32>().ok(),
            "start" => start = value.parse::<u64>().ok(),
            "runtime" => runtime = SessionRuntime::parse(value),
            "detached" => detached = value == "1",
            "project" => project = from_hex(value).map(|b| PathBuf::from(OsString::from_vec(b))),
            _ => {}
        }
    }
    Some(Session {
        project: project?,
        pid: pid?,
        start_ticks: start?,
        kind: kind?,
        runtime,
        detached,
    })
}

/// Whether `session`'s process is still the same one we registered.
///
/// [`pid_is_live`] is only a cheap pre-filter: a live pid means *a* process holds it, which is not
/// enough, so the decisive test is always the start-time match — only the original incarnation
/// has it.
///
/// The start time alone cannot see a process that has *finished*: a zombie's
/// `/proc/<pid>/stat` still carries the original one, so the match holds for a
/// session that ended. [`pid_is_live`] is what excludes it, and why it reads the state rather than
/// only signalling. That state does not always clear itself: a detached session's daemon is
/// orphaned to init by design, so where init does not reap, nothing clears it.
fn is_alive(session: &Session) -> bool {
    incarnation_is_live(session.pid, session.start_ticks)
}

/// Whether `pid` still names the process that started at `start_ticks`: [`pid_is_live`], paired
/// with the start-time match it asks of a caller that recorded one. What [`is_alive`] asks of a
/// session, for a caller that holds the pair without a session record around it.
///
/// What is asked of this is whether something the process owns may go, so a start time that cannot
/// be read keeps the process live ([`may_have_started_at`]). [`read_start_ticks`] answers `None`
/// there, as it does for a process that is gone, which is right for a caller about to signal one.
pub(crate) fn incarnation_is_live(pid: u32, start_ticks: u64) -> bool {
    pid_is_live(pid) && may_have_started_at(read_stat(pid), start_ticks)
}

/// Whether the process whose `/proc/<pid>/stat` read as `stat` may have started at `start_ticks`:
/// not when it says another time, nor when there is no such process, which is `ENOENT` on the open
/// and `ESRCH` on the read of one that ended in between. Any other failure, out of descriptors
/// above all, is about the reader.
fn may_have_started_at(stat: io::Result<String>, start_ticks: u64) -> bool {
    match stat {
        Ok(stat) => parse_start_ticks(&stat).is_none_or(|started| started == start_ticks),
        Err(e) => !matches!(e.raw_os_error(), Some(libc::ENOENT | libc::ESRCH)),
    }
}

/// Whether `pid` names a process that is still **running** — the cheap pre-filter half of
/// [`is_alive`], exposed for the callers that have only a pid to go on.
///
/// `ESRCH` means the pid is gone and `EPERM` means it now belongs to another user (so the
/// original is gone either way); both read as dead. An unexpected errno is inconclusive and reads
/// as live, which is the conservative direction for a caller that deletes what reads as dead.
///
/// `kill(2)` alone does not answer this, and that is the second half. A **zombie** holds its pid
/// and its `/proc` entry until somebody reaps it, so signal `0` answers for a process that has
/// already exited. Who reaps it decides how long that lasts: a process this one forked is reaped
/// by the `wait` that follows, but a process orphaned to init is reaped only if init reaps, and a
/// container's pid 1 frequently does not. A detached session's daemon is orphaned by design (the
/// detach path says why its parent must not wait on it), so on such a host
/// the zombie is permanent and everything keyed on this — the session listing, the record prune,
/// the scope reclaim, the runtime sweeps — would hold a finished session open forever. The state
/// is therefore read, and a positively-read `Z` reads as dead. A state that cannot be read at all
/// stays live, which keeps the conservative direction above.
///
/// This still answers *"is a process running under this pid"*, not *"is it the same process"* — a
/// reused pid reads as live. A caller that recorded a start time must pair this with that match
/// ([`is_alive`] does); one keyed by a bare pid cannot, and merely keeps a stale entry a while
/// longer.
///
/// The cost is one small `/proc` read for a pid that passed the signal check, which is what
/// [`read_start_ticks`] already spends beside it on the `is_alive` path.
pub(crate) fn pid_is_live(pid: u32) -> bool {
    // SAFETY: `kill` takes two integers and no pointer, and signal `0` performs only the existence
    // and permission check — nothing is delivered, whatever process `pid` currently names.
    let rc = unsafe { libc::kill(pid as libc::pid_t, 0) };
    if rc != 0
        && let Some(libc::ESRCH) | Some(libc::EPERM) = io::Error::last_os_error().raw_os_error()
    {
        return false;
    }
    read_state(pid) != Some('Z')
}

/// The start time (clock ticks since boot) of `pid`, or `None` if it is gone or cannot be read.
pub(crate) fn read_start_ticks(pid: u32) -> Option<u64> {
    parse_start_ticks(&read_stat(pid).ok()?)
}

/// What `/proc/<pid>/stat` holds.
fn read_stat(pid: u32) -> io::Result<String> {
    proc_text(format!("/proc/{pid}/stat"))
}

/// What the file at `path` holds, for one that `/proc` writes a process's name into: its `stat`, its
/// `status` and its `comm`.
///
/// The name is bytes the process chose, or the first 15 of its program's, cut wherever they fall, so
/// it need not be UTF-8. What is not is replaced, which changes no byte outside the name, all of
/// them ASCII. Read as UTF-8 or nothing, a process could leave every view of the cage, and what a
/// stop signals, by its name alone.
pub(crate) fn proc_text(path: impl AsRef<Path>) -> io::Result<String> {
    std::fs::read(path).map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
}

/// This process's own start-time ticks, pairing with its pid to identify this incarnation across
/// pid reuse. `None` if `/proc/self/stat` is unreadable. Used to name per-session files uniquely so
/// a later process that happens to reuse the pid cannot clobber a prior session's persisted file.
pub(crate) fn current_start_ticks() -> Option<u64> {
    read_start_ticks(std::process::id())
}

/// Extract field 22 (start time) from the contents of `/proc/<pid>/stat`.
///
/// Field 2 (`comm`) is wrapped in parentheses and may itself contain spaces and
/// parentheses, so splitting the whole line on whitespace is wrong. Everything
/// after the *final* `)` is clean, space-separated fields starting at field 3, so
/// start time (field 22) is the 20th token there.
fn parse_start_ticks(stat: &str) -> Option<u64> {
    let after = &stat[stat.rfind(')')? + 1..];
    after.split_whitespace().nth(19)?.parse().ok()
}

/// The process state `/proc/<pid>/stat` reports: `R`/`S`/`D` for one that is still a process, `Z`
/// for a corpse nobody has reaped, `None` once the entry is gone.
///
/// Read by [`pid_is_live`] to tell a finished process from a running one, which `kill(2)` cannot.
pub(crate) fn read_state(pid: u32) -> Option<char> {
    parse_state(&read_stat(pid).ok()?)
}

/// Extract field 3 (state) from the contents of `/proc/<pid>/stat`, by the same rule
/// [`parse_start_ticks`] follows: the fields after the *final* `)` start at field 3, so the state
/// is the first of them.
fn parse_state(stat: &str) -> Option<char> {
    let after = &stat[stat.rfind(')')? + 1..];
    after.split_whitespace().next()?.chars().next()
}

/// Lower-case hex encoding of raw bytes.
fn to_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0f) as usize] as char);
    }
    s
}

/// Decode lower-case hex back to bytes, or `None` on any non-hex input.
fn from_hex(s: &str) -> Option<Vec<u8>> {
    let bytes = s.as_bytes();
    if !bytes.len().is_multiple_of(2) {
        return None;
    }
    fn nibble(c: u8) -> Option<u8> {
        match c {
            b'0'..=b'9' => Some(c - b'0'),
            b'a'..=b'f' => Some(c - b'a' + 10),
            _ => None,
        }
    }
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.as_chunks::<2>().0 {
        out.push((nibble(pair[0])? << 4) | nibble(pair[1])?);
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::{Spawned, TmpDir};

    #[test]
    fn union_cage_members_keeps_scope_members_when_the_ppid_subtree_misses_them() {
        // The resource-limit scope reparented the cage off the launcher, so the ppid subtree is
        // empty: the scope cgroup's members are the only ones that reach the teardown sweep.
        assert_eq!(
            union_cage_members(vec![], vec![(10, 1), (11, 2)]),
            vec![(10, 1), (11, 2)]
        );
        // Both sources name the same process: no duplicate (a double SIGKILL is harmless, but the
        // dedup keeps the sweep list honest).
        assert_eq!(
            union_cage_members(vec![(10, 1)], vec![(10, 1)]),
            vec![(10, 1)]
        );
        // Disjoint sources are combined.
        assert_eq!(
            union_cage_members(vec![(10, 1)], vec![(11, 2)]),
            vec![(10, 1), (11, 2)]
        );
        // No scope (degraded launch, no systemd): the ppid subtree is used unchanged.
        assert_eq!(union_cage_members(vec![(10, 1)], vec![]), vec![(10, 1)]);
        // One number, two incarnations: the kernel recycled the pid between the two reads. Both are
        // carried, because the sweep asks each pair whether the process still is that incarnation —
        // keeping only the first drops a live member instead of a dead one.
        assert_eq!(
            union_cage_members(vec![(10, 1)], vec![(10, 2)]),
            vec![(10, 1), (10, 2)]
        );
    }

    #[test]
    fn is_cage_scope_matches_the_pid_at_a_dash_boundary() {
        // The exact cage scope for pid 42.
        assert!(is_cage_scope("sbx-probe-42.scope", 42));
        // A slug that itself contains digits/dashes still matches on the pid segment.
        assert!(is_cage_scope("sbx-my-app-2-42.scope", 42));
        // A longer pid ending in the same digits must NOT match (no dash boundary).
        assert!(!is_cage_scope("sbx-probe-342.scope", 42));
        // A shorter pid that is a suffix of the real one must NOT match.
        assert!(!is_cage_scope("sbx-probe-342.scope", 2));
        // Not a cage scope / not a scope / wrong pid.
        assert!(!is_cage_scope("user-1000.slice", 42));
        assert!(!is_cage_scope("sbx-probe-42.service", 42));
        assert!(!is_cage_scope("other-probe-42.scope", 42));
        assert!(!is_cage_scope("sbx-probe-99.scope", 42));
    }

    /// Every scope one launcher stood up answers for that launcher.
    ///
    /// A launch owns more than one: the session's own, and one apiece for the helper cages it
    /// stands up. They differ only in the slug, and a plugin's outlives each request it serves, so
    /// a member lookup keyed on the launcher must accept them all. Reading one of them as "the
    /// cage" would hand a teardown some other cage's processes and leave the session running.
    #[test]
    fn every_scope_of_one_launcher_answers_for_it() {
        for name in [
            // The session's own cage.
            "sbx-demo-app-0-42.scope",
            // A declared operation, a pool install, a derived-userland build, a resolve command.
            "sbx-demo-app-task3-1-42.scope",
            "sbx-task-pool-2-42.scope",
            "sbx-demo-app-build-3-42.scope",
            "sbx-demo-app-resolve-4-42.scope",
            // A plugin, which stands for the whole session rather than for one request.
            "sbx-plugin-demo-vault-5-42.scope",
        ] {
            assert!(is_cage_scope(name, 42), "{name}");
        }
        // Another launcher's cages stay another launcher's, whatever they are named.
        assert!(!is_cage_scope("sbx-demo-app-0-43.scope", 42));
        assert!(!is_cage_scope("sbx-plugin-demo-vault-5-43.scope", 42));
    }

    /// A cage that moved into a cgroup below its scope's is still one of the scope's members.
    ///
    /// A cage whose seccomp relaxation lets it mount a cgroup2 filesystem can create a cgroup under
    /// its own and move into it. The scope's own `cgroup.procs` then lists nothing, and a teardown
    /// reading that file alone would stop nothing the scope holds. The written tree stands in for
    /// the cgroupfs: an empty scope file, the cage one level down, and one of its processes a level
    /// further.
    #[test]
    fn a_cage_hidden_below_its_scope_is_still_a_member() {
        let tmp = TmpDir::new();
        let scope = tmp.join("sbx-demo-app-0-42.scope");
        let leaf = scope.join("cage");
        let hidden = leaf.join("hide");
        std::fs::create_dir_all(&hidden).unwrap();
        std::fs::write(scope.join("cgroup.procs"), "").unwrap();
        std::fs::write(leaf.join("cgroup.procs"), "7001\n").unwrap();
        std::fs::write(hidden.join("cgroup.procs"), "7002\n").unwrap();

        let members: Vec<String> = scope_cgroup_procs_among(vec![scope], 42)
            .iter()
            .flat_map(|procs| procs.split_whitespace().map(str::to_owned))
            .collect();
        assert_eq!(
            members,
            ["7001", "7002"],
            "the teardown reads the scope's whole subtree"
        );
    }

    /// A pid no process can hold: above `PID_MAX_LIMIT`, the ceiling `/proc/sys/kernel/pid_max`
    /// itself cannot exceed (4 194 304 on 64-bit, 32 768 on 32-bit). Both halves of the liveness
    /// check answer "absent" for it, and `pidfd_open` answers `ESRCH`.
    ///
    /// `u32::MAX` does not serve: it casts to `pid_t` as -1, which `kill` reads as *every* process
    /// the caller may signal — so the pid reads as **live** — and which `pidfd_open` refuses with
    /// `EINVAL`, the errno that now means "could not look", not "gone".
    const PID_ABOVE_CEILING: u32 = 1 << 30;

    #[test]
    fn a_session_answers_to_the_name_its_listing_leads_with_and_to_its_pid() {
        // `sbx session ls` prints NAME first, so every addressing verb takes the name as well as
        // the pid: refusing it would send the reader back to the listing they have just copied it
        // from.
        let s = session_at("/home/me/web", 12377, 7, Kind::Shell);
        let name = crate::sandbox::cage_name(s.app(), &s.project);

        assert!(s.answers_to("12377"), "the pid has always named a session");
        assert!(
            s.answers_to(&name),
            "the name the listing leads with must name it too: {name}"
        );

        for stranger in ["12378", "sbx-other", "", "sbx-", &name[..name.len() - 1]] {
            assert!(
                !s.answers_to(stranger),
                "nothing else may match, including a prefix of the name: {stranger}"
            );
        }
    }

    #[test]
    fn an_app_session_answers_to_the_name_its_app_gives_it() {
        // A cage name folds in the app, so an app session and a plain one in the same project do
        // not answer to each other's name. Two sessions, one project, one pid apart.
        let mut app = session_at("/home/me/web", 12378, 8, Kind::Shell);
        app.runtime = SessionRuntime::GlobalApp("demo".to_string());
        let plain = session_at("/home/me/web", 12377, 7, Kind::Shell);

        let app_name = crate::sandbox::cage_name(app.app(), &app.project);
        let plain_name = crate::sandbox::cage_name(plain.app(), &plain.project);
        assert_ne!(
            app_name, plain_name,
            "the two must not share a name, or addressing by name would be ambiguous"
        );
        assert!(app.answers_to(&app_name) && !app.answers_to(&plain_name));
        assert!(plain.answers_to(&plain_name) && !plain.answers_to(&app_name));
    }

    fn session_at(project: &str, pid: u32, start: u64, kind: Kind) -> Session {
        Session {
            project: PathBuf::from(project),
            pid,
            start_ticks: start,
            kind,
            runtime: SessionRuntime::Project,
            detached: false,
        }
    }

    /// Spawn a quiet child process and build a [`Session`] that points at it, with its real start
    /// time — so `stop` exercises the genuine pidfd signalling path against a live process.
    fn spawn_session(cmd: &str, args: &[&str]) -> (Spawned, Session) {
        let child = std::process::Command::new(cmd)
            .args(args)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .expect("spawn test child");
        let child = Spawned(child);
        let pid = child.id();
        let start_ticks = read_start_ticks(pid).expect("read the child's start time");
        let session = Session {
            project: PathBuf::from("/test"),
            pid,
            start_ticks,
            kind: Kind::Run,
            runtime: SessionRuntime::Project,
            detached: false,
        };
        (child, session)
    }

    /// Block until `pid`'s `comm` becomes `want`, so a test can wait for a shell to finish
    /// `exec`ing into the program it launches (e.g. for an ignored-signal disposition to be in
    /// place) before acting on it — making the test deterministic rather than racing startup.
    fn wait_for_comm(pid: u32, want: &str) {
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while std::time::Instant::now() < deadline {
            if let Ok(comm) = std::fs::read_to_string(format!("/proc/{pid}/comm"))
                && comm.trim() == want
            {
                return;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        panic!("process {pid} never became `{want}`");
    }

    #[test]
    fn record_round_trips_through_serialization() {
        // a path with a space, a newline and a non-UTF-8 byte must survive intact
        let raw = OsString::from_vec(vec![b'/', b'a', b' ', b'\n', 0xff, b'/', b'p']);
        let s = Session {
            project: PathBuf::from(raw),
            pid: 4321,
            start_ticks: 99887766,
            kind: Kind::Shell,
            // an app runtime must round-trip too: a listing names the app from it
            runtime: SessionRuntime::GlobalApp("demo-tool".to_string()),
            // set, so the round-trip covers the non-default direction: a detached record that
            // parsed back as foreground would make `sbx session ls` hide the one session whose
            // output `sbx session logs` can actually read.
            detached: true,
        };
        let dir = TmpDir::new();
        let path = dir.join("rec");
        std::fs::write(&path, serialize(&s)).unwrap();
        assert_eq!(parse_record(&std::fs::read(&path).unwrap()), Some(s));
    }

    #[test]
    fn a_record_without_a_runtime_line_defaults_to_the_project_home() {
        // Back-compat: a record written before the `runtime` field must parse as a project shell,
        // never panic — and a project-app runtime must round-trip the other branch.
        let dir = TmpDir::new();
        let legacy = dir.join("legacy");
        std::fs::write(&legacy, "kind=run\npid=7\nstart=42\nproject=2f70\n").unwrap();
        assert_eq!(
            parse_record(&std::fs::read(&legacy).unwrap())
                .unwrap()
                .runtime,
            SessionRuntime::Project
        );

        let pa = Session {
            project: PathBuf::from("/w/p"),
            pid: 9,
            start_ticks: 3,
            kind: Kind::Run,
            runtime: SessionRuntime::ProjectApp("agent".to_string()),
            detached: false,
        };
        let path = dir.join("pa");
        std::fs::write(&path, serialize(&pa)).unwrap();
        assert_eq!(parse_record(&std::fs::read(&path).unwrap()), Some(pa));
    }

    #[test]
    fn a_record_without_a_detached_line_reads_as_a_foreground_session() {
        // Back-compat and fail-safe in one: a record written before the `detached` field must
        // parse, and must read as *foreground* — the direction that promises no log file. The
        // opposite default would make `sbx session ls` mark every pre-existing session detached
        // and point `sbx session logs` at a file that was never written.
        let dir = TmpDir::new();
        let legacy = dir.join("legacy");
        std::fs::write(
            &legacy,
            "kind=run\npid=7\nstart=42\nruntime=project\nproject=2f70\n",
        )
        .unwrap();
        assert!(
            !parse_record(&std::fs::read(&legacy).unwrap())
                .unwrap()
                .detached
        );

        // An unparseable value is not "detached" either: only the exact `1` sets it.
        let odd = dir.join("odd");
        std::fs::write(
            &odd,
            "kind=run\npid=7\nstart=42\ndetached=yes\nproject=2f70\n",
        )
        .unwrap();
        assert!(
            !parse_record(&std::fs::read(&odd).unwrap())
                .unwrap()
                .detached
        );
    }

    #[test]
    fn detached_marks_the_record_and_current_defaults_to_foreground() {
        // The builder is the only way a record becomes detached, so a launch path that forgets to
        // call it registers a foreground session rather than claiming a log it never opened.
        let me = Session::current(PathBuf::from("/w/p"), Kind::Run, SessionRuntime::Project)
            .expect("read this process's session identity");
        assert!(!me.detached, "current() must default to foreground");
        assert!(me.detached().detached, "detached() must set the flag");
    }

    #[test]
    fn parse_start_ticks_handles_a_comm_with_spaces_and_parens() {
        // comm is "(weird ) name)" — spaces and a stray ')' inside it. The fields
        // after the final ')' are field 3 onward; each token n stands in for field
        // n, and field 22 (the start time) carries the sentinel value.
        let mut fields: Vec<String> = Vec::new();
        for n in 3..=32 {
            fields.push(if n == 22 { "555".into() } else { n.to_string() });
        }
        let stat = format!("1234 (weird ) name) {}", fields.join(" "));
        assert_eq!(parse_start_ticks(&stat), Some(555));
    }

    #[test]
    fn register_then_list_returns_the_live_current_process() {
        let dir = TmpDir::new();
        let reg = Registry::at(dir.path());
        let me = Session::current(
            PathBuf::from("/work/proj"),
            Kind::Run,
            SessionRuntime::Project,
        )
        .unwrap();

        reg.register(&me).unwrap();
        let listed = reg.list().unwrap();
        assert_eq!(listed, vec![me]);
    }

    #[test]
    fn list_prunes_a_pid_reused_with_a_different_start_time() {
        // The reuse guard: a record carrying *our* pid but the wrong start time
        // describes a different incarnation and must be pruned — proving liveness
        // is more than `kill(pid, 0)` (which would call our own pid alive).
        let dir = TmpDir::new();
        let reg = Registry::at(dir.path());

        let mut me = Session::current(
            PathBuf::from("/work/live"),
            Kind::Shell,
            SessionRuntime::Project,
        )
        .unwrap();
        reg.register(&me).unwrap();

        // same pid, deliberately wrong start time
        me.start_ticks = me.start_ticks.wrapping_add(1);
        me.project = PathBuf::from("/work/stale");
        let stale = reg.register(&me).unwrap();

        let listed = reg.list().unwrap();
        assert_eq!(listed.len(), 1, "only the matching incarnation is live");
        assert_eq!(listed[0].project, PathBuf::from("/work/live"));
        // the stale record file is gone — asked of the path `register` returned, since a path
        // rebuilt from the record's name misses the `sessions/` directory it actually lives in and
        // would read as absent however the walk behaves.
        assert!(!stale.exists());
    }

    #[test]
    fn list_prunes_a_dead_pid() {
        let dir = TmpDir::new();
        let reg = Registry::at(dir.path());
        // A pid that cannot exist (above the kernel's pid ceiling): no /proc entry,
        // kill -> ESRCH.
        let dead = session_at("/work/gone", PID_ABOVE_CEILING, 1, Kind::Run);
        let record = reg.register(&dead).unwrap();

        assert!(reg.list().unwrap().is_empty());
        assert!(!record.exists(), "the dead record is reclaimed");
    }

    /// Asking is not tidying: a read that only wants to know leaves the directory as it found it.
    ///
    /// The distinction is load-bearing in two places. `sbx session logs --follow` asks this
    /// question four times a second for as long as an agent runs, and a reclamation pass on every
    /// poll is not what that interval was costed against. And `sbx gc` reports how many records it
    /// reclaimed, which is only true of gc if a reader has not silently done it first.
    #[test]
    fn a_read_that_only_asks_leaves_the_dead_record_for_a_verb_that_reclaims() {
        let dir = TmpDir::new();
        let reg = Registry::at(dir.path());
        let dead = session_at("/work/gone", PID_ABOVE_CEILING, 1, Kind::Run);
        // The path comes from `register` rather than being rebuilt here: the registry keeps its
        // records in a `sessions/` subdirectory, so a rebuilt path names a file that never existed
        // and an assertion on its absence holds whatever the code does.
        let record = reg.register(&dead).unwrap();

        assert!(
            reg.live().unwrap().is_empty(),
            "a dead record is not a live session under either reading"
        );
        assert!(record.exists(), "...but asking must not be what removes it");

        let (live, pruned) = reg.housekeep().unwrap();
        assert!(live.is_empty());
        assert_eq!(
            pruned, 1,
            "the verb that reclaims still gets the work to do"
        );
        assert!(!record.exists());
    }

    /// A listing cut short says nothing of the records after the cut: it is an error naming the
    /// directory, whether the walk asks or reclaims, and a walk that reclaims removes nothing on it.
    /// Read as whole, it would show a guard in front of a deletion fewer live sessions than run.
    #[test]
    fn a_listing_cut_short_is_an_error_and_not_fewer_sessions() {
        use crate::sandbox::gc::listing_doubles::listing_cut_in;
        let dir = TmpDir::new();
        let reg = Registry::at(dir.path());
        let runtime = SessionRuntime::Project;
        let me = Session::current(PathBuf::from("/work/live"), Kind::Run, runtime).unwrap();
        let live = reg.register(&me).unwrap();
        let sessions = live.parent().unwrap().to_path_buf();
        for prune in [false, true] {
            let cut = reg.scan_read_by(prune, listing_cut_in(sessions.clone(), 0), record_bytes);
            let e = cut.expect_err("the live record is after the cut");
            assert!(e.to_string().contains(&*sessions.to_string_lossy()), "{e}");
        }

        std::fs::remove_file(&live).unwrap();
        let dead = session_at("/work/gone", PID_ABOVE_CEILING, 1, Kind::Run);
        let record = reg.register(&dead).unwrap();
        let cut = reg.scan_read_by(true, listing_cut_in(sessions, 1), record_bytes);
        assert!(cut.is_err() && record.exists(), "{cut:?}");
    }

    /// A record that is there and cannot be read, or holds what this sbx does not parse, as one of
    /// another version may, says nothing of its session, and its name says whether that session runs. One that does is an error naming the record, which stays where it
    /// is; one that ended is reclaimed, so it cannot block the registry for good. A record gone
    /// since it was listed is a session that ended.
    #[test]
    fn a_record_that_cannot_be_read_is_an_error_while_its_session_runs() {
        let dir = TmpDir::new();
        let reg = Registry::at(dir.path());
        let runtime = SessionRuntime::Project;
        let me = Session::current(PathBuf::from("/work/live"), Kind::Run, runtime).unwrap();
        let live = reg.register(&me).unwrap();
        let listed = |dir: &Path| std::fs::read_dir(dir);
        let failing = |kind: io::ErrorKind| move |_: &Path| Err(io::Error::from(kind));
        let refused = failing(io::ErrorKind::PermissionDenied);
        let unparsed = |_: &Path| Ok(Some(b"kind=later\n".to_vec()));
        for prune in [false, true] {
            for unread in [
                reg.scan_read_by(prune, listed, refused),
                reg.scan_read_by(prune, listed, unparsed),
            ] {
                let e = unread.expect_err("the session runs and its record was not read");
                assert!(e.to_string().contains(&*live.to_string_lossy()), "{e}");
                assert!(live.exists(), "the record of a running session is kept");
            }
        }
        let gone = reg.scan_read_by(true, listed, failing(io::ErrorKind::NotFound));
        assert!(gone.is_ok_and(|(live, pruned)| live.is_empty() && pruned == 0));
        std::fs::remove_file(&live).unwrap();

        // Ended: its pid names nothing, or names a process that started at another time.
        for (pid, ticks) in [(PID_ABOVE_CEILING, 1), (me.pid, me.start_ticks + 1)] {
            let dead = session_at("/work/gone", pid, ticks, Kind::Run);
            for parsed in [false, true] {
                let record = reg.register(&dead).unwrap();
                let ended = if parsed {
                    reg.scan_read_by(true, listed, unparsed)
                } else {
                    reg.scan_read_by(true, listed, refused)
                };
                assert!(ended.is_ok_and(|(live, pruned)| live.is_empty() && pruned == 1));
                assert!(!record.exists(), "a session that ended leaves no record");
            }
        }
    }

    /// What fails to be looked at is not taken for something that is no record: a path whose type
    /// cannot be told is an error, as a file that cannot be read is, where a directory is neither.
    #[test]
    fn a_record_whose_type_cannot_be_told_is_not_taken_for_no_record() {
        let dir = TmpDir::new();
        let file = dir.join("rec");
        std::fs::write(&file, b"x").unwrap();
        assert_eq!(record_bytes(&file).unwrap(), Some(b"x".to_vec()));
        assert_eq!(record_bytes(dir.path()).unwrap(), None);
        let under_a_file = record_bytes(&file.join("rec"));
        assert!(under_a_file.is_err(), "{under_a_file:?}");
        // A regular file whose first read fails, whoever reads it.
        let unreadable = record_bytes(Path::new("/proc/self/mem"));
        assert!(unreadable.is_err(), "{unreadable:?}");
    }

    #[test]
    fn label_distinguishes_apps_from_plain_sessions() {
        assert_eq!(session_at("/p", 1, 1, Kind::Run).label(), "run");
        let mut s = session_at("/p", 1, 1, Kind::Shell);
        assert_eq!(s.label(), "shell");
        s.runtime = SessionRuntime::GlobalApp("demo-app".into());
        assert_eq!(s.label(), "app:demo-app");
        s.runtime = SessionRuntime::ProjectApp("agent".into());
        assert_eq!(s.label(), "app:agent");
    }

    /// A record whose runtime names no app a launch could have run as is read as a project
    /// session: a name carrying a newline, a line separator, an escape or a character that
    /// reorders the line never reaches a label. Each kind of app is checked on its own, and every
    /// one read as an app is named; a valid name still reads back as its app.
    #[test]
    fn a_record_naming_no_valid_app_is_read_as_a_project_session() {
        let mut taken = Vec::new();
        for hostile in ["a\nb", "a\u{2028}b", "a\x1b[2Jb", "a\u{202e}b", "-a", ""] {
            for prefix in ["global-app:", "project-app:"] {
                let token = format!("{prefix}{hostile}");
                if SessionRuntime::parse(&token) != SessionRuntime::Project {
                    taken.push(token);
                }
            }
        }
        assert!(taken.is_empty(), "read as an app: {taken:?}");
        assert_eq!(
            SessionRuntime::parse("global-app:demo-app"),
            SessionRuntime::GlobalApp("demo-app".into())
        );
        assert_eq!(
            SessionRuntime::parse("project-app:agent"),
            SessionRuntime::ProjectApp("agent".into())
        );
    }

    #[test]
    fn stop_a_dead_pid_reports_already_gone() {
        // A pid above the kernel's ceiling cannot exist, so `pidfd_open` answers `ESRCH` — the one
        // errno that means the process is gone, and now the only one this outcome is reached by.
        let s = session_at("/test", PID_ABOVE_CEILING, 1, Kind::Run);
        assert_eq!(s.stop(Duration::from_secs(5)), StopOutcome::AlreadyGone);
    }

    #[test]
    fn stop_reports_a_pid_it_cannot_open_rather_than_calling_it_gone() {
        // Pid 0 is not a pid a process can hold, and `pidfd_open` refuses it with `EINVAL` — a
        // refusal that says nothing about any process being alive. The stop must carry that out
        // rather than report the session as already exited: its caller drops the record on
        // `AlreadyGone`, so answering "gone" to *any* failed open turns a live cage into one no
        // listing shows and no second `stop` can name. `EMFILE` under descriptor exhaustion is the
        // same refusal on a genuinely running session; pid 0 is how a test reaches it without
        // having to exhaust anything.
        let s = session_at("/test", 0, 1, Kind::Run);
        assert_eq!(
            s.stop(Duration::from_secs(5)),
            StopOutcome::NotSignalled(libc::EINVAL)
        );
    }

    #[test]
    fn stop_does_not_signal_a_reused_pid() {
        // A record carrying *our own* live pid but the wrong start time describes a different
        // incarnation. `stop` must refuse to signal it — returning AlreadyGone — rather than
        // SIGTERM the running test process under that pid. This is the reuse guard that makes
        // signalling safe; without it this test would terminate the whole run.
        let mut s = session_at("/test", std::process::id(), 0, Kind::Run);
        s.start_ticks = read_start_ticks(std::process::id())
            .unwrap()
            .wrapping_add(1);
        assert_eq!(s.stop(Duration::from_secs(5)), StopOutcome::AlreadyGone);

        // Sanity: with the correct start time the same pid reads as our live incarnation — proving
        // the AlreadyGone above came from the start-time mismatch, not from the pid being absent.
        s.start_ticks = read_start_ticks(std::process::id()).unwrap();
        assert!(is_alive(&s));
    }

    /// A cage member is signalled only when its start time is the one recorded.
    ///
    /// This is the guard `stop` applies to the session's own process through a pidfd, tested on the
    /// path that sweeps the rest of the cage. What the pidfd adds cannot be seen from here: it keeps
    /// the kernel from handing the number to something else between the check and the signal, which
    /// is a window, not an outcome. What is observable is the rule itself, and a mutation that
    /// dropped it would be seen here rather than at the next pid the kernel recycles.
    #[test]
    fn a_cage_member_is_signalled_only_under_the_start_time_recorded() {
        let child = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .expect("sleep");
        let mut child = Spawned(child);
        let pid = child.id();
        let start = read_start_ticks(pid).expect("the child's start time");

        // The signal the process ends on tells which of the two reached it: the first that kills is
        // the one the kernel reports, and a SIGKILL is never behind a SIGTERM.
        signal_if_match(pid, start.wrapping_add(1), libc::SIGKILL);
        signal_if_match(pid, start, libc::SIGTERM);
        let status = child.wait().expect("the child is reaped");
        use std::os::unix::process::ExitStatusExt;
        assert_eq!(
            status.signal(),
            Some(libc::SIGTERM),
            "a wrong start time must signal nothing, and the recorded one is signalled"
        );
    }

    /// A process of another user's is not a live session of this one, running as it is: every
    /// record names a process of the user who keeps the registry, so a pid that may not be
    /// signalled is one the kernel gave to somebody else since.
    #[test]
    fn a_process_this_user_may_not_signal_is_not_a_live_session() {
        // SAFETY: signal 0 delivers nothing, and the call takes no pointer.
        let sent = unsafe { libc::kill(1, 0) };
        if sent == 0 {
            skip_incapable!("skipping another user's process: this user may signal pid 1");
            return;
        }
        let refused = io::Error::last_os_error().raw_os_error();
        assert_eq!(refused, Some(libc::EPERM), "pid 1 is running");
        assert!(!pid_is_live(1));
    }

    /// A process that has exited but not been reaped is not a live session.
    ///
    /// Both halves of `is_alive` answer for a zombie on their own: its pid is still taken, so
    /// `kill(pid, 0)` succeeds, and its `/proc/<pid>/stat` still carries the original start time,
    /// so the reuse guard matches. Read that way, a finished session stays in the listing, its
    /// record is never pruned, `sbx gc` keeps skipping the project as in use, and `sbx storage`
    /// keeps refusing — with nothing to clear it, because who reaps decides that and a detached
    /// daemon is orphaned to init by design. The state is what separates the two, and this pins it
    /// with the zombie held open rather than raced against.
    #[test]
    fn a_process_that_exited_without_being_reaped_is_not_a_live_session() {
        let (mut child, s) = spawn_session("sleep", &["30"]);
        assert!(is_alive(&s), "the precondition: it is running first");

        // Signalled directly and deliberately not waited on, so the corpse stays in the table for
        // the length of this test. `wait` at the end is what reaps it.
        // SAFETY: the pid names the child spawned just above, which is not reaped until below.
        unsafe { libc::kill(s.pid as libc::pid_t, libc::SIGKILL) };
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while read_state(s.pid) != Some('Z') && std::time::Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(
            read_state(s.pid),
            Some('Z'),
            "the witness: an unreaped child is a zombie"
        );

        // The two halves that cannot see it, asserted so a regression names which one came back.
        assert_eq!(
            read_start_ticks(s.pid),
            Some(s.start_ticks),
            "a zombie still carries the recorded start time, so the reuse guard matches"
        );
        assert!(!pid_is_live(s.pid), "but it is not a running process");
        assert!(!is_alive(&s), "and so not a live session");

        let _ = child.wait();
        assert!(!is_alive(&s), "still gone once reaped");
    }

    /// A process is told to have ended by another start time or by its absence, and by no failure to
    /// look.
    #[test]
    fn only_another_start_time_or_an_absence_ends_a_process() {
        let failed = |errno| Err(io::Error::from_raw_os_error(errno));
        let stat = |start: &str| Ok(format!("7 (a b) c) S 1 {}{start} 0", "0 ".repeat(17)));
        let rows = [
            (stat("42"), true),
            (stat("43"), false),
            (stat("not a number"), true),
            (failed(libc::ENOENT), false),
            (failed(libc::ESRCH), false),
            (failed(libc::EMFILE), true),
            (failed(libc::EACCES), true),
            (Err(io::Error::from(io::ErrorKind::InvalidData)), true),
        ];
        for (stat, live) in rows {
            let said = format!("{stat:?}");
            assert_eq!(may_have_started_at(stat, 42), live, "{said}");
        }
    }

    /// A process whose command name is not UTF-8 is as live as any other, and under its own start
    /// time alone.
    #[test]
    fn a_process_is_live_whatever_bytes_its_name_holds() {
        let named = crate::testutil::Named::new(b"\xffname");
        assert!(incarnation_is_live(named.pid, named.start_ticks));
    }

    /// What `/proc` says of a process is read whatever its name holds: a name cut inside a letter
    /// hid the process, and with it the ones below it, from what a stop signals.
    #[test]
    fn a_process_is_read_whatever_bytes_its_name_holds() {
        let named = crate::testutil::Named::cut_mid_letter();
        assert_eq!(read_start_ticks(named.pid), Some(named.start_ticks));
        assert!(read_state(named.pid).is_some());
        let below = descendants(std::process::id());
        assert!(below.contains(&(named.pid, named.start_ticks)), "{below:?}");
    }

    /// The fields after a name are found where they are, the name ending in a sequence cut before
    /// the parenthesis that closes it, or holding a parenthesis of its own.
    #[test]
    fn the_fields_after_a_name_survive_the_bytes_of_the_name() {
        let dir = TmpDir::new();
        let file = dir.join("stat");
        for name in [
            &b"cut\xc3"[..],
            b"cut\xf0\x9f\x98",
            b"a) R 9 \xff",
            b"plain",
        ] {
            let tail = format!(") S 7 {}42 0", "0 ".repeat(17));
            std::fs::write(&file, [b"5 (", name, tail.as_bytes()].concat()).unwrap();
            let stat = proc_text(&file).expect("a file that reads");
            let read = (
                parse_state(&stat),
                parse_ppid(&stat),
                parse_start_ticks(&stat),
            );
            assert_eq!(read, (Some('S'), Some(7), Some(42)), "{stat:?}");
        }
    }

    /// The body of [`a_start_time_that_cannot_be_read_is_not_an_end`], in a process of its own whose
    /// limit on open files no open passes; anywhere else it does nothing.
    #[test]
    #[ignore = "run alone by the test that reads how it ended"]
    fn a_process_is_live_under_a_limit_no_open_passes() {
        crate::testutil::when_run_alone(|_| {
            let me = std::process::id();
            let start = read_start_ticks(me).expect("this process's start time");
            let none = libc::rlimit {
                rlim_cur: 0,
                rlim_max: 0,
            };
            // SAFETY: `none` is a live struct the kernel reads.
            if unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &none) } != 0 {
                return Err(io::Error::last_os_error());
            }
            assert!(std::fs::File::open("/proc/self/stat").is_err());
            assert!(incarnation_is_live(me, start));
            Ok(())
        });
    }

    /// `/proc` that cannot be read says nothing of a process, so the caller about to delete what the
    /// process owns is not told it ended.
    #[test]
    fn a_start_time_that_cannot_be_read_is_not_an_end() {
        let ran = crate::testutil::run_alone(concat!(
            module_path!(),
            "::a_process_is_live_under_a_limit_no_open_passes"
        ));
        assert!(ran.ended_well(), "{}{}", ran.stdout, ran.stderr);
    }

    #[test]
    fn stop_terminates_a_live_process_with_sigterm() {
        let (mut child, s) = spawn_session("sleep", &["30"]);
        assert!(is_alive(&s));
        assert_eq!(s.stop(Duration::from_secs(5)), StopOutcome::Terminated);
        // Reap the child so the test leaves no corpse in the process table. The assertion below
        // does not rest on it: `pid_is_live` reads the process state, so an unreaped zombie is
        // already not a live session.
        let _ = child.wait();
        assert!(!is_alive(&s));
    }

    #[test]
    fn stop_kills_a_process_that_ignores_sigterm() {
        // `trap "" TERM` makes the shell ignore SIGTERM; `exec sleep` keeps that ignore (an ignored
        // disposition survives execve), so the single recorded process cannot be terminated by
        // SIGTERM and must be forced down with SIGKILL once the short grace window elapses.
        let (mut child, s) = spawn_session("sh", &["-c", "trap '' TERM; exec sleep 30"]);
        // Wait until the shell has exec'd into `sleep`: the `trap` runs before the `exec` in the
        // script, so once `comm` is `sleep` the SIGTERM-ignore is guaranteed in place. Without this
        // the stop could race the shell's startup and SIGTERM it before the trap is set.
        wait_for_comm(s.pid, "sleep");
        assert_eq!(s.stop(Duration::from_millis(300)), StopOutcome::Killed);
        let _ = child.wait();
        assert!(!is_alive(&s));
    }

    /// A process that has not ended once its SIGKILL has had its time is not one that was stopped:
    /// the caller drops the record of a stopped session, and this one may still run.
    #[test]
    fn a_process_sigkill_has_not_ended_is_not_reported_stopped() {
        let (mut child, s) = spawn_session("sleep", &["30"]);
        let pidfd = open_pidfd(s.pid).unwrap();
        let waited = std::cell::RefCell::new(Vec::new());
        let never = |_: libc::c_int, within: Duration| {
            waited.borrow_mut().push(within);
            false
        };
        let outcome = stop_pinned(pidfd, &[], Duration::from_secs(1), never);
        close_fd(pidfd);
        let _ = child.wait();
        assert_eq!(outcome, StopOutcome::StillRunning);
        assert_eq!(*waited.borrow(), [Duration::from_secs(1), KILLED_WITHIN]);
    }

    /// `/proc` is read pid by pid with no consistent snapshot, so the parent graph the walk is
    /// handed can carry an edge back into a subtree already visited — a pid the kernel reused
    /// between two reads. Following it walks that subtree again, and a full cycle never terminates:
    /// `sbx session stop` hangs with signals still to deliver, which is the one moment a user
    /// cannot wait. The two sibling walkers in this codebase both carry a visited set for exactly
    /// this; this one did not.
    #[test]
    fn a_cycle_in_the_parent_graph_does_not_make_the_walk_spin() {
        // 1 -> 2 -> 3 -> 2: the back-edge closes a loop below the root.
        let children: HashMap<u32, Vec<u32>> =
            HashMap::from([(1, vec![2]), (2, vec![3]), (3, vec![2])]);
        let start_of: HashMap<u32, u64> = HashMap::from([(2, 20), (3, 30)]);

        let mut out = walk_descendants(&children, &start_of, 1);
        out.sort_unstable();
        assert_eq!(
            out,
            vec![(2, 20), (3, 30)],
            "each descendant is reported once, and the walk returns"
        );

        // A back-edge onto the root itself is refused too, so the root is never reported as its own
        // descendant.
        let onto_root: HashMap<u32, Vec<u32>> = HashMap::from([(1, vec![2]), (2, vec![1])]);
        let starts: HashMap<u32, u64> = HashMap::from([(1, 10), (2, 20)]);
        assert_eq!(walk_descendants(&onto_root, &starts, 1), vec![(2, 20)]);
    }

    #[test]
    fn stop_tears_down_the_whole_descendant_tree() {
        // Stopping a process must take its descendants with it — the property a supervised cage
        // relies on (parent supervisor, bubblewrap + agent as descendants) that a parent-death
        // cascade does not deliver reliably. A shell that forks a child `sleep` and waits stands in
        // for that tree without needing a sandbox.
        let (mut child, s) = spawn_session("sh", &["-c", "sleep 300 & wait"]);

        // The wait stops on the condition the assertion below reads — one descendant, not at least
        // one. A shell that is still assembling its child tree can show a count the assertion would
        // reject, and stopping at the weaker condition would hand it exactly that; stopping at the
        // stronger one leaves the deadline to absorb any transient state, so a count that is wrong
        // for longer than the deadline is still the failure it should be.
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        let mut kids = Vec::new();
        while std::time::Instant::now() < deadline {
            kids = descendants(s.pid);
            if kids.len() == 1 {
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        assert_eq!(kids.len(), 1, "the shell should have one child sleep");
        let (kid_pid, kid_start) = kids[0];

        assert_eq!(s.stop(Duration::from_secs(5)), StopOutcome::Terminated);
        let _ = child.wait();
        assert!(!is_alive(&s), "the recorded process is gone");

        // The child must be gone too — not orphaned. It is SIGKILLed and reaped by init; poll past
        // the brief zombie window in which its start time still reads as the original.
        let gone_by = std::time::Instant::now() + Duration::from_secs(5);
        let child_gone = loop {
            if read_start_ticks(kid_pid) != Some(kid_start) {
                break true;
            }
            if std::time::Instant::now() >= gone_by {
                break false;
            }
            std::thread::sleep(Duration::from_millis(20));
        };
        signal_if_match(kid_pid, kid_start, libc::SIGKILL);
        assert!(child_gone, "stopping the parent orphaned its child");
    }

    /// Whether the process `pid` started at `start` is gone within five seconds.
    fn goes(pid: u32, start: u64) -> bool {
        let by = Instant::now() + Duration::from_secs(5);
        while incarnation_is_live(pid, start) {
            if Instant::now() >= by {
                return false;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        true
    }

    /// Whether the shell `pid` became the `sleep` it ends on within five seconds: what it did before,
    /// as setting a trap, is done by then.
    fn sleeps(pid: u32) -> bool {
        let by = Instant::now() + Duration::from_secs(5);
        while !proc_text(format!("/proc/{pid}/comm")).is_ok_and(|comm| comm == "sleep\n") {
            if Instant::now() >= by {
                return false;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        true
    }

    /// A stop ends on a SIGKILL to what is left of the cage, even when the process recorded ended
    /// on the SIGTERM: a descendant that ignores SIGTERM goes with it.
    #[test]
    fn a_descendant_that_ignores_sigterm_does_not_outlive_the_stop() {
        let deaf = "(trap '' TERM; exec sleep 300) & wait";
        let (mut child, s) = spawn_session("sh", &["-c", deaf]);
        let by = Instant::now() + Duration::from_secs(5);
        let kid = loop {
            let kids = descendants(s.pid);
            if let [(pid, start)] = kids[..]
                && sleeps(pid)
            {
                break (pid, start);
            }
            assert!(
                Instant::now() < by,
                "the descendant never started: {kids:?}"
            );
            std::thread::sleep(Duration::from_millis(20));
        };
        assert_eq!(s.stop(Duration::from_secs(5)), StopOutcome::Terminated);
        let _ = child.wait();
        let gone = goes(kid.0, kid.1);
        signal_if_match(kid.0, kid.1, libc::SIGKILL);
        assert!(gone, "the descendant outlived the stop");
    }

    /// What the scope lists is stopped too, where the subtree of the process recorded misses it.
    #[test]
    fn a_stop_takes_what_the_scope_lists_and_the_subtree_misses() {
        let (mut recorded, s) = spawn_session("sleep", &["30"]);
        let (mut apart, other) = spawn_session("sleep", &["30"]);
        let listed = (other.pid, other.start_ticks);
        let held = Held::open_with(s.pid, s.start_ticks, |pid| {
            assert_eq!(pid, s.pid);
            vec![listed]
        });
        let outcome = held.map(|held| held.stop(Duration::from_secs(5)));
        let _ = recorded.wait();
        let gone = goes(listed.0, listed.1);
        let _ = apart.kill();
        let _ = apart.wait();
        assert_eq!(outcome, Ok(StopOutcome::Terminated));
        assert!(gone, "what the scope lists was left running");
    }

    /// What was not asked to end goes when the session does, whether its command ended by itself or
    /// had to be killed.
    #[test]
    fn a_stop_takes_what_outlives_the_command_it_asked() {
        for (command, grace, wanted) in [
            (
                "exec sleep 30",
                Duration::from_secs(5),
                StopOutcome::Terminated,
            ),
            (
                "trap '' TERM; exec sleep 30",
                Duration::ZERO,
                StopOutcome::Killed,
            ),
        ] {
            let (mut recorded, s) = spawn_session("sh", &["-c", command]);
            let (mut apart, other) = spawn_session("sleep", &["30"]);
            let left = (other.pid, other.start_ticks);
            let held = Held::open_with(s.pid, s.start_ticks, |_| vec![left]);
            let asked = vec![(s.pid, s.start_ticks)];
            assert!(sleeps(s.pid), "{command}: never started");
            signal_each(&asked, libc::SIGTERM);
            let outcome = held.map(|held| {
                let ending = Ending {
                    held,
                    commands: asked,
                    forwarders: Vec::new(),
                    asked: Instant::now(),
                };
                ending.within(grace)
            });
            let _ = recorded.wait();
            let gone = goes(left.0, left.1);
            let _ = apart.kill();
            let _ = apart.wait();
            assert!(
                gone,
                "{command}: what outlived the command was left running"
            );
            assert_eq!(outcome, Ok(wanted), "{command}");
        }
    }

    /// What supervises a cage has a bounded time to end once the cage has, and is stopped past it.
    /// The outcome says whether anything had to be killed.
    #[test]
    fn a_supervisor_that_outlives_its_cage_is_stopped_after_its_time() {
        for (supervisor, delay, wanted) in [
            ("sleep 2", 1, StopOutcome::Terminated),
            ("trap '' TERM; exec sleep 30", 0, StopOutcome::Killed),
        ] {
            let (mut recorded, s) = spawn_session("sh", &["-c", supervisor]);
            let (mut command, asked) = spawn_session("sleep", &["30"]);
            assert!(delay > 0 || sleeps(s.pid), "{supervisor}: never started");
            let commands = vec![(asked.pid, asked.start_ticks)];
            signal_each(&commands, libc::SIGTERM);
            let _ = command.wait();
            let held = Held::open_with(s.pid, s.start_ticks, |_| Vec::new());
            let outcome = held.map(|held| {
                let ending = Ending {
                    held,
                    commands,
                    forwarders: Vec::new(),
                    asked: Instant::now(),
                };
                ending.within(Duration::from_secs(delay))
            });
            let _ = recorded.wait();
            assert_eq!(outcome, Ok(wanted), "{supervisor}");
        }
    }

    /// What waits for its terminal to close is a process that ignores SIGTERM and has a terminal.
    /// One that has none, or that ends on SIGTERM, is not told that a terminal closes: that would
    /// end it, or cut its ending short.
    #[test]
    fn a_shell_at_a_terminal_is_told_from_what_ends_on_sigterm() {
        let stat = |tty: &str, ignored: &str| {
            let mut fields: Vec<String> = (3..=52).map(|n| n.to_string()).collect();
            fields[7 - 3] = tty.into();
            fields[33 - 3] = ignored.into();
            format!("1234 (a ) name) {}", fields.join(" "))
        };
        let (term, others) = ("16384", (0x384004 & !16384).to_string());
        for (tty, ignored, wanted) in [
            ("34816", "3686404", true),
            ("34816", term, true),
            ("0", term, false),
            ("34816", &others, false),
            ("34816", "0", false),
        ] {
            let got = waits_for_its_terminal(&stat(tty, ignored));
            assert_eq!(got, Some(wanted), "terminal {tty}, ignored {ignored}");
        }
        assert_eq!(waits_for_its_terminal("1234 (short) S 1 2"), None);
    }

    #[test]
    fn reap_removes_a_specific_record() {
        let dir = TmpDir::new();
        let reg = Registry::at(dir.path());
        let s =
            Session::current(PathBuf::from("/w/p"), Kind::Run, SessionRuntime::Project).unwrap();
        let path = reg.register(&s).unwrap();
        assert!(path.exists());
        reg.reap(&s);
        assert!(!path.exists());
    }

    /// The registry's directory is its user's alone, made so, and made so again where it was found
    /// open to others.
    #[test]
    fn register_creates_an_owner_only_directory() {
        use std::os::unix::fs::PermissionsExt;
        for found in [None, Some(0o755)] {
            let dir = TmpDir::new();
            let sessions = dir.path().join("sessions");
            if let Some(mode) = found {
                std::fs::create_dir(&sessions).unwrap();
                let open = std::fs::Permissions::from_mode(mode);
                std::fs::set_permissions(&sessions, open).unwrap();
            }
            let reg = Registry::at(dir.path());
            reg.register(
                &Session::current(PathBuf::from("/work/p"), Kind::Run, SessionRuntime::Project)
                    .unwrap(),
            )
            .unwrap();

            let mode = std::fs::metadata(&sessions).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o700, "found at {found:?}");
        }
    }

    #[test]
    fn record_guard_removes_the_record_on_drop() {
        let dir = TmpDir::new();
        let reg = Registry::at(dir.path());
        let path = reg
            .register(
                &Session::current(
                    PathBuf::from("/work/p"),
                    Kind::Shell,
                    SessionRuntime::Project,
                )
                .unwrap(),
            )
            .unwrap();
        assert!(path.exists());

        let guard = RecordGuard::new(path.clone());
        drop(guard);
        assert!(!path.exists(), "the guard must unlink the record on drop");
    }

    #[test]
    fn list_skips_an_in_flight_temp_record() {
        let dir = TmpDir::new();
        let reg = Registry::at(dir.path());
        // seed the directory
        reg.register(
            &Session::current(PathBuf::from("/work/p"), Kind::Run, SessionRuntime::Project)
                .unwrap(),
        )
        .unwrap();
        // a dotted temp file (as register writes mid-flight) must be ignored, not
        // parsed or pruned
        let tmp = dir.path().join("sessions").join(".999-1.tmp");
        std::fs::write(&tmp, b"garbage").unwrap();

        let _ = reg.list().unwrap();
        assert!(
            tmp.exists(),
            "an in-flight temp record must be left untouched"
        );
    }

    /// A signal arriving while the grace period runs must not be read as the grace having
    /// expired. The child outlives the interrupts, so a `wait_for_exit` that surrendered on the
    /// first `EINTR` returns `false` here well before the child is gone — and on the caller's side
    /// ([`stop_pinned`]) that `false` is what escalates a still-cleaning-up agent to `SIGKILL`.
    #[test]
    fn a_signal_during_the_wait_does_not_end_it_early() {
        // A handler that does nothing: the point is only that the signal is delivered rather than
        // killing the test process, and that it interrupts the `poll` below.
        extern "C" fn noop(_: libc::c_int) {}
        /// What `SIGUSR1` did before this test, which it does again once the test is over.
        struct Before(libc::sigaction);
        impl Drop for Before {
            fn drop(&mut self) {
                // SAFETY: the disposition is the one the kernel reported below, whole.
                unsafe { libc::sigaction(libc::SIGUSR1, &self.0, std::ptr::null_mut()) };
            }
        }
        // SAFETY: installing a no-op handler for a signal this test alone sends, and sends only to
        // the thread it names below. Zeroes are a valid `sigaction`, and both outlive the call.
        let _before = unsafe {
            let mut sa: libc::sigaction = std::mem::zeroed();
            sa.sa_sigaction = noop as *const () as usize;
            // No `SA_RESTART`: an automatically restarted `poll` would never surface the `EINTR`
            // this test is about.
            sa.sa_flags = 0;
            libc::sigemptyset(&mut sa.sa_mask);
            let mut before: libc::sigaction = std::mem::zeroed();
            assert_eq!(libc::sigaction(libc::SIGUSR1, &sa, &mut before), 0);
            Before(before)
        };

        let child = std::process::Command::new("/bin/sh")
            .args(["-c", "sleep 1"])
            .spawn()
            .unwrap();
        let mut child = Spawned(child);
        let pidfd = open_pidfd(child.id()).unwrap();

        // The identifier crosses a thread boundary, and its type is not the same on both targets
        // this crate builds for: `c_ulong` against glibc, `*mut c_void` against musl. A raw
        // pointer is not `Send`, so the closure below does not compile for the target the binary
        // actually ships as — invisibly, because the suite is built for the host. Carried in a
        // wrapper that states the reason once.
        struct Waiter(libc::pthread_t);
        // SAFETY: a `pthread_t` is an opaque thread identifier, not a handle to data this thread
        // owns, and handing it to another thread is precisely what `pthread_kill` exists for. The
        // thread it names is this one, which outlives the signaller by joining it below.
        unsafe impl Send for Waiter {}
        impl Waiter {
            /// The identifier, read through a method so the closure below captures the wrapper.
            ///
            /// A field access would not: since edition 2021 a closure captures the *places* it
            /// uses, so `waiter.0` would capture the `pthread_t` itself and leave the `Send` above
            /// with nothing to apply to — which compiles against glibc, where the raw type is
            /// already `Send`, and fails only for the target that ships.
            fn id(&self) -> libc::pthread_t {
                self.0
            }
        }

        // SAFETY: `pthread_self` on the waiting thread, handed to a signaller thread so the
        // interrupts land on the `poll` and not on some unrelated harness thread.
        let waiter = Waiter(unsafe { libc::pthread_self() });
        let signaller = std::thread::spawn(move || {
            for _ in 0..5 {
                std::thread::sleep(Duration::from_millis(20));
                // SAFETY: signalling a live thread of this process with an installed handler.
                unsafe { libc::pthread_kill(waiter.id(), libc::SIGUSR1) };
            }
        });

        let exited = wait_for_exit(pidfd, Duration::from_secs(10));
        signaller.join().unwrap();
        close_fd(pidfd);
        let _ = child.wait();
        assert!(
            exited,
            "the wait must resume across signals and observe the child's exit"
        );
    }

    /// A window shorter than a millisecond is waited out, not read as already over.
    ///
    /// `poll` takes whole milliseconds, so a window rounded down to zero returned at once with the
    /// process still running, and [`stop_pinned`] reads that `false` as the grace having run out.
    /// No door names a window that short, but one is left whenever a signal interrupts the wait
    /// less than a millisecond before its end.
    #[test]
    fn a_window_under_a_millisecond_is_waited_out() {
        let child = std::process::Command::new("/bin/sh")
            .args(["-c", "sleep 5"])
            .spawn()
            .unwrap();
        let child = Spawned(child);
        let pidfd = open_pidfd(child.id()).unwrap();
        let window = Duration::from_micros(500);
        let start = std::time::Instant::now();
        let exited = wait_for_exit(pidfd, window);
        let waited = start.elapsed();
        close_fd(pidfd);
        drop(child);
        assert!(!exited, "the child outlives the window");
        assert!(
            waited >= window,
            "the wait ended after {waited:?}, inside a window of {window:?}"
        );
    }

    #[test]
    fn hex_round_trips_arbitrary_bytes() {
        let bytes = [0x00u8, 0x0f, 0xff, 0x42, 0xa0];
        assert_eq!(from_hex(&to_hex(&bytes)).unwrap(), bytes);
        assert_eq!(from_hex("zz"), None);
        assert_eq!(from_hex("abc"), None); // odd length
    }
}

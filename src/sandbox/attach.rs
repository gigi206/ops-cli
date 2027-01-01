//! Real `sbx session attach`: join a *running* cage's namespaces and either open an interactive
//! shell or run one command inside it — the agent's live processes, its real `/tmp`, its network —
//! the way `docker exec` / `docker exec -it` works, not a fresh cage that only shares the home on
//! disk. A command from a terminal takes the pty path ([`TtyMode::Pty`], job control); a command
//! with no terminal takes the inherited-stdio path ([`TtyMode::Inherit`], clean piped bytes).
//!
//! ## A second namespace-entry path, kept honest
//!
//! Every normal launch describes the cage in exactly one place
//! ([`super::spec::SandboxSpec`] → [`super::argv::to_argv`]) and bubblewrap builds it.
//! `attach` cannot: it must enter namespaces bubblewrap already created, which no
//! `SandboxSpec` can express. So it is a deliberate *second* path — and the risk it
//! must not introduce is a joined process **less** confined than the agent, because none of the
//! cage's confinement is inherited across [`setns`](libc::setns):
//!
//! - **seccomp** is per-thread, not per-namespace, so a joined process starts with the
//!   whole syscall surface open. [`enter_and_exec`] re-installs the mandatory denylist
//!   ([`super::seccomp`]) before exec, on **both** the pty and inherited-stdio paths. It always
//!   installs the *baseline* policy, never a project's `[seccomp] allow` relaxation, so the joined
//!   shell or command is confined **at least** as tightly as the agent.
//! - **no_new_privs + capabilities** are likewise re-applied, and the capability drops are
//!   load-bearing rather than decorative. `setns(CLONE_NEWUSER)` does not leave the joining
//!   process's credentials alone: the kernel grants it a *full* permitted, effective and bounding
//!   set inside the namespace it has just entered, so for a moment the joining process is the most
//!   capable process in the cage. `no_new_privs` does not take that back — it bounds a
//!   file-capability `execve` by intersecting the permitted set the file would grant with the
//!   caller's own, which is a no-op when the caller's own set is already full. What keeps the
//!   entered shell no more capable than the agent is therefore the *emptying* of the sets:
//!   [`confine_and_exec`] drops the whole bounding set (the `X` in the kernel's `pP' = X & fP`,
//!   and so the only thing standing between a file-capability binary inside the cage and a
//!   privileged `execve`), clears the ambient set, and then empties permitted, effective and
//!   inheritable with `capset`. Each of the three is checked, and a failure `_exit`s rather than
//!   exec'ing a shell more capable than the agent. `no_new_privs` is still set first, because an
//!   unprivileged seccomp install requires it. The intermediate process that performed the
//!   `setns` empties its own sets the same way as soon as it has forked, so no process outlives
//!   the join still holding what the join granted.
//! - **the process born in the cage is not dumpable while it is still sbx.** The fork that puts it
//!   in the cage's pid namespace leaves it running sbx's own image until its `execve`, holding the
//!   operator's environment, sbx's descriptors and a link to sbx's binary, and every process of the
//!   cage can name it there. The kernel lets a process of the same uid read a dumpable process's
//!   `/proc/<pid>` entries, the cage runs as that uid, and a join into a user namespace the operator
//!   owns leaves the flag as it was. [`enter_and_exec`] clears it before the join, the fork hands
//!   it on, and the `execve` sets it again for the command, which holds nothing of the host's.
//!
//! Four residuals, all named and accepted:
//! - **the session's own filter is not entered.** `[proc] mode = "enforce"`/`"ask"` and `[fs] scan`
//!   are one seccomp user-notification filter, which the shim installs around the agent's command
//!   and which only `fork` and `exec` hand on. The process entering is born outside that tree, and
//!   the filter's listener belongs to the supervisor of the session, so what the joined command runs
//!   and opens is neither decided nor recorded there. The join says so where the session has one
//!   ([`under_a_filter`]). The mounts `[fs] deny` and `readonly` are made of hold, since the join is
//!   into the cage's mount namespace.
//! - **cgroup resource limits are not shared.** `setns(CLONE_NEWCGROUP)` joins the cgroup
//!   *namespace* (the `/proc/self/cgroup` view) but not the cage's cgroup *membership*, so the
//!   attached process runs in `sbx session attach`'s own scope, outside the cage's `MemoryMax`/`TasksMax`.
//!   This is deliberate — an interactive inspection shell should not share the agent's OOM
//!   ceiling — and it is not a confinement hole (a runaway there is bounded by the host, and the
//!   security controls above are all re-applied).
//! - **the shell or command binary comes from the agent's own mount namespace** (writable in Mode B),
//!   so an agent that has tampered with its `/bin/bash` runs that — inherent to any `exec`-into-a-
//!   container. Entering an agent's environment to inspect it is the whole point; the confinement
//!   above bounds what the entered process can do, and the operation is host-initiated by the
//!   trusted user — the caged agent cannot trigger it.
//! - **the environment the shell starts from is the agent's too.** It is read out of a live in-cage
//!   process ([`enter_as_agent`]), which that process owns — an agent, never the cage's own `bwrap`,
//!   whose `environ` is the *launching* one ([`CageTarget`]): `PATH`, the proxy variables and the CA
//!   path are whatever the agent left there, not whatever bubblewrap originally set. It is passed
//!   through unfiltered on purpose — those variables are what let the entered shell resolve
//!   anything inside the cage, and stripping them would buy no confinement, because the binary they
//!   point at is the agent's either way (bullet above). What bounds the entered process is the
//!   seccomp and capability re-application, never the environment it inherits.

use std::collections::BTreeMap;
use std::ffi::CString;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::path::{Component, Path, PathBuf};

/// A handle to a running cage: a **pidfd** for one of its live processes. A pidfd plus a
/// single [`setns`](libc::setns) with a *combined* namespace mask is the only way an
/// unprivileged process can join a user namespace **and** the namespaces it owns: the
/// kernel enters them atomically, in the one internal order that works. A sequence of
/// per-namespace `setns` calls cannot — joining the user namespace first drops the very
/// capability the mnt/net/… joins require, and joining them first is refused for lack of
/// that capability, so *either* order of separate calls fails. Held across the `fork`;
/// close-on-exec (`pidfd_open` sets it), so the final `execve` closes it.
pub(super) struct CageHandle {
    pidfd: OwnedFd,
    /// The `CLONE_NEW*` flags to join: only the namespaces the cage does *not* share with us.
    mask: libc::c_int,
}

/// How the entered command connects to a terminal. A bare `sbx session attach` (interactive
/// shell) and a command run from a terminal take [`Pty`](TtyMode::Pty) — the shell owns the pty
/// slave as its controlling terminal, so job control and resize work. A command run with no
/// terminal on stdin (a pipe or a script) takes [`Inherit`](TtyMode::Inherit) — it keeps sbx's own
/// stdin/stdout/stderr, so bytes pass through clean (no pty `\n`→`\r\n` translation) for scripting.
#[derive(Clone, Copy)]
pub(super) enum TtyMode {
    /// Take this pty slave fd as the controlling terminal via `login_tty`.
    Pty(libc::c_int),
    /// Inherit sbx's own stdin/stdout/stderr descriptors unchanged.
    Inherit,
}

/// The seven namespace types, paired with their `setns` flag. Order is not significant — the
/// combined `setns(pidfd, mask)` joins them atomically in the kernel's own internal order.
const NAMESPACES: [(&str, libc::c_int); 7] = [
    ("user", libc::CLONE_NEWUSER),
    ("mnt", libc::CLONE_NEWNS),
    ("pid", libc::CLONE_NEWPID),
    ("net", libc::CLONE_NEWNET),
    ("ipc", libc::CLONE_NEWIPC),
    ("uts", libc::CLONE_NEWUTS),
    ("cgroup", libc::CLONE_NEWCGROUP),
];

/// Open a pidfd for the cage process `pid` and compute the namespace mask to join. Same uid, so
/// `pidfd_open` is permitted; the pidfd pins that exact process, so a pid reused **after** it is
/// opened can never be entered by mistake.
///
/// After it is opened, and that is the whole of what a pidfd promises. [`find_cage_target`] chose this
/// pid a moment earlier, and the pin does not cover that moment: a pid recycled between the choice
/// and the open is pinned as confidently as the right one. So the two questions that separate this
/// session's cage from everything else on the host are asked again on the pinned pid
/// ([`still_in_the_cage`]). A pid recycled into an unrelated process fails them, and an attach that
/// would otherwise have entered whatever now holds the number is refused instead.
///
/// The window it does not close is the one strictly between the choice and this re-check, which
/// needs the recycled process to satisfy both as well — that is, to be another process in a cage on
/// this same project, which is not a wrong place to attach. Closing it outright would mean
/// verifying identity *through* the descriptor rather than through `/proc/<pid>`, which the kernel
/// gives no way to do for the question being asked here.
pub(super) fn open_cage_handle(pid: u32, project: &Path) -> io::Result<CageHandle> {
    // SAFETY: `pidfd_open` with flags 0 returns a fresh owned descriptor or -1/errno.
    let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid as libc::pid_t, 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fd` is a fresh owned descriptor from `pidfd_open`, wrapped exactly once.
    let pidfd = unsafe { OwnedFd::from_raw_fd(fd as libc::c_int) };
    if !still_in_the_cage(pid, project) {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "the process chosen for this session is no longer in the session's cage",
        ));
    }
    let mask = namespaces_to_join(pid);
    Ok(CageHandle { pidfd, mask })
}

/// The `CLONE_NEW*` mask of namespaces to join: for each type, its flag **only if** the cage's
/// namespace differs from ours. A namespace the cage *shares* with us — most importantly the host
/// network namespace under `network = "shared"` — is omitted: we are already in it, and the combined
/// `setns` (which enters the user namespace in the same call) is refused if it also names a
/// namespace we already share (proven: joining a shared network namespace that way returns EPERM).
fn namespaces_to_join(pid: u32) -> libc::c_int {
    let readings = NAMESPACES.map(|(ns, flag)| {
        let ours = std::fs::read_link(format!("/proc/self/ns/{ns}")).ok();
        let theirs = std::fs::read_link(format!("/proc/{pid}/ns/{ns}")).ok();
        (
            flag,
            ours.map(|p| p.into_os_string()),
            theirs.map(|p| p.into_os_string()),
        )
    });
    join_mask(&readings)
}

/// Pure core of [`namespaces_to_join`]: OR in a flag unless the cage's namespace link equals ours.
/// When either link is unreadable, include the flag (attempt the join rather than silently skip it).
fn join_mask(
    readings: &[(
        libc::c_int,
        Option<std::ffi::OsString>,
        Option<std::ffi::OsString>,
    )],
) -> libc::c_int {
    let mut mask = 0;
    for (flag, ours, theirs) in readings {
        match (ours, theirs) {
            (Some(a), Some(b)) if a == b => {} // shared — we are already in it
            _ => mask |= flag,
        }
    }
    mask
}

/// A process of a cage's agent to join it through, and the environment that process gives the
/// command that joins.
pub(super) struct Entry {
    pub(super) pid: u32,
    pub(super) cage: CageHandle,
    pub(super) environ: Vec<u8>,
}

/// Why no process of a cage's agent can be joined through ([`enter_as_agent`]).
#[derive(Debug)]
pub(super) enum NoEntry {
    /// The process cannot be held ([`open_cage_handle`]).
    Handle(io::Error),
    /// Its environment is not one the user running sbx may read.
    Environ { pid: u32, error: io::Error },
    /// Its environment is empty, as one still starting has it, or it has exited.
    Empty,
}

/// Open the first of the agent's processes `pids` that can be held and whose environment is read
/// and holds something, the oldest first.
///
/// The oldest is the session's command, which bubblewrap starts before anything that command can
/// start, and with which the cage ends: its environment is the one the cage was launched with. It is
/// told by when it started, since a pid says nothing of an order once the numbers have wrapped.
///
/// The others are asked because a process may be impossible to read for as long as it lives. One
/// that forbids its own inspection, as `ssh-agent` and `gpg-agent` do, has an `environ` root alone
/// reads. When none can be entered, the answer is what stopped the oldest.
pub(super) fn enter_as_agent(pids: Vec<u32>, project: &Path) -> Result<Entry, NoEntry> {
    first_entered(
        oldest_first(pids, crate::session::read_start_ticks),
        |pid| {
            let cage = open_cage_handle(pid, project).map_err(NoEntry::Handle)?;
            let environ = environ_to_give(pid, read_environ(pid))?;
            Ok(Entry { pid, cage, environ })
        },
    )
}

/// `pids` from the oldest process to the newest, by the start time `started` gives; one that gives
/// none has exited, and comes last.
fn oldest_first(mut pids: Vec<u32>, started: impl Fn(u32) -> Option<u64>) -> Vec<u32> {
    pids.sort_by_cached_key(|&pid| (started(pid).unwrap_or(u64::MAX), pid));
    pids
}

/// The first of `pids` that `enter` opens, or what stopped the first of them. Pure core of
/// [`enter_as_agent`].
fn first_entered<T>(
    pids: Vec<u32>,
    mut enter: impl FnMut(u32) -> Result<T, NoEntry>,
) -> Result<T, NoEntry> {
    let mut stopped = None;
    for pid in pids {
        match enter(pid) {
            Ok(entry) => return Ok(entry),
            Err(why) => {
                stopped.get_or_insert(why);
            }
        }
    }
    Err(stopped.unwrap_or(NoEntry::Empty))
}

/// What the `environ` of `pid`, as `read`, gives a command that joins: its content, or why there is
/// none. A process that has exited says no more of its session than one that holds nothing.
fn environ_to_give(pid: u32, read: io::Result<Vec<u8>>) -> Result<Vec<u8>, NoEntry> {
    match read {
        Ok(environ) if !environ.is_empty() => Ok(environ),
        Err(error)
            if error.kind() != io::ErrorKind::NotFound
                && error.raw_os_error() != Some(libc::ESRCH) =>
        {
            Err(NoEntry::Environ { pid, error })
        }
        _ => Err(NoEntry::Empty),
    }
}

/// Read the cage environment from a live in-cage process's `/proc/<pid>/environ`
/// (NUL-separated `KEY=VALUE`) — ordinarily what bubblewrap set for the agent, its
/// PATH, proxy and CA settings. Ordinarily, not necessarily: the process it is read
/// from is one the agent owns, so the agent decides what it says — it can exec a child
/// with any environment it likes, or rewrite its own `environ` region in place. That is
/// the third residual this module names above, and it is bounded the same way: the
/// entered process is confined regardless of what it is told, and by the
/// never-in-the-cage secrets invariant no plaintext credential is there to leak.
///
/// An in-cage payload is exec'd with the cage's own environment, so an empty read is never that
/// environment: it is a process caught in its `execve`, or one started with none. A shell
/// started from nothing does not start from nothing: it falls back to the home `/etc/passwd` names
/// and keeps the launching directory, so the operator would get the cage's filesystem under the
/// host's `HOME` and cwd, which is the outcome choosing an agent over the monitor exists to prevent.
fn read_environ(pid: u32) -> io::Result<Vec<u8>> {
    std::fs::read(format!("/proc/{pid}/environ"))
}

/// Build the attached shell's environment from the agent's `environ`: keep every entry
/// verbatim except `TERM`, which is set to the attaching terminal's so rendering and
/// resize match the real terminal (the agent's recorded `TERM` may be stale). Pure, so
/// the split/override logic is unit-testable.
pub(super) fn build_env(environ: &[u8], term: Option<&str>) -> Vec<CString> {
    let mut out: Vec<CString> = environ
        .split(|&b| b == 0)
        .filter(|e| !e.is_empty() && !e.starts_with(b"TERM="))
        .filter_map(|e| CString::new(e).ok())
        .collect();
    let term = term.unwrap_or("xterm-256color");
    if let Ok(entry) = CString::new(format!("TERM={term}")) {
        out.push(entry);
    }
    out
}

/// One descendant of the session pid, with everything [`choose_cage_pids`] judges it on.
struct Candidate {
    pid: u32,
    /// The `user:[<inode>]` link of `/proc/<pid>/ns/user`; `None` once the process is gone.
    userns: Option<String>,
    /// `/proc/<pid>/comm`; `None` once the process is gone.
    comm: Option<String>,
    /// Whether this process is in the session's *own* cage rather than a sibling plugin fence —
    /// see [`in_session_cage`].
    in_session_cage: bool,
    /// Whether this process shares the host's mount namespace, which no process of a cage does —
    /// see [`choose_cage_pids`].
    host_mounts: bool,
    /// Whether this process is in the host's pid namespace, which no command of a cage is — see
    /// [`choose_cage_pids`].
    host_pids: bool,
}

/// What a session's descendants hold: an agent to enter, or only the cage's own monitor.
///
/// The two are kept apart because the monitor is not a stand-in for the payload in either of the
/// things attaching reads off it.
///
/// Its `environ` is not the cage's. Bubblewrap is exec'd with the *launching* environment and
/// passes the cage's own through the `--args` descriptor (see `argv`), which deliberately keeps
/// those values out of the argument list, so they never reach `/proc/<pid>/environ` either;
/// reading it there yields the host's `HOME` and `PATH`, and a shell started from them stands in
/// the cage's filesystem while pointing at the host's home — the one outcome this module's header
/// promises does not happen.
///
/// Its namespaces are not all the cage's either. Bubblewrap unshares the user namespace for
/// itself, which is what makes it look like a cage process here, but it creates the *pid*
/// namespace for its child and stays in the parent's. Joining the monitor therefore joins the
/// host's pid namespace, and a shell entered that way outlives the session it joined instead of
/// being killed with it.
///
/// Neither has another source to read, so a cage holding only its monitor has nothing to attach
/// to, and the caller says so rather than entering something that is only partly the cage.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum CageTarget {
    /// The cage's payload: the session's command and what it started, whose `environ` is the
    /// cage's or made from it. Never empty, in the order [`descendants`] meets them.
    Agent(Vec<u32>),
    /// The cage's own `bwrap`, or the launch's process that is still to become it, with no payload
    /// beside it — the launch is still provisioning, or the agent has exited. Still distinguished from a plugin fence, so the caller reports *this*
    /// session rather than mistaking a fence for it.
    MonitorOnly(u32),
}

/// Locate a live process *inside* the cage of session `session_pid`, whose project root is
/// `project`. The recorded pid is the cage's host-side anchor — bubblewrap on the exec path, the
/// sbx supervisor on the egress path — and the cage processes are always its descendants (verified
/// on both paths). Among the descendants, one in a *child* user namespace that carries the
/// session's project is inside the cage; the payload (not bubblewrap itself) is what a caller may
/// enter, because only its `environ` is the cage environment — see [`CageTarget`]. Returns `None`
/// if the cage has no live in-namespace process (it just exited, or the host lacks user
/// namespaces).
pub(super) fn find_cage_target(session_pid: u32, project: &Path) -> Option<CageTarget> {
    cage_target_among(descendants(session_pid, &parent_map()), project)
}

/// [`find_cage_target`] over the processes `pids`.
fn cage_target_among(pids: Vec<u32>, project: &Path) -> Option<CageTarget> {
    let host = ns_link(std::process::id(), "user")?;
    let host_mounts = ns_link(std::process::id(), "mnt");
    let host_pids = ns_link(std::process::id(), "pid");
    let candidates: Vec<Candidate> = pids
        .into_iter()
        .map(|pid| Candidate {
            pid,
            userns: ns_link(pid, "user"),
            comm: comm(pid),
            in_session_cage: in_session_cage(pid, project),
            host_mounts: host_mounts.is_some() && ns_link(pid, "mnt") == host_mounts,
            host_pids: host_pids.is_some() && ns_link(pid, "pid") == host_pids,
        })
        .collect();
    choose_cage_pids(&candidates, &host)
}

/// The processes that run in the cage of a session: its command and what it started, and sbx's own
/// forwarders beside them.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct Members {
    /// The command and what it started. A task the session runs is here too, its cage being on the
    /// same project.
    pub(crate) commands: Vec<u32>,
    /// What carries the cage's connections to the host and back ([`super::egress::is_forwarder`]).
    pub(crate) forwarders: Vec<u32>,
}

/// Those of `pids` that run in the cage of a session on `project`. A launch has other cages, each
/// with processes of its own: the session's proxy, a plugin, the network tap. None of them is here
/// ([`choose_cage_pids`]), and neither is bubblewrap.
pub(crate) fn members(pids: Vec<u32>, project: &Path) -> Members {
    let Some(CageTarget::Agent(pids)) = cage_target_among(pids, project) else {
        return Members::default();
    };
    let (forwarders, commands) = pids.into_iter().partition(|pid| {
        std::fs::read(format!("/proc/{pid}/cmdline"))
            .is_ok_and(|line| super::egress::is_forwarder(&line))
    });
    Members {
        commands,
        forwarders,
    }
}

/// The mount namespace of the cage started as the process `launched`, and the file that tells when
/// its mounts change, both open. `None` while the cage runs no command of its own yet, its mounts
/// being laid until then, and once it runs none any more.
///
/// The cage is asked for again once the two are open, as [`open_cage_handle`] does: a pid reused
/// between the choice and the open would name another process's.
pub(super) fn cage_mounts(
    launched: u32,
    project: &Path,
) -> io::Result<Option<(std::fs::File, std::fs::File)>> {
    let Some(CageTarget::Agent(pids)) = find_cage_target(launched, project) else {
        return Ok(None);
    };
    // One is enough: what is asked is the cage's, not a process's.
    match pids.first() {
        Some(&pid) => mounts_of(pid, project),
        None => Ok(None),
    }
}

/// The two files of [`cage_mounts`], of the process `pid` that was chosen in the cage on `project`.
fn mounts_of(pid: u32, project: &Path) -> io::Result<Option<(std::fs::File, std::fs::File)>> {
    let open = |name: &str| std::fs::File::open(format!("/proc/{pid}/{name}"));
    match open("ns/mnt").and_then(|ns| Ok((ns, open("mountinfo")?))) {
        Ok(files) if still_in_the_cage(pid, project) => Ok(Some(files)),
        // An error is only one of a process that is still there: what one that is ending answers
        // depends on how far it has gone.
        Err(e) if still_in_the_cage(pid, project) => Err(e),
        _ => Ok(None),
    }
}

/// Whether `pid`'s mount namespace carries `project` — the mark that tells the session's own cage
/// apart from a sibling plugin fence.
///
/// "Any descendant in a child user namespace" is not the cage. The recorded pid is the sbx
/// supervisor, and the supervisor is also the parent of every broker and signer plugin fence: each
/// of those is its own `bwrap` with its own user namespace, and a broker fence is spawned *on the
/// caged agent's request*, whenever it opens a broker connection. [`descendants`] walks the
/// highest-numbered direct child's subtree first, so a fence spawned after the payload is normally
/// reached ahead of it — which would hand the operator a shell in the credential-brokering cage the
/// design exists to keep separate, while the agent it meant to inspect stayed invisible, at a
/// moment the agent picks.
///
/// What separates them is what they mount. Every payload cage binds its project at the project's
/// own absolute path (a structural mount of `binds::build_spec`, and the same path the session
/// record stores), while a plugin fence's mounts are fixed by `resolver::cage_spec` — the host
/// `/usr`, `/proc`, `/dev`, a `/tmp` tmpfs, the plugin's own directory and its manifest's grant
/// paths — and carry no workspace.
///
/// So the mark is the project itself, not something at its path. A fence's root is a writable
/// tmpfs, where its plugin can make a directory at any path, and a link planted there pointing at
/// the project's absolute path would, followed through `/proc/<pid>/root`, resume at this process's
/// root and land on the host's project. The probe therefore resolves the path inside that process's
/// root without ever leaving it ([`project_inside`]), and compares what it finds with the project
/// by device and inode: a bind of the project is the same directory, and nothing a fence can make
/// is.
///
/// In-cage code cannot forge or drop the mark: creating a mount namespace needs `unshare`, adding a
/// mount needs `mount`, and removing this one needs `umount2` — the cage's seccomp denylist refuses
/// all three. A `[seccomp] allow` that re-permits them lets a cage drop its own mark, and `attach`
/// then finds no cage to enter. The one residual is an operator-installed plugin whose manifest
/// grants a path containing the project; its fence would then also carry the mark, which is a
/// plugin the operator chose to trust with the workspace.
fn in_session_cage(pid: u32, project: &Path) -> bool {
    use std::os::unix::fs::MetadataExt as _;
    let Ok(host) = std::fs::metadata(project) else {
        return false;
    };
    project_inside(pid, project).is_some_and(|inside| inside == (host.dev(), host.ino()))
}

/// Whether `pid`, chosen a moment ago as a process of the cage on `project`, is one still. A
/// process of the host sees the project at its path too, so the mark of [`in_session_cage`] alone
/// would take one the host gave the number to since: a cage's is in a user namespace of its own, as
/// when it was chosen ([`choose_cage_pids`]).
fn still_in_the_cage(pid: u32, project: &Path) -> bool {
    let (Some(host), Some(theirs)) = (ns_link(std::process::id(), "user"), ns_link(pid, "user"))
    else {
        return false;
    };
    theirs != host && in_session_cage(pid, project)
}

/// Whether the session `pid` belongs to runs its command under the filter of `[proc]` or `[fs]
/// scan`, which a joined command does not enter (module header). The mark is the shim the launch
/// mounts for that filter and for nothing else, read-only and in a directory of sbx's own, so the
/// cage can neither add it nor take it away.
pub(super) fn under_a_filter(pid: u32) -> bool {
    let shim = Path::new(super::proc_enforce::SHIM_CAGE_PATH);
    let (Some(dir), Some(name)) = (shim.parent(), shim.file_name()) else {
        return false;
    };
    dir_inside(pid, dir).is_some_and(|dir| lstat_at(&dir, name).is_ok())
}

/// The device and inode of the directory at `project` inside `pid`'s own root ([`dir_inside`]).
fn project_inside(pid: u32, project: &Path) -> Option<(u64, u64)> {
    use std::os::unix::fs::MetadataExt as _;
    let meta = std::fs::File::from(dir_inside(pid, project)?)
        .metadata()
        .ok()?;
    Some((meta.dev(), meta.ino()))
}

/// The directory at `path` inside `pid`'s own root, resolved without
/// leaving that root: `openat2` with `RESOLVE_IN_ROOT` reads `..` and an absolute link as that
/// root's, which is how the process itself would read them, and refuses the `/proc` links that
/// jump elsewhere. A kernel without `openat2` (before 5.6) has the path walked one component at a
/// time instead, and any link on it refused. `None` when the path is not there, not a directory,
/// or cannot be read.
fn dir_inside(pid: u32, path: &Path) -> Option<OwnedFd> {
    const DIR: libc::c_int = libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC;
    let root = open_dir_path(Path::new(&format!("/proc/{pid}/root"))).ok()?;
    let components: Vec<&std::ffi::OsStr> = path
        .components()
        .filter_map(|c| match c {
            Component::Normal(name) => Some(name),
            _ => None,
        })
        .collect();
    let relative = match components.is_empty() {
        true => PathBuf::from("."),
        false => components.iter().collect(),
    };
    match open_in_root(&root, &relative, DIR) {
        Ok(dir) => Some(dir),
        Err(e) if e.raw_os_error() == Some(libc::ENOSYS) => walk_without_links(root, &components),
        Err(_) => None,
    }
}

/// The directory at `path`, held by `O_PATH` as a root to resolve beneath ([`open_in_root`]).
pub(in crate::sandbox) fn open_dir_path(path: &Path) -> io::Result<OwnedFd> {
    held_by_path(path, libc::O_DIRECTORY)
}

/// The entry at `path`, held by `O_PATH`, a symbolic link at its end being the entry. Nothing of the
/// file is opened: one that cannot be read, a FIFO nobody writes to or a device is held as any other
/// is.
pub(in crate::sandbox) fn hold_entry(path: &Path) -> io::Result<OwnedFd> {
    held_by_path(path, libc::O_NOFOLLOW)
}

/// What `path` names, opened with `O_PATH` and `more`.
///
/// By the syscall rather than through `OpenOptions::custom_flags`, which masks `O_PATH` out on musl,
/// the target this binary ships as ([`crate::sandbox::forward::dial_cage_socket`] says how).
fn held_by_path(path: &Path, more: libc::c_int) -> io::Result<OwnedFd> {
    use std::os::unix::ffi::OsStrExt as _;
    let path = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "a path holding a NUL"))?;
    // SAFETY: `open` reads the NUL-terminated path and returns a fresh descriptor or -1.
    let fd = unsafe { libc::open(path.as_ptr(), libc::O_PATH | libc::O_CLOEXEC | more) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the descriptor `open` returned above, owned from here on.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// The status of `name` in the directory `dir`, the link itself if it is one.
pub(in crate::sandbox) fn lstat_at(
    dir: &OwnedFd,
    name: &std::ffi::OsStr,
) -> io::Result<libc::stat> {
    use std::os::unix::ffi::OsStrExt as _;
    let name = CString::new(name.as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "a name holding a NUL"))?;
    let mut stat = std::mem::MaybeUninit::<libc::stat>::uninit();
    // SAFETY: `dir` is a live descriptor, `name` is NUL-terminated, and `stat` is a buffer of the
    // structure's size that the call fills.
    let rc = unsafe {
        libc::fstatat(
            dir.as_raw_fd(),
            name.as_ptr(),
            stat.as_mut_ptr(),
            libc::AT_SYMLINK_NOFOLLOW,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fstatat` returned 0, so it filled the buffer.
    Ok(unsafe { stat.assume_init() })
}

/// How long a resolution answered `EAGAIN` is made again before that answer stands, once it was
/// made [`MOVING_TRIES`] times ([`again_while_moving`]).
pub(in crate::sandbox) const MOVING_BUDGET: std::time::Duration =
    std::time::Duration::from_millis(20);

/// How many tries [`again_while_moving`] makes however long they take. A process that is suspended,
/// or that waits for a processor, can spend [`MOVING_BUDGET`] between two of them.
const MOVING_TRIES: u32 = 40;

/// How many tries [`again_while_moving`] makes at once before it pauses between two.
const MOVING_AT_ONCE: u32 = 4;

/// The pause between two tries once [`MOVING_AT_ONCE`] have been made.
const MOVING_PAUSE: std::time::Duration = std::time::Duration::from_micros(50);

/// `resolve` made again while it answers `EAGAIN`, until [`MOVING_BUDGET`] is spent and
/// [`MOVING_TRIES`] are made.
///
/// A resolution confined beneath a root (`RESOLVE_IN_ROOT`) answers `EAGAIN` when a `..` it crossed
/// may have moved under it: the kernel checks it against every rename and every mount made while
/// the walk ran, anywhere on the host, both being counted globally rather than per namespace
/// (`openat2(2)`). A rename settles within a try or two. The teardown of a mount namespace lands
/// one change per mount it held, back to back, and every such walk meets `EAGAIN` for as long as it
/// lasts, which grows with the namespace. So the bound is a time and not only a number of tries: a
/// few tries at once, then one after each pause, until both are spent, after which the `EAGAIN`
/// stands and the caller refuses. The budget outlasts the teardown of a namespace of several
/// thousand mounts, and a host that never stops moving costs each such resolution that long before
/// the refusal.
///
/// `elapsed` and `pause` are the clock, passed in so the bound is exercised without waiting on it;
/// [`again_while_the_host_moves`] runs on the real one.
pub(in crate::sandbox) fn again_while_moving<T>(
    mut resolve: impl FnMut() -> Result<T, libc::c_int>,
    mut elapsed: impl FnMut() -> std::time::Duration,
    mut pause: impl FnMut(std::time::Duration),
) -> Result<T, libc::c_int> {
    let mut tries = 0u32;
    loop {
        tries += 1;
        match resolve() {
            Err(libc::EAGAIN) if tries < MOVING_TRIES || elapsed() < MOVING_BUDGET => {
                if tries >= MOVING_AT_ONCE {
                    pause(MOVING_PAUSE);
                }
            }
            answer => return answer,
        }
    }
}

/// [`again_while_moving`] on the real clock, counted from the first try.
fn again_while_the_host_moves<T>(
    resolve: impl FnMut() -> Result<T, libc::c_int>,
) -> Result<T, libc::c_int> {
    let start = std::time::Instant::now();
    again_while_moving(resolve, || start.elapsed(), std::thread::sleep)
}

/// Open `relative` beneath the directory `root` as a process whose root `root` is would: `openat2`
/// with `RESOLVE_IN_ROOT` reads `..` and an absolute link as that root's, never the host's, and
/// `RESOLVE_NO_MAGICLINKS` refuses the `/proc` links that jump elsewhere. `flags` are the open
/// flags. The kernel's own error comes back as it is, `ENOSYS` included on a kernel without
/// `openat2` (before 5.6), so each caller decides what it does without one; an `EAGAIN`, which the
/// kernel answers while renames or mounts land on the host, is asked again for a while first
/// ([`again_while_the_host_moves`]).
pub(in crate::sandbox) fn open_in_root(
    root: &OwnedFd,
    relative: &Path,
    flags: libc::c_int,
) -> io::Result<OwnedFd> {
    use std::os::unix::ffi::OsStrExt as _;
    let relative = CString::new(relative.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "a path holding a NUL"))?;
    // `struct open_how`: the open flags, the mode, the resolution flags.
    let how: [u64; 3] = [
        flags as u64,
        0,
        libc::RESOLVE_IN_ROOT | libc::RESOLVE_NO_MAGICLINKS,
    ];
    again_while_the_host_moves(|| {
        // SAFETY: `openat2` reads the path and the three-word `open_how` it is handed with that
        // structure's size, and returns a fresh descriptor or -1.
        let fd = unsafe {
            libc::syscall(
                libc::SYS_openat2,
                root.as_raw_fd(),
                relative.as_ptr(),
                how.as_ptr(),
                std::mem::size_of_val(&how),
            )
        };
        if fd >= 0 {
            // SAFETY: the descriptor `openat2` returned, owned from here on.
            return Ok(unsafe { OwnedFd::from_raw_fd(fd as libc::c_int) });
        }
        Err(io::Error::last_os_error()
            .raw_os_error()
            .unwrap_or(libc::EIO))
    })
    .map_err(io::Error::from_raw_os_error)
}

/// The directory `components` name beneath `root`, opened one component at a time with every link
/// refused: [`project_inside`]'s resolution on a kernel without `openat2`. A function of its own so
/// it is exercised on a kernel that has `openat2`, where [`project_inside`] never reaches it.
fn walk_without_links(root: OwnedFd, components: &[&std::ffi::OsStr]) -> Option<OwnedFd> {
    use std::os::unix::ffi::OsStrExt as _;
    const DIR: libc::c_int = libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC;
    let mut dir = root;
    for name in components {
        let name = CString::new(name.as_bytes()).ok()?;
        // SAFETY: `openat` reads the NUL-terminated component beneath the live `dir` and returns a
        // fresh descriptor or -1; `O_NOFOLLOW` with `O_DIRECTORY` refuses a link.
        let next = unsafe { libc::openat(dir.as_raw_fd(), name.as_ptr(), DIR | libc::O_NOFOLLOW) };
        if next < 0 {
            return None;
        }
        // SAFETY: the descriptor `openat` returned, owned from here on.
        dir = unsafe { OwnedFd::from_raw_fd(next) };
    }
    Some(dir)
}

/// Pick the cage processes from the candidates: skip any in the host user namespace (`host_userns`)
/// and any that is not in this session's own cage ([`in_session_cage`]), take the processes left
/// that are neither `bwrap`, nor on the host's mounts, nor in the host's pid namespace as the
/// payload, and report one of those as a monitor — never as a payload — if that is all there is.
/// Pure.
///
/// A process in a child user namespace that still shares the host's mount namespace is part of the
/// launch, not the cage. The network-namespace holder's configurer ([`super::netns`]) joins the
/// user namespace that owns the cage's network namespace to configure it, and stays there as the
/// capture tap's parent for the whole session. It is root of that user namespace looking at the
/// host's files, so it carries the project the way the cage does, and its `environ` is the
/// launching one: entered, it would give a shell on the host's filesystem under the host's `HOME`.
///
/// `bwrap` is told by its name, and not as the init of the cage's pid namespace, because that init
/// is not the only one: the process that becomes the command is a `bwrap` too until its `execve`,
/// with the launching environment still its own. A cage whose every process takes that name is
/// reported as one with nothing to enter.
///
/// One in the host's pid namespace is part of the launch too, on the cage's mounts or not: every
/// command of a cage runs in the pid namespace bubblewrap makes for it. The keeper of the `[fs]`
/// masks ([`super::maskkeeper`]) joins the cage's user and mount namespaces and stays in the host's.
fn choose_cage_pids(candidates: &[Candidate], host_userns: &str) -> Option<CageTarget> {
    let mut agent = Vec::new();
    let mut monitor = None;
    for candidate in candidates {
        let Some(userns) = &candidate.userns else {
            continue;
        };
        if userns == host_userns || !candidate.in_session_cage {
            continue;
        }
        if candidate.comm.as_deref() != Some("bwrap")
            && !candidate.host_mounts
            && !candidate.host_pids
        {
            agent.push(candidate.pid);
        } else {
            monitor.get_or_insert(candidate.pid);
        }
    }
    match agent.is_empty() {
        false => Some(CageTarget::Agent(agent)),
        true => monitor.map(CageTarget::MonitorOnly),
    }
}

/// The `<kind>:[<inode>]` link string of `/proc/<pid>/ns/<kind>`, used to tell a cage's child
/// user namespace, and its own mount namespace, apart from the host's. `None` if the process is
/// gone.
fn ns_link(pid: u32, kind: &str) -> Option<String> {
    std::fs::read_link(format!("/proc/{pid}/ns/{kind}"))
        .ok()
        .map(|p| p.to_string_lossy().into_owned())
}

/// The process command name from `/proc/<pid>/comm` (trimmed of its trailing newline).
fn comm(pid: u32) -> Option<String> {
    crate::session::proc_text(format!("/proc/{pid}/comm"))
        .ok()
        .map(|s| s.trim_end().to_string())
}

/// Every live pid → its parent pid, read from `/proc/<pid>/stat`. The parent is the
/// field after the `(comm)` group, so parsing starts past the last `)` — robust to a
/// `comm` containing spaces or parentheses.
fn parent_map() -> BTreeMap<u32, u32> {
    let mut map = BTreeMap::new();
    let Ok(entries) = std::fs::read_dir("/proc") else {
        return map;
    };
    for entry in entries.flatten() {
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|s| s.parse::<u32>().ok())
        else {
            continue;
        };
        if let Some(ppid) = read_ppid(pid) {
            map.insert(pid, ppid);
        }
    }
    map
}

/// Parse the parent pid from a process's `/proc/<pid>/stat`.
pub(in crate::sandbox) fn read_ppid(pid: u32) -> Option<u32> {
    let stat = crate::session::proc_text(format!("/proc/{pid}/stat")).ok()?;
    let after_comm = &stat[stat.rfind(')')? + 1..];
    // Fields after `)`: state, ppid, … — ppid is the second whitespace token.
    after_comm.split_whitespace().nth(1)?.parse().ok()
}

/// Every descendant pid of `root` (excluding `root`), by a depth-first walk over the parent map:
/// the pids waiting are a stack, so the highest-numbered child's subtree comes out first, which is
/// the order [`in_session_cage`] reasons about. Pure over its input, so the tree walk is
/// unit-testable.
fn descendants(root: u32, parents: &BTreeMap<u32, u32>) -> Vec<u32> {
    let mut children: BTreeMap<u32, Vec<u32>> = BTreeMap::new();
    for (&pid, &ppid) in parents {
        children.entry(ppid).or_default().push(pid);
    }
    let mut out = Vec::new();
    let mut queue: Vec<u32> = children.get(&root).cloned().unwrap_or_default();
    while let Some(pid) = queue.pop() {
        out.push(pid);
        if let Some(kids) = children.get(&pid) {
            queue.extend(kids);
        }
    }
    out
}

/// A step of the join. One that fails ends the attach with `125` before anything of the cage's has
/// run, and is what the process that failed reports ([`refuse`]), since that code can also be the
/// joined command's own.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
enum Step {
    Undumpable,
    Join,
    Tie,
    Fork,
    Terminal,
    Session,
    Privileges,
    Capabilities,
    Seccomp,
}

impl Step {
    const ALL: [Step; 9] = [
        Step::Undumpable,
        Step::Join,
        Step::Tie,
        Step::Fork,
        Step::Terminal,
        Step::Session,
        Step::Privileges,
        Step::Capabilities,
        Step::Seccomp,
    ];

    /// What could not be done, to follow "cannot".
    fn attempted(self) -> &'static str {
        match self {
            Step::Undumpable => "hide the joining process from the cage",
            Step::Join => "join the cage's namespaces",
            Step::Tie => "tie the command to this process",
            Step::Fork => "start a process in the cage",
            Step::Terminal => "give the command its terminal",
            Step::Session => "leave this terminal's session",
            Step::Privileges => "set `no_new_privs`",
            Step::Capabilities => "drop the capabilities the join gave",
            Step::Seccomp => "install the cage's seccomp filter",
        }
    }
}

/// The pipe a join that fails says why on. Both ends are close-on-exec, so the command the join ends
/// in holds neither.
pub(super) struct JoinReport {
    read: std::fs::File,
    write: OwnedFd,
}

impl JoinReport {
    pub(super) fn new() -> io::Result<Self> {
        let mut fds = [0 as libc::c_int; 2];
        // SAFETY: `pipe2` fills the two-element array. Non-blocking, so reading a pipe a process
        // still holds open answers "nothing" rather than waiting for it.
        if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC | libc::O_NONBLOCK) } != 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: the two descriptors `pipe2` just returned, each owned once from here on.
        let (read, write) = unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) };
        Ok(Self {
            read: read.into(),
            write,
        })
    }

    /// The end the joining processes write, for [`enter_and_exec`].
    pub(super) fn write_end(&self) -> libc::c_int {
        self.write.as_raw_fd()
    }

    /// Which step failed and why, once the join has ended; `None` when every step was taken, and the
    /// exit code is the command's.
    pub(super) fn failure(mut self) -> Option<String> {
        use std::io::Read as _;
        let mut said = [0u8; REPORT_LEN];
        self.read.read_exact(&mut said).ok()?;
        failure_text(said)
    }
}

/// A report: the step, then the errno, in the byte order of the machine both ends run on.
const REPORT_LEN: usize = 1 + std::mem::size_of::<libc::c_int>();

/// A report in words, or `None` for one that names no step.
fn failure_text(said: [u8; REPORT_LEN]) -> Option<String> {
    let step = Step::ALL.into_iter().find(|step| *step as u8 == said[0])?;
    let errno = libc::c_int::from_ne_bytes(said[1..].try_into().ok()?);
    Some(format!(
        "cannot {}: {}",
        step.attempted(),
        io::Error::from_raw_os_error(errno)
    ))
}

/// End the join at `step`, saying so on `report` with the errno the failed call left.
///
/// # Safety
///
/// Async-signal-safe: one `write` of a stack buffer, then `_exit`.
unsafe fn refuse(report: libc::c_int, step: Step) -> ! {
    // SAFETY: `errno` is this thread's own; the write reads a live stack buffer of the length given,
    // and a report that cannot be written leaves the exit code to speak alone.
    unsafe {
        let errno = (*libc::__errno_location()).to_ne_bytes();
        let said = [step as u8, errno[0], errno[1], errno[2], errno[3]];
        libc::write(report, said.as_ptr().cast(), said.len());
        libc::_exit(125)
    }
}

/// Enter the cage's namespaces and `exec` the confined shell. Called between `fork` and
/// `exec` in the pty supervisor's child; **never returns** (execs the shell in a
/// grandchild, then `_exit`s with its status, or `_exit`s on any failure).
///
/// # Safety
///
/// Async-signal-safe: after the `fork` inside, only raw syscalls and the prebuilt
/// `filters`/`argv`/`envp` are touched — no allocation, no locks. `tty` selects the
/// controlling-terminal setup ([`TtyMode`]); `argv`/`envp` are NUL-terminated C string
/// arrays that outlive the call. `report` is [`JoinReport::write_end`], and `client` the pid of the
/// process that forked this one.
pub(super) unsafe fn enter_and_exec(
    cage: &CageHandle,
    filters: &[Vec<u8>],
    tty: TtyMode,
    argv: *const *const libc::c_char,
    envp: *const *const libc::c_char,
    report: libc::c_int,
    client: libc::pid_t,
) -> ! {
    // SAFETY: the caller upholds this function's own contract above — it runs in a freshly forked
    // child that will `exec` — so every call below is a raw syscall on state prepared before the
    // fork (`cage`'s pidfd, `filters`, `argv`, `envp`), and no path leaves the block except `_exit`
    // or the `exec` in the grandchild.
    unsafe {
        // Not dumpable from here on, which the fork below hands to the process born in the cage
        // (module header). Before the join, because the join is what puts a process the cage can
        // name in the cage's pid namespace; the `execve` at the end sets the flag again for the
        // command alone.
        if libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) != 0 {
            refuse(report, Step::Undumpable);
        }
        // One atomic join of every cage namespace we do not already share — *including* the
        // user namespace — through the pidfd. The kernel orders the user-namespace entry
        // internally so the capability to enter the mnt/net/… namespaces it owns is held at
        // the right instant, which a sequence of per-namespace `setns` calls cannot reproduce.
        let mask = cage.mask;
        let pidfd = cage.pidfd.as_raw_fd();
        if libc::setns(pidfd, mask) != 0 {
            // The combined join is atomic, so a cage without a cgroup namespace (or one that
            // refuses that single join) would fail the whole call; retry without it — the
            // cgroup namespace only changes a cosmetic `/proc/self/cgroup` view.
            if libc::setns(pidfd, mask & !libc::CLONE_NEWCGROUP) != 0 {
                refuse(report, Step::Join);
            }
        }
        // A command with no terminal of its own ends with the `sbx session attach` that ran it. On
        // a pty the hangup does that, and leaves the shell the time to end as it wants; with
        // inherited stdio the command is in a session of its own, where neither a Ctrl+C in the
        // terminal nor a signal sent to sbx reaches it, so each of the two processes is tied to the
        // one above it. `alive` is how the second knows the first is still there: it is in another
        // pid namespace, where `getppid` answers 0 whatever became of it. Its write end is held by
        // this process alone, so the read end hangs up when this process is gone. All of it after
        // the join, whose change of credentials clears the tie.
        let mut alive = [-1 as libc::c_int; 2];
        if matches!(tty, TtyMode::Inherit)
            && (!super::tied::dies_with(client)
                || libc::pipe2(alive.as_mut_ptr(), libc::O_CLOEXEC) != 0)
        {
            refuse(report, Step::Tie);
        }
        // Fork so the shell runs *in* the cage's pid namespace (a `setns` into a pid
        // namespace only moves the caller's future children into it).
        // Both failures above this point are the attach never reaching the command: `125`, the
        // number the launch path spells `CAGE_NEVER_STARTED`, rather than one of the two the shell
        // convention keeps for what the cage answers about the program itself. The two below are a
        // different case and take a different answer.
        let child = libc::fork();
        if child < 0 {
            refuse(report, Step::Fork);
        }
        if child == 0 {
            confine_and_exec(filters, tty, argv, envp, report, alive);
        }
        // The shell's parent stays inside the cage's mount/net/ipc/uts namespaces, holding
        // everything the `setns` granted, for as long as the attach lasts — so empty its
        // capability sets too. It has to happen *after* the fork: emptying the effective set
        // before it would take CAP_SETPCAP away from the child, whose own bounding-set drop needs
        // it. The child is killed rather than left behind if the drop fails, because a supervisor
        // that exits would orphan a live shell inside the cage.
        if !drop_all_capabilities() {
            libc::kill(child, libc::SIGKILL);
            refuse(report, Step::Capabilities);
        }
        // Parent of the shell: reap it and mirror its exit status up to the pty supervisor.
        //
        // From here the shell has been started, so neither of the answers above fits: `125` would
        // say nothing ran when something did. A reap that fails outright leaves its fate unknown,
        // and `1` is what this repository already answers to a status it cannot read — see the
        // translation below, which is `pty::exit_code`'s own last arm.
        let mut status: libc::c_int = 0;
        loop {
            if libc::waitpid(child, &mut status, 0) >= 0 {
                break;
            }
            if *libc::__errno_location() != libc::EINTR {
                libc::_exit(1);
            }
        }
        // Through the one definition of that translation rather than a second copy of it: this was
        // a copy, and its last arm disagreed with the original — `126` for a status that is neither
        // an exit nor a signal, where `pty::exit_code` answers `1`. `exit_code` reads the integer
        // with libc's own macros and allocates nothing, so it is safe on this side of the fork.
        libc::_exit(super::pty::exit_code(status));
    }
}

/// The grandchild: set up the terminal per [`TtyMode`], re-apply the cage's confinement,
/// and exec the command. Never returns.
///
/// # Safety
///
/// Async-signal-safe (raw syscalls only). Must run in the process that will `exec` the
/// command — i.e. after the pid-namespace fork in [`enter_and_exec`].
unsafe fn confine_and_exec(
    filters: &[Vec<u8>],
    tty: TtyMode,
    argv: *const *const libc::c_char,
    envp: *const *const libc::c_char,
    report: libc::c_int,
    alive: [libc::c_int; 2],
) -> ! {
    // SAFETY: the caller upholds this function's contract above — this is the process that will
    // `exec`, after the pid-namespace fork — so only raw syscalls run here. `argv` and `envp` are
    // the NUL-terminated arrays the caller keeps alive across the call, and `filters` holds the
    // filter programs installed below.
    unsafe {
        // Preparing the terminal is the first of this fork's setup steps, and it ends the attach
        // the way the ones below it do: `125`, never `126` or `127`. Those two are the shell
        // convention for what the *cage* answers about the program it was asked to run ("found but
        // not executable", "not found"), and the `execve` at the end of this function gives the
        // second of them its real meaning. A terminal that could not be taken is not an answer
        // about the program — nothing ran — and reporting it as `127` said the cage had looked for
        // the command and not found it, which is the one reading that sends a caller after the
        // wrong thing. `125` is what the launch path spells `CAGE_NEVER_STARTED` and what `sbx task
        // run` already documents for a refusal that ran nothing.
        match tty {
            // setsid + make the pty slave our controlling terminal + dup it onto stdio — the
            // same `login_tty` the an interactive `sbx run` supervisor uses, so job control works inside.
            TtyMode::Pty(slave) => {
                if libc::login_tty(slave) != 0 {
                    refuse(report, Step::Terminal);
                }
            }
            // A non-interactive command: keep sbx's own stdin/stdout/stderr so bytes pass through
            // unmodified (no pty line translation). The stdio is inherited; the **session** is not.
            //
            // A controlling terminal is a property of the session and survives `fork`, so without
            // this the joined process kept `sbx session attach`'s own ctty. `--dev /dev` gives the
            // cage `/dev/tty`, the 5:0 device that resolves to the opener's controlling terminal
            // whatever the mount namespace, so in-cage code could open it, read the user's
            // keystrokes, write to it and drive its termios — and keep it after sbx exited. Nothing
            // in the seccomp filter closes that: it refuses `TIOCSTI`, which is a different attack
            // on the same device.
            //
            // Every other launch path leaves the session for this reason (`argv.rs` emits
            // `--new-session`), and its one documented exception is the private pty above, where
            // `login_tty` does the `setsid` itself. Fatal on failure, like the confinement steps
            // below — and with their exit code, which is what "like" had always claimed and not
            // what this reported: entering without leaving the session is entering unconfined in
            // this respect.
            TtyMode::Inherit => {
                if libc::setsid() < 0 {
                    refuse(report, Step::Session);
                }
            }
        }
        // The signal state a program starts from, which this fork of sbx does not have: its
        // runtime ignores `SIGPIPE`, and the mask is the forking thread's.
        super::memfd::default_signals_across_exec();
        // Re-apply the cage confinement — NONE of it survived `setns`. `no_new_privs`
        // before seccomp: an unprivileged filter install requires it.
        if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
            refuse(report, Step::Privileges);
        }
        // Empty every capability set. The `setns` into the cage's user namespace granted this
        // process a full permitted, effective and bounding set there, and `no_new_privs` does not
        // undo that (module header), so these drops — not the `prctl` above — are what makes the
        // exec'd command no more privileged than the agent. Order is forced: the bounding set is
        // `X` in the kernel's `pP' = X & fP`, so it must go before the permitted set that carries
        // the CAP_SETPCAP the drop itself requires.
        //
        // Every failure is fatal. A capability number this kernel does not define answers `EINVAL`
        // and is simply past the end of the set; anything else is a failure to confine, and
        // confining is the precondition of entering at all.
        let mut cap: libc::c_int = 0;
        while cap <= 63 {
            if libc::prctl(libc::PR_CAPBSET_DROP, cap as libc::c_ulong, 0, 0, 0) != 0
                && *libc::__errno_location() != libc::EINVAL
            {
                refuse(report, Step::Capabilities);
            }
            cap += 1;
        }
        if libc::prctl(
            libc::PR_CAP_AMBIENT,
            libc::PR_CAP_AMBIENT_CLEAR_ALL as libc::c_ulong,
            0,
            0,
            0,
        ) != 0
        {
            refuse(report, Step::Capabilities);
        }
        if !drop_all_capabilities() {
            refuse(report, Step::Capabilities);
        }
        // Tied to the process above ([`enter_and_exec`]), after the last change of credentials. The
        // order closes the gap: a parent that ended before the call sends nothing, and has already
        // hung up `alive`.
        if matches!(tty, TtyMode::Inherit) {
            libc::close(alive[1]);
            let mut parent = libc::pollfd {
                fd: alive[0],
                events: 0,
                revents: 0,
            };
            if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0) != 0
                || libc::poll(&mut parent, 1, 0) != 0
            {
                refuse(report, Step::Tie);
            }
        }
        // The seccomp denylist — the other re-application the confinement rests on: this refuses
        // the mount/namespace/ptrace family the confined agent cannot call.
        if !super::seccomp::install_filters(filters) {
            refuse(report, Step::Seccomp);
        }
        libc::execve(*argv, argv, envp);
        // Only reached if execve failed (e.g. the cage's /bin/bash is gone).
        libc::_exit(127);
    }
}

/// Empty the calling thread's permitted, effective and inheritable capability sets, reporting
/// whether the kernel accepted the call.
///
/// Both processes on the attach path call it, and not for symmetry with the cage: entering a user
/// namespace makes a process fully capable *in that namespace*, so the join itself is what grants
/// the privilege being taken away here. Lowering one's own sets never requires a capability, so the
/// only way this fails is an ABI the kernel does not recognise — which is why each caller treats a
/// failure as a reason to refuse the attach rather than as a best-effort miss.
///
/// # Safety
///
/// Async-signal-safe: one `capset` syscall over two stack buffers, no allocation and no locks, so
/// it may be called between `fork` and `exec`.
unsafe fn drop_all_capabilities() -> bool {
    /// `_LINUX_CAPABILITY_VERSION_3`: the 64-capability ABI, which splits each set across two
    /// 32-bit words. Version 1 covers only the first 32 and the kernel answers `EINVAL` for it on
    /// a modern header, so the version word is not a formality.
    const CAPABILITY_VERSION_3: u32 = 0x2008_0522;

    // `struct __user_cap_header_struct { __u32 version; int pid; }` — pid 0 meaning this thread —
    // followed by two `struct __user_cap_data_struct { __u32 effective, permitted, inheritable; }`,
    // the low half of each set first. Written as plain words because Rust only ever fills them in:
    // every field is read by the kernel, none by this crate.
    let mut header: [u32; 2] = [CAPABILITY_VERSION_3, 0];
    let data: [u32; 6] = [0; 6];
    // SAFETY: both buffers are live for the call and sized exactly as the version-3 ABI above
    // requires. The header is passed mutably because a kernel that rejects the version writes the
    // one it prefers back into that word before answering `EINVAL`.
    unsafe { libc::syscall(libc::SYS_capset, header.as_mut_ptr(), data.as_ptr()) == 0 }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The walk to a cage's payload passes through every process, whatever its name holds: one it
    /// could not read hid the ones below it.
    #[test]
    fn a_process_is_walked_whatever_bytes_its_name_holds() {
        let named = crate::testutil::Named::cut_mid_letter();
        assert_eq!(read_ppid(named.pid), Some(std::process::id()));
        assert!(comm(named.pid).is_some());
    }

    /// A process of the host is no process of a cage, though it sees the project at its path: what
    /// the host gave a cage's number to is refused, rather than joined.
    #[test]
    fn a_process_of_the_host_is_not_taken_for_one_of_the_cage() {
        let project = crate::testutil::TmpDir::new();
        let project = project.path().canonicalize().unwrap();
        let me = std::process::id();
        assert!(in_session_cage(me, &project), "calibration");
        let why = open_cage_handle(me, &project)
            .err()
            .expect("this process is in no cage");
        assert!(
            why.to_string().contains("no longer in the session's cage"),
            "{why}"
        );
        assert!(mounts_of(me, &project).unwrap().is_none());
    }

    /// A clock that moves only when [`again_while_moving`] pauses, and the tries made before each
    /// pause.
    struct StillClock {
        now: std::cell::Cell<std::time::Duration>,
        paused_after: std::cell::RefCell<Vec<u32>>,
        tries: std::cell::Cell<u32>,
    }

    impl StillClock {
        fn new() -> Self {
            StillClock {
                now: std::cell::Cell::new(std::time::Duration::ZERO),
                paused_after: std::cell::RefCell::new(Vec::new()),
                tries: std::cell::Cell::new(0),
            }
        }

        /// `answer` for the try it is given, counted, and refused past a million tries so a loop
        /// that never ends fails rather than hangs.
        fn resolve<T>(
            &self,
            answer: impl Fn(u32) -> Result<T, libc::c_int>,
        ) -> Result<T, libc::c_int> {
            again_while_moving(
                || {
                    self.tries.set(self.tries.get() + 1);
                    assert!(
                        self.tries.get() < 1_000_000,
                        "the resolution is never given up"
                    );
                    answer(self.tries.get())
                },
                || self.now.get(),
                |pause| {
                    self.paused_after.borrow_mut().push(self.tries.get());
                    self.now.set(self.now.get() + pause);
                },
            )
        }
    }

    /// A resolution answered `EAGAIN` is made again past any number of tries while the budget
    /// lasts: the teardown of a mount namespace keeps every confined `..` answered so for longer
    /// than a count of quick tries covers, and those tries are made at once first, then after a
    /// pause each.
    #[test]
    fn a_resolution_answered_eagain_is_made_again_past_any_count_within_the_budget() {
        let clock = StillClock::new();
        let answer = clock.resolve(|tries| {
            if tries <= 40 {
                Err(libc::EAGAIN)
            } else {
                Ok(tries)
            }
        });
        assert_eq!(answer, Ok(41), "the forty-first try reaches the file");
        let paused_after = clock.paused_after.borrow();
        assert_eq!(
            *paused_after,
            (MOVING_AT_ONCE..=40).collect::<Vec<_>>(),
            "tries made at once, then one after each pause"
        );
        assert!(
            clock.now.get() < MOVING_BUDGET,
            "and all of it within the budget"
        );
    }

    /// A resolution that keeps answering `EAGAIN` is given up once the budget is spent, and that
    /// answer is the one returned.
    #[test]
    fn a_resolution_answered_eagain_without_end_is_given_up_once_the_budget_is_spent() {
        let clock = StillClock::new();
        let answer = clock.resolve(|_| Err::<(), _>(libc::EAGAIN));
        assert_eq!(answer, Err(libc::EAGAIN));
        let spent = clock.now.get();
        assert!(
            spent >= MOVING_BUDGET && spent < MOVING_BUDGET + MOVING_PAUSE,
            "given up at the first try past the budget: {spent:?}"
        );
    }

    /// The time its process was kept waiting is not time the resolution had: one answered `EAGAIN`
    /// is made again after it, as many times as it always is and no more.
    #[test]
    fn a_resolution_is_made_again_however_long_its_process_was_kept_waiting() {
        for reached_at in [2, MOVING_TRIES, MOVING_TRIES + 1] {
            let clock = StillClock::new();
            let answer = clock.resolve(|tries| {
                clock.now.set(clock.now.get() + MOVING_BUDGET);
                if tries < reached_at {
                    Err(libc::EAGAIN)
                } else {
                    Ok(tries)
                }
            });
            let reached = (reached_at <= MOVING_TRIES).then_some(reached_at);
            assert_eq!(answer, reached.ok_or(libc::EAGAIN), "{reached_at}");
            assert_eq!(clock.tries.get(), reached_at.min(MOVING_TRIES));
        }
    }

    /// Any answer but `EAGAIN` is the resolution's, returned from the try that gave it.
    #[test]
    fn a_resolution_answered_otherwise_is_not_made_again() {
        let clock = StillClock::new();
        assert_eq!(
            clock.resolve(|_| Err::<(), _>(libc::ENOENT)),
            Err(libc::ENOENT)
        );
        assert_eq!(clock.tries.get(), 1);
        assert!(clock.paused_after.borrow().is_empty());
    }

    /// A resolution beneath a root through a `..` is made again while the host renames, and reaches
    /// what it names: the lookups a launch makes in an image and under its binds go through it.
    #[test]
    fn a_resolution_beneath_a_root_through_a_dot_dot_is_made_again_while_the_host_renames() {
        let dir = crate::testutil::TmpDir::new();
        std::fs::create_dir_all(dir.join("a/b")).expect("make the tree");
        std::fs::write(dir.join("x"), "x\n").expect("write the file");
        let root = open_dir_path(dir.path()).expect("the root");
        let climbed = Path::new("a/b/../../x");
        let refused = crate::testutil::while_renaming_in(dir.path(), || {
            (0..3000)
                .filter_map(|_| open_in_root(&root, climbed, libc::O_PATH | libc::O_CLOEXEC).err())
                .map(|e| e.raw_os_error())
                .collect::<Vec<_>>()
        });
        assert!(
            refused.is_empty(),
            "every resolution reaches the file: {refused:?}"
        );
    }

    /// The walk a kernel without `openat2` takes reaches the directory a real path names, the same
    /// one by device and inode, and refuses a path any of whose components is a link, wherever the
    /// link points.
    #[test]
    fn the_walk_without_openat2_follows_no_link() {
        use std::os::unix::fs::MetadataExt as _;
        let dir = crate::testutil::TmpDir::new();
        std::fs::create_dir_all(dir.join("work/api")).expect("a project");
        std::os::unix::fs::symlink("work", dir.join("linked")).expect("a link to a directory");
        let walk = |path: &[&str]| {
            let root = std::fs::File::open(dir.path()).expect("the root");
            let names: Vec<&std::ffi::OsStr> = path.iter().map(std::ffi::OsStr::new).collect();
            walk_without_links(OwnedFd::from(root), &names)
                .map(|fd| std::fs::File::from(fd).metadata().expect("its metadata"))
        };

        let reached = walk(&["work", "api"]).expect("a real path is walked");
        let project = std::fs::metadata(dir.join("work/api")).expect("the project");
        assert_eq!(
            (reached.dev(), reached.ino()),
            (project.dev(), project.ino())
        );
        assert!(walk(&["linked", "api"]).is_none(), "a link is refused");
        assert!(walk(&["work", "none"]).is_none(), "a missing component");
    }

    /// Build a candidate; `in_session_cage` says whether it carries the session's project mount.
    fn candidate(pid: u32, userns: Option<&str>, comm: Option<&str>, mine: bool) -> Candidate {
        Candidate {
            pid,
            userns: userns.map(str::to_string),
            comm: comm.map(str::to_string),
            in_session_cage: mine,
            host_mounts: false,
            host_pids: false,
        }
    }

    #[test]
    fn choose_prefers_the_payload_over_bwrap_and_skips_the_host_namespace() {
        let host = "user:[4026531837]";
        let child = "user:[4026533809]";
        // Order: an outer bwrap in the host ns, the inner bwrap in the child ns, then
        // the payload in the child ns. The payload must win despite bwrap coming first.
        let candidates = vec![
            candidate(100, Some(host), Some("bwrap"), true),
            candidate(101, Some(child), Some("bwrap"), true),
            candidate(102, Some(child), Some("sleep"), true),
            candidate(103, Some(child), Some("socat"), true),
        ];
        assert_eq!(
            choose_cage_pids(&candidates, host),
            Some(CageTarget::Agent(vec![102, 103]))
        );
    }

    /// The process entered is the oldest that lets its environment be read, whatever its number and
    /// wherever the walk met it: one that refuses, or has none, does not stand in the way of the
    /// others. When none does, the oldest says why, since it is the session's command.
    #[test]
    fn the_oldest_process_that_can_be_read_is_the_one_entered() {
        let started = |pid: u32| match pid {
            240 => Some(9),
            103 => Some(5),
            90 => Some(7),
            _ => None,
        };
        let pids = oldest_first(vec![240, 300, 90, 103], started);
        assert_eq!(pids, [103, 90, 240, 300]);

        let refused = |pid| NoEntry::Environ {
            pid,
            error: io::Error::from_raw_os_error(libc::EACCES),
        };
        let entered = |answers: fn(u32) -> bool| {
            first_entered(pids.clone(), |pid| match answers(pid) {
                true => Ok(pid),
                false if pid == 90 => Err(NoEntry::Empty),
                false => Err(refused(pid)),
            })
        };
        assert!(matches!(entered(|_| true), Ok(103)));
        assert!(matches!(entered(|pid| pid == 240), Ok(240)));
        assert!(matches!(
            entered(|_| false),
            Err(NoEntry::Environ { pid: 103, .. })
        ));
        assert!(matches!(
            first_entered(vec![], |_| Ok(())),
            Err(NoEntry::Empty)
        ));
    }

    /// An environment that may not be read is told apart from one that is not there: the first lasts
    /// as long as its process, and the second is a launch starting or a process that has exited.
    #[test]
    fn an_environment_that_is_refused_is_told_from_one_that_is_not_there() {
        let given = |read| environ_to_give(7, read);
        let failed = |errno| given(Err(io::Error::from_raw_os_error(errno)));
        assert!(matches!(given(Ok(b"A=1".to_vec())), Ok(environ) if environ == b"A=1"));
        assert!(matches!(given(Ok(vec![])), Err(NoEntry::Empty)));
        assert!(matches!(failed(libc::ENOENT), Err(NoEntry::Empty)));
        assert!(matches!(failed(libc::ESRCH), Err(NoEntry::Empty)));
        assert!(matches!(
            failed(libc::EACCES),
            Err(NoEntry::Environ { pid: 7, error }) if error.raw_os_error() == Some(libc::EACCES)
        ));
    }

    /// The cage's own `bwrap` is reported as a monitor, never as something to enter.
    ///
    /// Handing this pid back as a payload broke attaching in two ways, both of them reachable in
    /// the window before a launch has exec'd its agent. Its `environ` is the launching one —
    /// bubblewrap receives the cage's through the `--args` descriptor, which reaches neither its
    /// argument list nor its `/proc/<pid>/environ` — so the attached shell held the *host's*
    /// `HOME` while standing in the cage's filesystem, and wrote into the host's home. And it
    /// sits in the parent's pid namespace, having made the cage's for its child alone, so the
    /// shell outlived the session it had joined.
    #[test]
    fn choose_reports_a_lone_bwrap_as_a_monitor_rather_than_a_payload() {
        let host = "user:[4026531837]";
        let child = "user:[4026533809]";
        let candidates = vec![
            candidate(100, Some(host), Some("bwrap"), true),
            candidate(101, Some(child), Some("bwrap"), true),
        ];
        let chosen = choose_cage_pids(&candidates, host);
        assert_eq!(chosen, Some(CageTarget::MonitorOnly(101)));
        assert_ne!(
            chosen,
            Some(CageTarget::Agent(vec![101])),
            "the monitor's environ is the host's; entering it is what this distinction prevents"
        );
    }

    #[test]
    fn choose_returns_none_when_every_candidate_is_in_the_host_namespace() {
        // No process left a child user namespace: the cage is gone, so there is
        // nothing to attach to.
        let host = "user:[4026531837]";
        let candidates = vec![
            candidate(100, Some(host), Some("bwrap"), true),
            candidate(200, Some(host), Some("sbx"), true),
            candidate(300, None, None, false),
        ];
        assert_eq!(choose_cage_pids(&candidates, host), None);
    }

    /// The mark is the project itself. Of three processes with roots of their own, only the one the
    /// project is bound into carries it: a directory made at the project's path on a writable root,
    /// as a plugin fence's root is, does not, and neither does a link there naming that same path,
    /// which read from this process's root would have landed on the host's project.
    #[test]
    fn only_the_project_bound_at_its_path_marks_the_session_cage() {
        use std::io::BufRead as _;
        let Some(bwrap) = crate::pathfind::find_on_path("bwrap") else {
            skip_incapable!("skipping the session-cage mark: no bwrap on PATH");
            return;
        };
        let dir = crate::testutil::TmpDir::new();
        let project = std::fs::canonicalize(dir.path()).expect("the project's canonical path");
        let first = project
            .components()
            .find_map(|c| match c {
                Component::Normal(name) => Some(Path::new("/").join(name)),
                _ => None,
            })
            .expect("a project under some directory");
        let p = project.as_os_str().to_os_string();
        let shapes: [(&str, Vec<std::ffi::OsString>, String, bool); 3] = [
            (
                "bound",
                vec!["--bind".into(), p.clone(), p.clone()],
                String::new(),
                true,
            ),
            (
                "made",
                Vec::new(),
                format!("mkdir -p {} && ", crate::testutil::sh_word(&project)),
                false,
            ),
            (
                "linked",
                Vec::new(),
                format!("ln -s {0} {0} && ", crate::testutil::sh_word(&first)),
                false,
            ),
        ];
        for (shape, binds, setup, carries) in shapes {
            let mut cage = std::process::Command::new(&bwrap);
            cage.args(["--unshare-user", "--die-with-parent"])
                .args([
                    "--ro-bind",
                    "/usr",
                    "/usr",
                    "--proc",
                    "/proc",
                    "--dev",
                    "/dev",
                ])
                .args([
                    "--symlink",
                    "usr/bin",
                    "/bin",
                    "--symlink",
                    "usr/lib",
                    "/lib",
                ])
                .args(["--symlink", "usr/lib64", "/lib64"])
                .args(&binds)
                .args([
                    "/bin/sh",
                    "-c",
                    &format!("{setup}echo ready && exec sleep 20"),
                ])
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::null());
            let Ok(mut outer) = cage.spawn() else {
                skip_incapable!("skipping the session-cage mark: bwrap could not start");
                return;
            };
            let mut ready = String::new();
            let _ = std::io::BufReader::new(outer.stdout.take().expect("its output"))
                .read_line(&mut ready);
            // The shell is the outer bwrap's one child, and `exec` keeps its pid.
            let children =
                std::fs::read_to_string(format!("/proc/{0}/task/{0}/children", outer.id()))
                    .unwrap_or_default();
            let inner = children
                .split_whitespace()
                .next()
                .and_then(|p| p.parse().ok());
            let marked = inner.map(|pid| in_session_cage(pid, &project));
            let _ = outer.kill();
            let _ = outer.wait();
            if ready.trim() != "ready" || inner.is_none() {
                skip_incapable!("skipping the session-cage mark: the {shape} cage did not come up");
                return;
            }
            assert_eq!(marked, Some(carries), "the {shape} cage");
        }
    }

    /// A plugin fence is never mistaken for the agent's cage.
    ///
    /// The session pid is the sbx supervisor, so a broker or signer fence — its own `bwrap`, its
    /// own user namespace — is a sibling subtree of the payload's, not a stranger. A broker fence
    /// is spawned when the caged agent opens a broker connection, and [`descendants`] walks the
    /// highest-numbered direct child's subtree first, so the agent can arrange for a fence to be
    /// the first candidate at the moment an operator attaches. "In a child user namespace and not
    /// `bwrap`" accepts it; only the session's own project mount tells the two apart, and it has to
    /// beat *both* the payload preference and the `bwrap` fallback.
    #[test]
    fn a_plugin_fence_is_never_chosen_over_the_agents_own_cage() {
        let host = "user:[4026531837]";
        let fence = "user:[4026534000]";
        let cage = "user:[4026533809]";
        // The fence subtree comes first, exactly as the highest-pid-first walk yields it.
        let candidates = vec![
            candidate(200, Some(fence), Some("bwrap"), false),
            candidate(201, Some(fence), Some("sbx-broker-ssh"), false),
            candidate(101, Some(cage), Some("bwrap"), true),
            candidate(102, Some(cage), Some("claude"), true),
        ];
        assert_eq!(
            choose_cage_pids(&candidates, host),
            Some(CageTarget::Agent(vec![102])),
            "the agent's payload must win over a fence's plugin process that comes first"
        );

        // And with the payload already gone, the monitor named is the cage's own bwrap — never the
        // fence's, which would hand the operator a shell in the credential-brokering cage. It is a
        // monitor either way, so nothing is entered through it.
        let candidates = vec![
            candidate(200, Some(fence), Some("bwrap"), false),
            candidate(201, Some(fence), Some("sbx-broker-ssh"), false),
            candidate(101, Some(cage), Some("bwrap"), true),
        ];
        assert_eq!(
            choose_cage_pids(&candidates, host),
            Some(CageTarget::MonitorOnly(101))
        );

        // With nothing but the fence left there is no cage to enter, and saying so is the only
        // safe answer: attaching into a fence is worse than reporting that the session is gone.
        let candidates = vec![
            candidate(200, Some(fence), Some("bwrap"), false),
            candidate(201, Some(fence), Some("sbx-broker-ssh"), false),
        ];
        assert_eq!(choose_cage_pids(&candidates, host), None);
    }

    /// The launch's network-namespace configurer is never entered as the agent.
    ///
    /// It has left the host's user namespace and not the host's mount namespace: it joins the user
    /// namespace that owns the cage's network namespace and stays there, beside the cage, as the
    /// capture tap's parent; it carries the project and is not a `bwrap`. Entering it would give a
    /// shell as root of that user namespace, on the host's files and under the host's `HOME`.
    #[test]
    fn a_process_on_the_hosts_mounts_is_never_the_agent() {
        let host = "user:[4026531837]";
        let holder = "user:[4026533808]";
        let holding = || Candidate {
            host_mounts: true,
            ..candidate(100, Some(holder), Some("sbx"), true)
        };
        assert_eq!(
            choose_cage_pids(&[holding()], host),
            Some(CageTarget::MonitorOnly(100)),
            "the configurer is part of the launch, never a payload"
        );

        // Once the cage's payload is up beside it, that is what is entered.
        let candidates = vec![
            holding(),
            candidate(102, Some("user:[4026533809]"), Some("sleep"), true),
        ];
        assert_eq!(
            choose_cage_pids(&candidates, host),
            Some(CageTarget::Agent(vec![102]))
        );
    }

    /// The keeper of the `[fs]` masks is never entered as the agent.
    ///
    /// It is in the cage's user namespace and on the cage's mounts, so it carries the project as the
    /// agent does, and it is not a `bwrap`. What it is not in is the cage's pid namespace: a shell
    /// entered through it would see the host's processes and outlive the session.
    #[test]
    fn a_process_among_the_hosts_pids_is_never_the_agent() {
        let host = "user:[4026531837]";
        let cage = "user:[4026533809]";
        let keeper = || Candidate {
            host_pids: true,
            ..candidate(200, Some(cage), Some("sbx"), true)
        };
        assert_eq!(
            choose_cage_pids(
                &[keeper(), candidate(102, Some(cage), Some("sleep"), true)],
                host
            ),
            Some(CageTarget::Agent(vec![102])),
            "the walk meets the keeper first, started after the agent or before it"
        );
        assert_eq!(
            choose_cage_pids(&[keeper()], host),
            Some(CageTarget::MonitorOnly(200)),
            "alone, it is no agent to enter"
        );
    }

    #[test]
    fn descendants_collects_the_whole_subtree_not_just_direct_children() {
        // 1 → 2 → {3, 4}; 4 → 5; plus an unrelated 9 → 8. From root 2 we must reach
        // 3, 4, 5 and never 8/9.
        let parents: BTreeMap<u32, u32> = [(2, 1), (3, 2), (4, 2), (5, 4), (8, 9)]
            .into_iter()
            .collect();
        let mut got = descendants(2, &parents);
        // Depth-first, the highest-numbered child's subtree first: 4 and its 5 before 3.
        assert_eq!(got, vec![4, 5, 3]);
        got.sort_unstable();
        assert_eq!(got, vec![3, 4, 5]);
    }

    #[test]
    fn build_env_overrides_term_and_keeps_every_other_entry() {
        let environ = b"PATH=/nix/bin\x00HOME=/home/sandbox\x00TERM=dumb\x00\x00";
        let env = build_env(environ, Some("xterm-256color"));
        let strings: Vec<&str> = env.iter().map(|c| c.to_str().unwrap()).collect();
        // The agent's PATH/HOME survive verbatim; the stale TERM is replaced (once), not
        // duplicated; the trailing empty entries are dropped.
        assert!(strings.contains(&"PATH=/nix/bin"));
        assert!(strings.contains(&"HOME=/home/sandbox"));
        assert!(strings.contains(&"TERM=xterm-256color"));
        assert!(!strings.contains(&"TERM=dumb"));
        assert_eq!(strings.iter().filter(|e| e.starts_with("TERM=")).count(), 1);
    }

    #[test]
    fn join_mask_skips_a_shared_namespace_and_joins_every_distinct_one() {
        use std::ffi::OsString;
        let os = |s: &str| Some(OsString::from(s));
        // The `network = "shared"` shape: the cage's net namespace equals ours, everything else is
        // distinct. The shared net must be omitted (joining it in the combined call is refused),
        // and an unreadable link is included (attempt the join rather than silently skip it).
        let readings = [
            (libc::CLONE_NEWUSER, os("user:[1]"), os("user:[9]")),
            (libc::CLONE_NEWNET, os("net:[5]"), os("net:[5]")),
            (libc::CLONE_NEWPID, os("pid:[1]"), os("pid:[9]")),
            (libc::CLONE_NEWCGROUP, None, os("cgroup:[9]")),
        ];
        let mask = join_mask(&readings);
        assert_ne!(mask & libc::CLONE_NEWUSER, 0);
        assert_ne!(mask & libc::CLONE_NEWPID, 0);
        assert_ne!(mask & libc::CLONE_NEWCGROUP, 0);
        assert_eq!(
            mask & libc::CLONE_NEWNET,
            0,
            "a namespace shared with the host must not be joined"
        );
    }

    /// An empty `environ` carries no environment, and a shell handed one does not start without a
    /// home: it takes the one `/etc/passwd` names and keeps the directory it was launched from.
    /// That is why [`read_environ`] returning nothing is not an environment to attach with, and
    /// why the caller refuses instead of passing it on.
    #[test]
    fn an_empty_environ_leaves_a_shell_nothing_but_its_terminal() {
        let env = build_env(b"", Some("xterm-256color"));
        let strings: Vec<&str> = env.iter().map(|c| c.to_str().unwrap()).collect();
        assert_eq!(strings, vec!["TERM=xterm-256color"]);
        assert!(
            !strings.iter().any(|e| e.starts_with("HOME=")),
            "nothing names the cage's home, so the shell would invent one"
        );
    }

    #[test]
    fn build_env_defaults_term_when_the_attaching_terminal_has_none() {
        let env = build_env(b"HOME=/home/sandbox\x00", None);
        let strings: Vec<&str> = env.iter().map(|c| c.to_str().unwrap()).collect();
        assert!(strings.contains(&"TERM=xterm-256color"));
    }

    /// The `capset` that empties the entered process is hand-rolled against the kernel ABI, so a
    /// wrong version word or a mis-sized data buffer would be answered with `EINVAL` — and the
    /// process would keep every capability the user-namespace join granted it. Proven in a forked
    /// child that runs only async-signal-safe calls, so the suite's own credentials are untouched
    /// whatever privilege it happens to run with.
    #[test]
    fn the_capset_that_empties_a_joined_process_is_accepted_by_the_kernel() {
        // SAFETY: the child calls `capset` and `_exit` only — both async-signal-safe — so the
        // fork is safe from a threaded harness.
        let pid = unsafe { libc::fork() };
        assert!(pid >= 0, "fork failed");
        if pid == 0 {
            unsafe { libc::_exit(i32::from(!drop_all_capabilities())) };
        }
        let status = crate::testutil::reap(pid);
        assert!(
            libc::WIFEXITED(status),
            "the probe child did not exit normally"
        );
        assert_eq!(
            libc::WEXITSTATUS(status),
            0,
            "the kernel refused the capability drop the attach path depends on"
        );
    }

    /// Both arms of `confine_and_exec` must leave `sbx session attach`'s session. The pty arm does
    /// it through `login_tty`; the inherited-stdio arm has to say so itself, and used to be empty.
    /// A controlling terminal survives `fork`, and `--dev /dev` puts `/dev/tty` in the cage, so a
    /// process that kept the ctty can read the user's keystrokes from it — an exposure seccomp does
    /// not close, since it refuses `TIOCSTI` and this needs no ioctl at all.
    ///
    /// Pinned against the source, where no cage is needed to see it. What a joined command finds of
    /// its session is read from inside a real one by the attach trials of `tests/run.rs`.
    #[test]
    fn both_tty_arms_leave_the_launching_session() {
        // The production half only: this test quotes the shapes it looks for.
        let source = crate::testutil::production_half(include_str!("attach.rs"));
        assert!(
            source.contains("if libc::setsid() < 0 {"),
            "the inherited-stdio arm must leave the session; the pty arm's `login_tty` does it \
             for that one"
        );
        assert!(
            source.contains("libc::login_tty(slave)"),
            "and the pty arm still takes its own controlling terminal"
        );
    }

    /// What a failed step reports is said with its cause, and a report that names no step says
    /// nothing. The step travels as its number, so each number is one step's alone.
    #[test]
    fn a_failed_step_is_named_with_its_cause() {
        let said = |step: u8, errno: libc::c_int| {
            let mut said = [step; REPORT_LEN];
            said[1..].copy_from_slice(&errno.to_ne_bytes());
            failure_text(said)
        };
        let join = said(Step::Join as u8, libc::EPERM).expect("a step");
        assert!(
            join.starts_with("cannot join the cage's namespaces: ") && join.contains("os error 1"),
            "{join}"
        );
        let all: std::collections::BTreeSet<_> = Step::ALL
            .into_iter()
            .map(|step| said(step as u8, libc::EPERM).expect("every step has its text"))
            .collect();
        assert_eq!(all.len(), Step::ALL.len());
        assert_eq!(said(u8::MAX, libc::EPERM), None);

        let report = JoinReport::new().expect("a pipe");
        assert_eq!(report.failure(), None, "a join that took every step");
        let report = JoinReport::new().expect("a pipe");
        // SAFETY: a child that only writes the report and exits, reaped below.
        let child = unsafe { libc::fork() };
        if child == 0 {
            // SAFETY: the forked child: one failed call to set `errno`, then the report.
            unsafe {
                libc::close(-1);
                refuse(report.write_end(), Step::Seccomp)
            }
        }
        let mut status = 0;
        // SAFETY: this process's own child, reaped once.
        assert_eq!(unsafe { libc::waitpid(child, &mut status, 0) }, child);
        assert_eq!(libc::WEXITSTATUS(status), 125);
        let why = report.failure().expect("what the child reported");
        assert!(why.contains("seccomp filter: Bad file descriptor"), "{why}");
    }

    /// The process the join puts in the cage is not dumpable before the join, so the cage cannot
    /// read what it still holds of sbx while it runs sbx's image (module header). Nothing on this
    /// path is observable from a unit test without entering a cage, and the flag's absence fails
    /// nothing else: the attach works the same with it set. So the shape is pinned against the
    /// source: the call is made, its return decides, and it comes before the join.
    #[test]
    fn the_process_born_in_the_cage_is_not_dumpable_before_the_join() {
        // The production half only: this test quotes the shapes it looks for.
        let source = crate::testutil::production_half(include_str!("attach.rs"));
        let cleared = source
            .find("if libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) != 0 {")
            .expect(
                "`enter_and_exec` must clear the dumpable flag, and refuse the attach if it cannot",
            );
        let joined = source
            .find("if libc::setns(pidfd, mask) != 0 {")
            .expect("the join this test orders against");
        assert!(
            cleared < joined,
            "the flag must be cleared before the join: once joined, the process is one the cage \
             can name"
        );
    }

    /// Every capability drop on the attach path is checked, and both processes that hold what the
    /// join granted perform one. A discarded return here fails nothing else in the suite: the
    /// drops succeed on every host that runs it, and the exposure — a file-capability binary in
    /// the cage gaining privilege across the entered shell's `execve` — appears only on a host
    /// where one of them does not. So the shape is pinned against the source.
    ///
    /// Nor would a command joined to a real cage show it: the ambient set sbx is started with is
    /// empty unless whoever starts it raised one, and the kernel itself takes the rest from an
    /// ordinary user's program as it starts.
    #[test]
    fn the_capability_drops_the_join_makes_necessary_are_checked_not_attempted() {
        // The production half only: this test quotes the shapes it looks for, and would otherwise
        // find its own assertions.
        let source = crate::testutil::production_half(include_str!("attach.rs"));
        assert!(
            source.contains("if libc::prctl(libc::PR_CAPBSET_DROP"),
            "the bounding-set drop bounds `X` in `pP' = X & fP`: its return decides whether the \
             entered shell may still gain file capabilities, so it cannot be discarded"
        );
        let (_, ambient) = source
            .split_once("if libc::prctl(\n            libc::PR_CAP_AMBIENT,\n")
            .expect("the ambient set is emptied, and the answer read");
        assert!(
            ambient
                .trim_start()
                .starts_with("libc::PR_CAP_AMBIENT_CLEAR_ALL")
        );
        assert_eq!(
            source.matches("if !drop_all_capabilities()").count(),
            2,
            "both the exec'd command and the process supervising it must empty the sets \
             `setns(CLONE_NEWUSER)` granted them"
        );
    }
}

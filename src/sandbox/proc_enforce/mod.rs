//! Exec enforcement via seccomp user-notification — the host-side supervisor and the in-cage shim.
//!
//! This is the enforcement half of the process/exec lens (the observe half is
//! [`super::observe_feed`]/[`super::proc_control`]). Under `[proc] mode = enforce|ask` a launch stands
//! up a **park-and-decide** gate on `execve`/`execveat`: the syscall traps to a host-side supervisor
//! that decides — `deny` returns `EPERM` (the syscall never runs — TOCTOU-safe), `allow` continues, an
//! unmatched target under `ask` is parked for a live `sbx proc allow`/`deny`, unless no file is
//! there under its name, which is answered `ENOENT`.
//!
//! ## Why an in-cage shim
//!
//! bubblewrap can only load a *plain* cBPF filter (`--add-seccomp-fd`); it cannot install a
//! `SECCOMP_FILTER_FLAG_NEW_LISTENER` filter (which returns a listener fd). So a tiny **in-cage shim**
//! installs the notification filter on itself, hands the listener fd **out** to the host supervisor
//! over a bind-mounted `AF_UNIX` socket (via `SCM_RIGHTS`, the same socket shape as the egress UDS),
//! then `execvp`s the real command. The filter is inherited across `fork`+`exec`, so the whole cage
//! process tree is covered — the agent cannot spawn an unsurveilled child. **Fail-closed:** if the
//! shim cannot install the filter or hand off the fd, it exits non-zero *without* executing the
//! payload — the command never runs unobserved.
//!
//! The shim is a **separate binary** (`proc-shim/`), carried inside sbx and materialized under the
//! data directory by [`crate::store::ensure_proc_shim`]. It has to be separate. What is bound into a
//! cage is reachable by whatever runs there, so binding a general-purpose binary would make the
//! sandbox's safety depend on none of that binary's state happening to be mounted — a property
//! nothing checks, and one that stops holding the first time a bind is added. The shim links `libc`
//! and nothing else, so what the cage holds is a program that can install a filter, pass a
//! descriptor and exec, and cannot express anything further.
//!
//! ## The supervisor must be an ancestor
//!
//! Deciding a notified `execve` needs the target path, read from `/proc/<pid>/mem` at the notified
//! argument pointer while the target is parked in the syscall. Under YAMA `ptrace_scope = 1` that read
//! is permitted to an ancestor of the target, or to a holder of `CAP_SYS_PTRACE` over it. The
//! supervisor (a thread in the launching sbx process) is the first: the cage is its descendant in
//! host pid-space for the whole live run (the `systemd-run --scope` wrapper exec-chains, so bwrap
//! stays a child of sbx; reparenting onto the systemd manager only happens at teardown, after the
//! run).
//!
//! A target that is not dumpable is read through `process_vm_readv` instead, which the kernel grants
//! to the owner of the cage's user namespace ([`target::TargetMem`]). One that neither way reads,
//! while it waits on the answer, is refused: the cage chooses what it makes unreadable.
//!
//! That read is guarded against a reaped-and-reused pid in the order `seccomp_unotify(2)`
//! prescribes: **open the handle, then validate, then read** ([`target::open_target_mem`]).
//! Validating only *before* the open proves nothing, because the two are separate steps — the
//! target can be killed and its number handed to a fresh process in between. Validating after does
//! prove it: a pid is free to be reused only once its process is gone, and a notification id stays
//! valid only while its target is parked, so an id still valid after the open says the target never
//! left, which says the number was never free, which says the descriptor is the target's.
//!
//! The check kept ahead of the read is an early-out, not the guard — it saves the work for a target
//! that is already gone. And even before the second check existed the window could not carry a
//! *verdict* anywhere: the kernel refuses every answer to a gone target's id (`NOTIF_SEND` and
//! `ADDFD` both return `ENOENT`), so what was at stake was a wrong line in the ring and a read of an
//! unrelated process's memory, rather than a decision landing on a stranger.
//!
//! The rest of the target's `/proc` — `root`, `cwd`, `fd/N`, `exe`, `status` — is still resolved by
//! path rather than through an `O_PATH` handle pinned at the same moment, so those reads keep the
//! narrower version of the same window. They inform the *name* a decision is recorded under, never
//! whether it reaches a process.
//!
//! ## The single-listener discipline (no serialization deadlock)
//!
//! There is one notification fd. The receive loop must render a verdict on *every* notified `execve`,
//! but it must **never block** waiting for a human — that would stall every other `execve` in the cage
//! behind one parked decision. So an instant verdict (`deny`/`allow`) is answered inline, while an
//! `ask` park is *registered* (keyed by the kernel notification id) and left for the control plane to
//! answer out-of-band; the loop moves straight on to the next notification.
//!
//! ## Bypass resistance (a `deny` is hard against the in-cage adversary)
//!
//! Three ways a hostile agent might try to run a denied binary around this gate are all closed by the
//! kernel, verified empirically:
//!
//! - **A compat-ABI `execve`** (a 64-bit process issuing the i386 `int 0x80` `execve`, whose number is
//!   not the native one this filter matches) does not slip through. Three filters would have to fail
//!   at once. The mandatory seccomp denylist is compiled by `seccompiler`, which prepends an
//!   architecture check that **kills the process** (`SECCOMP_RET_KILL_PROCESS`, the highest-precedence
//!   action) for any `seccomp_data.arch` that is not the native one; every compiled filter also opens
//!   by answering `ENOSYS` to any call number carrying the x32 bit, which is the one foreign ABI that
//!   passes the architecture check by sharing x86-64's `arch` value (see [`super::seccomp`]); and a
//!   policy that lifts *every* denied syscall still emits one filter carrying that pair, so the
//!   guard is not something a `[seccomp] allow` list can empty out. The shim's own notification
//!   filter opens with the same architecture check, for the same reason it sets `no_new_privs`
//!   again: what enforces exec supervision holds on its own terms.
//! - **The other exec form.** `execveat(dirfd, path, argv, envp, flags)` leads with a descriptor
//!   where `execve(path, …)` leads with the path, so a supervisor reading the first register for
//!   both reads an integer as an address, fails to name the target, and hands the decision to
//!   [`ProcPolicy::unmatched`] — `Allow` under the shipped denylist. The shim has always notified on
//!   both forms; it is the supervisor that read one of them wrong, which is why the target register
//!   is now chosen by syscall number ([`exec_args`], the exec twin of [`open_args`]) and a call that
//!   is neither exec nor open is refused rather than decided. `fexecve` is the same route wearing a
//!   library name: it issues `execveat` with an empty pathname and `AT_EMPTY_PATH`, so the target is
//!   named through the descriptor's own `/proc` link.
//! - **Installing its own notification filter** to capture and auto-`CONTINUE` its own `execve`s does
//!   not work: the kernel permits only one seccomp notification listener per process, so a second
//!   `SECCOMP_FILTER_FLAG_NEW_LISTENER` fails with `EBUSY`. The shim installs the sole listener before
//!   the agent runs, and it is held by the launcher's supervisor. A *plain* filter the agent adds can
//!   only make `execve` **more** restrictive (this filter's `USER_NOTIF` outranks a later `ALLOW`), so
//!   it can deny its own `execve` but never run a denied binary without the supervisor's `CONTINUE`.
//!
//! Three routes run a second program with no second `execve`, and each is closed here.
//! `execve("./script")` on a file whose first two bytes are `#!` is a single syscall — the
//! kernel loads the named interpreter inside that same call — so the supervisor is notified of
//! `./script` and never of `/bin/sh`. The target's first bytes are read through
//! a vouched probe whose type is asked before it is read (the shape the open lens walks,
//! [`exec_head`]), the `#!` line is parsed
//! ([`crate::proc_policy::shebang_interpreter`]), and the interpreter is decided as well, on the
//! stricter of the verdicts. Nor does the kernel stop at one such line: it re-enters its handler
//! loop for the interpreter it has just loaded, so an interpreter that is itself a script hands the
//! exec on again inside the same syscall — measured. The chain is followed to the kernel's own
//! ceiling ([`SHEBANG_HOPS`]) and every link is decided. The interpreter's own *argument* is not:
//! `#!/usr/bin/env python3` is decided as `/usr/bin/env`, so a payload spelled there runs only
//! under an interpreter a rule already allows. A dynamic loader is the one exception, because its
//! argument is the program it runs inside this same call: that one is decided as well
//! ([`handed_to_loader`]).
//!
//! **`binfmt_misc` is the second substitution, and it is closed by reading the kernel rather than
//! the file.** A registered handler for a `.jar`, a `.py` or a wine binary runs an interpreter that
//! nothing in the file names, so no reading of its contents can find one; the handlers themselves
//! are read instead ([`read_binfmt_rules`]), once per launch, and every one whose magic or
//! extension claims the file has its interpreter decided too. They are asked of a script and of
//! every interpreter a chain reaches as well as of the file named, since the kernel asks them there
//! ([`decide_behind`]). Every match is taken rather than the
//! first, because the order the kernel tries them in is not the order they are read in here, and
//! the union cannot be less strict than the kernel's own answer. Handlers are registered globally,
//! so what this process reads is what the cage's `execve` meets; one enrolled *during* a launch is
//! not seen by it, which needs a privilege the cage does not have.
//!
//! **The interpreter an ELF file names in its header is the third.** The kernel maps what
//! `PT_INTERP` names beside the file and enters it first, so a file whose header names a statically
//! linked `/usr/bin/curl` runs `curl`. The header is read where it says the name is
//! ([`crate::proc_policy::elf_interpreters`]) and the name decided like the others, for the file
//! named and for every one a chain reaches. One named like a shared object is left out: that is the
//! dynamic loader of every ordinary binary, which goes on to run the file already decided, and an
//! allowlist would otherwise have to name it beside each program. What that leaves is a program the
//! cage gave such a name, which is a renamed program like any other.
//!
//! **An exec named by descriptor is read through the caller's own `/proc` entry**, which is the one
//! place a vouched walk cannot reach: `execveat(fd, "", …, AT_EMPTY_PATH)` on a `memfd` -- what
//! `fexecve` issues -- and a plain `execve("/proc/self/fd/<n>")` both run a `#!` line from memory,
//! measured, and such a descriptor links to `/memfd:<name> (deleted)`, which resolves nowhere. The
//! object is opened through `/proc/<pid>/fd/<n>` instead. That grants nothing, for the reason the
//! open lens gives about an anonymous inode reached the same way: what the descriptor holds is what
//! the caller holds already.
//!
//! Two consequences of reading the file are written here because they are the price. A target this
//! supervisor can reach and **not read** is refused rather than run, whatever the policy says about
//! its path: measured, a script in mode `0111` is unreadable to a same-uid supervisor while
//! `execve` on it succeeds and the interpreter starts — with the payload spelled in the
//! interpreter's own argument (`#!/usr/bin/perl -esystem(…)`) the script is never needed at all, so
//! taking the path's verdict alone there would run a denied interpreter behind a file the cage made
//! unreadable on purpose. The cost is that an execute-only file does not run under an exec policy,
//! and neither does a name the cage reaches and this supervisor cannot even ask about -- a link
//! with an absolute target spelled under `/proc/self/root`, which crosses a magic link the cage's
//! scoped lookup refuses.
//! And the line read is the line of that moment: a `deny` formed on it holds, while an allow is as
//! TOCTOU-racy as every other `CONTINUE` below.
//!
//! So a `deny` is a hard stop on the `execve` it names. What exec enforcement is *not* is a full
//! containment boundary: an agent can do harm **in-process** (in its own interpreter) without
//! `execve`ing at all, and an `allow`/`CONTINUE` re-runs the real syscall so *approving a specific
//! path* is TOCTOU-racy (refusing is not — the syscall never runs). It is a guardrail with real
//! teeth on the exec channel, layered on the cage's actual boundaries: confinement by absence and
//! the netns. The store at `/nix` is not one of them. Every launch binds a per-project copy of it
//! read-write ([`crate::sandbox::binds::NixMount`]), and the cage runs under the uid that owns
//! those files, so the programs a rule may name sit in a tree the cage may also rewrite. What the
//! per-project copy protects is the *shared* store behind it, which no cage ever writes into.

use std::ffi::OsString;
use std::io;
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::JoinHandle;
use std::time::Instant;

use super::binds::ExtraBind;
use super::proc_control::ExecRing;
use crate::proc_policy::{ProcPolicy, Verdict};

mod cagepath;
mod notify;
mod open_lens;
mod open_serve;
mod overlay;
mod pending;
mod report;
mod target;
mod walk;

pub(crate) use open_lens::{ContentScan, open_probe};
pub(crate) use overlay::ProcOverlay;
pub(crate) use pending::{ASK_PENDING_CAP, ASK_TIMEOUT, PendingExec};
// Re-exported for the signer channel, which asks the same question of its plugin's socket before
// each request: whether anything is there to read, and whether the other end has hung up.
pub(crate) use notify::poll_events;

use cagepath::{
    cage_absolute, cage_spelling, cage_target, open_held, proc_self_behind_a_link,
    stopped_at_a_link_of_no_text, walkable,
};
use notify::{
    notif_id_valid, notif_of, notif_recv_code, poll_readable, recv_fd, respond_continue,
    respond_errno,
};
use open_lens::{CageMounts, OpenLens, handle_open, probe_and_vouch, probe_in_cage_root};
use pending::SWEEP_EVERY;
use report::{Undecidable, unmatched_word};
use target::{
    ExecName, ask_of_held, exec_args, exec_argv_arg, link_of_held, name_not_read, open_args,
    read_argv, read_exec_path,
};

/// Where the exec shim is bound read-only inside the cage, and where the notification handoff
/// socket appears. Both under `/opt/sbx`, beside the egress CA — a path the cage cannot reach outside
/// of these binds.
pub(super) const SHIM_CAGE_PATH: &str = "/opt/sbx/proc-shim";
const NOTIF_SOCK_CAGE_PATH: &str = "/opt/sbx/proc-notif.sock";

// ── the host supervisor ───────────────────────────────────────────────────────────────────────────

/// The cage binds a launch injects for exec enforcement: the shim binary (read-only) and the
/// notification handoff socket (writable — the shim `connect`s to it).
pub(crate) struct Wiring {
    pub(crate) binds: Vec<ExtraBind>,
    /// Whether the shim must additionally notify on the open family.
    ///
    /// Carried here rather than re-derived at the call site so that the filter the cage installs and
    /// the lens the supervisor runs can never disagree: one launch, one answer.
    pub(crate) open_lens: bool,
}

/// The host-side enforcement resource: the bound handoff socket, the supervisor thread, and the proc
/// control socket the notified events are served on (so `sbx proc logs` reads them). Held by the
/// supervised launch paths for the cage's lifetime; dropping it stops the supervisor and unlinks both
/// sockets. The [`PendingExec`] is shared with the control serve thread so `sbx proc allow`/`deny` can
/// answer a parked `execve`.
pub(crate) struct ProcEnforce {
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
    notif_socket: PathBuf,
    control_socket: Option<PathBuf>,
    ring: Arc<ExecRing>,
    /// Shared with the supervisor thread; read here once that thread has been joined.
    undecidable: Arc<Undecidable>,
    /// Shared with the supervisor thread on a `--proc-learn` run, absent otherwise.
    learned: Option<Arc<crate::sandbox::proclearn::Learned>>,
    /// What this policy's mode does with a decision that had nothing to match, in the words the
    /// teardown report needs. Captured at start-up because the policy itself moves into the thread.
    unmatched: &'static str,
}

impl ProcEnforce {
    /// The distinct exec targets this run decided against, and whether the record was cut short —
    /// `None` when this launch was not a learning one.
    ///
    /// Read once the workload has exited and before the guard is dropped, exactly like
    /// [`refusals`](ProcEnforce::refusals): nothing execs after the command returns, so the set is
    /// the run's whole account of what it ran.
    pub(crate) fn learned(&self) -> Option<crate::sandbox::proclearn::Record> {
        self.learned.as_ref().map(|l| l.snapshot())
    }

    /// The exec targets this supervisor refused, in order, deduplicated.
    ///
    /// A refusal is invisible from the outside: the `execve` returns an error to a process that
    /// decides for itself whether to mention it, and several do not — a caller then sees an empty
    /// result and a success code with nothing to explain them. Where a launch has no interactive
    /// control plane to consult (a task's), this is how the refusals get said out loud.
    ///
    /// Only a target that was **there** counts. A `PATH` walk refuses one candidate per directory it
    /// passes through, and reporting those would announce a handful of refusals every time a program
    /// is found somewhere other than the first entry — while the run succeeded and nothing was kept
    /// from it.
    pub(crate) fn refusals(&self) -> Vec<Refusal> {
        let mut seen: Vec<Refusal> = Vec::new();
        for event in self.ring.snapshot(None).events {
            if event.verdict != "deny" {
                continue;
            }
            let refusal = Refusal {
                caller: event.caller,
                target: event.command,
            };
            if !seen.contains(&refusal) {
                seen.push(refusal);
            }
        }
        seen
    }
}

/// One `execve` a policy stopped: who reached, and for what.
///
/// Both halves, because under a per-caller policy the target alone misleads. A program can be
/// declared and still refused — to whoever reached for it — and a report naming only the target
/// sends its reader to add an entry that is already there.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Refusal {
    /// The caller's own executable, or empty where the policy decided by target alone.
    pub(crate) caller: String,
    pub(crate) target: String,
}

impl Drop for ProcEnforce {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
        // After the join: nothing counts any more, so these totals are the run's.
        for line in self.undecidable.report(self.unmatched) {
            crate::diag::warn(&line);
        }
        let _ = std::fs::remove_file(&self.notif_socket);
        if let Some(s) = &self.control_socket {
            let _ = std::fs::remove_file(s);
        }
    }
}

/// Stand up exec enforcement for a launch: create the exec ring + the `ask` pending registry, bind and
/// serve the proc control socket (so `sbx proc logs`/`allow`/`deny` reach this session), bind the
/// notification handoff socket, and spawn the supervisor thread — which accepts the shim's one
/// connection, receives the listener fd, then decides every notified `execve` against `policy`. Returns
/// the cage binds (the shim binary + the handoff socket) to merge into the spec.
///
/// `shim_bin` is the materialized exec shim (see [`crate::store::ensure_proc_shim`]), bound read-only.
/// The handoff socket appears in the cage at [`NOTIF_SOCK_CAGE_PATH`]; wrap the command with
/// [`wrap_command`] so it runs under the shim.
pub(crate) fn start(
    data_dir: &Path,
    shim_bin: &Path,
    policy: ProcPolicy,
    open: Option<ContentScan>,
    notifier: Arc<crate::sandbox::notify_sink::Notifier>,
    learn: bool,
    record: Option<&crate::sandbox::lens::RecordWiring>,
) -> io::Result<(ProcEnforce, Wiring)> {
    start_inner(
        data_dir,
        shim_bin,
        policy,
        open,
        notifier,
        StartOpts {
            instance: "",
            control: true,
            learn,
            record,
        },
    )
}

/// The same supervisor for **one task invocation**, which differs from a session's in two ways.
///
/// Its socket carries the invocation number, because a session serving two invocations at once would
/// otherwise have them race for one path — the loser either fails to bind or has its live socket
/// unlinked from under it. The separator is a `.` so the runtime sweep can still read the pid out of
/// the name.
///
/// And it opens **no control socket**: `sbx proc allow`/`deny` decide a parked `execve`, and nothing
/// parks here — a task's `spawn` is an allowlist, which refuses rather than asks, and a task without
/// one is asked about nothing ([`ProcPolicy::no_rule`]). A socket nobody can answer would be one
/// more per-invocation file for no reach.
pub(crate) fn start_for_task(
    data_dir: &Path,
    shim_bin: &Path,
    policy: ProcPolicy,
    open: Option<ContentScan>,
    invocation: u64,
    notifier: Arc<crate::sandbox::notify_sink::Notifier>,
) -> io::Result<(ProcEnforce, Wiring)> {
    start_inner(
        data_dir,
        shim_bin,
        policy,
        open,
        notifier,
        StartOpts {
            instance: &format!(".t{invocation}"),
            control: false,
            // A task declares the programs it may run, so there is nothing about it to discover.
            learn: false,
            // A task's supervisor shares the session's `<data>/proc/` directory but not its record:
            // the session's is keyed by the session incarnation, and two invocations writing into
            // one file would interleave their events under a single header.
            record: None,
        },
    )
}

/// What one supervisor is stood up for, beside the policy it enforces: which instance of a session's
/// sockets it owns, whether it serves a control socket, whether it keeps a learning record, and the
/// session record its exec ring appends to.
struct StartOpts<'a> {
    instance: &'a str,
    control: bool,
    learn: bool,
    record: Option<&'a crate::sandbox::lens::RecordWiring>,
}

fn start_inner(
    data_dir: &Path,
    shim_bin: &Path,
    policy: ProcPolicy,
    open: Option<ContentScan>,
    notifier: Arc<crate::sandbox::notify_sink::Notifier>,
    opts: StartOpts<'_>,
) -> io::Result<(ProcEnforce, Wiring)> {
    let StartOpts {
        instance,
        control,
        learn,
        record,
    } = opts;
    let dir = super::proc_control::proc_control_dir(data_dir);
    // Unlike the observing path, this directory holds the notification socket enforcement itself
    // runs on, not only the reader's — so a failure here is the launch's, not a lens going quiet.
    super::lens::ensure_control_dir(&dir)?;

    let ring = Arc::new(
        ExecRing::new(super::proc_control::EXEC_RING_CAP)
            .with_record(super::lens::open_record(record, &dir)),
    );
    let pending = Arc::new(PendingExec::new());
    // The live `--session` rule overlay, shared between the control server (which writes it) and the
    // supervisor (which folds it into every decision). The mode is captured here (Copy) because the
    // policy itself moves into the supervisor thread below.
    let overlay = Arc::new(ProcOverlay::new());
    let mode = policy.mode;

    // The proc control socket: `sbx proc logs` reads the ring, `sbx proc allow`/`deny` (under ask)
    // answer a parked `execve` or (with `--session`) load a live rule into the overlay. Best-effort — a
    // failure here still leaves enforcement running, only the out-of-band viewer/decider is unavailable.
    let control_socket = if !control {
        None
    } else {
        let control_socket = super::proc_control::proc_control_socket(data_dir, std::process::id());
        let (ring, pending, overlay) = (ring.clone(), pending.clone(), overlay.clone());
        let served = super::lens::bind_and_serve(&control_socket, move |l| {
            super::proc_control::serve_enforced(l, ring, pending, overlay, mode)
        });
        match served {
            Ok(()) => Some(control_socket),
            Err(e) => {
                crate::diag::warn(&format!(
                    "could not bind the process-observation socket ({e}) — `sbx proc \
                     logs`/`allow`/`deny` will not see this session; under `ask` an unmatched exec \
                     then has no way to be decided and is auto-denied when its timeout lapses"
                ));
                None
            }
        }
    };

    let notif_socket = dir.join(format!("notif-{}{instance}.sock", std::process::id()));
    let _ = std::fs::remove_file(&notif_socket);
    // The guard comes before the socket and the thread, so one of them refused takes back both
    // sockets.
    let mut guard = ProcEnforce {
        stop: Arc::new(AtomicBool::new(false)),
        handle: None,
        notif_socket,
        control_socket,
        ring: ring.clone(),
        undecidable: Arc::new(Undecidable::default()),
        learned: learn.then(|| Arc::new(crate::sandbox::proclearn::Learned::default())),
        // Captured before the policy moves into the thread below.
        unmatched: unmatched_word(&policy),
    };
    let listener = UnixListener::bind(&guard.notif_socket)?;
    listener.set_nonblocking(true)?;

    let flag = guard.stop.clone();
    let counted = guard.undecidable.clone();
    let recording = guard.learned.clone();
    let lens = open.map(OpenLens::new);
    let exec_mounts = CageMounts::default();
    let binfmt = read_binfmt_rules();
    let lens_armed = lens.is_some();
    guard.handle = Some(super::conncap::spawn_server(
        "the exec policy",
        move || {
            supervise(
                listener,
                &flag,
                &Deciding {
                    policy: &policy,
                    overlay: &overlay,
                    ring: &ring,
                    pending: &pending,
                    notifier: &notifier,
                    open: lens.as_ref(),
                    // One cache either way: the lens keeps its own, and a launch without one gets this.
                    mounts: lens.as_ref().map_or(&exec_mounts, |l| l.mounts()),
                    binfmt: &binfmt,
                    undecidable: &counted,
                    learn: recording.as_deref(),
                },
            );
        },
    )?);

    let binds = vec![
        ExtraBind {
            src: shim_bin.to_path_buf(),
            dest: PathBuf::from(SHIM_CAGE_PATH),
            writable: false,
        },
        ExtraBind {
            src: guard.notif_socket.clone(),
            dest: PathBuf::from(NOTIF_SOCK_CAGE_PATH),
            writable: true,
        },
    ];
    Ok((
        guard,
        Wiring {
            binds,
            open_lens: lens_armed,
        },
    ))
}

/// Prepend the shim invocation to a command, so it runs under the exec filter. This is applied
/// **innermost** (before the provisioning/egress wraps), so only the real command and its children are
/// filtered, not the launch's own plumbing. All values are positional — no shell, no injection.
/// The flag that asks the shim for the open lens. Spelled once here and matched literally by
/// `proc-shim`, which refuses an unknown flag rather than running unenforced under one.
const OPEN_LENS_FLAG: &str = "open-lens";

pub(crate) fn wrap_command(cmd: Vec<OsString>, open_lens: bool) -> Vec<OsString> {
    let mut out = Vec::with_capacity(cmd.len() + 5);
    out.push(OsString::from(SHIM_CAGE_PATH));
    out.push(OsString::from(NOTIF_SOCK_CAGE_PATH));
    if open_lens {
        out.push(OsString::from(OPEN_LENS_FLAG));
    }
    out.push(OsString::from("--"));
    out.extend(cmd);
    out
}

/// How many interpreters one `execve` can load, which is the kernel's own ceiling.
///
/// `exec_binprm` re-enters its handler loop for each interpreter it loads and answers `ELOOP` past
/// the fifth, so a chain walked further than this would decide programs no `execve` ever reaches --
/// and one walked less far would leave the program that does run undecided.
const SHEBANG_HOPS: usize = 5;

/// One program an `execve` hands itself on to: what names it, a `#!` line, a `binfmt_misc` handler,
/// the arguments of the dynamic loader one of those names or the header of an ELF file
/// (`PT_INTERP`), and its path.
struct Link {
    by: &'static str,
    program: String,
}

/// How the programs behind a file are named in the record: the path the syscall carried, then every
/// interpreter reached from it, in the order they were decided, each folded as a rule reads it. What
/// names one is written where it changes: `a.sh (#! /b.sh -> /bin/sh -> binfmt /opt/vm/run)`.
fn handed_on(path: &str, links: &[Link]) -> String {
    let mut by = "";
    let named: Vec<String> = links
        .iter()
        .map(|link| {
            let program = crate::proc_policy::lexical_path(&link.program);
            if std::mem::replace(&mut by, link.by) == link.by {
                program.into_owned()
            } else {
                format!("{} {program}", link.by)
            }
        })
        .collect();
    format!("{path} ({})", named.join(" -> "))
}

/// The programs a dynamic loader runs when a `#!` line or a handler names it: `interpreter`, given
/// the line's `argument` and then `file`, the one it was named for, as the kernel passes it on.
///
/// `None` where those words do not settle it, and the caller refuses on it. With `--library-path`
/// for argument, the loader takes the script for that option's value, and the program is then one
/// of the words after it: the caller's own arguments, which nothing in the file names.
fn handed_to_loader(interpreter: &str, argument: Option<&[u8]>, file: &str) -> Option<Vec<String>> {
    let argv: Vec<&[u8]> = std::iter::once(interpreter.as_bytes())
        .chain(argument)
        .chain(std::iter::once(file.as_bytes()))
        .collect();
    crate::proc_policy::loader_targets(&argv, false)
}

/// The file one notified `execve` names, as [`decide_behind`] is handed it.
struct Notified<'a> {
    /// The path a rule reads.
    path: &'a str,
    /// The spelling the syscall carried.
    written: &'a str,
    /// How the record names it: the path, and after a loader's the programs its arguments name.
    shown: &'a str,
}

/// Decide the programs one `execve` runs behind the file it names, which starts as `head` says and
/// whose own verdict is `verdict`. `Some` where one of them changes the answer or could not be
/// established, `None` where the verdict stands.
///
/// The kernel runs another program inside the same syscall for three reasons: a `#!` line, a
/// `binfmt_misc` handler that claims the file, which nothing in the file names, and the interpreter
/// an ELF file names in its header. After the first two it re-enters its handler loop for the
/// interpreter it has just loaded, so all three are asked of every file reached and not of the first
/// alone: an interpreter that is itself a script hands the exec on again, and so does one a handler
/// claims, or a handler's own that is a script. Measured: a script naming a script naming `/bin/sh`
/// starts the shell from one `execve`.
///
/// The interpreter of an ELF file ends the chain: the kernel maps it as it is, and asks neither a
/// `#!` line nor a handler of it. One named like a shared object is a dynamic loader, which runs the
/// file already decided, so it is not decided ([`crate::proc_policy::is_shared_object`]).
///
/// The handlers are asked of a script too, ELF binaries included: the kernel tries `binfmt_misc`
/// before its built-in formats. Which of the two it takes is not settled here, so both are decided.
fn decide_behind(
    cx: &Deciding<'_>,
    caller: &[String],
    pid: u32,
    notif: Option<(libc::c_int, u64)>,
    named: &Notified<'_>,
    head: ExecHead,
    verdict: Verdict,
) -> Option<Decided> {
    let decided = |verdict, links: &[Link], because| {
        let shown = if links.is_empty() {
            named.shown.to_string()
        } else {
            handed_on(named.shown, links)
        };
        Some(Decided {
            verdict,
            shown,
            probed: named.written.to_string(),
            because,
        })
    };
    let mut stricter = verdict;
    let mut links: Vec<Link> = Vec::new();
    // Each file still to be looked behind, with how many interpreters the kernel has loaded by then.
    let mut files = vec![(named.path.to_string(), head, 0)];
    while let Some((file, head, hops)) = files.pop() {
        let ExecHead {
            bytes: head,
            interpreters,
        } = head;
        // A handler whose interpreter was decided already is not followed again: one that claims
        // every file claims its own interpreter too, and what is behind that is known by then.
        let mut next: Vec<Link> = crate::proc_policy::binfmt_interpreters(cx.binfmt, &head, &file)
            .into_iter()
            .filter(|name| !links.iter().any(|l| l.by == "binfmt" && l.program == *name))
            .map(|name| Link {
                by: "binfmt",
                program: name.to_string(),
            })
            .collect();
        let mut line_argument = None;
        match crate::proc_policy::shebang_interpreter(&head) {
            // Nothing in the file names another program.
            crate::proc_policy::ScriptHead::NotScript => {}
            crate::proc_policy::ScriptHead::Interpreter { program, argument } => {
                line_argument = argument;
                next.push(Link { by: "#!", program });
            }
            crate::proc_policy::ScriptHead::Unsettled => {
                return decided(Verdict::Deny, &links, Because::UnreadableShebang);
            }
        }
        if hops >= SHEBANG_HOPS && next.iter().any(|link| link.by == "#!") {
            // A chain still rewriting here is one the kernel answers `ELOOP` to, so nothing runs
            // either way -- and what it would have reached was never named.
            return decided(Verdict::Deny, &links, Because::ShebangTooDeep);
        }
        for name in interpreters {
            if crate::proc_policy::is_shared_object(&name) {
                continue;
            }
            let by = "PT_INTERP";
            // Taken as written, a relative one included, as the path an `execve` carries is.
            let program = match String::from_utf8(name) {
                Ok(program) => program,
                // No rule can be matched against it, and the kernel starts it all the same.
                Err(e) => {
                    let program = crate::diag::spelled_out(e.as_bytes());
                    links.push(Link { by, program });
                    let errno = unnameable_errno(pid, e.as_bytes());
                    return decided(Verdict::Deny, &links, Because::Unnameable(errno));
                }
            };
            stricter = stricter.stricter(decide_target(cx, caller, pid, &program));
            links.push(Link { by, program });
        }
        // The word the kernel passes on for this file, which is the spelling it was opened by.
        let called = if hops == 0 { named.written } else { &file };
        for link in next {
            stricter = stricter.stricter(decide_target(cx, caller, pid, &link.program));
            // Read the way the notified path's own head was read, by the spelling written rather
            // than the folded one a rule reads. An interpreter a `#!` line names is absolute by
            // construction ([`crate::proc_policy::shebang_interpreter`]), so it names a file rather
            // than the caller's directory or a descriptor.
            let head = exec_head(cx.mounts, pid, libc::AT_FDCWD, &link.program, false, notif);
            let program = link.program.clone();
            let argument = (link.by == "#!")
                .then_some(line_argument.as_deref())
                .flatten();
            links.push(link);
            // A loader runs the program its arguments name inside this same call. The file itself,
            // where it is the one named, is decided already.
            if crate::proc_policy::is_dynamic_loader(basename_of(
                &crate::proc_policy::lexical_path(&program),
            )) {
                let Some(run) = handed_to_loader(&program, argument, called) else {
                    return decided(Verdict::Deny, &links, Because::UnreadableLoaderArgv);
                };
                for program in run.into_iter().filter(|program| program != called) {
                    stricter = stricter.stricter(decide_target(cx, caller, pid, &program));
                    links.push(Link {
                        by: "loader",
                        program,
                    });
                }
            }
            match head {
                Ok(head) => files.push((program, head, hops + 1)),
                // The same split the notified path's own read takes: nothing there is nothing to
                // refuse, while a link this supervisor reached and could not read hides what runs
                // behind it.
                Err(libc::ENOENT) | Err(libc::ENOTDIR) | Err(libc::ESRCH) | Err(libc::ENOSYS) => {}
                Err(_) => return decided(Verdict::Deny, &links, Because::UnreadableShebang),
            }
        }
    }
    // Named in the record only where it changed the answer, which is the difference from a loader:
    // there the notified path (`ld.so`) says nothing about what runs, while here it is the program
    // the user launched and the interpreter is worth naming exactly when it is what decided.
    if stricter == verdict {
        return None;
    }
    decided(stricter, &links, Because::Policy)
}

/// Decide one notified `execve` by the name written at `addr` in the target's memory, and say what
/// to record for it.
///
/// The verdict and the record travel together because one read produces both: a target that left
/// its call is decided by the mode's default and recorded as `<unreadable>`, and splitting them
/// across two reads would let a supervisor record a decision it did not take.
///
/// The fallback is for that target alone, where the answer reaches no process. It does not reach
/// memory this supervisor could not read while the target is still parked, which [`read_exec_path`]
/// answers with an errno: taking the default there would let a cage hide the name it executes in
/// memory only the kernel's copy reads, or in a process it made unreadable. Nor does it reach a
/// name that was read
/// and is no text, which the cage chooses as freely ([`unnameable`]). What the fallback must not be
/// is unremarked, so the read that did not work is counted here — at the read, where the failure is
/// known — and the first of them is said out loud.
fn exec_verdict(
    cx: &Deciding<'_>,
    caller: &[String],
    pid: u32,
    dirfd: libc::c_int,
    addr: u64,
    argv_addr: u64,
    notif: Option<(libc::c_int, u64)>,
) -> Decided {
    let read = match read_exec_path(pid, addr, notif) {
        // This supervisor could not read the name, and no rule could have spoken about it: refusing
        // would stop a program for nothing the policy asks.
        ExecName::Unterminated(errno) if name_not_read(errno) && !cx.governs() => {
            return Decided {
                verdict: cx.policy.unmatched(),
                shown: "<unreadable>".to_string(),
                probed: "<unreadable>".to_string(),
                because: Because::Policy,
            };
        }
        // Not a path, or not one this supervisor could read from a target still parked: refused
        // with the errno the kernel fails it with, rather than decided under bytes that name
        // nothing or taken to the mode's default like a read that did not work.
        ExecName::Unterminated(errno) => {
            return Decided {
                verdict: Verdict::Deny,
                shown: "<unterminated>".to_string(),
                probed: "<unterminated>".to_string(),
                because: Because::Unterminated(errno),
            };
        }
        ExecName::Unnameable(name) => {
            return unnameable(cx, &name, || unnameable_errno(pid, &name));
        }
        ExecName::Named(name) => Some(name),
        ExecName::Unreadable => None,
    };
    // Whether the target is named by the **descriptor** rather than by a path the syscall carried.
    // It changes how the file is reached below: an object with no name of its own -- a `memfd`, a
    // file already unlinked -- is reachable only through the caller's own `/proc` entry.
    //
    // An **empty** name is what says so, which is why it is distinguished from a read that did not
    // work at all. A read failure on an `execveat` carrying a real path leaves the target unnamed,
    // not named by the descriptor: deciding it on the directory the descriptor holds would judge a
    // path the syscall never spoke about, and the head read below would then be a read of a
    // directory, refused as an unreadable script. Such a call takes the mode's default, with the
    // rest of the reads that did not work.
    let by_descriptor = read.as_deref() == Some("") && dirfd != libc::AT_FDCWD;
    let named = if by_descriptor {
        // `execveat(fd, "", …, AT_EMPTY_PATH)` names its target by the descriptor and passes an
        // empty pathname — which is exactly what glibc's `fexecve` issues, so this is the ordinary
        // shape rather than an exotic one. The descriptor's own `/proc` link is the program, read in
        // the target's namespace like every other path here, so the policy gets a name to match
        // instead of the mode's unmatched default.
        let link = link_of_held(pid, dirfd);
        // `into_string` and not `to_string_lossy`, for the reason [`read_exec_path`] gives about
        // the path beside it: a link whose bytes no name can carry would arrive here with each of
        // them replaced, and the policy would decide — and the ring record — a program that is not
        // the one behind the descriptor.
        match link.map(|link| link.into_os_string().into_string()) {
            Ok(Ok(link)) => Some(link),
            // What a descriptor holds is there, whatever its link reads.
            Ok(Err(link)) => {
                return unnameable(cx, link.as_encoded_bytes(), || libc::EPERM);
            }
            // A descriptor whose link this supervisor may not read hides what runs, like a path it
            // may not read.
            Err(errno) if name_not_read(errno) && cx.governs() => {
                return Decided {
                    verdict: Verdict::Deny,
                    shown: "<unreadable>".to_string(),
                    probed: "<unreadable>".to_string(),
                    because: Because::Unterminated(errno),
                };
            }
            Err(_) => None,
        }
    } else {
        read
    };
    if let Some(written) = named.filter(|name| !name.is_empty()) {
        // Folded before either the decision or the record is taken from it: the policy's own gate
        // folds what it matches, and this is what keeps the ring — the run's account of what was
        // decided — showing the same path the rules were read against, rather than the one a cage
        // chose to write.
        //
        // The file itself is read by the spelling written, which is the one the kernel opens: it
        // follows a link before the `..` after it climbs, and the folded spelling then names
        // another file. The head read and a refusal's errno take `written`.
        let path = crate::proc_policy::lexical_path(&written).into_owned();
        // Decide against the config policy folded with the live `--session` overlay (deny wins
        // across both). The overlay read-lock is held only for this decision.
        let mut verdict = decide_target(cx, caller, pid, &path);
        let mut shown = path.clone();
        // A dynamic loader named on the command line runs the program its own arguments name,
        // inside this one syscall and with no notification of its own, so the rule the cage is
        // reaching around is the one about *that* program. Read only for a loader: an ordinary exec
        // pays nothing for this.
        if crate::proc_policy::is_dynamic_loader(basename_of(&path)) {
            let named = match loader_programs(pid, argv_addr, notif) {
                Some(named) => named,
                // No rule could have spoken about the program, like a name that was not read.
                None if !cx.governs() => Vec::new(),
                // What could not be established is exactly the name a rule would have spoken about,
                // whether its words were not read or run past what is read of them. A target that
                // goes while it is decided is refused with it, which costs nothing: its call never
                // runs.
                None => {
                    return Decided {
                        verdict: Verdict::Deny,
                        shown: path.clone(),
                        probed: written.clone(),
                        because: Because::UnreadableLoaderArgv,
                    };
                }
            };
            for program in &named {
                verdict = verdict.stricter(decide_target(cx, caller, pid, program));
            }
            if !named.is_empty() {
                // The record is the loader's own command line, because that is what was run and
                // what the verdict was taken across. Showing the program alone would name a file
                // the syscall did not carry; showing the loader alone would hide the rule that
                // decided.
                shown = format!("{path} {}", named.join(" "));
            }
            // The answer is not settled yet: a name is all that says this is a loader, and a file
            // the cage gave that name can be a script, which runs the interpreter its line names.
        }
        // A `#!` line makes one `execve` run a *different* program too: the kernel reads the line
        // and executes the interpreter it names, with the script's path appended. The supervisor is
        // notified of the script and never of the interpreter, so a rule about `/bin/sh` is decided
        // against `./script` unless the line is read here. Not read when the path's own verdict is
        // already `deny`, where no stricter answer exists and the read would buy nothing.
        // Skipped where the policy could not act on what a read found: `[proc]` off with the
        // content lens armed builds an `enforce` denylist with nothing on it, and there a refusal
        // formed on an unreadable file would stop a program no rule speaks about. Skipped too when
        // the path's own verdict is already `deny`, where no stricter answer exists.
        if verdict != Verdict::Deny && cx.governs() {
            match exec_head(cx.mounts, pid, dirfd, &written, by_descriptor, notif) {
                Ok(head) => {
                    let named = Notified {
                        path: &path,
                        written: &written,
                        shown: &shown,
                    };
                    if let Some(behind) =
                        decide_behind(cx, caller, pid, notif, &named, head, verdict)
                    {
                        return behind;
                    }
                }
                // The target is already gone, or this kernel has no scoped resolution to reach it
                // with -- and `probe_in_cage_root` has already said that last one out loud.
                Err(libc::ESRCH) | Err(libc::ENOSYS) => {}
                // A name the cage's own walk does not reach either: nothing to read and so
                // nothing to refuse. The target was never there, or it sits behind a path
                // component that is not a directory, both of which make the `execve` fail on its
                // own. Keeping that off the refusing arm is also what keeps a name lookup walking,
                // for the reason [`refusal_errno`] gives. [`exec_head`] answers an absence only
                // once the cage has been asked, so a target the cage holds arrives at the refusing
                // arm below.
                Err(libc::ENOENT) | Err(libc::ENOTDIR) => {}
                // Reached and not read, which is the one arm that must refuse. Measured: a script
                // in mode `0111` cannot be read by a same-uid supervisor, yet `execve` on it
                // succeeds and the interpreter runs -- with `#!/usr/bin/perl -esystem(...)` the
                // payload rides in the interpreter's own argument and never needs the script at
                // all. Taking the path's verdict alone there would let a denied interpreter run
                // behind a file the cage made unreadable on purpose, or behind one it named
                // through a link this supervisor's walk could not follow.
                Err(_) => {
                    return Decided {
                        verdict: Verdict::Deny,
                        shown,
                        probed: written.clone(),
                        because: Because::UnreadableShebang,
                    };
                }
            }
        }
        return Decided {
            verdict,
            shown,
            probed: written.clone(),
            because: Because::Policy,
        };
    }
    // Fall back to the mode's unmatched default rather than guess a name match — allow under a
    // denylist, park under ask, refuse under an allowlist, where an undecidable target is exactly
    // the one that must not run.
    if cx.undecidable.exec.fetch_add(1, Ordering::Relaxed) == 0 {
        crate::diag::warn(&format!(
            "an `execve` carried no name the `[proc]` policy could match (an empty path, a \
             descriptor that is not open, or a process that had left the call), so the mode's \
             default decided it: {}",
            unmatched_word(cx.policy)
        ));
    }
    Decided {
        verdict: cx.policy.unmatched(),
        shown: "<unreadable>".to_string(),
        probed: "<unreadable>".to_string(),
        because: Because::Policy,
    }
}

/// Decide an exec whose name was read and is no text, so is a name no rule can be matched against.
///
/// Refused wherever a rule could have spoken about it, under `ask` too: what a person would be
/// asked about is a name they can answer with no rule. Allowed where no rule exists, as everything
/// is there ([`Deciding::governs`]). Neither is counted with the targets that could not be read,
/// whose total says the mode's default decided them for want of a read.
///
/// `refused_with` gives the errno, asked only of a refusal.
fn unnameable(
    cx: &Deciding<'_>,
    name: &[u8],
    refused_with: impl FnOnce() -> libc::c_int,
) -> Decided {
    let shown = crate::diag::spelled_out(name);
    let (verdict, because) = if cx.governs() {
        (Verdict::Deny, Because::Unnameable(refused_with()))
    } else {
        (Verdict::Allow, Because::Policy)
    };
    Decided {
        verdict,
        probed: shown.clone(),
        shown,
        because,
    }
}

/// Decide one exec target against the policy folded with the live overlay — and, on a learning run,
/// record the target.
///
/// Every target a decision is taken against goes through here, which is what makes the learned set
/// the same set the policy was asked about: a script's interpreter and the program a dynamic loader
/// names are decided here too, and neither appears in the `execve` the kernel reported. Learning
/// from the syscall's own path would produce an allowlist that admits the script and parks its
/// interpreter.
///
/// Only a target that is **there** is recorded. A name lookup is one `execve` per `PATH` entry, so a
/// program found in the fourth directory is decided against three paths that hold nothing; learning
/// those would write rules about files the cage never ran — harmless under `name` granularity, where
/// they fold into the same basename, and pure noise under `path`. The probe is the same one a
/// refusal picks its errno with.
fn decide_target(cx: &Deciding<'_>, caller: &[String], pid: u32, target: &str) -> Verdict {
    let verdict = cx.overlay.decide(cx.policy, caller, target);
    if let Some(learn) = cx.learn
        && learnable(pid, target)
    {
        // A refusal the config's own rules do not make came from a live `--session` deny. Kept
        // apart, so the synthesis reports it instead of proposing an allow that undoes it.
        if verdict == Verdict::Deny && cx.policy.decide(caller, target) != Verdict::Deny {
            learn.record_session_denied(target);
        } else {
            learn.record(target);
        }
    }
    verdict
}

/// Whether the **cage** reaches `path`, asked with the walk the cage's own kernel would make.
///
/// The question a failed read of a target's first bytes leaves open. This supervisor resolves
/// through `/proc/<pid>/root`, which holds the walk on the cage's mounts only until it meets a
/// symlink whose target begins with `/` -- that restarts the resolution at this process's root,
/// where the name usually leads nowhere, while the cage's own `execve` resolves it against the
/// cage's root and runs what it finds. [`probe_in_cage_root`] is the second resolution that answers
/// about the cage instead, and this is the second question put to it; [`refusal_errno`] chooses an
/// errno with the same walk and spells out at length why it is the walk to use.
///
/// A relative path is joined to the directory it is walked from first, named as the cage names it
/// ([`cage_absolute`]). `false` for what this walk cannot start from: a base the cage cannot name,
/// and a name the kernel marked `(deleted)`, which is what a descriptor's own `/proc` link reads
/// for an object no link is left to -- there is nothing there for any walk to reach, and the object
/// is the caller's own already.
///
/// `true` for an answer that is neither a find nor an absence. A scoped lookup refuses a magic link
/// with `EXDEV`, and that is exactly the walk a name spelled under `/proc/self/root` needs: the
/// cage's kernel follows it to the cage's root and runs what it finds there, while this question
/// cannot be put at all. Counting it as absent let a link with an absolute target, reached through
/// that prefix, run its `#!` line undecided. `ENOSYS` stays an absence: a kernel without `openat2`
/// can ask nothing, and refusing on it would refuse every miss of every `PATH` walk.
fn reached_in_cage(pid: u32, dirfd: libc::c_int, path: &str) -> bool {
    if path.ends_with(" (deleted)") {
        return false;
    }
    let Some(absolute) = cage_absolute(pid, dirfd, path) else {
        return false;
    };
    // `self` names whoever resolves it, and that is this process rather than the cage's task, so it
    // is spelled out first -- the same rewrite the read of an exec target and a refusal both make.
    let named = match cage_spelling(pid, libc::AT_FDCWD, &absolute) {
        Ok(named) => named,
        // A caller its `/proc` does not show: `self` names nothing for its kernel either.
        Err(libc::ENOENT) => return false,
        // One whose number there cannot be told: a name its kernel walks to something this process
        // cannot say anything about.
        Err(_) => return true,
    };
    match probe_in_cage_root(pid, Path::new(named.as_ref())) {
        Ok(fd) => {
            // SAFETY: fd is this call's own descriptor, returned by the probe and closed once.
            // Nothing is read through it -- the question was whether it could be opened at all.
            unsafe { libc::close(fd) };
            true
        }
        Err(libc::ENOENT | libc::ENOTDIR | libc::ENOSYS) => false,
        Err(_) => true,
    }
}

/// Whether a decided target is one a learning run should keep.
///
/// The population this excludes is a `PATH` walk's misses. A name lookup is one `execve` per `PATH`
/// entry, so a program found in the fourth directory is decided against three paths that hold
/// nothing, and learning those would write rules about files the cage never ran.
///
/// Which is why the probe is asked only of an **absolute** target. A `PATH` entry is absolute, so
/// every candidate a walk produces is; a relative target is what an explicit `./build.sh` carries,
/// one attempt rather than one of a series, and the caller's own working directory is what it is
/// resolved against — not a root this supervisor can walk from. Probing it would answer `ENOENT` for
/// a script that ran perfectly well, and the program the run is most likely to want a rule about is
/// exactly the one the project invoked by name.
fn learnable(pid: u32, target: &str) -> bool {
    if !target.starts_with('/') {
        return true;
    }
    match open_lens::probe_in_cage_root(pid, Path::new(target)) {
        Ok(fd) => {
            // SAFETY: fd is this call's own descriptor, returned by the probe and closed once.
            // Nothing is read through it — the question was whether it could be opened at all.
            unsafe { libc::close(fd) };
            true
        }
        Err(_) => false,
    }
}

/// What one notified exec was decided to be, and the two names that decision is spoken about.
///
/// They are two because a target can be named through another program: an explicitly invoked
/// dynamic loader runs what its arguments name, so the record has to carry both while the errno a
/// refusal answers with is about the file the syscall would have opened. Carried together with the
/// verdict because one read produces all of them.
struct Decided {
    verdict: Verdict,
    /// What the ring records and an announcement names.
    shown: String,
    /// The file the `execve` itself carried, spelled as it wrote it, which is what a refusal's
    /// errno is chosen from.
    probed: String,
    /// What refused, for the announcement that has to say so.
    because: Because,
}

/// Why a refusal refused, in the one distinction an announcement has to draw.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Because {
    /// A rule the policy or the live overlay carries.
    Policy,
    /// A dynamic loader was named, by the `execve` or behind it, and what it would load could not be
    /// established from its argument list -- so no rule could speak about it, and it is refused
    /// rather than run.
    UnreadableLoaderArgv,
    /// The target is a script, or is a file this supervisor could reach and not read, so the
    /// interpreter the kernel would run inside the same syscall could not be named.
    UnreadableShebang,
    /// The name was read and is no text, so no rule could be matched against it ([`unnameable`]),
    /// and the errno its refusal answers with ([`unnameable_errno`]).
    Unnameable(libc::c_int),
    /// The `#!` chain goes on past [`SHEBANG_HOPS`] interpreters. The kernel refuses such an
    /// `execve` with `ELOOP`, and the refusal answers with that errno so the cage reads the
    /// kernel's own reason.
    ShebangTooDeep,
    /// The path the `execve` carried has no NUL in reach ([`target::read_path_bytes`]), so it is
    /// not a path, and the kernel fails the call with this errno; or this supervisor could not read
    /// it, or the descriptor that names the target, and met this errno. The refusal answers with it
    /// and is not announced:
    /// no rule refused anything, and the second case is said where it is met.
    Unterminated(libc::c_int),
}

/// The final component of an already-folded path, for the loader test.
///
/// The same component [`crate::proc_policy`] matches a basename rule against, spelled here because
/// its own is private to the matcher and this is a different question about the same string.
fn basename_of(path: &str) -> &str {
    match path.rfind('/') {
        Some(i) => &path[i + 1..],
        None => path,
    }
}

/// Where the kernel publishes the interpreters userland has enrolled with `binfmt_misc`.
const BINFMT_DIR: &str = "/proc/sys/fs/binfmt_misc";

/// The `binfmt_misc` handlers in force, read once per launch.
///
/// Read here rather than per `execve` because the set changes only when something registers a
/// handler, which needs privilege this cage does not have, while an exec-heavy build issues
/// thousands of decisions. The cost of being one registration stale is that such an interpreter is
/// decided by the file's own name for the remainder of a launch, which is where every launch stood
/// before this was read at all.
///
/// An empty vector is the ordinary answer on a host with none enrolled, and also what an unreadable
/// or unmounted `binfmt_misc` gives -- there is nothing to fail here, only handlers this build did
/// not learn about.
fn read_binfmt_rules() -> Vec<crate::proc_policy::BinfmtRule> {
    let Ok(entries) = std::fs::read_dir(BINFMT_DIR) else {
        return Vec::new();
    };
    entries
        .flatten()
        .filter(|e| !matches!(e.file_name().to_str(), Some("register" | "status")))
        .filter_map(|e| std::fs::read_to_string(e.path()).ok())
        .filter_map(|text| crate::proc_policy::parse_binfmt_rule(&text))
        .collect()
}

/// What the kernel reads of a file before it knows which programs its `execve` runs.
#[derive(Debug, PartialEq, Eq)]
struct ExecHead {
    /// The first [`crate::proc_policy::SCRIPT_HEAD`] bytes, which is what the kernel itself reads
    /// before deciding whether the file is a script. Fewer only when the file is shorter.
    bytes: Vec<u8>,
    /// The programs an ELF file names as its own interpreter
    /// ([`crate::proc_policy::elf_interpreters`]), read where its header says they are.
    interpreters: Vec<Vec<u8>>,
}

/// The start of the file an `execve` names, read the way the cage's own walk would reach it.
///
/// Resolved through [`probe_and_vouch`] and not by opening the path directly, for the reason
/// [`refusal_errno`] gives at length: prefixing `/proc/<pid>/root` keeps the walk on the cage's
/// mounts only until it meets a symlink whose target begins with `/`, and such a target restarts
/// resolution at this process's root. A walk that left is either vouched for by a second resolution
/// inside the cage's root or it is an error here, because reading the *wrong* file is how a script
/// gets its interpreter decided as something the cage chose. A walk that reached nothing there is
/// taken again from the cage's root ([`open_lens::probe_from_the_cage_root`]), relative paths
/// included, and a link into the caller's own `/proc` entry is read before any of it.
///
/// Read through [`open_regular`], which opens nothing but a regular file, so the head is empty
/// for anything else. This runs on the thread every notified open and `execve` of the cage waits
/// behind, and that the teardown joins: a FIFO with no writer, named here and opened to read, would
/// hold all three until a writer came.
///
/// The errno distinguishes two things for the caller. `ENOENT`/`ESRCH` mean nothing was reached --
/// the target is already gone, or the exec will fail on its own -- and the path's own verdict
/// stands: an absence is answered only once the cage has been asked whether it is the cage's too
/// ([`reached_in_cage`]), here rather than by each caller, so the interpreters of a `#!` chain are
/// asked as the notified path is. Anything else, `EACCES` first among them, means a file that is
/// *there* and whose first bytes this supervisor cannot see, and the caller refuses on it.
fn exec_head(
    mounts: &CageMounts,
    pid: u32,
    dirfd: libc::c_int,
    path: &str,
    by_descriptor: bool,
    notif: Option<(libc::c_int, u64)>,
) -> Result<ExecHead, libc::c_int> {
    // An object the caller already holds is reached through the caller's **own** `/proc` entry, with
    // no mount asked to vouch for it -- the same exception the open lens makes for an anonymous
    // inode reached that way, and for the same reason: what `/proc/<pid>/fd/<n>` holds is what the
    // caller holds already, so reading it grants nothing. Two spellings reach it, and both were
    // measured to run a `#!` line from memory: `execveat(fd, "", …, AT_EMPTY_PATH)`, which is what
    // `fexecve` issues, and a plain `execve("/proc/self/fd/<n>")` — or a path reaching the same
    // entry without leading with it, such as `self/fd/<n>` from `/proc`. It is also the only way
    // to reach such an object at all: a `memfd` links to `/memfd:<name> (deleted)` and a file
    // unlinked since to `<path> (deleted)`, neither of which any walk resolves, so vouching would
    // answer `ENOENT` about the very file the kernel is about to run.
    //
    // Those two spellings and nothing else. A path that merely *begins* with `/proc/self` carries
    // an arbitrary remainder the cage chose -- `/proc/self/root/<anything>` names the cage's whole
    // filesystem -- and a component of it that is a symlink with an absolute target re-roots the
    // walk at this process's root. Such a path holds no object the caller already holds, so it is
    // vouched for like any other ([`cagepath::CageTarget::descriptor`]). One rewrite says which
    // of the two a path is and builds the path walked, so the answer is about the path opened.
    //
    // A link into that entry is read for what it means to the cage before any walk follows it:
    // `/dev/stdin` is `/proc/self/fd/0`, and a walk from here would follow it to this process's own
    // descriptor 0 and read the head of a file the exec does not run ([`proc_self_behind_a_link`]).
    let (dirfd, path) = &match by_descriptor {
        true => (dirfd, path.into()),
        false => walkable(pid, dirfd, path)?,
    };
    let dirfd = *dirfd;
    let target = (!by_descriptor).then(|| {
        proc_self_behind_a_link(pid, dirfd, path).unwrap_or_else(|| cage_target(pid, dirfd, path))
    });
    // A probe on either side, never a plain open: what the caller holds can be a FIFO or a device as
    // easily as what a path names, and [`open_regular`] asks its type before anything opens it.
    let probe = match &target {
        None => ask_of_held(pid, dirfd, open_probe),
        // Only where the kernel's own link is found where the text names it ([`open_held`]): a
        // `/proc` the cage covered holds a link of its choosing there, which this process would
        // follow from its own root to a file other than the one the exec runs.
        Some(target)
            if let Some(held) = target.descriptor.then(|| open_held(pid, target)).flatten() =>
        {
            Ok(held)
        }
        // `held` is the open lens's own question, asked the same way: a path that names the
        // caller's entry may land on an anonymous inode no mount can vouch for, and one the caller
        // holds grants nothing. It waives the mount check for such an inode only, never for a path.
        Some(target) => probe_and_vouch(mounts, pid, target).or_else(|e| {
            // A name this walk did not reach. A link with an absolute target takes it to this
            // process's root, where the cage's target usually is not -- from the cage's root and
            // from its working directory alike -- so the cage's own walk is taken before the
            // absence is believed.
            match e {
                libc::ENOENT | libc::ENOTDIR => {
                    open_lens::probe_from_the_cage_root(pid, dirfd, path, 0).ok_or(e)
                }
                e => Err(e),
            }
        }),
    };
    let probe = match probe {
        Ok(probe) => probe,
        // An absence is answered as one only where the cage's own walk finds nothing either. One it
        // reaches, or one it cannot be asked about, is a file there whose first bytes this
        // supervisor cannot see. So is one behind a link that is no text, which may lead into the
        // caller's own `/proc` entry, where neither walk follows it.
        Err(e @ (libc::ENOENT | libc::ENOTDIR)) => {
            return Err(
                if reached_in_cage(pid, dirfd, path)
                    || stopped_at_a_link_of_no_text(pid, dirfd, path)
                {
                    libc::EACCES
                } else {
                    e
                },
            );
        }
        Err(e) => return Err(e),
    };
    let head = head_of(&probe)?;
    // Every path above named a pid, and a target reaped mid-decision can have its number reissued
    // under the read. Asked after it, like the argument list's own -- see [`target::open_target_mem`].
    if let Some((notif_fd, id)) = notif
        && !notif_id_valid(notif_fd, id)
    {
        return Err(libc::ESRCH);
    }
    Ok(head)
}

/// The first [`crate::proc_policy::SCRIPT_HEAD`] bytes of the file an [`open_probe`] descriptor
/// holds, which is what the kernel itself reads before deciding whether a file is a script, or the
/// errno the reopen or the read met. Fewer are returned only when the file is shorter, and none for
/// anything that is not a regular file ([`open_regular`]).
pub(crate) fn script_head(probe: &std::fs::File) -> Result<Vec<u8>, libc::c_int> {
    let Some(file) = open_regular(probe)? else {
        return Ok(Vec::new());
    };
    first_bytes(&file)
}

/// The same bytes, and the interpreters an ELF file names, read from the one file `probe` holds.
fn head_of(probe: &std::fs::File) -> Result<ExecHead, libc::c_int> {
    use std::os::unix::fs::FileExt;
    let Some(file) = open_regular(probe)? else {
        return Ok(ExecHead {
            bytes: Vec::new(),
            interpreters: Vec::new(),
        });
    };
    let bytes = first_bytes(&file)?;
    let interpreters = crate::proc_policy::elf_interpreters(&bytes, |at, len| {
        filled(len, |rest, done| file.read_at(rest, at + done as u64))
    })?;
    Ok(ExecHead {
        bytes,
        interpreters,
    })
}

/// The first [`crate::proc_policy::SCRIPT_HEAD`] bytes of an open file.
fn first_bytes(mut file: &std::fs::File) -> Result<Vec<u8>, libc::c_int> {
    use std::io::Read;
    filled(crate::proc_policy::SCRIPT_HEAD, |rest, _| file.read(rest))
}

/// The regular file an [`open_probe`] descriptor holds, opened to be read, or the errno that met.
///
/// **`None` for anything that is not a regular file**, and nothing opened to find that out. The
/// kernel runs only a regular file, answering `EACCES` to any other before it reads a byte, so no
/// other file has a head anyone would act on. And reopening one to read would be the hazard itself:
/// a FIFO with no writer holds its reader's open until a writer comes, through `/proc/self/fd` as
/// surely as through its name, and a device would have its driver opened on this host.
fn open_regular(probe: &std::fs::File) -> Result<Option<std::fs::File>, libc::c_int> {
    use std::os::unix::io::AsRawFd;
    let meta = probe
        .metadata()
        .map_err(|e| e.raw_os_error().unwrap_or(libc::EIO))?;
    if !meta.is_file() {
        return Ok(None);
    }
    // The probe is an `O_PATH` descriptor, which no read answers; reopening through it reads the
    // object already resolved rather than whatever the path names a moment later -- and it is also
    // where a file that may be executed and not read says `EACCES`.
    std::fs::File::open(format!("/proc/self/fd/{}", probe.as_raw_fd()))
        .map(Some)
        .map_err(|e| e.raw_os_error().unwrap_or(libc::EACCES))
}

/// Up to `len` bytes from `read`, which is given the room left and how many bytes are in already.
/// Fewer are returned only where the file ends.
///
/// Filled rather than read once: a short read would hand a grammar a file that has not finished
/// writing itself out. Bounded in size, not in time: a regular file on a store that can stall (FUSE,
/// NFS) still holds the read, because bounding that needs a reader that can be abandoned rather than
/// a ceiling.
fn filled(
    len: usize,
    mut read: impl FnMut(&mut [u8], usize) -> std::io::Result<usize>,
) -> Result<Vec<u8>, libc::c_int> {
    let mut bytes = vec![0u8; len];
    let mut done = 0;
    while done < len {
        match read(&mut bytes[done..], done) {
            Ok(0) => break,
            Ok(n) => done += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e.raw_os_error().unwrap_or(libc::EIO)),
        }
    }
    bytes.truncate(done);
    Ok(bytes)
}

/// The programs a notified loader `execve` would run, read from the parked target's own `argv`.
///
/// `None` is a question that was not settled -- the argument list could not be read at all, or was
/// read and did not conclude -- and the caller refuses on it. `Some(<empty>)` is the settled answer
/// that the loader names no program.
fn loader_programs(
    pid: u32,
    argv_addr: u64,
    notif: Option<(libc::c_int, u64)>,
) -> Option<Vec<String>> {
    let (words, complete) = read_argv(pid, argv_addr, notif)?;
    let borrowed: Vec<&[u8]> = words.iter().map(Vec::as_slice).collect();
    crate::proc_policy::loader_targets(&borrowed, complete)
}

/// What one supervisor needs to decide a notification, carried together because every step of the
/// receive path needs the same set.
struct Deciding<'a> {
    policy: &'a ProcPolicy,
    overlay: &'a ProcOverlay,
    ring: &'a ExecRing,
    pending: &'a PendingExec,
    notifier: &'a crate::sandbox::notify_sink::Notifier,
    /// The content lens, when this launch asked for one.
    open: Option<&'a OpenLens>,
    /// The mounts each cage namespace can see, which is what tells a supervisor's own path walk
    /// that stayed inside the cage from one that left it through an absolute symlink.
    ///
    /// Held here and not only inside the lens because the exec path needs the same question
    /// answered and the lens is optional: a launch with no `[open]` policy still reads the first
    /// bytes of what it is about to run, and a walk it cannot vouch for is one it must not read.
    mounts: &'a CageMounts,
    /// The `binfmt_misc` handlers this host has enrolled, which name interpreters no byte of the
    /// file itself does.
    binfmt: &'a [crate::proc_policy::BinfmtRule],
    /// Shared with the [`ProcEnforce`] that owns this supervisor, which reports the totals once the
    /// thread has been joined.
    undecidable: &'a Undecidable,
    /// The learning record, on a `--proc-learn` run. Present only there: it costs one existence
    /// probe per decided target, which is the price of not learning a rule about a file that was
    /// never there, and which an ordinary launch has no reason to pay.
    learn: Option<&'a crate::sandbox::proclearn::Learned>,
}

impl Deciding<'_> {
    /// Whether any rule, the policy's or the live overlay's, could refuse an exec. Where none
    /// could, a refusal formed on what could not be established would stop a program no rule
    /// speaks about ([`ProcPolicy::governs_nothing`]).
    fn governs(&self) -> bool {
        !self.policy.governs_nothing() || self.overlay.has_rules()
    }
}

/// The supervisor thread: wait (with a stop-checking poll) for the shim's one connection, receive the
/// listener fd, close the listening socket (no second connection is accepted), then run the receive
/// loop until the cage's filter is gone.
fn supervise(listener: UnixListener, stop: &AtomicBool, cx: &Deciding<'_>) {
    let notif_fd = match accept_handoff(&listener, stop) {
        Some(fd) => fd,
        None => return, // stopped before the shim connected, or the handoff failed
    };
    drop(listener); // one handoff only; the agent cannot connect a second fd
    // The shim has connected, so the cage this supervises has started under the limit as it was.
    super::memfd::raise_descriptor_limit();
    recv_loop(notif_fd, stop, cx);
    close_supervision(notif_fd, cx.pending);
}

/// End supervision: deny everything still parked, then close the notification descriptor.
///
/// Draining first is what gives a target parked at teardown a verdict from sbx rather than none:
/// `deny`, the same answer the sweep gives a decision that ran out of time, and the only
/// fail-closed one. The loop can return with entries still in the registry — on stop, or when the
/// cage's filter goes away with a decision outstanding — and each of them holds a process.
///
/// The order is *not* what keeps an entry from answering through a descriptor that no longer
/// exists, which is what this comment used to claim: [`PendingExec::answer`] takes an entry out of
/// the registry and answers it after releasing the lock, so a control thread already past the
/// `remove` finds nothing here to drain and is unaffected by any order this function could keep.
/// What settles it is that the entry answers through its own `dup` ([`pending::Parked::notif_fd`]).
fn close_supervision(notif_fd: libc::c_int, pending: &PendingExec) {
    pending.answer_all(false);
    // SAFETY: notif_fd is our owned descriptor from recv_fd, closed exactly once here. Every parked
    // entry answers through a dup of its own, so this close cannot land under one mid-answer.
    unsafe { libc::close(notif_fd) };
}

/// How long an accepted handoff may say nothing before it is treated as refused.
///
/// Chosen against the shim's own patience rather than against a clock: the shim retries its connect
/// for a second, so a bound comfortably under that leaves a real handoff room to be served on a
/// later pass, while a real one never approaches it — the descriptor is written immediately after
/// `connect` over a unix socket on the same host.
///
/// **The limit, stated because it is not the same bound as the one above.** This ends a *single*
/// silent connection; it does not stop a caller that opens one after another, each costing this
/// much. That is the backlog flood the paragraph above names, and it needs a concurrent accept
/// rather than a deadline. What is closed here is the permanent case, where one connection ended
/// supervision for the whole session.
const HANDOFF_SILENCE: std::time::Duration = std::time::Duration::from_millis(500);

/// Whether an accepted handoff has anything to read within [`HANDOFF_SILENCE`], polled in the same
/// slices the accept loop uses so `stop` keeps being read.
fn handoff_speaks(fd: libc::c_int, stop: &AtomicBool) -> bool {
    let deadline = Instant::now() + HANDOFF_SILENCE;
    while !stop.load(Ordering::Relaxed) {
        if poll_readable(fd, 100) {
            return true;
        }
        if Instant::now() >= deadline {
            return false;
        }
    }
    false
}

/// Poll the listening socket in short slices (honouring `stop`), accept a connection, and receive
/// the listener fd it sends. Returns `None` if stopped first.
///
/// A connection that does not hand over a notification listener does **not** end the wait. The
/// socket is reachable from inside the cage, so the first connection is not necessarily the shim's,
/// and treating a bad handoff as the end of the story would let anything in the cage refuse its own
/// launch by connecting first. Refused and announced, the loop goes back to waiting, and the shim —
/// which retries its connect for a second — is still served. What this does not defend against is a
/// caller that floods the backlog for the whole of that second; that is a different bound, and not
/// one a check on the descriptor can supply.
///
/// Nor does a connection that says **nothing** end it. `recv_fd` has no deadline of its own, and an
/// accepted socket does not inherit the listener's `O_NONBLOCK` on Linux, so a cage process that
/// connected and then held its peace parked this loop in `recvmsg` for the life of the session:
/// `stop` was never read again, and the shim's own handoff was never accepted, so exec supervision
/// ended and every launch failed closed. It is a denial of supervision rather than an escape, but
/// it costs one connection and no privilege. [`HANDOFF_SILENCE`] bounds it.
///
/// Nor, last, does an `accept` that fails for want of a resource. The shim's connection is already
/// queued when this process is out of descriptors or memory, and giving up then drops the listener
/// with the shim's descriptor still in its backlog: the cage's filter loses its only reader and every
/// `execve` behind it fails with `ENOSYS`, a launch that dies of an error naming nothing sbx did.
/// Such a failure is waited out instead ([`accept_error_is_transient`]); any other ends the wait,
/// and both are said out loud.
fn accept_handoff(listener: &UnixListener, stop: &AtomicBool) -> Option<libc::c_int> {
    use std::os::unix::io::AsRawFd;
    let mut announced = false;
    let mut starved = false;
    while !stop.load(Ordering::Relaxed) {
        if !poll_readable(listener.as_raw_fd(), 250) {
            continue;
        }
        match listener.accept() {
            Ok((stream, _)) if !handoff_speaks(stream.as_raw_fd(), stop) => {
                // Silent past the bound: treated exactly as a refused handoff, which is the answer
                // this loop already has for a connection that is not the shim's.
                if !announced {
                    announced = true;
                    crate::diag::warn(
                        "exec supervision: a connection to the handoff socket went silent; \
                         still waiting for the shim's",
                    );
                }
                continue;
            }
            Ok((stream, _)) => match recv_fd(&stream) {
                Ok(fd) => return Some(fd),
                Err(why) => {
                    // Once: a caller that keeps trying would otherwise fill the session's output
                    // with the same line, and the first is the one that says something new.
                    if !announced {
                        announced = true;
                        crate::diag::warn(&format!(
                            "exec supervision: a connection to the handoff socket was refused \
                             ({why}); still waiting for the shim's"
                        ));
                    }
                    continue;
                }
            },
            Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => continue,
            Err(e) if accept_error_is_transient(e.raw_os_error()) => {
                if !starved {
                    starved = true;
                    crate::diag::warn(&format!(
                        "exec supervision: accepting the shim's handoff failed ({e}); retrying"
                    ));
                }
                // The pending connection keeps the listener readable, so the poll above would
                // return at once and this arm would spin; the pause is the poll's own slice.
                std::thread::sleep(std::time::Duration::from_millis(250));
                continue;
            }
            Err(e) => {
                crate::diag::warn(&format!(
                    "exec supervision: the handoff socket cannot accept ({e}), so the shim's \
                     descriptor is never received and the command does not run"
                ));
                return None;
            }
        }
    }
    None
}

/// Whether an `accept` on the handoff socket failed for a reason that passes, so the wait for the
/// shim goes on.
///
/// Resource exhaustion, and the two errors `accept(2)` reports for a connection that went away
/// while queued. `EINTR` is absent because the standard library retries it inside `accept`, and
/// `EAGAIN` because the caller answers it before asking. Everything else -- a descriptor that is
/// not a listening socket, or not a descriptor at all -- fails the same way on every attempt.
fn accept_error_is_transient(errno: Option<libc::c_int>) -> bool {
    matches!(
        errno,
        Some(
            libc::EMFILE
                | libc::ENFILE
                | libc::ENOBUFS
                | libc::ENOMEM
                | libc::ECONNABORTED
                | libc::EPROTO
        )
    )
}

/// The receive loop: for each notified `execve`, read the target path, decide, and respond — a `deny`
/// with `EPERM`, an `allow`/continue, an `ask`-undecided whose target is there by parking it in
/// `pending` for the control plane (never blocking here — the single notification fd must keep
/// draining). Ends when the cage's filter is gone (the fd hangs up) or on stop.
///
/// The expiry sweep runs on the loop itself, not on its idle branch. It sat on the idle branch,
/// which reads as "there is nothing else to do, so tidy up" and is wrong for the one thing the sweep
/// is for: a cage that keeps the notification fd busy never lets the poll time out, so
/// [`pending::ASK_TIMEOUT`] never fires and the parked `execve` the timeout exists to release waits
/// for a human indefinitely. A process tree `execve`ing in a loop is enough to hold it there, and a
/// cage with a parked ancestor has every reason to. Paid once per [`SWEEP_EVERY`] rather than per
/// notification, so a hot loop still costs one registry lock per tick.
fn recv_loop(notif_fd: libc::c_int, stop: &AtomicBool, cx: &Deciding<'_>) {
    let mut last_sweep = Instant::now();
    while !stop.load(Ordering::Relaxed) {
        if last_sweep.elapsed() >= SWEEP_EVERY {
            cx.pending.sweep();
            last_sweep = Instant::now();
        }
        // The hang-up is asked of the poll rather than inferred from a failed receive. `POLLHUP` on
        // the listener is the kernel's own statement that no task behind the filter is left, which
        // is the condition that ends supervision; an errno is not, and reading one as a hang-up is
        // what used to end it early. Anything readable is taken first, so a notification pending
        // alongside the hang-up is still decided before the loop leaves.
        let events = poll_events(notif_fd, 250);
        if events & libc::POLLIN == 0 {
            // A descriptor that can no longer be polled ends the loop too: there is nothing left to
            // receive from, and re-polling it would spin. A kernel that reports no hang-up simply
            // keeps the loop polling until the teardown sets `stop`.
            if events & (libc::POLLHUP | libc::POLLERR | libc::POLLNVAL) != 0 {
                return;
            }
            continue;
        }
        // SAFETY: `seccomp_notif` is an integer header around a `seccomp_data` of integers, so an
        // all-zero value is valid for it; the RECV ioctl below fills it before anything is read.
        let mut req: libc::seccomp_notif = unsafe { std::mem::zeroed() };
        // SAFETY: req is a live, correctly-sized seccomp_notif for the RECV ioctl to fill.
        // `ioctl`'s request argument is `c_ulong` on glibc but `c_int` on musl, so cast the
        // 32-bit request code to whichever the target libc expects (the shipping binary is musl).
        let rc = unsafe { libc::ioctl(notif_fd, notif_recv_code() as libc::Ioctl, &mut req) };
        if rc < 0 {
            let e = io::Error::last_os_error().raw_os_error().unwrap_or(0);
            if recv_ends_supervision(e) {
                return;
            }
            continue;
        }
        handle_notif(notif_fd, &req, cx);
    }
}

/// Whether a failed `SECCOMP_IOCTL_NOTIF_RECV` describes the end of supervision, or only the one
/// notification that was not there.
///
/// `ENOENT` is per-notification and not per-listener. `seccomp_unotify(2)` gives it when the kernel
/// woke this thread for a request that is no longer in `SECCOMP_NOTIFY_INIT` state — the target was
/// killed by a signal between the wake and the notification lock, so its request is gone while the
/// listener is untouched and the next receive serves the next `execve`. Read as a hang-up, it ended
/// the whole run's supervision on one process reaped at the wrong instant: everything parked is
/// denied, the descriptor is closed, and from then on the cage's filter answers every notified
/// `execve` — and, under `[fs] scan`, every notified open — with `ENOSYS`. Fail-closed, and fatal
/// to the session.
///
/// `EINTR` is the same story with a signal in place of the reap. What does end supervision is a
/// descriptor that cannot be received from at all (`EBADF`, `ENOTTY`); the cage's filter going away
/// is recognised in [`recv_loop`] by the hang-up the poll reports, which is the kernel's own
/// statement of it.
fn recv_ends_supervision(e: libc::c_int) -> bool {
    !matches!(e, libc::EINTR | libc::ENOENT)
}

/// Decide one notified `execve` and answer it. The path is read from the parked target's memory.
/// One that could not be read while the target is still parked is refused wherever a rule could have
/// spoken about it, and so is one that was read and is no text ([`exec_verdict`]). The mode's
/// default is left to a target that left its call, which no answer reaches, and to a policy without
/// a rule. An undecided target parks where the mode asks, save one established not to be there.
fn handle_notif(notif_fd: libc::c_int, req: &libc::seccomp_notif, cx: &Deciding<'_>) {
    // A live notification, asked before any of the target's `/proc` is read. This one is an
    // early-out — it saves the work when the target is already gone. The *guard* against reading a
    // stranger's memory is the second check, taken after `/proc/<pid>/mem` is opened: see
    // [`open_target_mem`], which is where the ordering that makes it a proof lives.
    if !notif_id_valid(notif_fd, req.id) {
        return;
    }
    // The open family is decided by *content* and answered here, never falling through to the exec
    // policy below — which reads a different argument and would judge an open against exec rules.
    // Checked on the syscall number rather than on the lens being present, so a notification the
    // filter should not have produced is still answered as an open.
    if let Some((dirfd, path_addr)) = open_args(req.data.nr, &req.data.args) {
        handle_open(notif_fd, req, dirfd, path_addr, cx.open, cx.undecidable);
        return;
    }
    // The exec family, read from its own registers for the reason [`exec_args`] states. A
    // notification that is neither an open nor an exec is refused rather than judged: the shim's
    // filter produces only these five numbers, so a sixth means the filter and this supervisor
    // disagree about what is being supervised, and the module's fail-closed doctrine says an
    // unenforced call must not run in place of an enforced one.
    let Some((exec_dirfd, path_addr)) = exec_args(req.data.nr, &req.data.args) else {
        respond_errno(notif_fd, req.id, libc::EPERM);
        return;
    };
    let caller = caller_chain(cx, req.pid);
    let decided = exec_verdict(
        cx,
        &caller,
        req.pid,
        exec_dirfd,
        path_addr,
        // `None` for a syscall with no argument vector, which the exec pair does not have -- the
        // same mapping the path came from, read from its own register.
        exec_argv_arg(req.data.nr, &req.data.args).unwrap_or(0),
        notif_of(notif_fd, req.id),
    );
    let Decided {
        verdict,
        shown,
        probed,
        because,
    } = &decided;
    let (verdict, shown) = (*verdict, shown.as_str());
    let by = caller.last().map(String::as_str).unwrap_or_default();
    match verdict {
        Verdict::Allow => {
            cx.ring.push_verdict(req.pid, by, shown, "allow");
            respond_continue(notif_fd, req.id);
        }
        Verdict::Deny => {
            let errno = deny_errno(*because, req.pid, probed);
            // A name lookup is one `execve` per `PATH` entry, so a program found in the fourth
            // directory leaves three refusals behind it — of files that were never there. Recorded
            // apart from a refusal of something real, because they are the same event a cage with
            // no policy at all would produce, and a warning that fires when nothing was denied
            // teaches a reader to stop reading it.
            let recorded = if errno == libc::ENOENT {
                "absent"
            } else {
                "deny"
            };
            cx.ring.push_verdict(req.pid, by, shown, recorded);
            // Announce only a refusal of something that was **there**. A `PATH` walk refuses one
            // candidate per directory it passes through, and announcing those would raise a handful
            // of notifications every time a program is simply found somewhere other than the first
            // entry — while the run succeeded and nothing was kept from it. Same rule the refusal
            // report applies, for the same reason.
            if recorded == "deny"
                && let Some(detail) = refusal_detail(*because, by)
            {
                cx.notifier.block(crate::notify::Block {
                    event: crate::notify::NotifyEvent::Proc,
                    subject: shown.to_string(),
                    reason: "denied-by-policy".to_string(),
                    detail,
                    // No `sbx proc allow` suggestion: under `enforce` the rule that refused is a
                    // deliberate `deny` entry, and a one-line "allow it" would invite undoing the
                    // very thing that was asked for. `sbx proc logs` is where the decision is read.
                    fix: String::new(),
                });
            }
            respond_errno(notif_fd, req.id, errno);
        }
        // Nobody is asked about a program that is not there. Left to park, every `PATH` entry a
        // name lookup passes through before the one that holds the program would hold the lookup
        // for an answer of its own. The absence is answered here rather than left to the kernel,
        // which would run a file put there since. One that could not be established parks like a
        // program that is there ([`refusal_errno`]).
        Verdict::Ask if refusal_errno(req.pid, probed) == libc::ENOENT => {
            cx.ring.push_verdict(req.pid, by, shown, "absent");
            respond_errno(notif_fd, req.id, libc::ENOENT);
        }
        Verdict::Ask => {
            // Park it: register the kernel notification id so the control plane can answer it later.
            // The receive loop does not block — it returns to draining the next notification.
            cx.ring.push_verdict(req.pid, by, shown, "ask");
            if cx.pending.park(notif_fd, req.id, req.pid, shown) {
                let asking = cx.notifier.ask(crate::notify::Block::waiting(
                    shown.to_string(),
                    "program",
                    Some(ASK_TIMEOUT),
                    "sbx proc pending",
                ));
                cx.pending.hold(req.id, asking);
            }
        }
    }
}

/// The errno an exec refusal answers with: the kernel's own where the refusal stands in for one the
/// kernel would make, and otherwise the one [`refusal_errno`] chooses from the file the syscall
/// carried.
fn deny_errno(because: Because, pid: u32, probed: &str) -> libc::c_int {
    match because {
        Because::ShebangTooDeep => libc::ELOOP,
        Because::Unterminated(errno) | Because::Unnameable(errno) => errno,
        Because::Policy | Because::UnreadableLoaderArgv | Because::UnreadableShebang => {
            refusal_errno(pid, probed)
        }
    }
}

/// What the announcement of an exec refusal says, or `None` for a refusal that is not announced.
/// `by` is the calling program, empty where the policy does not decide by caller.
fn refusal_detail(because: Because, by: &str) -> Option<String> {
    Some(match because {
        // Said apart from a rule's refusal, because it is not one: nothing in the policy named
        // this program, and the reader's next move is different.
        Because::UnreadableLoaderArgv => "this runs a dynamic loader, and which program its \
             arguments name could not be established — so the exec policy had no name to match and \
             it was refused rather than run"
            .to_string(),
        Because::UnreadableShebang => "the first bytes of this file could not be read, so the \
             interpreter a `#!` line or an ELF header may name could not be decided — and a file this sandbox can \
             reach without reading runs its interpreter all the same, so it was refused rather than \
             run"
            .to_string(),
        Because::Unnameable(_) => "the name of this program is not UTF-8 text, so no rule of the \
             exec policy could be matched against it, and it was refused rather than run"
            .to_string(),
        Because::ShebangTooDeep => format!(
            "this file's `#!` chain names more than {SHEBANG_HOPS} interpreters in turn, which the \
             kernel refuses to follow, so it was refused without the last of them being named"
        ),
        Because::Policy if by.is_empty() => {
            "the exec policy does not allow this program to run".to_string()
        }
        Because::Policy => format!("`{by}` is not allowed to run it by the exec policy"),
        // The kernel's own refusal, given in its place: see [`Because::Unterminated`].
        Because::Unterminated(_) => return None,
    })
}

/// How the caller of a notified `execve` is addressed, when the policy decides by caller at all.
///
/// One element today: the program the calling process **is** at the moment of the syscall, read from
/// `/proc/<pid>/exe`. A chain rather than a bare program because the address is what a deeper form
/// would lengthen, and because `decide_chain` reading only the last element is a fact stated in one
/// place instead of a signature everything would have to change.
///
/// `/proc/<pid>/exe` and not the argv the process was started with: a process writes its own
/// `cmdline`, so that is the caller's own account of itself. `exe` is the kernel's, it survives
/// `fork` (a child that has not exec'd is still its parent's program), and it survives reparenting —
/// so a double-fork does not turn a program into an unknown. It resolves symlinks, which is why the
/// keys a policy is built from are resolved the same way and never guessed.
///
/// Skipped entirely under a flat policy, where the caller decides nothing. Measured on a workload
/// that does nothing but `execve`, the `readlink` costs ~3 µs: about a sixth of the ~17 µs the
/// supervisor spends per notification, and a tenth of the ~31 µs enforcement adds to an `execve`.
/// Small in absolute terms — but there is one receive loop for the whole cage, so per-notification
/// work is a throughput ceiling and not merely a latency; and a syscall issued for an answer nobody
/// reads is not a small cost, it is a wrong one.
fn caller_chain(cx: &Deciding<'_>, pid: u32) -> Vec<String> {
    if cx.policy.graph.is_none() {
        return Vec::new();
    }
    // `into_string` and not `to_string_lossy`: this string is matched against the policy's caller
    // nodes and recorded as who reached, and a lossy one is neither. Every byte the encoding cannot
    // carry becomes the same replacement character, so two callers that are different programs
    // arrive here under one name — the same collapse a trust marker's key must not make. A name
    // that cannot be carried is not a name, and joins the reads that did not work.
    let named = std::fs::read_link(format!("/proc/{pid}/exe"))
        .ok()
        .and_then(|p| p.into_os_string().into_string().ok());
    let Some(program) = named else {
        // An empty chain matches no node, so the mode's default decides — and the ring records this
        // `execve` with no caller, exactly as it records one under a policy that does not decide by
        // caller at all. Nothing in the log separates those, so the count does.
        if cx.undecidable.caller.fetch_add(1, Ordering::Relaxed) == 0 {
            crate::diag::warn(&format!(
                "could not read the program that issued an `execve`, so the per-caller policy had \
                 no node to match and the mode's default decided it: {}",
                unmatched_word(cx.policy)
            ));
        }
        return Vec::new();
    };
    vec![program]
}

/// Which errno a refusal answers with: `ENOENT` when the target does not exist, `EPERM` otherwise.
///
/// This is not a security choice — the syscall never runs either way, and a file's absence is not a
/// secret the caller could not learn with `stat`. It is what keeps a **name lookup behaving like a
/// name lookup**. `execvp("git")` is not one syscall: it issues an `execve` per `PATH` entry until
/// one succeeds, and glibc only keeps walking on `ENOENT`/`EACCES`. Answering `EPERM` for a
/// candidate that was never there aborts the walk before it reaches the directory that has the
/// program — so under an allowlist keyed to absolute paths, every allowed program not sitting in the
/// first `PATH` entry would become unlaunchable. Measured, not assumed.
///
/// The target's path is read in **its** mount namespace, so existence is tested through
/// `/proc/<pid>/root`. Anything that cannot be resolved that way (a relative path, a dead target)
/// keeps `EPERM`, the stricter answer.
///
/// Resolved through [`probe_in_cage_root`] rather than by a plain `exists()` on the joined path,
/// and that is a security choice even though the errno is not. Prefixing `/proc/<pid>/root` puts
/// the walk on the cage's mounts only until it meets a symlink whose target begins with `/`: such a
/// target restarts resolution at the *resolving* process's root, which is this one's. A cage that
/// plants `ln -s / /tmp/x` and then asks about `/tmp/x/<anything>` reads the answer off the host's
/// filesystem, one name per refused `execve` -- and under [`crate::proc_policy::ProcMode::Confine`], where every
/// unmatched target is refused, it can ask about any absolute path at all. The same rule is written
/// out at [`open_lens::vouched_probe`], for the same walk; this is the second caller of it.
///
/// That walk closes the second route out of a root as well, and this is the caller that needs it:
/// `/proc/self` names the process doing the resolving, so a cage that spells
/// `/proc/self/root/<path>` would otherwise be answered about the supervisor's filesystem. A scoped
/// lookup refuses a magic link outright, so nothing further is asked for once the path names a
/// process outright — see [`probe_in_cage_root`].
///
/// Which is why `self` is spelled out first, with [`cage_spelling`], exactly as the read of an
/// exec target does. The kernel answers `self` with the number of whoever performs the
/// lookup, in the pid namespace of the `/proc` being walked, and this walk is performed from
/// outside the cage's: the component names a process that is not there, or -- worse, because it is
/// silent -- the supervisor's own entry, so `/proc/self/fd/<n>` is answered about a descriptor the
/// supervisor holds rather than the one the cage is executing. Either way the answer is about the
/// wrong process, and an `ENOENT` from it files a refusal of something real under the heading this
/// function keeps for a `PATH` walk's misses, where it is neither announced nor read.
fn refusal_errno(pid: u32, path: &str) -> libc::c_int {
    if !path.starts_with('/') {
        return libc::EPERM;
    }
    // A name the kernel marks `(deleted)` is not a path the syscall carried: it is what a
    // descriptor's own `/proc` link reads when the object behind it has no link left -- a `memfd`,
    // or a file unlinked since it was opened. The object is *there*, and the exec would have run
    // it, so answering `ENOENT` would both tell the cage the wrong thing and file a real refusal
    // under the heading this function keeps for a `PATH` walk's misses, where it is neither
    // announced nor read.
    if path.ends_with(" (deleted)") {
        return libc::EPERM;
    }
    // A link into the caller's own `/proc` entry is read for what it means to the cage first, as
    // the read of the target's head reads it: `/dev/stdin` walked from the cage's root still meets
    // `self`, which names nothing for this process when the cage has a pid namespace of its own.
    // A `self` in a `/proc` the cage covered names nothing this process walks, and is left to the
    // cage's own walk below.
    // One whose `self` cannot be told for the caller is no name this process can establish.
    if let Some(target) = proc_self_behind_a_link(pid, libc::AT_FDCWD, path) {
        if target.undecided {
            return libc::EPERM;
        }
        if !target.path.as_os_str().is_empty() {
            return match open_probe(&target.path) {
                Err(libc::ENOENT) => libc::ENOENT,
                _ => libc::EPERM,
            };
        }
    }
    // What stands behind a link that is no text is not known either: the exec was refused for it
    // ([`exec_head`]), and a walk that finds nothing there would call it a miss.
    if stopped_at_a_link_of_no_text(pid, libc::AT_FDCWD, path) {
        return libc::EPERM;
    }
    // A caller with no number to name it with, or one whose number cannot be told, leaves nothing
    // to ask about, which takes the stricter answer.
    let Ok(path) = cage_spelling(pid, libc::AT_FDCWD, path) else {
        return libc::EPERM;
    };
    errno_in_cage_root(pid, Path::new(path.as_ref()))
}

/// [`refusal_errno`] for a path that is no text, which the rewriting of `self` cannot carry.
///
/// A path naming `self` or `thread-self` therefore takes the stricter answer without being walked:
/// a walk made from here finds nothing behind either in a cage with a pid namespace of its own, and
/// would answer an absence for a program that is there. A link that leads to one is not looked for,
/// and what it hides is refused as an absence.
fn unnameable_errno(pid: u32, path: &[u8]) -> libc::c_int {
    use std::os::unix::ffi::OsStrExt;
    let names_the_caller = path
        .split(|&byte| byte == b'/')
        .any(|component| matches!(component, b"self" | b"thread-self"));
    if !path.starts_with(b"/") || names_the_caller {
        return libc::EPERM;
    }
    errno_in_cage_root(pid, Path::new(std::ffi::OsStr::from_bytes(path)))
}

/// The errno a refusal of `absolute` answers with, from whether the cage's root holds it
/// ([`refusal_errno`]).
fn errno_in_cage_root(pid: u32, absolute: &Path) -> libc::c_int {
    match probe_in_cage_root(pid, absolute) {
        Ok(fd) => {
            // SAFETY: fd is this call's own descriptor, returned by the probe and closed once.
            // Nothing is read through it -- the question was whether it could be opened at all.
            unsafe { libc::close(fd) };
            libc::EPERM
        }
        // The only errno that keeps a name lookup walking, and the only one this asks about.
        // Anything else (a directory it may not traverse, a kernel without `openat2`) is a path
        // this supervisor could not establish, which takes the stricter answer.
        Err(libc::ENOENT) => libc::ENOENT,
        Err(_) => libc::EPERM,
    }
}

#[cfg(test)]
mod open_path_tests;

#[cfg(test)]
mod tests;

#[cfg(test)]
mod walk_tests;

//! The two verbs that address a cage somebody else built: `sbx session attach` and
//! `sbx session stop`, with the confirmation renderers they share with the foreground GUI hint.
//!
//! Nothing here is part of a launch. Neither verb resolves a configuration, provisions a package or
//! builds a spec: `attach` enters namespaces bubblewrap already made and `stop` signals a pid the
//! registry vouched for, so the whole file shares no state with the pipeline in [`super`] — the
//! same criterion that keeps [`crate::sandbox::projects`] out of it. The mechanism `attach` drives
//! lives in [`mod@crate::sandbox::attach`]; what is decided here is which session is meant, how it
//! is entered, and what the operator is told afterwards.

use super::cage::cstring;
use super::*;

/// Render the line `sbx session attach` prints before entering a live cage (stderr). Attaching is an
/// announcement, not a completed change, so the verb stays plain; the session pid and label are the
/// identifier (cyan) and the parenthetical is secondary detail (dim).
fn render_attaching(pid: u32, label: &str, pal: &crate::style::Palette) -> String {
    let (n, r) = (pal.name, pal.reset);
    format!(
        "sbx: attaching to session {n}{pid}{r} ({n}{label}{r}) {}",
        crate::style::dim_prose(
            "(a shell in its live cage — type `exit` to leave the agent running)",
            pal
        )
    )
}

/// The name a launch shows in the graphical-app stop hint: the app name for an `sbx app`, else the
/// program's own basename for a plain `sbx run` into a GUI project. Falls back to a generic word if
/// the command is somehow empty, so the hint is always well-formed.
pub(super) fn launch_display_name(runtime: &binds::Runtime, cmd: &[OsString]) -> String {
    match runtime {
        binds::Runtime::GlobalApp(name) | binds::Runtime::ProjectApp(name) => (*name).to_string(),
        binds::Runtime::ProjectDefault => cmd
            .first()
            .map(|c| {
                Path::new(c)
                    .file_name()
                    .unwrap_or(c.as_os_str())
                    .to_string_lossy()
                    .into_owned()
            })
            .unwrap_or_else(|| "the app".to_string()),
    }
}

/// The line a foreground graphical launch prints (stderr) so the user knows how to stop it: its UI
/// is the window, so closing that window is named first, and the caveat that costs a user the most
/// time is named with it — an app that hides to a tray keeps running, and the cage provides no tray
/// to bring it back from. Then the two escape hatches, because a single Ctrl+C — though forwarded —
/// is ignored by a GUI app: a double Ctrl+C force-quits the session, and `sbx session stop <pid>`
/// works from any other terminal. The app name is the identifier (cyan); the rest is plain, matching
/// the restraint of the attach announcements. The name is written out ([`crate::diag::visible`]):
/// for a plain `sbx run` it is the basename of the command as typed.
pub(super) fn render_gui_stop_hint(name: &str, pid: u32, pal: &crate::style::Palette) -> String {
    let (n, r) = (pal.name, pal.reset);
    let name = crate::diag::visible(name);
    format!(
        "sbx: {n}{name}{r} {}",
        crate::style::prose(
            &format!(
                "is graphical — close its window to quit, unless it hides to a tray instead, \
                 which this cage provides none of; press Ctrl+C twice here to quit it anyway, or \
                 `sbx session stop {pid}` from another terminal."
            ),
            pal
        )
    )
}

/// `sbx session attach <id> [-- command [args...]]`: join a *running* session's cage and either
/// open an interactive shell **inside** it or run one command there — the agent's live processes,
/// its real `/tmp`, its network — the way `docker exec` / `docker exec -it` works. `<id>` is the
/// PID `sbx session ls` shows. With no command it opens the interactive rc shell (needs a terminal);
/// with `-- command` it runs that command, driven through a pty when stdin is a terminal (so an
/// interactive tool keeps job control) or through inherited stdio when it is a pipe/script (so bytes
/// pass through clean for scripting). Unlike a launch, this enters namespaces bubblewrap already
/// built (via `setns`), so it provisions nothing and re-resolves no config; it re-applies the cage's
/// confinement (seccomp denylist + `no_new_privs` + capability drop) so the joined process is
/// confined at least as tightly as the agent. See [`mod@crate::sandbox::attach`] for the mechanism and its
/// one inherent residual (the command binary comes from the agent's own mount namespace).
pub(crate) fn attach(id: &str, cmd: &[OsString]) -> ExitCode {
    let layout = match crate::layout_or_fail() {
        Ok(l) => l,
        Err(code) => return code,
    };
    let sessions = match crate::session::Registry::at(layout.data_dir()).list() {
        Ok(s) => s,
        Err(e) => {
            crate::diag::error(&format!(
                "sbx session attach: cannot read the session registry: {e}"
            ));
            return ExitCode::FAILURE;
        }
    };
    // A pid is unique among live processes but a derived cage name is not, so every session is
    // weighed and an id several answer to is refused rather than guessed at. Resolve the target
    // before the terminal check, so an unresolved id is reported even without a tty.
    let target = match crate::session::answering(&sessions, id) {
        Ok(one) => one.clone(),
        Err(many) if many.is_empty() => {
            crate::diag::error(&format!(
                "sbx session attach: no live session '{}' — run `sbx session ls` to list them.",
                crate::diag::visible(id)
            ));
            return ExitCode::from(2);
        }
        Err(many) => {
            crate::session::report_ambiguous_id("session attach", id, &many);
            return ExitCode::from(2);
        }
    };
    // SAFETY: `isatty` only inspects fd 0. A bare attach opens an interactive shell, which needs a
    // real terminal (like `shell`); a command drives its terminal setup from this — a pty when it
    // has one, inherited stdio otherwise — so it imposes no terminal requirement.
    let stdin_tty = unsafe { libc::isatty(0) } == 1;
    if cmd.is_empty() && !stdin_tty {
        crate::diag::error(
            "sbx: `sbx session attach` needs a terminal on stdin (or pass `-- command`).",
        );
        return ExitCode::from(2);
    }

    // Locate a live process inside the cage (the session pid is the cage's host-side anchor). The
    // record's project is what identifies *this session's* cage among the supervisor's other
    // sandboxed children — the broker and signer plugin fences — since only the payload cage mounts
    // it. A `None` here means the cage has no in-namespace process left — it exited between
    // `sbx session ls` and now, or the host has no user namespaces (then it never had a cage).
    let cage_pid = match crate::sandbox::attach::find_cage_target(target.pid, &target.project) {
        Some(crate::sandbox::attach::CageTarget::Agent(pid)) => pid,
        // The cage is up but holds only its own bubblewrap, which stands in for the payload in
        // neither of the things this path reads off it: its `environ` is the launching one, and
        // it sits in the parent's pid namespace rather than the one it made for its child. A
        // shell entered through it would hold the host's `HOME` and survive the session's end.
        // Saying the session has nothing to enter is both true and the answer a caller can act
        // on: a launch still provisioning becomes enterable on its own.
        Some(crate::sandbox::attach::CageTarget::MonitorOnly(_)) => {
            crate::diag::error(&format!(
                "sbx session attach: session '{id}' has no live process to enter — its cage is up \
                 but holds no agent yet (a launch still starting), or the agent has exited (run \
                 `sbx session ls`)."
            ));
            return ExitCode::FAILURE;
        }
        None => {
            crate::diag::error(&format!(
                "sbx session attach: session '{id}' has no live process to enter — it may have just exited \
                 (run `sbx session ls`)."
            ));
            return ExitCode::FAILURE;
        }
    };
    let cage = match crate::sandbox::attach::open_cage_handle(cage_pid, &target.project) {
        Ok(h) => h,
        Err(e) => {
            crate::diag::error(&format!(
                "sbx session attach: cannot open a handle to the cage of session '{id}': {e}"
            ));
            return ExitCode::FAILURE;
        }
    };
    let environ = crate::sandbox::attach::read_environ(cage_pid);
    // An in-cage payload is exec'd with the cage's own environment, so an empty read is never that
    // environment: it is a process caught between its fork and its exec, or an `environ` this uid
    // is not allowed to read. A shell started from nothing does not start from nothing — it falls
    // back to the home `/etc/passwd` names and keeps the launching directory, so the operator gets
    // the cage's filesystem under the host's `HOME` and cwd, which is the outcome choosing an agent
    // over the monitor exists to prevent. It is the same "not yet", and it takes the same answer.
    if environ.is_empty() {
        crate::diag::error(&format!(
            "sbx session attach: session '{id}' has no live process to enter — its agent's \
             environment cannot be read yet (a launch still starting), or the agent has exited \
             (run `sbx session ls`)."
        ));
        return ExitCode::FAILURE;
    }

    // The in-cage argv: the interactive rc shell for a bare attach, or the command run through
    // `bash -c 'exec -- "$@"'` so bash resolves it on the cage PATH and execs it in place.
    let argv_owned = match attach_argv(cmd) {
        Ok(a) => a,
        Err(e) => {
            crate::diag::error(&format!("sbx session attach: {e}"));
            return ExitCode::FAILURE;
        }
    };

    if crate::sandbox::attach::under_a_filter(cage_pid) {
        crate::diag::warn(OUTSIDE_THE_FILTER);
    }

    // Only the interactive shell announces itself ("type `exit` to leave"); a command is silent
    // like `sbx run`, so its stdout/stderr are exactly the command's.
    if cmd.is_empty() {
        let epal = crate::style::Palette::for_stream(io::stderr().is_terminal());
        errln!("{}", render_attaching(target.pid, &target.label(), &epal));
    }

    // A terminal on stdin drives the command through a pty (interactive, job control); a pipe or
    // script through inherited stdio (clean bytes). A bare shell always takes the pty path — it is
    // gated to a terminal above, so `stdin_tty` holds here.
    let report = match crate::sandbox::attach::JoinReport::new() {
        Ok(report) => report,
        Err(e) => {
            crate::diag::error(&format!("sbx: cannot prepare the attach session: {e}"));
            return ExitCode::FAILURE;
        }
    };
    let result = if stdin_tty {
        supervise_attach(cage, &environ, &argv_owned, report.write_end())
    } else {
        run_attach_direct(cage, &environ, &argv_owned, report.write_end())
    };
    if let Some(why) = report.failure() {
        crate::diag::error(&format!(
            "sbx session attach: nothing was run in session '{id}': {why}"
        ));
    }
    match result {
        Ok(code) => ExitCode::from(code as u8),
        Err(e) => {
            crate::diag::error(&format!("sbx: attach session failed: {e}"));
            ExitCode::FAILURE
        }
    }
}

/// Said by an attach to a session whose own programs run under a filter the joined command is not
/// in ([`crate::sandbox::attach::under_a_filter`]).
const OUTSIDE_THE_FILTER: &str = "sbx session attach: this session's `[proc]` and `[fs] scan` rules \
     cover the programs it runs, not what you run here: nothing in this attach is refused, asked \
     about or logged by them, including a program the agent left on its `PATH`";

/// Build the in-cage argv for an attach. With no command this is the interactive shell reading the
/// in-cage rc (mise activation + the `(sbx-<slug>)` prompt), exactly like an interactive `sbx run`. With a
/// command it is `bash -c 'exec -- "$@"' bash <cmd> [args…]`: bash resolves `<cmd>` on the cage
/// PATH (from the cage environment passed as its `envp`) and execs it **in place**, so the
/// command's exit status propagates; the command is passed **positionally** (`"$@"`), so no
/// argument is ever interpreted as shell syntax — zero injection surface. `/bin/bash` and the rc
/// are absolute cage paths that resolve in the cage's own mount namespace once the child has
/// entered it.
fn attach_argv(cmd: &[OsString]) -> io::Result<Vec<CString>> {
    if cmd.is_empty() {
        return Ok(vec![
            cstring(binds::SANDBOX_BASH.as_bytes())?,
            cstring(b"--rcfile")?,
            cstring(binds::SHELL_RC_INCAGE.as_bytes())?,
        ]);
    }
    let mut argv = vec![
        cstring(binds::SANDBOX_BASH.as_bytes())?,
        cstring(b"-c")?,
        cstring(binds::EXEC_COMMAND.as_bytes())?,
        cstring(b"bash")?,
    ];
    for arg in cmd {
        argv.push(cstring(arg.as_bytes())?);
    }
    Ok(argv)
}

/// Supervise a real attach: open a pty, fork a child that joins the cage's namespaces and execs the
/// confined `argv_owned` inside it, and relay the terminal — the same pty machinery as
/// [`supervise`], but the child enters an *existing* cage rather than launching a new one, so there
/// is no bwrap argv, no cgroup scope, and no session record (the attach guest is a transient guest
/// of the agent's cage, not a session of its own). Used for a bare interactive shell and for a
/// command run from a terminal (so an interactive tool keeps job control).
fn supervise_attach(
    cage: crate::sandbox::attach::CageHandle,
    environ: &[u8],
    argv_owned: &[CString],
    report: libc::c_int,
) -> io::Result<i32> {
    let client = std::process::id() as libc::pid_t;
    // The baseline mandatory denylist — never a project's `[seccomp] allow` relaxation — so the
    // joined process is confined at least as tightly as the agent. Compiled before the fork.
    let filters =
        crate::sandbox::seccomp::filter_bytes(&crate::sandbox::seccomp::SeccompPolicy::default());

    // argv: prebuilt by `attach_argv` (the interactive rc shell, or `bash -c 'exec -- "$@"' …`),
    // resolving in the cage's own mount namespace once the child has entered it.
    let mut argv: Vec<*const libc::c_char> = argv_owned.iter().map(|c| c.as_ptr()).collect();
    argv.push(std::ptr::null());

    // envp: the agent's own cage environment (its PATH, proxy, and CA settings), with TERM set to
    // the attaching terminal's so rendering and resize match.
    let term = std::env::var("TERM").ok();
    let envp_owned = crate::sandbox::attach::build_env(environ, term.as_deref());
    let mut envp: Vec<*const libc::c_char> = envp_owned.iter().map(|c| c.as_ptr()).collect();
    envp.push(std::ptr::null());

    // The child of the fork below: it calls only async-signal-safe code — `attach::enter_and_exec`
    // uses raw syscalls only — on the argv/envp/filters/pidfd prepared above, and never returns.
    // The capture is by value, so the parent's copy of the cage handle (and its pidfd) is released
    // as soon as the fork returns rather than held for the session; the child has its own.
    let in_child = move |slave: libc::c_int| -> std::convert::Infallible {
        // SAFETY: the enclosing closure is `fork_with_pty`'s child, so this runs between `fork` and
        // `exec`, which is exactly `enter_and_exec`'s contract: `filters`, `argv` and `envp` were
        // built before the fork and moved in, the cage handle carries its own pidfd, and the call
        // never returns.
        unsafe {
            crate::sandbox::attach::enter_and_exec(
                &cage,
                &filters,
                crate::sandbox::attach::TtyMode::Pty(slave),
                argv.as_ptr(),
                envp.as_ptr(),
                report,
                client,
            )
        }
    };
    // SAFETY: the closure honours the async-signal-safe contract above, and the parent is
    // single-threaded here (attach starts no egress proxy thread). No GUI double-Ctrl+C on this
    // path, so the relay runs with `gui` false.
    unsafe { fork_with_pty(false, in_child) }.map_err(PtyFailure::into_io)
}

/// Run an attach command with **inherited** stdio (no pty): fork a child that joins the cage's
/// namespaces and execs the confined `argv_owned` inside it, keeping sbx's own stdin/stdout/stderr,
/// then wait and mirror its exit status. This is the pipe/script path — bytes pass through clean
/// (no pty `\n`→`\r\n` translation), so `sbx session attach <id> -- cmd` composes with pipes and
/// redirection. Only reached when stdin is not a terminal (a command from a terminal takes the pty
/// path in [`supervise_attach`] for interactive job control).
fn run_attach_direct(
    cage: crate::sandbox::attach::CageHandle,
    environ: &[u8],
    argv_owned: &[CString],
    report: libc::c_int,
) -> io::Result<i32> {
    let client = std::process::id() as libc::pid_t;
    // The same baseline denylist the pty path installs — the command is confined at least as
    // tightly as the agent, never a project's `[seccomp] allow` relaxation. Compiled before the fork.
    let filters =
        crate::sandbox::seccomp::filter_bytes(&crate::sandbox::seccomp::SeccompPolicy::default());

    let mut argv: Vec<*const libc::c_char> = argv_owned.iter().map(|c| c.as_ptr()).collect();
    argv.push(std::ptr::null());

    // envp: the agent's own cage environment (PATH/proxy/CA), TERM carried through from sbx.
    let term = std::env::var("TERM").ok();
    let envp_owned = crate::sandbox::attach::build_env(environ, term.as_deref());
    let mut envp: Vec<*const libc::c_char> = envp_owned.iter().map(|c| c.as_ptr()).collect();
    envp.push(std::ptr::null());

    // SAFETY: between fork and exec the child touches only async-signal-safe code
    // (`attach::enter_and_exec` — raw syscalls only) with the prebuilt argv/envp/filters/pidfd. The
    // parent is single-threaded here (attach starts no egress proxy thread). The child inherits
    // sbx's stdin/stdout/stderr (`TtyMode::Inherit`), so the command's I/O passes through clean.
    let child = unsafe { libc::fork() };
    if child < 0 {
        return Err(io::Error::last_os_error());
    }
    if child == 0 {
        // SAFETY: reached only in the freshly forked child (`child == 0`), which is what
        // `enter_and_exec` requires: everything it reads — the cage handle's pidfd, `filters`,
        // `argv`, `envp` — was prepared before the fork, and the call never returns.
        unsafe {
            crate::sandbox::attach::enter_and_exec(
                &cage,
                &filters,
                crate::sandbox::attach::TtyMode::Inherit,
                argv.as_ptr(),
                envp.as_ptr(),
                report,
                client,
            );
        }
    }

    // Parent: the child holds its own copy of the cage handle across the fork, so drop ours.
    drop(cage);
    // Reap the child (the `enter_and_exec` intermediary), which has already normalized its
    // grandchild's exit into a plain status (`128 + signo` for a signal death, `125` for a step of
    // the join that failed, `127` for a program the cage does not have), so `WEXITSTATUS` alone
    // carries the command's exit code.
    let mut status: libc::c_int = 0;
    loop {
        // SAFETY: `child` is the pid `fork` returned and this loop is its only reaper, so the
        // number still names that process; `status` is a live local for the kernel to fill.
        if unsafe { libc::waitpid(child, &mut status, 0) } >= 0 {
            break;
        }
        let e = io::Error::last_os_error();
        if e.raw_os_error() != Some(libc::EINTR) {
            return Err(e);
        }
    }
    Ok(crate::sandbox::pty::exit_code(status))
}

/// Render the `sbx session stop --all` line for an empty registry (stdout): nothing to stop is a no-op
/// success, so the message is secondary detail (dim).
fn render_no_active_sessions(pal: &crate::style::Palette) -> String {
    let (dim, r) = (pal.dim, pal.reset);
    format!("sbx session stop: {dim}no active sessions to stop.{r}")
}

/// `sbx session stop <id>...` / `sbx session stop --all`: stop running sessions. With ids, stop the named ones (the
/// pids `sbx session ls` shows); with `all`, stop every live session. Each session is sent SIGTERM, then
/// SIGKILL if it has not exited within `grace`. Targets are resolved through the same
/// liveness-validated registry `attach` uses, so a stale or reused pid is never signalled. For ids,
/// reports each and exits 2 if any matched no live session, else 0; for `--all`, stopping nothing is
/// a no-op success (there is simply nothing to do). A session the host refused a *handle* on — not
/// the same thing as one that had already exited — is reported and exits 1 under either form: it
/// may still be running, which outranks a name that matched nothing.
///
/// Residuals (named, not fixed here), both because a signal terminates a supervisor without running
/// its RAII drops:
/// - the `network = "deny"` supervisor leaves its per-session egress socket and CA under
///   `<data>/egress/` on disk, as any crash or `SIGKILL` of that process does. They stay until the
///   next cage launches, which sweeps the runtime files of every launch whose pid is gone
///   ([`crate::sandbox::gc::sweep_runtime_dirs`]), or until `sbx gc`.
/// - stopping an interactive `sbx run` session signals its pty supervisor, which gives the owner's
///   terminal back the moment the `SIGTERM` arrives, then ends. A supervisor stuck writing the
///   session's output to a standard output that stopped taking it ends only at the `SIGKILL` after
///   `grace`, with that terminal given back already. It cannot when the `SIGKILL` comes first (a
///   `grace` of zero): that terminal is left in raw mode and needs a `reset`. Stopping a
///   backgrounded agent — the verb's purpose — is unaffected. `--all` targets *every* session,
///   interactive shells included (a deliberate choice — "all" means all, matching how `sbx session
///   stop <id>` already treats a shell).
pub(crate) fn stop(ids: &[&str], grace: Duration, all: bool) -> ExitCode {
    let layout = match crate::layout_or_fail() {
        Ok(l) => l,
        Err(code) => return code,
    };
    let registry = crate::session::Registry::at(layout.data_dir());
    let sessions = match registry.list() {
        Ok(s) => s,
        Err(e) => {
            crate::diag::error(&format!(
                "sbx session stop: cannot read the session registry: {e}"
            ));
            return ExitCode::FAILURE;
        }
    };

    // The outcome lines go to stderr, so they take their hue from stderr — built once, not per
    // session in the `--all` loop.
    let epal = crate::style::Palette::for_stream(io::stderr().is_terminal());

    if all {
        if sessions.is_empty() {
            let pal = crate::style::Palette::for_stream(io::stdout().is_terminal());
            outln!("{}", render_no_active_sessions(&pal));
            return ExitCode::SUCCESS;
        }
        // Sessions are independent cages (separate pid namespaces), so they are torn down one after
        // another — never interfering. A well-behaved agent exits on SIGTERM well before its grace
        // window elapses, so this is not grace-per-session in practice.
        let mut all_accounted = true;
        for target in &sessions {
            all_accounted &= stop_session(&registry, target, grace, &epal);
        }
        return ExitCode::from(stop_exit_code(!all_accounted, false));
    }

    let mut any_missing = false;
    let mut any_unstopped = false;
    // The sessions an earlier id of this run has stopped. The list was read once, before the
    // first stop, so it still holds them.
    let mut stopped: Vec<u32> = Vec::new();
    for id in ids {
        // Weighed against every session, not the first match: a cage name is derived and several
        // live sessions can answer to it, and stopping the wrong one is not recoverable.
        let target = match stop_target(&sessions, id, &stopped) {
            Ok(Some(one)) => one,
            Ok(None) => continue,
            Err(many) if many.is_empty() => {
                crate::diag::error(&format!(
                    "sbx session stop: no live session '{}' — run `sbx session ls` to list them.",
                    crate::diag::visible(id)
                ));
                any_missing = true;
                continue;
            }
            Err(many) => {
                crate::session::report_ambiguous_id("session stop", id, &many);
                any_missing = true;
                continue;
            }
        };
        if stop_session(&registry, target, grace, &epal) {
            stopped.push(target.pid);
        } else {
            any_unstopped = true;
        }
    }

    ExitCode::from(stop_exit_code(any_unstopped, any_missing))
}

/// The session `id` names for a `stop` run that has already stopped the sessions `stopped`, from
/// the list the run read before its first stop ([`crate::session::answering`]), less those.
///
/// `Ok(None)` when `id` names only sessions this run has stopped: an id typed twice, or a pid and a
/// name for the same session, is done with, and is neither stopped again, which would report it as
/// having exited, nor reported as an id that matched nothing. A name that answered a stopped
/// session and another names the other: the list still holds the stopped one, and weighing it
/// would refuse the name as ambiguous between a session that is gone and the one it can only mean.
fn stop_target<'a>(
    sessions: &'a [crate::session::Session],
    id: &str,
    stopped: &[u32],
) -> Result<Option<&'a crate::session::Session>, Vec<&'a crate::session::Session>> {
    let answering = match crate::session::answering(sessions, id) {
        Ok(one) => vec![one],
        Err(many) if many.is_empty() => return Err(many),
        Err(many) => many,
    };
    let left: Vec<_> = answering
        .into_iter()
        .filter(|s| !stopped.contains(&s.pid))
        .collect();
    match left.as_slice() {
        [] => Ok(None),
        [one] => Ok(Some(*one)),
        _ => Err(left),
    }
}

/// Render one session's stop outcome (stderr): a clean SIGTERM stop is a real change (green
/// `stopped`), an already-exited session is a no-op (dim), and a forced SIGKILL is the caution hue
/// (yellow). The pid and label identify the session (cyan).
fn render_stop_outcome(
    pid: u32,
    label: &str,
    outcome: &crate::session::StopOutcome,
    grace: Duration,
    pal: &crate::style::Palette,
) -> String {
    let (n, ok, warn, err, dim, r) = (pal.name, pal.ok, pal.warn, pal.err, pal.dim, pal.reset);
    match outcome {
        crate::session::StopOutcome::AlreadyGone => {
            format!(
                "sbx session stop: session {n}{pid}{r} ({n}{label}{r}) {dim}had already exited{r}."
            )
        }
        crate::session::StopOutcome::Terminated => {
            format!("sbx session stop: {ok}stopped{r} session {n}{pid}{r} ({n}{label}{r}).")
        }
        crate::session::StopOutcome::Killed => {
            format!(
                "sbx session stop: session {n}{pid}{r} ({n}{label}{r}) did not exit within {}s — \
                 {warn}sent SIGKILL{r}.",
                grace.as_secs()
            )
        }
        crate::session::StopOutcome::StillRunning => {
            format!(
                "sbx session stop: {err}cannot stop{r} session {n}{pid}{r} ({n}{label}{r}): it had \
                 not ended {}s after SIGKILL and may still be running.",
                crate::session::KILLED_WITHIN.as_secs()
            )
        }
        crate::session::StopOutcome::NotSignalled(errno) => {
            format!(
                "sbx session stop: {err}cannot stop{r} session {n}{pid}{r} ({n}{label}{r}): {} — \
                 it was not signalled and may still be running.",
                io::Error::from_raw_os_error(*errno)
            )
        }
    }
}

/// Stop one resolved session and, when it is accounted for, reap its record: SIGTERM, then
/// SIGKILL after `grace`, and drop the record so the stopped session leaves no record behind (its
/// log stays: that is what `sbx session logs` reads). The listing does not wait on the record
/// either: it filters what it reads through liveness, and a process that has been killed stops
/// reading as live whoever reaps it.
///
/// An outcome that leaves the session unaccounted for keeps its record: when the host refused a
/// handle on the process nothing was signalled, and when SIGKILL did not end it in time the kernel
/// still holds it, so the cage may be up and the record is what still names it to a listing and to a
/// second attempt. Dropping it there would trade a stop that failed for a cage nothing can address.
pub(crate) fn end_session(
    registry: &crate::session::Registry,
    target: &crate::session::Session,
    grace: Duration,
) -> crate::session::StopOutcome {
    let outcome = target.stop(grace);
    if accounted_for(&outcome) {
        registry.reap(target);
    }
    outcome
}

/// [`end_session`], its outcome reported by pid and label. Returns whether the session is
/// accounted for: stopped, or already gone.
fn stop_session(
    registry: &crate::session::Registry,
    target: &crate::session::Session,
    grace: Duration,
    pal: &crate::style::Palette,
) -> bool {
    let outcome = end_session(registry, target, grace);
    errln!(
        "{}",
        render_stop_outcome(target.pid, &target.label(), &outcome, grace, pal)
    );
    accounted_for(&outcome)
}

/// Whether `outcome` leaves nothing running, so the session's record can go.
fn accounted_for(outcome: &crate::session::StopOutcome) -> bool {
    use crate::session::StopOutcome;
    match outcome {
        StopOutcome::AlreadyGone | StopOutcome::Terminated | StopOutcome::Killed => true,
        StopOutcome::StillRunning | StopOutcome::NotSignalled(_) => false,
    }
}

/// The exit code a `stop` run reports, from what its loops observed — one definition for both
/// forms of the verb, so `--all` and a list of ids answer a caller the same way.
///
/// A session that was not stopped outranks an id that matched nothing: both are failures, and
/// the one that leaves a cage running is the one the caller must act on — the other is a typo.
fn stop_exit_code(any_unstopped: bool, any_missing: bool) -> u8 {
    if any_unstopped {
        1
    } else if any_missing {
        2
    } else {
        0
    }
}

#[cfg(test)]
mod tests;

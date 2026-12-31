//! Launching a sandbox: turning a [`SandboxSpec`] into a running bubblewrap
//! process.
//!
//! Two launch models, by terminal policy:
//! - **non-interactive** (`sbx run` with a piped/non-tty stdin, or `--detach`): the command
//!   inherits the real stdio and its exit status becomes sbx's. sbx stays its parent for as
//!   long as something of the launch has to outlive the cage: a guard, an observer, or the
//!   look at the project's git once it has exited. With none of them it execs bwrap and lets
//!   it *replace* the sbx process ([`may_exec_replace`]). The spec uses
//!   [`TerminalPolicy::NewSession`].
//! - **interactive** (`sbx run` on a real terminal — a shell when no command is given, or
//!   an interactive command): sbx stays alive as a **pty supervisor**. It
//!   gives the sandbox a private controlling terminal (so job control works
//!   inside) and relays bytes to and from the real terminal (which the sandbox
//!   therefore cannot reach). The spec uses [`TerminalPolicy::PrivateTty`], which
//!   omits `--new-session` — bubblewrap's `setsid` would `setsid` away from that
//!   private terminal.
//!
//! The supervisor also relays terminal resizes: it catches `SIGWINCH` on the real
//! terminal and pushes the new window size onto the pty master, so the kernel
//! delivers `SIGWINCH` to the cage's foreground process group and an interactive
//! TUI reflows live. Interactive `sbx app` launches ride this same supervisor.
//!
//! Known gaps in the supervisor (named, not silent):
//! - terminal-state restore is a RAII guard, so it covers normal/error/panic
//!   exits and a `SIGTERM` the relay carries (it gives the terminal back, then
//!   ends as the signal asked), but not a `SIGKILL` (a stop with `--delay 0`, or
//!   one whose delay runs out), a `SIGHUP`, or a `SIGTERM` that arrives while the
//!   relay is stuck in the write below, which never returns to read it;
//! - the relay never waits on the cage (its master is non-blocking, and input the
//!   cage has not taken waits in a bounded buffer), but it does wait on its own
//!   standard output, shared with whatever else writes the terminal: one that
//!   stops taking output stalls it.
//!
//! What lives where. The pipeline itself stays in this file: the [`Prepared`] prerequisites, the
//! `prepare*` chain that fills them, the launch-mode decision, and the `run`/`app`/`mise` verbs.
//! The rest of the directory takes one concern each — [`mod@build`] stands a cage up,
//! [`mod@cage`] turns the finished spec into a running process, [`mod@startup`] writes the script
//! that process begins with and [`mod@equip`] the tool-equip vocabulary that script speaks.
//! Beside them are the callers that borrow the machinery without being a launch: [`mod@detach`]
//! (the background daemon and the format of its log), [`mod@session`] (`attach` and `stop`),
//! [`mod@reclaim`] (`sbx gc`), [`mod@credentials`] (`sbx secret check`) and [`mod@roll`] (the two
//! `sbx upgrade` rolls that need a cage).
//!
//! The prerequisites stay here rather than moving down with their biggest reader because a child
//! module sees every private item of its parent with no annotation, so one copy in this file is
//! reachable from all nine without widening anything.

use super::binds::{self, Userland};
use super::broker;
use super::contract::TextDelivery;
use super::egress;
use super::forward;
use super::pty::{PtyFailure, fork_with_pty, fork_with_pty_telling};
use super::spec::{NetPolicy, SandboxSpec, TerminalPolicy};
use super::sshagent;
use crate::config::ends_with_shell_payload;
use crate::session::{Kind, RecordGuard, Session};
use crate::store::Layout;
use std::ffi::{CString, OsString};
use std::fs::File;
use std::io;
use std::io::IsTerminal;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::io::{AsRawFd, FromRawFd};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::{Arc, RwLock};
use std::time::Duration;

// The launch pipeline's own parts, in the order a launch meets them: the cage that gets built, the
// script it starts with, the equip vocabulary that script speaks, and the four ways to run it.
mod build;
mod cage;
mod equip;
mod hostsock;
mod startup;
// The verbs that borrow the machinery above without being a launch: `sbx secret check`, the detached
// daemon and its log, the two session verbs, `sbx gc`, and the two `sbx upgrade` rolls.
mod credentials;
mod detach;
mod reclaim;
mod roll;
mod session;

use build::{LaunchGuard, build};
use cage::{Beside, NotStarted, exec, register, run_supervised, supervise, try_run_status};
use detach::launch_detached;
use session::{launch_display_name, render_gui_stop_hint};

pub(crate) use build::{RUNTIME_DIR_ENV, WAYLAND_DISPLAY_ENV};
pub(crate) use credentials::{Brokered, CredentialProbe};
#[cfg(test)]
pub(crate) use detach::{Launched, session_header};
pub(crate) use detach::{
    SessionHeader, announced_session, away_from_the_terminal, detach_log_path, logged_sessions,
    parse_session_header,
};
pub(crate) use reclaim::{gc, superseded_reclaimable_hint};
pub(crate) use roll::{
    RollMode, app_rolls_project_tools, upgrade_mise_packages, upgrade_project_tools,
    upgrade_provision_steps,
};
pub(crate) use session::{attach, end_session, stop};
// Re-exported at the width they had as one file: `pub(super)` on a child would now mean "visible in
// `launch`", and these are read from `sandbox` itself.
pub(in crate::sandbox) use cage::{
    SetupReport, cage_command, cage_command_with, setup_refused, status_code,
};
pub(in crate::sandbox) use reclaim::{session_housekeeping, shared_store_gc};
// The supervisor tests build `/bin/sh` scripts around fixture paths and quote them the same way,
// and `sbx config` quotes a command's words with it for display.
pub(crate) use startup::shell_quote;

/// The hard prerequisites and per-launch resolution shared by `run` and `shell`:
/// the engine, sbx's store layout, the current directory, the resolved
/// configuration, the effective nixpkgs reference for this launch, and the base
/// userland (provisioned against that same reference).
///
/// A single effective reference drives the **whole** sandbox — both the base
/// userland and the project's tools. They must share it: the base glibc is exported
/// on `LD_LIBRARY_PATH` (for foreign binaries) and is searched before a tool's own
/// `RUNPATH`, so a tool resolved against a *different* glibc would load the base
/// `libc.so.6` under its own loader and crash on a `GLIBC_PRIVATE` skew. One channel
/// per launch keeps base, tools, and `LD_LIBRARY_PATH` on one glibc.
struct Prepared {
    bwrap: PathBuf,
    nix: PathBuf,
    /// The `nix-store` command, used to seed and register the per-project store the
    /// cage's writable `/nix` is backed by.
    nix_store: PathBuf,
    layout: Layout,
    cwd: PathBuf,
    cfg: crate::config::Resolved,
    /// The effective reference for this launch: a project pin when one is set,
    /// otherwise the global channel. Drives the base userland (its OS substrate) and
    /// the project's tools. **Not** the reference for the mise engine — see `engine`.
    nixpkgs: String,
    /// The reference for the mise engine, from its dedicated lock (it tracks the global
    /// channel but rolls independently via `sbx upgrade mise`). mise runs in its own
    /// store view, free of the one-channel rule, so it may sit on a different revision
    /// than `nixpkgs`. Drives both the in-cage mise (the base userland) and the
    /// host-side `[env]` driver.
    engine_ref: String,
    userland: Userland,
    /// Whether this launch is a `--proc-learn` run, which is the one thing that makes it stand up
    /// the exec supervisor for a reason other than a policy: it needs the complete exec record only
    /// the seccomp lens produces, under a denylist with nothing on it so the workload is unaffected.
    ///
    /// Kept beside the config rather than inside it because it is not a posture the project
    /// declared: it is what this invocation was asked to find out.
    learn_exec: bool,
    /// The app's contract when its option takes the summary's text, which [`build()`] splices into
    /// the argv once it has rendered the summary. `None` for every other launch, including an app
    /// whose option takes the summary's path, which [`app_argv`] already placed.
    contract_text: Option<TextDelivery>,
    /// Whether this launch is one cage of a batch — set on the `sbx upgrade` rolls, which build one
    /// cage per app, and left `false` for an ordinary launch.
    ///
    /// It gates the narration a launch prints about how its own cage was assembled: the "equipping
    /// app packages in-cage" line and the standing broker's note. Each tells an ordinary launch
    /// something it wants (what is being equipped, which host resource is fenced); repeated once per
    /// app across a fifty-app roll, both bury the one thing that matters — which app actually
    /// rolled — and they land on stderr while the roll's own report is on stdout, so they interleave
    /// with it rather than group. The flag names the situation rather than a policy, so a third such
    /// line joins by reading it. It suppresses narration only: no warning, no refusal, and nothing
    /// the cage does is conditioned on it.
    in_batch: bool,
    /// Whether the cage installs what it declares before running its command: the project's `nix:`
    /// tools, the two mise equip lanes and the inline flakes' build. `true` for every launch and
    /// every roll; `false` only for
    /// the cage `sbx upgrade --dry-run` asks mise in, which must report what a home holds without
    /// installing what it lacks. The environment the equip lanes contribute is kept either way, so
    /// the in-cage mise reads the same configuration it would after equipping.
    equips: bool,
    /// Whether the cage equips the project's own toolchain, the non-`nix:` tools its mise file
    /// declares (lane 2). `true` for every launch; `false` for the `sbx upgrade` roll cages, which
    /// install or roll an app's own declarations: what the project the roll was started from asks
    /// for is no input to them, and equipping it there would fetch that project's tools under every
    /// app's egress and seed a pool for each app the project never ran.
    project_lane: bool,
    /// What an unresolvable credential costs this launch. `Abort` everywhere but the batch rolls,
    /// which run one captured command per app and must not let a credential that command never
    /// sends decide whether the app is upgraded — see [`crate::sandbox::egress::Unresolved`].
    unresolved_secret: crate::sandbox::egress::Unresolved,
}

/// `sbx run [--] [<cmd>]`: run a command inside the project sandbox, or — with no command — open
/// the project shell. The launch mode follows stdin: a real terminal (and not `--detach`) runs
/// interactively under the pty supervisor, so a shell or a TUI gets a private controlling terminal
/// with job control; a piped/non-tty stdin, or `--detach`, keeps the exec-replace / supervised path
/// (stdio inherited, exit status propagated).
pub(crate) fn run(
    cmd: Vec<OsString>,
    detach: bool,
    observe: bool,
    ov: crate::config::Override,
) -> ExitCode {
    // With no command, `sbx run` opens the project shell — which needs a terminal, so a detached
    // no-command launch is refused rather than started into the void.
    if cmd.is_empty() && detach {
        crate::diag::error(
            "sbx: `sbx run --detach` needs a command (a detached shell has no terminal).",
        );
        return ExitCode::from(2);
    }
    let mut prep = match prepare_with(&ov, None) {
        Ok(p) => p,
        Err(code) => return code,
    };
    // The override is the authoritative final word over the resolved baseline (`sbx run` has no app
    // overlay, so here is that final point).
    if let Err(code) = apply_launch_override(&mut prep.cfg, ov, &prep.cwd) {
        return code;
    }

    let interactive = !detach && io::stdin().is_terminal();

    // Observation runs on any path where a parent sbx survives the cage. Its inline stderr feed rides
    // only the non-tty foreground path under a non-enforcing `[proc]` mode; the launches that take it
    // away are told so, and pointed at `sbx proc logs`/`sbx proc live` for the same events.
    warn_observe_feed_absent(observe, interactive, false, &prep.cfg);

    if cmd.is_empty() {
        // No command: open the project shell. Interactive gets the full pty shell (mise activation
        // and the `(sbx-<slug>)` prompt via the synthetic rc); a piped stdin runs a non-interactive
        // shell reading its script from stdin, reaching activated tools through the shims on PATH.
        return if interactive {
            launch_interactive_shell(&prep, binds::Runtime::ProjectDefault, observe)
        } else {
            let shell = vec![prep.userland.shell_bin.clone().into_os_string()];
            launch(
                prep,
                binds::Runtime::ProjectDefault,
                Kind::Shell,
                shell,
                false,
                "run",
                observe,
            )
        };
    }

    if interactive {
        launch_pty_supervised(
            &prep,
            binds::Runtime::ProjectDefault,
            Kind::Run,
            cmd,
            observe,
        )
    } else {
        launch(
            prep,
            binds::Runtime::ProjectDefault,
            Kind::Run,
            cmd,
            detach,
            "run",
            observe,
        )
    }
}

/// Whether the configuration stands the seccomp user-notification supervisor up, which then reads
/// every exec of the cage: an enforcing `[proc]` mode decides them there, and an `[fs] scan` reads
/// the opens through the same listener. The build starts it on this answer and
/// [`observation_flags`] leaves the exec feed to it on the same one, so the two never both serve
/// the session's proc socket.
///
/// A learning run stands it up too, for the programs it records, and starts no observation of its
/// own.
fn execs_supervised(cfg: &crate::config::Resolved) -> bool {
    cfg.proc.enforcing() || !cfg.fs.scan.is_empty()
}

/// Which observation lenses a launch runs, from its resolved configuration and the `--observe`
/// flag. The poll exec lens runs when observation is asked for and no supervisor reads the execs
/// ([`execs_supervised`]): that supervisor sees every exec where the poll samples them, and it owns
/// the proc control socket, so the poll observer must not also bind it. The inotify fs lens follows
/// the `--observe` flag. Returns `(exec_poll, fs)`.
fn observation_flags(cfg: &crate::config::Resolved, observe: bool) -> (bool, bool) {
    let exec_poll = !execs_supervised(cfg)
        && (observe || matches!(cfg.proc.mode, crate::proc_policy::ProcMode::Observe));
    (exec_poll, observe)
}

/// Whether a guardless cage may `exec`-replace this process instead of forking and supervising it.
///
/// An [`Observation`](super::observe_feed::Observation) lives in host threads rooted on *this*
/// process, so anything that starts one needs a live parent for the cage's lifetime — an `exec`
/// would replace the supervisor out from under it and drop the socket, the ring and the poll
/// thread on the floor. The decision used to be written against the `--observe` flag alone, which
/// silently lost a config-declared `[proc] mode = "observe"`: the detached path started the
/// observer and then exec'd it away (so `sbx proc logs` had nothing to read), and the foreground
/// path never started one at all. Ask [`observation_flags`] — the same pair that decides whether
/// to start the observer — so the two answers cannot disagree.
///
/// `beside` is whether the launch does something else beside the cage or once it has exited, which
/// needs this process alive just as an observer does: it looks at the project's git again
/// ([`crate::sandbox::fsmask::GitWatch`]), or has the `[fs]` masks looked after ([`Beside`]).
fn may_exec_replace(cfg: &crate::config::Resolved, observe: bool, beside: bool) -> bool {
    let (exec_poll, fs) = observation_flags(cfg, observe);
    !(exec_poll || fs || beside)
}

/// Take what the end of the session compares the project's git against, to hand to
/// [`report_git_watch`] once the cage has exited. Called last before the cage runs, by every path
/// that runs one with the project in it.
fn start_git_watch(prep: &Prepared) -> Option<crate::sandbox::fsmask::GitWatch> {
    crate::sandbox::fsmask::GitWatch::start(
        &prep.cwd,
        prep.cfg.fs.git_writable(),
        &prep.cfg.binds,
        Some(prep.layout.data_dir()),
    )
}

/// Put a session away once its cage has ended: let go of what served it, then say what was found
/// `beside` it and in the project's git. What it still has to show on the desktop is handed back,
/// for a caller with something left to say or to write to do that first.
fn put_away(
    mut guard: Option<LaunchGuard>,
    beside: Beside,
    git_watch: Option<crate::sandbox::fsmask::GitWatch>,
) -> LastNotices {
    let last = LastNotices(guard.as_mut().and_then(|guard| guard.notify_sink.take()));
    drop(guard);
    beside.report();
    report_git_watch(git_watch.as_ref());
    last
}

/// What a session that is over still has to show on the desktop. Letting go of it waits for that
/// ([`Notifier::finish`](crate::sandbox::notify_sink::Notifier::finish)), so it goes last: a
/// desktop that answers slowly holds whoever waits for it, and nothing else is lost with a person
/// who does not, or a `sbx session stop` whose time is up.
pub(crate) struct LastNotices(Option<Arc<crate::sandbox::notify_sink::NotifyWiring>>);

impl Drop for LastNotices {
    fn drop(&mut self) {
        if let Some(notify) = &self.0 {
            notify.notifier.finish();
        }
    }
}

/// Say what the git watch found once the cage has exited, whatever its exit status: the files git
/// reads as configuration that appeared during the session, for the user to check before their own
/// git reads them.
fn report_git_watch(watch: Option<&crate::sandbox::fsmask::GitWatch>) {
    for finding in watch.map(|w| w.findings()).unwrap_or_default() {
        crate::diag::warn(&finding);
    }
}

/// Why `--observe`'s inline `[sbx:exec]` feed will not appear, or `None` when it will.
///
/// The feed rides one path only: a non-tty foreground launch whose exec observation is the poller.
/// Two things take it away, and both otherwise leave the flag reading as applied — the launch
/// accepts it, prints nothing, and streams nothing:
///
/// - an interactive terminal, where the feed would fight the command's own screen;
/// - an enforcing `[proc]` mode or an `[fs] scan`, where the exec lens is the seccomp supervisor
///   rather than the poller ([`observation_flags`] clears `exec_poll` for exactly these launches),
///   so nothing feeds the inline stream;
/// - a learning run, which starts no observation of its own at all: what it records, it records for
///   the rules it is about to synthesize, and hands to the caller rather than to a feed.
///
/// The supervised case is worth stating plainly rather than implying a loss: the lens then sees
/// *more* than the poller ever does, intercepting every `execve` including processes far too
/// short-lived to appear in a sampled snapshot of `/proc`. The events exist; only the inline path is
/// missing. Both cases therefore point at the same place to read them.
///
/// Separated from the printing so the decision can be asserted without capturing stderr, and so the
/// two launch paths that warn cannot drift apart.
fn observe_feed_absent_reason(
    observe: bool,
    interactive: bool,
    learning: bool,
    cfg: &crate::config::Resolved,
) -> Option<&'static str> {
    if !observe {
        return None;
    }
    // Before the postures, because it holds whatever they say: a learning launch supervises the cage
    // itself and starts neither lens, so none of the viewers below have anything to show either.
    if learning {
        return Some(
            "a `--net-learn`/`--proc-learn` run records for its own rules and starts no feed",
        );
    }
    if cfg.proc.enforcing() {
        return Some(
            "an enforcing `[proc]` mode watches every exec through the seccomp lens instead of the \
             inline feed",
        );
    }
    if execs_supervised(cfg) {
        return Some(
            "an `[fs] scan` watches every exec through the seccomp lens instead of the inline feed",
        );
    }
    interactive.then_some("the inline feed is not shown for an interactive terminal")
}

/// What the warning that `--observe` shows nothing inline begins with ([`warn_observe_feed_absent`]).
/// The web console, which reads the feeds where that warning points to, tells it from the others.
pub(crate) const OBSERVE_FEED_ABSENT: &str = "--observe: ";

/// Warn that `--observe`'s inline stderr feed is not shown for an interactive terminal (it would
/// fight a TUI for the screen), pointing at the out-of-band viewers instead. Observation itself still
/// runs — the ring and its control socket are populated so `sbx proc logs`/`sbx proc live` can watch
/// this session from another terminal; only the inline echo is suppressed, and that decision is made
/// per launch path where the observer is started (interactive/detached never echo inline). Shared by
/// `run`/`app`.
fn warn_observe_feed_absent(
    observe: bool,
    interactive: bool,
    learning: bool,
    cfg: &crate::config::Resolved,
) {
    if let Some(reason) = observe_feed_absent_reason(observe, interactive, learning, cfg) {
        let where_to_look = if learning {
            "run it again without the learning flag to watch it with `sbx proc logs`/`sbx proc live`"
        } else {
            "watch this session with `sbx proc logs`/`sbx proc live`"
        };
        crate::diag::warn(&format!("{OBSERVE_FEED_ABSENT}{reason} — {where_to_look}"));
    }
}

/// Print what the load warned of, for a refusal of an app that stops before the build. The build
/// prints these for a launch that goes ahead, and here one of them may be the reason: a profile
/// that could not be read leaves its app undeclared, and a `cmd` the trust gate held back leaves it
/// without a command.
fn warn_before_refusal<'a>(warnings: impl IntoIterator<Item = &'a String>) {
    for warning in warnings {
        crate::diag::warn_config(warning);
    }
}

/// Apply the (non-channel) part of a one-shot override to a prepared config, aborting the launch
/// with a pointed error (exit 2) when it sets an invalid scalar security value — there is no safe
/// baseline fallback for one, so it is refused rather than run at the wrong posture. Shared by
/// `run`/`shell`/`app`, each applying the override at its own final point (after any app overlay).
///
/// The notes the override appends to `cfg.warnings` are not printed here. Every launch that goes
/// ahead reaches the build, which prints the whole vector — the load stores it and nothing drains
/// it — so printing them at this step too would put each of them on the terminal twice.
fn apply_launch_override(
    cfg: &mut crate::config::Resolved,
    ov: crate::config::Override,
    cwd: &Path,
) -> Result<(), ExitCode> {
    cfg.apply_override(ov, Some(cwd)).map_err(|errs| {
        for e in errs {
            crate::diag::error(&format!("sbx: {e}"));
        }
        ExitCode::from(2)
    })
}

/// Build the cage, register it, and run it — either in the foreground (this process becomes or
/// supervises the cage) or detached into a background daemon. The single seam `run`, `app`, and
/// the mise passthrough share, so the build → register → launch sequence is identical on both
/// paths and lives in one place. `label` names the session in the detached startup message.
#[allow(clippy::too_many_arguments)]
fn launch(
    prep: Prepared,
    runtime: binds::Runtime,
    kind: Kind,
    cmd: Vec<OsString>,
    detach: bool,
    label: &str,
    observe: bool,
) -> ExitCode {
    if detach {
        warn_ask_under_detach(&prep.cfg.network);
        launch_detached(prep, runtime, kind, cmd, label, observe)
    } else {
        launch_foreground(&prep, runtime, kind, cmd, observe)
    }
}

/// Warn when an `ask`-posture launch is detached with no timeout. A background session has no
/// terminal to surface the park notice, so an undecided request waits indefinitely (the default).
/// The launch still proceeds — the user chose both `ask` and `--detach` — but the footgun is named,
/// with the two ways out. A configured `ask_timeout`, or a non-ask posture, is silent.
fn warn_ask_under_detach(network: &crate::config::NetworkPolicy) {
    use crate::allowlist::DefaultAction;
    if let crate::config::NetworkPolicy::Allowlist(policy) = network
        && policy.default_action() == DefaultAction::Ask
        && policy.ask_timeout().is_none()
    {
        crate::diag::warn(
            "`ask` egress under --detach with no `ask_timeout`: a background session has no \
                 terminal to prompt, so an undecided request parks indefinitely. Set \
                 `[network] ask_timeout`, or answer it with `sbx net pending`.",
        );
    }
}

/// Run the cage in the foreground: this process becomes the cage (exec) or supervises it
/// (allowlist), and its exit status becomes sbx's.
fn launch_foreground(
    prep: &Prepared,
    runtime: binds::Runtime,
    kind: Kind,
    cmd: Vec<OsString>,
    observe: bool,
) -> ExitCode {
    let (spec, guard, feeds, store_lock) = match build(prep, runtime, cmd) {
        Ok(v) => v,
        Err(code) => return code,
    };

    register(
        prep.layout.data_dir(),
        &spec,
        kind,
        runtime,
        false,
        store_lock,
    );

    // Decided before the match: the same pair drives both the exec/supervise choice and the
    // observer below, so a config-declared `[proc] mode = "observe"` cannot be seen by one and
    // missed by the other.
    let (exec_poll, fs) = observation_flags(&prep.cfg, observe);
    let git_watch = start_git_watch(prep);
    let mut beside = Beside::start(&spec);

    match guard {
        // The postures with no guard and nothing to do after the cage: exec-replace, so the
        // command's exit status becomes sbx's. The pid and its start time survive the exec, so the
        // registry record keeps matching the sandbox and is reclaimed by liveness pruning once it
        // exits.
        None if may_exec_replace(
            &prep.cfg,
            observe,
            git_watch.is_some() || beside.needs_this_process(),
        ) =>
        {
            // On success this never returns; reaching past it means exec itself failed.
            let err = exec(&prep.bwrap, &spec, &prep.cfg.limits);
            crate::diag::error(&format!("sbx: failed to launch the sandbox: {err}"));
            ExitCode::FAILURE
        }
        // Supervise instead of exec-replace — fork bwrap, wait, propagate the exit status — whenever
        // a host-side thing must outlive the cage. That is a guard (a network allowlist's filtering
        // proxy, a forward forwarder, the notifications or theme relay, or an in-cage portal whose
        // runtime dir must be cleaned up), OR observation: the observer runs in a host thread that
        // needs a live parent for the cage's lifetime, so observation forces supervision even with no
        // guard. The observer roots on this supervisor's own pid — the cage is its descendant in host
        // pid-space — and its socket + poll thread are torn down on drop, before the guard is
        // released. `inline` is given here: this is the non-tty foreground path, the one place the
        // `[sbx:exec]` feed streams to stderr (as well as into the ring `sbx proc logs` reads).
        maybe_guard => {
            let observer = (exec_poll || fs).then(|| {
                super::observe_feed::Observation::start(
                    prep.layout.data_dir(),
                    &spec.workdir,
                    exec_poll,
                    fs,
                    Some(feeds.needles),
                    feeds.record.as_ref(),
                )
            });
            let code = run_supervised(&prep.bwrap, &spec, &prep.cfg.limits, &mut beside);
            drop(observer);
            drop(put_away(maybe_guard, beside, git_watch));
            code
        }
    }
}

/// The result of an `sbx app <name>` launch: the exit code, plus, for a learning run, the rules
/// synthesized from what the run did. The caller (`app_run`) writes them to the chosen profile (or
/// prints them under `--dry-run`); keeping the write in the CLI keeps the trust gating and re-trust
/// out of the sandbox module.
pub(crate) struct AppOutcome {
    pub(crate) code: ExitCode,
    /// What a `--net-learn`/`--proc-learn` run learned, once its launch was attempted. `None` for a
    /// launch with no learning flag, and for a learning run that stopped before that point (an
    /// undeclared app, a posture it cannot learn under, a build that failed): it learned nothing,
    /// and `code` is the answer.
    pub(crate) learned: Option<Learned>,
    /// What a learning run still has to show on the desktop, waited for once this is let go of:
    /// after what it learned is written.
    _last: Option<LastNotices>,
}

impl AppOutcome {
    fn plain(code: ExitCode) -> Self {
        AppOutcome {
            code,
            learned: None,
            _last: None,
        }
    }
}

/// The rules one learning run synthesized, a list per learning flag, each `None` when its flag was
/// not given. Two fields rather than one of a sum: the two flags are independent, a run may carry
/// both, and each lands in its own list.
pub(crate) struct Learned {
    /// The egress allow rules `--net-learn` synthesized from what the run was refused.
    pub(crate) net: Option<super::Synthesis>,
    /// The `[proc] allow` rules `--proc-learn` synthesized from what the app ran.
    pub(crate) proc: Option<super::Synthesis>,
}

/// The argv an app launch runs: the declared `cmd`, then its contract option and the summary's
/// in-cage path, then any trailing `sbx app <name> -- <args>`, so the caller can pass a flag to the
/// launched program (e.g. `-c` to resume) without editing the profile.
///
/// A contract whose option takes the summary's text (`toml_key`) is not in the returned argv: the
/// text is rendered later, from the launch's own decisions, so its place is returned instead and
/// [`build()`] splices it in ([`TextDelivery::splice`]).
///
/// The contract goes ahead of the caller's arguments because it belongs to the profile, not to
/// this run: a caller's `-- mcp list` still reaches the program as its subcommand. A `cmd` ending
/// in a shell script takes no contract at all — appended there it would land in the script's
/// positional parameters, not on the program the script runs. Resolution already drops it with a
/// warning; this refusal holds for an app that reached the launch another way.
fn app_argv(
    name: &str,
    cmd: &[String],
    contract: Option<&crate::config::AppContract>,
    extra: Vec<OsString>,
) -> (Vec<OsString>, Option<TextDelivery>) {
    let mut argv: Vec<OsString> = cmd.iter().map(OsString::from).collect();
    let script = ends_with_shell_payload(&argv);
    let mut tail: Vec<OsString> = Vec::new();
    let mut text = None;
    match contract {
        Some(_) if script => {}
        None => {}
        Some(crate::config::AppContract {
            arg,
            toml_key: None,
        }) => {
            tail.push(OsString::from(arg));
            tail.push(OsString::from(super::contract::CONTRACT_SUMMARY_INCAGE));
        }
        Some(crate::config::AppContract {
            arg,
            toml_key: Some(key),
        }) => {
            text = Some(TextDelivery {
                at: argv.len(),
                arg: arg.clone(),
                key: key.clone(),
            });
        }
    }
    tail.extend(extra);
    if !tail.is_empty() && script {
        // The shell's own `$0`, so the caller's first argument lands on `$1`. `<shell> -c <script>`
        // binds the element right after the script to `$0`, not to `$1`: without this filler the
        // append below silently eats one argument, and the profile sees a short `"$@"`. The app's
        // name is the filler because `$0` is what the shell prints in its own diagnostics.
        //
        // Only when there is something to append: with no trailing arguments nothing can be eaten,
        // and leaving the argv untouched keeps `$0` at whatever the shell defaults to.
        argv.push(OsString::from(name));
    }
    argv.extend(tail);
    (argv, text)
}

/// `sbx app <name>`: launch the named application profile — the project sandbox baseline
/// plus the app's gated overlay, running the command the app declares. Apps run in the same
/// locked-down posture as `sbx run`; the overlay's security fields took effect only if their
/// source was trusted (the global config or a trusted project), so launching an app on
/// untrusted code is as safe as `sbx run` there.
#[allow(clippy::too_many_arguments)]
pub(crate) fn app(
    name: &str,
    detach: bool,
    observe: bool,
    extra: Vec<OsString>,
    ov: crate::config::Override,
    net_learn: Option<super::NetGranularity>,
    proc_learn: Option<super::ProcGranularity>,
) -> AppOutcome {
    // The configuration is read before the engines are probed, because both refusals below are
    // answers about the *project*, not about the host: an app the project does not declare is
    // undeclared on a machine with no bubblewrap too, and saying so is more use to the caller than
    // being told to install a sandbox engine they were not about to reach.
    let mut pc = match launch_cwd().and_then(|cwd| prepare_config(cwd, &ov)) {
        Ok(p) => p,
        Err(code) => return AppOutcome::plain(code),
    };
    let Some(app) = pc.cfg.apps.remove(name) else {
        warn_before_refusal(&pc.cfg.warnings);
        crate::diag::error(&format!(
            "sbx: no app named `{}`.{}",
            crate::diag::visible(name),
            available_apps(&pc.cfg)
        ));
        return AppOutcome::plain(ExitCode::from(2));
    };
    // The app's own counterpart of the refusal `prepare_config` made for the whole configuration:
    // a restriction one of its layers wrote could not be applied, and the app would run without
    // it. Only this app stops; the others and `sbx run` launch as they did.
    if !app.refusals.is_empty() {
        warn_before_refusal(&pc.cfg.warnings);
        for why in &app.refusals {
            crate::diag::error(&format!("sbx: app `{name}`: {why}"));
        }
        crate::diag::hint(
            "       a launch is refused rather than run without what could not be applied; \
             fix the entry named.",
        );
        return AppOutcome::plain(ExitCode::from(2));
    }
    if app.cmd.is_empty() {
        // Both declaration shapes are named, because only one of them is a table. A hand-written
        // profile file reaches here (`sbx app import` refuses a `cmd`-less one, a file dropped into
        // the directory is simply read), and telling its author to add an `[app.<name>]` table
        // would ask for the very wrapper `validate_profile` tells them to remove.
        warn_before_refusal(pc.cfg.warnings.iter().chain(&app.warnings));
        crate::diag::error(&format!(
            "sbx: app `{name}` declares no command — add a `cmd` to its declaration (at the top \
             level of `apps/{name}.toml`, or in the `{}` table of a project config).",
            crate::config::app_table(name)
        ));
        return AppOutcome::plain(ExitCode::FAILURE);
    }
    // The argv and the home scope are owned by the app; read them before the overlay is folded
    // in (which moves the app but does not touch them). The scope keys this app's persistent
    // home: one shared across projects (`Global`) or one per project (`Project`).
    let (cmd, contract_text) = app_argv(name, &app.cmd, app.contract.as_ref(), extra);
    // A bundle's install step and a declared service both run BEFORE the app's command, in this same
    // cage — same posture, same allowlist, same environment — and never in its place: the app's
    // command stays its identity. Both are composed in `build`, once the app overlay and any
    // one-shot override have been folded in, so the whole start-up is written in one place and one
    // order rather than by whichever wrapper happened to be applied first.
    let runtime = match app.home_scope {
        crate::config::AppHomeScope::Global => binds::Runtime::GlobalApp(name),
        crate::config::AppHomeScope::Project => binds::Runtime::ProjectApp(name),
    };
    // The host's half, now that every answer that belongs to the project has been given: the
    // engines, the user namespace, and the channel this app's own lock resolves against.
    let mut prep = match prepare_engines(pc, Some(name), Purpose::Launch) {
        Ok(p) => p,
        Err(code) => return AppOutcome::plain(code),
    };
    crate::diag::hint(&format!("sbx: launching app `{name}`"));
    prep.contract_text = contract_text;
    prep.cfg.merge_app(app);
    // The override is the authoritative final word — applied *after* the app overlay so a one-shot
    // `sbx app <name> --config …`/`SBX_*` beats the app's own posture, not the other way round.
    if let Err(code) = apply_launch_override(&mut prep.cfg, ov, &prep.cwd) {
        return AppOutcome::plain(code);
    }

    let interactive = !detach && io::stdin().is_terminal();
    warn_observe_feed_absent(
        observe,
        interactive,
        net_learn.is_some() || proc_learn.is_some(),
        &prep.cfg,
    );

    // A learning run: launch the app under its real (unchanged) posture, capture what it was not
    // declared for, and hand the synthesized rules back for the caller to write. Foreground-only
    // (the parser refuses `--detach`), and each flag has its own prerequisite, checked before the
    // cage is built so a refusal costs nothing.
    if net_learn.is_some() || proc_learn.is_some() {
        // `--net-learn` needs a filtering posture: a `shared` or `none` app has no proxy logging
        // egress, so there is nothing to learn.
        let refusals = match (net_learn, &prep.cfg.network) {
            (None, _) => None,
            // Subsumed against the SAME effective policy the proxy enforces — the config allowlist
            // unioned with the always-on built-in allow-set — so a built-in-allowed host is never
            // re-proposed.
            (Some(gran), crate::config::NetworkPolicy::Allowlist(p)) => {
                let effective = super::union_with_builtin((**p).clone());
                Some(super::netlearn::Refusals::new(gran, effective))
            }
            (Some(_), other) => {
                crate::diag::error(&format!(
                    "sbx: --net-learn needs a filtering network posture (mode allow/deny/ask); \
                     app `{name}` has `{}` — nothing logs egress to learn from.",
                    network_posture_name(other)
                ));
                return AppOutcome::plain(ExitCode::from(2));
            }
        };
        // `--proc-learn` refuses only one posture, and for the reason `--net-learn` refuses to learn
        // from a parked request: under `ask` an unmatched exec is put to a person, and a run cannot
        // pre-answer a question that is theirs. Every other posture is learnable — `off`/`observe`
        // stand the exec supervisor up under a denylist with nothing on it, and `enforce` is already
        // one, so in both the workload runs exactly as it would have.
        if proc_learn.is_some() && prep.cfg.proc.mode == crate::proc_policy::ProcMode::Ask {
            crate::diag::error(&format!(
                "sbx: --proc-learn cannot learn under `[proc] mode = \"ask\"`; app `{name}` parks \
                 an unmatched exec for a live `sbx proc allow`/`deny` decision, which is yours to \
                 make — run it under `off`, `observe` or `enforce` to learn what it reaches for."
            ));
            return AppOutcome::plain(ExitCode::from(2));
        }
        // The exec supervisor is what produces a complete record; the poll observer samples, and an
        // allowlist learned from a sample parks the agent on the first thing the sample missed.
        prep.learn_exec = proc_learn.is_some();
        // A build failure (a provisioning error, a host that cannot sandbox) must NOT be reported as
        // "nothing to learn": return it as a plain failure so its code propagates and the caller
        // never enters the write path. Only a cage that actually ran yields events to learn from —
        // an empty log from a real run (the app was refused nothing) is a genuine "no new rules".
        let (code, run) =
            match launch_foreground_learning(&prep, runtime, Kind::Run, cmd, interactive, refusals)
            {
                Ok(v) => v,
                Err(code) => return AppOutcome::plain(code),
            };
        let net = run.egress.as_ref().map(super::netlearn::synthesize);
        // Subsumed against the project's own `[proc]` rules, read as rules rather than as a posture:
        // what a learned rule has to add to is the list, whatever mode the run happened to be in.
        let proc = proc_learn
            .zip(run.execs)
            .map(|(gran, record)| super::proclearn::synthesize(&record, &prep.cfg.proc, gran));
        return AppOutcome {
            code,
            learned: Some(Learned { net, proc }),
            _last: run.last,
        };
    }

    // An interactive foreground launch (a real terminal on stdin) runs under the pty supervisor:
    // the agent's TUI gets a private controlling terminal and live terminal-resize propagation
    // (the same isolation an interactive `sbx run` uses — the real terminal stays unreachable). A detached
    // agent has no terminal, and a piped/non-tty invocation must not be handed one, so both keep
    // the exec-replace / supervised `NewSession` path.
    let code = if interactive {
        launch_pty_supervised(&prep, runtime, Kind::Run, cmd, observe)
    } else {
        launch(prep, runtime, Kind::Run, cmd, detach, name, observe)
    };
    AppOutcome::plain(code)
}

/// The posture name for a `--net-learn` refusal message — the config vocabulary, not the internal
/// `NetworkPolicy` variant.
fn network_posture_name(network: &crate::config::NetworkPolicy) -> &'static str {
    match network {
        crate::config::NetworkPolicy::Shared => "shared",
        crate::config::NetworkPolicy::Isolated => "none",
        crate::config::NetworkPolicy::Allowlist(_) => "allowlist",
    }
}

/// Run an `sbx app` launch in the foreground and return what a learning run reads of it, `refusals`
/// being where `--net-learn` keeps what the run is refused. Interactive launches use the pty
/// supervisor (a private controlling terminal, like an interactive `sbx run`); a non-tty one
/// supervises directly. Either way the egress guard is held for the whole run, and what was kept is
/// read before the guard is dropped. A `build()` failure is `Err(code)`, distinct from a clean run
/// with no denials (`Ok` with an empty record): the caller must not treat a failed build as
/// "nothing to learn".
fn launch_foreground_learning(
    prep: &Prepared,
    runtime: binds::Runtime,
    kind: Kind,
    cmd: Vec<OsString>,
    interactive: bool,
    refusals: Option<super::netlearn::Refusals>,
) -> Result<(ExitCode, LearningRun), ExitCode> {
    // The learning path starts no observation lens of its own, so the session record `build`
    // resolved has no ring to attach to here; every feed `build` stood up already holds it.
    let (spec, guard, _, store_lock) = match build(prep, runtime, cmd) {
        Ok((s, g, rec, lock)) if interactive => (s.with_private_tty(), g, rec, lock),
        Ok(v) => v,
        Err(code) => return Err(code),
    };
    if let Some((guard, refusals)) = guard.as_ref().zip(refusals) {
        guard.keep_refusals(refusals);
    }

    // A pty session unlinks its record on exit (RecordGuard); a supervised one persists it
    // (liveness-pruned), matching `launch_pty_supervised` and `launch_foreground` respectively.
    let record = register(
        prep.layout.data_dir(),
        &spec,
        kind,
        runtime,
        false,
        store_lock,
    );
    let _record = interactive.then(|| record.map(RecordGuard::new));

    // A cage that was never started answers as a plain launch would, and is not handed on to be
    // reported as a run that was refused nothing. The two runners say so where it is certain: a
    // sandbox that could not be prepared or spawned, and a pty failure from before the fork. And
    // bubblewrap is asked to say whether it set the cage up; a pipe that could not be made leaves
    // that unasked, and the run is read as it was before.
    let report = SetupReport::new().ok();
    let status = report.as_ref().map(SetupReport::write_end);
    let git_watch = start_git_watch(prep);
    let mut beside = Beside::start(&spec);
    let code: i32 = if interactive {
        let gui = matches!(prep.cfg.gui, crate::config::GuiPolicy::Wayland);
        match supervise(
            &prep.bwrap,
            &spec,
            &prep.cfg.limits,
            gui,
            status,
            &mut beside,
        ) {
            Ok(c) => c,
            Err(e) => {
                crate::diag::error(&format!("sbx: sandbox session failed: {e}"));
                if !e.started() {
                    return Err(ExitCode::FAILURE);
                }
                1
            }
        }
    } else {
        match try_run_status(&prep.bwrap, &spec, &prep.cfg.limits, status, &mut beside) {
            Ok(c) => c,
            Err(NotStarted) => return Err(ExitCode::FAILURE),
        }
    };
    let setup = report.as_ref().and_then(SetupReport::finished_setup);

    let mut run = LearningRun {
        egress: guard.as_ref().and_then(LaunchGuard::learned_egress),
        execs: guard.as_ref().and_then(LaunchGuard::learned_execs),
        last: None,
    };
    run.last = Some(put_away(guard, beside, git_watch));
    let exit = ExitCode::from(code as u8);
    if !reached_its_command(code, setup, prep.learn_exec, run.execs.as_ref()) {
        crate::diag::error(
            "sbx: the cage never reached its command, so this run has nothing to learn from",
        );
        return Err(exit);
    }
    Ok((exit, run))
}

/// Whether a learning run's cage reached its command, as far as the run can tell. Two witnesses can
/// say no, and neither runner can, since every way a cage fails to start ends in a code the command
/// could have chosen.
///
/// **bubblewrap's report** (`setup`, [`SetupReport`]), as [`setup_refused`] reads it. What that
/// does not tell stands as a run.
///
/// **The exec record**, under `--proc-learn`: the supervisor decides the `execve` the shim makes of
/// the command, and records it, so a cage that got there holds at least one target. An empty record
/// and a failing code is a cage that never did: also past bubblewrap's setup, the shim stopping
/// fail-closed, or a command the `PATH` walk finds nowhere. A relative `./x` that is not there is
/// the exception the record cannot see: it is recorded as named, unprobed, so it reads as reached.
///
/// A success is taken as a run whatever either says. What neither witness covers is a startup step
/// bubblewrap did run that failed before the command: the cage's check of its held bind sources
/// ([`super::binds::held_source_check`]), a tool being equipped or a bundle's install, any of which
/// under `--net-learn` alone still reads as a run. Under `--proc-learn` the check and a tool being
/// equipped are seen, since both run outside the shim and record nothing, but a bundle's install
/// runs under the shim with the start-up script, records its programs, and reads as a run too. A
/// declared service is no such step: it starts in the background and never stops the command.
fn reached_its_command(
    code: i32,
    setup: Option<bool>,
    learn_exec: bool,
    execs: Option<&super::proclearn::Record>,
) -> bool {
    let nothing_recorded =
        learn_exec && code != 0 && execs.is_none_or(|record| record.targets.is_empty());
    !(setup_refused(code, setup) || nothing_recorded)
}

/// What one learning launch recorded, snapshotted from the guard before it is dropped: the egress
/// record for `--net-learn`, and the exec record for `--proc-learn`. Both are read whichever flag
/// asked for the run — an absent lens simply yields nothing — so the two flags compose in one launch
/// instead of forcing the app to be run twice.
struct LearningRun {
    egress: Option<super::netlearn::Record>,
    execs: Option<super::proclearn::Record>,
    /// Kept until what the run taught is written.
    last: Option<LastNotices>,
}

/// A suffix for the "no such app" error: " (available: a, b)" listing the configured app
/// names, or a note that none are configured — so a typo or an unconfigured name points at
/// what exists.
fn available_apps(cfg: &crate::config::Resolved) -> String {
    if cfg.apps.is_empty() {
        " No apps are configured.".to_string()
    } else {
        let names: Vec<&str> = cfg.apps.keys().map(String::as_str).collect();
        format!(" (available: {})", names.join(", "))
    }
}

/// `sbx mise [args...]`: run mise inside the project's open cage, where it can
/// self-equip the project's `nix:` tools (`sbx mise install nix:<pkg>`) into the
/// project's own writable store. Sugar over `sbx run -- mise [args...]`: mise is
/// present in every cage with the `nix:` backend plugin registered, so the only
/// thing this adds is sparing the `run --` prefix.
///
/// A tool the agent *activates* (`mise use [-g] nix:<pkg>`) is on PATH in later
/// launches — through the shims dir on PATH for `sbx run`, and `mise activate` for the
/// an interactive `sbx run` — and persists in the project's store. A bare `mise install` (not
/// activated) persists too and `mise exec`/`mise which` resolve it, but it is not on
/// PATH, matching mise's own install-vs-use split. This path is intentionally open — a tool
/// named on the command line is installed whether or not the project is trusted — unlike
/// `sbx run`'s host-side `nix:` provisioning, which stays trusted-only and is a parallel
/// path that does not share state with what mise installs here. The project's own mise files
/// are another matter: mise is kept off them until the project is trusted, here as in every
/// cage ([`crate::config::Resolved::withholds_project_mise`]).
pub(crate) fn run_mise(args: Vec<OsString>) -> ExitCode {
    let mut cmd = vec![OsString::from("mise")];
    cmd.extend(args);
    // `sbx mise` is a passthrough — every argument is mise's, so it takes no one-shot override.
    run(cmd, false, false, crate::config::Override::none())
}

/// The context this project's prebuilt (`deb:`/`appimage:`/`tarball:`) packages are provisioned in,
/// for `app`'s launch or, with `None`, one with no app. See [`super::prebuilt::Ctx`].
fn prebuilt_ctx<'a>(prep: &'a Prepared, app: Option<&'a str>) -> super::prebuilt::Ctx<'a> {
    super::prebuilt::Ctx {
        nix: &prep.nix,
        layout: &prep.layout,
        project: &prep.cwd,
        app,
        nixpkgs: &prep.nixpkgs,
        allow_insecure_http: prep.cfg.allow_insecure_http,
    }
}

/// Launch an interactive shell in the cage for `runtime`, under a pty supervisor so job control
/// works — the shared body of `sbx run` with no command (the project's default home) and `sbx
/// session attach` (which reproduces a session's home, including an app's isolated one). The command
/// is the resolved interactive shell started with `--rcfile` at the synthetic in-cage rc, which
/// activates mise so the project's activated tools (`mise use`) manage PATH/env in the interactive
/// shell — mise's documented interactive mechanism. (A non-interactive `sbx run` instead reaches
/// activated tools through the shims dir on PATH, with no shell to hook.) Assumes stdin is a terminal
/// (the callers check).
fn launch_interactive_shell(prep: &Prepared, runtime: binds::Runtime, observe: bool) -> ExitCode {
    let cmd = vec![
        prep.userland.shell_bin.clone().into_os_string(),
        OsString::from("--rcfile"),
        OsString::from(binds::SHELL_RC_INCAGE),
    ];
    launch_pty_supervised(prep, runtime, Kind::Shell, cmd, observe)
}

/// Launch `cmd` under the pty supervisor: the cage gets a *private* controlling terminal (so job
/// control and terminal-resize propagation work inside), while the real launching terminal stays
/// unreachable — sbx holds the pty master and never execs. Shared by an interactive `sbx run`, `sbx session attach`,
/// and interactive `sbx app`.
///
/// The session is registered and its record held by a [`RecordGuard`] that unlinks it when the
/// session ends (sbx stays alive as the supervisor, so the record is cleaned promptly rather than
/// left for liveness pruning). The egress guard is held for the whole session too: under a network
/// allowlist the host filtering proxy runs on a thread alongside the supervisor, and the guard
/// unlinks its socket and CA on exit.
fn launch_pty_supervised(
    prep: &Prepared,
    runtime: binds::Runtime,
    kind: Kind,
    cmd: Vec<OsString>,
    observe: bool,
) -> ExitCode {
    // A graphical app's real interface is its window, not this terminal — Ctrl+C is forwarded
    // faithfully but a GUI app may ignore it — so note how to stop it. Only for a foreground app
    // launch (`Kind::Run`) with a display; a shell (an interactive `sbx run`/`sbx session attach`, `Kind::Shell`) uses
    // Ctrl+C normally and needs no hint. Computed before `cmd`/`runtime` move into `build`.
    let stop_hint = (matches!(kind, Kind::Run)
        && matches!(prep.cfg.gui, crate::config::GuiPolicy::Wayland))
    .then(|| launch_display_name(&runtime, &cmd));

    let (spec, guard, feeds, store_lock) = match build(prep, runtime, cmd) {
        Ok((s, g, feeds, lock)) => (s.with_private_tty(), g, feeds, lock),
        Err(code) => return code,
    };

    let _record = register(
        prep.layout.data_dir(),
        &spec,
        kind,
        runtime,
        false,
        store_lock,
    )
    .map(RecordGuard::new);
    // With observation on, populate the exec ring + control socket so `sbx proc logs`/`sbx proc live`
    // can watch this interactive session from another terminal; held for the whole pty session and
    // torn down on exit. Never inline — this terminal belongs to the agent's TUI.
    let (exec_poll, fs) = observation_flags(&prep.cfg, observe);
    let observer = (exec_poll || fs).then(|| {
        super::observe_feed::Observation::start(
            prep.layout.data_dir(),
            &spec.workdir,
            exec_poll,
            fs,
            None,
            feeds.record.as_ref(),
        )
    });

    // The registered pid is this supervisor's own (`Session::current` records `std::process::id()`),
    // which is exactly what `sbx session ls` shows and `sbx session stop` accepts, so the hint names the real id.
    if let Some(name) = stop_hint {
        let epal = crate::style::Palette::for_stream(io::stderr().is_terminal());
        errln!("{}", render_gui_stop_hint(&name, std::process::id(), &epal));
    }

    let gui = matches!(prep.cfg.gui, crate::config::GuiPolicy::Wayland);
    let git_watch = start_git_watch(prep);
    let mut beside = Beside::start(&spec);
    let ended = supervise(&prep.bwrap, &spec, &prep.cfg.limits, gui, None, &mut beside);
    // The guard (egress proxy / forward forwarder threads) is held for the whole pty session. The
    // terminal is the user's again here, so what the watch found is not drawn over by a TUI.
    drop(observer);
    let _last = put_away(guard, beside, git_watch);
    match ended {
        Ok(code) => ExitCode::from(code as u8),
        Err(e) => {
            crate::diag::error(&format!("sbx: sandbox session failed: {e}"));
            ExitCode::FAILURE
        }
    }
}

/// What a preparation is being done for, which decides whether the declared distribution is
/// provisioned.
///
/// A launch runs **on** that userland, so it has to exist: the image is fetched, unpacked, and,
/// where a `run` list derives one, built. A reclaim never reads a tree at all. It decides what to
/// keep from the locks on disk and the sessions that are live, so provisioning would fetch an image
/// and run a project's build commands in order to free space, and on a project whose derived tree
/// does not exist yet it would create one before deciding it is worth keeping.
///
/// The same line the store's own reclaim already draws for a `<backend>:resolve` package, which is
/// built from its existing pin and never re-resolved: a reclaim works from what past launches
/// recorded, and produces nothing of its own.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Purpose {
    /// A cage is going to run, so every userland it stands on is provisioned.
    Launch,
    /// Nothing will run; only what is already on disk is being decided about.
    Reclaim,
}

/// The preparation a reclaim needs: the same engines, channel and configuration
/// [`prepare_with`] resolves, and no declared distribution provisioned. See [`Purpose`] for why
/// the sweep needs none of it.
fn prepare_to_reclaim() -> Result<Prepared, ExitCode> {
    prepare_engines(
        prepare_config(launch_cwd()?, &crate::config::Override::none())?,
        None,
        Purpose::Reclaim,
    )
}

/// Hard prerequisites and per-launch resolution shared by `run` and `shell`, with a one-shot
/// override applied. Returns a [`Prepared`] or an `ExitCode` to return after a clean, pointed
/// error.
///
/// The configuration is loaded here (once, infallibly) because its `nixpkgs` field chooses the
/// channel the **whole** launch resolves against, base userland and tools alike (see [`Prepared`]
/// for why they must be one). The override's **nixpkgs channel** is applied to
/// the loaded config *before* the lock target is chosen (the channel decides which lock the whole
/// launch resolves against), so a `-o nixpkgs=…` / `SBX_CONFIG` channel takes effect. The rest of
/// the override (env, binds, network, gui, limits, secret) is applied by the caller with
/// [`crate::config::Resolved::apply_override`] — after any app overlay merges, so it beats that too.
///
/// `app` names the app this launch is for, when it is one. It arrives here — before the app's
/// overlay is even looked up — because the channel is resolved here, and an app resolves against
/// its own lock ([`effective_lock_target`]). It is only ever the *identity* of the launch: nothing
/// of the app's configuration is read at this point, and nothing here can be influenced by it.
fn prepare_with(ov: &crate::config::Override, app: Option<&str>) -> Result<Prepared, ExitCode> {
    prepare_in(launch_cwd()?, ov, app)
}

/// The project directory a launch invoked without an explicit one is built from.
fn launch_cwd() -> Result<PathBuf, ExitCode> {
    std::env::current_dir().map_err(|e| {
        crate::diag::error(&format!("sbx: cannot read the current directory: {e}"));
        ExitCode::FAILURE
    })
}

/// [`prepare_with`] against an explicit project directory instead of the process's current
/// directory. The whole cage — its per-project store, home, and resolved config — is built from
/// `cwd`, so a caller that retargets another project (`sbx upgrade --project <path>`) drives the
/// in-cage roll against *that* project, not wherever the command happened to be invoked.
fn prepare_in(
    cwd: PathBuf,
    ov: &crate::config::Override,
    app: Option<&str>,
) -> Result<Prepared, ExitCode> {
    prepare_engines(prepare_config(cwd, ov)?, app, Purpose::Launch)
}

/// The half of a launch's preparation that needs no engine: where sbx keeps its data, and the
/// project's configuration with the one-shot override applied and validated.
///
/// It is a separate step because **the answers it gives do not depend on the host being able to
/// sandbox**. A mistyped `--config network=…` is the caller's own error whether or not bubblewrap
/// is installed, and it exits 2 either way; an app the project does not declare is not declared on
/// a host with no engines either. Deciding those before [`prepare_engines`] is what keeps the
/// diagnosis pointed at what the caller can fix, and keeps the documented exit code from depending
/// on what the machine happens to have installed.
struct PreparedConfig {
    layout: Layout,
    cwd: PathBuf,
    cfg: crate::config::Resolved,
}

fn prepare_config(cwd: PathBuf, ov: &crate::config::Override) -> Result<PreparedConfig, ExitCode> {
    // The data directory is resolved first: it is where sbx looks for (and, under the
    // bundled features, materializes) the engines it owns, so `resolve_bwrap` needs it.
    let layout = crate::layout_or_fail()?;
    let mut cfg = crate::config::load(&cwd);
    // Before anything is stood up: a config file that exists and cannot be read is refused rather
    // than defaulted through, and so is a project changed since it was trusted, whose security
    // fields are held back. The global layer is where `[proc]`, `[network]` and `[fs]` are
    // trusted by location, and the built-in default of each is the permissive end; a project's
    // file may be what closed its paths or narrowed its network. Falling back would run the cage
    // under a posture nobody chose, announced by one warning among many. Only a launch refuses;
    // `sbx config show` and the other read-only verbs still report, since the command that
    // diagnoses this must not be the one it disables.
    if !cfg.refusals.is_empty() {
        for why in &cfg.refusals {
            crate::diag::error(&format!("sbx: {why}"));
        }
        crate::diag::hint(
            "       a launch is refused rather than run without what the configuration says: fix \
             or move aside a file that cannot be read, re-approve one that changed.",
        );
        return Err(ExitCode::from(2));
    }
    // The override's nixpkgs channel must land before the lock target is chosen. A set-but-invalid
    // channel is a hard error (no safe baseline fallback for a supply-chain field).
    if let Err(e) = cfg.apply_override_channel(ov) {
        crate::diag::error(&format!("sbx: {e}"));
        return Err(ExitCode::from(2));
    }
    // Reject a mistyped scalar security value (network/gui/limits) now — before the engines are
    // probed and before the expensive channel/userland resolution — so a typo aborts fast rather
    // than after a provision. The full override (this plus the additive fields) is applied at the
    // launch's final point.
    if let Err(errs) = cfg.validate_override(ov) {
        for e in errs {
            crate::diag::error(&format!("sbx: {e}"));
        }
        return Err(ExitCode::from(2));
    }
    Ok(PreparedConfig { layout, cwd, cfg })
}

/// Whether this host can run a cage, decided the way `sbx doctor` decides it.
///
/// `userns` is the stand-in, a user namespace sbx creates for itself ([`crate::probe_userns`]),
/// answered first because it costs one fork. It is not the last word. A host that restricts
/// unprivileged user namespaces (Ubuntu's AppArmor restriction) strips sbx's own namespace of its
/// capabilities while a path-profiled `bwrap` keeps them, so a stand-in that says no is checked by
/// `smoke`: the launch passes a minimal cage started through the `bwrap` it resolved, and only one
/// that comes back hardened ([`crate::sandbox::smoke()`], the proof `doctor` reports) lets it go
/// on.
fn sandbox_available(userns: crate::Userns, smoke: impl FnOnce() -> bool) -> bool {
    matches!(userns, crate::Userns::Ok) || smoke()
}

/// The engines a cage runs on: the sandbox engine, and the nix and nix-store commands that drive the
/// store it binds.
struct Engines {
    bwrap: PathBuf,
    nix: PathBuf,
    nix_store: PathBuf,
}

/// Resolve the engines and prove the user namespace a cage needs, saying why when this host cannot
/// sandbox. The opening of [`prepare_engines`], and the whole of what [`host_can_sandbox`] asks: one
/// definition, so a roll that decides it cannot sandbox decides it the way a launch would.
fn resolve_engines(layout: &Layout) -> Result<Engines, ExitCode> {
    let bwrap = match crate::store::try_resolve_bwrap(Some(layout)) {
        Ok(choice) => choice.path,
        Err(miss) => return Err(unresolved_engine("bubblewrap (the sandbox engine)", &miss)),
    };
    if !sandbox_available(crate::probe_userns(), || {
        crate::sandbox::smoke(&bwrap).is_ok_and(|report| report.is_hardened())
    }) {
        crate::diag::error(
            "sbx: no capability-bearing user namespace — the sandbox cannot run. See `sbx doctor`.",
        );
        return Err(ExitCode::FAILURE);
    }
    // The scopes of the cages that already finished are reclaimed here, once per process. Every
    // launch path reaches this function, and so does the reclaim preparation (`Purpose::Reclaim`,
    // through `prepare_to_reclaim`), which means a `sbx gc` dry run performs it too. That is
    // deliberate rather than an oversight: `is_reclaimable` stops only a scope whose launcher is
    // dead and whose cgroup is empty, holds a stillborn init, or holds a cage that lost its
    // monitor — units systemd's own collection should already have taken, or a cage nothing
    // supervises any more and nothing else would ever stop. gc never lists or counts them, so a
    // dry run still reports exactly what a real one would remove.
    //
    // The runtime-directory sweep is the one that must stay out of `prepare` for that reason, and
    // does: it would delete what gc reports as merely reclaimable. This one reports nothing.
    super::cgroup::sweep_stale_scopes();
    let nix = match crate::store::try_resolve_nix(Some(layout)) {
        Ok(nix) => nix,
        Err(miss) => return Err(unresolved_engine("nix (the store engine)", &miss)),
    };
    let nix_store = match crate::store::try_resolve_nix_store(Some(layout)) {
        Ok(bin) => bin,
        Err(miss) => {
            return Err(unresolved_engine(
                "nix-store (the store database tool)",
                &miss,
            ));
        }
    };
    Ok(Engines {
        bwrap,
        nix,
        nix_store,
    })
}

/// Whether this host can run a cage at all: the data directory resolves, and so do the engines and
/// the user namespace ([`resolve_engines`]). Prints the reason when it cannot, as a launch would.
///
/// Asked by a roll before it prepares anything, so that a host without a sandbox is told once and
/// rolls nothing, while a preparation that fails for any other reason (a configuration refused, a
/// lock that cannot be read, a channel that does not resolve) fails the one group it was made for.
pub(super) fn host_can_sandbox() -> bool {
    crate::layout_or_fail().is_ok_and(|layout| resolve_engines(&layout).is_ok())
}

/// The half that needs the host to be able to sandbox: the engines, the user namespace, and the
/// channel/userland resolution they drive.
///
/// `app` is the launch's identity only — it selects which lock the resolution runs against
/// ([`effective_lock_target`]), and nothing of the app's configuration is read here. A caller that
/// has already taken the app out of the configuration (as [`app`] does, to refuse an undeclared one
/// before reaching this point) therefore loses nothing by doing so.
fn prepare_engines(
    pc: PreparedConfig,
    app: Option<&str>,
    purpose: Purpose,
) -> Result<Prepared, ExitCode> {
    let PreparedConfig { layout, cwd, cfg } = pc;
    let Engines {
        bwrap,
        nix,
        nix_store,
    } = resolve_engines(&layout)?;

    let nixpkgs = match effective_lock_target(&cwd, &layout, &cfg, app)
        .and_then(|t| t.resolve(&nix, &layout))
    {
        Ok(r) => r,
        Err(e) => {
            crate::diag::error(&format!("sbx: cannot resolve the nixpkgs channel: {e}"));
            return Err(ExitCode::FAILURE);
        }
    };
    // The mise engine resolves against its own dedicated lock (the global channel source,
    // rolled independently by `sbx upgrade mise`), never this launch's possibly-pinned
    // base reference. Resolved *after* the base so its lock can be seeded from the base's
    // on first use (no network, and a binary update never bumps the engine — see
    // `resolve_engine_ref`). Threaded to both mise consumers: the in-cage engine (the base
    // userland) and the host-side `[env]` driver.
    let engine_ref = match crate::store::resolve_engine_ref(
        &nix,
        &layout,
        cfg.mise_engine.as_deref(),
        cfg.nixpkgs_global.as_deref(),
    ) {
        Ok(r) => r,
        Err(e) => {
            crate::diag::error(&format!("sbx: cannot resolve the mise engine channel: {e}"));
            return Err(ExitCode::FAILURE);
        }
    };
    let mut userland = match super::fhs::resolve_userland(&nix, &layout, &nixpkgs, &engine_ref) {
        Ok(u) => u,
        Err(e) => {
            crate::diag::error(&format!("sbx: cannot resolve the sandbox userland: {e}"));
            return Err(ExitCode::FAILURE);
        }
    };
    // A declared distribution replaces the userland resolved just above at the cage root; the
    // hermetic one still resolves, because `/nix` is mounted either way and the tools a project
    // provisions come from it. Provisioned after it rather than inside `resolve_userland`, which
    // reads no config and is shared with every caller that needs the base alone.
    // Only where a cage is going to run: see [`Purpose`] for why a reclaim asks for none of this.
    if let Some(locator) = cfg.distro.clone().filter(|_| purpose == Purpose::Launch) {
        let lock = match distro_lock_path(&cwd, &layout, &cfg) {
            Ok(p) => p,
            Err(e) => {
                crate::diag::error(&format!("sbx: cannot identify the project directory: {e}"));
                return Err(ExitCode::FAILURE);
            }
        };
        let holder = match binds::project_runtime_id(&cwd) {
            Ok(id) => id,
            Err(e) => {
                crate::diag::error(&format!("sbx: cannot identify the project directory: {e}"));
                return Err(ExitCode::FAILURE);
            }
        };
        // The shared store, physically, for the forwarder the build cage runs under an allowlist.
        let nix_store_src = crate::store::physical_path(&layout, std::path::Path::new("/nix"));
        // A `run` list turns the base into this project's own userland. The context is assembled
        // here because every field in it is something only a launch knows, and it is `None` when
        // nothing was declared so the consuming path costs nothing.
        //
        // The same name the session's own cage will carry, so a build shows up under the project or
        // app it is for wherever a cage is named; the runner extends it per command.
        let build_slug = super::naming::cage_slug(app, &cwd);
        let build = (!cfg.distro_run.is_empty()).then(|| super::distro::build::Context {
            commands: &cfg.distro_run,
            bwrap: &bwrap,
            ca_bundle: userland.ca_bundle_src.as_path(),
            network: &cfg.network,
            layout: &layout,
            project_root: &cwd,
            nix_store: nix_store_src.as_path(),
            socat: userland.socat_bin.as_path(),
            shell: userland.shell_bin.as_path(),
            limits: &cfg.limits,
            slug: &build_slug,
        });
        match super::distro::store::provision(
            &layout,
            &bwrap,
            &locator,
            &lock,
            &holder,
            &|| super::distro::credential(&cfg, &cwd, &bwrap),
            build.as_ref(),
        ) {
            Ok(root) => userland.distro = Some(root),
            Err(e) => {
                crate::diag::error(&super::distro::failure(
                    &format!("provision the `{locator}` root filesystem"),
                    &e,
                ));
                return Err(ExitCode::FAILURE);
            }
        }
    }
    Ok(Prepared {
        bwrap,
        nix,
        nix_store,
        layout,
        cwd,
        cfg,
        nixpkgs,
        engine_ref,
        userland,
        in_batch: false,
        equips: true,
        project_lane: true,
        unresolved_secret: crate::sandbox::egress::Unresolved::Abort,
        learn_exec: false,
        contract_text: None,
    })
}

/// Where this launch's distribution pin is recorded.
///
/// The same rule the channel lock follows, for the same reason: a value a project declared is
/// pinned under that project, and a value the global config declared is pinned once for the host.
/// So a project that names its own image resolves it independently of every other, and a host-wide
/// declaration is rolled once rather than per project.
///
/// An app has no branch here because an app profile cannot declare `distro` — it is not in the app
/// schema, so an app launch runs on whatever the baseline declared, under the baseline's lock.
pub(crate) fn distro_lock_path(
    cwd: &Path,
    layout: &Layout,
    cfg: &crate::config::Resolved,
) -> io::Result<std::path::PathBuf> {
    use crate::sandbox::distro::store::DISTRO_LOCK;
    if cfg.distro_origin != crate::config::Provenance::Project {
        return Ok(layout.data_dir().join(DISTRO_LOCK));
    }
    let id = binds::project_runtime_id(cwd)?;
    Ok(layout
        .data_dir()
        .join("projects")
        .join(id)
        .join(DISTRO_LOCK))
}

/// The single channel decision for a launch — the one place that picks "which source, which lock",
/// so the launch (resolve), `sbx upgrade` (refresh), and `sbx config` (display) all act on the same
/// lock and can never drift.
///
/// The configuration names a source and its lock in one of three ways, in this order:
///
/// - **A trusted per-project `nixpkgs` pin wins, app or no app.** An app launch inherits the
///   baseline's packages (`Resolved::merge_app` overrides by name, it does not replace the list),
///   so the project's declared tools build in that launch too — and they must build from the
///   pinned revision or the pin promises nothing. This is also the one-channel rule: one launch,
///   one revision, base userland and tools alike.
/// - **Otherwise an app resolves against its own lock** ([`crate::store::LockTarget::app`]), so
///   `sbx upgrade nix --app <name>` moves one app and a global roll leaves it where it is. The
///   *source* is still not the app's to choose — `nixpkgs` under an app is a refused key — only the
///   resolution is frozen per app.
/// - **Otherwise the global channel**: a global-config override, else the default.
///
/// A **one-shot override** wins over all three for its launch, and moves none of their locks. A
/// source one of them already follows is resolved in that lock, as a launch without the override
/// would: one source then has one revision, which `sbx upgrade` advances. Any other is recorded in a
/// lock of its own ([`crate::store::LockTarget::one_shot`]).
///
/// Only a pin and an override canonicalise the project to derive a lock path, so the common path
/// does no extra work and a per-project lock is never even named without a current pin.
pub(crate) fn effective_lock_target(
    cwd: &Path,
    layout: &Layout,
    cfg: &crate::config::Resolved,
    app: Option<&str>,
) -> io::Result<crate::store::LockTarget> {
    use crate::store::LockTarget;
    let global = cfg.nixpkgs_global.as_deref();
    let pinned = |source| LockTarget::project(layout, &binds::project_runtime_id(cwd)?, source);
    let unpinned = || match app {
        Some(name) => LockTarget::app(layout, name, global),
        None => Ok(LockTarget::global(layout, global)),
    };
    let pin = cfg.nixpkgs_project.as_deref();
    let Some(source) = cfg.nixpkgs_override.as_deref() else {
        return pin.map_or_else(unpinned, pinned);
    };
    if pin == Some(source) {
        return Ok(pinned(source)?.chosen_by_override());
    }
    let followed = unpinned()?;
    if followed.source() == source {
        return Ok(followed.chosen_by_override());
    }
    LockTarget::one_shot(layout, &binds::project_runtime_id(cwd)?, source)
}

/// Which channel a preparation for this launch identity would pin before anything ran, `None` when
/// both the base channel and the mise engine already pin the source they ask for.
///
/// Resolving either one writes its lock when it finds none for its source: a seed from the global
/// channel, or a first resolution. `sbx upgrade --dry-run` writes no lock, so it asks this before
/// it builds a cage, and says the reason instead of building one. Pure file reads: no nix, no
/// network.
pub(crate) fn first_channel_pin(
    layout: &Layout,
    cwd: &Path,
    cfg: &crate::config::Resolved,
    app: Option<&str>,
) -> Option<&'static str> {
    let base = effective_lock_target(cwd, layout, cfg, app)
        .ok()
        .and_then(|target| target.locked_revision());
    if base.is_none() {
        return Some("its base channel");
    }
    let engine = crate::store::LockTarget::engine(
        layout,
        cfg.mise_engine.as_deref(),
        cfg.nixpkgs_global.as_deref(),
    );
    engine
        .locked_revision()
        .is_none()
        .then_some("the mise engine")
}

/// Whether a cage built for the project at `cwd` would first seed that project's own store.
///
/// A project never launched has none, and building a cage there creates the project's runtime tree
/// and fills its store with the base userland, which is a launch's work, not a question's. So
/// `sbx upgrade --dry-run` asks this beside [`first_channel_pin`] and says the reason instead of
/// building one. A project whose identity cannot be read, or whose tree cannot be looked into, counts
/// as one with no store. Pure file reads.
pub(crate) fn would_seed_project_store(layout: &Layout, cwd: &Path) -> bool {
    binds::project_runtime_id(cwd)
        .and_then(|id| super::projectstore::store_exists(layout, &id))
        .map_or(true, |there| !there)
}

/// Seed (or top up) the project's own writable store with the closure of everything
/// the cage reads through `/nix`: the base userland, the native `[packages]`, and the
/// `nix:` tools. The roots are collected from the provisioners and handed as the single
/// source the seed copies and registers, so the cage runs from its own store and an
/// agent's writes land only there.
fn seed_project_store(
    prep: &Prepared,
    pkg_roots: &[PathBuf],
    tool_roots: &[PathBuf],
    font_roots: &[PathBuf],
) -> io::Result<super::projectstore::ProjectStore> {
    let (id, canonical) = binds::project_identity(&prep.cwd)?;
    let roots = collect_roots(&prep.userland, pkg_roots, tool_roots, font_roots);
    // The project's own name: the store is the project's, whichever app is launched over it.
    let slug = crate::sandbox::naming::cage_slug(None, &prep.cwd);
    let engine = super::projectstore::Engine {
        nix_store: &prep.nix_store,
        bwrap: &prep.bwrap,
        limits: &prep.cfg.limits,
        slug: &slug,
    };
    let store = super::projectstore::prepare(&engine, &prep.layout, &id, &roots)?;
    // The canonical path a later `sbx gc` recognises this tree by. Written again here because it
    // is what keeps the record current when a project moves, and idempotent: the launch already
    // wrote it before provisioning, where its absence is what a concurrent prune reads as a dead
    // project. Best-effort: a housekeeping marker must never fail a launch.
    if let Err(e) = super::projectstore::write_marker(&prep.layout, &id, &canonical) {
        crate::diag::warn(&format!("could not record the project marker: {e}"));
    }
    Ok(store)
}

/// The complete set of logical store roots the cage resolves through `/nix`: the base
/// userland's roots, then the native `[packages]`, the `nix:` tools, and (under the GUI
/// hole) the fonts. Collected from the provisioners (never reconstructed by stripping
/// sub-paths), so the seed carries every closure the cage needs — a forgotten source would
/// silently make the cage re-fetch it. Pure, so the collection is unit-tested.
fn collect_roots(
    userland: &Userland,
    pkg_roots: &[PathBuf],
    tool_roots: &[PathBuf],
    font_roots: &[PathBuf],
) -> Vec<PathBuf> {
    let mut roots = userland.base_roots.clone();
    roots.extend(pkg_roots.iter().cloned());
    roots.extend(tool_roots.iter().cloned());
    roots.extend(font_roots.iter().cloned());
    roots
}

/// Provision a trusted project's declared `nix:` mise tools into sbx's store and report the `bin`
/// directories to prepend to PATH, plus warnings. Empty when the project declares no mise file. An
/// untrusted project's `nix:` tools are withheld (warned); a trusted project's tool for another
/// backend is auto-equipped in-cage instead (see [`equip::auto_equip_tokens`]), not
/// host-provisioned here. A declared, admitted `nix:` tool that fails to resolve or realise is
/// fatal, like a native `[packages]` tool. Resolution is cached per project, so nixhub is queried
/// once per `(tool, version)` rather than on every launch.
///
/// The early return below skips the reconciliation of that project's `nix-tools/` gcroots, which
/// [`super::nixhub::provision`] performs and deliberately places ahead of *its* own
/// empty-declaration return. Both returns answer the same question one level apart, and only the
/// inner one is covered: dropping the last `nix:` tool still reconciles, while dropping the last
/// mise *file* (or the `.sbx.toml` mise is anchored on) leaves the project with no config to call
/// provisioning for at all, so its tool roots hold their closures until the project tree itself is
/// reaped.
///
/// Not simply hoisted, because reconciling needs the answer this return no longer has. Pruning is
/// for a trusted project — an untrusted one's roots are left alone, and `provision` returns before
/// its own reconcile for exactly that reason — and the project's mise trust verdict lives on the
/// [`crate::config::MiseConfig`] that is absent here. Closing it means carrying the project's trust
/// state on the resolved config in its own right; the trigger is a report of `nix:` closures held
/// by a project that still exists and declares nothing.
fn mise_tools(prep: &Prepared) -> Result<super::packages::Provisioned, ExitCode> {
    let Some(mise_cfg) = &prep.cfg.mise else {
        return Ok(super::packages::Provisioned {
            bins: Vec::new(),
            roots: Vec::new(),
            warnings: Vec::new(),
        });
    };
    super::nixhub::provision(
        &prep.nix,
        &prep.layout,
        &prep.cwd,
        &mise_cfg.files,
        mise_cfg.state,
        &super::nixhub::current_system(),
    )
    .map_err(|e| {
        crate::diag::error(&format!("sbx: {e}"));
        ExitCode::FAILURE
    })
}

/// The fatal line for an engine that did not resolve, saying which of the two things happened.
///
/// A refused override is not a missing engine: the binary is installed, at the path the variable
/// names, and pointing its owner at `sbx doctor` — which would report the same engine as "not
/// found" — sends them after a package they already have instead of the ownership or permissions
/// that were actually refused. The resolver has already printed that refusal with its remedy, so
/// this line states the consequence and does not repeat it.
fn unresolved_engine(what: &str, miss: &crate::store::EngineMiss) -> ExitCode {
    let tail = match miss {
        crate::store::EngineMiss::NotFound => " See `sbx doctor`.",
        crate::store::EngineMiss::Refused { .. } => "",
    };
    crate::diag::error(&format!(
        "sbx: {} — the sandbox cannot run.{tail}",
        miss.clause(what)
    ));
    ExitCode::FAILURE
}

#[cfg(test)]
mod tests;

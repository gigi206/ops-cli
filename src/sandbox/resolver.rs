//! The host-side sandboxed runner for resolver plugins.
//!
//! A resolver plugin turns a secret reference (`scheme://locator`) into the secret's
//! plaintext. sbx runs it **host-side, in its own bubblewrap cage** — never inside the
//! agent's cage — because a resolver is in the trusted computing base (it touches the
//! plaintext) yet is third-party code, so it is confined to exactly the least-privilege
//! grant its manifest declares ([`crate::plugins::SandboxGrant`]).
//!
//! The contract the runner implements:
//!
//! - the full ref is passed as the program's single argument (`argv[1]`);
//! - the program prints the plaintext to **stdout** and nothing else;
//! - **exit 0 with non-empty stdout** is a resolved secret; **exit 0 with empty stdout** is a
//!   clean *absent* (the caller falls through to the next source in a `from` chain); a
//!   **non-zero exit** is a hard, fail-closed error (the launch aborts, named, the next source
//!   is *not* tried — a resolver error must never silently downgrade to a weaker source). The
//!   absent-vs-resolved split is applied by the caller's shared `classify_value`, so a plugin is
//!   uniform with the `env`/`file`/`sops` built-ins and is safe in a non-terminal chain position.
//! - **stderr** is the program's diagnostic channel and must never carry the value. It is folded
//!   into the error of a failed run, and relayed as a warning when a run resolves *nothing* — so a
//!   plugin can say *why* it found nothing (a misspelled entry, an empty field) without turning a
//!   fall-through into a hard failure. A run that resolves a value stays silent: relaying its
//!   stderr could put a plaintext a careless plugin logged in front of the user.
//!
//! The plaintext lives only in sbx's own memory (host-side, in the trusted computing base) and is
//! never logged: neither the error nor the warning ever carries the plugin's stdout. What is
//! relayed is reduced to one bounded line first — a plugin is third-party code, and a diagnostic
//! is the wrong place to let it drive the user's terminal with escape sequences or reorder the
//! line it is shown on.
//!
//! The cage is built from the audited [`SandboxSpec`]/[`to_argv`](super::argv::to_argv) keystone, so every cage gets
//! the unconditional hardening (all namespaces, dropped capabilities, a cleared environment, a
//! fresh session, die-with-parent) for free; the runner only adds the manifest's grant on top.

use super::spec::{Mount, NetPolicy, SandboxSpec, SpecError};
use crate::plugins::ResolverPlugin;
use std::ffi::OsString;
use std::io;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

/// The cage's scratch directory, which doubles as `HOME`: a private tmpfs, so a resolver that
/// writes a cache or a lockfile has somewhere ephemeral to do it without any host path.
const CAGE_HOME: &str = "/tmp";

/// The filesystems the plugin cage mounts for itself, which no grant may name.
///
/// [`cage_spec`] lays these before the grant's own binds, so that a grant naming something *under*
/// the cage's home is not shadowed by the tmpfs. bwrap resolves a bind's source in the original
/// root, so the same ordering makes `--ro-bind-try /proc /proc` after `--proc /proc` replace the
/// cage's procfs with the **host's** — and with it, for every same-uid process, `environ`,
/// `cmdline`, `maps` and `fd/`, which is where a credential passed by descriptor lives.
///
/// Nothing a plugin legitimately reads sits under `/proc` or `/dev`, so a grant naming any path
/// there is refused. The cage's home is different: a manifest may well name an agent socket beneath
/// it, so only the mount point itself and the paths above it are refused, and
/// `every_structural_mount_of_the_plugin_cage_is_named_in_the_grant_denylist` holds this list to
/// what [`cage_spec`] actually mounts.
pub(crate) const CAGE_OWN_FILESYSTEMS: &[&str] = &["/proc", "/dev"];

/// The cage's own home, refused to a grant at the mount point and above it, never below.
pub(crate) const CAGE_HOME_MOUNT: &str = CAGE_HOME;

/// Where a manifest's `programs` are bound, and the first entry of the cage's `PATH`, so a plugin
/// invokes each one by name. Deliberately not under `/opt/sbx`, which the *agent's* cage already
/// uses for its own furniture (the proc shim, the fonts config, the egress CA): the two cages
/// never meet, but one prefix meaning two unrelated things is a trap for a later reader.
const CAGE_PROGRAMS: &str = "/run/sbx-programs";

/// Where a `state = true` plugin's private directory is bound, and the value of
/// `SBX_PLUGIN_STATE`. The one writable path in an otherwise read-only cage, so it is named
/// separately from `HOME` (a tmpfs that dies with the run) to make the distinction visible in the
/// argv: this one survives, and is the only thing that does.
const CAGE_STATE: &str = "/run/sbx-state";

/// The host directory backing [`CAGE_STATE`] for `plugin`, under `<data>/plugin-state/<name>`.
///
/// Derived from the plugin's own installed directory rather than from its manifest `name`: the
/// directory name is what the installer already validated as a safe path component, so it cannot
/// traverse, and two plugins cannot collide on it the way two manifests could.
///
/// The shape itself is [`crate::plugins::state_dir_in`], which `plugins::remove` also uses to drop
/// this directory. Creator and remover share one definition on purpose: they sit in different
/// modules, and the state surviving a `plugins rm` — with whatever the plugin persisted in it — is
/// exactly what their drifting apart looks like.
pub(crate) fn state_dir(plugin: &ResolverPlugin) -> Option<PathBuf> {
    state_dir_of(&plugin.dir)
}

/// One plugin's cage, described independently of which *kind* of plugin asked for it.
///
/// A resolver and a broker differ in what they are run for, never in what a cage owes them: the
/// same grant fields, the same host answers, the same vetting of the executable. Naming that
/// overlap once is what keeps a broker from growing a second, drifting copy of this file.
pub(super) struct CagePlan<'a> {
    /// What kind of plugin this is. Carried because the grant rules a *type* imposes are re-applied
    /// here, where the grant is honoured, and not only where the manifest was read.
    pub(super) kind: crate::plugins::PluginKind,
    /// The plugin's installed directory, bound read-only at its real path.
    pub(super) dir: &'a Path,
    /// The executable to run, inside that directory.
    pub(super) exec: &'a Path,
    /// The least-privilege grant its manifest declared.
    pub(super) grant: &'a crate::plugins::SandboxGrant,
    /// What this host answers to what the manifest asked for.
    pub(super) host: &'a crate::plugins::HostConfig,
    /// How the plugin is named in a diagnostic. The scheme for a resolver, the name for a broker:
    /// each is what its own user would search for.
    pub(super) called: &'a str,
    /// The manifest `name`, which is the key a `[plugin.<name>]` table answers under. Distinct
    /// from `called` because a resolver is spoken of by the scheme it claims, while the table that
    /// configures it is keyed by its name, and a remedy naming the wrong one does not work.
    pub(super) configured_as: &'a str,
    /// What follows the executable in its argument list.
    pub(super) args: Vec<OsString>,
    /// The brokers standing for this launch, of which this plugin gets the ones its grant names.
    ///
    /// The whole set rather than the matched subset, so the rule that decides which a plugin sees —
    /// and the warning for a name nothing bound — lives in one place and reads the grant itself.
    pub(super) brokers: &'a [super::broker::Reachable],
}

/// The private state directory for a plugin installed at `dir`, by the rule [`state_dir`] applies.
fn state_dir_of(dir: &Path) -> Option<PathBuf> {
    Some(crate::plugins::state_dir_in(
        dir.parent()?.parent()?,
        dir.file_name()?,
    ))
}

/// Whether `dir` is a state directory sbx may bind writable: a real directory, not a link to one,
/// owned by this user and closed to everyone else.
///
/// Asked after the create, which accepts a path that is already there — a directory left with wider
/// permissions, or a symlink sending the bind somewhere else. The `0o700` the create asks for holds
/// only for a directory it made.
fn check_state_dir(dir: &Path) -> Result<(), String> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let meta = std::fs::symlink_metadata(dir).map_err(|e| e.to_string())?;
    if !meta.file_type().is_dir() {
        return Err("it is not a directory".to_string());
    }
    // SAFETY: `geteuid` reads this process's own effective uid and touches no memory.
    if meta.uid() != unsafe { libc::geteuid() } {
        return Err(format!("it is owned by uid {}", meta.uid()));
    }
    let mode = meta.permissions().mode() & 0o777;
    if mode & 0o077 != 0 {
        return Err(format!(
            "its mode is {mode:o}, open to group or other (`chmod 700` it if it is yours)"
        ));
    }
    Ok(())
}

/// A plugin's caged process and the socket that is both its stdin and its stdout.
pub(super) struct CagedPlugin {
    /// The bwrap child. The caller owns killing and reaping it — that is what its own `Drop` is for.
    pub(super) child: std::process::Child,
    /// Our end of the pair, for writing asks.
    pub(super) writer: std::os::unix::net::UnixStream,
    /// The same connection, cloned, for the buffered reader that consumes answers.
    pub(super) reader_side: std::os::unix::net::UnixStream,
}

/// Spawn a plugin in its cage on a socket pair, with `deadline` on both directions of our end.
///
/// One definition rather than one per plugin type, and the reason is the ordering rather than the
/// line count. The clone of our end is taken **before** the spawn, because after it a `?` would drop
/// a `Child` nothing else holds — a plugin wrapper's `Drop` is what kills and reaps one, and the
/// child is not inside a wrapper yet, so the failure left a live bwrap for the session. That
/// invariant was commented word for word in both copies: an ordering rewritten correctly in one
/// place and not the other is restored in silence, which is the failure a shared definition removes
/// rather than documents.
///
/// The same socket serves stdin and stdout: a plugin reads its asks from one and writes answers to
/// the other, and both ends of that are this one connection. `stderr` is discarded rather than
/// piped, and the choice is about liveness — nothing reads a plugin's stderr while it runs, and a
/// pipe nobody drains fills and blocks the very process sbx is waiting on. A plugin's channel for
/// saying why it would not answer is a field on that answer, which the caller's refusal names.
pub(super) fn spawn_caged_plugin(
    bwrap: &Path,
    plan: &CagePlan<'_>,
    deadline: std::time::Duration,
    limits: &super::cgroup::Limits,
) -> io::Result<CagedPlugin> {
    use std::os::unix::net::UnixStream;
    use std::process::Stdio;

    let (ours, theirs) = UnixStream::pair()?;
    ours.set_read_timeout(Some(deadline))?;
    ours.set_write_timeout(Some(deadline))?;
    let mut command = plugin_cage_command(bwrap, plan, limits)?.into_command();

    let reader_side = ours.try_clone()?;
    command
        .stdin(Stdio::from(std::os::fd::OwnedFd::from(theirs.try_clone()?)))
        .stdout(Stdio::from(std::os::fd::OwnedFd::from(theirs)))
        .stderr(Stdio::null());
    let child = command.spawn().map_err(|e| {
        io::Error::other(format!(
            "could not start the `{}` plugin: {e}",
            plan.configured_as
        ))
    })?;

    // The descriptors bwrap read are the command's, and go with it: bwrap holds its own copies once
    // `spawn` has returned, so nothing here needs them for the plugin's life.
    drop(command);
    Ok(CagedPlugin {
        child,
        writer: ours,
        reader_side,
    })
}

/// Vet the executable, resolve everything the grant asks of this host, and describe the cage that
/// runs the plugin under it. Everything up to the point where a caller decides *how* to run it:
/// a resolver waits for its output, a broker keeps talking to it.
///
/// The mandatory seccomp denylist is not a step a caller takes: it is compiled into the argument
/// list this spec composes to. The filters are the same ones every agent cage carries, and they are
/// here because this cage is the one running code sbx did not write. Until they were, a plugin from
/// a store had the `ptrace`/`bpf`/`perf_event_open`/`userfaultfd`/keyring set and the whole
/// mount-and-namespace family available to it, while the agent's own cage refused them: the wrong
/// way round, since the plugin is also the process that may be told a credential. A plugin has no
/// config of its own, so nothing relaxes them here — [`SandboxSpec`] carries the unrelaxed policy by
/// default and this path never sets another.
pub(super) fn cage_spec_for(plan: &CagePlan<'_>) -> io::Result<SandboxSpec> {
    // The grant rules this plugin's *type* imposes, applied again where the grant is honoured. The
    // manifest loader already refused them, so nothing reaches here today — which is the point: the
    // check that matters is the one standing between a grant and the cage it builds, not the one
    // standing between a file and a struct. A second way to build a `BrokerPlugin` (a cache, an
    // alternate loader, a regression) would otherwise hand a broker the host network, and a signer
    // holding a credential in plaintext the same, with nothing left to refuse it.
    //
    // First, before the executable is even looked at: this needs nothing from the filesystem, and a
    // grant the type forbids is refused whatever the file turns out to be. Its companion, the rule
    // on what the grant paths may *be*, runs below, once they have resolved.
    crate::plugins::check_kind_sandbox(plan.kind, plan.grant).map_err(|why| {
        io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("refusing to run the `{}` plugin: {why}", plan.called),
        )
    })?;

    // The executable is in the trusted computing base. The perimeter is the data directory's
    // owner-only permissions (a project cannot write there), but defend the thing we actually
    // exec directly: refuse it unless it is a regular file owned by us and not writable by group
    // or other, reached inside the plugin's own tree through no link. An attacker can only create
    // files owned by *their* uid, so the owner check is the load-bearing one against a planted
    // executable. (`sbx plugins` surfaces the same verdict.)
    crate::plugins::check_exec_at(plan.dir, plan.exec).map_err(|why| {
        io::Error::new(
            io::ErrorKind::PermissionDenied,
            // Under the plugin's directory, whose name a hand-placed tree chooses, and the data
            // directory, which the environment names: a line break in either is written out.
            format!(
                "refusing to run the plugin {}: {why}",
                crate::diag::visible_path(plan.exec)
            ),
        )
    })?;

    // The private state directory has to exist before bwrap binds it, and owner-only from the
    // start: it will hold a refresh token, and a directory created world-readable and tightened
    // afterwards is readable in between.
    if plan.grant.state {
        // A plugin told `SBX_PLUGIN_STATE` must find it bound, so a directory with no place for
        // its state is refused here rather than run without one.
        let dir = state_dir_of(plan.dir).ok_or_else(|| {
            io::Error::other(format!(
                "the `{}` plugin declares state, and {} has no place for it",
                plan.called,
                plan.dir.display()
            ))
        })?;
        // Named by the plugin's directory, whose name a hand-placed tree chooses, under the data
        // directory, which the environment names: a line break in either is written out.
        let shown = crate::diag::visible_path(&dir);
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&dir)
            .map_err(|e| {
                io::Error::other(format!(
                    "could not create the state directory for the `{}` plugin at {shown}: {e}",
                    plan.called,
                ))
            })?;
        check_state_dir(&dir).map_err(|why| {
            io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "refusing the state directory of the `{}` plugin at {shown}: {why}",
                    plan.called,
                ),
            )
        })?;
    }

    let plugin = plan;
    let mut allow_env = resolve_allow_env(&plugin.grant.allow_env);
    // The path-valued variables resolve the same way, and their values are additionally bound.
    // They join `allow_env` because naming one in `allow_env_paths` *is* the pass-through: binding
    // the path without handing the tool the variable pointing at it would leave the tool reading
    // its default, with the grant paid for nothing.
    let mut env_paths = resolve_env_paths(&plugin.grant.allow_env_paths);
    allow_env.extend(env_paths.iter().cloned());
    // What the host's `[plugin.<name>]` table answers, applied last so it WINS over the same name
    // in sbx's environment: a config that names a value is more deliberate than whatever the
    // invoking shell happened to export. Each name was already checked against the manifest by the
    // config layer, so nothing here can introduce a variable the plugin does not read.
    apply_host_env(
        &plugin.host.env,
        &plugin.grant.allow_env_paths,
        plugin.called,
        &mut allow_env,
        &mut env_paths,
    );
    // The second half of the type's rule, and the half that can only be asked here: what the grant
    // paths *are*. Applied once the variable-valued ones have resolved, so both doors into the
    // mount list are held to it, and before anything is bound.
    let grant_paths = || {
        plugin
            .grant
            .allow_paths
            .iter()
            .map(|p| ("allow_paths", p.as_path()))
            .chain(
                env_paths
                    .iter()
                    .map(|(_, v)| ("allow_env_paths", Path::new(v))),
            )
    };
    let refuse = |why: String| {
        io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("refusing to run the `{}` plugin: {why}", plan.called),
        )
    };
    crate::plugins::check_kind_grant_paths(plan.kind, grant_paths()).map_err(refuse)?;
    // sbx's own control plane is off every grant, of every kind. The manifest loader answered this
    // for the literal `allow_paths`; here the variable-valued ones have resolved, and this is the
    // point a second way to build a plugin would otherwise reach the mounts unchecked.
    crate::plugins::check_grant_control_plane(grant_paths()).map_err(refuse)?;
    let brokers = resolve_brokers(plugin);
    let programs = resolve_programs(plugin)?;
    // A nix-installed program is not a self-contained file, so the paths it needs come with it.
    let closure = nix_closures(&programs)?;
    let mut binds = Vec::with_capacity(programs.len());
    for program in &programs {
        binds.push((program.name.clone(), program.bind_src()?));
    }
    let private_keys = is_own_directory(Path::new(HOST_PRIVATE_KEYS));
    let spec = cage_spec(
        plugin,
        &allow_env,
        &env_paths,
        &binds,
        &closure,
        &brokers,
        private_keys,
    )
    .map_err(|e| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "cannot build the plugin sandbox for `{}`: {e:?}",
                plugin.called
            ),
        )
    })?;

    // The cage's environment travels on a descriptor rather than the argument list, and the reason
    // is this cage in particular: a plugin's `allow_env` is how it is handed its *own* credential (a
    // vault token, an age key), and an argument list is world-readable.
    //
    // The slug names the plugin as it was configured, sanitized to the charset a scope name and a
    // hostname accept, so a plugin cage reads back to the plugin in `systemctl --user` and `ps`.
    Ok(spec.with_cage_slug(format!(
        "plugin-{}",
        super::naming::sanitize_label(plugin.configured_as)
    )))
}

/// The plugin cage as a command to run: the composed argument list with its filters, and the
/// resource scope that bounds it.
///
/// A plugin runs code sbx did not write, so it is bounded like every other cage that does — through
/// the same shared launch command a session goes through, rather than a second assembly beside it.
/// The ceilings are the **host's** own ([`plugin_cage_limits`]): a plugin is sbx's machinery, not
/// the project's, and a project must not be able to say how much of the host one may consume.
///
/// The command holds the descriptors bwrap is told to read, the cage's environment and the compiled
/// seccomp filters, and hands them to its exec ([`super::argv::CageCommand`]).
pub(super) fn plugin_cage_command(
    bwrap: &Path,
    plan: &CagePlan<'_>,
    limits: &super::cgroup::Limits,
) -> io::Result<super::argv::CageCommand> {
    super::launch::cage_command(bwrap, &cage_spec_for(plan)?, limits)
}

/// The ceilings a plugin cage runs under, in one definition for all three plugin types.
///
/// The global configuration's `[limits]`, because a plugin cage stands outside any one launch: a
/// resolver runs before the agent's cage exists and again on the refresh thread while it does, a
/// broker and a signer are started for a session and outlive each request in it, and `sbx plugins`
/// runs one with no project configuration loaded at all. Reading the host's own table gives every
/// one of them the same answer, and leaves the ceiling on sbx's machinery where the host set it
/// rather than where a project did. An absent or limit-free global config yields the built-in
/// defaults, which is what a cage with nothing declared runs under everywhere else.
pub(super) fn plugin_cage_limits() -> super::cgroup::Limits {
    crate::config::global_limits()
}

/// How long sbx waits on one host-side resolution that reaches nothing but itself.
///
/// The line is not invented here: the project already draws it once, for the resource a broker
/// fronts. Past [`MAX_HOST_DEADLINE_SECS`](crate::plugins::broker::MAX_HOST_DEADLINE_SECS),
/// "whatever is on the other side is wedged rather than thinking, and no pinentry prompt a person
/// answers takes that long". A resolver plugin is a program rather than a protocol — it may be
/// reaching a remote vault across a link sbx knows nothing about — so a tighter bound would be a
/// number rather than a rule, and it would kill a plugin that is still working.
///
/// What it buys is the difference between finite and infinite on the launch's critical path: the
/// same call runs from `egress::start` before the agent exists and from the refresh thread while it
/// does, and neither may be held open forever by a plugin that never answers.
///
/// What would reopen the number: a resolver manifest declaring its own bound, the way a broker
/// manifest declares `host_deadline`. Until a shipped plugin needs one, there is nothing to
/// configure and nothing to keep in step.
pub(super) const HOST_RESOLUTION_DEADLINE: std::time::Duration =
    std::time::Duration::from_secs(crate::plugins::broker::MAX_HOST_DEADLINE_SECS as u64);

/// The deadline for one run of a plugin whose cage can reach `brokers`.
///
/// A resolver may wait on a broker, and a broker may hold one exchange for as long as its own
/// manifest declares — a gpg-agent opening a pinentry answers when the person does. A resolution
/// bounded tighter than a wait it is allowed to contain would kill a plugin behaving exactly as a
/// manifest permits, so the longest reachable broker wait is **added** to the base rather than
/// compared against it: the two waits happen one inside the other, not instead of one another.
fn deadline_for(brokers: &[super::broker::Reachable]) -> std::time::Duration {
    HOST_RESOLUTION_DEADLINE
        + brokers
            .iter()
            .map(|b| b.host_deadline)
            .max()
            .unwrap_or_default()
}

/// The most sbx will read from one host-side step of the secret chain, on each stream.
///
/// The same ceiling a broker frame meets, and deliberately not a second number: it is the largest
/// thing sbx will take from a plugin on any channel, and two ceilings would only mean the smaller
/// one had been chosen rather than derived. What it guards is what a time bound cannot — a plugin
/// answering forever is stopped by the deadline, but a plugin answering *fast* is not, and
/// `read_to_end` on a pipe grows sbx at the speed of the writer.
const MAX_RESOLUTION_BYTES: usize = crate::plugins::broker::MAX_FRAME_CEILING;

/// What a command's two readers sent back, as [`collect`] puts it together.
struct Collected {
    /// The command's stdout, or why it could not be read.
    answer: io::Result<Vec<u8>>,
    stderr: Vec<u8>,
    /// Whether both readers were heard from in time.
    read_both: bool,
}

/// Wait for what the two readers of a command send ([`drain`]), each time for no longer than `left`
/// says there is.
///
/// An answer that was not read is an error and never an empty one, which a caller takes for a value
/// that is not there. The other stream is a diagnostic: what of it could not be read is left out.
fn collect(
    rx: &std::sync::mpsc::Receiver<(bool, io::Result<Vec<u8>>)>,
    left: impl Fn() -> std::time::Duration,
) -> Collected {
    let mut got = Collected {
        answer: Err(io::Error::other("its reader ended without one")),
        stderr: Vec::new(),
        read_both: true,
    };
    for _ in 0..2 {
        match rx.recv_timeout(left()) {
            Ok((true, read)) => got.answer = read,
            Ok((false, read)) => got.stderr = read.unwrap_or_default(),
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                got.read_both = false;
                break;
            }
        }
    }
    got
}

/// Read one of a child's pipes on its own thread, handing the bytes back over `tx`.
///
/// Two pipes need two readers: a process that fills stderr while sbx is reading stdout would
/// otherwise block on a pipe nobody is draining, and sbx would block on the one it is draining —
/// a deadlock neither side can see. Reading on threads sbx does not have to join is also what
/// lets a bounded wait *be* bounded: the reader is abandoned, not waited for. A read that fails is
/// sent as the failure it is, since the bytes before it are not the answer.
fn drain<R: io::Read + Send + 'static>(
    pipe: R,
    is_stdout: bool,
    tx: std::sync::mpsc::Sender<(bool, io::Result<Vec<u8>>)>,
) {
    std::thread::spawn(move || {
        use std::io::Read;
        let mut buf = Vec::new();
        // One byte past the ceiling, so a stream that sits exactly on it stays readable and only
        // the stream that crosses it is refused.
        let read = pipe
            .take(MAX_RESOLUTION_BYTES as u64 + 1)
            .read_to_end(&mut buf);
        // The read end closes here, which is what keeps an over-long answer from becoming a
        // timeout: a process still writing takes EPIPE and stops, instead of blocking on a pipe
        // nobody is draining until the deadline runs out.
        let _ = tx.send((is_stdout, read.map(|_| buf)));
    });
}

/// Run `cmd` and return its output, or fail once `deadline` has passed. `what` names the subject
/// in the timeout error ("the `pass` resolver plugin"), which carries [`io::ErrorKind::TimedOut`]
/// so a caller can tell it apart from the command's own failures; a spawn failure comes back
/// untouched, so its kind still reads (`NotFound` for a binary that is not installed).
///
/// The one definition of how long a host-side step sbx waits on may take. The resolver runner and
/// the sops path come through here, so "this did not answer" means the same thing whichever source
/// a secret came from; so do the steps that are not the secret chain at all and face the same
/// question, a flake resolution, a channel query and a plugin store clone. Each names its own
/// deadline, because what is a reasonable wait is the caller's to know; what is shared is that the
/// wait ends, that the process is killed rather than left, and that the error reads `TimedOut`.
///
/// **What is bounded is the wait, not the process** — and the difference is the whole design.
///
/// Killing what sbx spawned does not end the wait, because a pipe stays open as long as *anything*
/// holds its write end: a shell that forks a helper, sops that forks gpg. Measured, not assumed —
/// killing `sh -c 'sleep 30'` and then reading to EOF takes thirty seconds, because `sleep`
/// inherited the descriptor and outlived its parent. So the process is killed *and* the readers
/// are abandoned where they stand, and the call returns on time whatever still holds the pipe.
///
/// The kill goes through a **pidfd**. It pins one process, so it cannot land on whatever inherited
/// a pid — and the resolver cage, whose `--die-with-parent` init is the process being signalled,
/// comes down whole with it, the same teardown a session stop relies on.
pub(crate) fn output_within(
    cmd: &mut Command,
    deadline: std::time::Duration,
    what: &str,
) -> io::Result<std::process::Output> {
    output_within_armed_by(cmd, deadline, what, crate::session::open_pidfd)
}

/// [`output_within`] with the arming passed in, so the one branch a machine will not produce on
/// demand — the kernel refusing a pidfd, out of descriptors — is reachable from a test. What that
/// branch has to get right is not the message but the process: it must not be left running.
fn output_within_armed_by(
    cmd: &mut Command,
    deadline: std::time::Duration,
    what: &str,
    arm: fn(u32) -> Result<libc::c_int, i32>,
) -> io::Result<std::process::Output> {
    use std::os::unix::process::ExitStatusExt;

    let started = std::time::Instant::now();
    let mut child = cmd
        // Set here rather than left to each caller, because `spawn` and `output` do not agree on
        // them: `output` captures both pipes and closes stdin, `spawn` inherits all three. A host
        // step of the secret chain reads no stdin — it must not block on a terminal, and a plugin
        // prompting there would be prompting *as* sbx — and its stdout is the value, which belongs
        // to sbx rather than to sbx's own output.
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    // Read before anything is signalled, while the child is certainly still there. It answers about
    // the group the child was *started* in, not one it may join later: a program that calls `setsid`
    // for itself does so after this line, so the group kill stays off for it. No caller here does
    // (measured: no `setsid`, `setpgid` or `--new-session` on any command reaching this function).
    //
    // A caller that
    // put its command in its own process group (`CommandExt::process_group(0)`) is asking for the
    // whole group to be ended, and this is what says so: the child leads a group only if it was
    // moved into one, since a child that inherits sbx's group is not its leader. Without the test,
    // the group kill below would be a kill on sbx's own group.
    let pid = child.id();
    // SAFETY: `getpgid` reads a property of a live process and writes nothing. The pid is the one
    // `spawn` just returned and is not reaped until `wait` below, so it names this child or
    // nothing; on a pid that no longer exists the call returns -1, which is not this pid, and the
    // group kill stays off.
    let leads_group = unsafe { libc::getpgid(pid as libc::pid_t) } == pid as libc::pid_t;
    let pidfd = match arm(child.id()) {
        Ok(fd) => fd,
        Err(errno) => {
            // Nothing would be bounding this process, so it does not get to run at all. Failing
            // here rather than falling back to an unbounded run keeps the promise this function
            // makes: a silent second path would be an untested degradation on the chain that
            // carries the plaintext.
            let _ = child.kill();
            let _ = child.wait();
            return Err(io::Error::other(format!(
                "the deadline could not be armed: {}",
                io::Error::from_raw_os_error(errno)
            )));
        }
    };
    let (tx, rx) = std::sync::mpsc::channel();
    if let Some(pipe) = child.stdout.take() {
        drain(pipe, true, tx.clone());
    }
    if let Some(pipe) = child.stderr.take() {
        drain(pipe, false, tx.clone());
    }
    // The last sender the caller holds, so a reader that died leaves the channel disconnected
    // rather than making the collection below wait out the deadline for a message never coming.
    drop(tx);

    // The pid is a group id and not a process here, and it cannot have been reused: the child is
    // not reaped until `wait` below, which every call comes before.
    let end_group = || {
        // SAFETY: a negative argument to `kill` names a process group. `leads_group`, which each
        // call is under, has established that the group is this child's own, so the signal reaches
        // what the child started and nothing sbx did not spawn.
        unsafe { libc::kill(-(pid as libc::pid_t), libc::SIGKILL) };
    };
    let exited = crate::session::wait_for_exit(pidfd, deadline);
    if !exited {
        let _ = crate::session::send_signal(pidfd, libc::SIGKILL);
        if leads_group {
            // The pidfd ends one process, and for some commands that is not the same as ending
            // what they started. Measured on `git clone`: SIGKILL on git leaves the
            // `git-remote-https` helper it forked running, still blocked on the connection that
            // caused the timeout, with nothing left to notice its parent is gone. A caller that
            // asked for its own group gets the group.
            end_group();
        }
    }
    crate::session::close_fd(pidfd);

    // Collect what the readers have, against what is left of the same deadline — the bound covers
    // reading the answer, not only producing it.
    let Collected {
        answer,
        stderr,
        read_both,
    } = collect(&rx, || deadline.saturating_sub(started.elapsed()));

    if exited && !read_both && leads_group {
        // The command is gone and something it started holds its output open: what its caller asked
        // to have ended with it.
        end_group();
    }
    // Immediate either way: the poll said the process is gone, or SIGKILL just made it so.
    let status = child.wait()?;

    // A process exiting on its own in the instant the poll timed out is not a timeout: SIGKILL is
    // the one exit no program produces for itself, so the signal is proof of what sbx did.
    if !exited && status.signal() == Some(libc::SIGKILL) {
        return Err(io::Error::new(
            io::ErrorKind::TimedOut,
            format!(
                "{what} did not answer within {} seconds and was killed",
                deadline.as_secs()
            ),
        ));
    }
    // The pipe that never closed: the answer was not read in time, whoever is still holding the
    // descriptor.
    if !read_both {
        return Err(io::Error::new(
            io::ErrorKind::TimedOut,
            format!(
                "{what} ended, but something it started kept its output open past {} seconds",
                deadline.as_secs()
            ),
        ));
    }
    let stdout = answer
        .map_err(|e| io::Error::new(e.kind(), format!("cannot read the answer of {what}: {e}")))?;
    // What the process said is the value, so an answer past the ceiling is refused rather than
    // truncated: half a secret is not a smaller secret. An over-long *stderr* is not a failure: it
    // is a diagnostic, not the answer, so it stops at the ceiling and the run carries on. Showing
    // it is each caller's to do, and [`one_line`] is the form a terminal can be given.
    if stdout.len() > MAX_RESOLUTION_BYTES {
        return Err(io::Error::other(format!(
            "{what} answered with more than {MAX_RESOLUTION_BYTES} bytes"
        )));
    }
    Ok(std::process::Output {
        status,
        stdout,
        stderr,
    })
}

/// Run `plugin` to resolve `reff`, returning its raw stdout on success (the caller classifies
/// empty-as-absent). The run is bounded — see [`deadline_for`]. Fails closed: a non-zero exit, a
/// runner that cannot spawn, or non-UTF-8 output is a hard error naming the resolver — never the
/// secret, and never the resolver's stdout.
pub(crate) fn run(
    bwrap: &Path,
    plugin: &ResolverPlugin,
    reff: &str,
    brokers: &[super::broker::Reachable],
) -> io::Result<String> {
    run_within(
        bwrap,
        plugin,
        reff,
        brokers,
        deadline_for(brokers),
        &plugin_cage_limits(),
    )
}

/// [`run`], with the deadline and the ceilings passed in so a test can prove the bound without
/// waiting out a real one, and stand a cage up against ceilings of its own choosing.
fn run_within(
    bwrap: &Path,
    plugin: &ResolverPlugin,
    reff: &str,
    brokers: &[super::broker::Reachable],
    deadline: std::time::Duration,
    limits: &super::cgroup::Limits,
) -> io::Result<String> {
    let plan = CagePlan {
        kind: crate::plugins::PluginKind::Resolver,
        dir: &plugin.dir,
        exec: &plugin.exec,
        grant: &plugin.sandbox,
        host: &plugin.host,
        called: &plugin.scheme,
        configured_as: &plugin.name,
        args: vec![OsString::from(reff)],
        brokers,
    };
    // The command holds the descriptors open until it is dropped, and hands them to its exec.
    let mut cmd = plugin_cage_command(bwrap, &plan, limits)?.into_command();
    let out = match output_within(
        &mut cmd,
        deadline,
        &format!("the `{}` resolver plugin", plugin.scheme),
    ) {
        Ok(out) => out,
        // The timeout already names the plugin and what happened to it; a spawn failure does not.
        Err(e) if e.kind() == io::ErrorKind::TimedOut => return Err(e),
        Err(e) => {
            return Err(io::Error::other(format!(
                "could not run the `{}` resolver plugin: {e}",
                plugin.scheme
            )));
        }
    };

    if !out.status.success() {
        // Fold in the plugin's stderr (its diagnostics) but never its stdout (the plaintext).
        let detail = one_line_detail(&out.stderr);
        return Err(io::Error::other(format!(
            "the `{}` resolver plugin failed{}",
            plugin.scheme,
            if detail.is_empty() {
                String::new()
            } else {
                format!(": {detail}")
            }
        )));
    }

    let value = String::from_utf8(out.stdout).map_err(|_| {
        io::Error::other(format!(
            "the `{}` resolver plugin produced output that is not valid UTF-8",
            plugin.scheme
        ))
    })?;

    // This run resolved nothing, so the caller is about to fall through in silence. Relay the
    // plugin's own account of why: a misspelled locator and a source that genuinely does not hold
    // the secret are otherwise indistinguishable, and only the plugin can tell them apart.
    if let Some(detail) = absent_detail(&value, &out.stderr) {
        crate::diag::warn(&format!(
            "the `{}` resolver plugin resolved nothing: {detail}",
            plugin.scheme
        ));
    }
    Ok(value)
}

/// The longest plugin diagnostic sbx repeats. A plugin's diagnostic is text of its own choosing, so
/// bound how much of it can reach a terminal or a log line.
const DETAIL_MAX: usize = 200;

/// Reduce a plugin's diagnostic to one safe display line, [`one_line`] cut to [`DETAIL_MAX`]
/// characters: a resolver's stderr, and a signer's reason for declining at its handshake, which
/// reach the launching terminal the same way.
pub(super) fn one_line_detail(raw: &[u8]) -> String {
    let mut out = one_line(raw);
    if out.chars().count() > DETAIL_MAX {
        out = out.chars().take(DETAIL_MAX - 1).collect::<String>() + "…";
    }
    out
}

/// A program's stderr as one line a terminal shows as written, whole: [`crate::diag::one_line`].
///
/// Never rejects: a diagnostic is a label, so a sloppy one is cleaned rather than dropped, and
/// non-UTF-8 bytes are replaced, not refused, since a program that garbles its own message must
/// still be able to name the problem. Nothing is cut here; how much of the line to keep is the
/// caller's to decide.
pub(crate) fn one_line(raw: &[u8]) -> String {
    crate::diag::one_line(&String::from_utf8_lossy(raw))
}

/// The diagnostic to relay for a **successful** run, or `None` for silence. Pure, so the rule that
/// decides whether a plugin gets a voice is testable without launching bubblewrap.
///
/// A run that produced a value has nothing to explain and is kept silent — its stderr is dropped
/// rather than repeated, because a careless plugin that logged the secret there would otherwise put
/// the plaintext in front of the user. Only a run that produced **nothing** speaks, and "nothing"
/// is decided by the very rule the caller classifies values with
/// ([`super::egress::strip_trailing_line_ending`]), so the warning cannot disagree with the
/// fall-through it explains.
fn absent_detail(stdout: &str, stderr: &[u8]) -> Option<String> {
    if !super::egress::strip_trailing_line_ending(stdout).is_empty() {
        return None;
    }
    let detail = one_line_detail(stderr);
    (!detail.is_empty()).then_some(detail)
}

/// Read each declared `allow_env` variable from sbx's environment, keeping only the ones that
/// are set: an unset variable is simply not passed (the resolver sees a cleared environment plus
/// exactly these). A non-Unicode value cannot become a `--setenv` value, so it is skipped with a
/// warning rather than silently dropped.
fn resolve_allow_env(keys: &[String]) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for key in keys {
        match std::env::var(key) {
            Ok(v) => out.push((key.clone(), v)),
            Err(std::env::VarError::NotPresent) => {}
            Err(std::env::VarError::NotUnicode(_)) => {
                warn_once(&format!(
                    "not passing ${key} to a resolver plugin — its value is not valid Unicode"
                ));
            }
        }
    }
    out
}

/// Match a plugin's declared `brokers` against the ones standing for this launch.
///
/// The grant is answered only where a global `[broker.<name>]` bound that name and the broker came
/// up: a name nothing bound yields no socket, never the raw resource the broker fences. Said once
/// per pairing rather than once per resolution — a launch with five `pass://` secrets runs this
/// plugin five times, and five identical lines read as five faults.
fn resolve_brokers<'a>(plugin: &CagePlan<'a>) -> Vec<&'a super::broker::Reachable> {
    let mut out = Vec::with_capacity(plugin.grant.brokers.len());
    for name in &plugin.grant.brokers {
        match plugin.brokers.iter().find(|b| &b.name == name) {
            Some(reachable) => out.push(reachable),
            None => warn_once(&format!(
                "the `{}` plugin needs the `{name}` broker, which this launch has not stood up — \
                 bind it with `{} socket` in the global config, or the plugin runs without it",
                plugin.called,
                crate::config::table_header("broker", name)
            )),
        }
    }
    out
}

/// Emit a warning the first time this process is asked to: what is wrong with a plugin's grant or
/// its programs is asked again for each secret, and again for a refresh in the middle of a session,
/// and an engine is resolved many times over. The state is the message itself, so two callers that
/// would say the same thing say it once and two that differ both speak.
pub(crate) fn warn_once(message: &str) {
    use std::collections::BTreeSet;
    use std::sync::{Mutex, OnceLock};
    static SAID: OnceLock<Mutex<BTreeSet<String>>> = OnceLock::new();
    let said = SAID.get_or_init(|| Mutex::new(BTreeSet::new()));
    // A poisoned lock is not a reason to lose a warning: the set is a record kept for a reader, and
    // its only mutation is the single `insert` below, so an unwind cannot leave it half-written.
    // That is the "recovers" half of `sandbox::locks`'s rule, which is where the choice is made
    // rather than re-argued here.
    let mut said = crate::sandbox::locks::locked(said);
    if said.insert(message.to_string()) {
        crate::diag::warn(message);
    }
}

/// Fold what the host's `[plugin.<name>]` table answers into the variables the plugin will see,
/// and into the paths the cage will bind.
///
/// Applied **last** so it wins over the same name in sbx's environment: a config that names a value
/// is more deliberate than whatever the invoking shell happened to export. Each name was already
/// checked against the manifest by the config layer, so nothing here can introduce a variable the
/// plugin does not read.
///
/// A path-valued name is bound as well as passed, or neither. A relative value cannot mean what it
/// says in a cage sharing no working directory, so it is refused — and the **variable goes with
/// it**, which is the half this path was missing. [`resolve_env_paths`] already drops both when the
/// value comes from sbx's environment; the same value named in a config was warned about, not
/// bound, and passed anyway, handing the plugin a path that is not there instead of leaving it to
/// read its own default. A refused value does not fall back to the ambient one either: the config
/// named it, so the ambient answer is not what the operator asked for.
fn apply_host_env(
    host_env: &[(String, String)],
    allow_env_paths: &[String],
    called: &str,
    allow_env: &mut Vec<(String, String)>,
    env_paths: &mut Vec<(String, String)>,
) {
    for (key, value) in host_env {
        let path_valued = allow_env_paths.iter().any(|k| k == key);
        allow_env.retain(|(k, _)| k != key);
        if path_valued {
            env_paths.retain(|(k, _)| k != key);
            if let Some(why) = unbindable(value) {
                // The value is the config's to spell, line feed included, and a warning keeps line
                // breaks: it is written the way `diag::visible` writes it, on the warning's line.
                warn_once(&format!(
                    "not passing ${key} to the `{called}` plugin — the value `{}` configured for it \
                     {why}, so there is nothing in the cage for it to name",
                    crate::diag::visible(value)
                ));
                continue;
            }
            env_paths.push((key.clone(), value.clone()));
        }
        allow_env.push((key.clone(), value.clone()));
    }
}

/// Read each declared `allow_env_paths` variable from sbx's environment, keeping the ones that
/// are set to a usable path. The caller both passes these through as environment *and* binds
/// their values, so this is the single place the two can agree.
///
/// A **relative** value is dropped with a warning rather than bound. It is the user's own value,
/// not a plugin's, so it is a mistake to report rather than a grant to refuse a launch over — but
/// it cannot be bound: `--ro-bind-try foo foo` names a path relative to a working directory the
/// cage does not share, so it would silently mean something other than what the user wrote. This
/// mirrors the posture `$SBX_DATA_DIR` takes on a relative override.
///
/// A value that climbs with `..` is dropped the same way: the control-plane check cannot judge it
/// (see [`crate::plugins::climbs`]).
///
/// A value naming a path that does not exist is kept for the environment and simply binds
/// nothing (the mount is a `try`): the tool then reports what it could not find, which is a
/// better diagnostic than a bind failure the user cannot place.
fn resolve_env_paths(keys: &[String]) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for (key, value) in resolve_allow_env(keys) {
        if let Some(why) = unbindable(&value) {
            warn_once(&format!(
                "not binding ${key} for a resolver plugin — its value `{}` {why}",
                crate::diag::visible(&value)
            ));
            continue;
        }
        out.push((key, value));
    }
    out
}

/// Why a path-valued variable's value cannot be bound, or `None` when it can: one answer for a
/// value read from sbx's environment and one configured in a `[plugin.<name>]` table, so the two
/// doors into the mount list drop the same values, and `sbx plugins info` says what they do.
pub(crate) fn unbindable(value: &str) -> Option<&'static str> {
    let path = Path::new(value);
    if !path.is_absolute() {
        Some("is not an absolute path")
    } else if crate::plugins::climbs(path) {
        Some("climbs with `..`")
    } else {
        None
    }
}

/// Where a host keeps the certificates a TLS client trusts, `/etc/ssl` and what the files there
/// link to: Fedora and its kin keep them under `/etc/pki`, which their own tools read directly, Arch
/// under `/etc/ca-certificates`, openSUSE under `/var/lib`. Each holds public certificates, and
/// nothing the host keeps to itself but in [`HOST_PRIVATE_KEYS`].
const HOST_CERTIFICATES: &[&str] = &[
    "/etc/ssl",
    "/etc/pki/tls/certs",
    "/etc/pki/ca-trust/extracted",
    "/etc/ca-certificates/extracted",
    "/var/lib/ca-certificates",
];

/// The directory of [`HOST_CERTIFICATES`] where Debian and its kin put the keys of the host's
/// servers. A user the host lets read it lets a plugin read it too, which runs as that user, so an
/// empty directory is laid over it. What the grant names goes over that: a path in it, or it whole
/// with a directory above it.
const HOST_PRIVATE_KEYS: &str = "/etc/ssl/private";

/// Whether `path` is a directory of its own, which is where an empty one can be laid over a
/// read-only bind: bubblewrap can make none there, and one that is a link is left as it is.
fn is_own_directory(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_ok_and(|held| held.is_dir())
}

/// Locate every program the manifest declares, on **sbx's own `PATH`** — the one the user's
/// shell hands us, so a tool found by the user is found by the resolver, whatever installed it.
/// Returns each name with the path to bind, or fails closed naming what is missing.
///
/// The resolved binary enters the trusted computing base: it is `execve`d inside the resolver's
/// cage, on the plaintext path. So each candidate is held to the verdict sbx applies to an engine
/// it picks off `PATH` ([`crate::store::host_exec_verdict`]): a regular file, owned by us or by
/// root, not world-writable. Every match is scanned rather than just the first, so a
/// world-writable early entry does not shadow a legitimate binary further down `PATH` — it is
/// skipped, with a warning, exactly as the engine lookup does.
///
/// The path is canonicalized because binding the *symlink* would bind a dangling name: a nix
/// profile's `bin/x` points into `/nix/store`, which the cage does not have.
///
/// Where `PATH` has no answer, a program the host configured under `[plugin.<name>] programs` and
/// `sbx plugins install` already built is used instead. Only the out-link is read here — a launch
/// never builds — so the fallback costs one `readlink` and never stalls a secret on a nix build.
fn resolve_programs(plugin: &CagePlan<'_>) -> io::Result<Vec<Program>> {
    let mut out = Vec::with_capacity(plugin.grant.programs.len());
    for name in &plugin.grant.programs {
        if let Some(found) = find_program(Some(plugin.dir), name) {
            out.push(found);
            continue;
        }
        // Both answers are exhausted, so this is the terminal state: name the two remedies, since
        // which one applies is the user's to know. The configured-but-unbuilt case reads as the
        // second one, and no launch runs the build that answers it, so the command that does is
        // named.
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!(
                "the `{}` plugin needs the program `{name}`, which is not on sbx's PATH and has \
                 not been provisioned — install it (or add its directory to PATH), or name it in \
                 `{} programs` as `{} = \"nix:<attribute>\"` and build it {}",
                plugin.called,
                crate::config::table_header("plugin", plugin.configured_as),
                crate::config::shown_key(name),
                crate::plugins::rebuild_remedy(plugin.dir),
            ),
        ));
    }
    Ok(out)
}

/// Where the program `name` of a plugin is found: on `PATH`, or else among the ones built for the
/// plugin installed at `built`, when there is one. `None` when neither has it.
fn find_program(built: Option<&Path>, name: &str) -> Option<Program> {
    if let Some(path) = locate_program(name) {
        return Some(Program {
            name: name.to_string(),
            path,
            origin: Origin::Host,
        });
    }
    // The installed directory's name is the key provisioned out-links are filed under, not the
    // manifest's `name`. It is `None` when it is not UTF-8, which no `sbx plugins install`
    // produces: such a plugin has no provisioned programs to find.
    let dir_name = built?.file_name().and_then(|n| n.to_str())?;
    let layout = crate::store::Layout::from_env()?;
    crate::plugins::programs::provisioned(&layout, dir_name, name).map(|path| Program {
        name: name.to_string(),
        path,
        origin: Origin::Provisioned,
    })
}

/// A declared program, resolved, with **how** it was found.
///
/// The distinction is load-bearing rather than descriptive: a host tool's path is also what its own
/// interpreter line and library references name, whereas a provisioned one's content lives at a
/// physical path under sbx's store while every reference inside it names the *logical* path. Both
/// live under `/nix/store` often enough that inspecting the path cannot tell them apart, so the
/// origin is recorded when the program is found and never re-derived.
struct Program {
    name: String,
    /// The host path for [`Origin::Host`]; the **logical** store path for [`Origin::Provisioned`].
    path: PathBuf,
    origin: Origin,
}

/// How a declared program was found. See [`Program`].
#[derive(PartialEq, Eq, Clone, Copy)]
enum Origin {
    /// On sbx's own `PATH`.
    Host,
    /// Built into sbx's store for this plugin by `sbx plugins install`.
    Provisioned,
}

impl Program {
    /// The host path a launch binds this program **from**.
    ///
    /// Equal to [`Self::path`] for a host tool. For a provisioned one it is not: `path` is the
    /// logical store path, which nothing outside a cage can open, so the source has to be the
    /// physical location of the same content under sbx's store root.
    fn bind_src(&self) -> io::Result<PathBuf> {
        match self.origin {
            Origin::Host => Ok(self.path.clone()),
            Origin::Provisioned => crate::store::Layout::from_env()
                .map(|l| crate::store::physical_path(&l, &self.path))
                .ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::NotFound,
                        "cannot locate sbx's data directory to bind a provisioned program",
                    )
                }),
        }
    }
}

/// How many store paths a launch would bind for these declared programs of a plugin, found as
/// [`find_program`] finds them with `built`, or `None` when none of them lives in the nix store and
/// no closure is involved.
///
/// For `sbx plugins info`. A closure is the one part of a grant a reader cannot infer from the
/// manifest, which names no store path at all, so leaving it off the inspection view would hide
/// the largest thing a launch binds. Resolved exactly as a launch resolves it. An error is
/// reported as no closure rather than failing the inspection: `info` describes a grant, and a
/// launch is where an unreadable closure has to be fatal.
pub(crate) fn nix_closure_paths(built: Option<&Path>, programs: &[String]) -> Option<usize> {
    let resolved: Vec<Program> = programs
        .iter()
        .filter_map(|name| find_program(built, name))
        .collect();
    if !resolved.iter().any(|p| p.path.starts_with(NIX_STORE)) {
        return None;
    }
    nix_closures(&resolved).ok().map(|c| c.len())
}

/// The store paths every nix-resolved program among `programs` needs, deduplicated, each as the
/// `(source, destination)` pair a launch binds it with.
///
/// The pair is what makes a provisioned program work at all. A host tool's closure entries are
/// bound at their own location, source and destination alike. A provisioned one's are not: the
/// content sits under sbx's own store root while the program's interpreter line and library
/// references name the *logical* `/nix/store/…` path, so each entry must be bound with the physical
/// path as source and the logical one as destination. Bound at the physical path instead, a wrapper
/// script fails at `execve` with nothing pointing at why.
///
/// Only programs that actually resolved under `/nix/store` are queried, so a host with no nix
/// package pays nothing — no subprocess, no requirement that `nix-store` exist. Deduplicated
/// because two programs from one profile share most of their closure, and each entry becomes a
/// bind argument.
fn nix_closures(programs: &[Program]) -> io::Result<Vec<(PathBuf, PathBuf)>> {
    let mut seen = std::collections::BTreeMap::new();
    for program in programs {
        if !program.path.starts_with(NIX_STORE) {
            continue;
        }
        // A provisioned path is only known to sbx's own store database, so the query has to name
        // that store; the host's database does not hold it and reports it invalid.
        let layout = match program.origin {
            Origin::Host => None,
            Origin::Provisioned => Some(crate::store::Layout::from_env().ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::NotFound,
                    "cannot locate sbx's data directory to read a provisioned program's store paths",
                )
            })?),
        };
        for logical in nix_closure_once(&program.path, layout.as_ref())? {
            let src = match &layout {
                None => logical.clone(),
                Some(l) => crate::store::physical_path(l, &logical),
            };
            seen.insert(logical, src);
        }
    }
    Ok(seen.into_iter().map(|(dest, src)| (src, dest)).collect())
}

/// The nix store prefix. A program resolving under it is not a self-contained file: its
/// interpreter line, its libraries and the helpers it shells out to are all other store paths.
const NIX_STORE: &str = "/nix/store/";

/// What [`nix_closure_once`] keys an answer by: the store the query names (`None` for the host's
/// own database), and the program's path in it.
type ClosureKey = (Option<PathBuf>, PathBuf);

/// The answers [`nix_closure_once`] has already paid for, for the life of the process.
type ClosureMemo = std::sync::Mutex<std::collections::BTreeMap<ClosureKey, Vec<PathBuf>>>;

/// [`nix_closure`], answered once per process for a given program and store.
///
/// Every secret resolves in its own cage, and each cage composes its own grant, so a task naming
/// several secrets of one scheme reaches this path once per secret asking the identical question.
/// Measured on one host, `nix-store --query --requisites` on a nix `pass` costs 55 ms and returns
/// 157 paths, against 5 ms for the whole bubblewrap cage around it: the query, not the sandbox, is
/// what a second secret of the same scheme was paying for.
///
/// What is kept is a list of store paths, and the distinction matters here in particular. The task
/// plane holds no credential beyond one command on purpose, and that rule is not weakened by this:
/// a closure is public, it is derived from content-addressed paths, and it never carries what a
/// resolver answered. Nor can an entry go stale — a store path's requisites are a function of its
/// content, so a rebuilt or re-provisioned program is a *different* path and misses. A collected
/// store cannot strand an entry either: a valid store path keeps its requisites valid, and a
/// program collected outright stops resolving at all — [`locate_program`] stats through the profile
/// symlink and drops a candidate it cannot follow, so the cage fails before any closure is asked
/// for. That an entry cannot go stale is what makes this safe to keep, because the closure is
/// bound with [`Mount::RoBindTry`]: a path that were missing would be skipped in silence, and the
/// program would die at `execve` with the bare exit 127 this file exists to avoid.
///
/// Keyed by the store as well as the program, because the same logical path means different content
/// in sbx's store and the host's, and the two are queried with different arguments.
///
/// The lock is released before the query runs. Two threads racing on one cold key both query and
/// both write the same answer, which costs a duplicate subprocess in a case that does not arise
/// today; holding the lock across a 55 ms subprocess to prevent it would block every other program's
/// lookup on it.
fn nix_closure_once(
    program: &Path,
    layout: Option<&crate::store::Layout>,
) -> io::Result<Vec<PathBuf>> {
    use std::collections::BTreeMap;
    use std::sync::{Mutex, OnceLock};
    static ANSWERED: OnceLock<ClosureMemo> = OnceLock::new();
    let answered = ANSWERED.get_or_init(|| Mutex::new(BTreeMap::new()));
    let key = (layout.map(|l| l.store_dir()), program.to_path_buf());
    // A poisoned lock is not a reason to re-run the query: the map is a memo whose only mutation is
    // the insert below, so an unwind cannot leave it half-written. That is the "recovers" half of
    // `sandbox::locks`'s rule, decided there rather than re-argued here.
    if let Some(hit) = crate::sandbox::locks::locked(answered).get(&key) {
        return Ok(hit.clone());
    }
    let closure = nix_closure(crate::store::resolve_nix_store(None), program, layout)?;
    crate::sandbox::locks::locked(answered).insert(key, closure.clone());
    Ok(closure)
}

/// Every store path a nix-installed program needs, itself included, or an error naming why the
/// question could not be answered.
///
/// A `pass` from nix is a wrapper script whose shebang is a store path and whose helpers are
/// more of them; a `keepassxc-cli` from nix links against a Qt closure. Binding the resolved
/// file alone leaves both unable to start, which is why manifests used to grant the **whole**
/// store to run one program. `nix-store -qR` names exactly the paths that program needs, so the
/// grant becomes the closure rather than the store.
///
/// Fails rather than falling back to binding nothing. A silent fallback would reproduce the trap
/// this repository already paid for once: a binary that is present and executable and still dies
/// at `execve`, surfacing as a bare exit 127 with nothing pointing at the cause.
///
/// `nix_store` is the binary the query runs, `None` where none resolved. The caller resolves it,
/// so a test can hand in one of its own.
fn nix_closure(
    nix_store: Option<PathBuf>,
    program: &Path,
    layout: Option<&crate::store::Layout>,
) -> io::Result<Vec<PathBuf>> {
    // A file in a store path is named by whatever built it: a line break in it is written out.
    let shown = crate::diag::visible_path(program);
    let nix_store = nix_store.ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::NotFound,
            format!(
                "`{}` is a nix store path, so the paths it needs must be read with `nix-store`, \
                 which is not on sbx's PATH — install nix, or use a build of that program which \
                 does not come from the store",
                shown
            ),
        )
    })?;
    let mut cmd = Command::new(&nix_store);
    // A path sbx provisioned lives in sbx's own store, which is a different database: without this
    // the query reports the path invalid, since the host's nix knows nothing of it.
    if let Some(layout) = layout {
        cmd.arg("--store").arg(layout.store_dir());
    }
    // The one subprocess in this file that does **not** go through `output_within`, and the
    // exemption is deliberate rather than an oversight of the same rule. What that helper bounds is
    // an untrusted writer: a plugin chooses what to say and how long to take. This is nix's own
    // binary, run on sbx's side of every boundary, and what it says is a list of store paths whose
    // size follows the closure being queried. Bounding it by size would refuse a large closure,
    // and bounding it by time would make a cold query look like a hostile one.
    let out = cmd
        .arg("--query")
        .arg("--requisites")
        .arg(program)
        .stdin(Stdio::null())
        .output()
        .map_err(|e| {
            // `SBX_NIX_BIN` or a `PATH` entry, the environment's: a line break is written out.
            io::Error::other(format!(
                "could not run {}: {e}",
                crate::diag::visible_path(&nix_store)
            ))
        })?;
    if !out.status.success() {
        return Err(io::Error::other(format!(
            "could not read the store paths `{shown}` needs: {}",
            one_line_detail(&out.stderr)
        )));
    }
    let text = String::from_utf8(out.stdout)
        .map_err(|_| io::Error::other("`nix-store --query --requisites` produced non-UTF-8"))?;
    store_requisites(&text)
}

/// The store paths `nix-store --query --requisites` printed, one per line.
///
/// Each line becomes a bind, so each has to be what a requisite is: one entry directly under
/// `/nix/store`. Anything else is refused rather than bound — trusting the binary is not a reason
/// to bind whatever its output happens to say.
fn store_requisites(text: &str) -> io::Result<Vec<PathBuf>> {
    text.lines()
        .map(|line| match line.strip_prefix(NIX_STORE) {
            Some(entry) if is_store_entry(entry) => Ok(PathBuf::from(line)),
            _ => Err(io::Error::other(format!(
                "`nix-store --query --requisites` named `{line}`, which is not a store path"
            ))),
        })
        .collect()
}

/// Whether `entry` names one item directly under the store: a single component that is neither
/// empty nor `.`/`..`.
fn is_store_entry(entry: &str) -> bool {
    !entry.is_empty() && !entry.contains('/') && entry != "." && entry != ".."
}

/// Whether the cage will hold what a binary at this path needs to *load*, not merely the file.
///
/// The runner binds the host userland read-only and computes a closure for anything in the nix
/// store, so a binary from either place brings its shared libraries with it. A binary from
/// anywhere else — a Homebrew cellar, an `/opt` tree, a language package manager — is bound as one
/// file whose libraries stay outside, and the cage answers `cannot execute: required file not
/// found`: an error from the dynamic loader that names neither the missing library nor the reason.
///
/// Measured on this machine: Homebrew's `curl` needs 24 libraries under `/home/linuxbrew`, while
/// `/usr/bin/curl` needs none outside the userland the cage already has.
fn cage_can_load(path: &Path) -> bool {
    ["/usr/", "/bin/", "/sbin/", NIX_STORE]
        .iter()
        .any(|prefix| path.starts_with(prefix))
}

/// The path a declared program resolves to, or `None` when nothing usable is on `PATH`. Shared
/// with `sbx plugins info`, so what a user is shown is what a launch would bind — a second
/// lookup would be a second chance to disagree.
pub(crate) fn locate_program(name: &str) -> Option<PathBuf> {
    use std::os::unix::fs::MetadataExt;
    // SAFETY: `geteuid` reads this process's own effective uid through no pointer; it is the
    // identity every candidate found on `PATH` is weighed against below.
    let euid = unsafe { libc::geteuid() };
    let mut usable = Vec::new();
    for cand in crate::pathfind::find_all_on_path(name) {
        // Canonicalized first: binding the *symlink* would bind a dangling name, since a nix
        // profile's `bin/x` points into `/nix/store`, which the cage does not have. A candidate
        // that does not canonicalize is skipped rather than bound as the link, and the verdict is
        // taken on the path that will be bound rather than on the name it was reached by.
        let Ok(cand) = std::fs::canonicalize(&cand) else {
            continue;
        };
        let Ok(meta) = std::fs::metadata(&cand) else {
            continue;
        };
        match crate::store::host_exec_verdict(meta.uid(), meta.mode(), euid) {
            Ok(()) => usable.push(cand),
            Err(why) => warn_once(&passed_over(&cand, name, &why)),
        }
    }

    // Prefer a candidate the cage can actually load over an earlier one it cannot. `PATH` order
    // expresses which build the *host* prefers, and that is a different question: a package manager
    // placed ahead of the system usually wins on your shell and loses in here, for reasons no
    // manifest can express and no error message explains.
    if let Some(loadable) = usable.iter().find(|p| cage_can_load(p)) {
        if usable.first() != Some(loadable) {
            warn_once(&preferred_over(name, loadable, &usable[0]));
        }
        return Some(loadable.clone());
    }
    // Nothing the cage is known to hold. Take the first anyway — a statically linked binary or a
    // self-contained bundle runs fine, and refusing here would break a working setup on a guess —
    // but say what will break if it does not, since the loader's own message will not.
    let first = usable.into_iter().next()?;
    warn_once(&outside_userland(name, &first));
    Some(first)
}

/// The warning for a `PATH` candidate [`locate_program`] passes over, and why. The path is a
/// `PATH` entry's, the environment's, so a line break in it is written out; so are the paths the
/// two warnings below name.
fn passed_over(cand: &Path, name: &str, why: &str) -> String {
    format!(
        "ignoring {} for the program `{name}` ({why})",
        crate::diag::visible_path(cand)
    )
}

/// The warning for a candidate [`locate_program`] takes over an earlier one whose libraries the
/// cage does not hold.
fn preferred_over(name: &str, loadable: &Path, passed: &Path) -> String {
    format!(
        "using {} for the program `{name}` rather than {}, whose libraries live outside the \
         resolver sandbox",
        crate::diag::visible_path(loadable),
        crate::diag::visible_path(passed)
    )
}

/// The warning for a program [`locate_program`] takes from outside the userland the cage binds.
fn outside_userland(name: &str, first: &Path) -> String {
    format!(
        "the program `{name}` resolves to {}, outside the host userland the resolver sandbox \
         binds — if it fails with `cannot execute: required file not found`, its shared libraries \
         are the reason, and a system build of `{name}` would resolve it",
        crate::diag::visible_path(first)
    )
}

/// Build the cage for one resolver run. Pure: a plugin grant, the already-resolved `allow_env`
/// values, the already-located `programs` and whether the host has [`HOST_PRIVATE_KEYS`] to cover
/// (`private_keys`) in, a [`SandboxSpec`] out, so the bind/env/network shape is testable without
/// launching bubblewrap.
fn cage_spec(
    plugin: &CagePlan<'_>,
    allow_env: &[(String, String)],
    env_paths: &[(String, String)],
    programs: &[(String, PathBuf)],
    closure: &[(PathBuf, PathBuf)],
    brokers: &[&super::broker::Reachable],
    private_keys: bool,
) -> Result<SandboxSpec, SpecError> {
    let ro = |p: &str| Mount::RoBind {
        src: PathBuf::from(p),
        dest: PathBuf::from(p),
    };
    let ro_try = |p: &str| Mount::RoBindTry {
        src: PathBuf::from(p),
        dest: PathBuf::from(p),
    };
    let symlink = |target: &str, dest: &str| Mount::Symlink {
        target: PathBuf::from(target),
        dest: PathBuf::from(dest),
    };

    let mut mounts = vec![
        // The host userland, read-only — every resolver runs host tools (gpg, vault, curl).
        ro("/usr"),
        symlink("usr/lib", "/lib"),
        symlink("usr/lib64", "/lib64"),
        symlink("usr/bin", "/bin"),
        // The dynamic loader cache, where the host has one.
        ro_try("/etc/ld.so.cache"),
    ];

    // The structural pseudo-filesystems first, so the plugin and the grant's own binds layer ON TOP
    // of them. In particular the `/tmp` tmpfs must precede both: `CAGE_HOME` is `/tmp`, and bwrap
    // applies mounts in argv order, so a tmpfs mounted AFTER a path under `/tmp` would shadow it (a
    // manifest granting e.g. an agent socket under `/tmp/...` would silently vanish, and so would
    // the plugin where the data directory is there).
    mounts.push(Mount::Proc {
        dest: PathBuf::from("/proc"),
    });
    mounts.push(Mount::Dev {
        dest: PathBuf::from("/dev"),
    });
    mounts.push(Mount::Tmpfs {
        dest: PathBuf::from(CAGE_HOME),
    });

    // The plugin itself, read-only at its real path so `exec` resolves and any sibling helper it
    // ships is reachable; a same-uid write cannot tamper with it through a read-only bind.
    mounts.push(Mount::RoBind {
        src: plugin.dir.to_path_buf(),
        dest: plugin.dir.to_path_buf(),
    });

    // A network grant shares the host network and binds the DNS + TLS files a resolver needs to
    // reach a remote secret store; without it the cage gets an empty network namespace (no egress
    // at all — fail-closed). The files are `try`, so a host missing one does not fail the launch.
    // Before the paths the grant names, so that one it names among the host's private keys is there.
    let net = if plugin.grant.network {
        for f in ["/etc/resolv.conf", "/etc/nsswitch.conf", "/etc/hosts"]
            .iter()
            .chain(HOST_CERTIFICATES)
        {
            mounts.push(ro_try(f));
        }
        if private_keys {
            mounts.push(Mount::Tmpfs {
                dest: PathBuf::from(HOST_PRIVATE_KEYS),
            });
        }
        NetPolicy::Shared
    } else {
        NetPolicy::Isolated
    };

    // The grant's extra read-only paths, layered over the structural mounts above. Each becomes a
    // separate `--ro-bind-try <src> <dest>` argv pair (see [`to_argv`](super::argv::to_argv)) — never interpolated into a
    // shell string — so a residual `$` a manifest's small path expansion left behind is an inert
    // literal here, not an injection. `try` keeps a manifest portable: a path that names a runtime
    // artifact (e.g. the gpg-agent socket directory under `$XDG_RUNTIME_DIR`) is skipped where it is
    // absent, and the resolver fails closed inside if it genuinely needs what is missing.
    for p in &plugin.grant.allow_paths {
        mounts.push(Mount::RoBindTry {
            src: p.clone(),
            dest: p.clone(),
        });
    }

    // The paths named by `allow_env_paths`, bound at their own location so the variable the tool
    // reads and the path it finds are the same string. `try`, like the grant paths above: a
    // variable pointing at something that is not there yet is the user's problem to see reported
    // by the tool, not a launch sbx refuses to start.
    for (_, value) in env_paths {
        mounts.push(Mount::RoBindTry {
            src: PathBuf::from(value),
            dest: PathBuf::from(value),
        });
    }

    // The declared programs, each bound read-only under one directory that the cage's `PATH`
    // starts with, so the plugin calls the tool by name and never has to guess where a package
    // manager put it. `RoBind` rather than `RoBindTry`: the path was just resolved, so a failure
    // to bind it is a real fault and not a portability allowance. Same layering rule as the
    // grant paths above — after the structural pseudo-filesystems, never before.
    for (name, host) in programs {
        mounts.push(Mount::RoBind {
            src: host.clone(),
            dest: PathBuf::from(CAGE_PROGRAMS).join(name),
        });
    }

    // The store paths a nix-installed program needs, each at the location its own interpreter line
    // and library references name, which is the only place they can be found. This is what a
    // manifest used to buy by granting the entire store: the closure is what the program actually
    // reads, and nothing else in the store comes with it. Source and destination differ for a
    // program sbx provisioned, whose content lives under sbx's own store root while every reference
    // inside it names `/nix/store` — see [`nix_closures`].
    for (src, dest) in closure {
        mounts.push(Mount::RoBindTry {
            src: src.clone(),
            dest: dest.clone(),
        });
    }

    // The brokers this grant named, each bound where its protocol's clients look for it. **After**
    // the grant paths above, and that order is the point: a manifest that also binds the raw
    // resource — the case this grant exists to replace — must not end up shadowing the fence with
    // it. Read-only, like every other socket the cage connects to.
    for reachable in brokers {
        mounts.push(Mount::RoBind {
            src: reachable.src.clone(),
            dest: reachable.dest.clone(),
        });
    }

    // The private state directory, writable, for a plugin that declared it. Bound rather than
    // created inside the cage so it outlives the run: what a rotating credential's resolver writes
    // here is the only copy of the token that buys the next one.
    if plugin.grant.state
        && let Some(src) = state_dir_of(plugin.dir)
    {
        mounts.push(Mount::Bind {
            src,
            dest: PathBuf::from(CAGE_STATE),
        });
    }

    // The masks, laid over everything the grant bound. After the binds, never before: a tmpfs put
    // down first would simply be covered by the bind that follows it. `Tmpfs` rather than an
    // unbind because bwrap has no unbind — an empty filesystem is how a path is made to hold
    // nothing, and it is what makes a wide grant survivable (`~/.gnupg` whole, minus its private
    // keys).
    for p in &plugin.grant.mask_paths {
        mounts.push(Mount::Tmpfs { dest: p.clone() });
    }

    // The grant's pass-throughs first, then sbx's structural HOME/PATH last so the cage's own
    // identity always wins over a manifest that happens to name them (self-harm at worst).
    let mut env: Vec<(String, String)> = allow_env.to_vec();
    // Each broker's own variables, for a client that is told where its socket is rather than
    // computing it. After the pass-throughs, so a stale value inherited from sbx's environment
    // cannot aim the tool past the fence at the resource behind it.
    for reachable in brokers {
        for (key, value) in &reachable.env {
            env.retain(|(k, _)| k != key);
            env.push((key.clone(), value.clone()));
        }
    }
    env.push(("HOME".to_string(), CAGE_HOME.to_string()));
    // Where the private state landed, for a plugin that asked for it. Named rather than assumed, so
    // a plugin never hardcodes the path and sbx stays free to move it.
    // Only where the directory is bound above, so the variable never names a path the cage lacks.
    if plugin.grant.state && state_dir_of(plugin.dir).is_some() {
        env.push(("SBX_PLUGIN_STATE".to_string(), CAGE_STATE.to_string()));
    }
    // The programs directory leads the cage's `PATH` when the manifest declares any, so a
    // declared tool wins over a same-named one in the host userland: the plugin runs the binary
    // sbx resolved and vetted, not whatever `/usr/bin` happens to hold.
    let path = if programs.is_empty() {
        "/usr/bin:/bin".to_string()
    } else {
        format!("{CAGE_PROGRAMS}:/usr/bin:/bin")
    };
    env.push(("PATH".to_string(), path));

    SandboxSpec::new(
        PathBuf::from(CAGE_HOME),
        mounts,
        env,
        net,
        std::iter::once(plugin.exec.as_os_str().to_os_string())
            .chain(plugin.args.iter().cloned())
            .collect(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::plugins::{ResolverPlugin, SandboxGrant};
    use crate::testutil::{EnvVar, TmpDir, env_lock};
    use std::os::unix::fs::PermissionsExt;

    /// The two destinations this module owns are the two `binds` spells out by hand.
    ///
    /// `LAUNCHER_DESTS` names every path the launcher binds, so a `[[binds]]` aimed at one is told it
    /// will be replaced instead of vanishing. These two constants are private to this module, so that
    /// list carries them as literals — and a literal is what a rename leaves behind, still compiling
    /// and no longer true. This is the same shape `STRUCTURAL_DESTS` is held in lockstep by, from the
    /// side that can see the constants.
    #[test]
    fn the_launcher_destination_list_names_this_modules_two_paths() {
        let listed = crate::sandbox::binds::LAUNCHER_DESTS;
        for owned in [CAGE_PROGRAMS, CAGE_STATE] {
            assert!(
                listed.contains(&owned),
                "`{owned}` is bound into a cage by this module and is missing from \
                 `LAUNCHER_DESTS`, so a config bind aimed at it would be replaced in silence"
            );
        }
    }

    /// A plugin's cage carries the same mandatory syscall denylist an agent's cage does.
    ///
    /// This is the cage that runs code sbx did not write, fetched from a store, and it is also the
    /// process a signer's credential is handed to, so it needs the hardening at least as much as
    /// the agent's own cage, running the user's own agent. Without the denylist a plugin would have
    /// `ptrace`, `bpf`, `perf_event_open`, `userfaultfd`, the keyring calls and the whole
    /// mount-and-namespace family available to it.
    ///
    /// Read off the composed argv rather than the spec, because the filters are not in the spec's
    /// argv at all: they are descriptors prefixed at the invocation, which is exactly the step a
    /// path of its own could skip.
    #[test]
    fn a_plugin_cage_carries_the_mandatory_seccomp_denylist() {
        use std::os::unix::fs::PermissionsExt;

        let dir = crate::testutil::TmpDir::new();
        let exec = dir.path().join("resolve");
        std::fs::write(&exec, b"#!/bin/sh\n").unwrap();
        std::fs::set_permissions(&exec, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();

        let p = plugin_in(dir.path(), SandboxGrant::default());
        let spec = cage_spec_for(&plan_for(&p, "test://x")).expect("a cage spec");
        let cage = crate::sandbox::argv::compose(Path::new("/bwrap"), &spec).expect("a cage argv");
        let (argv, keep_open) = (cage.args(), cage.files());

        // Every filter, each on its own descriptor, ahead of everything else — the same shape the
        // agent's launch emits.
        let fds: Vec<usize> = argv
            .iter()
            .enumerate()
            .filter(|(_, a)| *a == "--add-seccomp-fd")
            .map(|(i, _)| i)
            .collect();
        assert_eq!(fds, vec![0, 2, 4], "{argv:?}");
        assert!(
            keep_open.len() >= 3,
            "the descriptors bwrap is told to read are held open by the command"
        );
        // ...and the namespace hardening is still there behind them.
        for flag in [
            "--unshare-user",
            "--unshare-net",
            "--cap-drop",
            "--clearenv",
            "--unshare-pid",
            "--die-with-parent",
        ] {
            assert!(argv.iter().any(|a| a == flag), "missing {flag}: {argv:?}");
        }
    }

    /// The plan `cage_spec` takes, built from a resolver the way `run` builds it — so a test
    /// exercises the very composition a launch does.
    fn plan_for<'a>(p: &'a ResolverPlugin, reff: &str) -> CagePlan<'a> {
        CagePlan {
            kind: crate::plugins::PluginKind::Resolver,
            dir: &p.dir,
            exec: &p.exec,
            grant: &p.sandbox,
            host: &p.host,
            called: &p.scheme,
            configured_as: &p.name,
            args: vec![OsString::from(reff)],
            brokers: &[],
        }
    }

    /// A plugin cage runs inside sbx's own resource scope.
    ///
    /// This is the cage running code sbx did not write, so a runaway in it is bounded the way a
    /// runaway in a session is. Read from inside the cage rather than off the command line, so what
    /// is asserted is the control group the process actually landed in.
    #[test]
    fn a_plugin_cage_runs_inside_the_resource_limit_scope() {
        let dir = crate::testutil::TmpDir::new();
        let exec = dir.path().join("resolve");
        std::fs::write(&exec, b"#!/bin/sh\n").unwrap();
        std::fs::set_permissions(&exec, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();

        let seen = dir.path().join("cgroup.txt");
        let fake = dir.path().join("fake-bwrap");
        let record = format!(
            "cat /proc/self/cgroup > {}",
            crate::testutil::sh_word(&seen)
        );
        crate::testutil::write_script(&fake, &record);

        // Whether this host can carry a scope at all is the launch path's own decision, taken
        // against the same ceilings the cage will run under: where it applies none there is nothing
        // to assert, and saying so is not the same as passing.
        let limits = crate::sandbox::cgroup::Limits::default();
        let (wrapper, _) = crate::sandbox::cgroup::wrap(&fake, Vec::new(), &limits, "probe");
        if wrapper == fake {
            skip_incapable!(
                "skipping the plugin scope check: this host applies no resource limits"
            );
            return;
        }

        let p = plugin_in(dir.path(), SandboxGrant::default());
        let mut caged = spawn_caged_plugin(
            &fake,
            &plan_for(&p, "test://x"),
            std::time::Duration::from_secs(5),
            &limits,
        )
        .expect("the recorded cage starts");
        caged.child.wait().expect("the recorded cage exits");

        let cgroup = std::fs::read_to_string(&seen).unwrap();
        let unit = format!("-{}.scope", std::process::id());
        assert!(
            cgroup.contains("sbx-plugin-test-") && cgroup.contains(&unit),
            "a plugin cage runs outside sbx's own resource scope: {cgroup}"
        );
    }

    /// The grant a plugin's *type* forbids is refused where the grant is honoured, not only where
    /// the manifest was read. Driven through the cage description with a plan built by hand, which
    /// is exactly the shape a second loader — a cache, a regression — would produce: the manifest
    /// check cannot see it, so this one has to.
    #[test]
    fn a_broker_or_signer_that_asks_for_the_network_is_refused_at_the_spawn() {
        let dir = crate::testutil::TmpDir::new();
        let networked = SandboxGrant {
            network: true,
            ..Default::default()
        };
        let stateful = SandboxGrant {
            state: true,
            ..Default::default()
        };
        let plugin = plugin_in(dir.path(), networked.clone());

        for (kind, grant, needle) in [
            (crate::plugins::PluginKind::Broker, &networked, "network"),
            (crate::plugins::PluginKind::Signer, &networked, "network"),
            (crate::plugins::PluginKind::Broker, &stateful, "state"),
            (crate::plugins::PluginKind::Signer, &stateful, "state"),
        ] {
            let plan = CagePlan {
                kind,
                dir: &plugin.dir,
                exec: &plugin.exec,
                grant,
                host: &plugin.host,
                called: "probe",
                configured_as: "probe",
                args: Vec::new(),
                brokers: &[],
            };
            let err = cage_spec_for(&plan).expect_err("the type forbids this grant");
            assert_eq!(
                err.kind(),
                io::ErrorKind::PermissionDenied,
                "{kind:?}: {err}"
            );
            assert!(
                err.to_string().contains(needle),
                "{kind:?} must be refused for its `{needle}`: {err}"
            );
        }
    }

    /// The other half of the same rule, and the one a symmetric fix would have broken: a resolver
    /// *may* declare the network — reaching a vault over it is what most of them are for. The guard
    /// above must be keyed on the type, not applied to every plugin that passes through here.
    #[test]
    fn a_resolver_that_asks_for_the_network_still_composes() {
        use std::os::unix::fs::PermissionsExt;
        let dir = crate::testutil::TmpDir::new();
        let exec = dir.path().join("resolve");
        std::fs::write(&exec, b"#!/bin/sh\n").unwrap();
        std::fs::set_permissions(&exec, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let plugin = plugin_in(
            dir.path(),
            SandboxGrant {
                network: true,
                ..Default::default()
            },
        );
        cage_spec_for(&plan_for(&plugin, "test://x"))
            .expect("a resolver may reach the network; the type guard must not touch it");
    }

    /// An executable that is a link to a file a grant path reaches is refused before its cage is
    /// composed. Lexically `exec` names a file inside the plugin, and the cage, which binds the
    /// grant path, would run the link's target: whatever can write there would run as the plugin.
    #[test]
    fn an_executable_linked_to_a_granted_file_is_refused_before_the_cage() {
        use std::os::unix::fs::PermissionsExt;
        let dir = crate::testutil::TmpDir::new();
        let granted = crate::testutil::TmpDir::new();
        let target = granted.path().join("tool");
        std::fs::write(&target, b"#!/bin/sh\n").unwrap();
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::os::unix::fs::symlink(&target, dir.path().join("resolve")).unwrap();
        let plugin = plugin_in(
            dir.path(),
            SandboxGrant {
                allow_paths: vec![granted.path().to_path_buf()],
                ..Default::default()
            },
        );
        let err = cage_spec_for(&plan_for(&plugin, "test://x"))
            .expect_err("a linked executable never reaches the cage");
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
        assert!(err.to_string().contains("symbolic link"), "{err}");
    }

    fn plugin_in(dir: &Path, grant: SandboxGrant) -> ResolverPlugin {
        ResolverPlugin {
            name: "test".to_string(),
            scheme: "test".to_string(),
            dir: dir.to_path_buf(),
            exec: dir.join("resolve"),
            sandbox: grant,
            version: None,
            description: None,
            host: Default::default(),
        }
    }

    /// A standing broker, as the launcher would hand one over.
    fn standing(name: &str, dest: &str, env: &[(&str, &str)]) -> super::super::broker::Reachable {
        super::super::broker::Reachable {
            host_deadline: crate::plugins::broker::DEFAULT_HOST_DEADLINE,
            name: name.to_string(),
            src: PathBuf::from(format!("/data/sbx/broker/{name}-1.sock")),
            dest: PathBuf::from(dest),
            env: env
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
        }
    }

    /// The grant a manifest makes by naming a broker: the fenced socket is bound where the
    /// protocol's clients look, and the variables that name it point there too.
    #[test]
    fn a_declared_broker_is_bound_into_the_resolvers_cage() {
        let dir = TmpDir::new();
        let grant = SandboxGrant {
            brokers: vec!["gpg-agent".to_string()],
            ..Default::default()
        };
        let p = plugin_in(dir.path(), grant);
        let reachable = standing(
            "gpg-agent",
            "/run/user/1000/gnupg/S.gpg-agent",
            &[("GPG_AGENT_SOCK", "/run/user/1000/gnupg/S.gpg-agent")],
        );
        let plan = CagePlan {
            brokers: std::slice::from_ref(&reachable),
            ..plan_for(&p, "test://x")
        };
        let spec = cage_spec(&plan, &[], &[], &[], &[], &[&reachable], false).expect("valid spec");
        let argv = super::super::argv::to_argv(&spec);
        assert!(
            argv.windows(3).any(|w| w[0] == "--ro-bind"
                && w[1] == *reachable.src.to_string_lossy()
                && w[2] == "/run/user/1000/gnupg/S.gpg-agent"),
            "the broker's socket must be bound where the client looks: {argv:?}"
        );
        assert!(
            spec.env()
                .iter()
                .any(|(k, v)| k == "GPG_AGENT_SOCK" && v == "/run/user/1000/gnupg/S.gpg-agent"),
            "the declared variable must name it: {:?}",
            spec.env()
        );
    }

    /// The type's grant-path rule is applied where the grant becomes mounts, not only where a
    /// manifest is parsed: a socket named by a broker or a signer never reaches the argument list.
    #[test]
    fn a_broker_cage_is_refused_a_grant_path_naming_a_socket() {
        let dir = TmpDir::new();
        let exec = dir.path().join("resolve");
        std::fs::write(&exec, b"#!/bin/sh\n").unwrap();
        std::fs::set_permissions(&exec, std::fs::Permissions::from_mode(0o700)).unwrap();
        let socket = dir.path().join("S.agent");
        let _listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();

        let grant = SandboxGrant {
            allow_paths: vec![socket.clone()],
            ..Default::default()
        };
        let p = plugin_in(dir.path(), grant);
        let plan = CagePlan {
            kind: crate::plugins::PluginKind::Broker,
            ..plan_for(&p, "test://x")
        };
        let why = cage_spec_for(&plan).expect_err("a broker may not be handed a socket");
        assert_eq!(why.kind(), io::ErrorKind::PermissionDenied);
        assert!(why.to_string().contains("S.agent"), "{why}");

        // The same grant on a resolver builds its spec, so what is refused is the type's rule and
        // not the path.
        let resolver = cage_spec_for(&plan_for(&p, "test://x")).expect("a resolver may name one");
        let argv = super::super::argv::to_argv(&resolver);
        assert!(argv.iter().any(|a| a == socket.as_os_str()), "{argv:?}");
    }

    /// A path a variable names is held to the rules of one the manifest writes: a regular file for
    /// a broker and a signer, and nothing of sbx's own control plane for any type, a link into it
    /// included. The manifest's loader cannot judge it, its value being known only at the launch,
    /// from sbx's environment or from the plugin's table.
    #[test]
    fn a_grant_path_a_variable_names_is_held_to_the_rules_of_a_written_one() {
        use crate::plugins::PluginKind::{Broker, Resolver, Signer};
        const VAR: &str = "SBX_TEST_RESOLVER_GRANT_PATH";
        let tmp = TmpDir::new();
        let at = |name: &str| tmp.path().join(name);
        for dir in ["plugin", "config/sbx", "notes"] {
            std::fs::create_dir_all(at(dir)).unwrap();
        }
        for file in ["config/sbx/sbx.toml", "notes/plain"] {
            std::fs::write(at(file), b"").unwrap();
        }
        let _listener = std::os::unix::net::UnixListener::bind(at("socket")).unwrap();
        crate::testutil::make_fifo(&at("fifo"));
        std::os::unix::fs::symlink(at("config/sbx"), at("link")).unwrap();
        let exec = at("plugin/resolve");
        std::fs::write(&exec, b"#!/bin/sh\n").unwrap();
        std::fs::set_permissions(&exec, std::fs::Permissions::from_mode(0o700)).unwrap();

        let _lock = env_lock();
        let _config = EnvVar::set("XDG_CONFIG_HOME", at("config"));
        let _data = EnvVar::set("SBX_DATA_DIR", at("data"));
        let _share = EnvVar::set("XDG_DATA_HOME", at("share"));
        let _state = EnvVar::set("XDG_STATE_HOME", at("state"));
        let (every, fences) = ([Resolver, Broker, Signer], [Broker, Signer]);
        for (named, kinds, refused) in [
            ("notes/plain", &every[..], None),
            ("config/sbx/sbx.toml", &every, Some("own control plane")),
            ("link/sbx.toml", &every, Some("own control plane")),
            ("socket", &fences, Some("is a socket")),
            ("fifo", &fences, Some("is a FIFO")),
            ("notes", &fences, Some("is a directory")),
            ("notes", &[Resolver], None),
        ] {
            let value = at(named).to_str().unwrap().to_string();
            for (kind, configured) in kinds.iter().flat_map(|k| [(*k, true), (*k, false)]) {
                let grant = SandboxGrant {
                    allow_env_paths: vec![VAR.to_string()],
                    ..Default::default()
                };
                let mut p = plugin_in(&at("plugin"), grant);
                let _var = if configured {
                    p.host.env = vec![(VAR.to_string(), value.clone())];
                    EnvVar::unset(VAR)
                } else {
                    EnvVar::set(VAR, &value)
                };
                let plan = CagePlan {
                    kind,
                    ..plan_for(&p, "test://x")
                };
                let case = format!("{named} for a {}, configured: {configured}", kind.token());
                match (cage_spec_for(&plan), refused) {
                    (Ok(spec), None) => {
                        let argv = super::super::argv::to_argv(&spec);
                        assert!(argv.iter().any(|a| *a == *value), "{case}: {argv:?}");
                    }
                    (Err(why), Some(said)) => {
                        assert_eq!(why.kind(), io::ErrorKind::PermissionDenied, "{case}");
                        let why = why.to_string();
                        assert!(why.contains("`allow_env_paths`"), "{case}: {why}");
                        assert!(why.contains(said), "{case}: {why}");
                    }
                    (Ok(_), Some(_)) => panic!("{case}: the cage was given it"),
                    (Err(why), None) => panic!("{case}: {why}"),
                }
            }
        }
    }

    /// The ordering that makes this grant a *replacement*: a manifest which also binds the raw
    /// resource — the shape every such plugin has today — must not shadow the fence with it.
    #[test]
    fn the_broker_bind_lands_after_a_grant_path_naming_the_same_socket() {
        let dir = TmpDir::new();
        let socket = "/run/user/1000/gnupg/S.gpg-agent";
        let grant = SandboxGrant {
            allow_paths: vec![PathBuf::from(socket)],
            brokers: vec!["gpg-agent".to_string()],
            ..Default::default()
        };
        let p = plugin_in(dir.path(), grant);
        let reachable = standing("gpg-agent", socket, &[]);
        let plan = CagePlan {
            brokers: std::slice::from_ref(&reachable),
            ..plan_for(&p, "test://x")
        };
        let spec = cage_spec(&plan, &[], &[], &[], &[], &[&reachable], false).expect("valid spec");
        let argv = super::super::argv::to_argv(&spec);
        let raw = argv
            .iter()
            .position(|a| *a == *reachable.dest.to_string_lossy())
            .expect("the grant path is bound");
        let fenced = argv
            .iter()
            .position(|a| *a == *reachable.src.to_string_lossy())
            .expect("the broker socket is bound");
        assert!(
            fenced > raw,
            "bwrap applies mounts in argv order, so the fence must come last: {argv:?}"
        );
    }

    /// A plugin is reached where it is installed, wherever that is: the cage's own filesystems are
    /// mounted before it, so a data directory under `/tmp` is not covered by the cage's empty one.
    #[test]
    fn the_plugin_is_bound_after_the_filesystems_the_cage_mounts_for_itself() {
        let dir = TmpDir::new();
        let p = plugin_in(dir.path(), SandboxGrant::default());
        let spec = cage_spec(&plan_for(&p, "test://x"), &[], &[], &[], &[], &[], false)
            .expect("valid spec");
        let plugin = spec
            .mounts
            .iter()
            .position(|m| matches!(m, Mount::RoBind { dest, .. } if *dest == p.dir))
            .expect("the plugin is bound");
        let own: Vec<usize> = spec
            .mounts
            .iter()
            .enumerate()
            .filter(|(_, m)| {
                matches!(
                    m,
                    Mount::Proc { .. } | Mount::Dev { .. } | Mount::Tmpfs { .. }
                )
            })
            .map(|(at, _)| at)
            .collect();
        assert!(
            own.len() >= 3 && own.iter().all(|at| *at < plugin),
            "bwrap applies mounts in argv order: {:?}",
            spec.mounts
        );
    }

    /// A grant nothing answers binds nothing. The raw resource is not a fallback: a plugin that
    /// asked for a fence and got none fails on its own terms, which is the fail-closed direction.
    #[test]
    fn a_broker_this_launch_did_not_stand_up_binds_nothing() {
        let dir = TmpDir::new();
        let grant = SandboxGrant {
            brokers: vec!["gpg-agent".to_string()],
            ..Default::default()
        };
        let p = plugin_in(dir.path(), grant);
        let plan = plan_for(&p, "test://x");
        assert!(
            resolve_brokers(&plan).is_empty(),
            "a name no `[broker.<name>]` bound resolves to nothing"
        );
        let spec = cage_spec(&plan, &[], &[], &[], &[], &[], false).expect("valid spec");
        let argv = super::super::argv::to_argv(&spec);
        assert!(
            !argv.iter().any(|a| a.to_string_lossy().contains("broker")),
            "nothing broker-shaped may reach the cage: {argv:?}"
        );
    }

    /// A plugin reaches the brokers its grant names, and no other one this launch stood up: a name
    /// nothing answers is not answered by whichever broker there is.
    #[test]
    fn a_plugin_reaches_the_brokers_its_grant_names_and_no_other() {
        let grant = SandboxGrant {
            brokers: vec!["b".to_string(), "absent".to_string()],
            ..Default::default()
        };
        let (_dir, p) = fake_resolver_with("exit 0", grant);
        let brokers = ["a", "b"].map(|name| standing(name, &format!("/run/{name}.sock"), &[]));
        let plan = CagePlan {
            brokers: &brokers,
            ..plan_for(&p, "test://x")
        };
        let reached = resolve_brokers(&plan);
        let reached: Vec<&str> = reached.iter().map(|broker| &*broker.name).collect();
        assert_eq!(reached, ["b"]);

        let spec = cage_spec_for(&plan).expect("valid spec");
        let bound: Vec<&Path> = (spec.mounts.iter())
            .filter_map(|mount| match mount {
                Mount::RoBind { src, .. } if src.starts_with("/data/sbx/broker") => Some(&**src),
                _ => None,
            })
            .collect();
        assert_eq!(bound, [brokers[1].src.as_path()]);
    }

    /// The denylist a grant is held to names every filesystem this cage mounts for itself.
    ///
    /// The two are one fact written twice: `cage_spec` lays these before the grant's binds, and
    /// bwrap resolves a bind's source in the original root, so a grant naming one replaces it with
    /// the host's. A mount added here and not there would be reachable again with nothing to say
    /// so.
    #[test]
    fn every_structural_mount_of_the_plugin_cage_is_named_in_the_grant_denylist() {
        let dir = TmpDir::new();
        let grant = SandboxGrant {
            state: false,
            programs: vec![],
            allow_paths: vec![],
            allow_env: vec![],
            allow_env_paths: vec![],
            mask_paths: vec![],
            network: false,
            brokers: vec![],
        };
        let p = plugin_in(dir.path(), grant);
        let spec = cage_spec(&plan_for(&p, "test://x"), &[], &[], &[], &[], &[], false)
            .expect("valid spec");

        let named: Vec<&str> = CAGE_OWN_FILESYSTEMS
            .iter()
            .copied()
            .chain(std::iter::once(CAGE_HOME_MOUNT))
            .collect();
        for mount in &spec.mounts {
            let dest = match mount {
                Mount::Proc { dest } | Mount::Dev { dest } | Mount::Tmpfs { dest } => dest,
                _ => continue,
            };
            assert!(
                named.contains(&dest.to_string_lossy().as_ref()),
                "the cage mounts `{}` for itself and no grant rule names it: {named:?}",
                dest.display()
            );
        }
    }

    #[test]
    fn cage_spec_isolates_the_network_and_passes_the_ref_as_argv1() {
        let dir = TmpDir::new();
        let grant = SandboxGrant {
            state: false,
            programs: vec![],
            allow_paths: vec![PathBuf::from("/home/u/.gnupg")],
            allow_env: vec![],
            allow_env_paths: vec![],
            mask_paths: vec![],
            network: false,
            brokers: vec![],
        };
        let p = plugin_in(dir.path(), grant);
        let spec = cage_spec(
            &plan_for(&p, "test://secret"),
            &[("GNUPGHOME".into(), "/home/u/.gnupg".into())],
            &[],
            &[],
            &[],
            &[],
            false,
        )
        .expect("valid spec");
        let argv = super::super::argv::to_argv(&spec);
        // The cage's variables are not in the argument list at all — a plugin's `allow_env` is how a
        // resolver is handed its own credential, so they travel on a descriptor.
        let env = super::super::argv::env_args(&spec);

        // an empty network namespace when the grant does not ask for the network
        assert!(argv.iter().any(|a| a == "--unshare-net"), "{argv:?}");
        // the command is exactly the executable plus the ref
        let dashes = argv.iter().position(|a| a == "--").unwrap();
        assert_eq!(
            &argv[dashes + 1..],
            &[
                p.exec.as_os_str().to_os_string(),
                OsString::from("test://secret"),
            ]
        );
        // the plugin directory is bound read-only, the allow_path read-only (try)
        assert!(contains_pair(&argv, "--ro-bind", &p.dir));
        assert!(contains_pair(&argv, "--ro-bind-try", "/home/u/.gnupg"));
        // the pass-through env is present, and structural HOME/PATH are set
        assert!(contains_pair(&env, "--setenv", "GNUPGHOME"));
        assert!(contains_setenv(&env, "HOME", CAGE_HOME));
        assert!(contains_setenv(&env, "PATH", "/usr/bin:/bin"));
        // structural HOME/PATH come last, so they win over any pass-through naming them
        let gnupg = setenv_index(&env, "GNUPGHOME").unwrap();
        let home = setenv_index(&env, "HOME").unwrap();
        assert!(home > gnupg, "structural env must follow the pass-throughs");
        // and none of it is readable off `/proc/<pid>/cmdline`
        assert!(
            !argv.iter().any(|a| a == "--setenv"),
            "no variable may reach the argument list: {argv:?}"
        );
    }

    #[test]
    fn cage_spec_shares_the_network_and_binds_dns_tls_under_a_network_grant() {
        let dir = TmpDir::new();
        let grant = SandboxGrant {
            state: false,
            programs: vec![],
            allow_paths: vec!["/etc/ssl/private/client.key".into()],
            allow_env: vec![],
            allow_env_paths: vec![],
            mask_paths: vec![],
            network: true,
            brokers: vec![],
        };
        let staged = plugin_in(dir.path(), grant);
        let named = ("CERT".to_string(), "/etc/ssl/private/named.key".to_string());
        let plan = plan_for(&staged, "vault://x");
        let named = [named];
        for private_keys in [true, false] {
            let spec = cage_spec(&plan, &[], &named, &[], &[], &[], private_keys);
            let argv = super::super::argv::to_argv(&spec.expect("valid spec"));
            assert!(
                !argv.iter().any(|a| a == "--unshare-net"),
                "network grant shares the net"
            );
            assert!(contains_pair(&argv, "--ro-bind-try", "/etc/resolv.conf"));
            for certificates in HOST_CERTIFICATES {
                assert!(contains_pair(&argv, "--ro-bind-try", certificates));
            }
            // The host's private keys are covered where it has any: after the bind that holds
            // them, which would otherwise cover the cover, and before the ones the manifest or the
            // user names, which the cover would otherwise hide.
            let at = |what: &str, path: &str| argv.windows(2).position(|w| w == [what, path]);
            let bound = at("--ro-bind-try", "/etc/ssl").expect("the certificates are bound");
            let covered = at("--tmpfs", HOST_PRIVATE_KEYS);
            assert_eq!(covered.is_some(), private_keys);
            let under = covered.unwrap_or(bound);
            assert!(bound <= under);
            for key in ["client.key", "named.key"] {
                let key = at("--ro-bind-try", &format!("{HOST_PRIVATE_KEYS}/{key}"));
                assert!(under < key.expect("a path that is named is bound"));
            }
        }
    }

    /// A plugin is run with the cover its host calls for, which is asked of the host itself.
    #[test]
    fn a_plugin_is_run_with_the_cover_its_host_calls_for() {
        let grant = SandboxGrant {
            network: true,
            ..Default::default()
        };
        let (_dir, p) = fake_resolver_with("exit 0", grant);
        let spec = cage_spec_for(&plan_for(&p, "test://x")).expect("valid spec");
        let argv = super::super::argv::to_argv(&spec);
        assert_eq!(
            contains_pair(&argv, "--tmpfs", HOST_PRIVATE_KEYS),
            is_own_directory(Path::new(HOST_PRIVATE_KEYS))
        );
    }

    /// Only a directory of the host's own is one to cover: a link there is left as it is, and a
    /// place that is absent cannot be made on a read-only bind.
    #[test]
    fn a_link_and_an_absent_place_are_no_directory_to_cover() {
        let dir = TmpDir::new();
        std::fs::create_dir(dir.join("kept")).unwrap();
        std::os::unix::fs::symlink(dir.join("kept"), dir.join("link")).unwrap();
        std::fs::write(dir.join("file"), "").unwrap();
        for (name, own) in [
            ("kept", true),
            ("link", false),
            ("file", false),
            ("absent", false),
        ] {
            assert_eq!(is_own_directory(&dir.join(name)), own, "{name}");
        }
    }

    #[test]
    fn cage_spec_binds_declared_programs_and_leads_the_cage_path_with_them() {
        let dir = TmpDir::new();
        let grant = SandboxGrant {
            state: false,
            programs: vec!["vault".to_string()],
            ..SandboxGrant::default()
        };
        let p = plugin_in(dir.path(), grant);
        // The runner resolved it to a store path a nix profile would have symlinked to; the cage
        // must see it under its own name, not under that one.
        let resolved = PathBuf::from("/nix/store/abc-vault-1.2.3/bin/vault");
        let spec = cage_spec(
            &plan_for(&p, "test://x"),
            &[],
            &[],
            &[("vault".to_string(), resolved.clone())],
            &[],
            &[],
            false,
        )
        .expect("valid spec");
        let argv = super::super::argv::to_argv(&spec);
        let env = super::super::argv::env_args(&spec);

        assert!(
            argv.windows(3).any(|w| w[0] == "--ro-bind"
                && w[1] == resolved.as_os_str()
                && w[2] == "/run/sbx-programs/vault"),
            "the resolved binary is bound under its plain name: {argv:?}"
        );
        assert!(
            contains_setenv(&env, "PATH", "/run/sbx-programs:/usr/bin:/bin"),
            "the programs directory leads the cage PATH: {env:?}"
        );
        // The tmpfs must still precede it, as it does for the grant paths.
        let tmpfs = argv.iter().position(|a| a == "--tmpfs").expect("tmpfs");
        let bind = argv
            .iter()
            .position(|a| a == "/run/sbx-programs/vault")
            .expect("program bind");
        assert!(tmpfs < bind, "structural mounts come first: {argv:?}");
    }

    #[test]
    fn cage_spec_leaves_the_path_alone_when_no_program_is_declared() {
        let dir = TmpDir::new();
        let staged = plugin_in(dir.path(), SandboxGrant::default());
        let spec = cage_spec(
            &plan_for(&staged, "test://x"),
            &[],
            &[],
            &[],
            &[],
            &[],
            false,
        )
        .expect("valid spec");
        let env = super::super::argv::env_args(&spec);
        assert!(contains_setenv(&env, "PATH", "/usr/bin:/bin"), "{env:?}");
        assert!(
            !super::super::argv::to_argv(&spec)
                .iter()
                .any(|a| a.to_string_lossy().contains("sbx-programs")),
            "no programs directory is created for a plugin that declares none"
        );
    }

    // --- helpers over the bwrap argv ------------------------------------------------

    fn contains_pair(argv: &[OsString], flag: &str, first: impl AsRef<std::ffi::OsStr>) -> bool {
        argv.windows(2)
            .any(|w| w[0] == flag && w[1] == first.as_ref())
    }
    fn contains_setenv(argv: &[OsString], key: &str, val: &str) -> bool {
        argv.windows(3)
            .any(|w| w[0] == "--setenv" && w[1] == key && w[2] == val)
    }
    fn setenv_index(argv: &[OsString], key: &str) -> Option<usize> {
        argv.windows(2)
            .position(|w| w[0] == "--setenv" && w[1] == key)
    }

    #[test]
    fn a_mask_covers_a_granted_path_and_comes_after_every_bind() {
        let dir = TmpDir::new();
        let grant = SandboxGrant {
            state: false,
            allow_paths: vec![PathBuf::from("/home/u/.gnupg")],
            mask_paths: vec![PathBuf::from("/home/u/.gnupg/private-keys-v1.d")],
            ..SandboxGrant::default()
        };
        let staged = plugin_in(dir.path(), grant);
        let spec = cage_spec(
            &plan_for(&staged, "test://x"),
            &[],
            &[],
            &[],
            &[],
            &[],
            false,
        )
        .expect("valid spec");
        let argv = super::super::argv::to_argv(&spec);
        let bind = argv
            .iter()
            .position(|a| a == "/home/u/.gnupg")
            .expect("the grant path is bound");
        let mask = argv
            .iter()
            .position(|a| a == "/home/u/.gnupg/private-keys-v1.d")
            .expect("the mask is applied");
        // Order is the whole mechanism: a tmpfs laid before the bind would be covered by it, so
        // the mask must come later in the argv bwrap replays in order.
        assert!(
            mask > bind,
            "the mask must follow the bind it hides part of: {argv:?}"
        );
        assert_eq!(argv[mask - 1], "--tmpfs", "a mask is an empty filesystem");
    }

    #[test]
    fn cage_spec_binds_a_nix_closure_at_its_own_paths() {
        let dir = TmpDir::new();
        // Store paths must be bound where they say they are: a nix wrapper's interpreter line and
        // its library references are absolute store paths, so anywhere else is unreachable.
        let closure = [
            (
                PathBuf::from("/nix/store/aaa-bash-5.3/bin/bash"),
                PathBuf::from("/nix/store/aaa-bash-5.3/bin/bash"),
            ),
            (
                PathBuf::from("/nix/store/bbb-pass-1.7.4"),
                PathBuf::from("/nix/store/bbb-pass-1.7.4"),
            ),
        ];
        let staged = plugin_in(dir.path(), SandboxGrant::default());
        let spec = cage_spec(
            &plan_for(&staged, "test://x"),
            &[],
            &[],
            &[],
            &closure,
            &[],
            false,
        )
        .expect("valid spec");
        let argv = super::super::argv::to_argv(&spec);
        for (_, dest) in &closure {
            let p = dest.to_string_lossy().to_string();
            assert!(
                argv.windows(3)
                    .any(|w| w[0] == "--ro-bind-try" && w[1] == p.as_str() && w[2] == p.as_str()),
                "closure path {p} bound at its own location: {argv:?}"
            );
        }
    }

    #[test]
    fn a_provisioned_closure_binds_the_physical_source_at_the_logical_destination() {
        let dir = TmpDir::new();
        // The whole reason the closure carries a pair. A program sbx provisioned has its content
        // under sbx's own store root, while its interpreter line and library references name
        // `/nix/store/…`; binding such an entry at the physical path leaves the wrapper unable to
        // start, with nothing in the failure pointing at why.
        let physical = PathBuf::from("/data/sbx/store/nix/store/aaa-bash-5.3");
        let logical = PathBuf::from("/nix/store/aaa-bash-5.3");
        let staged = plugin_in(dir.path(), SandboxGrant::default());
        let spec = cage_spec(
            &plan_for(&staged, "test://x"),
            &[],
            &[],
            &[],
            &[(physical.clone(), logical.clone())],
            &[],
            false,
        )
        .expect("valid spec");
        let argv = super::super::argv::to_argv(&spec);
        assert!(
            argv.windows(3).any(|w| w[0] == "--ro-bind-try"
                && w[1] == *physical.to_string_lossy()
                && w[2] == *logical.to_string_lossy()),
            "the source must be the physical path and the destination the logical one: {argv:?}"
        );
    }

    #[test]
    fn run_binds_a_nix_programs_closure_so_a_wrapper_script_can_start() {
        let Some(bwrap) = sandbox_prereqs() else {
            skip_incapable!("skipping resolver run: no bwrap or no capability-bearing userns");
            return;
        };
        // Needs a real nix-installed program to be meaningful; skip where there is none.
        let Some(pass) = locate_program("pass") else {
            skip_incapable!("skipping nix closure run: no `pass` on this host");
            return;
        };
        if !pass.starts_with(NIX_STORE) {
            skip_incapable!("skipping nix closure run: `pass` is not a store path here");
            return;
        }
        // The case the closure exists for. A nix `pass` is a wrapper script whose shebang is a
        // store path, so binding the resolved file alone leaves it unable to start — which is why
        // the manifest used to grant the whole store. Nothing here grants /nix/store: if the
        // closure were not bound, this exec would fail.
        let (_dir, p) = fake_resolver_with(
            "pass --help >/dev/null 2>&1; echo started=$?",
            SandboxGrant {
                programs: vec!["pass".to_string()],
                ..SandboxGrant::default()
            },
        );
        let out = run(&bwrap, &p, "test://x", &[]).expect("the resolver should run");
        assert_eq!(out.trim_end(), "started=0");
    }

    /// A program already looked up is not queried again.
    ///
    /// Every secret in a task resolves in its own cage, and each cage composes its own grant, so a
    /// task naming several secrets of one scheme walks this path once per secret with the same
    /// program every time. The store engine is driven through a stand-in that records one line per
    /// invocation, so the file's length is the number of processes actually spawned, not an
    /// estimate of it: two calls, one subprocess. Without the memo it would read two.
    ///
    /// The program path is unique to this test. The memo lives for the process, so a path shared
    /// with another test would be answered from its entry and this stand-in would never run.
    #[test]
    fn a_program_already_looked_up_is_not_queried_a_second_time() {
        let _lock = env_lock();
        let dir = TmpDir::new();
        let calls = dir.path().join("calls");
        // The override probes `nix` and takes `nix-store` from beside it, so both have to exist and
        // be owner-only-writable for the tier to resolve at all.
        for (name, body) in [
            ("nix", "exit 0".to_string()),
            (
                "nix-store",
                format!(
                    "echo . >> {}\necho /nix/store/dep",
                    crate::testutil::sh_word(&calls)
                ),
            ),
        ] {
            crate::testutil::write_script(&dir.path().join(name), &body);
        }
        let _over = EnvVar::set("SBX_NIX_BIN", dir.path().join("nix"));

        let programs = [Program {
            name: "p".to_string(),
            path: PathBuf::from(format!(
                "/nix/store/{}-not-queried-twice/bin/p",
                std::process::id()
            )),
            origin: Origin::Host,
        }];
        let first = nix_closures(&programs).expect("the stand-in engine answers");
        let second = nix_closures(&programs).expect("the stand-in engine answers");
        assert_eq!(first, second, "the same program yields the same closure");
        assert!(!first.is_empty(), "the stand-in engine named a path");

        let spawned = std::fs::read_to_string(&calls).unwrap().lines().count();
        assert_eq!(
            spawned, 1,
            "the second call is answered from the memo, not from a second subprocess"
        );
    }

    #[test]
    fn a_program_outside_the_nix_store_is_never_queried_for_a_closure() {
        // The guard that keeps a host without nix from paying anything: no subprocess, and no
        // requirement that `nix-store` exist. A regression here would fail closed on every
        // non-nix host, so it is pinned rather than left to the happy path.
        let programs = [Program {
            name: "env".to_string(),
            path: PathBuf::from("/usr/bin/env"),
            origin: Origin::Host,
        }];
        assert_eq!(
            nix_closures(&programs).expect("no query, no error"),
            Vec::<(PathBuf, PathBuf)>::new()
        );
    }

    #[test]
    fn cage_spec_binds_an_env_path_at_its_own_location() {
        let dir = TmpDir::new();
        let staged = plugin_in(dir.path(), SandboxGrant::default());
        let spec = cage_spec(
            &plan_for(&staged, "test://x"),
            &[("PASSWORD_STORE_DIR".into(), "/data/secrets".into())],
            &[("PASSWORD_STORE_DIR".into(), "/data/secrets".into())],
            &[],
            &[],
            &[],
            false,
        )
        .expect("valid spec");
        let argv = super::super::argv::to_argv(&spec);
        // Bound at its own path, so the value the tool reads and the path it finds are one string.
        assert!(
            argv.windows(3).any(|w| w[0] == "--ro-bind-try"
                && w[1] == "/data/secrets"
                && w[2] == "/data/secrets"),
            "the env path is bound at its own location: {argv:?}"
        );
        // The variable itself travels on the descriptor, never in the argument list — it can name
        // a private location, and an argv is readable by every user on the machine.
        let env = super::super::argv::env_args(&spec);
        assert!(
            contains_setenv(&env, "PASSWORD_STORE_DIR", "/data/secrets"),
            "and the variable naming it is passed through: {env:?}"
        );
    }

    // --- live runs through real bwrap (skipped where the host cannot sandbox) -------

    /// `bwrap` plus a capability-bearing user namespace, or `None` to skip.
    fn sandbox_prereqs() -> Option<PathBuf> {
        let bwrap = crate::pathfind::find_on_path("bwrap")?;
        matches!(crate::probe_userns(), crate::Userns::Ok).then_some(bwrap)
    }

    /// Stage an executable fake resolver `resolve` in a fresh plugin directory.
    fn fake_resolver(body: &str) -> (TmpDir, ResolverPlugin) {
        fake_resolver_with(body, SandboxGrant::default())
    }

    /// The same, under a chosen grant.
    fn fake_resolver_with(body: &str, grant: SandboxGrant) -> (TmpDir, ResolverPlugin) {
        let dir = TmpDir::new();
        crate::testutil::write_script(&dir.join("resolve"), body);
        let p = plugin_in(dir.path(), grant);
        (dir, p)
    }

    /// The cage binds the host userland and computes a nix closure; it holds nothing else. So a
    /// binary from either place brings its libraries, and one from a package manager's own prefix
    /// does not — which is the difference between a program that runs in the resolver sandbox and
    /// one that dies in the loader with a message naming neither the library nor the cause.
    #[test]
    fn only_a_binary_the_cage_holds_the_libraries_for_counts_as_loadable() {
        for path in [
            "/usr/bin/curl",
            "/bin/sh",
            "/sbin/ip",
            "/nix/store/abc-curl-8.0/bin/curl",
        ] {
            assert!(
                cage_can_load(Path::new(path)),
                "{path} is inside what the cage binds"
            );
        }
        for path in [
            "/home/linuxbrew/.linuxbrew/Cellar/curl/8.21.0/bin/curl",
            "/opt/homebrew/bin/curl",
            "/home/u/.local/bin/curl",
        ] {
            assert!(
                !cage_can_load(Path::new(path)),
                "{path} brings libraries the cage does not bind"
            );
        }
    }

    /// A plugin installed the way the installer places one — `<data>/plugins/<name>` — so
    /// [`state_dir`] resolves to a sibling `<data>/plugin-state/<name>` inside the temp tree.
    fn installed_resolver(body: &str, grant: SandboxGrant) -> (TmpDir, ResolverPlugin) {
        let root = TmpDir::new();
        let dir = root.join("plugins").join("stateful");
        std::fs::create_dir_all(&dir).unwrap();
        let exec = dir.join("resolve");
        crate::testutil::write_script(&exec, body);
        let mut p = plugin_in(&dir, grant);
        p.exec = exec;
        (root, p)
    }

    /// The one writable path in the cage exists only when the manifest asked for it, and the plugin
    /// is told where it landed rather than having to know the path.
    #[test]
    fn cage_spec_binds_a_writable_state_dir_only_under_the_grant() {
        for state in [false, true] {
            let (_root, p) = installed_resolver(
                "true",
                SandboxGrant {
                    state,
                    ..SandboxGrant::default()
                },
            );
            let spec =
                cage_spec(&plan_for(&p, "test://x"), &[], &[], &[], &[], &[], false).unwrap();
            let env = super::super::argv::env_args(&spec);
            let argv: Vec<String> = super::super::argv::to_argv(&spec)
                .iter()
                .map(|a| a.to_string_lossy().into_owned())
                .collect();
            // A writable bind is `--bind`; every other path this cage gets is `--ro-bind`.
            let writable = argv
                .windows(2)
                .any(|w| w[0] == "--bind" && w[1].ends_with("plugin-state/stateful"));
            assert_eq!(
                writable, state,
                "a writable state bind must appear exactly when the grant asked (state={state})"
            );
            assert_eq!(
                contains_setenv(&env, "SBX_PLUGIN_STATE", CAGE_STATE),
                state,
                "the location is named to the plugin only under the grant (state={state})"
            );
        }
    }

    /// What the grant is for: a resolver that receives a single-use, rotating credential must be
    /// able to keep what it just received, or the next run has nothing to exchange. The counter
    /// stands in for that token — it survives the cage, which the `HOME` tmpfs would not.
    #[test]
    fn run_keeps_state_across_invocations_under_the_grant() {
        let Some(bwrap) = sandbox_prereqs() else {
            skip_incapable!("skipping resolver run: no bwrap or no capability-bearing userns");
            return;
        };
        let (_root, p) = installed_resolver(
            r#"n=$(cat "$SBX_PLUGIN_STATE/n" 2>/dev/null || echo 0)
n=$((n+1))
echo "$n" > "$SBX_PLUGIN_STATE/n"
printf 'run-%s' "$n""#,
            SandboxGrant {
                state: true,
                ..SandboxGrant::default()
            },
        );
        assert_eq!(run(&bwrap, &p, "test://x", &[]).unwrap(), "run-1");
        assert_eq!(
            run(&bwrap, &p, "test://x", &[]).unwrap(),
            "run-2",
            "the second run must see what the first wrote"
        );
    }

    /// Without the grant there is no writable path at all: `HOME` is a tmpfs that dies with the
    /// run, so a plugin that tries to keep something starts over every time.
    #[test]
    fn run_keeps_nothing_across_invocations_without_the_grant() {
        let Some(bwrap) = sandbox_prereqs() else {
            skip_incapable!("skipping resolver run: no bwrap or no capability-bearing userns");
            return;
        };
        let (_root, p) = installed_resolver(
            r#"n=$(cat "$HOME/n" 2>/dev/null || echo 0)
n=$((n+1))
echo "$n" > "$HOME/n"
printf 'run-%s' "$n""#,
            SandboxGrant::default(),
        );
        assert_eq!(run(&bwrap, &p, "test://x", &[]).unwrap(), "run-1");
        assert_eq!(
            run(&bwrap, &p, "test://x", &[]).unwrap(),
            "run-1",
            "an ungranted plugin starts from nothing on every run"
        );
    }

    #[test]
    fn run_binds_a_declared_program_so_the_plugin_calls_it_by_name() {
        let Some(bwrap) = sandbox_prereqs() else {
            skip_incapable!("skipping resolver run: no bwrap or no capability-bearing userns");
            return;
        };
        // `env` exists on every host this runs on, so what the test pins is not its presence but
        // where the cage resolves it: the bound copy, not the one in the host userland. That is
        // the whole point of the mechanism — a plugin never has to know where a tool was installed.
        let (_dir, p) = fake_resolver_with(
            "command -v env",
            SandboxGrant {
                programs: vec!["env".to_string()],
                ..SandboxGrant::default()
            },
        );
        let out = run(&bwrap, &p, "test://x", &[]).expect("the resolver should run");
        assert_eq!(out.trim_end(), "/run/sbx-programs/env");
    }

    #[test]
    fn run_binds_the_path_an_allow_env_paths_variable_names() {
        let Some(bwrap) = sandbox_prereqs() else {
            skip_incapable!("skipping resolver run: no bwrap or no capability-bearing userns");
            return;
        };
        // The case the field exists for: a user whose store is not where the manifest guessed.
        // The manifest cannot name this directory — it did not exist when the plugin was signed —
        // so the only thing that can reach it is the variable the user set.
        const VAR: &str = "SBX_TEST_RESOLVER_ABS_STORE";
        let _lock = env_lock();
        let store = TmpDir::new();
        std::fs::write(store.join("entry"), "the-fixture-wrote-this").unwrap();
        let (_dir, p) = fake_resolver_with(
            &format!("cat \"${VAR}/entry\""),
            SandboxGrant {
                allow_env_paths: vec![VAR.to_string()],
                ..SandboxGrant::default()
            },
        );
        let _var = EnvVar::set(VAR, store.path());
        let out = run(&bwrap, &p, "test://x", &[]);
        // A hard-coded literal, so the assertion cannot be met by the test recomputing whatever
        // the code produced. Dropping the bind in `cage_spec` makes `cat` fail instead.
        assert_eq!(
            out.expect("the resolver should run"),
            "the-fixture-wrote-this"
        );
    }

    #[test]
    fn run_drops_a_relative_allow_env_paths_value_rather_than_binding_it() {
        let Some(bwrap) = sandbox_prereqs() else {
            skip_incapable!("skipping resolver run: no bwrap or no capability-bearing userns");
            return;
        };
        // A relative value cannot mean what it says inside a cage sharing no working directory, so
        // it is dropped rather than bound — and the variable goes with it, because passing it while
        // binding nothing would aim the tool at a path the cage does not have, which is the exact
        // failure this field exists to remove.
        const VAR: &str = "SBX_TEST_RESOLVER_REL_STORE";
        let _lock = env_lock();
        let (_dir, p) = fake_resolver_with(
            &format!("echo \"[${{{VAR}-unset}}]\""),
            SandboxGrant {
                allow_env_paths: vec![VAR.to_string()],
                ..SandboxGrant::default()
            },
        );
        let _var = EnvVar::set(VAR, "relative/store");
        let out = run(&bwrap, &p, "test://x", &[]);
        assert_eq!(out.expect("the resolver should run").trim_end(), "[unset]");
    }

    /// The rule the cage test below cannot state on a host that cannot sandbox: a configured
    /// path-valued variable is bound and passed, or neither.
    ///
    /// A relative value that was warned about, not bound, and passed anyway would hand the plugin a
    /// path the cage does not have instead of leaving it to read its own default, which is the
    /// exact failure `allow_env_paths` exists to remove. The sibling rule for a value read from
    /// sbx's own environment drops both too.
    #[test]
    fn a_configured_path_that_cannot_be_bound_is_not_passed_either() {
        let paths = vec!["STORE".to_string()];
        let ambient = || {
            (
                vec![("STORE".to_string(), "/ambient/store".to_string())],
                vec![("STORE".to_string(), "/ambient/store".to_string())],
            )
        };

        // Absolute: both halves are replaced by the configured answer.
        let (mut allow_env, mut env_paths) = ambient();
        apply_host_env(
            &[("STORE".to_string(), "/configured/store".to_string())],
            &paths,
            "test",
            &mut allow_env,
            &mut env_paths,
        );
        assert_eq!(
            allow_env,
            vec![("STORE".to_string(), "/configured/store".to_string())]
        );
        assert_eq!(
            env_paths,
            vec![("STORE".to_string(), "/configured/store".to_string())]
        );

        // Relative: neither half survives, and the ambient value is not fallen back to — the config
        // named this variable, so the shell's answer is not what was asked for.
        let (mut allow_env, mut env_paths) = ambient();
        apply_host_env(
            &[("STORE".to_string(), "relative/store".to_string())],
            &paths,
            "test",
            &mut allow_env,
            &mut env_paths,
        );
        assert!(
            allow_env.is_empty(),
            "a path that cannot be bound must not be passed: {allow_env:?}"
        );
        assert!(env_paths.is_empty(), "and nothing is bound: {env_paths:?}");

        // A variable that is not path-valued is passed as written, relative or not: it names no
        // path, so there is nothing to bind and nothing to refuse.
        let mut allow_env = vec![("MODE".to_string(), "ambient".to_string())];
        let mut env_paths = Vec::new();
        apply_host_env(
            &[("MODE".to_string(), "relative/whatever".to_string())],
            &paths,
            "test",
            &mut allow_env,
            &mut env_paths,
        );
        assert_eq!(
            allow_env,
            vec![("MODE".to_string(), "relative/whatever".to_string())]
        );
        assert!(env_paths.is_empty());
    }

    /// A path-valued variable whose value climbs with `..` is dropped, as a relative one is,
    /// whether sbx's environment or a `[plugin.<name>]` table set it. The control-plane check cannot
    /// place a `..` behind a missing component, and it is the user's own value, so it goes with its
    /// bind rather than refusing the plugin, and the plugin is never handed a path the cage lacks.
    #[test]
    fn a_path_valued_variable_that_climbs_is_dropped_like_a_relative_one() {
        const VAR: &str = "SBX_TEST_RESOLVER_CLIMBING_STORE";
        let climbing = "/srv/nope/../store";
        {
            let _lock = env_lock();
            let _var = EnvVar::set(VAR, climbing);
            assert_eq!(
                resolve_env_paths(&[VAR.to_string()]),
                Vec::<(String, String)>::new(),
                "a value read from sbx's environment is dropped"
            );
        }
        let (mut allow_env, mut env_paths) = (Vec::new(), Vec::new());
        apply_host_env(
            &[(VAR.to_string(), climbing.to_string())],
            &[VAR.to_string()],
            "test",
            &mut allow_env,
            &mut env_paths,
        );
        assert!(
            allow_env.is_empty() && env_paths.is_empty(),
            "a configured value is dropped with its bind: {allow_env:?} {env_paths:?}"
        );
    }

    /// Run alone by [`an_unbindable_value_is_named_on_its_warnings_own_line`]: the same relative
    /// value, carrying a line feed, from a `[plugin.<name>]` table and from sbx's environment.
    #[test]
    #[ignore = "run alone by the test that reads what it wrote"]
    fn an_unbindable_value_is_warned_about() {
        crate::testutil::when_run_alone(|_| {
            const VAR: &str = "SBX_TEST_RESOLVER_UNBINDABLE_LINE";
            let value = "relative\nsbx: note: forged";
            let (mut allow_env, mut env_paths) = (Vec::new(), Vec::new());
            apply_host_env(
                &[(VAR.to_string(), value.to_string())],
                &[VAR.to_string()],
                "test",
                &mut allow_env,
                &mut env_paths,
            );
            let _lock = env_lock();
            let _var = EnvVar::set(VAR, value);
            resolve_env_paths(&[VAR.to_string()]);
            Ok(())
        });
    }

    /// A path-valued variable's value is named in the warning that drops it, as the config or the
    /// environment spelled it, and a warning keeps line breaks: the value is written as an escape
    /// on the warning's own line, so a line feed in it cannot start a line that reads as sbx's.
    /// Read from what the two warnings wrote, in a process of their own.
    #[test]
    fn an_unbindable_value_is_named_on_its_warnings_own_line() {
        let ran = crate::testutil::run_alone(concat!(
            module_path!(),
            "::an_unbindable_value_is_warned_about"
        ));
        assert!(ran.ended_well(), "{}{}", ran.stdout, ran.stderr);
        assert_eq!(
            ran.stderr
                .matches("`relative\\x0asbx: note: forged`")
                .count(),
            2,
            "both warnings name the value as an escape: {}",
            ran.stderr
        );
        assert!(
            !ran.stderr
                .lines()
                .any(|line| line.starts_with("sbx: note: forged")),
            "a value started a line: {}",
            ran.stderr
        );
    }

    /// The same rule for a value that comes from a `[plugin.<name>]` table rather than from sbx's
    /// environment. Warning that the value is not bound and then passing the variable anyway would
    /// hand the plugin a relative path the cage does not have instead of leaving it to read its own
    /// default. A refused value does not fall back to the ambient one either: the config named it,
    /// so the ambient answer is not what was asked for.
    #[test]
    fn run_drops_a_relative_configured_path_variable_along_with_its_bind() {
        let Some(bwrap) = sandbox_prereqs() else {
            skip_incapable!("skipping resolver run: no bwrap or no capability-bearing userns");
            return;
        };
        const VAR: &str = "SBX_TEST_RESOLVER_CONFIGURED_STORE";
        let _lock = env_lock();
        let store = TmpDir::new();
        let (_dir, mut p) = fake_resolver_with(
            &format!("echo \"[${{{VAR}-unset}}]\""),
            SandboxGrant {
                allow_env_paths: vec![VAR.to_string()],
                ..SandboxGrant::default()
            },
        );
        // The ambient value is absolute and would be honoured on its own: what is under test is
        // that the configured one replaces it and is then refused, rather than either being kept.
        let _var = EnvVar::set(VAR, store.path());
        p.host.env = vec![(VAR.to_string(), "relative/store".to_string())];

        let out = run(&bwrap, &p, "test://x", &[]).expect("the resolver should run");
        assert_eq!(
            out.trim_end(),
            "[unset]",
            "a configured path that cannot be bound must not be passed either"
        );

        // The control: an absolute configured value is both bound and passed.
        // A configured value is TOML text, so the control needs a fixture path that is text too.
        let configured = store
            .path()
            .to_str()
            .expect("a configured path is TOML text, which a path that is not UTF-8 cannot be")
            .to_string();
        p.host.env = vec![(VAR.to_string(), configured.clone())];
        std::fs::write(store.join("entry"), "the-fixture-wrote-this").unwrap();
        let (_dir2, mut reader) = fake_resolver_with(
            &format!("cat \"${VAR}/entry\""),
            SandboxGrant {
                allow_env_paths: vec![VAR.to_string()],
                ..SandboxGrant::default()
            },
        );
        reader.host.env = vec![(VAR.to_string(), configured)];
        assert_eq!(
            run(&bwrap, &reader, "test://x", &[]).expect("the resolver should run"),
            "the-fixture-wrote-this"
        );
    }

    /// The line a missing program is told to be named by is one TOML reads as that plugin's table
    /// and that program: a name holding a `.` is quoted in both.
    #[test]
    fn a_missing_program_is_told_the_line_that_names_it() {
        for (name, program, table, key) in [
            ("ab", "sbx-none", "[plugin.ab]", "sbx-none"),
            ("a.b", "sbx.none", "[plugin.\"a.b\"]", "\"sbx.none\""),
        ] {
            let (_dir, mut p) = fake_resolver_with(
                "printf x",
                SandboxGrant {
                    programs: vec![program.to_string()],
                    ..SandboxGrant::default()
                },
            );
            p.name = name.to_string();
            let err = resolve_programs(&plan_for(&p, "test://x")).err();
            let said = err.expect("no such program").to_string();
            let line = format!("`{table} programs` as `{key} = \"nix:<attribute>\"`");
            assert!(said.contains(&line), "{said}");
        }
    }

    #[test]
    fn run_fails_closed_when_a_declared_program_is_not_on_the_path() {
        let Some(bwrap) = sandbox_prereqs() else {
            skip_incapable!("skipping resolver run: no bwrap or no capability-bearing userns");
            return;
        };
        let (_dir, p) = fake_resolver_with(
            "printf x",
            SandboxGrant {
                programs: vec!["sbx-no-such-program".to_string()],
                ..SandboxGrant::default()
            },
        );
        let err = run(&bwrap, &p, "test://x", &[]).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::NotFound);
        let msg = err.to_string();
        // The terminal state is BOTH answers exhausted, not just the `PATH` one: a program can
        // also come from `[plugin.<name>] programs`, provisioned ahead of a launch. Asserting
        // only the `PATH` half would keep this green while saying nothing about the branch it is
        // named for, since the fixture has no config entry either way.
        assert!(
            msg.contains("sbx-no-such-program"),
            "the refusal names the program: {msg}"
        );
        assert!(
            msg.contains("PATH"),
            "the refusal names the first place a program is looked for: {msg}"
        );
        assert!(
            msg.contains("has not been provisioned") && msg.contains("programs"),
            "the refusal names the second answer, and the config field that supplies it: {msg}"
        );
        assert!(
            msg.contains("build it with `sbx plugins upgrade "),
            "the refusal names the command that turns a configured program into a built one: {msg}"
        );
    }

    #[test]
    fn a_requisite_outside_the_store_is_refused_rather_than_bound() {
        assert_eq!(
            store_requisites("/nix/store/aaa-x\n/nix/store/bbb-y\n").unwrap(),
            vec![
                PathBuf::from("/nix/store/aaa-x"),
                PathBuf::from("/nix/store/bbb-y")
            ]
        );
        for bad in [
            "/etc",
            "/nix/store/",
            "/nix/store/..",
            "/nix/store/aaa-x/../../../etc",
            "nix/store/aaa-x",
            "/nix/storefront/aaa",
        ] {
            assert!(
                store_requisites(&format!("/nix/store/aaa-x\n{bad}\n")).is_err(),
                "{bad:?} was accepted"
            );
        }
    }

    #[test]
    fn a_state_directory_is_bound_only_when_it_is_ours_and_closed() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = TmpDir::new();
        let good = tmp.join("good");
        std::fs::create_dir(&good).unwrap();
        std::fs::set_permissions(&good, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert_eq!(check_state_dir(&good), Ok(()));

        let open = tmp.join("open");
        std::fs::create_dir(&open).unwrap();
        std::fs::set_permissions(&open, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(
            check_state_dir(&open).is_err(),
            "a 0755 directory was accepted"
        );

        let link = tmp.join("link");
        std::os::unix::fs::symlink(&good, &link).unwrap();
        assert!(check_state_dir(&link).is_err(), "a symlink was accepted");

        // Closed like a good directory, so only its type can refuse it.
        let file = tmp.join("file");
        std::fs::write(&file, b"").unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(check_state_dir(&file).is_err(), "a file was accepted");

        use std::os::unix::fs::MetadataExt;
        let root = Path::new("/");
        let owner = std::fs::metadata(root).unwrap().uid();
        if owner == std::fs::metadata(&good).unwrap().uid() {
            skip_incapable!("skipping the owner of a state directory: `/` is this user's here");
            return;
        }
        assert_eq!(
            check_state_dir(root),
            Err(format!("it is owned by uid {owner}")),
            "another user's directory"
        );
    }

    /// The check is wired into the launch: a state directory left open is refused before any cage.
    #[test]
    fn a_plugin_whose_state_directory_is_open_does_not_run() {
        use std::os::unix::fs::PermissionsExt;
        let Some(bwrap) = sandbox_prereqs() else {
            skip_incapable!("skipping resolver run: no bwrap or no capability-bearing userns");
            return;
        };
        let (_root, p) = installed_resolver(
            "printf ok",
            SandboxGrant {
                state: true,
                ..SandboxGrant::default()
            },
        );
        let state = state_dir(&p).expect("a state directory");
        std::fs::create_dir_all(&state).unwrap();
        std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o755)).unwrap();
        let err = run(&bwrap, &p, "test://x", &[]).expect_err("an open state directory ran");
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied, "{err}");
    }

    /// A plugin directory no install would have named — not UTF-8, outside the install-name rules,
    /// or opening on a `-` — is named in the remedy by its path, written out, to move out of the
    /// plugins directory by hand rather than as a word of a command.
    #[test]
    fn the_missing_program_refusal_names_a_directory_rm_cannot_take_by_its_path() {
        use std::os::unix::ffi::OsStrExt;
        let tmp = TmpDir::new();
        let mut wrong = Vec::new();
        for name in [
            &b"p\xff"[..],
            b"with space",
            b"a\nsbx: note: forged",
            b"-dash",
        ] {
            let dir = tmp.path().join(std::ffi::OsStr::from_bytes(name));
            std::fs::create_dir(&dir).unwrap();
            let plugin = plugin_in(
                &dir,
                SandboxGrant {
                    programs: vec!["sbx-no-such-program".to_string()],
                    ..SandboxGrant::default()
                },
            );
            let Err(err) = resolve_programs(&plan_for(&plugin, "test://x")) else {
                panic!("a program that is on neither PATH nor the store must fail closed");
            };
            let msg = err.to_string();
            let by_hand = format!(
                "by moving {} out of the plugins directory by hand",
                crate::diag::visible_path(&dir)
            );
            if !msg.contains(&by_hand)
                || msg.contains("`sbx plugins upgrade ")
                || !msg.contains("then installing the moved copy")
            {
                wrong.push(msg);
            }
        }
        assert!(wrong.is_empty(), "{wrong:#?}");
    }

    /// The refusal a launch raises for a program it cannot find names the command that builds one,
    /// and no other: an install over a name already taken is refused, and a removal would delete the
    /// private state the plugin kept.
    ///
    /// Driven through [`resolve_programs`] rather than a whole launch, so the wording is held on
    /// every host and not only on one where a cage can be built.
    #[test]
    fn the_missing_program_refusal_names_the_command_that_builds_it() {
        let dir = TmpDir::new();
        let plugin = plugin_in(
            dir.path(),
            SandboxGrant {
                programs: vec!["sbx-no-such-program".to_string()],
                ..SandboxGrant::default()
            },
        );
        let Err(err) = resolve_programs(&plan_for(&plugin, "test://x")) else {
            panic!("a program that is on neither PATH nor the store must fail closed");
        };
        assert_eq!(err.kind(), io::ErrorKind::NotFound);
        let msg = err.to_string();
        let dir_name = dir.path().file_name().and_then(|n| n.to_str()).unwrap();
        assert!(
            msg.contains(&format!("build it with `sbx plugins upgrade {dir_name}`")),
            "the refusal names the installed directory, which is the token the verb takes: {msg}"
        );
        for other in ["sbx plugins install", "sbx plugins rm"] {
            assert!(!msg.contains(other), "`{other}` is not the way: {msg}");
        }
    }

    #[test]
    fn run_returns_the_plugins_stdout_for_the_passed_ref() {
        let Some(bwrap) = sandbox_prereqs() else {
            skip_incapable!("skipping resolver run: no bwrap or no capability-bearing userns");
            return;
        };
        let (_dir, p) = fake_resolver("printf 'resolved:%s' \"$1\"");
        let out = run(&bwrap, &p, "test://hello", &[]).expect("the resolver should run");
        assert_eq!(out, "resolved:test://hello");
    }

    /// A value that is not UTF-8 is refused rather than read as best it can be: what would replace
    /// the bytes it cannot hold is a secret nobody has, sent in the place of the real one.
    #[test]
    fn a_value_that_is_not_utf8_is_refused_and_not_mended() {
        let Some(bwrap) = sandbox_prereqs() else {
            skip_incapable!("skipping resolver run: no bwrap or no capability-bearing userns");
            return;
        };
        let (_dir, p) = fake_resolver(r"printf 'a\377b'");
        let err = run(&bwrap, &p, "test://x", &[]).unwrap_err().to_string();
        assert_eq!(
            err,
            "the `test` resolver plugin produced output that is not valid UTF-8"
        );
    }

    // --- the deadline ---

    /// The base bound applies when the cage reaches nothing, and a reachable broker's own wait is
    /// added to it rather than compared against it.
    ///
    /// A resolver holding a broker socket is entitled to wait as long as that broker's manifest
    /// declares — a gpg-agent stopping at a pinentry answers when the person does — so a bound
    /// that ignored the brokers would kill a plugin behaving exactly as the manifest permits.
    #[test]
    fn a_reachable_brokers_own_wait_is_added_to_the_resolution_deadline() {
        assert_eq!(deadline_for(&[]), HOST_RESOLUTION_DEADLINE);

        let mut quick = standing("quick", "/run/quick.sock", &[]);
        quick.host_deadline = std::time::Duration::from_secs(5);
        let mut human = standing("gpg-agent", "/run/gpg.sock", &[]);
        human.host_deadline = std::time::Duration::from_secs(300);

        // The longest of them, and only once: the waits nest, they do not queue.
        assert_eq!(
            deadline_for(&[quick, human]),
            HOST_RESOLUTION_DEADLINE + std::time::Duration::from_secs(300)
        );
    }

    /// A deadline the kernel refuses to arm stops the process instead of running it unbounded.
    ///
    /// The process is the assertion that matters: the message could be produced while leaving it
    /// running, which is the outcome this branch exists to prevent. It is gone once the call
    /// returns, killed and reaped, and the elapsed time says it was not waited out instead: thirty
    /// seconds of `sleep` is what that would cost.
    #[test]
    fn a_deadline_that_cannot_be_armed_stops_the_process_instead_of_running_it_unbounded() {
        static STARTED: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        let started = std::time::Instant::now();
        let mut cmd = Command::new("/bin/sh");
        cmd.arg("-c").arg("sleep 30");
        let err = output_within_armed_by(
            &mut cmd,
            std::time::Duration::from_secs(30),
            "the probe",
            |pid| {
                STARTED.store(pid, std::sync::atomic::Ordering::SeqCst);
                Err(libc::EMFILE)
            },
        )
        .expect_err("an unbounded run must not happen");
        assert!(
            err.to_string().contains("the deadline could not be armed"),
            "{err}"
        );
        assert!(
            started.elapsed() < std::time::Duration::from_secs(10),
            "the process was waited out: {:?}",
            started.elapsed()
        );
        let pid = STARTED.load(std::sync::atomic::Ordering::SeqCst);
        assert_ne!(pid, 0, "the process was started");
        assert!(
            !Path::new(&format!("/proc/{pid}")).exists(),
            "the process was left behind"
        );
    }

    /// The call returns on time even though the pipe it was reading stays open.
    ///
    /// This is the property killing the process does *not* give: `sh` forks `sleep`, `sleep`
    /// inherits the descriptor, and killing the shell leaves the write end held for another thirty
    /// seconds. So the wait is what is bounded — the readers are abandoned where they stand — and
    /// the elapsed time is the only thing that says so: reading to EOF after the kill would take
    /// the full thirty seconds.
    #[test]
    fn a_command_whose_pipe_outlives_it_does_not_hold_the_call() {
        let started = std::time::Instant::now();
        let mut cmd = Command::new("/bin/sh");
        cmd.arg("-c").arg("sleep 30");
        let err = output_within(&mut cmd, std::time::Duration::from_millis(300), "the probe")
            .expect_err("a command past its deadline must not resolve");
        assert_eq!(err.kind(), io::ErrorKind::TimedOut, "{err}");
        assert!(err.to_string().contains("the probe"), "{err}");
        assert!(
            started.elapsed() < std::time::Duration::from_secs(10),
            "the call waited on a pipe nothing was going to close: {:?}",
            started.elapsed()
        );
    }

    /// A command that ended while something it started holds its output is not said to have been
    /// killed, and what it left goes with it when the caller gave it a group of its own.
    #[test]
    fn a_command_that_ended_with_its_output_held_open_is_told_apart_from_a_killed_one() {
        use std::os::unix::process::CommandExt as _;
        let dir = TmpDir::new();
        for grouped in [false, true] {
            let left = dir.join(if grouped { "grouped" } else { "alone" });
            let mut cmd = Command::new("/bin/sh");
            cmd.arg("-c").arg(format!(
                "sleep 60 & echo $! > {}; echo said",
                crate::testutil::sh_word(&left)
            ));
            if grouped {
                cmd.process_group(0);
            }
            let err = output_within(&mut cmd, std::time::Duration::from_secs(1), "the probe")
                .expect_err("its output never closed");
            assert_eq!(err.kind(), io::ErrorKind::TimedOut, "{err}");
            assert!(err.to_string().contains("kept its output open"), "{err}");
            assert!(!err.to_string().contains("killed"), "{err}");
            let pid: u32 = std::fs::read_to_string(&left)
                .expect("the pid it left")
                .trim()
                .parse()
                .expect("a pid");
            let gone = (0..100).any(|_| {
                std::thread::sleep(std::time::Duration::from_millis(20));
                !crate::session::pid_is_live(pid)
            });
            assert_eq!(gone, grouped, "what the command started");
            // SAFETY: the `sleep` this test started, still alive when it was not ended above.
            if !gone {
                unsafe { libc::kill(pid as libc::pid_t, libc::SIGKILL) };
            }
        }
    }

    /// An answer that could not be read is an error, never the empty answer a caller takes for a
    /// value that is not there.
    #[test]
    fn a_read_that_fails_is_not_an_empty_answer() {
        struct Fails;
        impl io::Read for Fails {
            fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
                Err(io::Error::from_raw_os_error(libc::EIO))
            }
        }
        let soon = || std::time::Duration::from_secs(10);
        let (tx, rx) = std::sync::mpsc::channel();
        drain(Fails, true, tx.clone());
        drain(&b"said"[..], false, tx);
        let got = collect(&rx, soon);
        assert_eq!(got.answer.unwrap_err().raw_os_error(), Some(libc::EIO));
        assert_eq!((got.stderr, got.read_both), (b"said".to_vec(), true));
        // A reader that ended without sending anything.
        let (tx, rx) = std::sync::mpsc::channel();
        drop(tx);
        assert!(collect(&rx, soon).answer.is_err());
    }

    /// A command that outlives its deadline is killed, not merely left behind.
    ///
    /// Separate from the bound on the wait, because the two are independent: the call returns by
    /// abandoning its readers, which it would do even if nothing were signalled. The marker is
    /// what measures the kill — the command ignores SIGTERM and would write it a second later, so
    /// a signal that can be caught, or no signal at all, leaves the file behind.
    #[test]
    fn a_command_that_outlives_its_deadline_is_killed_rather_than_left_running() {
        let dir = TmpDir::new();
        let marker = dir.join("survived");
        let mut cmd = Command::new("/bin/sh");
        cmd.arg("-c").arg(format!(
            "trap '' TERM; sleep 2; : > {}",
            crate::testutil::sh_word(&marker)
        ));
        output_within(&mut cmd, std::time::Duration::from_millis(300), "the probe")
            .expect_err("a command past its deadline must not resolve");

        // Past the moment the command would have reached its own write, had it lived.
        std::thread::sleep(std::time::Duration::from_secs(3));
        assert!(
            !marker.exists(),
            "the command outlived its deadline instead of being killed"
        );
    }

    /// An answer past the ceiling is refused, and refused rather than truncated: what the command
    /// wrote is the secret, and half a secret is not a smaller secret.
    ///
    /// The elapsed bound is part of the assertion. Stopping the read without closing the pipe
    /// would leave the command blocked on a buffer nobody drains, and the refusal would arrive as
    /// a timeout ten minutes later instead; here the deadline is thirty seconds, so a refusal that
    /// came from the clock rather than from the ceiling would take thirty.
    #[test]
    fn an_answer_past_the_ceiling_is_refused_rather_than_truncated() {
        let started = std::time::Instant::now();
        let mut cmd = Command::new("/bin/sh");
        cmd.arg("-c").arg(format!(
            "dd if=/dev/zero bs=1024 count={} 2>/dev/null",
            MAX_RESOLUTION_BYTES / 1024 + 64
        ));
        let err = output_within(&mut cmd, std::time::Duration::from_secs(30), "the probe")
            .expect_err("an answer past the ceiling must not resolve");
        assert!(
            err.to_string()
                .contains(&format!("more than {MAX_RESOLUTION_BYTES} bytes")),
            "{err}"
        );
        assert_ne!(
            err.kind(),
            io::ErrorKind::TimedOut,
            "refused by the clock: {err}"
        );
        assert!(
            started.elapsed() < std::time::Duration::from_secs(10),
            "the writer blocked on a pipe that was never closed: {:?}",
            started.elapsed()
        );
    }

    /// The negative control for the ceiling: an answer sitting exactly on it still reads, whole.
    #[test]
    fn an_answer_at_the_top_of_the_ceiling_still_reads() {
        let mut cmd = Command::new("/bin/sh");
        cmd.arg("-c").arg(format!(
            "dd if=/dev/zero bs=1024 count={} 2>/dev/null",
            MAX_RESOLUTION_BYTES / 1024
        ));
        let out = output_within(&mut cmd, std::time::Duration::from_secs(30), "the probe")
            .expect("an answer at the ceiling resolves");
        assert_eq!(out.stdout.len(), MAX_RESOLUTION_BYTES);
    }

    /// A chatty *stderr* is a diagnostic, not an answer: it stops at the ceiling and the run still
    /// resolves. It is already cut to one bounded line before anything reads it, so the only thing
    /// at stake here is how much sbx holds while doing that.
    #[test]
    fn a_flood_of_diagnostics_is_capped_without_failing_the_run() {
        let mut cmd = Command::new("/bin/sh");
        cmd.arg("-c").arg(format!(
            "printf resolved; dd if=/dev/zero bs=1024 count={} >&2 2>/dev/null",
            MAX_RESOLUTION_BYTES / 1024 + 64
        ));
        let out = output_within(&mut cmd, std::time::Duration::from_secs(30), "the probe")
            .expect("a chatty run still resolves");
        assert_eq!(String::from_utf8_lossy(&out.stdout), "resolved");
        assert!(
            out.stderr.len() <= MAX_RESOLUTION_BYTES + 1,
            "{}",
            out.stderr.len()
        );
    }

    /// The negative control: a command that answers keeps its output, and neither pipe is lost.
    ///
    /// It also pins the stdio the helper sets. `spawn` inherits all three descriptors where
    /// `output` captures two and closes one, so a helper built on the first has to say so — a
    /// resolver's stdout is the secret, and inheriting it would print the value instead of
    /// returning it.
    #[test]
    fn a_command_that_answers_within_its_deadline_keeps_its_output() {
        let mut cmd = Command::new("/bin/sh");
        cmd.arg("-c").arg("printf out; printf err >&2");
        let out = output_within(&mut cmd, std::time::Duration::from_secs(30), "the probe")
            .expect("a command inside its deadline resolves");
        assert!(out.status.success());
        assert_eq!(String::from_utf8_lossy(&out.stdout), "out");
        assert_eq!(String::from_utf8_lossy(&out.stderr), "err");
    }

    /// A resolver plugin that never answers is killed, and the cage goes down with it.
    ///
    /// The plugin writes into the one path that survives its own run — the state directory — a
    /// second after the deadline, and ignores SIGTERM on the way. So the marker is a fact about
    /// the whole cage: it appears if the plugin was not signalled, if it was signalled with
    /// something it could catch, or if killing the process sbx spawned left the pid namespace
    /// standing. sbx sees only its own child; this is how the rest of the cage is measured.
    #[test]
    fn a_resolver_that_never_answers_is_killed_and_the_cage_with_it() {
        let Some(bwrap) = sandbox_prereqs() else {
            skip_incapable!("skipping resolver run: no bwrap or no capability-bearing userns");
            return;
        };
        let (root, p) = installed_resolver(
            "trap '' TERM\nsleep 2\n: > \"$SBX_PLUGIN_STATE/survived\"",
            SandboxGrant {
                state: true,
                ..SandboxGrant::default()
            },
        );
        let marker = root.join("plugin-state").join("stateful").join("survived");
        let started = std::time::Instant::now();
        let err = run_within(
            &bwrap,
            &p,
            "test://x",
            &[],
            std::time::Duration::from_millis(500),
            // The built-in ceilings, said here rather than read off this machine's own global
            // config: what bounds the cage under test is the test's own choice.
            &crate::sandbox::cgroup::Limits::default(),
        )
        .expect_err("a plugin past its deadline must not resolve");
        assert_eq!(err.kind(), io::ErrorKind::TimedOut, "{err}");
        assert!(err.to_string().contains("test"), "{err}");
        assert!(
            started.elapsed() < std::time::Duration::from_secs(10),
            "the call waited the plugin out rather than returning: {:?}",
            started.elapsed()
        );

        // Past the moment the plugin would have reached its own write, had the cage lived.
        std::thread::sleep(std::time::Duration::from_secs(3));
        assert!(
            !marker.exists(),
            "the plugin outlived its deadline inside a cage that was not torn down"
        );
    }

    #[test]
    fn run_fails_closed_on_a_nonzero_exit_folding_stderr_not_stdout() {
        let Some(bwrap) = sandbox_prereqs() else {
            skip_incapable!("skipping resolver run: no bwrap or no capability-bearing userns");
            return;
        };
        // prints a plaintext to stdout but exits non-zero — the error must fold stderr, never stdout
        let (_dir, p) = fake_resolver("printf 'the-secret' ; echo 'boom: no key' >&2 ; exit 7");
        let err = run(&bwrap, &p, "test://x", &[]).unwrap_err().to_string();
        assert!(
            err.contains("test") && err.contains("boom: no key"),
            "{err}"
        );
        assert!(
            !err.contains("the-secret"),
            "stdout must never leak into the error: {err}"
        );
    }

    #[test]
    fn run_returns_empty_for_a_clean_absent_so_the_caller_can_fall_through() {
        let Some(bwrap) = sandbox_prereqs() else {
            skip_incapable!("skipping resolver run: no bwrap or no capability-bearing userns");
            return;
        };
        // exit 0, nothing on stdout — the contract's "absent"; the caller's classify_value turns
        // this empty string into a fall-through to the next source.
        let (_dir, p) = fake_resolver("exit 0");
        assert_eq!(
            run(&bwrap, &p, "test://x", &[]).expect("absent is exit 0"),
            ""
        );
    }

    // --- what a plugin is allowed to say -------------------------------------------

    #[test]
    fn a_run_that_resolved_a_value_never_repeats_its_stderr() {
        // The load-bearing half: a plugin that logged the secret to stderr must not have it echoed
        // back at the user just because it was chatty. The trailing newline case matters too — the
        // caller strips one before classifying, so "resolved" must be read the same way here.
        assert_eq!(
            absent_detail("the-secret", b"debug: opened the vault"),
            None
        );
        assert_eq!(absent_detail("the-secret\n", b"debug: the-secret"), None);
    }

    #[test]
    fn a_run_that_resolved_nothing_relays_the_plugins_account() {
        assert_eq!(
            absent_detail("", b"entry 'agents/githb' is not in the vault\n"),
            Some("entry 'agents/githb' is not in the vault".to_string())
        );
        // A bare line ending is the same "absent" the caller sees, so the plugin still gets a voice.
        assert_eq!(
            absent_detail("\n", b"the `password` field is empty"),
            Some("the `password` field is empty".to_string())
        );
    }

    #[test]
    fn an_absent_run_from_a_silent_plugin_says_nothing() {
        // Nothing to relay must stay nothing — never an empty `resolved nothing:` line.
        assert_eq!(absent_detail("", b""), None);
        assert_eq!(absent_detail("", b"  \n \t "), None);
    }

    #[test]
    fn a_relayed_diagnostic_is_one_bounded_line() {
        // A plugin's text reaches a terminal: no escape may survive to drive it, and no newline may
        // forge a second diagnostic line.
        let out = one_line_detail(b"\x1b[31mred\x1b[0m\nsecond line");
        assert!(!out.contains('\u{1b}'), "{out}");
        assert!(!out.contains('\n'), "{out}");
        assert_eq!(out, "[31mred [0m second line");

        let long = one_line_detail(&b"a".repeat(DETAIL_MAX * 2));
        assert_eq!(long.chars().count(), DETAIL_MAX);
        assert!(long.ends_with('…'), "{long}");
    }

    /// A character that reorders the line it sits in is not a control character, so the fold names
    /// it apart: a relayed diagnostic may not turn the words after it around. The fold alone keeps
    /// the whole text, which is what a caller that needs the end of it relies on.
    #[test]
    fn a_relayed_diagnostic_cannot_reorder_its_line_and_is_cut_only_by_the_detail() {
        let raw = "key \u{202e}deliberate\u{202c} and \u{2066}isolated\u{2069} \u{200f}mark";
        for out in [one_line(raw.as_bytes()), one_line_detail(raw.as_bytes())] {
            assert!(!out.chars().any(crate::diag::reorders), "{out:?}");
            assert_eq!(out, "key deliberate and isolated mark");
        }

        let long = one_line(&b"a ".repeat(DETAIL_MAX * 2));
        assert_eq!(long.chars().count(), DETAIL_MAX * 4 - 1, "{long}");
    }

    #[test]
    fn run_returns_the_value_of_a_chatty_plugin_untouched() {
        let Some(bwrap) = sandbox_prereqs() else {
            skip_incapable!("skipping resolver run: no bwrap or no capability-bearing userns");
            return;
        };
        // A plugin that logs while it resolves. The value comes back verbatim, and the run is not
        // an absent — so the runner stays silent about that stderr rather than repeating a line in
        // which a careless plugin put the plaintext.
        let (_dir, p) = fake_resolver("printf 'the-secret' ; echo 'debug: the-secret' >&2");
        assert_eq!(
            run(&bwrap, &p, "test://x", &[]).expect("the resolver should run"),
            "the-secret"
        );
    }

    #[test]
    fn run_sanitizes_the_stderr_it_folds_into_an_error() {
        let Some(bwrap) = sandbox_prereqs() else {
            skip_incapable!("skipping resolver run: no bwrap or no capability-bearing userns");
            return;
        };
        let (_dir, p) = fake_resolver("printf 'boom\\033[2J\\nsbx: fake line' >&2 ; exit 3");
        let err = run(&bwrap, &p, "test://x", &[]).unwrap_err().to_string();
        assert!(err.contains("boom"), "{err}");
        assert!(
            !err.contains('\u{1b}'),
            "no escape reaches the terminal: {err}"
        );
        assert!(!err.contains('\n'), "no forged second line: {err}");
    }

    #[test]
    fn run_refuses_a_group_writable_executable() {
        let Some(bwrap) = sandbox_prereqs() else {
            skip_incapable!("skipping resolver run: no bwrap or no capability-bearing userns");
            return;
        };
        let (_dir, p) = fake_resolver("printf x");
        std::fs::set_permissions(&p.exec, std::fs::Permissions::from_mode(0o775)).unwrap();
        let err = run(&bwrap, &p, "test://x", &[]).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
        assert!(err.to_string().contains("group or other"), "{err}");
    }

    /// Every path a resolver message names is written out, so a line feed in it cannot start a
    /// line that reads as sbx's: the plugin's executable and directory name, which a hand-placed
    /// tree chooses, its state directory under the data directory, which the environment names, a
    /// `PATH` entry a program is found in, a store path and the `nix-store` binary. One row per
    /// site, each message built by the code that builds it, every row judged before failing.
    #[test]
    fn every_path_a_resolver_message_names_is_written_out() {
        const FORGED: &str = "sbx: note: forged";
        let tmp = TmpDir::new();
        let odd = |name: &str| tmp.path().join(format!("{name}\n{FORGED}"));
        let refused =
            |r: io::Result<SandboxSpec>| r.err().map(|e| e.to_string()).unwrap_or_default();
        // A plugin installed under `data`: an executable a runner accepts, its state asked for.
        let stateful = |data: &Path| {
            let dir = data.join("plugins").join("p");
            std::fs::create_dir_all(&dir).unwrap();
            let p = plugin_in(
                &dir,
                SandboxGrant {
                    state: true,
                    ..SandboxGrant::default()
                },
            );
            std::fs::write(&p.exec, "#!/bin/sh\n").unwrap();
            std::fs::set_permissions(&p.exec, std::fs::Permissions::from_mode(0o755)).unwrap();
            p
        };

        let exec_dir = odd("exec");
        std::fs::create_dir(&exec_dir).unwrap();
        let open_exec = plugin_in(&exec_dir, SandboxGrant::default());
        std::fs::write(&open_exec.exec, "#!/bin/sh\n").unwrap();
        std::fs::set_permissions(&open_exec.exec, std::fs::Permissions::from_mode(0o775)).unwrap();

        let blocked = odd("blocked");
        let unmade = stateful(&blocked);
        std::fs::write(blocked.join("plugin-state"), b"").unwrap();

        let open = stateful(&odd("open"));
        let state = state_dir(&open).expect("a state directory");
        std::fs::create_dir_all(&state).unwrap();
        std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o755)).unwrap();

        let missing = plugin_in(
            &odd("hand-placed"),
            SandboxGrant {
                programs: vec!["sbx-no-such-program".to_string()],
                ..SandboxGrant::default()
            },
        );

        let store_path = PathBuf::from(format!("/nix/store/aaa-x\n{FORGED}/bin/x"));
        let queried = |nix_store: Option<PathBuf>, program: &Path| {
            nix_closure(nix_store, program, None)
                .err()
                .map(|e| e.to_string())
                .unwrap_or_default()
        };

        let said = [
            (
                "an executable refused",
                "refusing to run the plugin ",
                refused(cage_spec_for(&plan_for(&open_exec, "test://x"))),
            ),
            (
                "a state directory not made",
                "could not create the state directory",
                refused(cage_spec_for(&plan_for(&unmade, "test://x"))),
            ),
            (
                "a state directory refused",
                "refusing the state directory",
                refused(cage_spec_for(&plan_for(&open, "test://x"))),
            ),
            (
                "a program on neither PATH nor the store",
                "has not been provisioned",
                resolve_programs(&plan_for(&missing, "test://x"))
                    .err()
                    .map(|e| e.to_string())
                    .unwrap_or_default(),
            ),
            (
                "no nix-store to read a closure with",
                "is a nix store path",
                queried(None, &store_path),
            ),
            (
                "a nix-store that cannot run",
                "could not run ",
                queried(
                    Some(odd("engine").join("nix-store")),
                    Path::new("/nix/store/aaa-x/bin/x"),
                ),
            ),
            (
                "a closure nix-store could not read",
                "could not read the store paths",
                queried(Some(PathBuf::from("/bin/false")), &store_path),
            ),
            (
                "a PATH candidate passed over",
                "ignoring ",
                passed_over(&odd("passed").join("x"), "x", "world-writable"),
            ),
            (
                "a PATH candidate preferred",
                "rather than",
                preferred_over("x", &odd("loadable").join("x"), &odd("first").join("x")),
            ),
            (
                "a program outside the userland",
                "outside the host userland",
                outside_userland("x", &odd("outside").join("x")),
            ),
        ];
        let mut failures = Vec::new();
        for (site, phrase, message) in &said {
            if !message.contains(phrase) {
                failures.push(format!("{site}: not reached, got {message:?}"));
            } else if message.lines().any(|line| line.starts_with(FORGED)) {
                failures.push(format!("{site}: starts a line of its own: {message:?}"));
            }
        }
        assert!(failures.is_empty(), "{}", failures.join("\n"));
    }
}

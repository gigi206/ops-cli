//! The declarative description of a sandbox and the invariants enforced when one
//! is built.
//!
//! The Spec is the single source of truth for everything the sandbox exposes;
//! [`super::argv::to_argv`] turns it into a bubblewrap argv as a pure function.
//! Construction goes through [`SandboxSpec::new`], which fails closed: it refuses
//! a spec it could not launch safely. The mandatory hardening (cleared
//! environment, all namespaces incl. pid, dropped capabilities, fresh session)
//! is deliberately *not* expressed here as toggleable state — it is emitted
//! unconditionally by `to_argv`, so an unhardened sandbox is unrepresentable.
//! [`SandboxSpec::dies_with_launcher`] is the one hardening flag that is a field, and it is
//! here precisely because it is not a removal: `--die-with-parent` names a *relationship*
//! to a supervising process, so the one launch that has no such process cannot be described
//! without it.

use std::ffi::OsString;
use std::path::{Path, PathBuf};

/// One filesystem exposure inside the sandbox. The set of `Mount`s is the *only*
/// source of filesystem visibility: the sandbox starts from nothing, so a path
/// absent from this list is absent from the sandbox.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Mount {
    /// Host `src` visible read-only at `dest`. Read-only protects integrity, not
    /// confidentiality — a secret must be *absent*, not merely read-only.
    RoBind { src: PathBuf, dest: PathBuf },
    /// Like [`Mount::RoBind`] but a missing `src` is skipped rather than fatal —
    /// for host paths that may legitimately be absent (TLS certs, `resolv.conf`).
    RoBindTry { src: PathBuf, dest: PathBuf },
    /// Host `src` visible read-write at `dest`. The work surface (project, home).
    Bind { src: PathBuf, dest: PathBuf },
    /// A symlink created at `dest` pointing at `target`, resolved inside the
    /// sandbox.
    Symlink { target: PathBuf, dest: PathBuf },
    /// A fresh procfs at `dest`.
    Proc { dest: PathBuf },
    /// A minimal device tree at `dest` (null/zero/urandom/tty…), never the host's.
    Dev { dest: PathBuf },
    /// A host device node (or a directory of them) bound at `dest` **with device access** — the
    /// escape hatch a [`Mount::Dev`] tree deliberately lacks. Emitted only from a trusted
    /// `[devices] allow`, and only *after* the [`Mount::Dev`] that sets up the minimal `/dev`, so it
    /// layers a real device (`/dev/dri`, `/dev/kvm`, `/dev/net/tun`) over the hostless default. A
    /// `-try` mount: a source absent on this host is skipped, so a portable profile still launches.
    DevBind { src: PathBuf, dest: PathBuf },
    /// A fresh, private tmpfs at `dest`.
    Tmpfs { dest: PathBuf },
    /// A copy of the file open as descriptor `fd` in the launcher, readable and executable at
    /// `dest`: what runs a program no path names any more (its file deleted since it was opened).
    /// The descriptor must reach bwrap: the command is handed it
    /// ([`super::argv::CageCommand::hand`]), which hands it on to the exec.
    Copy {
        fd: std::os::fd::RawFd,
        dest: PathBuf,
    },
}

impl Mount {
    /// The in-cage destination this mount occupies; every variant has exactly one.
    ///
    /// Read by the distribution-userland filter, which drops the synthetic FHS an image supplies
    /// itself, by the task engine building a task cage's mounts, and by the test that pins the
    /// structural-mount destination list against what `assemble` emits.
    pub(crate) fn dest(&self) -> &std::path::Path {
        match self {
            Mount::RoBind { dest, .. }
            | Mount::RoBindTry { dest, .. }
            | Mount::Bind { dest, .. }
            | Mount::Symlink { dest, .. }
            | Mount::Proc { dest }
            | Mount::Dev { dest }
            | Mount::DevBind { dest, .. }
            | Mount::Tmpfs { dest }
            | Mount::Copy { dest, .. } => dest,
        }
    }
}

/// Network posture at the namespace level: the cage either shares the host network or gets a fresh
/// empty netns. The egress allowlist (a filtering posture) is built ON `Isolated` — the cage's only
/// egress is then a bound Unix socket to the host MITM proxy, where the filtering actually lives (see
/// the `Isolated` variant), so this enum stays the two namespace choices, not the policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum NetPolicy {
    /// Keep the host network namespace — no network isolation (the `network = "shared"` posture).
    Shared,
    /// A fresh, empty network namespace. Used by `network = "none"` (no connectivity at all) and
    /// as the substrate for the egress allowlist — under a filtering posture the cage's only egress
    /// is a bound Unix socket to the host MITM proxy, so the filtering lives in that proxy, not in
    /// the netns.
    Isolated,
}

/// How the sandbox's terminal session is established. Both options keep the
/// sandbox unable to reach the *launching* terminal — they differ only in how.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TerminalPolicy {
    /// bubblewrap starts a fresh session (`--new-session`, a fresh `setsid`). The
    /// sandbox ends up with no controlling terminal, which blocks terminal
    /// injection (`TIOCSTI`) but also leaves no job control — right for a
    /// non-interactive command.
    NewSession,
    /// The launcher hands the sandbox a *private* controlling terminal: a pty
    /// whose master only the launcher holds. Job control works inside, and the
    /// launching terminal stays unreachable (it is not the sandbox's terminal,
    /// and the master is never bound in). `--new-session` is therefore *omitted*
    /// — it would `setsid` away from that private terminal — so this is only safe
    /// when the launcher actually provides the pty.
    PrivateTty,
}

/// Why a [`SandboxSpec`] could not be built. Construction fails closed rather
/// than launch something underspecified.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum SpecError {
    /// `workdir` was not absolute; bubblewrap's `--chdir` needs an absolute path
    /// that exists inside the sandbox.
    WorkdirNotAbsolute(PathBuf),
    /// `cmd` was empty; there would be nothing to exec.
    EmptyCommand,
}

/// A fully-resolved, declarative description of one sandbox. Built only through
/// [`SandboxSpec::new`]; [`super::argv::to_argv`] is a pure function of it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SandboxSpec {
    /// Working directory inside the sandbox; must be absolute.
    pub(super) workdir: PathBuf,
    /// The sandbox's entire filesystem exposure, in apply order (a later mount
    /// shadows an earlier one at the same path, so the order is load-bearing).
    pub(super) mounts: Vec<Mount>,
    /// Variables to set *after* the environment is cleared, in declaration
    /// order. The clear itself is unconditional, so nothing leaks in by
    /// inheritance.
    ///
    /// None of it appears in bubblewrap's argument list. A process's arguments are world-readable
    /// (`/proc/<pid>/cmdline` is mode `444`) while its environment is not (`400`), so every variable
    /// reaches bwrap through `--args` on an anonymous in-memory file and only a descriptor number is
    /// ever visible to another uid.
    pub(super) env: Vec<(String, String)>,
    /// Credentials sbx resolved for this cage, kept apart from [`SandboxSpec::env`] for one reason:
    /// they are applied **before** it. A credential that took the name of the cage's own plumbing
    /// (`PATH`, `HOME`) must lose to the plumbing, not displace it — a name declared as both is
    /// refused where the two are declared. Both travel the same way, on the same descriptor.
    pub(super) secret_env: Vec<(String, String)>,
    /// Whether the host network is shared or fully cut off.
    pub(super) net: NetPolicy,
    /// How the terminal session is established. [`SandboxSpec::new`] defaults it
    /// to [`TerminalPolicy::NewSession`]; the pty supervisor opts into
    /// [`TerminalPolicy::PrivateTty`] via [`SandboxSpec::with_private_tty`].
    pub(super) terminal: TerminalPolicy,
    /// The program and its arguments; `cmd[0]` is the executable.
    pub(super) cmd: Vec<OsString>,
    /// The cage's readable name slug (the app or project the launch is for), shown on
    /// every face a cage surfaces through — the systemd scope, the in-cage hostname, the
    /// session listing. [`SandboxSpec::new`] defaults it to `cage`; the real launch path
    /// sets it via [`SandboxSpec::with_cage_slug`].
    pub(super) cage_slug: String,
    /// The relaxation of the mandatory seccomp denylist, from a trusted `[seccomp] allow`.
    ///
    /// [`SandboxSpec::new`] defaults it to empty — the full mandatory denylist, identical to a
    /// cage with no `[seccomp]` config; the launch path sets a non-empty one via
    /// [`SandboxSpec::with_seccomp`]. Read by [`super::argv::compose`], which compiles the filters
    /// and prepends them as `--add-seccomp-fd` descriptors, and not by [`super::argv::to_argv`],
    /// which stays a pure function of the rest of this type.
    pub(super) seccomp: super::seccomp::SeccompPolicy,
    /// When set, the cage's network namespace — still bwrap's own, from `--unshare-net` — is
    /// configured by the netns holder before the cage's command runs. A graphical app under an
    /// isolated netns (empty except loopback) sees itself as *offline* — Chromium's connectivity
    /// detection reports "no network interface" for a loopback-only namespace — so a black-hole
    /// `dummy0` is added purely to make it report online; egress stays forced through the proxy on
    /// loopback (the dummy has no route). Some means the launch is holder-wrapped; None is the
    /// ordinary path. The argv bwrap is given is the same either way. See [`NetnsDummy`].
    pub(super) netns_dummy: Option<NetnsDummy>,
    /// The resource-limit decision the launch already took, when it took one
    /// ([`super::cgroup::Scope`]). The launch path decides once, names the properties in the
    /// in-cage contract, and sets it here via [`SandboxSpec::with_limit_scope`] so the cage is
    /// wrapped in the same answer; `None`, the default, has the launcher decide for itself.
    pub(super) limit_scope: Option<super::cgroup::Scope>,
    /// Whether bwrap is given `--die-with-parent`, which arms `PR_SET_PDEATHSIG` so the cage cannot
    /// outlive the process supervising it. True for every launch but one, and
    /// [`SandboxSpec::outliving_its_launcher`] is the only thing that clears it.
    ///
    /// The exception is a detached launch with no guard, where the daemon `exec`s bwrap in place
    /// rather than supervising it. bwrap then inherits the daemon's parent — the short-lived
    /// launcher that reports the session id and exits — so the flag names a process whose whole
    /// purpose is to go away, and `--detach` promises the cage outlives exactly that. Whether the
    /// signal fires is a race between the launcher's exit and bwrap's `prctl`: measured on this
    /// host, a launcher still alive at that instant kills the session the moment it exits, four
    /// times out of four, while the ordinary ordering (launcher gone first, cage reparented to the
    /// user's subreaper) leaves it running. The supervised branch keeps the flag, and must: there
    /// the daemon is a real long-lived parent whose death should cascade.
    pub(super) dies_with_launcher: bool,
    /// Whether the cage is mapped to uid 0 **inside its own user namespace** (`--uid 0 --gid 0`).
    ///
    /// False for every launch, which keeps the same-uid model the rest of this type is built
    /// around: a process in the cage runs as the invoking user, so what it may touch on a bind is
    /// what that user may touch.
    ///
    /// True only for a `[distro] run` build, and there because a distribution's own package tools
    /// refuse to run otherwise: `dpkg` exits with "requested operation requires superuser
    /// privilege" on a `geteuid()` check, before touching anything. It buys no privilege on the
    /// host — the mapping is inside an unprivileged user namespace, so uid 0 there is the invoking
    /// user outside, and a file the build writes is owned by that user. Exactly one uid can be
    /// mapped without a setuid helper, so it is 0 and nothing else: a package that insists on
    /// giving a file to some *other* uid still fails, and fails saying so.
    pub(super) as_root: bool,
    /// The sources of the config-declared binds, each already open, so bwrap mounts what was opened
    /// rather than what the path names when it gets there ([`HeldSource`]). Empty for every cage
    /// but the launch's own, and on a bubblewrap with no `--bind-fd`, where the bind goes by path.
    pub(super) held_sources: Vec<HeldSource>,
    /// The `[fs]` mounts, and the sockets of brokers, to lay again in the running cage when the host
    /// takes one off ([`super::maskkeeper`]). Empty for a cage that has none, and for one no launch
    /// waits beside.
    pub(super) kept_masks: Vec<super::maskkeeper::KeptMask>,
}

/// One config-declared bind's source, held open by `O_PATH` from the moment the launch resolved it.
///
/// A path is looked up again by whoever opens it, and the bind sources sbx exposes to a swap are the
/// ones whose parents a concurrent cage can write: in that cage's project, one of its read-write
/// binds or its mise pool. A source inside the launching cage's own project is not among them, the
/// project's mount covering its bind. Between the config load that canonicalised the path and
/// bubblewrap's own mount, a cage could replace a parent with a link to somewhere else, and the bind
/// would mount that. Held here, the source is the object the launch opened with every link refused
/// ([`super::cagedir::hold_entry_beneath`]), and bwrap is handed the descriptor (`--bind-fd`,
/// `--ro-bind-fd`). It looks up where that object is when it sets the cage up and mounts that path,
/// checking from 0.10.0 that what it mounted is the object, and closes the descriptor before the
/// cage's command runs. The cage then checks each one it sees again, before anything else runs in
/// it ([`super::binds::held_source_check`]).
///
/// Compared by path and by the descriptor it shares, so a spec stays comparable: two specs hold the
/// same sources when they hold the same open objects, not merely equal names.
#[derive(Debug, Clone)]
pub(crate) struct HeldSource {
    /// The canonical host path of the bind, the `src` of its [`Mount`].
    pub(super) path: PathBuf,
    /// Where the cage finds it, the `dest` of its [`Mount`]: the path itself for a config bind.
    pub(super) dest: PathBuf,
    /// The source, open by `O_PATH`.
    pub(super) fd: std::sync::Arc<std::os::fd::OwnedFd>,
}

impl HeldSource {
    /// Hold `fd` as the source of the bind at `path`, which the cage finds at that same path.
    pub(crate) fn new(path: PathBuf, fd: std::os::fd::OwnedFd) -> Self {
        Self::mounted_at(path.clone(), path, fd)
    }

    /// Hold `fd` as the source of the bind from the host's `path` to the cage's `dest`.
    pub(crate) fn mounted_at(path: PathBuf, dest: PathBuf, fd: std::os::fd::OwnedFd) -> Self {
        Self {
            path,
            dest,
            fd: std::sync::Arc::new(fd),
        }
    }

    /// The canonical host path of the bind.
    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    /// Where the cage finds the bind.
    pub(crate) fn dest(&self) -> &Path {
        &self.dest
    }

    /// The held object's device and inode, as `stat -c %d:%i` prints them for the path it is
    /// mounted at.
    pub(crate) fn identity(&self) -> std::io::Result<String> {
        use std::os::fd::AsRawFd;

        let mut st = std::mem::MaybeUninit::<libc::stat>::uninit();
        // SAFETY: `fd` is an open descriptor this source owns, and `st` is written only on success,
        // which the return value reports.
        if unsafe { libc::fstat(self.fd.as_raw_fd(), st.as_mut_ptr()) } < 0 {
            return Err(std::io::Error::last_os_error());
        }
        // SAFETY: `fstat` returned success, so `st` is initialised.
        let st = unsafe { st.assume_init() };
        Ok(format!("{}:{}", st.st_dev, st.st_ino))
    }
}

impl PartialEq for HeldSource {
    fn eq(&self, other: &Self) -> bool {
        self.path == other.path
            && self.dest == other.dest
            && std::sync::Arc::ptr_eq(&self.fd, &other.fd)
    }
}

impl Eq for HeldSource {}

/// The netns-holder wiring for a cage that needs a `dummy0` interface (see
/// [`SandboxSpec::netns_dummy`]): the path to sbx's own binary (the `__netns-holder` subcommand),
/// resolved once at build time, and the tap's wiring. A launch runs the holder through a descriptor
/// on the running build instead ([`crate::sandbox::netns::behind_holder`]); the path is what runs it
/// when no descriptor is handed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct NetnsDummy {
    /// Absolute path to sbx's own binary, invoked as `<exe> __netns-holder … -- <bwrap> <args…>` only
    /// when no descriptor on the running build was handed to the holder's command.
    pub(super) holder_exe: PathBuf,
    /// What the holder needs to stand the transparent-capture tap up inside the namespace it
    /// creates, or `None` to leave the cage with the environment-variable egress path alone.
    pub(super) tap: Option<TapWiring>,
}

/// The transparent-capture tap's wiring, resolved by the launcher and carried to the holder.
///
/// Every path is host-side and is used *before* the cage's command runs, by the holder's
/// configurer — the cage never sees any. The tap itself runs in a cage of its own, which binds the
/// egress socket at a fixed path and holds its end of the report channel by descriptor. `None` on
/// [`NetnsDummy::tap`] is the degraded mode: the namespace is still configured (for the dummy
/// interface), simply with no redirect and no tap.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct TapWiring {
    /// The host-side egress socket the proxy serves — what the tap dials for each captured
    /// connection. The cage reaches the same socket through its own bind.
    pub(super) uds: PathBuf,
    /// The bubblewrap the tap is caged by: the launch's own.
    pub(super) bwrap: PathBuf,
    /// The `nft` binary that installs the redirect rules.
    pub(super) nft: PathBuf,
    /// The tap's end of the proxy's report channel, down which the tap reports each name the cage
    /// resolves so the resolutions land in the same record `sbx net logs` reads. Never the control
    /// socket: that one's verbs decide egress, and the tap parses what the cage writes. `None`
    /// leaves the tap serving DNS silently: it is a report, not a prerequisite, and its absence
    /// never costs the cage egress.
    ///
    /// The one part of the wiring that is not a path: it travels as a descriptor, handed to the
    /// holder and by the holder to the tap, and an argument list names it only by number.
    pub(super) report: Option<super::nettap::ReportChannel>,
}

impl SandboxSpec {
    /// Build a spec, failing closed on anything that could not be launched
    /// safely. The mandatory *removals* (cleared environment, dropped
    /// capabilities, every namespace) are not parameters — they are emitted
    /// unconditionally at argv time. The terminal session defaults to the
    /// non-interactive [`TerminalPolicy::NewSession`]; an interactive launcher
    /// opts into a private pty via [`SandboxSpec::with_private_tty`].
    ///
    /// The mount destinations are checked where the cage is composed instead
    /// ([`SandboxSpec::unsound_destination`]), since mounts are still laid after this. Bubblewrap
    /// refuses the rest before the command runs: a variable name that is empty or carries `=`, a
    /// workdir the cage does not have, and an empty program. A NUL in the environment is refused
    /// where the environment is written ([`super::argv::compose`]).
    pub(crate) fn new(
        workdir: PathBuf,
        mounts: Vec<Mount>,
        env: Vec<(String, String)>,
        net: NetPolicy,
        cmd: Vec<OsString>,
    ) -> Result<Self, SpecError> {
        if !workdir.is_absolute() {
            return Err(SpecError::WorkdirNotAbsolute(workdir));
        }
        if cmd.is_empty() {
            return Err(SpecError::EmptyCommand);
        }
        Ok(Self {
            workdir,
            mounts,
            env,
            secret_env: Vec::new(),
            net,
            terminal: TerminalPolicy::NewSession,
            cmd,
            cage_slug: "cage".to_string(),
            as_root: false,
            seccomp: super::seccomp::SeccompPolicy::default(),
            netns_dummy: None,
            limit_scope: None,
            dies_with_launcher: true,
            held_sources: Vec::new(),
            kept_masks: Vec::new(),
        })
    }

    /// Map this cage to uid 0 inside its own user namespace. See [`Self::as_root`] for what that
    /// does and does not buy; only a `[distro] run` build calls it.
    pub(crate) fn rooted_in_its_namespace(mut self) -> Self {
        self.as_root = true;
        self
    }

    /// Drop `--die-with-parent` for a cage that has no supervising parent to die with — the
    /// detached, guardless branch that replaces its own daemon with bwrap. See
    /// [`SandboxSpec::dies_with_launcher`] for what the flag would otherwise be armed against, and
    /// why keeping it there can only ever kill a session `--detach` promised to keep.
    pub(super) fn outliving_its_launcher(mut self) -> Self {
        self.dies_with_launcher = false;
        self
    }

    /// Route this launch through the netns holder so the cage's network namespace carries a
    /// black-hole `dummy0` interface (see [`SandboxSpec::netns_dummy`]). The launch path sets it
    /// only for a cage under an isolated netns that renders a GUI or is wired for capture, and
    /// only once sbx's own binary path is known.
    pub(crate) fn with_netns_dummy(mut self, holder: NetnsDummy) -> Self {
        self.netns_dummy = Some(holder);
        self
    }

    /// Lay the control-plane pins into the finished mount plan, each after the mount that covers
    /// it ([`super::binds::lay_pins`]). Applied once the plan is complete, since where a pin goes
    /// depends on every mount laid before and beneath it. The pins with nothing to land on come
    /// back as the error: each is a root the cage would find open.
    pub(crate) fn with_pins(
        mut self,
        pins: &[super::binds::ExtraBind],
    ) -> Result<Self, Vec<super::binds::ExtraBind>> {
        let unlaid = super::binds::lay_pins(&mut self.mounts, pins);
        if unlaid.is_empty() {
            Ok(self)
        } else {
            Err(unlaid)
        }
    }

    /// Hold in place the directories above the `[fs]` masks, the project and the config binds
    /// ([`crate::config::held_parents`]), each laid after the mount that covers it
    /// ([`super::binds::lay_pins`]).
    ///
    /// One with no read-write host mount of its path to land on is left out: a structural mount
    /// covers the bind there, `/tmp` among them, so the cage does not write the path and has nothing
    /// to rename. The launch goes on, unlike for a root of the control plane
    /// ([`SandboxSpec::with_pins`]).
    pub(crate) fn with_parents_held(mut self, parents: &[super::binds::ExtraBind]) -> Self {
        let _covered = super::binds::lay_pins(&mut self.mounts, parents);
        self
    }

    /// Set the variables whose values must stay out of the argument list — see
    /// [`SandboxSpec::secret_env`]. Only [`super::argv::compose`] can turn such a spec into a
    /// runnable argv, because only it can create the descriptor they travel on.
    pub(crate) fn with_secret_env(mut self, env: Vec<(String, String)>) -> Self {
        self.secret_env = env;
        self
    }

    /// Set the cage's readable name slug (see [`SandboxSpec::cage_slug`]). The launch path
    /// derives it from the app or project via [`super::naming::cage_slug`].
    pub(crate) fn with_cage_slug(mut self, slug: String) -> Self {
        self.cage_slug = slug;
        self
    }

    /// Carry the launch's resource-limit decision (see [`SandboxSpec::limit_scope`]).
    pub(crate) fn with_limit_scope(mut self, scope: super::cgroup::Scope) -> Self {
        self.limit_scope = Some(scope);
        self
    }

    /// Set the trusted seccomp relaxation (see [`SandboxSpec::seccomp`]). The launch path derives
    /// it from the resolved `[seccomp] allow`; a default (empty) policy is the mandatory denylist.
    pub(crate) fn with_seccomp(mut self, seccomp: super::seccomp::SeccompPolicy) -> Self {
        self.seccomp = seccomp;
        self
    }

    /// Name the `[fs]` mounts and the sockets of brokers to look after while the cage runs (see
    /// [`SandboxSpec::kept_masks`]). Applied once the plan is complete.
    ///
    /// A directory held in place is named only where the plan shows it bound writable over itself,
    /// with nothing laid over it since. One laid again takes writes, so where the launch laid none
    /// it would open what another mount closes. A broker's socket is named only where the plan shows
    /// the cage the host's directory around it: anywhere else the host has nothing on that path to
    /// take it off.
    pub(crate) fn with_kept_masks(mut self, masks: Vec<super::maskkeeper::KeptMask>) -> Self {
        use super::maskkeeper::Keeps;
        let held = |path: &Path| {
            let on = self.mounts.iter().rfind(|m| path.starts_with(m.dest()));
            matches!(on, Some(Mount::Bind { src, dest }) if src == dest && dest == path)
        };
        let shown = |path: &Path| {
            let mut around = self.mounts.iter();
            let on = around.rfind(|m| m.dest() != path && path.starts_with(m.dest()));
            matches!(
                on,
                Some(
                    Mount::Bind { src, dest }
                        | Mount::RoBind { src, dest }
                        | Mount::RoBindTry { src, dest }
                ) if src == dest
            )
        };
        let kept = masks
            .into_iter()
            .filter(|mask| match mask.keeps {
                Keeps::Held => held(&mask.path),
                Keeps::Fenced => shown(&mask.path),
                Keeps::ReadOnly | Keeps::Denied => true,
            })
            .collect();
        self.kept_masks = kept;
        self
    }

    /// Mount each of `sources` from its descriptor rather than by its path ([`HeldSource`]).
    pub(crate) fn with_held_sources(mut self, sources: Vec<HeldSource>) -> Self {
        self.held_sources = sources;
        self
    }

    /// The first mount destination that is relative, empty, or climbs above `/`, if any.
    ///
    /// Bubblewrap joins a destination onto the root it is building without resolving it, so a `..`
    /// that climbs past that root (`/../tmp`, `../tmp`) lays the mount outside the cage and leaves
    /// the path inside it as it was, and an empty one mounts over the whole root. Neither fails:
    /// a tmpfs meant to hide a directory leaves it visible, and the cage runs. So
    /// [`super::argv::compose`] refuses the spec instead, whatever laid the mount.
    ///
    /// A `..` that stays below `/` is kept: a base read from the environment can carry one
    /// (`XDG_RUNTIME_DIR=/run/user/../user/1000`), and the mount lands where it names.
    pub(crate) fn unsound_destination(&self) -> Option<&Path> {
        self.mounts.iter().map(Mount::dest).find(|dest| {
            let mut parts = dest.components();
            if parts.next() != Some(std::path::Component::RootDir) {
                return true;
            }
            let mut depth = 0usize;
            !parts.all(|part| match part {
                std::path::Component::Normal(_) => {
                    depth += 1;
                    true
                }
                std::path::Component::ParentDir => match depth.checked_sub(1) {
                    Some(up) => {
                        depth = up;
                        true
                    }
                    None => false,
                },
                std::path::Component::CurDir => true,
                std::path::Component::RootDir | std::path::Component::Prefix(_) => false,
            })
        })
    }

    /// The project's shared mise pool, when a mount lays it with no held source to mount from.
    ///
    /// That pool lies inside a home another cage writes, so a mount of it by path would let that
    /// cage swap a parent for a link and choose what this one sees. Only a held source makes it
    /// safe, and a spec rebuilt from another's mounts carries none, so [`super::argv::compose`]
    /// refuses such a spec rather than trusting every path that builds one to have held it.
    pub(crate) fn unheld_project_pool(&self) -> Option<PathBuf> {
        let dest = super::binds::project_pool_dest();
        self.mounts
            .iter()
            .zip(self.handed_sources())
            .any(|(m, held)| m.dest() == dest && held.is_none())
            .then_some(dest)
    }

    /// For each mount, the held source bwrap mounts there from its descriptor, if any.
    ///
    /// A source goes to the **last** mount of its path onto its destination, the one the cage sees
    /// there: the config bind it was opened for is laid before every structural mount, and a
    /// control-plane pin of the same directory is laid after it
    /// ([`lay_pins`](super::binds::lay_pins)), so a descriptor given to the first would leave the
    /// visible mount resolved by path. bwrap 0.10.0
    /// and later close such a descriptor once they have mounted it, so an earlier mount of the same
    /// path goes by path, shadowed by the one that does not. Two sources of one path meet at one
    /// mount, and the second goes to none.
    pub(super) fn handed_sources(&self) -> Vec<Option<&HeldSource>> {
        let mut handed = vec![None; self.mounts.len()];
        for held in &self.held_sources {
            let last = self.mounts.iter().rposition(|m| match m {
                Mount::Bind { src, dest }
                | Mount::RoBind { src, dest }
                | Mount::RoBindTry { src, dest } => *src == held.path && *dest == held.dest,
                _ => false,
            });
            if let Some(at) = last {
                handed[at].get_or_insert(held);
            }
        }
        handed
    }

    /// The held sources the cage sees: each one a mount takes ([`SandboxSpec::handed_sources`])
    /// that no later mount covers, at its path or above it.
    ///
    /// A bind inside the project, or under a tmpfs or a decoy pin laid after it, is mounted and
    /// then hidden: the cage finds the later mount at that path, so what is there says nothing about
    /// the source.
    pub(crate) fn seen_held_sources(&self) -> Vec<&HeldSource> {
        self.handed_sources()
            .into_iter()
            .enumerate()
            .filter_map(|(at, held)| {
                let dest = self.mounts[at].dest();
                let covered = self.mounts[at + 1..]
                    .iter()
                    .any(|m| dest.starts_with(m.dest()));
                held.filter(|_| !covered)
            })
            .collect()
    }

    /// Run `prefix` in the cage ahead of the command, which it is handed as its trailing arguments.
    /// An empty `prefix` leaves the command as it is.
    pub(crate) fn with_cmd_prefix(mut self, mut prefix: Vec<OsString>) -> Self {
        if !prefix.is_empty() {
            prefix.append(&mut self.cmd);
            self.cmd = prefix;
        }
        self
    }

    /// This cage's filesystem exposure, for deriving a **sibling** cage from it (the task engine
    /// filters it down to the structural skeleton). Read-only: a derived cage is built by
    /// constructing a new spec, never by mutating this one.
    pub(crate) fn mounts(&self) -> &[Mount] {
        &self.mounts
    }

    /// This cage's environment, for the same derivation.
    pub(crate) fn env(&self) -> &[(String, String)] {
        &self.env
    }

    /// This cage's readable slug, for naming a derived cage's cgroup scope.
    pub(crate) fn cage_slug(&self) -> &str {
        &self.cage_slug
    }

    /// Switch to a private-pty terminal (see [`TerminalPolicy::PrivateTty`]).
    ///
    /// The caller **must** then launch through the pty supervisor; otherwise the
    /// sandbox would inherit the launching terminal. An interactive `sbx run`
    /// path opts in through this.
    pub(crate) fn with_private_tty(mut self) -> Self {
        self.terminal = TerminalPolicy::PrivateTty;
        self
    }
}

/// The canonical minimal userland: host `/usr` bound read-only so a distro's own interpreter runs,
/// the three FHS symlinks onto it, and fresh `/proc`, `/dev` and `/tmp`.
///
/// This is the smallest mount set a probe needs to execute anything at all, and it is deliberately
/// *not* the hardening: `to_argv` adds that unconditionally, so a caller composing this set gets a
/// userland and nothing else. Callers that need more append to it — the smoke probe adds its
/// throwaway rw workdir — which is why this returns the vector rather than a whole spec.
pub(crate) fn minimal_userland_mounts() -> Vec<Mount> {
    use std::path::PathBuf;
    vec![
        Mount::RoBind {
            src: PathBuf::from("/usr"),
            dest: PathBuf::from("/usr"),
        },
        Mount::Symlink {
            target: PathBuf::from("usr/lib"),
            dest: PathBuf::from("/lib"),
        },
        Mount::Symlink {
            target: PathBuf::from("usr/lib64"),
            dest: PathBuf::from("/lib64"),
        },
        Mount::Symlink {
            target: PathBuf::from("usr/bin"),
            dest: PathBuf::from("/bin"),
        },
        Mount::Proc {
            dest: PathBuf::from("/proc"),
        },
        Mount::Dev {
            dest: PathBuf::from("/dev"),
        },
        Mount::Tmpfs {
            dest: PathBuf::from("/tmp"),
        },
    ]
}

/// The root a binary sbx provisioned into its own store runs on: that store read-only at `/nix`,
/// and fresh `/proc`, `/dev` and `/tmp`.
///
/// A nix-built binary names its interpreter and libraries under `/nix/store/…`, which on the host
/// live under sbx's store root instead, so binding that root at `/nix` is what lets it start; the
/// host's own userland is not needed and is not bound. Nothing here is writable: each caller
/// appends its own single write surface, which is why this returns the vector rather than a spec.
pub(crate) fn store_tool_mounts(store_nix: &Path) -> Vec<Mount> {
    vec![
        Mount::RoBind {
            src: store_nix.to_path_buf(),
            dest: PathBuf::from("/nix"),
        },
        Mount::Proc {
            dest: PathBuf::from("/proc"),
        },
        Mount::Dev {
            dest: PathBuf::from("/dev"),
        },
        Mount::Tmpfs {
            dest: PathBuf::from("/tmp"),
        },
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    fn minimal() -> SandboxSpec {
        SandboxSpec::new(
            PathBuf::from("/work"),
            vec![],
            vec![],
            NetPolicy::Shared,
            vec![OsString::from("/bin/true")],
        )
        .expect("minimal spec is valid")
    }

    #[test]
    fn new_accepts_a_minimal_valid_spec() {
        let spec = minimal();
        assert_eq!(spec.workdir, PathBuf::from("/work"));
        assert_eq!(spec.net, NetPolicy::Shared);
        assert_eq!(spec.cmd, vec![OsString::from("/bin/true")]);
    }

    #[test]
    fn new_rejects_a_relative_workdir() {
        let err = SandboxSpec::new(
            PathBuf::from("relative/dir"),
            vec![],
            vec![],
            NetPolicy::Shared,
            vec![OsString::from("/bin/true")],
        )
        .unwrap_err();
        assert_eq!(
            err,
            SpecError::WorkdirNotAbsolute(PathBuf::from("relative/dir"))
        );
    }

    #[test]
    fn new_rejects_an_empty_command() {
        let err = SandboxSpec::new(
            PathBuf::from("/work"),
            vec![],
            vec![],
            NetPolicy::Shared,
            vec![],
        )
        .unwrap_err();
        assert_eq!(err, SpecError::EmptyCommand);
    }

    /// Of the directories held in place, only those the plan shows writable are looked after: laid
    /// again, one takes writes. One the plan never laid, one bound from elsewhere and one covered
    /// since, at its path or above it, are left out, and every other mask is kept in its order.
    #[test]
    fn a_directory_the_plan_does_not_hold_is_not_looked_after() {
        use crate::sandbox::maskkeeper::{Keeps, KeptMask};
        let rw = |src: &str, dest: &str| Mount::Bind {
            src: src.into(),
            dest: dest.into(),
        };
        let ro = |at: &str| Mount::RoBind {
            src: at.into(),
            dest: at.into(),
        };
        let mask = |path: &str, keeps| KeptMask {
            path: path.into(),
            keeps,
        };
        let fence = |path: &str| mask(path, Keeps::Fenced);
        let mut spec = minimal();
        spec.mounts = vec![
            rw("/p", "/p"),
            rw("/p/held", "/p/held"),
            rw("/elsewhere", "/p/from"),
            rw("/p/closed", "/p/closed"),
            ro("/p/closed"),
            rw("/p/above/below", "/p/above/below"),
            ro("/p/above"),
            ro("/p/held/file"),
            Mount::Tmpfs {
                dest: "/run/user".into(),
            },
            ro("/bound"),
        ];
        let read_only = mask("/p/held/file", Keeps::ReadOnly);
        let denied = mask("/p/unlaid/file", Keeps::Denied);
        let spec = spec.with_kept_masks(vec![
            mask("/p/unlaid", Keeps::Held),
            mask("/p/from", Keeps::Held),
            mask("/p/closed", Keeps::Held),
            mask("/p/held", Keeps::Held),
            mask("/p/above/below", Keeps::Held),
            read_only.clone(),
            denied.clone(),
            fence("/p/above/pg.sock"),
            fence("/p/held/pg.sock"),
            fence("/bound/pg.sock"),
            // The host's directory is not what the cage is shown there.
            fence("/p/from/pg.sock"),
            fence("/run/user/gnupg/S.gpg-agent"),
            fence("/nowhere/pg.sock"),
        ]);
        assert_eq!(
            spec.kept_masks,
            [
                mask("/p/held", Keeps::Held),
                read_only,
                denied,
                fence("/p/above/pg.sock"),
                fence("/p/held/pg.sock"),
                fence("/bound/pg.sock"),
            ]
        );
    }
}

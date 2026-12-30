//! Running a `[distro] run` list on an unpacked base, to derive a project's own userland.
//!
//! ## What sbx understands of the commands: nothing
//!
//! Each entry is a line handed to the image's own `/bin/sh`. There is no package-manager knowledge
//! here, no name translation, and nothing that has to be taught a new distribution: what a command
//! means is what that distribution means by it. This is the same property the consuming path has,
//! and it is why both work on a distribution nobody here has heard of.
//!
//! ## One cage per command
//!
//! Not one shell running the list. A cage per command is what lets a failure name the command that
//! failed rather than a line number in a script sbx assembled, and it is what puts the deadline on
//! each command rather than on the list — a wedged download in the third of five would otherwise
//! spend the whole budget before the first two were credited.
//!
//! ## The cage
//!
//! The tree is bound **read-write** at `/`, which is the one place in this module where that is
//! right: nothing names the tree yet, it is renamed into place only if every command succeeded, and
//! writing to it is the entire point. Everything else is the minimum a command needs to run and no
//! more — no home, `/nix` read-only and only for the forwarder an allowlist needs, and above all
//! **not the project**: a build is not a launch, and a command that could read the project could
//! carry it into an image other projects then share.
//!
//! The launch's egress posture applies, on the rule the bundles' install step already follows: a
//! command that downloads needs its host in the project's own allowlist, visible rather than
//! implied. What it leaves to a person is refused instead ([`without_asking`]). Under an allowlist
//! that means a proxy of this build's own, because the userland has to exist before the launch's
//! proxy does. It runs on its own control plane ([`crate::sandbox::control::Plane::Build`]) so a
//! build's refusal can never widen the agent's allowlist through `--net-learn`.
//!
//! Two things the cage deliberately lacks, and both are consequences rather than omissions: no
//! `[secret]` injection reaches it (a build is not the agent, and an image is shared), and no
//! `tcp://` rule applies (those are served by an in-cage forwarder this cage does not carry).
//!
//! Everything a launch does carry, it carries: the mandatory seccomp filters come with the
//! argument list, and the cage runs inside the launch's own resource scope. Both matter more here
//! than on the consuming path rather than less, because what runs is a distribution's package
//! tooling, mapped to uid 0 in its namespace, on a root it may write.

use std::ffi::OsString;
use std::io;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use crate::allowlist::{DefaultAction, EgressPolicy};
use crate::sandbox::binds::{self, CAGE_CA_BUNDLE, DISTRO_BIN_DIRS, DISTRO_MOUNTPOINTS};
use crate::sandbox::cagedir;
use crate::sandbox::control::LogEvent;
use crate::sandbox::spec::{Mount, NetPolicy, SandboxSpec};

/// The wall-clock ceiling on one command. Generous, because installing a toolchain legitimately
/// takes minutes, but present: a command that waits on a prompt nobody can answer, or on a
/// connection that never closes, would otherwise hang the launch before the agent ever starts.
///
/// The same shape and the same reason as the task pool's install ceiling. Fixed rather than
/// configurable: a knob here would be a knob for making a launch hang longer.
const BUILD_TIMEOUT: Duration = Duration::from_secs(600);

/// How often the runner checks for exit while enforcing [`BUILD_TIMEOUT`].
const POLL_INTERVAL: Duration = Duration::from_millis(200);

/// Where a distribution's TLS clients look for certificate roots, as the directory in the tree and the
/// file in it.
const CA_ROOTS: (&str, &str) = ("etc/ssl/certs", "ca-certificates.crt");

/// Where the cage of a command finds the host's resolver configuration.
const RESOLV_CONF: &str = "/etc/resolv.conf";

/// The mounts a command is given for its own use, which it runs without where the image leaves them
/// no place ([`give_mountpoints`]).
const DISPENSABLE: [&str; 2] = [RESOLV_CONF, CAGE_CA_BUNDLE];

/// What a build needs from the launch that asked for it.
///
/// Assembled by the caller because every field is something only a launch knows, and passing them
/// as one value keeps the signature honest about the fact that a build is not a free function of
/// the tree it writes into.
pub(crate) struct Context<'a> {
    /// The commands, in order.
    pub(crate) commands: &'a [String],
    /// The `bwrap` this host launches cages with.
    pub(crate) bwrap: &'a Path,
    /// sbx's own CA bundle, bound at [`CAGE_CA_BUNDLE`] and written into an image that has no roots of
    /// its own ([`give_ca_roots`]), so a command that fetches over TLS has some to check against.
    /// Under an allowlist it is also what the proxy's own certificate is paired with.
    pub(crate) ca_bundle: &'a Path,
    /// The egress the launch declared.
    pub(crate) network: &'a crate::config::NetworkPolicy,
    /// Where sbx keeps its data, for a proxy that needs sockets under it.
    pub(crate) layout: &'a crate::store::Layout,
    /// The project this build is for. Never bound into the cage: it is here because a resolver
    /// plugin resolving a credential for the proxy resolves relative paths against it.
    pub(crate) project_root: &'a Path,
    /// The store to mount at `/nix`, read-only, and the two binaries out of it the forwarder
    /// script needs. Under an allowlist the cage's egress is a loopback port that exists only
    /// because `socat` is running there to bridge it to the proxy's Unix socket — the same
    /// arrangement a launch gets, and the reason a build cage carries the store at all.
    pub(crate) nix_store: &'a Path,
    pub(crate) socat: &'a Path,
    pub(crate) shell: &'a Path,
    /// The resource ceilings the launch resolved, applied to each build cage. A command here is a
    /// distribution's own package tooling, running as root in its namespace on a writable root:
    /// exactly the process a launch would never leave unbounded, and the launch it is standing up
    /// for has not started yet, so nothing else is holding the line.
    pub(crate) limits: &'a crate::sandbox::cgroup::Limits,
    /// The launch's own name slug, which a build cage marks as its own. It names the cage
    /// everywhere a cage is named, so a build shows up under the project it is for.
    pub(crate) slug: &'a str,
}

/// Run every command of `ctx` on the tree at `rootfs`, in order, stopping at the first failure.
///
/// The tree is left as the last successful command left it. That is not a rollback gap: the caller
/// assembles under a name nothing will ever look up, renames it only on success and removes it on a
/// failure, so a failed build leaves no half-derived userland.
pub(crate) fn run(rootfs: &Path, ctx: &Context<'_>) -> io::Result<()> {
    if ctx.commands.is_empty() {
        return Ok(());
    }
    // A shell is what every command is handed to, so its absence is the failure to report — before
    // standing up a proxy and a cage for a command that cannot start. Looked up as the cage will
    // see it ([`super::store::carries`]): a link in the image names the image's own path.
    let has_shell = {
        let root = crate::sandbox::attach::open_dir_path(rootfs)?;
        super::store::carries(&root, "/bin/sh", "the image")?
    };
    if !has_shell {
        return Err(io::Error::other(
            "the image carries no `/bin/sh`, so there is nothing to run `[distro] run` with",
        ));
    }

    give_ca_roots(rootfs, ctx.ca_bundle)?;

    // One proxy for the whole list rather than one per command: it is the *launch's* policy being
    // enforced, not each command's, and standing one up per command would multiply sockets under
    // the data directory for no property gained.
    let egress = match ctx.network {
        crate::config::NetworkPolicy::Allowlist(policy) => Some(crate::sandbox::egress::start(
            ctx.layout,
            without_asking(policy),
            // No `[secret]` injection: a build is not the agent, and what it produces is shared by
            // every project on the same image.
            &[],
            ctx.project_root,
            ctx.bwrap,
            None,
            false,
            Some(ctx.ca_bundle),
            // Short, because these become `AF_UNIX` paths and the kernel caps their length.
            "b",
            None,
            crate::sandbox::redact::MIN_LEN_DEFAULT,
            // The launch stands its brokers up long after the userland it is about to run on has to
            // exist, so a resolver plugin that reaches one has nothing to reach here.
            &[],
            None,
            crate::sandbox::control::Plane::Build,
            None,
            crate::sandbox::egress::Unresolved::Abort,
            // A distro build is not a session: nothing reads a record of it.
            None,
            None,
        )?),
        _ => None,
    };
    let wiring = egress.as_ref().map(|(_, w)| w);

    for command in ctx.commands {
        let before = egress.as_ref().map(|(proxy, _)| proxy.observed_events());
        let before = before.and_then(|events| events.iter().map(|e| e.seq).max());
        one(rootfs, command, ctx, wiring).map_err(|e| {
            let events = egress.as_ref().map(|(proxy, _)| proxy.observed_events());
            let events = events.unwrap_or_default();
            let of_this_one = events.iter().filter(|e| Some(e.seq) > before);
            match unnamed_hosts(of_this_one).as_slice() {
                [] => e,
                hosts => io::Error::new(
                    e.kind(),
                    format!(
                        "{e}. The network policy refused it {}: a host it needs goes in `allow`{}",
                        crate::diag::first_named(hosts, 5),
                        if asks(ctx.network) {
                            ", for no request waits for an answer while an image is built"
                        } else {
                            ""
                        }
                    ),
                ),
            }
        })?;
    }
    Ok(())
}

/// Whether the launch declared that a person is asked about what no rule names.
fn asks(network: &crate::config::NetworkPolicy) -> bool {
    matches!(network, crate::config::NetworkPolicy::Allowlist(policy)
        if policy.default_action() == DefaultAction::Ask)
}

/// The policy a build is held to: the launch's own, except that it never asks. What the launch would
/// leave to a person is refused, as a policy that denies by default refuses it.
///
/// A parked request is answered through the control socket of the proxy that parked it, which
/// `sbx net pending` finds by the pid its name carries. A build's name carries more than a pid, so
/// the request would be listed nowhere and wait, without end by default, until the command met its
/// ceiling ([`BUILD_TIMEOUT`]). Naming that socket like the session's would be worse: the session's
/// own requests are numbered from the start again under the same pid, so an answer meant for the
/// one could reach the other.
fn without_asking(policy: &EgressPolicy) -> EgressPolicy {
    let policy = policy.clone();
    match policy.default_action() {
        DefaultAction::Ask => policy.with_default(DefaultAction::Deny),
        DefaultAction::Allow | DefaultAction::Deny => policy,
    }
}

/// The destinations `events` say were refused because no rule names them, each once, spelled as the
/// rule that would admit it where there is one ([`crate::sandbox::proxy::rule_for`]) and quoted for
/// a message.
fn unnamed_hosts<'a>(events: impl Iterator<Item = &'a LogEvent>) -> Vec<String> {
    let mut hosts = Vec::new();
    for e in events.filter(|e| e.reason == crate::sandbox::proxy::NO_RULE) {
        let rule = crate::sandbox::proxy::rule_for(e.proto, &e.host, e.port)
            .unwrap_or_else(|| crate::sandbox::proxy::rule_destination(e.proto, &e.host, e.port));
        let quoted = format!("`{}`", crate::diag::visible(&rule));
        if !hosts.contains(&quoted) {
            hosts.push(quoted);
        }
    }
    hosts
}

/// Write sbx's certificate roots into an image that carries none at [`CA_ROOTS`], for a command that
/// fetches over TLS.
///
/// A file of the tree rather than a mount over that name. A distribution's own `ca-certificates`
/// package ends by renaming the bundle it assembled onto it, and the kernel refuses a rename onto a
/// name something is mounted on (`EBUSY`), so every package that depends on it would fail to install.
/// What is written is the public bundle, the same for every project the tree is shared by: the
/// certificate of a build's proxy is bound elsewhere, and a launch mounts over this name.
///
/// An entry the image already has is left alone, a link included. So is an image that has a link
/// above it: writing would follow it, and
/// [`crate::sandbox::binds::create_distro_mountpoints`] says so once the commands have run, which
/// are what can put a directory there.
fn give_ca_roots(rootfs: &Path, ca_bundle: &Path) -> io::Result<()> {
    let (dir, name) = CA_ROOTS;
    let context =
        |e: io::Error| io::Error::new(e.kind(), format!("cannot write `/{dir}/{name}`: {e}"));
    let held = match cagedir::hold_under(rootfs, dir, 0o755) {
        Ok(held) => held,
        Err(e) if cagedir::wrong_kind_found(&e).is_some() => return Ok(()),
        Err(e) => return Err(context(e)),
    };
    let mut roots = std::fs::File::open(ca_bundle).map_err(context)?;
    match std::fs::File::create_new(cagedir::entry(&held, name.as_ref())?) {
        Ok(mut file) => io::copy(&mut roots, &mut file).map(drop).map_err(context),
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => Ok(()),
        Err(e) => Err(context(e)),
    }
}

/// The ones of `mounts` that `command` runs with, each with a place to stand in the tree at
/// `rootfs`.
///
/// A symlink at a destination is removed ([`binds::clear_mountpoint`]) and bubblewrap makes the
/// mountpoint there. So is one at a directory above it where a finished tree has a mountpoint of its
/// own, `/opt` for the certificate of a build's proxy:
/// [`create_distro_mountpoints`](binds::create_distro_mountpoints) replaces it in any case.
///
/// Any other symlink above a destination is the image's to keep, since a directory in its place would
/// hide what it leads to. One of the [`DISPENSABLE`] is then left out, and the launch says so: the
/// command may be the one that puts a directory there. The certificate of a build's proxy is not one
/// of them, for a command without it is told that no server it asks can be trusted, so that is an
/// error here.
///
/// Asked before each command, for one can leave a link to the next. No cage has the tree between the
/// two, so nothing changes it under this.
fn give_mountpoints(rootfs: &Path, mounts: Vec<Mount>, command: &str) -> io::Result<Vec<Mount>> {
    let mut made = Vec::with_capacity(mounts.len());
    for mount in mounts {
        let dest = mount.dest();
        match clear_the_way(rootfs, dest) {
            Ok(()) => made.push(mount),
            Err(e)
                if DISPENSABLE.iter().any(|at| dest == Path::new(at))
                    && cagedir::wrong_kind_found(&e).is_some() =>
            {
                crate::diag::note(&format!(
                    "`{}` runs without `{}`: what is above it in the image is not a directory, and \
                     sbx mounts nothing through it",
                    crate::diag::visible(command),
                    dest.display()
                ));
            }
            Err(e) => return Err(binds::no_mountpoint(&dest.to_string_lossy(), e)),
        }
    }
    Ok(made)
}

/// Remove the symlinks that [`give_mountpoints`] takes out of the way of a mount at `dest`, from the
/// top of the tree down.
fn clear_the_way(rootfs: &Path, dest: &Path) -> io::Result<()> {
    let mut places: Vec<&Path> = dest
        .ancestors()
        .filter(|at| *at == dest || DISTRO_MOUNTPOINTS.iter().any(|(p, _)| *at == Path::new(p)))
        .collect();
    places.reverse();
    for place in places {
        // The root is the tree itself.
        let (Some(name), Some(above)) = (place.file_name(), place.parent()) else {
            continue;
        };
        let above = above.strip_prefix("/").unwrap_or(above);
        match cagedir::hold_beneath(rootfs, above) {
            Ok(dir) => binds::clear_mountpoint(&dir, name).map(drop)?,
            // Nothing is there, nor below it: bubblewrap makes the directories too.
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

/// Run one command, bounded.
fn one(
    rootfs: &Path,
    command: &str,
    ctx: &Context<'_>,
    wiring: Option<&crate::sandbox::egress::Wiring>,
) -> io::Result<()> {
    let mut mounts = vec![
        // Layer 0, read-write. See the module note for why that is right exactly here.
        Mount::Bind {
            src: rootfs.to_path_buf(),
            dest: PathBuf::from("/"),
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
        // Names to resolve and roots to check them against ([`give_ca_roots`] for the other place a
        // client looks). Without the first, no command that downloads gets past DNS; without the
        // second, none gets past the TLS handshake. The resolver stays a mount, although a command
        // cannot then replace it: written into the tree, one host's would reach every launch.
        Mount::RoBindTry {
            src: PathBuf::from("/etc/resolv.conf"),
            dest: PathBuf::from(RESOLV_CONF),
        },
        Mount::RoBind {
            src: ctx.ca_bundle.to_path_buf(),
            dest: PathBuf::from(CAGE_CA_BUNDLE),
        },
    ];
    let mut env = vec![
        ("PATH".to_string(), DISTRO_BIN_DIRS.join(":")),
        ("HOME".to_string(), "/root".to_string()),
        // Enough of a terminal that a tool which asks does not conclude it has none and switch to a
        // mode nobody asked for; not enough to make one think it is interactive.
        ("TERM".to_string(), "dumb".to_string()),
    ];
    if let Some(wiring) = wiring {
        // The store, read-only, and only because the forwarder is a binary out of it: nothing of it
        // reaches the build's `PATH`, so a command still gets the distribution's tools and not
        // sbx's. Emitted here rather than always, so a build that needs no forwarder needs no
        // store. The mountpoint is created by bubblewrap itself, which is one of the two things
        // the read-write root buys.
        mounts.push(Mount::RoBind {
            src: ctx.nix_store.to_path_buf(),
            dest: PathBuf::from("/nix"),
        });
        mounts.extend(wiring.binds.iter().map(|b| {
            if b.writable {
                Mount::Bind {
                    src: b.src.clone(),
                    dest: b.dest.clone(),
                }
            } else {
                Mount::RoBind {
                    src: b.src.clone(),
                    dest: b.dest.clone(),
                }
            }
        }));
        env.extend(wiring.env.iter().cloned());
    }

    let mounts = give_mountpoints(rootfs, mounts, command)?;

    // The posture the project declared. Under an allowlist the cage is *isolated* and reaches the
    // world only through the Unix socket the wiring binds — the same shape a launch gets, and the
    // reason a build cannot route around the policy by knowing an IP.
    let net = match ctx.network {
        crate::config::NetworkPolicy::Shared => NetPolicy::Shared,
        crate::config::NetworkPolicy::Isolated | crate::config::NetworkPolicy::Allowlist(_) => {
            NetPolicy::Isolated
        }
    };

    let mut argv = vec![
        OsString::from("/bin/sh"),
        OsString::from("-c"),
        OsString::from(command),
    ];
    if wiring.is_some() {
        // Under an allowlist the proxy listens on a Unix socket the cage cannot address. The
        // forwarder opens the loopback port `HTTPS_PROXY` names and bridges it, then execs the
        // command — the same wrapper a launch uses, so there is one definition of that bridge.
        argv = crate::sandbox::egress::wrap_command(ctx.socat, ctx.shell, argv, &[]);
    }
    let spec = SandboxSpec::new(PathBuf::from("/"), mounts, env, net, argv)
        .map(SandboxSpec::rooted_in_its_namespace)
        .map(|s| s.with_cage_slug(format!("{}-build", ctx.slug)))
        .map_err(|e| io::Error::other(format!("building the cage for `{command}`: {e:?}")))?;

    // Through the shared launch command rather than by composing an argv here: that is what carries
    // the mandatory seccomp filters and the resource scope, and the descriptors the cage's
    // environment travels on.
    let mut cage =
        crate::sandbox::launch::cage_command(ctx.bwrap, &spec, ctx.limits)?.into_command();
    cage.stdin(std::process::Stdio::null());
    // What a command prints is about the build, and goes to standard error: the launch's standard
    // output is the command's it was asked to run, and a reader of that one must not find a package
    // manager's log ahead of it. It is relayed rather than handed over: what is behind it, a terminal
    // or the file a console reads, is not the cage's to drive or to cut short.
    let (prints, to) = io::pipe()?;
    cage.stdout(to.try_clone()?).stderr(to);
    // Started first: nothing runs yet if it cannot be, and it ends by itself if the cage does not start.
    let relay = std::thread::Builder::new().spawn(move || {
        crate::sandbox::observe_feed::relay_lines(prints, io::stderr());
    })?;
    // Through [`crate::sandbox::task::spawn_launcher`], which closes this process's copies of those
    // descriptors once bwrap holds its own: a command runs for minutes, and nothing here needs them
    // past the spawn.
    let mut child = crate::sandbox::task::spawn_launcher(cage)
        .map_err(|e| io::Error::other(format!("running `{command}`: {e}")))?;

    let deadline = Instant::now() + BUILD_TIMEOUT;
    let (status, timed_out) =
        crate::sandbox::cagewait::wait_capped(&mut child, deadline, POLL_INTERVAL)?;
    // So that nothing the cage printed comes after what is said of it. All that ran in it ended with
    // its pid namespace, a program a command left running included, and let go of the pipe.
    let _ = relay.join();
    if timed_out {
        return Err(io::Error::other(format!(
            "`{command}` passed its {}s ceiling and was killed",
            BUILD_TIMEOUT.as_secs()
        )));
    }
    if !status.success() {
        use std::os::unix::process::ExitStatusExt as _;
        return Err(io::Error::other(match status.code() {
            Some(code) => format!("`{command}` exited {code}"),
            // A signal inside the cage reaches bwrap's exit as `128 + N`, so a status with no code
            // is bwrap itself killed: the cage ended, not the command, and the signal says by what.
            None => format!(
                "the cage running `{command}` was killed by signal {}",
                status.signal().unwrap_or_default()
            ),
        }));
    }
    Ok(())
}

#[cfg(test)]
mod tests;

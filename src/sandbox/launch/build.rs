//! The one function that stands up a cage, alone with the helpers only it uses.
//!
//! `build` is a single linear assembly, and it reads as the table of contents of that assembly: the
//! provisioning of packages, tools, fonts, GPU, audio and portals; the project store seed; then the
//! wired planes — notification sink, process enforcement, the mise and flake equip lanes, the
//! forwarder, the brokers, the egress proxy, the ssh-agent, the fs masks, the control-plane pins,
//! the task socket and the environment layering — each standing up what the three statements at the
//! end consume together. The order those blocks run in is load-bearing throughout and is unchanged
//! by where their code lives.
//!
//! A block is a `fn` in **this file** when its result fits through a signature: about eight values,
//! counting what it is given and what it hands on. That bound is the whole rule, and it is what
//! keeps a phase from becoming a second copy of `build` with a longer argument list. Four blocks do
//! not fit and stay inline, with the counts stated where they sit — the egress proxy and the task
//! plane (each needs the better part of a dozen values), the environment layering, and the spec
//! literal itself, which is the statement every other block exists to fill in. Nothing moves to
//! another file: the surface [`super::super`] asks a security review to audit stays here, and
//! [`crate::sandbox::argv`]'s exhaustiveness guard classifies files by what they name.
//!
//! Everything the cage keeps hold of on the host — the supervisor threads, the temporary trees, the
//! sockets — is owned by [`LaunchGuard`], whose drop order is part of the contract rather than an
//! accident of field order. A phase that carries such a resource states the same thing about its
//! own fields: on an early exit the locals dropped in reverse declaration order, and a struct's
//! fields drop in declaration order, so each phase result declares them in the order that
//! reproduces what the locals did. None of those types implements `Drop` — the guard literal moves
//! fields out of them one at a time.

use std::collections::BTreeSet;

use super::equip::{
    EquipVerb, FLAKE_GCROOTS, auto_equip_tokens, equip_announcement, mise_token_display,
    withheld_mise, wrap_flake_equip, wrap_mise_equip,
};
use super::startup::compose_startup_cmd;
use super::*;
use crate::sandbox::contract::{FencedService, ServiceGrant};
use crate::sandbox::projectstore::store_lock_wait_note;
use crate::sandbox::spelling::{RESPELLED_DISK, Spelled, Spellings};

/// The programs the in-cage task client is written against: the **cage's** shell, its `socat`, and
/// coreutils' `head`.
///
/// All three are store paths as the cage resolves them, never the host's copies — the client runs
/// inside, where a host path would either be absent or name a different build than the one the cage
/// has. `head` is not carried on the userland directly; it sits beside the `env` that is.
fn task_client_programs(userland: &binds::Userland) -> (PathBuf, PathBuf, PathBuf) {
    (
        userland.shell_bin.clone(),
        userland.socat_bin.clone(),
        userland.env_bin.with_file_name("head"),
    )
}

/// Provision one optional host-side layer, or degrade to `None` with a warning.
///
/// The five GUI/hardware holes — fonts, GUI data, mesa, the audio userspace, certutil — share one
/// doctrine and one shape: each is wanted only under some posture, each is fetched by a
/// `provision(nix, layout, nixpkgs)` of the same signature, and none of them may fail a launch. A
/// hole that cannot be provisioned costs the feature it serves, never the process the user asked
/// for; `explain` says which feature, in the terms of the posture that asked for it.
///
/// Written once so that doctrine is stated once. The desktop portal is deliberately not routed
/// through here: it shares the callee signature but not the shape, since its site also creates a
/// host directory, starts two relays, and warns on a second condition of its own.
fn optional_layer<T>(
    prep: &Prepared,
    wanted: bool,
    provision: impl FnOnce(&Path, &Layout, &str) -> io::Result<T>,
    explain: impl FnOnce(&io::Error) -> String,
) -> Option<T> {
    if !wanted {
        return None;
    }
    match provision(&prep.nix, &prep.layout, &prep.nixpkgs) {
        Ok(layer) => Some(layer),
        Err(e) => {
            crate::diag::warn(&explain(&e));
            None
        }
    }
}

/// The binds a launch pins its control plane against, in the order they are mounted: the config's
/// binds the launch keeps, then the project root, in the mode it is mounted in (`project_writable`,
/// read-only at or under one of sbx's roots).
///
/// The project is the source most likely to contain a control-plane root, and the easiest to leave
/// out: `binds::build_spec` binds it at its own path *structurally* — it is the work surface, not a
/// configured bind — so it never appears in `cfg.binds`, which is what
/// [`crate::config::control_plane_pins`] would otherwise be given. Without it, a session launched
/// from a directory containing a root would hand the cage sbx's data dir, trust store and global
/// config read-write and unpinned; `cd ~ && sbx run` is the whole of it, since all three roots live
/// under `$HOME`.
///
/// Pure, and separate from the launch it serves, so the containment can be asserted without one.
///
/// The project path is canonicalized to match what it is compared against:
/// `sbx_control_plane_roots` resolves symlinks, so a symlinked `$HOME` component would otherwise
/// walk straight past the containment test. A path that cannot be canonicalized (it must exist to
/// be a project, so this is the unusual case) is carried through as written rather than dropped —
/// pinning on the literal path is worth more than pinning on nothing.
///
/// The mode matters: passed as read-write, a project inside one of sbx's roots that contains
/// another (the trust store under the config home) would have the directories between the two
/// pinned read-write inside sbx's own tree.
fn pin_sources(
    binds: &[crate::config::Bind],
    project: &Path,
    project_writable: bool,
) -> Vec<crate::config::Bind> {
    let mut sources = binds.to_vec();
    sources.push(crate::config::Bind {
        path: std::fs::canonicalize(project).unwrap_or_else(|_| project.to_path_buf()),
        writable: project_writable,
    });
    sources
}

/// The trees a cage writes, for a launch in `cwd` with `binds`: where a socket of the host is not
/// reached through a link.
///
/// The project is taken as written, whatever mode it is mounted in: that mode is this launch's, and
/// another session may write what this one does not.
fn written_trees(
    binds: &[crate::config::Bind],
    cwd: &Path,
    layout: &Layout,
) -> crate::sandbox::written::WrittenTrees {
    crate::sandbox::written::WrittenTrees::new(
        &pin_sources(binds, cwd, true),
        layout.data_dir(),
        crate::pathfind::CageWritten::now(),
    )
}

/// The control-plane pins that can be laid around the `[fs]` binds without undoing one.
///
/// Both land on host paths. [`binds::lay_pins`] lays each pin right after the mount that covers
/// it, so what the `[fs]` binds mount beneath a pin stays on top of it; what is left is a pin that
/// lands on a mask, or doubles a directory the masks already hold. The shape is not exotic:
/// launching from `$HOME` puts `$HOME/.config` and `$HOME/.local` on the pin chain, which is
/// exactly where an `[fs]` entry there, or the built-in protection of a mise file under `.config`,
/// lands.
///
/// - **A pin under a `deny` is dropped.** The decoy bound there already closes the whole path, the
///   component stays a mountpoint the kernel refuses to rename (`EBUSY`), and a pin's own mountpoint
///   could not be made inside the empty, read-only decoy anyway. Containment is asked of the
///   expansion rather than restated here, so "this path is closed" keeps a single definition.
/// - **A read-write pin under a `readonly` is dropped**, since it would bind the real directory back
///   read-write over the mask. A read-only pin there stays: its source is the empty decoy or the
///   path itself, read-only either way, so it never opens more than the mask does, and the mask
///   leaves its path in place to mount on.
/// - **A read-write pin `[fs]` already holds is dropped.** A directory held above a mask is bound
///   over itself read-write, which is the very bind the pin would lay, already in place.
///
/// Pure, so the arrangement is asserted without a launch.
fn pins_clear_of_masks(
    pins: Vec<binds::ExtraBind>,
    masks: &crate::sandbox::fsmask::Expanded,
    fs_binds: &[binds::ExtraBind],
) -> Vec<binds::ExtraBind> {
    use crate::sandbox::fsmask::Cover;
    pins.into_iter()
        .filter(|pin| match masks.covering(&pin.dest) {
            None => true,
            Some(Cover::Denied(_)) => false,
            Some(Cover::ReadOnly(_)) => !pin.writable,
        })
        .filter(|pin| !(pin.writable && fs_binds.iter().any(|b| b.writable && b.dest == pin.dest)))
        .collect()
}

/// Whether `bind`, one of those that realise the `[fs]` `masks`, holds a directory above a mask in
/// place rather than closing a path or reopening one.
///
/// Those are laid with the directories held above the project and the config binds
/// ([`parent_holds`]), each right after the mount that covers it, and not with the masks at the end
/// of the plan: read-write, one laid there would cover a config bind mounted inside it, and a
/// read-only bind in the repository the masks hold would take writes.
fn holds_above_a_mask(masks: &crate::sandbox::fsmask::Expanded, bind: &binds::ExtraBind) -> bool {
    bind.writable && masks.pins.contains(&bind.dest)
}

/// The directories held in place, as binds to lay into the plan: those above the `[fs]` masks
/// ([`holds_above_a_mask`]), then those above the project and the config binds
/// ([`crate::config::held_parents`]) that neither the masks nor the control-plane `pins` answer for
/// already ([`pins_clear_of_masks`]).
fn parent_holds(
    parents: &[crate::config::Bind],
    pins: &[binds::ExtraBind],
    masks: &crate::sandbox::fsmask::Expanded,
    fs_binds: &[binds::ExtraBind],
) -> Vec<binds::ExtraBind> {
    let over_itself = parents.iter().map(|dir| binds::ExtraBind {
        src: dir.path.clone(),
        dest: dir.path.clone(),
        writable: true,
    });
    let mut holds = pins_clear_of_masks(over_itself.collect(), masks, fs_binds);
    holds.retain(|hold| !pins.contains(hold));
    let above_masks = fs_binds.iter().filter(|b| holds_above_a_mask(masks, b));
    above_masks.cloned().chain(holds).collect()
}

/// Establish the mountpoint-chain pins that protect sbx's control plane: create each pin's host
/// path (they are sbx's own directories — creating a not-yet-existent root here is what stops the
/// agent pre-creating it unpinned) and turn it into the extra bind that freezes it. A path created
/// here is owner-only, as every other directory sbx creates for itself and as the XDG
/// base-directory specification asks of a missing base directory: at the umask, a global config
/// directory first made by a launch lists the names of an operator's apps and bundles to every
/// other uid. An existing directory is left as it is. On the first
/// path that cannot be created, return the error so the caller can fail the launch closed: a pin
/// that cannot be established would leave the containing read-write bind unprotected. The error
/// names the pin's path the way [`crate::diag::visible_path`] writes it: a pin is one of sbx's own
/// directories, which the environment places, and the launch prints the error through
/// `diag::error`, which keeps line breaks.
///
/// A storage volume's image is the one root that is a file: it is a root only where it is there
/// ([`crate::config::sbx_control_plane_roots`]), and is never created. What stands at a pin's path
/// says which of the two it is, and anything else there, a socket or a device, fails the launch.
///
/// A read-write intermediate is bound from its own path, since the rest of the tree it holds stays
/// the cage's. A read-only root is bound from the one of `decoys` of its kind, an empty directory
/// or a file nobody can open: a read-only bind of the root itself would freeze its path but show
/// the cage everything in it, and what lives there (the sockets every session's control plane
/// listens on, other projects' homes) is what the cage must not reach. The exception is a root that
/// `sources` reach into ([`pin_shows_itself`]). A read-only pin with no decoy to bind from is the
/// same failure as one that cannot be created.
///
/// A pin inside a root bound from the decoy is not laid: the decoy shows the cage nothing there,
/// and the pin's mountpoint could not be made inside it. Roots nest where the environment puts one
/// inside another (`XDG_STATE_HOME` at the config home puts the trust store under the global-config
/// directory), and the pins come shallow-to-deep, so the root above is met first.
fn establish_control_plane_pins(
    pins: &[crate::config::Bind],
    sources: &[crate::config::Bind],
    decoys: Option<&crate::sandbox::fsmask::Decoys>,
) -> io::Result<Vec<binds::ExtraBind>> {
    use std::os::unix::fs::DirBuilderExt as _;
    let mut closed: Vec<&Path> = Vec::new();
    let mut laid = Vec::new();
    for pin in pins {
        if closed.iter().any(|root| pin.path.starts_with(root)) {
            continue;
        }
        let is_file = std::fs::symlink_metadata(&pin.path).is_ok_and(|m| m.is_file());
        if !is_file {
            std::fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(&pin.path)
                .map_err(|e| {
                    io::Error::new(
                        e.kind(),
                        format!("{}: {e}", crate::diag::visible_path(&pin.path)),
                    )
                })?;
        }
        let src = if pin_shows_itself(pin, sources) {
            pin.path.clone()
        } else {
            closed.push(&pin.path);
            let decoys = decoys.ok_or_else(|| {
                io::Error::other(format!(
                    "{}: nothing empty to bind it from",
                    crate::diag::visible_path(&pin.path)
                ))
            })?;
            if is_file {
                decoys.file.clone()
            } else {
                decoys.dir.clone()
            }
        };
        laid.push(binds::ExtraBind {
            src,
            dest: pin.path.clone(),
            writable: pin.writable,
        });
    }
    Ok(laid)
}

/// Whether a control-plane pin is bound from its own path rather than from the empty decoy: a
/// read-write intermediate always is, and a read-only root is when the project or a configured bind
/// lies at or under it. Those are mounted before the pins, which cover them, so the decoy would
/// leave an empty directory where the bind was asked for and a project the cage cannot enter. Such
/// a root shows the cage its contents, read-only, which is the residual the security model names
/// for a bind aimed at one of sbx's directories and a launch from inside one.
fn pin_shows_itself(pin: &crate::config::Bind, sources: &[crate::config::Bind]) -> bool {
    pin.writable || sources.iter().any(|s| s.path.starts_with(&pin.path))
}

/// The empty directory and the closed file a launch's read-only control-plane pins are bound from:
/// the `[fs]` masks' own decoys when they staged some, freshly staged ones otherwise, and none when
/// every pin is bound from its own path, which is every launch whose project and binds contain none
/// of sbx's roots.
fn pin_decoys(
    data_dir: &Path,
    staged: Option<&crate::sandbox::fsmask::Decoys>,
    pins: &[crate::config::Bind],
    sources: &[crate::config::Bind],
) -> io::Result<Option<crate::sandbox::fsmask::Decoys>> {
    if pins.iter().all(|pin| pin_shows_itself(pin, sources)) {
        return Ok(None);
    }
    if let Some(decoys) = staged {
        return Ok(Some(decoys.clone()));
    }
    let dir = crate::sandbox::fsmask::mask_dir(data_dir, std::process::id());
    crate::sandbox::fsmask::stage_decoys(&dir).map(Some)
}

/// The control-plane pins of a cage that mounts `sources`, ready to be laid, and the decoys they
/// are bound from where one is needed: `staged`, or ones staged here.
fn control_plane_binds(
    data_dir: &Path,
    staged: Option<&crate::sandbox::fsmask::Decoys>,
    sources: &[crate::config::Bind],
) -> io::Result<(
    Vec<binds::ExtraBind>,
    Option<crate::sandbox::fsmask::Decoys>,
)> {
    let wanted = crate::config::control_plane_pins(sources);
    let decoys = pin_decoys(data_dir, staged, &wanted, sources)?;
    let pins = establish_control_plane_pins(&wanted, sources, decoys.as_ref())?;
    match pin_gone_round(&pins, Spellings::of) {
        Some(why) => Err(io::Error::other(format!(
            "{why}; keep sbx's directories on a disk of this Linux system"
        ))),
        None => Ok((pins, decoys)),
    }
}

/// Why one of the control-plane `pins` does not close sbx's own directory to the cage: the disk
/// finds it under its name in another case too, where no pin is, or could not be asked whether it
/// does ([`crate::sandbox::spelling`]). `None` where each of them holds. `ask` is
/// [`Spellings::of`].
fn pin_gone_round(
    pins: &[binds::ExtraBind],
    ask: impl Fn(Vec<PathBuf>) -> Spellings,
) -> Option<String> {
    let spellings = ask(pins.iter().map(|pin| pin.dest.clone()).collect());
    let held = || {
        let held = pins.iter().filter(|pin| pin.writable);
        held.map(|pin| pin.dest.as_path())
    };
    pins.iter().filter(|pin| !pin.writable).find_map(|pin| {
        let at = crate::diag::visible_path(&pin.dest);
        match spellings.around(&pin.dest, held()) {
            Spelled::Once => None,
            Spelled::Also(other) => Some(format!(
                "the disk `{at}` is on also finds it as `{}`, {RESPELLED_DISK}, where no mount of \
                 sbx's is",
                crate::diag::visible_path(&other)
            )),
            Spelled::Unsure => Some(format!(
                "sbx cannot tell whether the disk `{at}` is on also finds it under its name in \
                 another case, {RESPELLED_DISK}"
            )),
        }
    })
}

/// What is told of the binds that would not do what they say: a `declared` path the cage could lead
/// elsewhere ([`crate::config::repointable_binds`]), a read-only one of `sources` that it writes
/// under another name, and a directory held above one that it renames under another.
///
/// The last two lie in a directory the cage writes, on a disk that finds a path under its name in
/// another case too ([`crate::sandbox::spelling`]): the mount is on one of the two. A read-only bind
/// is reached around it, so no launch is made of one; a directory that moves leaves every bind where
/// it is, so that one is told. `sources` and `closed` are taken as `repointable_binds` takes them,
/// and `ask` is [`Spellings::of`].
fn binds_gone_round(
    declared: &[crate::config::BindSource],
    sources: &[crate::config::Bind],
    closed: impl Fn(&Path) -> bool,
    ask: impl Fn(Vec<PathBuf>) -> Spellings,
) -> Vec<crate::config::Repointable> {
    use crate::config::Repointable;
    let mut found = crate::config::repointable_binds(declared, sources, closed);
    let read_only = crate::config::read_only_where_the_cage_writes(sources);
    let held = crate::config::held_parents(sources);
    if read_only.is_empty() && held.is_empty() {
        return found;
    }
    let asked = held.iter().chain(read_only.iter().copied());
    let spellings = ask(asked.map(|bind| bind.path.clone()).collect());
    let around = |path: &Path| spellings.around(path, held.iter().map(|dir| dir.path.as_path()));
    // The first says it for the others: they are on one disk more often than not.
    let moved = held.iter().find_map(|dir| {
        let at = crate::diag::visible_path(&dir.path);
        let found = match around(&dir.path) {
            Spelled::Once => return None,
            Spelled::Also(other) => {
                let other = crate::diag::visible_path(&other);
                format!("which its disk also finds as `{other}`")
            }
            Spelled::Unsure => "of which sbx cannot tell whether its disk also finds it under its \
                                name in another case"
                .to_string(),
        };
        // A long warning is cut at its end, so what to do comes before the paths.
        Some(Repointable::Warned(format!(
            "the cage can rename a directory that holds one of your binds: check what is at the \
             path of that bind before your tools read it, or put it on a disk of this Linux \
             system. The directory is `{at}`, {found}, {RESPELLED_DISK}"
        )))
    });
    found.extend(moved);
    for bind in read_only {
        let at = crate::diag::visible_path(&bind.path);
        found.push(match around(&bind.path) {
            Spelled::Once => continue,
            Spelled::Also(other) => Repointable::Refused(format!(
                "`{at}` is mounted read-only in a directory the cage writes, and the disk it is on \
                 also finds it as `{}`, {RESPELLED_DISK}: the cage would write it under that name. \
                 Put it on a disk of this Linux system, or have no read-write bind contain it",
                crate::diag::visible_path(&other)
            )),
            Spelled::Unsure => Repointable::Warned(format!(
                "a read-only bind may be written by the cage: put it on a disk of this Linux \
                 system, or have no read-write bind contain it. It is `{at}`, of which sbx cannot \
                 tell whether its disk also finds it under its name in another case, \
                 {RESPELLED_DISK}"
            )),
        });
    }
    found
}

/// The host-side resources a launch must keep alive for the whole session — a filtering egress
/// proxy, an forward loopback forwarder, or both — returned by [`build()`] and held by the
/// supervisor paths ([`run_supervised`], the `--detach` child) so the proxy/forwarder threads
/// outlive the cage. `None` means no such resource: the launcher exec-replaces (the command's
/// exit status becomes sbx's). Dropping the guard drops both, unlinking the on-disk artifacts and
/// closing the listeners; the threads are detached and exit when their listener closes.
pub(super) struct LaunchGuard {
    pub(super) egress: Option<egress::Egress>,
    /// The filtering ssh-agent broker (`[ssh_agent] allow`), when one is running. Its accept loop is
    /// a detached host thread that must outlive the cage; this owns the socket file, unlinked when
    /// the launch ends.
    pub(super) ssh_agent: Option<sshagent::SshAgent>,
    /// The broker plugins standing in front of a host resource (`[broker.<name>]`), one guard per
    /// binding. Same reason as the agent's: each owns a socket file and a detached accept loop that
    /// must outlive the cage, and dropping it unlinks the socket. Holding these in a local would
    /// unlink them before the cage is even built.
    pub(super) brokers: Vec<broker::Broker>,
    /// The reader's end of the brokers' shared decision record, when this launch declared any. Held
    /// here for the same reason the brokers themselves are, and one more: it belongs to the session
    /// rather than to any one broker, so it must outlive the first of them to be torn down.
    pub(super) broker_feed: Option<broker::BrokerFeed>,
    /// The reader's end of the signer record, when this launch declared a signer. Shared by the
    /// agent's proxy and every per-invocation proxy a declared operation stands up, so it outlives
    /// all of them.
    pub(super) signer_feed: Option<crate::sandbox::signer_control::SignerFeed>,
    pub(super) forward: Option<forward::Forwarder>,
    /// The in-cage desktop-notifications relay (`dbus = true`), when one is running. It runs on a
    /// host thread bridging the private bus to the host notifications daemon, so it must outlive the
    /// cage; dropping it stops the thread. Dropped before `portal`, so it disconnects from the private
    /// bus before the portal's host directory (and its socket) is removed.
    pub(super) notify: Option<crate::sandbox::notify_relay::NotifyRelay>,
    /// The in-cage live-theme relay (`dbus = true`), when one is running. It runs on a host thread
    /// mirroring host light/dark changes into the cage's GSettings keyfile, so it must outlive the
    /// cage; dropping it stops the thread. It writes only a host-side file (no private-bus dependency),
    /// so its drop order relative to `portal` is not load-bearing.
    pub(super) theme: Option<crate::sandbox::theme_relay::ThemeRelay>,
    /// The in-cage portal's host runtime directory (`dbus = true`), when one is bound. The
    /// private bus socket lives under it on the host, so it must be cleaned up when the launch ends
    /// rather than leaked by an exec — its presence forces the supervised path; dropping it removes
    /// the directory (socket and generated config).
    pub(super) portal: Option<crate::sandbox::portal::HostDir>,
    /// The refusal notifier (`[notify]`), held for as long as any lens can still refuse something.
    /// Dropping the guard waits for what is still to be shown and reports what could not be —
    /// explicitly, rather than leaving that to whichever `Arc` happens to fall last. A session that
    /// has more to say takes it out first ([`put_away`]).
    pub(super) notify_sink: Option<Arc<crate::sandbox::notify_sink::NotifyWiring>>,
    /// The exec-enforcement supervisor (`[proc] mode = enforce|ask`), when one is running. Its
    /// receive loop is a host thread deciding every notified `execve`, so it must outlive the cage;
    /// its presence forces the supervised path (a live parent). Dropping it stops the supervisor and
    /// unlinks the handoff socket.
    pub(super) proc_enforce: Option<crate::sandbox::proc_enforce::ProcEnforce>,
    /// The task control plane (`[task.*]` declared), when one is serving. Its two listeners are host
    /// threads — one reachable from the cage to invoke a task, one host-only carrying the invocation
    /// log — so it must outlive the cage; its presence forces the supervised path (a live parent, and
    /// an exec-replaced launch would leave nobody serving). Dropping it stops the invocations still
    /// running, waits a moment for them, records them and removes both sockets.
    pub(super) task: Option<crate::sandbox::task_control::TaskPlane>,
}

impl LaunchGuard {
    /// Keep what the run is refused for `--net-learn`
    /// ([`Egress::keep_refusals`](crate::sandbox::egress::Egress::keep_refusals)). Nothing to do
    /// when there is no filtering proxy (a `shared`/`none` posture, or a forward-only guard).
    pub(super) fn keep_refusals(&self, refusals: crate::sandbox::netlearn::Refusals) {
        if let Some(egress) = &self.egress {
            egress.keep_refusals(refusals);
        }
    }

    /// What `--net-learn` reads of the run
    /// ([`Egress::learned`](crate::sandbox::egress::Egress::learned)), `None` unless
    /// [`keep_refusals`](LaunchGuard::keep_refusals) was called. Snapshotted after the run.
    pub(super) fn learned_egress(&self) -> Option<crate::sandbox::netlearn::Record> {
        self.egress.as_ref().and_then(|e| e.learned())
    }

    /// The distinct exec targets this launch decided against, and whether that record was cut short
    /// — `None` unless the launch was started for `--proc-learn`. Snapshotted after the run, the
    /// exec sibling of [`learned_egress`](LaunchGuard::learned_egress).
    pub(super) fn learned_execs(&self) -> Option<crate::sandbox::proclearn::Record> {
        self.proc_enforce.as_ref().and_then(|p| p.learned())
    }
}

impl Drop for LaunchGuard {
    fn drop(&mut self) {
        // The inner guards' Drops unlink the proxy/forwarder artifacts and close the listeners.
        // Taking them here runs those Drops explicitly (and reads the fields, so the RAII holds
        // are not flagged as unused — their whole purpose is to stay alive until this drop).
        // First: what still runs of the tasks is stopped, and leaves its line. Its refusals, its
        // requests and what is signed for it go to the resources below, which are therefore still
        // there.
        if let Some(task) = self.task.take() {
            drop(task);
        }
        if let Some(egress) = self.egress.take() {
            drop(egress);
        }
        if let Some(forward) = self.forward.take() {
            drop(forward);
        }
        if let Some(ssh_agent) = self.ssh_agent.take() {
            drop(ssh_agent);
        }
        // Beside the agent, and for the same reason: each unlinks its socket, and closing the
        // listener ends the detached accept loop. Taken as a whole so a launch running several
        // brokers tears them all down.
        for broker in std::mem::take(&mut self.brokers) {
            drop(broker);
        }
        // Then the record they shared, which outlives every one of them: a reader following it
        // sees the last decision of the last broker before the socket goes.
        if let Some(feed) = self.broker_feed.take() {
            drop(feed);
        }
        // The signer record, after the proxy that pushed into it: `egress` above is gone by now, so
        // nothing can still be signing when the socket goes.
        if let Some(feed) = self.signer_feed.take() {
            drop(feed);
        }
        // Before the portal directory: the relay must disconnect from the private bus before its
        // socket is removed.
        if let Some(notify) = self.notify.take() {
            drop(notify);
        }
        if let Some(theme) = self.theme.take() {
            drop(theme);
        }
        if let Some(portal) = self.portal.take() {
            drop(portal);
        }
        if let Some(proc_enforce) = self.proc_enforce.take() {
            drop(proc_enforce);
        }
        // Last, once no lens is left to refuse anything: each of them applies what it still holds
        // as it goes, and a refusal decided in the last moments finds a live delivery thread.
        if let Some(notify) = self.notify_sink.take() {
            notify.notifier.finish();
        }
    }
}

/// Where this launch mounts something another launch may not: its own binds, and the ssh client
/// configuration when a `tcp://` destination needs one, which [`binds::build_spec`] mounts.
fn launch_dests(
    extra_binds: &[binds::ExtraBind],
    connect_only: &[egress::ConnectOnly],
) -> Vec<PathBuf> {
    let ssh_config =
        egress::needs_ssh_config(connect_only).then(|| PathBuf::from(binds::SSH_CONFIG_INCAGE));
    extra_binds
        .iter()
        .map(|e| e.dest.clone())
        .chain(ssh_config)
        .collect()
}

/// The config binds the cage of a launch mounting at `launch_dests` finds at their own path, for the
/// contract it reads.
fn visible_binds(
    config_binds: &[crate::config::Bind],
    project_root: Option<&Path>,
    launch_dests: &[PathBuf],
) -> Vec<crate::config::Bind> {
    config_binds
        .iter()
        .filter(|b| {
            binds::bind_reaches_the_cage(&b.path, project_root)
                && !binds::launch_mount_over(&b.path, launch_dests.iter().map(PathBuf::as_path))
        })
        .cloned()
        .collect()
}

/// Why the broker `table` declares gets no `tcp://` endpoint, `None` where the network posture
/// admits it. The remedy follows the posture: a rule is one only where rules are read.
fn tcp_broker_refusal(
    network: &crate::config::NetworkPolicy,
    table: &str,
    host: &str,
    port: u16,
) -> Option<String> {
    use crate::config::NetworkPolicy;
    // Bracketed for display, because the sentence offers a rule to copy: an IPv6 host written bare
    // beside a port names a different address, so the suggestion would admit something other than
    // the broker's own target.
    let target = format!("tcp://{}:{port}", crate::allowlist::display_host(host));
    let posture = match network {
        NetworkPolicy::Allowlist(policy) => {
            return match policy.l4_decision(host, port) {
                crate::allowlist::L4Decision::Splice(_) => None,
                _ => Some(format!(
                    "`{table} socket` names {target}, which the network allowlist does not admit \
                     — add `{target}` to `[network] allow`, or the cage gets no broker"
                )),
            };
        }
        NetworkPolicy::Shared => "shared",
        NetworkPolicy::Isolated => "none",
    };
    Some(format!(
        "`{table} socket` names {target}, and `network = \"{posture}\"` reads no rule that could \
         admit it — give `[network]` a filtering `mode` (`deny`, `allow` or `ask`) and `{target}` \
         in its `allow`, or the cage gets no broker"
    ))
}

/// Which zone name this cage was asked for: whatever `TZ` will finally read, and the `timezone`
/// field when nothing set `TZ`.
///
/// The variable comes first *because* it wins. The assembler sets a structural `TZ` from the zone
/// and every overlay layer upserts over it, so a `[env] TZ` (or a one-shot `--env TZ=`) decides what
/// the cage's clock reads whether or not its author thought of it as choosing a zone. Deriving the
/// `/etc/localtime` link from the same value is what keeps the two halves from disagreeing —
/// otherwise the clock moves and the link stays, and an FHS resolver answers the old zone with no
/// error anywhere. `env` is layered lowest-first, so the winning entry is the last one.
///
/// This grants nothing: `timezone` is a free field, so a layer that can write `[env] TZ` can also
/// write the zone directly.
fn declared_zone<'a>(env: &'a [(String, String)], field: Option<&'a str>) -> Option<&'a str> {
    env.iter()
        .rev()
        .find(|(k, _)| k == "TZ")
        .map(|(_, v)| v.as_str())
        .or(field)
}

/// The IANA zone this cage runs in: the one a config named, when the provisioned database carries
/// it, and [`binds::DEFAULT_ZONE`] otherwise.
///
/// The existence check is here, not in the config layer, for the reason the config layer says: only
/// the launcher has a database to hold a name against. A name it does not carry is a **warning, not
/// a refusal** — a cage that will not start because a zone was misspelled trades a wrong clock for
/// no session at all, and the fallback is a zone that resolves.
///
/// The shape check is [`crate::config::is_zone_name`], the same rule the config validator applies,
/// called again rather than assumed: the name is about to be joined onto the database path and
/// written as a link target, and this is the join site.
fn cage_timezone(declared: Option<&str>, userland: &Userland) -> String {
    let (zone, warning) = zone_and_warning(declared, userland);
    if let Some(warning) = warning {
        crate::diag::warn_config(&warning);
    }
    zone
}

/// The zone [`cage_timezone`] answers, and what it warns of when that is not the one declared.
///
/// A `TZ` holds more than names: `:Europe/Paris` is the C library's other spelling of one, taken as
/// that name, and an empty one is `UTC` there too. A rule (`CET-1CEST,M3.5.0,M10.5.0/3`) or the path
/// of a file moves the clock of what reads `TZ` and names nothing the link could point at, so the
/// two answer differently, which is said.
///
/// Under a declared `distro` there is nothing to check or to say: the cage reads the image's own
/// `/etc/localtime`, and the zone answered here reaches neither that file nor `TZ`.
fn zone_and_warning(declared: Option<&str>, userland: &Userland) -> (String, Option<String>) {
    let default = binds::DEFAULT_ZONE;
    let declared = declared.filter(|_| userland.distro.is_none());
    let zone = declared.map_or("", |zone| zone.strip_prefix(':').unwrap_or(zone));
    if zone.is_empty() {
        return (default.to_string(), None);
    }
    if !crate::config::is_zone_name(zone) {
        let warning = format!(
            "`TZ` is `{zone}`, which is not a zone name — `/etc/localtime` reads {default}, and a \
             program that reads `TZ` follows it instead"
        );
        return (default.to_string(), Some(warning));
    }
    if userland.zoneinfo_src.join(zone).is_file() {
        return (zone.to_string(), None);
    }
    let warning =
        format!("the zone database carries no `{zone}` — the cage's clock reads {default} instead");
    (default.to_string(), Some(warning))
}

/// Append the assembled [`SandboxSpec`] and a one-line summary of its [`LaunchGuard`] to the file
/// `$SBX_DEBUG_SPEC_DUMP` names, so two builds of [`build()`] can be compared byte for byte.
///
/// This exists for one purpose: [`build()`] is reached only through a real launch, so the only way
/// to hold a change to it against what it emitted before is to run launches and diff their specs.
/// The dump is that record.
///
/// Debug-only, and compiled out rather than merely gated: the spec carries the cage's whole
/// environment, and a release binary must have no way to write it anywhere. Both this function and
/// its one call site are `#[cfg(debug_assertions)]`, so a release build contains neither.
///
/// Credentials are redacted before the spec is formatted: every [`SandboxSpec::secret_env`] entry
/// keeps its name and is reduced to the byte length of its value, so a resolved credential never
/// reaches the file. The guard is summarised rather than printed — it owns live sockets and host
/// threads and has no `Debug` — as one line naming which of its resources this launch stood up.
///
/// The file is created owner-only (0600), whatever the umask: the rest of the spec still reads as
/// the cage's environment, mounts and command, which a dump left in a shared directory would show
/// to every local user. A file that already exists keeps the mode its owner gave it.
///
/// Best-effort and silent: a path that cannot be written is a developer's own diagnostic going
/// missing, never a reason to fail a launch that is otherwise ready to run.
#[cfg(debug_assertions)]
fn debug_dump_spec(spec: &SandboxSpec, guard: Option<&LaunchGuard>) {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt as _;

    let Some(path) = std::env::var_os("SBX_DEBUG_SPEC_DUMP") else {
        return;
    };
    let mut redacted = spec.clone();
    redacted.secret_env = redacted
        .secret_env
        .iter()
        .map(|(name, value)| (name.clone(), format!("<{} bytes>", value.len())))
        .collect();
    let mark = |present: bool| if present { "some" } else { "none" };
    let summary = match guard {
        None => "guard: none".to_string(),
        Some(g) => format!(
            "guard: egress={} ssh_agent={} brokers={} broker_feed={} signer_feed={} forward={} \
             notify={} theme={} portal={} proc_enforce={} task={}",
            mark(g.egress.is_some()),
            mark(g.ssh_agent.is_some()),
            g.brokers.len(),
            mark(g.broker_feed.is_some()),
            mark(g.signer_feed.is_some()),
            mark(g.forward.is_some()),
            mark(g.notify.is_some()),
            mark(g.theme.is_some()),
            mark(g.portal.is_some()),
            mark(g.proc_enforce.is_some()),
            mark(g.task.is_some()),
        ),
    };
    if let Ok(mut file) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .open(&path)
    {
        let _ = writeln!(file, "{redacted:#?}\n{summary}");
    }
}

/// What a launch provisions before it can be assembled: every declared tool realised into sbx's
/// store, and the in-cage build of the inline flakes staged and queued.
///
/// The four backends this covers are provisioned **host-side** — the `nix:` package layer, the
/// exact-pinned `nix:` mise toolchain, the prebuilt `deb:`/`appimage:`/`tarball:` forms (both the
/// direct and the `<backend>:resolve` shape), and a remote `flake:` — and each contributes a `bin`
/// directory to `bin_paths` and a store root to seed. Only an inline `[flakes.<name>]` is left to
/// build inside the cage, which is why it hands on a queue rather than a result.
///
/// No field owns a host resource, so this type has no `Drop` and the launch may move fields out of
/// it one at a time.
struct Provisioned {
    /// The bin directories to prepend to the cage `PATH`, ahead of the base userland's, in the
    /// order the layers were provisioned: the pinned mise toolchain first, then `[packages]`, then
    /// the prebuilt backends, then the inline flakes' out-links.
    bin_paths: Vec<PathBuf>,
    /// The `[packages]` store roots to seed into the project's own store, including every prebuilt
    /// backend's.
    package_roots: Vec<PathBuf>,
    /// The `nix:` mise toolchain's store roots, seeded alongside them.
    tool_roots: Vec<PathBuf>,
    /// One quad per inline flake for the in-cage `nix build` wrap: the build ref, the
    /// content-hash-keyed target out-link, the stable good out-link `PATH` resolves through, and
    /// the flake's name.
    flake_pairs: Vec<(String, PathBuf, PathBuf, String)>,
    /// The inline flakes' names, for the announcement and for the `network = "none"` warning.
    inline_flake_names: Vec<String>,
    /// The read-only binds that put each staged inline flake at `/opt/sbx/flakes/<name>`.
    inline_flake_binds: Vec<binds::ExtraBind>,
}

/// Realise every declared tool into sbx's store and stage the inline flakes, or fail the launch
/// naming what could not be provisioned.
///
/// A **declared** package is a requirement, so a provisioning failure aborts here rather than
/// running a cage without it; a *withheld* (untrusted) one only warns, and a staging failure for an
/// inline flake warns and skips that flake. The order of the layers is the order of `bin_paths`,
/// and it is the precedence order on the cage `PATH`.
fn provision_tools(prep: &Prepared, runtime: binds::Runtime) -> Result<Provisioned, ExitCode> {
    // Provision the project's declared tools into sbx's store, against the project's
    // effective nixpkgs reference; their bin dirs are prepended to PATH below. A
    // withheld (untrusted) tool only warns; an admitted tool that fails to realise is
    // fatal.
    let mut packages = match crate::sandbox::packages::provision(
        &prep.nix,
        &prep.layout,
        &prep.cwd,
        runtime.app(),
        &prep.nixpkgs,
        &prep.cfg.packages,
    ) {
        Ok(v) => v,
        Err(e) => {
            crate::diag::error(&format!("sbx: {e}"));
            return Err(ExitCode::FAILURE);
        }
    };
    for warning in &packages.warnings {
        crate::diag::warn_config(warning);
    }

    // Provision a trusted project's `nix:` mise tools — the exact-pinned dev toolchain.
    // Their bin dirs go ahead of the native `[packages]` ones, so a project's pinned
    // tool wins over the coarser package layer on a name clash.
    // A cage that does not equip provisions none of them either: realising a tool, or resolving
    // one not pinned yet, is the installing it was asked not to do.
    let tools = if prep.equips {
        mise_tools(prep)?
    } else {
        crate::sandbox::packages::Provisioned {
            bins: Vec::new(),
            roots: Vec::new(),
            warnings: Vec::new(),
        }
    };
    for warning in &tools.warnings {
        crate::diag::warn_config(warning);
    }
    let mut bin_paths = tools.bins;
    bin_paths.extend(packages.bins);

    // The prebuilt backends — `deb:`, `appimage:`, `tarball:` — are provisioned host-side (like
    // `nix:` and a remote `flake:`, not in-cage like an inline `[flakes.<name>]`): sbx resolves
    // each declared locator to a hash (pinned in the
    // per-project lock), builds the generated unpack+autoPatchelf derivation into sbx's store,
    // prepends its bin to PATH, and seeds its closure (its root joins `packages.roots`). All three
    // unpack at *build* time — an AppImage's squashfs is never self-mounted at runtime, which the
    // seccomp cage forbids anyway. A declared package is a requirement: a provisioning failure aborts
    // the launch naming it, never runs without it.
    let ctx = prebuilt_ctx(prep, runtime.app());
    for kind in crate::sandbox::prebuilt::DIRECT_ORDER {
        for (name, url) in kind.packages(&prep.cfg.packages) {
            let decor = crate::sandbox::prebuilt::decor_of(&prep.cfg.packages, &name);
            match crate::sandbox::prebuilt::provision(kind, &ctx, &name, &url, &decor) {
                Ok((bin, root)) => {
                    bin_paths.push(bin);
                    packages.roots.push(root);
                }
                Err(e) => {
                    crate::diag::error(&format!(
                        "sbx: cannot provision {} package `{name}` ({url}): {e}",
                        kind.name()
                    ));
                    return Err(ExitCode::FAILURE);
                }
            }
        }
    }

    // The `<backend>:resolve` packages are the auto-upgrade form: sbx runs the profile's resolve
    // command in a hermetic sandbox to discover the newest download URL, then resolves+builds it
    // exactly like the direct form (same per-project lock and gcroot). A warm launch reuses the pin
    // offline and does NOT run the command. The command runs with sbx's base tools plus the app's own
    // `nix:` bins and every direct package's bin on PATH (so a command that needs e.g. `jq` declares
    // it), and sbx's own store + CA bundle bound. The cage is built once, here: a resolver never sees
    // another resolver's bin, only the direct layer's.
    // The same name the session's own cage will carry, so a resolve command shows up under the
    // project or app it is resolving for; the cage marks it as its own.
    let resolve_slug = crate::sandbox::naming::cage_slug(runtime.app(), &prep.cwd);
    let resolve_cage = {
        let mut bins = prep.userland.bin_paths.clone();
        bins.extend(bin_paths.iter().cloned());
        crate::sandbox::resolve::ResolveCage {
            bwrap: prep.bwrap.as_path(),
            store_src: crate::store::physical_path(&prep.layout, std::path::Path::new("/nix")),
            shell_bin: prep.userland.shell_bin.as_path(),
            ca_bundle: prep.userland.ca_bundle_src.as_path(),
            bins,
            limits: &prep.cfg.limits,
            slug: &resolve_slug,
        }
    };
    for kind in crate::sandbox::prebuilt::RESOLVE_ORDER {
        for (name, command) in kind.resolve_packages(&prep.cfg.packages) {
            let decor = crate::sandbox::prebuilt::decor_of(&prep.cfg.packages, &name);
            match crate::sandbox::prebuilt::provision_resolve(
                kind,
                &ctx,
                &name,
                &command,
                &resolve_cage,
                &decor,
            ) {
                Ok((bin, root)) => {
                    bin_paths.push(bin);
                    packages.roots.push(root);
                }
                Err(e) => {
                    crate::diag::error(&format!(
                        "sbx: cannot provision {} resolver package `{name}`: {e}",
                        kind.name()
                    ));
                    return Err(ExitCode::FAILURE);
                }
            }
        }
    }

    // A remote `flake:` package is built host-side into the shared store and seeded per project (see
    // `packages::provision`), so it lands once and is reused everywhere like a `nix:` tool — its `bin/`
    // is already on PATH via the provisioned package bins. Only inline `[flakes.<name>]` flakes still
    // build in-cage here: an inline flake is local content the user staged, and building local content
    // host-side is exactly what `is_valid_flake_ref` refuses for a remote ref, so the inline case stays
    // contained in the cage. Their out-link `bin` directories join PATH now, ahead of the base like
    // every other declared tool, and need not exist yet: the in-cage `nix build` creates each one
    // before the command runs, exactly as the mise shims dir is on PATH before mise populates it.
    // Each quad carries the build ref, the content-hash-keyed build *target*
    // out-link, the stable *good* out-link PATH resolves through (kept at the last good build on a
    // failure), and the flake name.
    let mut flake_pairs: Vec<(String, PathBuf, PathBuf, String)> = Vec::new();
    let mut inline_flake_names: Vec<String> = Vec::new();

    // Inline `[flakes.<name>]` flakes: stage each `flake.nix` to a content-keyed directory on disk,
    // bind it read-only into the cage at `/opt/sbx/flakes/<name>`, and build `path:<dir>#<attr>`
    // through the *same* in-cage wrap as a `flake:` package (appended to `flake_pairs`). The out-link
    // is keyed by the source's content hash, so editing the flake in the config rebuilds at the next
    // launch — a fresh hash the warm short-circuit misses — while an unchanged flake reuses the warm
    // build. Trusted-only, like `flake_packages`. Best-effort: a staging failure warns and skips that
    // one flake rather than failing the launch.
    let mut inline_flake_binds: Vec<binds::ExtraBind> = Vec::new();
    for (name, content, attr) in crate::sandbox::packages::flake_inline_packages(&prep.cfg.packages)
    {
        let (dir, hash) =
            match crate::sandbox::flake_inline::stage(prep.layout.data_dir(), &content) {
                Ok(v) => v,
                Err(e) => {
                    crate::diag::warn_config(&format!(
                        "inline flake `{name}` could not be staged ({e}) — skipping it"
                    ));
                    continue;
                }
            };
        let incage = binds::flake_inline_incage(&name);
        let build_ref = format!("path:{}#{attr}", incage.display());
        // The content-hash-keyed target rebuilds when the inline flake is edited; the name-only good
        // out-link is the stable PATH entry the wrap keeps at the last good build on a failure.
        let target = binds::flake_out_link_hash(&name, &hash);
        let good = binds::flake_out_link(&name);
        inline_flake_binds.push(binds::ExtraBind {
            src: dir,
            dest: incage,
            writable: false,
        });
        bin_paths.push(good.join("bin"));
        inline_flake_names.push(name.clone());
        flake_pairs.push((build_ref, target, good, name));
    }

    Ok(Provisioned {
        bin_paths,
        package_roots: packages.roots,
        tool_roots: tools.roots,
        flake_pairs,
        inline_flake_names,
        inline_flake_binds,
    })
}

/// The in-cage desktop portal and the two host relays that serve it.
///
/// Field order is the drop order, and it is the order the four locals this replaced were declared
/// in — `portal_host`, `notify_relay`, `theme_relay`, then the provisioned stack — reversed, since
/// locals drop in reverse declaration order and a struct's fields drop in declaration order. The
/// one edge that is load-bearing is the notifications relay's: it must disconnect from the private
/// bus before `host_dir` removes the directory that socket lives in, and it does here.
///
/// No `Drop` of its own: the launch moves `host_dir`, `notify_relay` and `theme_relay` out one at a
/// time into the [`LaunchGuard`] literal, which is what finally owns them.
struct PortalStack {
    /// The live theme relay, mirroring host light/dark changes into the cage's GSettings keyfile.
    /// It writes only a host-side file, so its position relative to `host_dir` is not load-bearing.
    theme_relay: Option<crate::sandbox::theme_relay::ThemeRelay>,
    /// The desktop-notifications relay bridging the private bus to the host daemon. Dropped before
    /// `host_dir`, so it disconnects before the socket it is attached to is removed.
    notify_relay: Option<crate::sandbox::notify_relay::NotifyRelay>,
    /// The portal's host-side runtime directory. Dropping it removes the directory, the private
    /// bus socket and the generated bus configuration.
    host_dir: Option<crate::sandbox::portal::HostDir>,
    /// The provisioned portal stack — `dbus-daemon`, `xdg-desktop-portal` and the GTK backend —
    /// whose store roots join the project store and whose programs the command wrap runs. `Some`
    /// implies `host_dir` is `Some`.
    portal: Option<crate::sandbox::portal::Provision>,
}

/// Provision the in-cage desktop portal and start the relays it needs, or degrade to no portal.
///
/// Wanted under `gui = "wayland"` **and** `dbus = true`, and gated on both because the GTK backend
/// renders through the compositor. Every failure here costs the file chooser and nothing else: the
/// app runs, falling back to its own dialog. `dbus = true` without a display is warned about rather
/// than silently ignored.
fn portal_stack(
    prep: &Prepared,
    runtime: binds::Runtime,
    needles: crate::sandbox::notify_sink::Needles,
) -> PortalStack {
    let mut portal_host: Option<crate::sandbox::portal::HostDir> = None;
    let mut notify_relay: Option<crate::sandbox::notify_relay::NotifyRelay> = None;
    let mut theme_home: Option<std::path::PathBuf> = None;

    // In-cage desktop portal: under `gui = "wayland"` AND `dbus = true`, provision the portal
    // stack (dbus + xdg-desktop-portal + the GTK backend) host-side — before the seed, so its roots
    // join the project store — and read the host theme, best-effort, to seed the cage's light/dark
    // scheme at launch. The wrap that starts the private bus is applied after every other command
    // wrap (below), so the bus is up before the app. Best-effort: a provisioning failure warns and
    // the app runs without an in-cage portal (its file chooser then falls back to its own dialog).
    // Requires the Wayland display (the GTK backend renders through the compositor), so it is gated
    // on both. The private bus touches no host socket, so the network posture does not gate it.
    // The portal's host-side runtime directory, bound into the cage so the in-cage dbus-daemon's
    // socket is reachable from the host (the notifications relay attaches there). Created alongside
    // the provision so `portal` being `Some` implies the directory exists; a create failure drops the
    // portal (fail-closed: no bus rather than a broken one). Held until the launch ends by the guard.
    let portal = if prep.cfg.dbus && matches!(prep.cfg.gui, crate::config::GuiPolicy::Wayland) {
        match crate::sandbox::portal::provision(&prep.nix, &prep.layout, &prep.nixpkgs) {
            Ok(p) => match crate::sandbox::portal::HostDir::create(&prep.layout) {
                Ok(hd) => {
                    // Start the desktop-notifications relay against the private-bus socket the portal
                    // exposes on the host. It waits for the in-cage dbus-daemon to create the socket,
                    // then owns `org.freedesktop.Notifications` on the private bus and forwards to the
                    // host daemon (re-emitting its signals back). Best-effort: no host bus or a socket
                    // that never appears just leaves the app without notifications — the in-cage picker
                    // and at-launch theme are unaffected.
                    notify_relay = Some(crate::sandbox::notify_relay::NotifyRelay::start(
                        hd.socket(),
                        needles,
                    ));
                    // The home the live-theme relay writes into, started below once the host's theme
                    // has been read. Derived exactly as `build_spec` binds it, so both target the same
                    // file — and handed over unjoined because the relay walks the rest of the way
                    // itself, refusing a symlink at every cage-writable component. Best-effort: a
                    // home path that cannot be resolved just leaves the at-launch theme.
                    theme_home = binds::home_src(prep.layout.data_dir(), &prep.cwd, runtime).ok();
                    portal_host = Some(hd);
                    Some(p)
                }
                Err(e) => {
                    crate::diag::warn(&format!(
                        "`dbus = true` but the portal runtime directory could not be created \
                         ({e}) — running without an in-cage file chooser"
                    ));
                    None
                }
            },
            Err(e) => {
                crate::diag::warn(&format!(
                    "`dbus = true` but the in-cage portal could not be provisioned ({e}) — \
                     running without an in-cage file chooser"
                ));
                None
            }
        }
    } else if prep.cfg.dbus {
        // `dbus = true` without a display: the in-cage portal's GTK backend renders on the
        // compositor, so it cannot stand up. Warn rather than silently doing nothing.
        crate::diag::warn(
            "`dbus = true` needs `gui = \"wayland\"` (the in-cage portal renders on the \
             compositor) — running without a desktop portal",
        );
        None
    } else {
        None
    };
    // The host light/dark preference, read host-side (best-effort) for the theme relay to seed the
    // cage with. Read over the session bus directly rather than by running a provisioned
    // `dbus-send`: a binary in sbx's relocated store names an interpreter under a `/nix` the host
    // does not have, so it could not be executed here at all.
    let host_theme = portal
        .as_ref()
        .map(|_| crate::sandbox::theme_relay::read_host_theme());
    // The live-theme relay: it writes that preference into the in-cage GSettings keyfile, and mirrors
    // later host light/dark switches there (through the home bind), so the in-cage portal re-emits
    // SettingChanged and the app follows the change live. The seed is its to write rather than the
    // cage's own start-up: the launch goes on preparing for as long as a first one takes to download,
    // and a value read before that must not land over a switch the relay wrote meanwhile.
    let theme_relay = match (theme_home, host_theme) {
        (Some(home), Some(theme)) => {
            Some(crate::sandbox::theme_relay::ThemeRelay::start(home, theme))
        }
        _ => None,
    };

    PortalStack {
        theme_relay,
        notify_relay,
        host_dir: portal_host,
        portal,
    }
}

/// The host-side layers a rendering or hardware-facing cage needs in its store.
///
/// Four independent holes with one doctrine: each is wanted only under some posture, each is
/// fetched by a `provision` of the shared shape, and none of them may fail a launch — see
/// [`optional_layer`]. What a hole that cannot be provisioned costs is the feature it serves.
///
/// None of these owns a host resource, so the type has no `Drop`.
struct HardwareLayers {
    /// `certutil`, for importing sbx's per-session MITM CA into a Chromium/Electron cage's NSS db.
    /// Wanted only where the cage both renders and filters egress.
    ca_trust: Option<crate::sandbox::catrust::CaTrust>,
    /// This host's NVIDIA bridge, when there is one. Resolved **once** for its three readers — the
    /// GPU layer's provisioning, the binds and env, and the device grant — because it walks the
    /// host's driver directories and `/dev`, and three walks would be three chances to disagree.
    nvidia: Option<crate::sandbox::gpu::NvidiaBridge>,
    /// What a WSL host offers, under `gpu = true`: the bridge libraries and, beside them, the
    /// compute halves. Resolved once for its two readers, the binds and the device grant, for the
    /// reason the NVIDIA bridge is.
    wsl: Option<crate::sandbox::gpu::WslGpu>,
    /// mesa's DRI drivers, under `gpu = true`.
    gpu: Option<crate::sandbox::gpu::GpuLayer>,
    /// The PulseAudio client userspace, under `audio = true`.
    audio: Option<crate::sandbox::audio::AudioLayer>,
}

/// Provision the CA-trust, GPU and audio layers this posture asks for, and resolve the NVIDIA
/// bridge that two of them read.
///
/// Provisioned before the project store is seeded, so every root joins it and the cage reads all of
/// them through `/nix`. Each is best-effort: a fetch that fails warns and costs its own feature.
fn hardware_layers(prep: &Prepared) -> HardwareLayers {
    // CA trust for a Chromium/Electron engine under a filtering posture: Chromium ignores the
    // CA-file env vars sbx sets and reads its own NSS db, so under the egress MITM it rejects
    // sbx's per-session CA and every page fails to load. When the cage BOTH renders (`gui =
    // "wayland"` for a window, `"offscreen"` for a headless browser) AND filters egress,
    // provision `certutil` (part of the rendering hole, like the fonts) so the command wrap below
    // can import the bound CA into the cage's NSS db. Gated to exactly those cages — a plain CLI
    // tool needs nothing (its env-reading TLS already trusts the CA), and `shared`/`none` has no
    // MITM CA. Best-effort: a provisioning failure warns and the app runs (and fails its own
    // HTTPS) rather than blocking the launch.
    let ca_trust = optional_layer(
        prep,
        prep.cfg.gui.renders()
            && matches!(prep.cfg.network, crate::config::NetworkPolicy::Allowlist(_)),
        crate::sandbox::catrust::provision,
        |e| {
            format!(
                "this `gui` posture renders under a network allowlist but certutil could not \
                 be provisioned ({e}) — a Chromium/Electron engine will not trust the egress \
                 proxy"
            )
        },
    );

    // Under `gpu = true`, provision mesa's DRI drivers host-side so the cage can render with
    // hardware acceleration. Provisioned here — before the seed — so mesa's store root joins the
    // project store and the cage reads the drivers through `/nix`; the env pointing libgbm/libEGL
    // at them is applied in the launch block below. Best-effort, like the fonts: a fetch that fails
    // warns and the app runs (falling back to software rendering) rather than failing the launch.
    // Resolved once for its three readers: the GPU layer's provisioning (which adds GLVND only
    // where there is a bridge to serve), the binds and env below, and the device grant further
    // down. It walks the host's driver directories and `/dev`, so asking three times would be
    // three walks and, worse, three chances to disagree.
    let nvidia = prep
        .cfg
        .gpu
        .then(crate::sandbox::gpu::nvidia_bridge)
        .flatten();
    let wsl = prep.cfg.gpu.then(crate::sandbox::gpu::wsl_gpu).flatten();
    let mut gpu_notes = Vec::new();
    let gpu_layer = optional_layer(
        prep,
        prep.cfg.gpu,
        |nix, layout, nixpkgs| {
            crate::sandbox::gpu::provision(nix, layout, nixpkgs, nvidia.as_ref(), &mut gpu_notes)
        },
        |e| {
            format!(
                "`gpu = true` but the mesa drivers could not be provisioned \
                 ({e}) — rendering may fall back to software"
            )
        },
    );
    for note in &gpu_notes {
        crate::diag::warn(note);
    }

    // Under `audio = true`, provision the PulseAudio client library (`libpulse.so.0`) host-side so
    // the cage can open capture/playback streams. Provisioned here — before the seed — so its store
    // root joins the project store and the cage reads the library through `/nix`; the env pointing
    // the app's loader at it (and the socket bind) is applied in the launch block below. Best-effort,
    // like the fonts and mesa: a fetch that fails warns and the app runs (without audio).
    let audio_layer = optional_layer(
        prep,
        prep.cfg.audio,
        crate::sandbox::audio::provision,
        |e| {
            format!(
                "`audio = true` but the audio userspace could not be provisioned \
                 ({e}) — the app runs without audio"
            )
        },
    );

    HardwareLayers {
        ca_trust,
        nvidia,
        wsl,
        gpu: gpu_layer,
        audio: audio_layer,
    }
}

/// The GUI-hole store roots to seed alongside the packages and tools: the fonts, plus — when the
/// posture provisioned them — certutil, mesa (with its GLVND paths), the audio userspace, the GUI
/// data set and the portal stack.
///
/// Gathered in one place so the seed takes one list: the cage reads every one of them through
/// `/nix`, and a root left out of it is a library the cage cannot open.
fn gui_store_roots(
    font_roots: &[PathBuf],
    hw: &HardwareLayers,
    guidata: Option<&crate::sandbox::guidata::GuiDataLayer>,
    portal: Option<&crate::sandbox::portal::Provision>,
) -> Vec<PathBuf> {
    let mut gui_roots: Vec<PathBuf> = font_roots.to_vec();

    if let Some(ct) = &hw.ca_trust {
        gui_roots.push(ct.root.clone());
    }
    if let Some(layer) = &hw.gpu {
        gui_roots.push(layer.root.clone());
        gui_roots.extend(layer.glvnd.iter().cloned());
    }
    if let Some(layer) = &hw.audio {
        gui_roots.extend(layer.roots.iter().cloned());
    }
    if let Some(layer) = guidata {
        gui_roots.push(layer.root.clone());
    }
    if let Some(p) = portal {
        gui_roots.extend(p.roots.iter().cloned());
    }

    gui_roots
}

/// The session record every lens opens its own file from, or `None` when `[observe] record` is off
/// or the project has no identity a record can be attributed to.
///
/// `needles` is the launch's own set, borrowed and cloned by `Arc` rather than built here: the same
/// set the notifier redacts against, filled in later once the egress proxy has resolved this
/// launch's secrets. A fresh set would stay empty for the session and every recorded line would go
/// to disk in the clear.
///
/// The project key is that of [`binds::project_identity`]'s canonical path
/// ([`crate::sandbox::egress_stats::project_key`]), the derivation every reader of a record keys
/// on, so a record and a reader standing in the same project agree on the name; a project whose
/// path is not text records nothing.
fn record_wiring(
    prep: &Prepared,
    runtime: binds::Runtime,
    needles: &crate::sandbox::notify_sink::Needles,
) -> Option<crate::sandbox::lens::RecordWiring> {
    if !prep.cfg.observe_record {
        return None;
    }
    let (_, canonical) = binds::project_identity(&prep.cwd).ok()?;
    let app = runtime.app().map(str::to_string);
    crate::sandbox::lens::RecordWiring::new(&canonical, app, Arc::clone(needles))
}

/// Every warning of a launch configured by `cfg` that drops or withholds something for want of
/// trust, in the order the launch prints them: the trust drops among the resolution's own warnings,
/// then the line for the packages provisioning withholds, the one for the `nix:` tools a cage that
/// `equips` withholds, and the one for the project's mise files. Each is the line its producer
/// prints, from the same function and the same inputs, so what the launch announces is what the
/// terminal read.
///
/// What the notifier and a detached session's log both read. The packages and tools the launcher
/// withholds are not among the resolution's warnings, so a filter on
/// [`crate::config::is_trust_drop`] over those alone would announce neither.
pub(super) fn trust_drops(cfg: &crate::config::Resolved, equips: bool) -> Vec<String> {
    let mut drops: Vec<String> = cfg
        .warnings
        .iter()
        .filter(|w| crate::config::is_trust_drop(w))
        .cloned()
        .collect();
    drops.extend(crate::sandbox::packages::withheld(&cfg.packages));
    if let Some(mise) = cfg.mise.as_ref().filter(|_| equips) {
        drops.extend(crate::sandbox::nixhub::withheld(&mise.files, mise.state));
    }
    drops.extend(withheld_mise(cfg));
    drops
}

/// Announce each of `drops` on `notifier` as a `Trust` notification.
fn announce_trust_drops(notifier: &crate::sandbox::notify_sink::Notifier, drops: &[String]) {
    for warning in drops {
        notifier.block(crate::notify::Block {
            event: crate::notify::NotifyEvent::Trust,
            subject: warning.clone(),
            reason: "not-trusted".to_string(),
            detail: String::new(),
            fix: "sbx trust".to_string(),
        });
    }
}

/// Stand up the refusal notifier (`[notify]`) and announce what this launch drops or withholds for
/// want of trust ([`trust_drops`]).
///
/// First, because it must exist before the first lens that can refuse anything: the exec
/// supervisor below takes it, and nothing may be refused in the gap. The credential set it redacts
/// against is filled in later, once the egress proxy has resolved this launch's secrets — the
/// needles are shared by `Arc`, so the supervisor holds the same set that resolution fills.
///
/// The trust drops are announced here rather than left in the launch's warning list because the
/// symptom otherwise arrives much later and in disguise: a cage that is not shaped the way its
/// config plainly reads.
fn notify_wiring(
    prep: &Prepared,
    runtime: binds::Runtime,
    notify_needles: crate::sandbox::notify_sink::Needles,
) -> Arc<crate::sandbox::notify_sink::NotifyWiring> {
    // The refusal notifier (`[notify]`), stood up before the first lens that can refuse anything and
    // held for the whole launch. The credential set it redacts against is filled in below, once the
    // egress proxy has resolved this launch's secrets — the exec supervisor needs the notifier before
    // that resolution happens, and nothing can be refused in between.
    // Which sandbox every announcement names. The pid is this launcher's — the one `sbx session ls`
    // lists and `sbx session attach`/`sbx session stop` take — so a notification points at something
    // to act on.
    let notify_origin = crate::notify::Origin {
        app: match runtime {
            binds::Runtime::GlobalApp(name) | binds::Runtime::ProjectApp(name) => name.to_string(),
            binds::Runtime::ProjectDefault => String::new(),
        },
        project: prep
            .cwd
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default(),
        pid: std::process::id(),
    };
    let notify_wiring = Arc::new(crate::sandbox::notify_sink::NotifyWiring {
        notifier: Arc::new(crate::sandbox::notify_sink::Notifier::start(
            prep.cfg.notify,
            Arc::clone(&notify_needles),
            &notify_origin,
        )),
        needles: notify_needles,
    });

    // The trust lens: a security field this project declared and sbx dropped, because the config
    // carrying it is not trusted. Announced here, once the notifier exists, because the symptom
    // otherwise arrives much later and in disguise — a cage that is not shaped the way its config
    // plainly reads, with the explanation buried in the launch's warning list.
    announce_trust_drops(
        &notify_wiring.notifier,
        &trust_drops(&prep.cfg, prep.equips),
    );

    notify_wiring
}

/// The supervisor behind the exec and content lenses, and the cage-side wiring it needs.
///
/// Field order is the drop order the two locals this replaced had — `proc_enforce_guard` was
/// declared first, so on an early exit `proc_binds` dropped first — and it is reproduced here for
/// the rule rather than for an effect: a `Vec<ExtraBind>` is plain data, and only `guard` has a
/// `Drop` that does anything. No `Drop` of its own, so the launch moves `guard` out into the
/// [`LaunchGuard`] literal.
struct ProcLens {
    /// What the cage needs mounted for the shim to reach the supervisor: the shim binary itself and
    /// the handoff socket.
    binds: Vec<binds::ExtraBind>,
    /// The running supervisor. `Some` forces the supervised launch path — its receive loop is a
    /// host thread that must outlive the cage.
    guard: Option<crate::sandbox::proc_enforce::ProcEnforce>,
    /// The `[fs] scan` this launch runs with, for the cages its tasks run in: built once, since a
    /// scanner is what a long list costs.
    scan: Option<crate::sandbox::proc_enforce::ContentScan>,
}

/// Stand up the seccomp user-notification supervisor when this launch declared either lens, and
/// register the wrap that puts the shim innermost.
///
/// The two lenses ride **one** supervisor — it is the same notification listener, read for a
/// different syscall — so `[fs] scan` brings it up on its own rather than depending on `[proc]`,
/// which would tie one guarantee to an unrelated one. With `[proc]` off the exec side is a denylist
/// with nothing on it, which is what the shim's filter produces anyway.
///
/// Fail-closed throughout: a scan that will not compile, a shim that cannot be placed, or a
/// supervisor that will not start refuses the launch. A cage that ran anyway would report a
/// protection it does not have.
fn proc_lens<'a>(
    prep: &'a Prepared,
    notify_wiring: &crate::sandbox::notify_sink::NotifyWiring,
    record: Option<&crate::sandbox::lens::RecordWiring>,
    wraps: &mut Vec<(WrapLayer, CommandWrap<'a>)>,
) -> Result<ProcLens, ExitCode> {
    // Exec enforcement (`[proc] mode = enforce|ask`): stand up the seccomp user-notification
    // supervisor and wrap the command with the in-cage shim, **innermost** — so only the agent
    // command and its children are filtered, not the provisioning/egress plumbing wrapped around it
    // below. What makes that exemption safe rather than a hole is `plumbing`: the programs those
    // outer preambles run are pinned read-only from the shared store, so an unfiltered preamble
    // cannot be an agent-supplied one. It also says which of them the agent can still steer. Its guard forces the supervised path (a live parent
    // for the supervisor thread).
    // Fail-closed: if the supervisor cannot be stood up, the launch is refused rather than running the
    // command unenforced.
    let mut proc_enforce_guard = None;
    let mut proc_binds: Vec<binds::ExtraBind> = Vec::new();
    // The content lens rides the same supervisor as exec enforcement — it is the same notification
    // listener, read for a different syscall. So `[fs] scan` brings the supervisor up on its own:
    // making it depend on `[proc]` would tie one guarantee to an unrelated one.
    let content_lens = if prep.cfg.fs.scan.is_empty() {
        None
    } else {
        let window = prep.cfg.fs.scan_window();
        match crate::open_policy::OpenPolicy::compile(&prep.cfg.fs.scan, window) {
            Ok(policy) => policy.map(|policy| {
                let root = std::fs::canonicalize(&prep.cwd).unwrap_or_else(|_| prep.cwd.clone());
                crate::sandbox::proc_enforce::ContentScan::new(policy, root)
            }),
            Err(e) => {
                // Refused rather than dropped: a launch that ran with a scan it could not build
                // would report a protection it does not have.
                crate::diag::error(&format!(
                    "sbx: cannot build the `[fs] scan` content scanner: {e}"
                ));
                return Err(ExitCode::FAILURE);
            }
        }
    };
    if execs_supervised(&prep.cfg) || prep.learn_exec {
        // The shim is sbx's own embedded binary, laid down under the data directory. Refusing when
        // it cannot be placed is the point: the alternative would be binding some other executable
        // into the cage, which is the exposure the dedicated shim exists to remove.
        let shim_bin = crate::store::ensure_proc_shim(&prep.layout).map_err(|e| {
            crate::diag::error(&format!("sbx: cannot place the exec-enforcement shim: {e}"));
            ExitCode::FAILURE
        })?;
        // With `[proc]` off, the lens is what this launch asked for.
        let exec_policy = if prep.cfg.proc.enforcing() {
            prep.cfg.proc.clone()
        } else {
            crate::proc_policy::ProcPolicy::no_rule()
        };
        let (guard, wiring) = crate::sandbox::proc_enforce::start(
            prep.layout.data_dir(),
            &shim_bin,
            exec_policy,
            content_lens.clone(),
            Arc::clone(&notify_wiring.notifier),
            prep.learn_exec,
            record,
        )
        .map_err(|e| {
            crate::diag::error(&format!("sbx: cannot start exec enforcement: {e}"));
            ExitCode::FAILURE
        })?;
        // The flag rides in the closure so the filter the cage installs matches the lens the
        // supervisor was started with — the two are decided once, together.
        let open_lens = wiring.open_lens;
        wraps.push((
            WrapLayer::ProcEnforce,
            Box::new(move |cmd| crate::sandbox::proc_enforce::wrap_command(cmd, open_lens)),
        ));
        proc_binds = wiring.binds;
        proc_enforce_guard = Some(guard);
    }

    Ok(ProcLens {
        binds: proc_binds,
        guard: proc_enforce_guard,
        scan: content_lens,
    })
}

/// Register the two mise equip lanes, and hand back the environment that has the cage's mise trust
/// an approved project's configuration.
///
/// Mise-backed tools are equipped **in-cage at launch** rather than provisioned host-side, in two
/// distinct lanes with different owners. Lane 1 is the app's `[packages] mise:` tools: durable,
/// trusted-only declarations, equipped globally into the cage's own mise config, with `--pin` so
/// the installed version is what the shim resolves for the life of the launch. Lane 2 is the
/// project's own `.mise.toml` non-`nix:` tools, once the project is trusted, equipped locally with
/// `install`, which reads that file and writes nothing — the pin belongs to the config sbx owns,
/// never to the user's.
///
/// Both fetch, so both wrap the command inside the egress wrap, and both are skipped under
/// `network = "none"` with a warning rather than a refusal: an already-equipped tool still resolves
/// through its persisted shim.
///
/// The two lanes share [`WrapLayer::MiseEquip`] and the sort is stable, so they must be registered
/// in this order and from this one place.
fn mise_equip_lanes<'a>(
    prep: &'a Prepared,
    runtime: binds::Runtime,
    wraps: &mut Vec<(WrapLayer, CommandWrap<'a>)>,
) -> Vec<(String, String)> {
    // Tell the in-cage mise to trust the configuration of a project approved as it stands, whether or
    // not it declares a tool or the network lets one be fetched: the hook an interactive shell runs
    // leaves a file mise does not trust alone, and asks for the approval `sbx trust` already gave.
    // This applies for the whole launch, so an agent's own `sbx mise` there reads the project config
    // too. A distinct key, so its
    // position in the env layering is immaterial; a trusted config could still override it
    // (self-harm only).
    let mut trusted_env: Vec<(String, String)> = Vec::new();
    if prep.project_lane && prep.cfg.mise.is_some() && !prep.cfg.withholds_project_mise() {
        trusted_env.push((
            "MISE_TRUSTED_CONFIG_PATHS".to_string(),
            prep.cwd.to_string_lossy().into_owned(),
        ));
    }
    let global_mise = crate::sandbox::packages::mise_packages(&prep.cfg.packages);
    // The project's own lane, unless this cage serves only the declarations of its group.
    let auto_equip = if prep.project_lane {
        auto_equip_tokens(&prep.cfg)
    } else {
        Vec::new()
    };
    // A global app's Lane-1 `mise use -g` must install an app `[packages] mise:` tool into the
    // app-global home pool (installed once, shared across projects, and where `sbx app show`/`list`/
    // `gc` read), not the ambient per-project primary. Pin the equip step there for a global app;
    // for `sbx run`/a per-project app the ambient primary is already the app-global home, so no pin.
    let app_global_mise_dir = binds::app_equip_data_dir(runtime);
    let suggest_project_pool = suggests_project_pool(runtime, prep.cfg.apps_read_project_pool);
    if !global_mise.is_empty() || !auto_equip.is_empty() {
        if matches!(prep.cfg.network, crate::config::NetworkPolicy::Isolated) {
            // `network = "none"`: a mise tool cannot be fetched, so skip the equip (it would only
            // fail). An already-equipped tool still resolves through its persisted shim, so this
            // is a warning, not a hard error.
            let declared = mise_token_display(global_mise.iter().chain(auto_equip.iter()));
            crate::diag::warn_config(&format!(
                "mise tools [{declared}] are declared but `network = \"none\"` — they \
                 cannot be fetched and will be absent unless already equipped"
            ));
        } else {
            if !auto_equip.is_empty() {
                if !prep.in_batch {
                    // The display copy only. The tokens handed to `wrap_mise_equip` below stay raw
                    // on purpose: they ride `\"$@\"` positionally and must reach mise exactly as the
                    // project wrote them.
                    let shown = mise_token_display(auto_equip.iter());
                    crate::diag::error(&format!(
                        "sbx: equipping non-nix tools in-cage via mise, if not installed yet: \
                         {shown} (each backend's host must be in [network].allow under an \
                         allowlist)"
                    ));
                }
                wraps.push((
                    WrapLayer::MiseEquip,
                    Box::new(move |cmd| {
                        wrap_mise_equip(
                            &prep.userland.mise_bin,
                            &prep.userland.shell_bin,
                            // `install` of what is missing, and deliberately no `--pin` here:
                            // this lane equips the tools the PROJECT's own `.mise.toml` asks for,
                            // and that file belongs to the user. `install` reads it and writes
                            // nothing; pinning would rewrite a version the project chose to leave
                            // floating, in a file sbx does not own. The pin belongs to lane 1
                            // below, whose config file is the cage's own and is sbx's to write.
                            // A tool already satisfied is not reinstalled: a launch never moves a
                            // version (see `EquipVerb::InstallMissing`).
                            EquipVerb::InstallMissing {
                                suggest_project_pool,
                                env_bin: &prep.userland.env_bin,
                            },
                            &auto_equip,
                            // Lane 2 (project `.mise.toml` tools) runs under the ambient primary —
                            // the per-project pool for a global app, which is where these belong.
                            None,
                            // In the project, whose own mise file is what this lane equips.
                            false,
                            cmd,
                        )
                    }),
                ));
            }
            if !global_mise.is_empty() {
                if !prep.in_batch {
                    errln!("{}", equip_announcement(&global_mise));
                }
                wraps.push((
                    WrapLayer::MiseEquip,
                    Box::new(move |cmd| {
                        wrap_mise_equip(
                            &prep.userland.mise_bin,
                            &prep.userland.shell_bin,
                            // `--pin` writes the RESOLVED version into the cage's mise config
                            // instead of the floating request. Without it the config keeps saying
                            // `latest`, and the tool on the cage PATH is a shim — a symlink back to
                            // mise — which re-resolves that request on every exec: the day upstream
                            // publishes a version the pool does not hold, the shim refuses to run
                            // and the app stops launching, with nothing about the cage having
                            // changed. Pinning is what actually freezes a launch at the installed
                            // version. Its other half is `--bump` on the roll (see
                            // [`mise_upgrade_cmd`]): an exact pin is a range `mise upgrade` would
                            // consider already satisfied, so without it the roll would go quiet.
                            // Neither half works alone.
                            EquipVerb::PinGlobally,
                            &global_mise,
                            // Pin the install to the app-global home pool for a global app (see
                            // above); None for other runtimes, where the ambient primary is already
                            // app-global.
                            app_global_mise_dir.as_deref(),
                            // Away from the project's mise file: see `MISE_OUTSIDE_PROJECT`.
                            true,
                            cmd,
                        )
                    }),
                ));
            }
        }
    }

    trusted_env
}

/// Whether a failed install of the project's own tools should name `[apps] read_project_pool`.
///
/// Only a global app can read the pool `sbx run` fills, so it is the one runtime for which naming
/// that grant points at a remedy, and only while the project has not granted it.
fn suggests_project_pool(runtime: binds::Runtime, reads_project_pool: bool) -> bool {
    matches!(runtime, binds::Runtime::GlobalApp(_)) && !reads_project_pool
}

/// Register the in-cage build of this launch's inline flakes.
///
/// Local content the user staged is built **inside** the cage, never host-side — which is exactly
/// what `is_valid_flake_ref` refuses for a remote ref, and a remote `flake:` package is built
/// host-side by `packages::provision` instead. The build fetches its inputs, so like the mise lanes
/// it wraps the command inside the egress wrap and is skipped under `network = "none"`.
///
/// The wrap short-circuits on an out-link already realised in the project's store, so a warm launch
/// is a no-op and an already-built flake runs offline.
fn inline_flake_build<'a>(
    prep: &'a Prepared,
    flake_pairs: &'a [(String, PathBuf, PathBuf, String)],
    inline_flake_names: &[String],
    wraps: &mut Vec<(WrapLayer, CommandWrap<'a>)>,
) {
    // Inline `[flakes.<name>]` flakes are built in-cage with `nix build --out-link` — the local
    // content the user staged is contained by the cage, never built host-side (which
    // `is_valid_flake_ref` refuses for a remote ref; a remote `flake:` package is built host-side by
    // `packages::provision`). The build fetches its inputs, so (like the mise equip) it wraps the
    // command *before* the egress wrap and is skipped under `network = "none"`. The wrap
    // short-circuits when the out-link is already realised in the project's store, so a warm launch is
    // a no-op and an already-built flake runs offline.
    if !flake_pairs.is_empty() {
        if matches!(prep.cfg.network, crate::config::NetworkPolicy::Isolated) {
            crate::diag::warn_config(&format!(
                "inline flakes [{}] are declared but `network = \"none\"` — they \
                 cannot be built and will be absent unless already present",
                inline_flake_names.join(", ")
            ));
        } else {
            if !prep.in_batch {
                crate::diag::error(&format!(
                    "sbx: building inline flakes in-cage via nix build, if not built yet: {} \
                     (each flake's fetch host must be in [network].allow under an allowlist)",
                    inline_flake_names.join(", ")
                ));
            }
            wraps.push((
                WrapLayer::FlakeEquip,
                Box::new(move |cmd| {
                    wrap_flake_equip(
                        &prep.userland.nix_bin,
                        &prep.userland.shell_bin,
                        &prep.userland.env_bin,
                        &binds::flake_roots_dir(),
                        Path::new(FLAKE_GCROOTS),
                        flake_pairs,
                        cmd,
                    )
                }),
            ));
        }
    }
}

/// The loopback forwarders a launch declared, and what the cage needs mounted to reach them.
///
/// Field order is the drop order the two locals had: `forward_guard` was declared first, so
/// `binds` dropped first on an early exit. Only `guard` has a meaningful `Drop` — it closes the
/// host listeners and unlinks the socket directory. No `Drop` of its own.
struct ForwardUp {
    /// The bound socket directory the in-cage preamble connects through.
    binds: Vec<binds::ExtraBind>,
    /// The running forwarder. `Some` forces the supervised path: its accept loops are host threads
    /// that must outlive the cage.
    guard: Option<forward::Forwarder>,
}

/// Open the declared `forward` ports on host loopback and bridge them into the cage.
///
/// This is what lets a host process — an OAuth `localhost:<port>` callback, a browser reaching a
/// dev server — talk to a service the agent started inside an empty-netns cage. Registered inside
/// the egress wrap, so under an allowlist both forwarders are up before the command runs.
///
/// Skipped under `network = "shared"`, where the cage shares the host netns and a cage loopback
/// service is already on host loopback: the forwarder would be a no-op, and saying so is better
/// than wiring one. A port already in use fails the launch closed.
fn forward_ports<'a>(
    prep: &'a Prepared,
    wraps: &mut Vec<(WrapLayer, CommandWrap<'a>)>,
) -> Result<ForwardUp, ExitCode> {
    // Forwarder loopback forward ports: a declared `forward` opens a host loopback port and
    // bridges it into the cage, so a host process (an OAuth `localhost:<port>` callback, or a
    // dev server) can reach a service the agent started inside the empty-netns cage. Applied
    // *before* the egress wrap below, so under an allowlist both forwarders are up before the
    // command runs (the egress wrap is the outermost, backgrounds its socat, execs the inner
    // which backgrounds the forward socats, execs the real command). Skipped under
    // `network = "shared"`: the cage shares the host netns, so a cage loopback service is already
    // on host loopback and the forwarder is a redundant no-op (noted, not wired). A port already
    // in use fails the launch closed inside `forward::start`.
    let mut forward_guard = None;
    let mut forward_binds: Vec<binds::ExtraBind> = Vec::new();
    if !prep.cfg.forward.is_empty() {
        if !forward::relays(&prep.cfg.network) {
            crate::diag::warn(&format!(
                "forward ports {} declared but `network = \"shared\"` already exposes the \
                 cage loopback to the host — no forwarder needed",
                prep.cfg
                    .forward
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join(",")
            ));
        } else {
            let (guard, wiring) =
                forward::start(&prep.layout, prep.cfg.forward.clone()).map_err(|e| {
                    crate::diag::error(&format!("sbx: {e}"));
                    ExitCode::FAILURE
                })?;
            let forwards = wiring.forwards;
            wraps.push((
                WrapLayer::Forward,
                Box::new(move |cmd| {
                    forward::wrap_command(
                        &prep.userland.socat_bin,
                        &prep.userland.shell_bin,
                        &forwards,
                        cmd,
                    )
                }),
            ));
            forward_binds = wiring.binds;
            forward_guard = Some(guard);
        }
    }

    Ok(ForwardUp {
        binds: forward_binds,
        guard: forward_guard,
    })
}

/// The broker plugins standing in front of a host resource, and the record they share.
///
/// Field order is the drop order, and it is the one [`LaunchGuard`] tears them down in: the brokers,
/// then the record they share. A reader following the record sees the last decision before its socket
/// goes, and the directory the brokers' sockets are in, which the record's guard removes only once
/// empty, is empty by then. No `Drop` of its own: the launch moves `guards` and `feed` out
/// separately.
pub(super) struct BrokersUp {
    /// One guard per standing broker. Each owns a socket file and a detached accept loop.
    guards: Vec<broker::Broker>,
    /// What the cage is told about each standing broker: the socket to bind and the variables that
    /// point its clients at it.
    pub(super) reachable: Vec<broker::Reachable>,
    /// The reader's end of the shared decision record. `None` when no broker stood up, which takes
    /// the launch back to needing no live parent.
    feed: Option<broker::BrokerFeed>,
}

/// What standing the brokers up reads of its caller: a launch, or `sbx secret check`, which resolves
/// a launch's credentials without one ([`super::credentials`]).
pub(super) struct BrokerHost<'a> {
    pub(super) layout: &'a Layout,
    pub(super) cfg: &'a crate::config::Resolved,
    pub(super) cwd: &'a Path,
    pub(super) bwrap: &'a Path,
    /// Whether the note naming each standing broker is left out: [`Prepared::in_batch`] for a
    /// launch, and always for a check, whose brokers stand in front of no cage.
    pub(super) quiet: bool,
    /// The credential set the launch's lines are redacted against, which each broker's own
    /// credential joins. `None` for a check, which writes no such line.
    pub(super) needles: Option<&'a crate::sandbox::notify_sink::Needles>,
    /// The brokers whose `secret` the caller says itself is not read, and why
    /// ([`unread_broker_secrets`]): that is not printed here too. `None` for a launch.
    pub(super) told: Option<&'a std::collections::BTreeMap<String, String>>,
}

impl<'a> BrokerHost<'a> {
    /// What `prep` answers for its own launch, whose lines are redacted against `needles`.
    fn of(prep: &'a Prepared, needles: &'a crate::sandbox::notify_sink::Needles) -> Self {
        Self {
            layout: &prep.layout,
            cfg: &prep.cfg,
            cwd: &prep.cwd,
            bwrap: &prep.bwrap,
            quiet: prep.in_batch,
            needles: Some(needles),
            told: None,
        }
    }
}

/// The plugin that stands in front of the resource `binding` names, or why a launch gives the cage
/// no broker for it. Nothing is stood up to answer, and the `secret` is not read.
fn broker_plugin<'r>(
    registry: &'r crate::plugins::PluginRegistry,
    binding: &crate::config::BrokerBinding,
    network: &crate::config::NetworkPolicy,
    trees: &crate::sandbox::written::WrittenTrees,
) -> Result<&'r crate::plugins::broker::BrokerPlugin, String> {
    use crate::config::BrokerTarget;
    let name = &binding.name;
    let table = crate::config::table_header("broker", name);
    let Some(plugin) = registry.broker(name) else {
        // Told apart, because the remedy differs: an ambiguous name is fixed by removing a plugin,
        // a missing one by installing it.
        return Err(match registry.name_conflict(name) {
            Some(claimants) => format!(
                "`{table}` names a broker claimed by more than one installed plugin ({}) — they \
                 are all disabled, so the cage gets no broker",
                crate::plugins::quoted_list(claimants)
            ),
            None => format!(
                "`{table}` names no installed broker plugin — install one with `sbx plugins \
                 install`, or drop the table. The cage gets no broker."
            ),
        });
    };
    match &binding.socket {
        // A Unix socket has to be there *now*: a broker in front of nothing would accept the cage's
        // connections and fail every frame, which reads as the resource misbehaving rather than as
        // a configuration that does not hold.
        BrokerTarget::Unix(path) if !path.exists() => {
            return Err(format!(
                "`{table} socket` names {}, which does not exist — the cage gets no broker",
                path.display()
            ));
        }
        BrokerTarget::Unix(path) => {
            // Refused at every connection too, a link being there or not when the launch looks.
            // Said here so that a broker that would refuse them all is not announced.
            if let Err(why) = trees.unlinked(path) {
                return Err(format!(
                    "`{table} socket` names `{}`, and {why}: a session could lead sbx to another \
                     socket of yours by it — the cage gets no broker. Name the socket where it is",
                    crate::diag::visible_path(path)
                ));
            }
            // A cage's own socket at that path would be sent the credential, so none is even
            // resolved for it.
            if !binding.secret.is_empty()
                && plugin.broker.uses_secret
                && let Some(tree) = trees.met_by(path)
            {
                return Err(format!(
                    "`{table} socket` is where a cage writes, so a session could put a socket of \
                     its own there and be sent the `secret` — the cage gets no broker. Keep the \
                     socket outside every project you launch sbx in, and outside any read-write \
                     bind. It is `{}`, reached through `{}`",
                    crate::diag::visible_path(path),
                    crate::diag::visible_path(&tree)
                ));
            }
        }
        // A protocol whose clients compute the socket's path has no path to compute when the
        // resource is an endpoint: the two declarations are answering different questions, and
        // standing the broker up anyway would put it where nothing looks.
        BrokerTarget::Tcp { .. } if plugin.broker.at_host_path => {
            return Err(format!(
                "`{table} socket` names a tcp:// endpoint, but the plugin's clients find the \
                 socket at a fixed path (`at_host_path`) — a tcp:// target has none, so the cage \
                 gets no broker"
            ));
        }
        // A TCP target is a way out of the cage, so it is admitted only where the network allowlist
        // already admits it — decided by the very function the proxy and `sbx test net` decide
        // through, so the three cannot drift apart on the rule. Without this there would be two
        // different answers to what the cage may reach, and the one a reader checks would not be
        // the one that decides. The address the name resolves to is judged by the proxy alone
        // ([`crate::sandbox::ip_refusal`]): it guards a name the cage chose, and this one is the
        // config's to write.
        BrokerTarget::Tcp { host, port } => {
            if let Some(why) = tcp_broker_refusal(network, &table, host, *port) {
                return Err(why);
            }
        }
    }
    Ok(plugin)
}

/// Why the broker `plugin` stands without the `secret` of `binding`, `None` where it is given it or
/// where there is none. The grant is the manifest's to make: a credential is not handed to a plugin
/// that was not written to place one, whatever the config says.
fn unplaced_secret(
    plugin: &crate::plugins::broker::BrokerPlugin,
    binding: &crate::config::BrokerBinding,
) -> Option<String> {
    (!plugin.broker.uses_secret).then(|| {
        format!(
            "`{} secret` names a credential, but the plugin's manifest does not declare \
             `uses_secret` — the broker runs without it",
            crate::config::table_header("broker", &binding.name)
        )
    })
}

/// Why a launch of `cfg` in `cwd` does not read the `secret` of a broker, by the broker's name: it
/// gives the cage no broker of that name ([`broker_plugin`]), or one that places no credential
/// ([`unplaced_secret`]). A broker that is not named is given its `secret`, or declares none.
pub(super) fn unread_broker_secrets(
    layout: &Layout,
    cfg: &crate::config::Resolved,
    cwd: &Path,
) -> std::collections::BTreeMap<String, String> {
    // What the registry has to say was told with the rest of what the configuration warns of.
    let registry = crate::plugins::PluginRegistry::load(&layout.plugins_dir(), &mut Vec::new());
    let trees = written_trees(&cfg.binds, cwd, layout);
    cfg.brokers
        .iter()
        .filter(|binding| !binding.secret.is_empty())
        .filter_map(|binding| {
            let why = match broker_plugin(&registry, binding, &cfg.network, &trees) {
                Ok(plugin) => unplaced_secret(plugin, binding)?,
                Err(why) => why,
            };
            Some((binding.name.clone(), why))
        })
        .collect()
}

/// Stand up one broker per `[broker.<name>]`, pairing an installed plugin with the host resource
/// the global config bound it to.
///
/// Ahead of the egress proxy, and that order is load-bearing: a resolver plugin may be given a
/// broker, and the proxy resolves this launch's secrets as it starts, so a broker stood up
/// afterwards would not exist at the moment the resolver needing it runs.
///
/// Every failure degrades to *no broker* rather than to an unfenced one, and says which: a cage
/// without a broker cannot reach that resource, which is the fail-closed direction. Only failing to
/// stand up a broker the config asked for and could otherwise have is fatal.
pub(super) fn broker_plugins(
    given: &BrokerHost<'_>,
    record: Option<&crate::sandbox::lens::RecordWiring>,
) -> Result<BrokersUp, ExitCode> {
    // Broker plugins: the same shape as the ssh-agent broker below, for a protocol sbx does not
    // implement itself. Each `[broker.<name>]` pairs an installed plugin with the host resource
    // the global config bound it to; sbx serves the socket, holds the host connection, and the
    // plugin only ever answers verdicts about frames.
    //
    // Ahead of the egress proxy, and that order is load-bearing rather than incidental: a resolver
    // plugin may be given a broker (`[sandbox] brokers`), and the proxy resolves this launch's
    // secrets as it starts. A broker stood up afterwards would not exist at the moment the resolver
    // that needs it runs.
    //
    // Every failure here degrades to *no broker* rather than to an unfenced one, and says so: a
    // cage without a broker is a cage that cannot reach that resource, which is the fail-closed
    // direction. Only standing up a broker the config did ask for and could otherwise have is
    // fatal, like the egress proxy's and the agent's.
    let mut broker_guards: Vec<broker::Broker> = Vec::new();
    let mut brokers: Vec<broker::Reachable> = Vec::new();
    // The reader's end of the shared record, held for the launch's lifetime. `None` until a config
    // that declares a broker stands it up, and `None` too when that could not be done.
    let mut broker_feed: Option<broker::BrokerFeed> = None;
    if !given.cfg.brokers.is_empty() {
        // The perimeter every plugin's trust rests on, established before the first plugin runs —
        // a resolver is run only because it sits under `<data>/plugins`, a tree a project cannot
        // write, and that rests on `<data>` being owner-only. The egress proxy opens with the same
        // call for the same reason; standing brokers up ahead of it moved the first plugin-backed
        // resolution in this process to here.
        if let Err(e) = crate::store::ensure(given.layout) {
            crate::diag::error(&format!("sbx: cannot prepare the data directory: {e}"));
            return Err(ExitCode::FAILURE);
        }
        let mut plugin_warnings = Vec::new();
        let registry =
            crate::plugins::PluginRegistry::load(&given.layout.plugins_dir(), &mut plugin_warnings);
        // The configuration was resolved with the same registry, and what it had to say was told
        // with the rest of what the configuration warns of.
        for w in plugin_warnings
            .iter()
            .filter(|w| !given.cfg.warnings.contains(w))
        {
            crate::diag::warn_config(w);
        }
        // The session's decision record, stood up once and shared by every broker below — one ring
        // and one socket, whatever the config declares. The guard lives as long as the brokers do,
        // so a reader's `--follow` ends with the launch rather than with whichever broker was torn
        // down first.
        let (ring, feed) = broker::stand_up_feed(given.layout, record);
        broker_feed = Some(feed);
        let trees = written_trees(&given.cfg.binds, given.cwd, given.layout);
        for binding in &given.cfg.brokers {
            let name = &binding.name;
            let told = given.told.and_then(|told| told.get(name));
            let plugin = match broker_plugin(&registry, binding, &given.cfg.network, &trees) {
                Ok(plugin) => plugin,
                Err(why) => {
                    if told.is_none() {
                        crate::diag::warn_config(&why);
                    }
                    continue;
                }
            };
            let table = crate::config::table_header("broker", name);
            // The credential is resolved host-side, here, before anything is stood up: a broker
            // that was promised one and cannot get it must not run, or it would put an
            // unauthenticated connection in front of the cage and look like the resource refusing
            // it. The plugin never receives this value — only a marker standing in for it.
            let secret = if binding.secret.is_empty() {
                None
            } else if let Some(why) = unplaced_secret(plugin, binding) {
                if told.is_none() {
                    crate::diag::warn_config(&why);
                }
                None
            } else {
                // Resolved with **no** broker wired, which is what keeps the graph acyclic: a
                // broker's own credential cannot be read through a broker, least of all through the
                // one being stood up. A resolver that needs one fails here on its own terms, so say
                // which declaration made it impossible rather than leaving the tool's error to
                // stand for it.
                for source in &binding.secret {
                    if let crate::config::SecretSource::Plugin { plugin, .. } = source
                        && !plugin.sandbox.brokers.is_empty()
                    {
                        crate::diag::warn_config(&format!(
                            "`{table} secret` resolves through the `{}` plugin, which needs \
                             the {} broker — a broker's own credential is resolved before any \
                             broker is standing, so that grant is not answered here",
                            plugin.scheme,
                            crate::plugins::quoted_list(&plugin.sandbox.brokers)
                        ));
                    }
                }
                match egress::resolve_chain(&binding.secret, name, given.cwd, given.bwrap, &[]) {
                    Ok(value) => {
                        // Said once, at the launch that decided it, rather than per connection: a
                        // credential under the redaction floor is placed on the wire but not
                        // watched on the way back, and that is a fact about this config.
                        if value.len() < given.cfg.redact_min_len {
                            crate::diag::warn_config(&format!(
                                "the credential for the `{name}` broker is {} bytes, under the \
                                 {}-byte `[redact] min_len` floor — it is placed on the wire, but \
                                 a reply carrying it back is not blocked (a scan that short \
                                 refuses innocent traffic more often than it catches a leak)",
                                value.len(),
                                given.cfg.redact_min_len
                            ));
                        } else if let Some(needles) = given.needles {
                            crate::sandbox::notify_sink::publish_needles(
                                needles,
                                &[crate::sandbox::proxy::SecretNeedle::named(
                                    name.as_str(),
                                    value.clone().into_bytes(),
                                )],
                            );
                        }
                        Some((value, given.cfg.redact_min_len))
                    }
                    Err(e) => {
                        crate::diag::error(&format!(
                            "sbx: cannot resolve the secret for the `{name}` broker: {e}"
                        ));
                        return Err(ExitCode::FAILURE);
                    }
                }
            };
            // What this host answers the plugin, from `[plugin.<name>]`. Applied to a copy rather
            // than to the registry's instance, which is shared and read-only here: the config
            // validated the table against this very manifest, and the copy is what runs.
            let mut plugin = plugin.clone();
            plugin.host = binding.host.clone();
            match broker::start(
                given.layout,
                binding,
                &plugin,
                given.bwrap,
                secret,
                ring.clone(),
                &trees,
            ) {
                Ok((guard, reachable)) => {
                    // Narration, so it yields to `in_batch` like the equipping line above: a
                    // launch is told which host resource is fenced, a fifty-app roll is not told
                    // it fifty times. What the note reports is unchanged either way — the broker
                    // is standing before this line is reached, not because of it.
                    if !given.quiet {
                        crate::diag::note(&standing_broker_note(binding));
                    }
                    // Two brokers claiming one variable would silently last-wins, leaving a client
                    // pointed at whichever was stood up second and a broker serving nobody. Named
                    // instead, like the secrets layer names a duplicated destination header.
                    for (key, _) in &reachable.env {
                        if brokers
                            .iter()
                            .any(|b: &broker::Reachable| b.env.iter().any(|(k, _)| k == key))
                        {
                            crate::diag::warn_config(&format!(
                                "broker `{name}` and an earlier broker both set ${key} in the cage \
                                 — the later one wins, so one of them is unreachable"
                            ));
                        }
                    }
                    brokers.push(reachable);
                    broker_guards.push(guard);
                }
                Err(e) => {
                    crate::diag::error(&format!("sbx: cannot start the `{name}` broker: {e}"));
                    return Err(ExitCode::FAILURE);
                }
            }
        }
        // Nothing stood up, so nothing has decisions to record. Dropping the feed unlinks its socket
        // and takes this launch back to what it would have been without the block: a launch with no
        // broker, which needs no live parent and can exec-replace. Held any longer, a bound socket
        // with no owner would force the supervised path on a config whose brokers all fell away.
        if brokers.is_empty() {
            broker_feed = None;
        }
    }

    Ok(BrokersUp {
        guards: broker_guards,
        reachable: brokers,
        feed: broker_feed,
    })
}

/// The note a launch prints once a broker stands: the plugin, the host resource it is in front of,
/// and how many policy entries it is handed.
///
/// The socket is the global config's own text and `diag::note` keeps line breaks, so the target is
/// written the way [`crate::diag::visible`] writes it. Escaped here rather than in
/// [`crate::config::BrokerTarget::describe`], whose text `sbx config show --json` keeps as it is.
/// The plugin's name needs nothing: a manifest whose name carries a control character is refused
/// when the registry loads it.
fn standing_broker_note(binding: &crate::config::BrokerBinding) -> String {
    format!(
        "broker: `{}` stands in front of {}{}",
        binding.name,
        crate::diag::visible(&binding.socket.describe()),
        match binding.allow.len() {
            0 => String::new(),
            n => format!(" ({n} allow entr{})", if n == 1 { "y" } else { "ies" }),
        }
    )
}

/// Where each `tcp://` destination lives inside the cage, and the rules that reach nothing.
///
/// Computed before the launch because two things need it: the in-cage preamble's listeners, and the
/// `/etc/hosts` entries that make each declaration's own host name resolve to them.
///
/// The three diagnostics are half the reason it is a phase. A destination with no in-cage listener,
/// an inspected rule naming a loopback host the cage exempts from its proxy, and a privileged port
/// that only ssh is wired to reach: each reads as *allowed* on every surface that reports a
/// verdict, so an author who is not told concludes the host is reachable when it is not.
fn tcp_plan(prep: &Prepared) -> egress::TcpPlan {
    // Where each `tcp://` destination lives inside the cage. Computed before the launch because two
    // things need it: the preamble's listeners, and the `/etc/hosts` entries that make the
    // declaration's own host name resolve to them.
    let mut tcp_plan = egress::TcpPlan::default();
    if let crate::config::NetworkPolicy::Allowlist(policy) = &prep.cfg.network {
        tcp_plan = egress::tcp_destinations(policy);
        for skipped in &tcp_plan.skipped {
            crate::diag::warn(&format!(
                "no in-cage listener for {skipped} — the rule still governs the proxy, but a client \
                 that cannot speak an HTTP CONNECT proxy will have to tunnel itself"
            ));
        }
        // An inspected rule naming a loopback host is permitted by the policy and taken by nothing:
        // the cage exempts those hosts from its proxy, and only a `tcp://` rule earns a listener. A
        // warning, not a note — the rule reads as allowed on every surface that reports a verdict,
        // so an author who is not told concludes the host's loopback is out of reach.
        for rule in egress::unreachable_loopback_rules(policy) {
            crate::diag::warn_config(&format!(
                "`{rule}` allows a host the cage reaches through no client: {exempt} are exempt \
                 from the cage's proxy (`no_proxy`, so the agent's own in-cage services stay \
                 intra-cage), and only a `tcp://` rule gets an in-cage listener — declare \
                 `tcp://<host>:<port>` to reach the service on YOUR loopback",
                exempt = egress::PROXY_EXEMPT_HOSTS.join(", ")
            ));
        }
        // A privileged port has no listener either, but ssh is wired for it — so this is a note,
        // not a warning: what an author must know is that *ssh* works as written while another
        // client on such a port still has to ask the proxy itself.
        for dest in &tcp_plan.connect_only {
            let ports: Vec<String> = dest.ports.iter().map(u16::to_string).collect();
            crate::diag::note(&format!(
                "tcp://{}:{} is a privileged port, which the cage cannot listen on — ssh reaches it \
                 through the cage's CONNECT proxy (wired in /etc/ssh/ssh_config); another client \
                 has to ask for that CONNECT itself",
                dest.host,
                ports.join(",")
            ));
        }
    }

    tcp_plan
}

/// The filtering ssh-agent in front of the host's own, and the wiring that points the cage at it.
///
/// Field order is the drop order the three locals had — `sshagent_guard` was declared first, so on
/// an early exit the two plain-data fields dropped before it. Only `guard` has a `Drop` that does
/// anything: it closes the listener and unlinks the socket. No `Drop` of its own.
struct SshAgentUp {
    /// The bound agent socket the cage connects through.
    binds: Vec<binds::ExtraBind>,
    /// `$SSH_AUTH_SOCK` as the cage reads it.
    env: Vec<(String, String)>,
    /// The running broker. `Some` forces the supervised path: its accept loop is a host thread.
    guard: Option<sshagent::SshAgent>,
}

/// Stand up the ssh-agent broker when `[ssh_agent] allow` names keys the host agent holds.
///
/// The cage may sign with those keys and do nothing else — not list the rest, not add a key,
/// not wipe the set — because sbx serves a filtering socket rather than binding the host
/// agent's. Independent of the network posture: it rides a bound Unix socket, so the empty
/// netns is untouched. Where a signature is then *spent* is the egress allowlist's business.
///
/// A grant that resolves to nothing is a warning and no agent, never a silent partial: no agent
/// running, no held key matching, and no askpass helper for a `confirm` grant are each a mistake
/// worth naming where it is made. Only failing to *stand up* the broker is fatal.
fn ssh_agent_broker(
    prep: &Prepared,
    notify_wiring: &crate::sandbox::notify_sink::NotifyWiring,
    record: Option<&crate::sandbox::lens::RecordWiring>,
) -> Result<SshAgentUp, ExitCode> {
    // The ssh-agent broker: a filtering agent socket in front of the host's own, so the cage can
    // sign with the keys `[ssh_agent] allow` names and do nothing else — not list the rest, not add
    // a key, not wipe the set. Independent of the network posture: it rides a bound Unix socket, so
    // the empty netns is untouched. Where a signature is then *spent* is the egress allowlist's
    // business: a `git push` also needs a `tcp://<host>:22` rule, and — since a capability-less cage
    // cannot bind a privileged port — an explicit `CONNECT` to reach it.
    //
    // A grant that resolves to nothing is a warning and no agent, never a silent partial: the two
    // ways that happens — no agent running, no held key matching — are both a mistake worth naming
    // at the moment it is made. Only a failure to *stand up* the broker is fatal, like the egress
    // proxy's: the user asked for it and it cannot be provided.
    let mut sshagent_guard = None;
    let mut sshagent_binds: Vec<binds::ExtraBind> = Vec::new();
    let mut sshagent_env: Vec<(String, String)> = Vec::new();
    if !prep.cfg.ssh_agent.is_empty() {
        let grant = prep.cfg.ssh_agent.join(", ");
        match sshagent::host_socket() {
            None => crate::diag::warn_config(&format!(
                "`[ssh_agent] allow` names {grant} but no agent is running on the host \
                 (`$SSH_AUTH_SOCK` is unset) — the cage gets no agent"
            )),
            Some(path) => {
                let filter = sshagent::Filter::new(&prep.cfg.ssh_agent);
                let agent = crate::sandbox::written::HostSocket {
                    path,
                    trees: written_trees(&prep.cfg.binds, &prep.cwd, &prep.layout),
                };
                match sshagent::admission(&agent, &filter) {
                    Err(e) => crate::diag::warn(&unreachable_agent_warning(&agent.path, &e)),
                    Ok(a) if a.admitted.is_empty() => crate::diag::warn_config(&format!(
                        "no key the host agent holds matches `[ssh_agent] allow` ({grant}) — the \
                         cage gets no agent. `ssh-add -l` prints the fingerprint and comment an \
                         entry may name."
                    )),
                    // `confirm` asks for a prompt on every signature, which takes an askpass helper
                    // on the host. Resolved once, before anything is stood up, so the decision to
                    // refuse and the wiring that follows it cannot be answered by two searches.
                    Ok(a) => match sshagent::confirmation(
                        prep.cfg.ssh_agent_confirm,
                        sshagent::Confirmer::askpass(),
                    ) {
                        // The absence of a helper refuses the grant: running the broker anyway
                        // would hand the cage a key *and* silently drop the one condition the
                        // grant was made under.
                        sshagent::Confirmation::NoHelper => crate::diag::warn(&format!(
                            "`[ssh_agent] confirm` asks for a prompt on every signature, but no \
                             askpass helper was found on the host (`$SSH_ASKPASS`, `ssh-askpass` on \
                             PATH, or OpenSSH's own) — the cage gets no agent rather than a grant \
                             whose confirmation would never appear. Install one (e.g. the \
                             `ssh-askpass` package), or drop `confirm`. Grant: {}",
                            a.admitted.join(", ")
                        )),
                        confirmation => {
                            let (guard, wiring) = sshagent::start(
                                &prep.layout,
                                &prep.cfg.ssh_agent,
                                &agent,
                                confirmation.helper(),
                                Arc::clone(&notify_wiring.notifier),
                                record,
                            )
                            .map_err(|e| {
                                crate::diag::error(&format!(
                                    "sbx: cannot start the ssh-agent broker: {e}"
                                ));
                                ExitCode::FAILURE
                            })?;
                            crate::diag::note(&format!(
                                "ssh-agent: the cage may sign with {}{}{}",
                                a.admitted.join(", "),
                                match a.withheld {
                                    0 => String::new(),
                                    1 => " (1 other key withheld)".to_string(),
                                    n => format!(" ({n} other keys withheld)"),
                                },
                                if prep.cfg.ssh_agent_confirm {
                                    " — each signature asks you first"
                                } else {
                                    ""
                                }
                            ));
                            sshagent_binds = wiring.binds;
                            sshagent_env = wiring.env;
                            sshagent_guard = Some(guard);
                        }
                    },
                }
            }
        }
    }

    Ok(SshAgentUp {
        binds: sshagent_binds,
        env: sshagent_env,
        guard: sshagent_guard,
    })
}

/// One GUI hole's contribution to the cage: what it binds, and what it names in the environment.
///
/// Three holes fill this in — the display, the GPU, the audio userspace — and the launch appends
/// them in that order, which is the order the pushes had when they shared two accumulators. Plain
/// data, so no `Drop`.
#[derive(Default)]
struct GuiWiring {
    /// Read-only host sockets, `/sys` subtrees and generated configuration files.
    binds: Vec<binds::ExtraBind>,
    /// The variables that point the cage's clients and loaders at them.
    env: Vec<(String, String)>,
}

/// The warning a launch prints when the host's ssh-agent cannot be reached. The socket is
/// `$SSH_AUTH_SOCK` as the environment gives it, and `diag::warn` keeps line breaks, so the path is
/// written the way [`crate::diag::visible_path`] writes it. The error comes from the connection to
/// that socket and from the agent's framing: the one path it can name, a link on the way
/// ([`crate::sandbox::written::WrittenTrees::unlinked`]), is written so already.
fn unreachable_agent_warning(host_sock: &Path, e: &io::Error) -> String {
    format!(
        "cannot reach the host ssh-agent at {} ({e}) — the cage gets no agent",
        crate::diag::visible_path(host_sock)
    )
}

/// The display hole: the fontconfig configuration, the compositor socket, the GUI data set and the
/// in-cage portal's runtime directory.
///
/// Only the compositor socket *file* is bound, never `$XDG_RUNTIME_DIR` itself — that directory
/// also holds the dbus session bus, pulse and the gpg/ssh agents, which binding it would hand to
/// the cage. The bind is read-only, which is enough for a same-uid `connect()`.
///
/// Best-effort throughout: with no socket found, the app runs without a display and fails on its
/// own. Not binding is the fail-closed direction for a display hole.
///
/// The keys set here (`WAYLAND_DISPLAY`, `XDG_RUNTIME_DIR`, `FONTCONFIG_FILE`, `XDG_DATA_DIRS`) are
/// data paths rather than code-load paths, so an `[env]` that re-points one only
/// self-DoSes its own cage's lookup and none of them is a reserved name.
fn display_binds(
    prep: &Prepared,
    font_layer: Option<&crate::sandbox::fonts::FontLayer>,
    guidata_layer: Option<&crate::sandbox::guidata::GuiDataLayer>,
    portal_stack: &PortalStack,
) -> GuiWiring {
    let GuiWiring {
        binds: mut mounts,
        mut env,
    } = GuiWiring::default();

    // GUI hole: under `gui = "wayland"`, bind the host's Wayland compositor socket read-only so a
    // graphical app can map a window. The cage runs same-uid, so a read-only bind suffices to
    // connect(). Only the socket *file* is bound, never `$XDG_RUNTIME_DIR` itself — that directory
    // also holds the dbus session bus, pulse, and the gpg/ssh agents, which binding the directory
    // would hand to the cage. Best-effort: with no compositor socket found, warn and run without
    // it (the app fails on its own) — not binding is the fail-closed direction for a display hole.
    // The cage env (`WAYLAND_DISPLAY`/`XDG_RUNTIME_DIR`) is fixed here by sbx; an
    // `[env]` could only mispoint a client at a nonexistent socket (self-DoS), never redirect the
    // bind, whose source path is set by sbx — so these keys are no reserved names.

    // Fonts: bind the generated fontconfig configuration read-only and name it to the cage's
    // fontconfig. The font *files* were provisioned and seeded above; this points fontconfig at
    // them so text renders rather than boxes — and a browser engine renders nothing at all
    // without it (it dies mid-page), which is why this is wired for every posture that draws,
    // `offscreen` included, not only for a windowed one. Independent of the compositor socket
    // below and best-effort (a staging failure warns, the app runs without fonts).
    // `FONTCONFIG_FILE` is fixed by sbx; a project `[env]` could override it (highest
    // precedence), but that only re-points the agent's own in-cage fontconfig at its own config —
    // self-sabotage, not an escape (it already controls what runs in the cage) — so the key needs
    // no denylist entry, exactly like `WAYLAND_DISPLAY`.
    if let Some(layer) = &font_layer {
        let conf = crate::sandbox::fonts::fonts_conf_for(layer);
        match crate::sandbox::fonts::stage(prep.layout.data_dir(), &conf) {
            Ok(path) => {
                mounts.push(binds::ExtraBind {
                    src: path,
                    dest: PathBuf::from(crate::sandbox::fonts::FONTS_CONF_INCAGE),
                    writable: false,
                });
                env.push((
                    "FONTCONFIG_FILE".to_string(),
                    crate::sandbox::fonts::FONTS_CONF_INCAGE.to_string(),
                ));
            }
            Err(e) => crate::diag::warn(&format!(
                "this `gui` posture renders but the font configuration could not be \
                 staged ({e}) — text may not render"
            )),
        }
    }

    if matches!(prep.cfg.gui, crate::config::GuiPolicy::Wayland) {
        let display = std::env::var("WAYLAND_DISPLAY").ok();
        let runtime_dir = std::env::var("XDG_RUNTIME_DIR").ok();
        match resolve_wayland_hole(display.as_deref(), runtime_dir.as_deref()) {
            Ok((socket, socket_env)) if names_a_socket(&socket) => {
                mounts.push(binds::ExtraBind {
                    src: socket.clone(),
                    dest: socket,
                    writable: false,
                });
                env.extend(socket_env);
            }
            Ok((socket, _)) => crate::diag::warn(&missing_compositor_warning(&socket)),
            Err(reason) => crate::diag::warn(&format!(
                "`gui = \"wayland\"` but {reason} — running without a display"
            )),
        }

        // GUI data: point the cage's glib/GTK at the provisioned, seeded schemas + themes via one
        // `XDG_DATA_DIRS` entry, so a GTK dialog finds `org.gtk.Settings.FileChooser` (else it
        // aborts) and the in-cage portal's file dialog finds the named `Adwaita-dark` theme. An
        // app's own launcher prepends its GTK data dirs, so sbx's entry (carrying the themes) stays
        // reachable at the tail. `XDG_DATA_DIRS` is a data path, not a code-load path (unlike the
        // mesa driver vars), so it is no reserved name — a project that
        // re-points it only sabotages its own cage's schema/theme lookup.
        if let Some(layer) = &guidata_layer {
            env.extend(layer.env.iter().cloned());
        }

        // In-cage portal: point the app's D-Bus/portal client at the private bus and the GTK
        // backend (the bus itself is started by the outermost command wrap, below). The `XDG_*`
        // keys are data paths, not code-load paths, so — like `WAYLAND_DISPLAY` — a project `[env]`
        // that re-points them only self-DoSes its own cage's portal lookup and needs no denylist.
        if let Some(p) = &portal_stack.portal {
            env.extend(crate::sandbox::portal::env(&p.gtk_root));
            // Bind the portal's host runtime directory (read-write) at the cage path the bus config,
            // env, and command wrap all reference, so the in-cage dbus-daemon writes its config and
            // creates its socket there — and the socket is reachable from the host for the relay.
            if let Some(hd) = &portal_stack.host_dir {
                mounts.push(binds::ExtraBind {
                    src: hd.dir().to_path_buf(),
                    dest: PathBuf::from(crate::sandbox::portal::CAGE_DIR),
                    writable: true,
                });
            }
        }
    }

    GuiWiring { binds: mounts, env }
}

/// The warning a launch prints when the compositor socket [`resolve_wayland_hole`] names is not a
/// socket. The path is built from `WAYLAND_DISPLAY` and `XDG_RUNTIME_DIR` as the environment gives
/// them, and `diag::warn` keeps line breaks, so it is written the way
/// [`crate::diag::visible_path`] writes it.
fn missing_compositor_warning(socket: &Path) -> String {
    format!(
        "`gui = \"wayland\"` but the compositor socket `{}` does not exist or is not a socket — \
         running without a display",
        crate::diag::visible_path(socket)
    )
}

/// The GPU hole: mesa's driver paths, the minimal `/sys` DRM subtree, and this host's proprietary
/// bridges.
///
/// The render node itself is granted through the device-bind mechanism, not here. The `/sys` paths
/// are enumerated with an existence check and then bound firmly, so a device vanishing between
/// enumeration and exec fails the launch — an accepted rarity, not "never fails".
///
/// The driver-path variables are sbx's to set, and reserved names because they load code; a trusted
/// config may still override them, which is self-harm on its own cage rather than an escape.
fn gpu_binds(prep: &Prepared, hw: &HardwareLayers) -> GuiWiring {
    let GuiWiring {
        binds: mut mounts,
        mut env,
    } = GuiWiring::default();

    // GPU: when `gpu = true`, point the cage's libgbm/libEGL at mesa's own drivers (provisioned and
    // seeded above) and read-only-bind the minimal `/sys` DRM subtree the driver reads to enumerate
    // the device. The render node itself is granted through the device-bind mechanism below. Mostly
    // best-effort: a failed mesa provision or an absent render node degrades to software rendering.
    // The `/sys` paths are checked for existence at enumeration (`drm_sys_paths`) and bound firmly
    // after that check, so a device vanishing between enumeration and exec (a GPU hot-unplug) would
    // fail the launch, an accepted rarity, not "never fails".
    // The driver-path env vars mesa `dlopen`s from are sbx's to set, and a trusted config may
    // override them — self-harm on its own cage, not an escape. They load code, so
    // `is_reserved_env_key` names them alongside `LD_*`.
    if prep.cfg.gpu {
        if let Some(layer) = &hw.gpu {
            env.extend(layer.env.iter().cloned());
        }
        for path in crate::sandbox::gpu::drm_sys_paths() {
            mounts.push(binds::ExtraBind {
                src: path.clone(),
                dest: path,
                writable: false,
            });
        }
        // Under WSL the GPU is reached through libraries Windows provides in this directory rather
        // than nixpkgs, and mesa's `d3d12` driver goes through them. Both halves are needed and
        // neither works alone: bound and not on the loader path, the cage still answers `cannot
        // open shared object file`; on the path and not bound, there is nothing to open.
        // `LD_LIBRARY_PATH` is in the same reserved class as the driver-path variables above, for
        // the same reason: it loads code.
        if let Some(wsl) = &hw.wsl {
            env.push((
                "LD_LIBRARY_PATH".to_string(),
                wsl.bridge.display().to_string(),
            ));
            mounts.push(binds::ExtraBind {
                src: wsl.bridge.clone(),
                dest: wsl.bridge.clone(),
                writable: false,
            });
            // The compute half, nested here because a driver store without the bridge libraries
            // is inert: `libcuda.so.1` under WSL is a stub that reaches the real driver through
            // the Windows driver store, so a cage holding the stub and the device node but not
            // the store still enumerates no device. Its companion device grant, `/dev/dxg`, is
            // made where the `[devices]` list is resolved, from the same `hw.wsl` answer: one
            // answer, two sites, so the halves cannot be granted apart.
            if let Some(compute) = &wsl.compute {
                mounts.push(binds::ExtraBind {
                    src: compute.store.clone(),
                    dest: compute.store.clone(),
                    writable: false,
                });
            }
        }

        // The NVIDIA bridge: this host's proprietary userspace, which is version-locked to its
        // kernel module and so cannot be provisioned hermetically the way mesa is. Same shape as
        // the WSL bridge above — host libraries plus the loader path — with the one difference
        // that is the whole trick: each real file is bound *under the name the loader asks for*,
        // because a soname bound onto itself resolves to its versioned target and disappears.
        //
        // Scope is compute (CUDA) and offscreen rendering. On a hybrid host a windowed client
        // still renders on the integrated GPU, inside the cage exactly as outside it: the
        // compositor holds that device, and the one workaround is GLX under X11, which sbx never
        // offers. Nothing here approaches that refusal.
        if let Some(nv) = &hw.nvidia {
            // Composed by `gpu::nvidia_wiring`, which is pure over its inputs so the composition
            // itself is unit-tested: both of this wiring's defects lived in the joining of lists,
            // not in resolving them, and neither had a test to fail.
            let kernel = std::fs::read_to_string("/proc/driver/nvidia/version")
                .ok()
                .and_then(|text| crate::sandbox::gpu::kernel_module_version(&text));
            let mut notes = Vec::new();
            let wiring = crate::sandbox::gpu::nvidia_wiring(
                nv,
                hw.gpu.as_ref().map_or(&[][..], |layer| &layer.env),
                hw.gpu.as_ref().and_then(|layer| layer.glvnd.as_deref()),
                kernel.as_deref(),
                &mut notes,
            );
            for note in &notes {
                crate::diag::warn(note);
            }
            mounts.extend(
                wiring
                    .binds
                    .into_iter()
                    .map(|(src, dest)| binds::ExtraBind {
                        src,
                        dest,
                        writable: false,
                    }),
            );
            env.extend(wiring.env);
        }
    }

    GuiWiring { binds: mounts, env }
}

/// The audio hole: the host PulseAudio socket, the provisioned client userspace, and the loader
/// paths a `dlopen`ing engine needs.
///
/// Both halves must be present: no host socket, or a failed provision, means no audio. The socket
/// bind and `PULSE_SERVER` are firm and independent of the provision; the client libraries, the
/// ALSA-to-pulse shim and the Python `find_library` shim are added only where the userspace was
/// provisioned. Best-effort throughout, never a failed launch.
fn audio_binds(prep: &Prepared, hw: &HardwareLayers) -> GuiWiring {
    let GuiWiring {
        binds: mut mounts,
        mut env,
    } = GuiWiring::default();

    // Audio: when `audio = true`, bind the host PulseAudio socket read-only at the fixed cage path
    // and point the app's loader at the provisioned libpulse (both provisioned/seeded above). Both
    // pieces must be present — no host socket, or a failed provision, means no audio (best-effort, a
    // warning, never a failed launch). The socket bind is read-only: same-uid, so a `connect()` still
    // works (exactly like the Wayland socket). `PULSE_SERVER` is a data path (an `[env]` that
    // re-points it only self-DoSes its own cage's audio), so it is no reserved name.
    if prep.cfg.audio {
        // Under WSL the audio host is Windows: `$XDG_RUNTIME_DIR/pulse/native` is a symlink WSLg
        // drops, so it is absent before the first WSLg client and on a distro that never publishes
        // it. `host_sockets` backs that path with the one Windows actually serves.
        let candidates = crate::sandbox::audio::host_sockets(
            std::env::var("XDG_RUNTIME_DIR").ok().as_deref(),
            crate::sandbox::wsl::host_is_wsl(),
        );
        match candidates.iter().find(|p| names_a_socket(p)).cloned() {
            Some(sock) => {
                // The socket bind + `PULSE_SERVER` are firm (independent of the userspace provision);
                // the client libraries, the ALSA→pulse shim's `asound.conf`, and its env are added
                // only when the userspace was provisioned (best-effort — a failed provision already
                // warned, and the app then simply finds no audio).
                mounts.push(binds::ExtraBind {
                    src: sock,
                    dest: PathBuf::from(crate::sandbox::audio::CAGE_SOCK),
                    writable: false,
                });
                if let Some(alsa) = hw.audio.as_ref().and_then(|l| l.alsa.as_ref()) {
                    mounts.push(binds::ExtraBind {
                        src: alsa.asound_conf.clone(),
                        dest: PathBuf::from(crate::sandbox::audio::ASOUND_CONF_INCAGE),
                        writable: false,
                    });
                }
                // The `find_library` shim directory (for a Python PortAudio tool), bound read-only and
                // placed on `PYTHONPATH` by `audio::env`. Present only when PortAudio provisioned.
                if let Some(pyshim) = hw.audio.as_ref().and_then(|l| l.pyshim.as_ref()) {
                    mounts.push(binds::ExtraBind {
                        src: pyshim.clone(),
                        dest: PathBuf::from(crate::sandbox::audio::PYSHIM_INCAGE),
                        writable: false,
                    });
                }
                // Pass the base runtime dirs (the same set as NIX_LD_LIBRARY_PATH) so a voice
                // speech-to-text engine's `dlopen`ed native library (ctranslate2/onnxruntime) finds
                // `libstdc++.so.6` — `dlopen` consults LD_LIBRARY_PATH, not NIX_LD_LIBRARY_PATH. The
                // loader names the glibc directory `audio::env` leaves out of that set.
                env.extend(crate::sandbox::audio::env(
                    hw.audio.as_ref(),
                    &prep.userland.foreign_lib_paths,
                    &prep.userland.base_loader,
                ));
            }
            // Named from the list that was searched, so a WSL host is not sent to a runtime dir its
            // audio never lived in, and no host is sent to a path this launch never tried.
            None => crate::diag::warn(&crate::sandbox::audio::no_socket_warning(&candidates)),
        }
    }

    GuiWiring { binds: mounts, env }
}

/// The `[fs]` masks this launch stages, and the decoys the binds point at.
///
/// Plain data — the decoy directory is reclaimed by the runtime sweep, not by a `Drop` — so this
/// type has no `Drop` and no drop order to reproduce.
struct FsMasks {
    /// What each named project path is masked with, carried on into every task cage so a denied
    /// path is closed there too unless the task's own `unmask` names it.
    masks: crate::sandbox::fsmask::Expanded,
    /// The staged decoy files the masks bind over their targets. `None` when nothing is masked.
    decoys: Option<crate::sandbox::fsmask::Decoys>,
    /// The `[fs]` binds exactly as the agent's cage receives them (the held directories, then the
    /// masks), so the control-plane pins emitted after them can be arranged not to cover any.
    binds: Vec<binds::ExtraBind>,
}

/// Lay in `extra_binds` the socket of each of the `standing` brokers the agent's cage reaches, and
/// return those brokers: all but one whose socket lands on a path `[fs]` closes, where the cage is
/// shown nothing. The brokers themselves go on standing, for the plugins and the tasks that are
/// given them.
///
/// After the masks, since a socket may stand at the address of the host's own (`at_host_path`), in
/// a directory the cage is shown. A read-only mask is bound from the host: on that directory it
/// brings the host's socket back, and on the socket it is the host's socket. The second is dropped
/// from the binds of `fs` too, the broker's being read-only like it: the keeper would lay it again
/// first, and take it for the broker's.
fn lay_brokers(
    standing: &[broker::Reachable],
    fs: &mut FsMasks,
    extra_binds: &mut Vec<binds::ExtraBind>,
) -> Vec<broker::Reachable> {
    use crate::sandbox::fsmask::Cover;
    let closed = |at: &Path| matches!(fs.masks.covering(at), Some(Cover::Denied(_)));
    let open = standing.iter().filter(|broker| !closed(&broker.dest));
    let in_cage: Vec<broker::Reachable> = open.cloned().collect();
    let elsewhere = |bind: &binds::ExtraBind| in_cage.iter().all(|broker| broker.dest != bind.dest);
    fs.binds.retain(elsewhere);
    extra_binds.extend(in_cage.iter().map(broker::Reachable::bind));
    in_cage
}

/// Where the `brokers` that stand on the host's own socket (`at_host_path`) do: the sockets that lie
/// under a broker's in the cage, and are what is there without it.
///
/// By their canonical path alone, which is how the mounts of the cage are compared: a broker whose
/// address leads through a link stands beside the host's socket and not on it.
fn fences(brokers: &[broker::Reachable]) -> Vec<PathBuf> {
    let on_the_host = |at: &PathBuf| std::fs::canonicalize(at).is_ok_and(|real| real == *at);
    let at = brokers.iter().map(|broker| broker.dest.clone());
    at.filter(on_the_host).collect()
}

/// The binds of the launch, as [`crate::config::held_parents`] takes them, with the `fences` after
/// them, for the directories above each to be held too.
///
/// A broker's socket moves with the directory it is in. Moved aside, that directory shows the cage
/// the broker's socket still, and shows the host's under its new name to a cage that mounts the
/// project from the host, as a task's does.
fn with_fences(sources: &[crate::config::Bind], fences: &[PathBuf]) -> Vec<crate::config::Bind> {
    let read_only = |path: &PathBuf| crate::config::Bind {
        path: path.clone(),
        writable: false,
    };
    let fences = fences.iter().map(read_only);
    sources.iter().cloned().chain(fences).collect()
}

/// What is told of the `fences` a program in the cage could go around: the broker's mount is on one
/// name of the host's socket, and it answers under any other. A hard link is one, and so is its name
/// in another case, or that of one of the held `parents`, on a disk that finds a path under both
/// ([`crate::sandbox::spelling`]). `ask` is [`Spellings::of`].
fn fences_gone_round(
    fences: &[PathBuf],
    parents: &[crate::config::Bind],
    ask: impl Fn(Vec<PathBuf>) -> Spellings,
) -> Vec<String> {
    use std::os::unix::fs::MetadataExt as _;
    if fences.is_empty() {
        return Vec::new();
    }
    let held = || parents.iter().map(|dir| dir.path.as_path());
    let asked = fences.iter().map(PathBuf::as_path).chain(held());
    let spellings = ask(asked.map(Path::to_path_buf).collect());
    let mut told = Vec::new();
    for fence in fences {
        let at = crate::diag::visible_path(fence);
        let linked = std::fs::symlink_metadata(fence).is_ok_and(|there| there.nlink() > 1);
        let why = match spellings.around(fence, held()) {
            _ if linked => format!("`{at}` has another name, a hard link to it"),
            Spelled::Once => continue,
            Spelled::Also(other) => format!(
                "the disk `{at}` is on also finds it as `{}`, {RESPELLED_DISK}",
                crate::diag::visible_path(&other)
            ),
            Spelled::Unsure => format!(
                "sbx cannot tell whether the disk `{at}` is on also finds it under its name in \
                 another case, {RESPELLED_DISK}"
            ),
        };
        told.push(format!(
            "a program in the cage could reach your own socket with no broker in front of it: keep \
             that socket out of the project and of your binds. {why}"
        ));
    }
    told
}

/// The mounts the keeper of the running cage looks after ([`crate::sandbox::maskkeeper`]): those
/// that realise the `[fs]` masks, the `fences`, and those of the held `parents` that are above one.
/// Shallow to deep, since each covers what was laid below it before.
fn kept_mounts(
    fs_binds: &[binds::ExtraBind],
    fences: &[PathBuf],
    parents: &[crate::config::Bind],
) -> Vec<crate::sandbox::maskkeeper::KeptMask> {
    use crate::sandbox::maskkeeper::{Keeps, KeptMask};
    let kept = |path: &PathBuf, keeps| KeptMask {
        path: path.clone(),
        keeps,
    };
    let mut out = crate::sandbox::fsmask::kept(fs_binds);
    for dir in parents.iter().map(|dir| &dir.path) {
        let above_one = fences.iter().any(|fence| fence.starts_with(dir));
        if above_one && !out.iter().any(|mask| mask.path == *dir) {
            out.push(kept(dir, Keeps::Held));
        }
    }
    out.extend(fences.iter().map(|fence| kept(fence, Keeps::Fenced)));
    out.sort_by_key(|mask| mask.path.components().count());
    out
}

/// Close the project paths `[fs]` names, appending the masking binds to `extra_binds`.
///
/// Appended *among* the launcher's extra binds — that is, after the structural mounts — because a
/// mask emitted before the project's own mount would be covered by it. Unlike the rest of that
/// list, these destinations **are** project paths, which is the point: they are the only binds
/// meant to land on one.
///
/// Fail-closed: a refusal from the expansion, or decoys that cannot be staged, aborts the launch.
/// A session that ran anyway would leave open exactly the files the config asked to close.
fn stage_fs_masks(
    prep: &Prepared,
    project_writable: bool,
    extra_binds: &mut Vec<binds::ExtraBind>,
) -> Result<FsMasks, ExitCode> {
    // Close the project paths `[fs]` names. Emitted among the launcher's extra binds — that is,
    // *after* the structural mounts — because a mask emitted before the project's own mount would
    // be covered by it, which is exactly why a `binds` entry aimed inside the project masks nothing
    // today. Unlike the rest of this block their destinations *are* project paths, which is the
    // point: they are the only binds here meant to land on one.
    let fs_masks = crate::sandbox::fsmask::expand(
        &prep.cwd,
        &prep.cfg.fs,
        &prep.cfg.binds,
        Some(prep.layout.data_dir()),
    );
    for warning in &fs_masks.warnings {
        crate::diag::warn_config(warning);
    }
    if let Some(reason) = &fs_masks.refused {
        crate::diag::error(&format!("sbx: {reason}"));
        return Err(ExitCode::FAILURE);
    }
    // A built-in directory mask may name a directory that is not there yet (a hooks directory git
    // has not made); it is made now, empty, or the launch refuses, since an unbound mask would
    // leave the cage free to create it and fill it.
    if let Err(e) = crate::sandbox::fsmask::create_absent_dirs(&fs_masks) {
        crate::diag::error(&format!(
            "sbx: cannot prepare a directory the cage must not write ({e}) — refusing to launch \
             with it open"
        ));
        return Err(ExitCode::FAILURE);
    }
    let mut fs_binds = Vec::new();
    let fs_decoys = if fs_masks.is_empty() {
        None
    } else {
        let dir = crate::sandbox::fsmask::mask_dir(prep.layout.data_dir(), std::process::id());
        match crate::sandbox::fsmask::stage_decoys(&dir) {
            Ok(decoys) => {
                fs_binds =
                    crate::sandbox::fsmask::agent_binds(&fs_masks, &decoys, project_writable);
                let masks = fs_binds
                    .iter()
                    .filter(|b| !holds_above_a_mask(&fs_masks, b));
                extra_binds.extend(masks.cloned());
                Some(decoys)
            }
            Err(e) => {
                // Fail closed: without the decoys nothing masks those paths, and a session that
                // ran anyway would leave open exactly the files the config asked to close.
                crate::diag::error(&format!(
                    "sbx: cannot stage the `[fs]` masks ({e}) — the paths they name would stay open"
                ));
                return Err(ExitCode::FAILURE);
            }
        }
    };

    Ok(FsMasks {
        masks: fs_masks,
        decoys: fs_decoys,
        binds: fs_binds,
    })
}

/// The task control plane's cage-side surface: where its socket crosses, and what names it.
///
/// Plain data. The socket *file* is created later, by the plane itself; this only decides the paths
/// and the binds, so that bwrap finds them present at launch.
struct TaskSocket {
    /// The host path of the control socket, or `None` when this session declares no operation.
    path: Option<PathBuf>,
    /// The variables an in-cage caller finds the socket and the generated client through.
    env: Vec<(String, String)>,
}

/// Derive the task control plane's paths and append its binds, when this session declares an
/// operation.
///
/// This is the **one** control plane that crosses into the cage. Its surface is three commands, and
/// the invocation log lives on a second, host-only socket the recorded party cannot read. Three
/// choices carry the containment: the socket's *file* is bound rather than its directory, so in-cage
/// code cannot unlink it and serve its own listener at the same path; the client is a generated
/// script rather than sbx itself, so the cage holds no binary able to act on sbx's own state; and
/// the output directory is bound **read-only**, so an agent cannot plant the input a
/// credential-bearing command later reads back.
fn task_socket(prep: &Prepared, extra_binds: &mut Vec<binds::ExtraBind>) -> TaskSocket {
    let mut task_env: Vec<(String, String)> = Vec::new();

    // Declared operations: when this session has any, the task control socket crosses into the cage
    // and a generated client is bound read-only beside it, so an in-cage caller can list and invoke
    // a task. Both paths are derived here (before the spec) and both are created below (before the
    // launch), so bwrap finds them present. This is the ONE control plane that crosses — its surface
    // is three commands, and the invocation log lives on a second, host-only socket that the
    // recorded party cannot read.
    let task_socket = (!prep.cfg.tasks.is_empty()).then(|| {
        let path =
            crate::sandbox::task_control::cage_socket(prep.layout.data_dir(), std::process::id());
        extra_binds.push(binds::ExtraBind {
            src: path.clone(),
            // Writable so a connect is never refused on a permission subtlety; the *file* is bound,
            // never its directory, so in-cage code cannot unlink it and serve its own listener at
            // the same path.
            dest: PathBuf::from(crate::sandbox::task_control::CAGE_TASK_UDS),
            writable: true,
        });
        task_env.push((
            crate::sandbox::task_control::TASK_SOCKET_ENV.to_string(),
            crate::sandbox::task_control::CAGE_TASK_UDS.to_string(),
        ));
        // The client is a generated script, never sbx itself: the cage must not hold a binary able
        // to act on sbx's own state, and "it cannot because nothing it needs is mounted" is a
        // property no test could hold onto. See `task_shim`.
        extra_binds.push(binds::ExtraBind {
            src: crate::sandbox::task_control::shim_path(
                prep.layout.data_dir(),
                std::process::id(),
            ),
            dest: PathBuf::from(crate::sandbox::task_control::TASK_SHIM_INCAGE),
            writable: false,
        });
        task_env.push((
            "SBX_TASK_CLI".to_string(),
            crate::sandbox::task_control::TASK_SHIM_INCAGE.to_string(),
        ));
        // Where an `output`-declaring task's artifacts become readable. Bound **read-only**, and only
        // when some task declares `output` — an agent that can write here could plant the input a
        // credential-bearing command later reads back, which is the one thing the direction of this
        // mount has to prevent.
        //
        // The *parent* is bound, because a cage's mounts are fixed when it is built and no
        // invocation can add one afterwards: each task's directory then appears inside it as it is
        // created, since a bind mount shows the tree rather than a copy of it.
        if prep.cfg.tasks.iter().any(|t| t.output) {
            let root = crate::sandbox::task::output_root_for(&prep.layout, &prep.cwd)
                .and_then(|root| std::fs::create_dir_all(&root).map(|()| root));
            if let Err(e) = &root {
                crate::diag::warn(&format!(
                    "cannot create this project's task output directory ({e}) — an operation \
                     declaring `output` will refuse rather than run"
                ));
            } else if let Ok(root) = root {
                extra_binds.push(binds::ExtraBind {
                    src: root,
                    dest: PathBuf::from(crate::sandbox::task::TASK_OUT_AGENT),
                    writable: false,
                });
            }
        }
        path
    });

    TaskSocket {
        path: task_socket,
        env: task_env,
    }
}

/// What a session's feeds are written by: to disk and, on the path that has one, inline.
pub(super) struct Feeds {
    /// The wiring of the session's record.
    pub(super) record: Option<crate::sandbox::lens::RecordWiring>,
    /// The credentials the launch resolved, each named in place of its value.
    pub(super) needles: crate::sandbox::notify_sink::Needles,
}

/// What [`build()`] hands its caller: the cage's spec, the guard of what must outlive the cage,
/// what the session's feeds are written by, and the project's store lock, which the caller lets go
/// when it records the session ([`super::cage::register`]), or holds until a cage no session
/// records has ended.
pub(super) type Built = (
    SandboxSpec,
    Option<LaunchGuard>,
    Feeds,
    Option<crate::sandbox::projectstore::ProjectStoreLock>,
);

/// Build the spec for `cmd`, reporting a clean error as an `ExitCode`. The
/// configuration resolved in [`super::prepare_with`] drives this: a trust-gated `.sbx.toml` adds
/// environment and host binds — read-only, or read-write with `mode = "rw"` (its security
/// fields honored only once trusted)
/// and provisions its declared tools onto `PATH`. Whatever the gate dropped or
/// withheld is surfaced as a warning; a declared tool that fails to realise is fatal,
/// since it is a stated requirement.
pub(super) fn build(
    prep: &Prepared,
    runtime: binds::Runtime,
    cmd: Vec<OsString>,
) -> Result<Built, ExitCode> {
    for warning in &prep.cfg.warnings {
        crate::diag::warn_config(warning);
    }

    // Reclaim the per-launch runtime files of launches that are gone, before standing up our own.
    // Their RAII guards unlink on a clean exit, but a cage normally ends on a signal (Ctrl-C,
    // `sbx session stop`, a detached session killed later) and a `Drop` does not run then — so each
    // cage tidies up after its predecessors. Silent and best-effort: routine housekeeping, and a
    // live launch's files are never touched (its pid still reads as live). The same self-healing
    // doctrine the session registry applies to its records.
    //
    // This sits in `build` — the one function that actually stands up a cage — rather than in
    // `prepare`, which `sbx gc` also calls: a gc *dry run* must touch nothing, and sweeping from
    // there would have deleted these files while reporting them as merely reclaimable.
    crate::sandbox::gc::sweep_runtime_dirs(prep.layout.data_dir(), true);
    crate::sandbox::gc::fold_egress_counters(prep.layout.data_dir(), true);

    let identity = binds::project_identity(&prep.cwd);

    // The project's store lock, shared, before anything is provisioned: an `sbx gc` of this
    // project, or a removal of its tree or of an app's trees in it, that has started finishes
    // first, and one that starts later finds this launch's
    // session once the caller records it ([`super::cage::register`], which lets the lock go), or
    // waits for a cage no session records, which holds it until it ends. A project that cannot be
    // identified holds none, and its seed below fails on that.
    let store_lock = match &identity {
        Ok((id, _)) => {
            match crate::sandbox::projectstore::hold_project_store(&prep.layout, id, &|lock| {
                crate::diag::note(&store_lock_wait_note(lock))
            }) {
                Ok(lock) => Some(lock),
                Err(e) => {
                    crate::diag::error(&format!("sbx: cannot lock the project's store: {e}"));
                    return Err(ExitCode::FAILURE);
                }
            }
        }
        Err(_) => None,
    };

    // What a removal of this project's tree, or of an app's in it, set aside and did not finish
    // with. Here because the store lock says no removal is still at it.
    if let (Some(_), Ok((id, _))) = (&store_lock, &identity) {
        let tree = crate::sandbox::projectstore::project_dir(&prep.layout, id);
        crate::sandbox::gc::sweep_set_aside(&tree);
    }

    // The project's marker, before anything is provisioned rather than after the seed. A
    // provisioner registers its out-links under `gcroots/projects/<id>/` from its first build,
    // and `sbx gc --prune` reads a project as gone when `projects/<id>` does not exist: between
    // the two, a first launch's roots looked exactly like a dead project's for the whole of its
    // provisioning, and a concurrent prune deleted them — after which the shared-store collection
    // has nothing holding those builds. Idempotent, and best-effort as it was: a housekeeping
    // marker never fails a launch, and a launch that dies before the seed leaves a directory
    // holding only the marker, which is the shape the reaper exists to recognise.
    if let Ok((id, canonical)) = &identity
        && let Err(e) = crate::sandbox::projectstore::write_marker(&prep.layout, id, canonical)
    {
        crate::diag::warn(&format!("could not record the project marker: {e}"));
    }

    // The distribution tree's marker, again, now that the store lock is held: a sweep that ran
    // while this launch prepared read the marker as no launch's and may have removed it, and one
    // that runs from here on finds the lock held and keeps it. A tree that sweep freed fails the
    // launch here rather than mounting nothing ([`crate::sandbox::distro::store::hold`]).
    if let (Some(rootfs), Ok((id, _))) = (&prep.userland.distro, &identity)
        && let Err(e) = crate::sandbox::distro::store::hold(rootfs, id)
    {
        crate::diag::error(&crate::sandbox::distro::failure(
            "hold the distribution root filesystem",
            &e,
        ));
        return Err(ExitCode::FAILURE);
    }

    // Every declared tool, realised host-side into sbx's store; the inline flakes staged for the
    // in-cage build the wrap below performs.
    let provisioned = provision_tools(prep, runtime)?;

    // Under `gui = "wayland"`, provision the GUI font set host-side so the cage renders text
    // rather than boxes. Provisioned here — before the seed — so its store roots join the
    // project store and the cage reads the fonts through `/nix`. Best-effort, like the display
    // socket below: a font fetch that fails (no network on a first launch) warns and the app
    // runs without fonts rather than failing the launch.
    let font_layer = optional_layer(
        prep,
        prep.cfg.gui.renders(),
        crate::sandbox::fonts::provision,
        |e| {
            format!(
                "this `gui` posture renders but the font set could not be provisioned \
                 ({e}) — text may not render"
            )
        },
    );
    let font_roots: &[PathBuf] = font_layer.as_ref().map_or(&[], |l| l.roots.as_slice());

    // Under `gui = "wayland"`, provision the GUI data set (GSettings schemas + GTK themes)
    // host-side. A GTK dialog (the file chooser Electron falls back to without a desktop portal)
    // aborts FATAL without the schemas (`No GSettings schemas are installed`); the themes let the
    // in-cage portal's file dialog render in the host light/dark theme. Provisioned here — before
    // the seed — so its store root joins the project store. Best-effort like the fonts: a fetch
    // that fails warns and the app runs (a GTK dialog will still crash, but the rest is unaffected).
    let guidata_layer = optional_layer(
        prep,
        matches!(prep.cfg.gui, crate::config::GuiPolicy::Wayland),
        crate::sandbox::guidata::provision,
        |e| {
            format!(
                "`gui = \"wayland\"` but the GUI data (GSettings schemas + themes) could not \
                 be provisioned ({e}) — a GTK dialog (file chooser) may crash"
            )
        },
    );

    // The in-cage desktop portal, its host runtime directory and the two relays that serve it.
    // The credential set both notification paths redact against, created here because the portal's
    // relay starts before the refusal notifier and the two must hold the *same* set: it is filled in
    // later, once the egress proxy has resolved this launch's secrets.
    let notify_needles: crate::sandbox::notify_sink::Needles = Arc::new(RwLock::new(Vec::new()));
    // The session record (`[observe] record`), resolved before the first lens stands up and shared
    // by all of them. It holds the needle set above by `Arc`, which is what makes the redaction on
    // the way to disk real rather than nominal.
    let record = record_wiring(prep, runtime, &notify_needles);
    let portal_stack = portal_stack(prep, runtime, Arc::clone(&notify_needles));

    // The rendering and hardware holes this posture asks for, provisioned before the seed so their
    // store roots join the project store.
    let hw = hardware_layers(prep);

    // Every GUI-hole store root this launch provisioned, gathered for the seed below.
    let gui_roots = gui_store_roots(
        font_roots,
        &hw,
        guidata_layer.as_ref(),
        portal_stack.portal.as_ref(),
    );

    // Seed the project's own writable store with the closure of everything the cage
    // resolves through `/nix` — the base userland, every provisioned tool, and (under the
    // GUI hole) the fonts and certutil — then back `/nix` with it read-write. The cage reads and
    // writes only its own store, so an agent that installs a toolchain writes into the project's
    // copy. Which store backs `/nix` is sbx's
    // decision, not a configurable field, so an untrusted project cannot keep the shared
    // store mounted or widen its access. The shared store reaches the cage only through the
    // read-only plumbing pins below (see [`plumbing`]), which is the one place a cage sees
    // any of it — and only as bytes it cannot write.
    let project_store = match seed_project_store(
        prep,
        &provisioned.package_roots,
        &provisioned.tool_roots,
        &gui_roots,
    ) {
        Ok(s) => s,
        Err(e) => {
            crate::diag::error(&format!("sbx: cannot prepare the project's store: {e}"));
            return Err(ExitCode::FAILURE);
        }
    };
    let nix_mount = {
        let src = project_store.store_dir().join("nix");
        // Probed here (host-side, real path) so assembly stays pure: a btrfs-backed
        // store makes the in-cage nix leave the inherited `btrfs.compression`
        // attribute in place, else its canonicalisation aborts a build.
        let on_btrfs = crate::storage::on_btrfs(&src);
        binds::NixMount {
            src,
            writable: true,
            on_btrfs,
        }
    };

    // The wraps each block below contributes. They are nested by `WrapLayer`, not by the order the
    // blocks run in, so a block may register its wrap wherever the value it needs becomes available.
    let mut wraps: Vec<(WrapLayer, CommandWrap)> = Vec::new();

    // The refusal notifier, and the trust drops it announces. Held for the whole launch.
    let notify_wiring = notify_wiring(prep, runtime, notify_needles);

    // The exec and content lenses, and the supervisor both ride on.
    let proc_lens = proc_lens(prep, &notify_wiring, record.as_ref(), &mut wraps)?;

    // Mise-backed tools are equipped in-cage at launch rather than host-provisioned, in two
    // distinct lanes. The app's `[packages] mise:` tools are durable, trusted-only declarations,
    // equipped **globally** (`mise use -g`, written to the home's global mise config). The
    // project's local `.mise.toml` non-`nix:` tools (an `aqua:`/`npm:`/registry backend) are
    // equipped **locally** (`mise install`) for a trusted project, with the in-cage mise told to
    // trust the project config so they resolve through the shims on PATH. Both fetch, so both wrap
    // the command *before* the egress wrap below — under an allowlist the forwarder is up before
    // either install — and both are skipped under `network = "none"`.
    // The two mise equip lanes, and the one environment key an approved project's file needs. A cage
    // that does not equip keeps that key and drops the lanes, so its mise reads the configuration an equipped
    // cage would.
    let mut equip_wraps = Vec::new();
    let mise_trust_env = mise_equip_lanes(prep, runtime, &mut equip_wraps);
    if prep.equips {
        wraps.extend(equip_wraps);
    }

    // The inline flakes' in-cage build, wrapped around the command.
    if prep.equips {
        inline_flake_build(
            prep,
            &provisioned.flake_pairs,
            &provisioned.inline_flake_names,
            &mut wraps,
        );
    }

    // A network allowlist runs the Model-B egress path: stand up the host filtering
    // proxy on a per-launch socket, wire the cage to reach it (the bound socket, the
    // CA it trusts, the proxy environment) and wrap the command so the cage starts the
    // forwarder before running it. The cage's netns is empty (`net_policy` maps the
    // allowlist to isolation), so this bound socket is the only egress. The guard keeps
    // the proxy's artifacts until the launch ends; the proxy thread outlives the cage
    // because the launcher supervises rather than exec-replacing (see `run`). Other
    // postures never touch any of this.
    //
    // Inline, unlike the blocks around it, because it does not fit through a signature: it is given
    // `prep`, `runtime`, the notifier, the brokers, the signer ring, the tcp plan, the CA-trust
    // layer and the wrap list, and hands back a guard, a bind list and an environment — eleven
    // values. The three declarations sit here rather than where the block runs so their drop order
    // on an early exit is the one they have always had: the forwarder below is declared after them
    // and therefore torn down first.
    let mut egress_guard = None;
    let mut egress_binds: Vec<binds::ExtraBind> = Vec::new();
    let mut egress_env: Vec<(String, String)> = Vec::new();
    // The destinations the proxy will authenticate for the cage, for the in-cage contract to name.
    // Empty under a posture that stands no proxy, which injects nothing.
    let mut authenticated: Vec<String> = Vec::new();
    // The destinations the proxy denied for this run because their credential did not resolve, for
    // the in-cage contract to take out of the reachable listing. Empty under the same postures.
    let mut withdrawn: Vec<crate::allowlist::Rule> = Vec::new();
    // The host-side egress socket, carried out of the block for the netns holder: the
    // transparent-capture tap dials it from *outside* the cage, so it needs the real path, not the
    // bind's in-cage name. `None` under any posture that stands no proxy up.
    let mut proxy_host_uds: Option<std::path::PathBuf> = None;
    // The same, for the channel the tap reports down: the names the cage resolves land in the
    // record `sbx net logs` reads rather than in a second place. Not the control socket, whose
    // verbs decide egress.
    let mut proxy_report: Option<crate::sandbox::nettap::ReportChannel> = None;

    // The declared loopback forwarders, bridged into the cage.
    let forward_up = forward_ports(prep, &mut wraps)?;

    // The broker plugins, stood up ahead of the egress proxy that may resolve through one.
    let brokers_up = broker_plugins(
        &BrokerHost::of(prep, &notify_wiring.needles),
        record.as_ref(),
    )?;

    // Where each `tcp://` destination lives inside the cage.
    let tcp_plan = tcp_plan(prep);

    // The session's signer record, stood up when a signer is named anywhere this launch will run
    // one: a `[[secret]]` the agent's own proxy resolves, or a `[task.<name>.inject]` a declared
    // operation's proxy will. One ring and one socket for all of them, like the notifier — a proxy
    // that built its own would record where no reader can look.
    //
    // The task half reads the same `prep.cfg.tasks` the engine below is built from, in this one
    // function, off an immutable `prep`. So the set scanned here and the set that can actually
    // invoke a signer are the same set, whatever layer contributed a task — there is no ordering
    // to get wrong, and a late-arriving declaration cannot slip past the feed.
    let signs = prep.cfg.secrets.iter().any(|s| s.signer.is_some())
        || prep
            .cfg
            .tasks
            .iter()
            .any(|t| t.injections.iter().any(|i| i.signer.is_some()));
    let (signer_ring, signer_feed) = match signs {
        true => {
            let (ring, feed) =
                crate::sandbox::signer_control::stand_up_feed(&prep.layout, record.as_ref());
            (Some(ring), feed)
        }
        false => (None, None),
    };

    if let crate::config::NetworkPolicy::Allowlist(policy) = &prep.cfg.network {
        // An `sbx app <name>` launch tags its egress stats with the app, so `sbx net stats --app`
        // can scope to it; a plain `run`/`shell` records under the project with no app tag.
        let app = match &runtime {
            binds::Runtime::GlobalApp(name) | binds::Runtime::ProjectApp(name) => Some(*name),
            binds::Runtime::ProjectDefault => None,
        };
        let (guard, wiring) = egress::start(
            &prep.layout,
            (**policy).clone(),
            &prep.cfg.secrets,
            &prep.cwd,
            &prep.bwrap,
            app,
            prep.cfg.egress_stats,
            // The base roots to pair the per-session MITM CA with, for a policy that lets a client
            // reach a server this proxy does not stand in for. Which policies those are, and what the
            // pairing costs when it buys nothing, is decided where the file is written.
            Some(prep.userland.ca_bundle_src.as_path()),
            // The session's own proxy: a launch stands up exactly one, so the pid already names it.
            "",
            Some(&notify_wiring),
            prep.cfg.redact_min_len,
            &brokers_up.reachable,
            // The session's own proxy opens the ring every reader finds; a task's shares it.
            None,
            // This is the agent's plane: what it is refused is what `--net-learn` may learn.
            crate::sandbox::control::Plane::Agent,
            signer_ring.clone(),
            prep.unresolved_secret,
            record.as_ref(),
            Some(prep.userland.socat_bin.as_path()),
        )
        .map_err(|e| {
            // Through `diag::error` despite carrying no backtick of its own: the error it
            // interpolates is the credential chain's, and a resolver plugin's failure names the
            // plugin in backticks. The guard on raw diagnostics reads format strings, so this is
            // the one site where that reading is known to come up short.
            crate::diag::error(&format!(
                "sbx: cannot start the egress filtering proxy: {e}"
            ));
            ExitCode::FAILURE
        })?;
        // The wrap owns its copy: `tcp_plan` is read again further down, when the same destinations
        // become the cage's `/etc/hosts` entries.
        let destinations = tcp_plan.destinations.clone();
        wraps.push((
            WrapLayer::Egress,
            Box::new(move |cmd| {
                egress::wrap_command(
                    &prep.userland.socat_bin,
                    &prep.userland.shell_bin,
                    cmd,
                    &destinations,
                )
            }),
        ));
        // For a GUI cage, import sbx's MITM CA into the cage's NSS db before the app runs, so a
        // Chromium/Electron app trusts the egress proxy (it ignores the CA-file env vars). It sits
        // outside the egress wrap — it runs, then execs the egress-wrapped command. Only present
        // when `ca_trust` was provisioned (gui = "wayland" under this allowlist).
        if let Some(ct) = &hw.ca_trust {
            wraps.push((
                WrapLayer::CaTrust,
                Box::new(|cmd| {
                    crate::sandbox::catrust::wrap(
                        &ct.certutil,
                        &prep.userland.shell_bin,
                        &prep.userland.env_bin,
                        egress::CAGE_CA,
                        cmd,
                    )
                }),
            ));
        }
        egress_binds = wiring.binds;
        egress_env = wiring.env;
        authenticated = wiring.authenticated;
        withdrawn = wiring.withdrawn;
        proxy_host_uds = Some(wiring.host_uds);
        proxy_report = Some(wiring.report);
        egress_guard = Some(guard);
    }

    // The filtering ssh-agent, when the grant resolves to a key the host agent holds.
    let ssh_agent = ssh_agent_broker(prep, &notify_wiring, record.as_ref())?;

    // The three GUI holes, appended in the order their pushes had.
    let mut gui = display_binds(
        prep,
        font_layer.as_ref(),
        guidata_layer.as_ref(),
        &portal_stack,
    );
    let gpu = gpu_binds(prep, &hw);
    gui.binds.extend(gpu.binds);
    gui.env.extend(gpu.env);
    let audio = audio_binds(prep, &hw);
    gui.binds.extend(audio.binds);
    gui.env.extend(audio.env);

    // In-cage portal: wrap the command so the private session bus is stood up before the app runs.
    // The **outermost** layer, so its preamble (`dbus-daemon --fork`, which blocks until the socket
    // is ready) runs before every other wrap's, then execs the rest of the wrapped command. Only present under
    // `gui = "wayland"` + `dbus = true` with a successful provision.
    if let Some(p) = &portal_stack.portal {
        wraps.push((
            WrapLayer::Portal,
            Box::new(|cmd| {
                crate::sandbox::portal::wrap_command(
                    &prep.userland.shell_bin,
                    &prep.userland.env_bin,
                    p,
                    cmd,
                )
            }),
        ));
    }

    // The launcher's extra binds, emitted after the structural mounts: the egress machinery
    // (socket + CA) and the GUI socket. Their destinations are sbx's or the host's, never a
    // project path, so they neither shadow nor are shadowed by a structural mount.
    let mut extra_binds = egress_binds;
    extra_binds.extend(ssh_agent.binds);
    extra_binds.extend(forward_up.binds);
    extra_binds.extend(gui.binds);
    extra_binds.extend(provisioned.inline_flake_binds);
    extra_binds.extend(proc_lens.binds);
    // The store paths every wrap's preamble runs from, pinned read-only over the project's
    // writable store. Emitted here, with the launcher's other extra binds, because that is what
    // puts them *after* the structural `/nix` — a pin emitted before it would be covered by it,
    // exactly as for the `[fs]` masks below. See [`plumbing`] for what they protect.
    //
    // The two GUI holes add programs of their own to that set — the portal's `dbus-daemon`, the
    // desktop-database updater and the keyring, and the CA import's `certutil` — and each exists
    // only under `gui = "wayland"`, so they are collected from the layers here rather than carried
    // on `Userland` with the ones every posture has.
    let bus_programs: Vec<&Path> = portal_stack.portal.as_ref().map_or(Vec::new(), |p| {
        vec![
            p.dbus_daemon.as_path(),
            p.update_desktop_db.as_path(),
            p.keyring_daemon.as_path(),
        ]
    });
    let layers: Vec<WrapLayer> = wraps.iter().map(|(layer, _)| *layer).collect();
    let preambles = layers.iter().any(|layer| *layer != WrapLayer::ProcEnforce);
    let plumbing = plumbing(
        &prep.userland,
        hw.ca_trust.as_ref().map(|ct| ct.certutil.as_path()),
        &bus_programs,
        &gui.env,
        &layers,
    );
    let closure = crate::sandbox::projectstore::closure_of(
        &prep.nix_store,
        &prep.layout.store_dir(),
        &plumbing.closed,
    )
    .map_err(|e| {
        crate::diag::error(&format!(
            "sbx: cannot read what the launch's own programs load from the store: {e}"
        ));
        ExitCode::FAILURE
    })?;
    extra_binds.extend(plumbing_pins(
        closure.into_iter().chain(plumbing.alone),
        &prep.layout,
    ));
    if let Some(warning) = unfiltered_bus_warning(&prep.cfg, portal_stack.portal.is_some()) {
        crate::diag::warn(&warning);
    }

    // The mode the project is mounted in, which the masks and the pins below both follow: read-only
    // at or under one of sbx's own control-plane roots, read-write everywhere else, as
    // `binds::build_spec` mounts it.
    let project_writable = crate::config::control_plane_root_of(
        &prep.cwd.canonicalize().unwrap_or_else(|_| prep.cwd.clone()),
    )
    .is_none();

    // The `[fs]` masks, staged and bound over the project paths they close.
    let mut fs = stage_fs_masks(prep, project_writable, &mut extra_binds)?;
    let brokers_in_cage = lay_brokers(&brokers_up.reachable, &mut fs, &mut extra_binds);
    for broker in &brokers_up.reachable {
        if !brokers_in_cage.iter().any(|b| b.name == broker.name) {
            crate::diag::warn_config(&format!(
                "`[fs] deny` closes `{}`, where the `{}` broker answers, so no program in the cage \
                 reaches it",
                crate::diag::visible_path(&broker.dest),
                broker.name
            ));
        }
    }

    // The config binds this launch can establish. The fold already dropped a bind holding one of the
    // fixed structural mounts; what it could not know is what the launcher mounts on this launch
    // alone, so a read-only bind holding one of those, missing on the host, is dropped here with the
    // same note rather than failing in bwrap. Decided before the control-plane pins, which are
    // computed from what survives: a read-only bind decides pins too, its roots and the
    // intermediates it spares, so one dropped after them would leave a writable directory unpinned.
    // The pins cannot trigger the drop, each being created on the host before it is bound, and the
    // binds appended after them land under sbx's own structural mounts.
    let launch_dests = launch_dests(&extra_binds, &tcp_plan.connect_only);
    let config_binds: Vec<crate::config::Bind> = prep
        .cfg
        .binds
        .iter()
        .filter(|b| {
            match binds::launch_unestablishable_bind_warning(
                &b.path,
                b.writable,
                launch_dests.iter().map(PathBuf::as_path),
            ) {
                Some(note) => {
                    crate::diag::warn_config(&note);
                    false
                }
                None => true,
            }
        })
        .cloned()
        .collect();

    // Pin sbx's own control plane in place whenever a bind or the project contains it: each root's
    // host path is frozen as a mountpoint chain (read-write intermediates where the cage writes, a
    // read-only leaf), so in-cage code cannot rename a writable parent to move a control-plane root
    // aside and recreate a forged one at the same path — which sbx would otherwise read or `execve`
    // on its next run. The leaf is bound from a decoy rather than from itself, an empty directory
    // or, for a storage volume's image, a file nobody can open: frozen in place, it shows the cage
    // nothing of what it holds, the control sockets of every session included, which a read-only
    // bind would leave open to `connect()`. That is why a read-only bind that contains a root pins
    // it too. A root the project or a bind lies in is bound from itself instead
    // (`pin_shows_itself`). A read-write bind stays read-write; only these specific host paths are
    // protected. The pins are kept out of `extra_binds` and laid into the finished plan
    // (`SandboxSpec::with_pins`), each right after the mount that covers its path, so a mount laid
    // beneath a pin stays on top of it: under a read-write bind of `$HOME`, a read-only bind under
    // `$HOME/.config` keeps refusing writes. A pin with nothing to land on refuses the launch.
    //
    // The `[fs]` binds are the one set of extra binds whose destinations are project paths rather
    // than sbx's own constants, and the pin chain can run straight through or above one of them
    // (`$HOME/.config` under a project root of `$HOME`). `pins_clear_of_masks` drops a pin a mask or
    // a held directory already provides; the rest stay beneath what the masks lay. A mask inside a
    // root bound from the decoy is dropped by `binds::lay_pins`: the decoy closes it.
    //
    // The protection assumes in-cage code cannot `umount` a pin. That holds because bwrap drops all
    // capabilities (no `CAP_SYS_ADMIN` in the cage's user namespace), and a nested namespace, which
    // `[seccomp] allow` can reopen, receives the pins locked. Keeping the capabilities is what would
    // break it.
    // The project counts as one of those read-write binds. It is bound read-write at its own path
    // by `binds::build_spec` structurally rather than as a config bind, so it has to be named to
    // this computation: without it, a session launched from a directory that *contains* a
    // control-plane root (`cd ~ && sbx run` is the whole of it, since sbx's roots live under
    // `$HOME` by default) would hand the cage sbx's data dir, trust store and global config
    // read-write, unpinned. `build_spec`'s own doc states the contract that closes it — "a caller
    // launching an untrusted actor must first confine the project root" — and no caller implements
    // it, so pinning is what this one can do without changing which directories a person may launch
    // from.
    //
    // Pins cover the project that *contains* a root, and only that. A project root **equal** to one
    // gets no pin from here and can get none: a pin is a mountpoint on the path between the bind and
    // the root, and between a directory and itself there is no such path. That case is closed at the
    // mount instead — `build_spec` binds such a project read-only — which is why this computation is
    // whole even though the containment test below is strict.
    //
    // Canonicalized to match: `sbx_control_plane_roots` resolves symlinks, and a bind is compared
    // against them canonicalized, so a symlinked `$HOME` component would otherwise walk past the
    // containment test.
    let sources = pin_sources(&config_binds, &prep.cwd, project_writable);
    let closed = |dir: &Path| fs.masks.covering(dir).is_some();
    let mut refused = false;
    for found in binds_gone_round(&prep.cfg.bind_sources, &sources, closed, Spellings::of) {
        match found {
            crate::config::Repointable::Warned(warning) => crate::diag::warn_config(&warning),
            crate::config::Repointable::Refused(why) => {
                crate::diag::error(&format!("sbx: refusing to launch: {why}."));
                refused = true;
            }
        }
    }
    if refused {
        return Err(ExitCode::FAILURE);
    }
    // Fail closed: what follows would leave the control plane open, so abort the launch rather than
    // run with a gap.
    let unprotected = |why: &dyn std::fmt::Display| {
        crate::diag::error(&format!(
            "sbx: cannot protect sbx's control plane ({why}) — a bind or the project contains it"
        ));
    };
    // A link cannot be mounted over, so no pin holds one.
    if let Some(why) = crate::config::replaceable_control_plane(&sources, closed) {
        unprotected(&why);
        crate::diag::hint(
            "       launch from another directory, narrow the bind, or put what the link leads to \
             in its place.",
        );
        return Err(ExitCode::FAILURE);
    }
    let data_dir = prep.layout.data_dir();
    let laid =
        control_plane_binds(data_dir, fs.decoys.as_ref(), &sources).and_then(|(pins, decoys)| {
            // A task's cage mounts the project, read-only, and none of the config's binds: its pins
            // are worked out from that mount alone, and a root the agent's cage shows itself, for a
            // bind that lies in it, is closed there. One set of decoys serves both cages, since
            // staging a second would replace the first.
            let of_tasks = if prep.cfg.tasks.is_empty() {
                Vec::new()
            } else {
                let staged = fs.decoys.as_ref().or(decoys.as_ref());
                let project = pin_sources(&[], &prep.cwd, false);
                control_plane_binds(data_dir, staged, &project)?.0
            };
            Ok((pins, of_tasks))
        });
    let (pins, task_pins) = match laid {
        Ok((pins, of_tasks)) => (pins_clear_of_masks(pins, &fs.masks, &fs.binds), of_tasks),
        Err(e) => {
            // A pin that cannot be established: an extreme case, a mkdir failing in sbx's own
            // data/config tree.
            unprotected(&e);
            return Err(ExitCode::FAILURE);
        }
    };
    // A read-write bind that contains the project or another bind leaves the directories between
    // the two for the cage to rename, and with one of them the inner path: they are held the same
    // way. So are those above a broker's socket, in the project or in such a bind.
    let fenced = fences(&brokers_in_cage);
    let parents = crate::config::held_parents(&with_fences(&sources, &fenced));
    let holds = parent_holds(&parents, &pins, &fs.masks, &fs.binds);

    // The task control plane's socket and client, where this session declares an operation.
    let task = task_socket(prep, &mut extra_binds);

    // Two holes contribute directories to the cage's loader path — the audio client libraries and,
    // under WSL, the GPU bridge — and each pushed its own entry. A shared key is won by one source,
    // so a cage with both grants kept whichever came last and silently lost the other's
    // directories, which for `claude-desktop` is both of them.
    merge_loader_path(&mut gui.env);

    // Environment. Each source is tagged with where it belongs, and `EnvLayer` — not this list's
    // order — decides which one wins a shared key. The structural HOME/PATH/... are added by the
    // assembler, which upserts all of these over them. An untrusted project's `[env]` was held
    // back upstream, so it can neither redirect the
    // egress nor swap the CA; a trusted config overriding them only harms its own cage.
    let layers = vec![
        (
            EnvLayer::Passthrough,
            passthrough_env(&prep.userland.locale_names),
        ),
        (EnvLayer::Cacert, binds::cacert_env()),
        (EnvLayer::Gui, gui.env),
        (EnvLayer::MiseTrust, mise_trust_env),
        (EnvLayer::Mise, mise_env(prep)?),
        (EnvLayer::Egress, egress_env),
        (EnvLayer::SshAgent, ssh_agent.env),
        (
            EnvLayer::Broker,
            brokers_in_cage.iter().flat_map(|b| b.env.clone()).collect(),
        ),
        (EnvLayer::Task, task.env),
        (EnvLayer::Config, prep.cfg.env.clone()),
    ];
    for (key, side, ours) in kept_keys_mise_restates(&layers) {
        crate::diag::note(&mise_restates_note(key, side, ours));
    }
    let steering = steering_keys(&layers);
    let extra_env = extra_cage_env(layers);

    // The cage's zone, checked against the database that will actually be bound — assembly is pure,
    // so this is the last place a name can be held against something real. Read off the assembled
    // environment, not off the field alone: see `declared_zone`.
    let timezone = cage_timezone(
        declared_zone(&extra_env, prep.cfg.timezone.as_deref()),
        &prep.userland,
    );
    // Resolved from the post-`merge_app` config, so the app's names and its bundles' are already
    // unioned onto the baseline's and each is held against the package set this cage actually
    // equips — a name whose package another project declares resolves to nothing here.
    let fresh_release_tokens = crate::sandbox::packages::fresh_release_tokens(
        &prep.cfg.packages,
        &prep.cfg.accepts_fresh_releases,
    );
    let mise_files = prep
        .cfg
        .mise
        .as_ref()
        .map(|mise| crate::trust::declared_in(&mise.files))
        .unwrap_or_default();
    let overlay = binds::Overlay {
        env: &extra_env,
        binds: &config_binds,
        bin_paths: &provisioned.bin_paths,
        timezone: &timezone,
        fresh_release_tokens: &fresh_release_tokens,
        ignore_project_mise: prep.cfg.withholds_project_mise(),
        mise_files: &mise_files,
        share_install_pools: prep.cfg.apps_share_install_pools,
        share_project_pool: prep.cfg.apps_read_project_pool
            && super::cage::bwrap_binds_descriptors(&prep.bwrap),
        // Read off the masks this launch lays down, not re-derived: the cage's git is told what
        // the mounts do, whichever entry (sbx's default or a declared one) closed the file, the
        // project's own or the one a `.git` file leads to.
        git_config_read_only: fs
            .masks
            .git_config
            .as_deref()
            .is_some_and(|config| fs.masks.covering(config).is_some()),
    };
    // The families the filter still refuses, from the same relaxation the filter is built from
    // below, so a `[seccomp] allow` drops a family here instead of leaving the document claiming a
    // refusal this cage no longer makes.
    let refused_syscalls = crate::sandbox::seccomp::refused_families(&prep.cfg.seccomp);
    // The limit decision, taken once: its properties go into the contract below, and the scope
    // travels on the spec to the launch, so the ceilings the document names are the ones the cage
    // is wrapped in.
    let limit_scope = crate::sandbox::cgroup::Scope::decide(&prep.cfg.limits, Some(&prep.layout));
    // The binds the cage really finds at their path. One inside the project, or under a structural
    // mount, is covered by a mount emitted after it, so listing it would describe a mode the cage
    // does not have: a read-only bind inside the project takes a write, through the project's own
    // read-write mount. The root is canonical because the bind paths are.
    let project_root = std::fs::canonicalize(&prep.cwd).ok();
    let visible_binds = visible_binds(&config_binds, project_root.as_deref(), &launch_dests);
    // The sockets of this machine those mounts show the cage: read-only or not, what listens on one
    // answers it. A denied path shows an empty file or directory there. What lies in sbx's data
    // directory is left out: the pins show that directory empty, or read-only to a config that binds
    // it on purpose, whose sockets are those of sbx's sessions. So is one a broker stands on, which
    // is told where the cage could go around the broker.
    let shown: Vec<&Path> = visible_binds.iter().map(|b| b.path.as_path()).collect();
    let own = std::fs::canonicalize(prep.layout.data_dir()).ok();
    let sockets = super::hostsock::reached(project_root.as_deref(), &shown, |path| {
        own.as_ref().is_some_and(|own| path.starts_with(own))
            || fenced.iter().any(|fence| fence == path)
            || matches!(
                fs.masks.covering(path),
                Some(crate::sandbox::fsmask::Cover::Denied(_))
            )
    });
    if let Some(warning) = sockets.warning() {
        crate::diag::warn(&warning);
    }
    let in_view = |fence: &&PathBuf| {
        let mut trees = project_root
            .as_deref()
            .into_iter()
            .chain(shown.iter().copied());
        trees.any(|tree| fence.starts_with(tree))
    };
    let in_view: Vec<PathBuf> = fenced.iter().filter(in_view).cloned().collect();
    for warning in fences_gone_round(&in_view, &parents, Spellings::of) {
        crate::diag::warn_config(&warning);
    }
    // Generate the in-cage contract from the resolved (post-`merge_app`) config, so a process
    // inside the cage can see which hosts it can reach and which it is authenticated to, which
    // services of the host answer it through a socket of sbx's, why a direct connection or `ping`
    // fails, which paths a mask or a read-only bind covers, which system calls are refused, what it
    // may spend, and which declared operations it may invoke.
    // The tasks are the gated ones — the same list the task plane serves — so the file never
    // advertises an operation the socket would refuse to run. The limits are the ones this host can
    // really apply, taken from the decision the launch itself will take: read from the profile
    // instead, the document would name a ceiling on every host that carries none. Informational
    // only; bound read-only by `build_spec`.
    let documents =
        crate::sandbox::contract::Documents::render(&crate::sandbox::contract::CageFacts {
            project: project_root.as_deref(),
            policy: &prep.cfg.network,
            // The proxy's own lists, not the declared ones: a credential that did not resolve had
            // its destination denied as the proxy started, so it is withdrawn from what is
            // reachable and absent from what is authenticated. Both empty under a posture that
            // stands no proxy.
            withdrawn: &withdrawn,
            tasks: &prep.cfg.tasks,
            masks: &fs.masks,
            binds: &visible_binds,
            authenticated: &authenticated,
            services: &fenced_services(
                ssh_agent.guard.is_some(),
                &brokers_in_cage,
                &prep.cfg,
                &extra_env,
            ),
            proc: &prep.cfg.proc,
            refused_syscalls: &refused_syscalls,
            limits: limit_scope.properties(),
        });
    // A contract whose option takes the summary's text goes in now, the first point the text exists.
    let cmd = match &prep.contract_text {
        Some(text) => text.splice(cmd, &documents.summary),
        None => cmd,
    };
    // The device grant: the resolved `[devices]` plus, under `gpu = true`, this host's DRM **render**
    // nodes (`/dev/dri/renderD*`), so the cage can reach the GPU. Both become `--dev-bind-try`
    // mounts. Never the whole `/dev/dri` directory: that carries the `card*` primary nodes in with
    // them, and a primary node with no DRM master makes its first opener the master — modesetting
    // and a GEM flink namespace, neither of which offscreen rendering needs. See
    // [`crate::sandbox::gpu::render_nodes`]. A `card*` node reaches a cage only when a trusted config names
    // it under `[devices]`.
    //
    // Under WSL there are no DRM nodes at all and `/dev/dxg` is the whole of the guest's access to
    // the GPU, so it joins this list on the same terms as a render node rather than on a `card*`'s:
    // it carries no modesetting and no display, a WSL desktop reaching its screen over RDP and
    // never through this device. It is granted only where its driver store is too, because either
    // half alone leaves the cage with no device to enumerate, and only beside the bridge libraries
    // both are inert without: the condition `hw.wsl` answers once
    // ([`crate::sandbox::gpu::wsl_gpu_in`]). The store half of that same answer is bound in
    // `gpu_binds`.
    // Deduped: a trusted `[devices] allow = [...]` alongside `gpu = true` must not emit a bind twice.
    // The rule stops here and does not carry over to the `ExtraBind` list, which is not an
    // oversight: a device grant is a set of paths, so two entries naming one path are the same
    // request, while a bind is a path *and* a mode, so two entries naming one destination may be
    // two different requests and dropping either would silently pick a mode for the caller. Two
    // byte-identical binds do stack — `--gpu` beside an explicit `--bind` of the same directory is
    // the reachable case — and a read-only mount laid over itself grants nothing the first did
    // not.
    let mut devices = prep.cfg.devices.clone();
    if prep.cfg.gpu {
        let nvidia_nodes = hw.nvidia.iter().flat_map(|nv| nv.devices.iter().cloned());
        let wsl_node = hw
            .wsl
            .iter()
            .filter_map(|wsl| wsl.compute.as_ref())
            .map(|compute| compute.node.clone());
        for node in crate::sandbox::gpu::render_nodes()
            .into_iter()
            .chain(nvidia_nodes)
            .chain(wsl_node)
        {
            if !devices.contains(&node) {
                devices.push(node);
            }
        }
    }
    // A command with nothing declared ahead of it is passed through untouched, so the ordinary
    // launch keeps the process it would have had — the same pid, the same signals, the same exit
    // status — and only a launch that actually declared something gains a shell above it.
    let nothing_to_compose = prep.cfg.provisions.is_empty() && prep.cfg.service.is_empty();
    let startup_cmd = if cmd.is_empty() || nothing_to_compose {
        cmd
    } else {
        compose_startup_cmd(&prep.cfg.provisions, &prep.cfg.service, &extra_env, cmd)
    };

    // Every wrap this launch contributed, nested by `WrapLayer` rather than by the order the blocks
    // above happened to run in — and nested **around the composed startup**, which is the whole
    // point of doing it here rather than before the composition.
    //
    // An install step is not a peer of the command; it is the thing that finishes making the
    // command runnable, so it needs everything the command needs. Wrapped the other way round the
    // step would run *outside* every layer: before the mise equip lanes, so a step asking
    // `mise where` about a package would find nothing and fail the launch before the equip that
    // would have installed it; and before the egress forwarder, so a step that downloads would get
    // its `https_proxy` pointed at a port with nothing listening yet. `provision`'s own
    // documentation says a step runs "in the same cage, under the same posture and allowlist" as
    // the command, and this is what makes that true.
    let startup_cmd = wrap_cage_command(startup_cmd, wraps);
    // The netns holder, decided **before** the spec is built, because two things downstream read
    // the same answer and they must not be able to disagree: the holder itself, and the cage's
    // `/etc/resolv.conf` (which names the tap's resolver, and would leave the cage with no DNS at
    // all if it were substituted for a tap that then never stood up).
    let holder = holder_plan(
        net_policy(&prep.cfg.network),
        // Always false on this path: nothing here maps the cage to uid 0, and a test pins that no
        // root-mapping builder call appears in this file — so the exclusion below is expressed
        // once, in the predicate, rather than read from a spec that does not exist yet.
        false,
        prep.cfg.gui.renders(),
        &prep.bwrap,
        proxy_host_uds.as_deref(),
        proxy_report.as_ref(),
        crate::sandbox::netns::probe_namespace,
    );
    let capture_resolver = holder.as_ref().is_some_and(|h| h.tap.is_some());
    let spec = binds::build_spec(
        prep.layout.data_dir(),
        &prep.cwd,
        runtime,
        &prep.userland,
        &nix_mount,
        &overlay,
        &extra_binds,
        net_policy(&prep.cfg.network),
        &documents,
        // The `tcp://` destinations get `/etc/hosts` entries pointing at the addresses the preamble
        // above listens on, so a declaration reads the same inside the cage as outside it — and the
        // ones whose port is privileged, which can have no such listener, get a generated ssh
        // `ProxyCommand` toward the cage's CONNECT proxy instead.
        &tcp_plan,
        // The trusted seccomp relaxation from the resolved (post-`merge_app`) config, so an app's
        // `[seccomp] allow` union is in effect for `sbx app`, exactly like its limits.
        prep.cfg.seccomp.clone(),
        // The trusted device grant from the resolved (post-`merge_app`) config, plus the GPU
        // render node under `gpu = true`, so an app's `[devices]` union is in effect for `sbx app`,
        // exactly like its seccomp relaxation.
        &devices,
        // The URI handlers from the resolved (post-`merge_app`) config, so an app's `[open]` folds
        // over the baseline's for `sbx app` the way its packages and environment do.
        &prep.cfg.open,
        // The command, with the launch's whole start-up composed ahead of it: the app's bundle
        // install steps, then its services. Composed here — the one function that stands up a cage —
        // so every path reaching a cage gets the same start-up in the same order, and so both read
        // the config *after* the app overlay and any one-shot override have had their say.
        capture_resolver,
        startup_cmd,
    )
    .map_err(|e| {
        crate::diag::error(&format!("sbx: cannot prepare the sandbox: {e}"));
        ExitCode::FAILURE
    })?;
    let spec = match holder {
        Some(nd) => spec.with_netns_dummy(nd),
        None => spec,
    }
    .with_limit_scope(limit_scope)
    .with_pins(&pins)
    .map_err(|unlaid| {
        // Fail closed, as when a pin cannot be established: a pin with no host mount to land on
        // leaves its root open in the cage.
        crate::diag::error(&unlaid_pins_error(&unlaid));
        ExitCode::FAILURE
    })?
    .with_parents_held(&holds)
    .with_kept_masks(kept_mounts(&fs.binds, &fenced, &parents));
    // The bind sources a cage could repoint, held open now that the plan is final, so bwrap mounts
    // the objects opened here rather than whatever their paths name by the time it reaches them
    // ([`binds::held_sources`]). A bubblewrap with no `--bind-fd` is handed the paths, and the race a
    // held source closes stays open there. The directories held above the project and the binds are
    // among them: another cage may write the bind they lie in.
    let held = binds::held_sources(
        prep.layout.data_dir(),
        &prep.cwd,
        &spec,
        &config_binds,
        &parents,
        || super::cage::bwrap_binds_descriptors(&prep.bwrap),
    )
    .map_err(|why| {
        crate::diag::error(&format!("sbx: {why}"));
        ExitCode::FAILURE
    })?;
    let pins_home = binds::pins_the_home(&spec);
    if !super::cage::bwrap_binds_descriptors(&prep.bwrap) {
        let without = WithoutBindFd::of(prep, runtime, &config_binds, pins_home);
        for warning in without.warnings(&prep.bwrap) {
            crate::diag::warn(&warning);
        }
    }
    let spec = spec.with_held_sources(held);
    // The cage checks each held source it sees against the object held here before it runs
    // anything ([`binds::held_source_check`]). Laid on now rather than with the other wraps, which
    // were composed before the pins settled which mounts the cage sees, and so it runs ahead of them.
    let check = binds::held_source_check(&prep.userland.shell_bin, &prep.userland.env_bin, &spec);
    let spec = match check {
        Ok(prefix) => {
            // The check is one more step ahead of the filter, so what steers those is said here.
            let ahead = preambles || !prefix.is_empty();
            if let Some(warning) = steered_preambles_warning(&prep.cfg, ahead, &steering) {
                crate::diag::warn(&warning);
            }
            spec.with_cmd_prefix(prefix)
        }
        Err(why) => {
            crate::diag::error(&format!("sbx: {why}"));
            return Err(ExitCode::FAILURE);
        }
    };
    // Stand the task plane up now: the spec is final (so a task cage can be derived from it) and the
    // launch has not happened yet (so bwrap finds the bound socket present). A failure here aborts
    // the launch rather than running a cage whose declared operations silently do not exist — the
    // agent would keep trying and never learn why.
    //
    // Inline for the reason the egress block is: it is given `prep`, the finished spec, the socket
    // path, the notifier, the brokers, the signer ring, the session's egress log and the `[fs]`
    // masks with their decoys — nine values for one result. It also has to sit *after* the spec is
    // final, which is the last thing any phase could be given.
    let task_plane = match &task.path {
        None => None,
        Some(_) => {
            let engine = crate::sandbox::task::TaskEngine::from_cage(
                &prep.bwrap,
                &spec,
                &prep.layout,
                &prep.cwd,
                // A relative `sops://` file resolves against the config's directory, exactly as it
                // does for a wire injection.
                &prep.cwd,
                prep.cfg.tasks.clone(),
                prep.cfg.limits.clone(),
                spec.cage_slug(),
                Some(prep.userland.ca_bundle_src.as_path()),
                crate::sandbox::task::CageForwarder {
                    socat: prep.userland.socat_bin.clone(),
                    shell: prep.userland.shell_bin.clone(),
                },
                prep.cfg.redact_min_len,
            )
            .with_notifier(Arc::clone(&notify_wiring))
            .with_brokers(brokers_up.reachable.clone())
            .with_signer_log(signer_ring)
            // A task's proxy appends to the session's egress ring rather than opening one of its
            // own, which nothing would read: see `Egress::event_log`.
            .with_egress_log(
                egress_guard
                    .as_ref()
                    .map(crate::sandbox::egress::Egress::event_log),
            )
            .with_control_plane_pins(task_pins)
            .with_fences(fences(&brokers_up.reachable))
            .with_fs_scan(proc_lens.scan);
            // The agent replaces nothing in a project it is given read-only.
            if project_writable {
                let (tasks, masks) = (&prep.cfg.tasks, &fs.masks);
                for warning in crate::sandbox::task::replaceable_programs(tasks, &prep.cwd, masks) {
                    crate::diag::warn(&warning);
                }
            }
            // Carry the session's `[fs]` masks into every task cage, so a denied path is closed
            // there too unless the task's own `unmask` names it. The decoys are the ones this
            // launch already staged: a task cage is derived from the agent's, and pointing it at a
            // second set would be two answers to one question.
            let engine = match (&fs.decoys, fs.masks.is_empty()) {
                (Some(decoys), false) => engine.with_fs_masks(fs.masks, decoys.clone()),
                _ => engine,
            };
            // The task tool pool, when any task declares a `mise:` tool. Filled host-side now — a
            // cold fill is minutes long, so it belongs at launch where the user is watching, not
            // inside the first invocation. Best-effort, unlike the `nix:` package path: a pool tool
            // that will not install is one task's problem, and aborting the whole session over it
            // would take the agent down with it. The task then fails naming the missing tool, and
            // `sbx task list` flags it before it is ever invoked.
            let engine = match crate::sandbox::binds::project_runtime_id(&prep.cwd) {
                Ok(id) => engine.with_pool(
                    crate::sandbox::taskpool::pool_dir(prep.layout.data_dir(), &id),
                    prep.userland.mise_bin.clone(),
                ),
                Err(e) => {
                    if prep.cfg.tasks.iter().any(|t| !t.packages.is_empty()) {
                        crate::diag::warn(&format!(
                            "the task tool pool has no home for this project ({e}) — tasks \
                             declaring `packages` will not find their tools"
                        ));
                    }
                    engine
                }
            };
            if let Err(e) = engine.ensure_pool() {
                crate::diag::warn(&format!("the task tool pool could not be prepared: {e}"));
            }
            let (bash, socat, head) = task_client_programs(&prep.userland);
            let client = crate::sandbox::task_control::ClientPrograms {
                bash: &bash,
                socat: &socat,
                head: &head,
            };
            match crate::sandbox::task_control::start(
                prep.layout.data_dir(),
                std::process::id(),
                engine,
                &client,
                record.as_ref(),
            ) {
                Ok(plane) => Some(plane),
                Err(e) => {
                    crate::diag::error(&format!("sbx: cannot start the task control plane: {e}"));
                    return Err(ExitCode::FAILURE);
                }
            }
        }
    };

    let guard = if egress_guard.is_some()
        || ssh_agent.guard.is_some()
        || !brokers_up.guards.is_empty()
        || brokers_up.feed.is_some()
        || signer_feed.is_some()
        || forward_up.guard.is_some()
        || portal_stack.host_dir.is_some()
        || proc_lens.guard.is_some()
        || task_plane.is_some()
    {
        Some(LaunchGuard {
            notify_sink: Some(Arc::clone(&notify_wiring)),
            egress: egress_guard,
            ssh_agent: ssh_agent.guard,
            brokers: brokers_up.guards,
            broker_feed: brokers_up.feed,
            signer_feed,
            forward: forward_up.guard,
            notify: portal_stack.notify_relay,
            theme: portal_stack.theme_relay,
            portal: portal_stack.host_dir,
            proc_enforce: proc_lens.guard,
            task: task_plane,
        })
    } else {
        None
    };
    #[cfg(debug_assertions)]
    debug_dump_spec(&spec, guard.as_ref());
    let feeds = Feeds {
        record,
        needles: Arc::clone(&notify_wiring.needles),
    };
    Ok((spec, guard, feeds, store_lock))
}

/// The refusal a launch prints when control-plane pins have no host mount to land on. Each pin is
/// one of sbx's own directories, which the environment places, and `diag::error` keeps line
/// breaks, so each is written the way [`crate::diag::visible_path`] writes it.
fn unlaid_pins_error(unlaid: &[binds::ExtraBind]) -> String {
    let paths: Vec<String> = unlaid
        .iter()
        .map(|p| crate::diag::visible_path(&p.dest))
        .collect();
    format!(
        "sbx: cannot protect sbx's control plane (nothing mounted to pin {} on) — a bind or \
         the project contains it",
        paths.join(", ")
    )
}

/// What a launch does otherwise for a bubblewrap with no `--bind-fd`, each told by a warning.
struct WithoutBindFd {
    /// `[bind]` sources are mounted by path.
    binds_by_path: bool,
    /// `[open]` pins directories over the cage's home, mounted by path too.
    pins_home: bool,
    /// The project's own mise pool, which `[apps] read_project_pool` shares with this app, is left
    /// out: it is mounted from a held descriptor or not at all.
    pool_left_out: bool,
}

impl WithoutBindFd {
    /// What this launch of `runtime` does otherwise, mounting `config_binds` and pinning the home's
    /// directories when `pins_home`.
    fn of(
        prep: &Prepared,
        runtime: binds::Runtime,
        config_binds: &[crate::config::Bind],
        pins_home: bool,
    ) -> Self {
        WithoutBindFd {
            binds_by_path: !config_binds.is_empty(),
            pins_home,
            pool_left_out: prep.cfg.apps_read_project_pool
                && binds::has_project_pool(prep.layout.data_dir(), &prep.cwd, runtime),
        }
    }

    /// The warnings, naming `bwrap`. It is `SBX_BWRAP_BIN`, the copy under the data directory or
    /// the one on `PATH`, all placed by the environment, and `diag::warn` keeps line breaks, so its
    /// path is written the way [`crate::diag::visible_path`] writes it.
    fn warnings(&self, bwrap: &Path) -> Vec<String> {
        let bwrap = crate::diag::visible_path(bwrap);
        let mut warnings = Vec::new();
        if self.binds_by_path {
            warnings.push(format!(
            "{bwrap} has no `--bind-fd`, so the `[bind]` sources are mounted by path: a cage that \
             can write a parent of one could replace that parent with a link before the mount"
        ));
        }
        if self.pins_home {
            warnings.push(format!(
            "{bwrap} has no `--bind-fd`, so the directories `[open]` pins over the cage's home are \
             mounted by path: a cage sharing this home that is still running could replace one \
             with a link before the mount"
        ));
        }
        if self.pool_left_out {
            warnings.push(format!(
                "{bwrap} has no `--bind-fd`, so `[apps] read_project_pool` has no effect: this app \
             does not run the tools `sbx run` installed in the project"
            ));
        }
        warnings
    }
}

/// Whether this launch runs behind the netns holder, and with what.
///
/// The holder configures the network namespace bwrap creates for the cage, before the cage's
/// command runs. Two things need that, and either one is enough:
///
///   - a **graphical** cage reads as *offline* to an in-cage browser under an isolated namespace:
///     Chromium decides `navigator.onLine` from the presence of a non-loopback interface, not from
///     real reachability, so a panel freezes on "No internet" even though proxy egress works. The
///     holder adds a black-hole `dummy0` that flips the signal and opens no egress.
///   - the **transparent-capture tap** ([`crate::sandbox::nettap`]) needs redirect rules installed
///     in that namespace before the cage starts, which only the holder can do: it joins the user
///     namespace the network namespace belongs to, and the cage is nested inside a different one.
///
/// `None` under any of: a posture that is not isolated (there is nothing to capture and no browser
/// to reassure), an `as_root` cage (a distro build, which needs neither), sbx being unable to
/// resolve its own path, or `netns` refusing to let sbx configure the namespace `bwrap` creates.
/// Each leaves the cage to bwrap's own `--unshare-net` alone — as does a holder that fails — so a
/// cage is never on the host network either way.
///
/// `netns` is asked last, with the running build ([`crate::sandbox::selfcage::RUNNING`], which still
/// names this image once the file at sbx's path has been replaced) and `bwrap`, so a launch that
/// needs no holder never pays for the probe; the launch passes
/// [`crate::sandbox::netns::probe_namespace`]. It is asked rather than left to the holder's own
/// degradation because the cage's `/etc/resolv.conf` names the tap's resolver once the holder is
/// chosen, and a tap that could never stand up would leave the cage with no DNS. A setuid `bwrap` on a host that restricts unprivileged user namespaces is
/// the one it refuses: the holder cannot have it run unprivileged there, and the namespace it
/// creates belongs to the host's user namespace, where sbx holds no capability.
///
/// The tap rides along only when a proxy was stood up (so there is a socket to hand captured
/// connections to) **and** `nft` is on the host's PATH. Neither absence is announced here: capture
/// is an addition, not a requirement, and a line on every launch would be noise. `sbx doctor` is
/// where it is reported, once, with the reason. A refused namespace is announced, as a warning
/// pointing at `sbx doctor`: the holder was wanted, and a graphical app that reads as offline would
/// otherwise be left unexplained.
pub(super) fn holder_plan(
    net: NetPolicy,
    as_root: bool,
    gui_renders: bool,
    bwrap: &std::path::Path,
    proxy_host_uds: Option<&std::path::Path>,
    proxy_report: Option<&crate::sandbox::nettap::ReportChannel>,
    netns: impl FnOnce(&std::path::Path, &std::path::Path) -> Result<(), String>,
) -> Option<crate::sandbox::spec::NetnsDummy> {
    if net != NetPolicy::Isolated || as_root {
        return None;
    }
    let tap = proxy_host_uds.and_then(|uds| {
        // The same trusted lookup `probe_capture` uses, and for the same reason: this `nft` writes
        // the redirect the whole capture rests on. Nothing usable means no tap, which is the
        // documented degradation to the environment-variable path.
        crate::store::find_trusted_on_path("nft").map(|nft| crate::sandbox::spec::TapWiring {
            uds: uds.to_path_buf(),
            bwrap: bwrap.to_path_buf(),
            nft,
            report: proxy_report.cloned(),
        })
    });
    if !gui_renders && tap.is_none() {
        return None;
    }
    let exe = match std::env::current_exe() {
        Ok(exe) => exe,
        Err(e) => {
            crate::diag::error(&format!(
                "sbx: netns holder unavailable ({e}); the cage runs without an online signal and \
                 without transparent capture"
            ));
            return None;
        }
    };
    // The probe is run by this process's own spawn, so the running build answers it even when the
    // file at `exe` has been replaced since this process started.
    if let Err(why) = netns(Path::new(crate::sandbox::selfcage::RUNNING), bwrap) {
        let lost = match (tap.is_some(), gui_renders) {
            (true, true) => {
                "a client that ignores the proxy variables will fail to connect rather than be \
                 routed, and a graphical app may report itself offline"
            }
            (true, false) => {
                "a client that ignores the proxy variables will fail to connect rather than be \
                 routed"
            }
            (false, _) => "a graphical app may report itself offline",
        };
        crate::diag::warn(&format!(
            "{why}, so the cage runs in an empty network namespace of bwrap's own: {lost}; \
             `sbx doctor` says what blocks it"
        ));
        return None;
    }
    Some(crate::sandbox::spec::NetnsDummy {
        holder_exe: exe,
        tap,
    })
}

/// Translate the resolved configuration's network posture into the cage's net
/// policy. The two enums are kept separate on purpose: the config vocabulary
/// (`none`/`shared`/`deny`/`allow`/`ask`) is the user's, while the cage's posture type is the
/// sandbox's. A filtering posture maps to an **isolated** (empty) namespace by
/// design — that is the Model-B foundation: with no route of its own, the cage's only
/// egress is the bound socket `build` wires to the host filtering proxy. So the netns
/// is identical to `none`; the filtering lives in the proxy on top, not in the netns.
fn net_policy(network: &crate::config::NetworkPolicy) -> NetPolicy {
    match network {
        crate::config::NetworkPolicy::Shared => NetPolicy::Shared,
        crate::config::NetworkPolicy::Isolated => NetPolicy::Isolated,
        crate::config::NetworkPolicy::Allowlist(_) => NetPolicy::Isolated,
    }
}

/// The variables that point a GUI cage's clients at the Wayland socket. Named because a broker
/// plugin's manifest may not claim them ([`crate::sandbox::CHANNEL_ENV_KEYS`]).
pub(crate) const WAYLAND_DISPLAY_ENV: &str = "WAYLAND_DISPLAY";
/// See [`WAYLAND_DISPLAY_ENV`].
pub(crate) const RUNTIME_DIR_ENV: &str = "XDG_RUNTIME_DIR";

/// Resolve the host's Wayland compositor socket and the cage environment that points a
/// graphical app at it, from the host `WAYLAND_DISPLAY`/`XDG_RUNTIME_DIR`. Pure: the impure
/// check that the path is a socket ([`names_a_socket`]) and the bind are the caller's, so the
/// path/env computation is unit-tested.
///
/// Per the Wayland convention an absolute `WAYLAND_DISPLAY` is the socket path verbatim;
/// otherwise it is a name resolved under `XDG_RUNTIME_DIR`. The returned path is where the
/// convention puts the socket **file**, and a value can name something else (`.` resolves to the
/// runtime directory itself, which also holds the dbus session bus, pulse, and the gpg/ssh
/// agents). The caller binds it read-only only when it is a socket, so the runtime directory and
/// what it holds are never exposed (the whole point of gating the GUI hole trusted-only). The
/// returned env carries
/// `WAYLAND_DISPLAY` and, when known, `XDG_RUNTIME_DIR`, so the in-cage client finds the same
/// socket at the same path (the cage runs same-uid, so a read-only bind is enough to connect).
fn resolve_wayland_hole(
    display: Option<&str>,
    runtime_dir: Option<&str>,
) -> Result<(PathBuf, Vec<(String, String)>), String> {
    let display = display.ok_or("WAYLAND_DISPLAY is unset")?;
    if display.is_empty() {
        return Err("WAYLAND_DISPLAY is empty".to_string());
    }
    let mut env = vec![(WAYLAND_DISPLAY_ENV.to_string(), display.to_string())];
    if Path::new(display).is_absolute() {
        // An absolute display is the socket path itself; XDG_RUNTIME_DIR is not needed to
        // locate it, but pass it through when set (some clients still read it).
        if let Some(dir) = runtime_dir {
            env.push((RUNTIME_DIR_ENV.to_string(), dir.to_string()));
        }
        Ok((PathBuf::from(display), env))
    } else {
        let dir =
            runtime_dir.ok_or("XDG_RUNTIME_DIR is unset (needed to locate the Wayland socket)")?;
        env.push((RUNTIME_DIR_ENV.to_string(), dir.to_string()));
        Ok((Path::new(dir).join(display), env))
    }
}

/// Whether `path` names a socket, following a link to one (WSLg publishes its sockets through
/// links): the only thing the GUI and audio holes bind. Anything else there is a variable naming
/// something other than a server, and binding it would show the cage what the hole was never meant
/// to carry: `WAYLAND_DISPLAY=.` names `$XDG_RUNTIME_DIR` itself, which holds the other agents'
/// sockets.
fn names_a_socket(path: &Path) -> bool {
    use std::os::unix::fs::FileTypeExt as _;
    std::fs::metadata(path).is_ok_and(|meta| meta.file_type().is_socket())
}

/// The store paths this launch's own in-cage plumbing runs from, to re-bind **read-only** from the
/// shared store over the project's writable one ([`plumbing_pins`]).
struct Plumbing {
    /// Pinned with everything they load: their closure.
    closed: Vec<PathBuf>,
    /// Pinned alone.
    alone: Vec<PathBuf>,
}

/// Which programs the wraps of a launch run, sorted by how far each is pinned.
///
/// Every wrap but [`WrapLayer::ProcEnforce`] prepends a preamble that runs an sbx-chosen program by
/// absolute store path, *before* the enforcement shim installs its filter, which is what makes the
/// shim's innermost position affordable. That reasoning only holds while what they run is sbx's own
/// bytes. `/nix` is the project's own store, bound read-write so an agent can self-equip into it,
/// and the seed places every path owner-writable, so in-cage code can replace `bin/bash`, or the
/// `libreadline.so` it loads, and have its replacement run as the cage's first process, outside the
/// `[proc]` exec policy and the `[fs] scan` content lens that the same launch reports as active.
/// Nothing re-copies or re-checks a store path that is already there, so one write persists across
/// every later launch of that project.
///
/// So the programs every preamble shares are pinned with their closure: the shell each of them wraps
/// its script in, `socat` for the egress and loopback forwarders, the coreutils they do their own
/// housekeeping with, the base loader that interprets them all, and `certutil` for the CA import.
/// None of them runs a file the cage's home names.
///
/// What `gui_env`, the environment of the GUI, GPU and audio holes, puts on `LD_LIBRARY_PATH` is
/// pinned with its closure as well, where a filter is on: the loader searches that path ahead of a
/// program's own `RUNPATH`, so a library written in one of those directories under a name one of
/// these programs links would be loaded by it. The entries outside the store need no pin: each is a
/// directory made for this launch, over files of the host bound read-only, so what an earlier
/// session wrote is not in it. A directory the *configuration* puts there is the configuration's to
/// choose, and the launch says what that costs ([`steered_preambles_warning`]).
///
/// `mise` and `nix` are pinned with theirs only where a filter is on and one of their equip lanes
/// runs outside it: their closures are the larger part of the userland, and each mount costs the
/// launch. An equip lane also reads the configuration the cage's home holds, which names files for
/// mise to source, so the pin bounds what the store contributes and not what the home does.
///
/// The bus's own programs are pinned alone. The private bus stays outside the filter for the whole
/// session and starts what the app asks it to, in an environment the app chooses, so pinning what it
/// loads would close nothing: a launch that has both says so ([`unfiltered_bus_warning`]).
///
/// The rest of the seeded closure stays writable, which is the point of a per-project store. Pure,
/// so the sorting is unit-tested without a store.
fn plumbing(
    userland: &Userland,
    certutil: Option<&Path>,
    bus_programs: &[&Path],
    gui_env: &[(String, String)],
    layers: &[WrapLayer],
) -> Plumbing {
    let filtered = layers.contains(&WrapLayer::ProcEnforce);
    let unfiltered = |lane| filtered && layers.contains(&lane);
    let mut out = Plumbing {
        closed: Vec::new(),
        alone: Vec::new(),
    };
    let programs = [
        (userland.shell_bin.as_path(), true),
        (userland.socat_bin.as_path(), true),
        (userland.base_loader.as_path(), true),
        // The coreutils root, reached through the `env` that is carried on the userland: every
        // helper a preamble runs (`mkdir`, `cat`, `ln`, `readlink`, `touch`, `rm`, `sleep`, `stat`)
        // lives beside it, and each is invoked from there by absolute path.
        (userland.env_bin.as_path(), true),
        (&userland.mise_bin, unfiltered(WrapLayer::MiseEquip)),
        (&userland.nix_bin, unfiltered(WrapLayer::FlakeEquip)),
    ];
    let loader_path = gui_env
        .iter()
        .filter(|(key, _)| filtered && key == LOADER_PATH)
        .flat_map(|(_, dirs)| dirs.split(':'))
        .map(Path::new);
    for (logical, with_closure) in programs
        .into_iter()
        .chain(loader_path.map(|dir| (dir, true)))
        .chain(certutil.map(|path| (path, true)))
        .chain(bus_programs.iter().map(|path| (*path, false)))
    {
        let pinned = match with_closure {
            true => &mut out.closed,
            false => &mut out.alone,
        };
        if let Some(root) = store_root_of(logical)
            && !pinned.contains(&root)
        {
            pinned.push(root);
        }
    }
    out
}

/// The read-only binds of the store paths `roots` over the project's writable store.
///
/// The source is sbx's **shared** store, the copy no cage has ever been able to write, rather than
/// the project's, because shadowing the project's copy with itself would pin whatever an earlier
/// session left there. Each pin covers the whole store path, not the file inside it: binding only
/// the file would leave its directory writable, and a directory that can be renamed aside can be
/// rebuilt around a forged one at the same path. Pure, so the set is unit-tested without a store.
fn plumbing_pins(
    roots: impl IntoIterator<Item = PathBuf>,
    layout: &Layout,
) -> Vec<binds::ExtraBind> {
    let roots: BTreeSet<PathBuf> = roots.into_iter().collect();
    roots
        .into_iter()
        .map(|root| binds::ExtraBind {
            src: crate::store::physical_path(layout, &root),
            dest: root,
            writable: false,
        })
        .collect()
}

/// What a launch says when it has a filter and a private bus: the bus daemon is started ahead of the
/// filter, what it activates inherits that, and the app names both the service and its environment.
/// `None` for a launch with only one of the two.
fn unfiltered_bus_warning(cfg: &crate::config::Resolved, bus: bool) -> Option<String> {
    let filter = filter_named(cfg)?;
    bus.then(|| {
        format!(
            "{filter} does not cover what the app has the in-cage bus of `dbus = true` start: \
             the bus runs outside the filter, and so does every service or handler it launches"
        )
    })
}

/// The filter a launch's configuration asks for, as its warnings name it: the exec policy, the
/// content lens or both. `None` for a launch with neither.
fn filter_named(cfg: &crate::config::Resolved) -> Option<&'static str> {
    match (cfg.proc.enforcing(), cfg.fs.scan.is_empty()) {
        (true, true) => Some("`[proc]`"),
        (false, false) => Some("`[fs] scan`"),
        (true, false) => Some("`[proc]` and `[fs] scan`"),
        (false, true) => None,
    }
}

/// Whether the variable `key` names what a program of a preamble ([`plumbing`]) loads as it starts,
/// whatever its arguments: the dynamic loader's variables for all of them, glibc's converters for
/// the shell and the coreutils, and the configuration of the OpenSSL that `mise` and `nix` link.
/// The ones a shell runs are not among them: a preamble's takes none ([`binds::step_ahead`]).
fn steers_a_preamble(key: &str) -> bool {
    key.starts_with("LD_") || matches!(key, "GCONV_PATH" | "OPENSSL_CONF")
}

/// The variables that steer what a preamble loads ([`steers_a_preamble`]) and that the
/// configuration's `[env]`, or its mise file's, sets, each once. One set to nothing names no file.
fn steering_keys(layers: &[(EnvLayer, Vec<(String, String)>)]) -> BTreeSet<String> {
    layers
        .iter()
        .filter(|(layer, _)| layer.is_project())
        .flat_map(|(_, env)| env)
        .filter(|(key, value)| steers_a_preamble(key) && !value.is_empty())
        .map(|(key, _)| key.clone())
        .collect()
}

/// What a launch says when it has a filter, steps of sbx's own that start `ahead` of it, and a
/// configuration that sets one of the `steering` variables ([`steering_keys`]). The pins of
/// [`plumbing`] hold sbx's own files; the ones such a variable names are the configuration's, and
/// one in the project or in the cage's home is the agent's to write. `None` for a launch that lacks
/// any of the three.
fn steered_preambles_warning(
    cfg: &crate::config::Resolved,
    ahead: bool,
    steering: &BTreeSet<String>,
) -> Option<String> {
    let filter = filter_named(cfg).filter(|_| ahead && !steering.is_empty())?;
    let named: Vec<String> = steering
        .iter()
        .map(|key| format!("`{}`", crate::diag::visible(key)))
        .collect();
    Some(format!(
        "{filter} does not cover what sbx's own steps load: they start ahead of the command, in the \
         cage's environment, where the configuration sets {}. What that has them load runs outside \
         the filter, and the cage may be able to write it",
        named.join(", ")
    ))
}

/// The store path an in-sandbox logical path belongs to: `/nix/store/<name>` for any
/// `/nix/store/<name>/…`. `None` for anything else, so a path that does not resolve through the
/// store is never mistaken for one and mounted over.
fn store_root_of(logical: &Path) -> Option<PathBuf> {
    let store = Path::new("/nix/store");
    match logical.strip_prefix(store).ok()?.components().next()? {
        std::path::Component::Normal(name) => Some(store.join(name)),
        _ => None,
    }
}

/// Resolve a trusted project's mise `[env]` into environment entries. Empty when
/// the project declares no mise file, or it is withheld — an untrusted or changed
/// mise file only warns (its `[env]` is held back, like its security fields).
///
/// Held back from the cage's own mise as well, which is kept off the project's files
/// ([`crate::config::Resolved::withholds_project_mise`]): read there, the file's `[env]` would
/// reach every program mise starts, where a `.sbx.toml`'s own waits for trust.
///
/// mise is provisioned via nix and driven from sbx's store against the **engine**
/// channel — never this launch's possibly-pinned base reference (mise runs in its own
/// store view, free of the one-channel rule; see [`Prepared::engine_ref`]). The files
/// it reads are materialized from the bytes trust validated, outside any writable
/// mount, so it sees exactly the authorized, hashed inputs. A trusted `[env]` that
/// cannot be resolved is fatal, like a declared tool that fails to realise.
fn mise_env(prep: &Prepared) -> Result<Vec<(String, String)>, ExitCode> {
    let Some(mise_cfg) = &prep.cfg.mise else {
        return Ok(Vec::new());
    };
    if let Some(line) = withheld_mise(&prep.cfg) {
        crate::diag::warn_config(&line);
        return Ok(Vec::new());
    }

    // The same engine reference the in-cage mise uses, already resolved in `prepare`.
    let mise_root =
        crate::sandbox::mise::provision_engine(&prep.nix, &prep.layout, &prep.engine_ref).map_err(
            |e| {
                crate::diag::error(&format!("sbx: cannot provision the mise engine: {e}"));
                ExitCode::FAILURE
            },
        )?;
    let mise_bin = crate::sandbox::mise::bin(&mise_root);
    // Stage the authorized files in a per-project directory that sits outside every
    // writable mount (a sibling of the writable home).
    let id = binds::project_runtime_id(&prep.cwd).map_err(|e| {
        crate::diag::error(&format!("sbx: cannot identify the project: {e}"));
        ExitCode::FAILURE
    })?;
    let stage = prep
        .layout
        .data_dir()
        .join("projects")
        .join(id)
        .join("mise-config");
    crate::sandbox::mise::resolve_env(
        &prep.bwrap,
        &prep.layout,
        &mise_bin,
        &mise_cfg.files,
        &stage,
        &prep.cfg.limits,
        // The project's own name: a mise file is the project's, never an app's, so nothing here is
        // resolved on an app's behalf.
        &crate::sandbox::naming::cage_slug(None, &prep.cwd),
    )
    .map(|env| {
        let (env, malformed) = without_malformed_keys(env);
        for key in malformed {
            let file = &mise_cfg.name;
            crate::diag::warn_config(&format!("{file}: ignoring malformed env key `{key}`"));
        }
        env
    })
    .map_err(|e| {
        crate::diag::error(&format!("sbx: mise [env] resolution failed: {e}"));
        ExitCode::FAILURE
    })
}

/// `env`, a project's mise `[env]`, without the keys the `[env]` of a config is refused
/// ([`crate::config::is_valid_env_key`]), and those keys. mise hands over whatever a quoted TOML
/// key spells, and bubblewrap ends the launch on an empty one or one that holds a `=`, in a line
/// that names neither the key nor the file.
fn without_malformed_keys(env: Vec<(String, String)>) -> (Vec<(String, String)>, Vec<String>) {
    let (kept, malformed): (Vec<_>, Vec<_>) = env
        .into_iter()
        .partition(|(key, _)| crate::config::is_valid_env_key(key));
    (kept, malformed.into_iter().map(|(key, _)| key).collect())
}

/// The variables of the host a cage is given, and no other: what a usable session needs of a
/// terminal and a language. Secrets are never passed this way. `LANG`/`LC_ALL` carry the host's
/// locale so the cage renders text in the user's language; the base userland builds a matching
/// locale archive, whose locales are `carried`, and both upsert over the structural `LANG=C.UTF-8`
/// floor.
fn passthrough_env(carried: &[String]) -> Vec<(String, String)> {
    keep_passthrough(
        PASSED_THROUGH
            .iter()
            .filter_map(|k| std::env::var(k).ok().map(|v| ((*k).to_string(), v))),
        carried,
    )
}

/// The names [`passthrough_env`] reads.
const PASSED_THROUGH: [&str; 3] = ["TERM", "LANG", "LC_ALL"];

/// Drop a `LANG`/`LC_ALL` the cage's glibc cannot load ([`fhs::loads_locale`](super::super::fhs::loads_locale)):
/// the non-UTF-8 `C`/`POSIX` builtin a developer forces on the host for deterministic tooling, and a
/// locale the archive does not carry. Either would override the cage's structural `LANG=C.UTF-8`
/// floor and byte-escape accented text — almost never the intent inside an agent cage, and a config
/// `[env]` remains the explicit escape hatch. Every other value is kept and upserts over the floor;
/// `TERM` and any non-locale key pass unconditionally. Pure, so the rule is unit-tested without the
/// environment.
fn keep_passthrough(
    vars: impl IntoIterator<Item = (String, String)>,
    carried: &[String],
) -> Vec<(String, String)> {
    vars.into_iter()
        .filter(|(k, v)| {
            !matches!(k.as_str(), "LANG" | "LC_ALL")
                || crate::sandbox::fhs::loads_locale(v, carried)
        })
        .collect()
}

/// Where a command wrap sits in the nesting a launch builds around the cage's command, innermost
/// first.
///
/// Every wrap prepends a preamble that starts something inside the cage and then `exec`s what it
/// wraps, so the **last** one applied is the outermost and its preamble runs **first**. The
/// constraints the wraps have on each other are pairwise (a forwarder up before the fetch that needs
/// it, a CA imported after the proxy whose CA it is), and each variant below carries the one it is
/// subject to. Ordering by this enum is what keeps those constraints from depending on where in
/// [`build()`] each block happens to sit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum WrapLayer {
    /// The exec-enforcement shim. Innermost, so it filters the agent command and its children and
    /// not the provisioning and egress plumbing wrapped around it. That exemption is only sound
    /// while the plumbing is sbx's own bytes, which is what [`plumbing`] holds: every program an
    /// outer preamble execs is re-bound read-only from the shared store, out of the cage's reach,
    /// and it says which are pinned with what they load.
    ProcEnforce,
    /// A mise equip lane. Both lanes fetch, so they sit inside the egress wrap: under an allowlist
    /// the forwarder is up before either install runs.
    MiseEquip,
    /// The inline `[flakes.<name>]` build. Fetches its inputs, so it sits inside the egress wrap for
    /// the same reason as [`WrapLayer::MiseEquip`].
    FlakeEquip,
    /// The loopback forwarders. Inside the egress wrap, so under an allowlist both forwarders are up
    /// before the command runs.
    Forward,
    /// The egress forwarder.
    Egress,
    /// The MITM CA's import into the cage's NSS db, for a Chromium/Electron app that ignores the
    /// CA-file environment. Outside the egress wrap, since it is that proxy's per-session CA it
    /// imports.
    CaTrust,
    /// The in-cage portal's private session bus. Outermost, so `dbus-daemon --fork` — which blocks
    /// until its socket is ready — has finished before anything else these wraps start. Only the
    /// check of the held bind sources runs ahead of it ([`binds::held_source_check`]), laid on once
    /// the pins have settled which mounts the cage sees.
    Portal,
}

/// One contributed wrap: it takes the command built so far and returns it wrapped.
type CommandWrap<'a> = Box<dyn FnOnce(Vec<OsString>) -> Vec<OsString> + 'a>;

/// Nest the wraps a launch contributed around `cmd`, innermost [`WrapLayer`] first.
///
/// The caller registers them wherever its blocks happen to run; the nesting is this function's, not
/// the caller's. The sort is stable, so two wraps of the same layer — the two mise equip lanes —
/// nest in the order they were registered.
fn wrap_cage_command(
    cmd: Vec<OsString>,
    mut wraps: Vec<(WrapLayer, CommandWrap<'_>)>,
) -> Vec<OsString> {
    wraps.sort_by_key(|(layer, _)| *layer);
    wraps.into_iter().fold(cmd, |cmd, (_, wrap)| wrap(cmd))
}

/// Where a source of cage environment sits in the precedence order, lowest first. The assembler
/// upserts these over the structural defaults and takes the last occurrence of a key, so a later
/// variant wins.
///
/// The order lives in this declaration rather than in the order a caller happens to list its
/// layers. Every layer is a `Vec<(String, String)>`, so two of them swapped at a call site would
/// compile in silence and change which CA the cage trusts; sorting by this enum makes the
/// precedence a property of one documented place instead of a property of an argument list.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum EnvLayer {
    /// The host variables carried through unchanged. Lowest on purpose: passthrough is a separate
    /// channel, which no trust gate filters, so a host CA variable must not be
    /// able to clobber sbx's hermetic bundle.
    Passthrough,
    /// sbx's hermetic CA bundle.
    Cacert,
    /// The holes of the display, the GPU and the sound. Some of their keys are ones a project sets
    /// too, among them `PYTHONPATH`, `LD_LIBRARY_PATH`, `ALSA_CONFIG_DIR` and the GPU's driver
    /// paths: below [`EnvLayer::Mise`] and [`EnvLayer::Config`], so that the project's value is the
    /// one the cage reads, beside sbx's own on a [`KEPT_LISTS`] key.
    Gui,
    /// The variable that has the cage's mise trust an approved project's files.
    MiseTrust,
    /// A trusted project's mise `[env]`. Its value for a [`KEPT_LISTS`] key carries sbx's entries,
    /// as the config's does, in the cage's environment; a process mise itself starts is handed
    /// mise's own value again (see [`KEPT_LISTS`]).
    Mise,
    /// The egress machinery: the proxy variables and the per-session MITM CA, which must beat
    /// [`EnvLayer::Cacert`] so a cage under an allowlist trusts the proxy standing in for its
    /// servers.
    Egress,
    /// The ssh-agent broker's socket.
    SshAgent,
    /// A broker plugin's socket, under whichever names its manifest declared. Beside the
    /// first-party broker above, and after it: the two never name the same variable, since a
    /// manifest cannot claim a reserved key and `SSH_AUTH_SOCK` is sbx's to set.
    Broker,
    /// The task plane's discovery handles.
    Task,
    /// The `.sbx.toml` `[env]`: the sbx-native config has the final say. An untrusted project's
    /// was held back upstream, so overriding here is self-harm only. On a
    /// [`KEPT_LISTS`] key its say is on its own entries, and sbx's stay beside them.
    Config,
}

impl EnvLayer {
    /// Whether the project wrote this layer's values (its mise `[env]`, its `.sbx.toml` `[env]`)
    /// rather than sbx.
    fn is_project(self) -> bool {
        matches!(self, EnvLayer::Mise | EnvLayer::Config)
    }
}

/// The dynamic loader's search path, a `:`-separated list of directories that every program of the
/// cage's environment looks in ahead of its own `RUNPATH`.
const LOADER_PATH: &str = "LD_LIBRARY_PATH";

/// Fold repeated `LD_LIBRARY_PATH` entries into one, joined in the order they were added, with no
/// empty element.
///
/// Only that key. It names a *list* of directories, so two producers of it both have something to
/// say and the answer is their union; every other shared key names one value, where the last
/// writer winning is the intended rule and merging would produce something neither meant.
///
/// The loader reads an empty element (a leading, trailing or doubled `:`) as the working directory,
/// which in a cage is the project, and the cage's whole process tree inherits this value, sbx's own
/// preambles included, which run before the `[proc]` shim. Every producer names a directory today;
/// dropping empty elements here keeps that a property of the merge rather than of each producer.
/// A key left with no directory at all is removed rather than set empty.
fn merge_loader_path(env: &mut Vec<(String, String)>) {
    const KEY: &str = LOADER_PATH;
    if !env.iter().any(|(k, _)| k == KEY) {
        return;
    }
    let joined = join_dirs(
        env.iter()
            .filter(|(k, _)| k == KEY)
            .map(|(_, v)| v.as_str()),
    );
    let mut first = true;
    env.retain(|(k, _)| k != KEY || std::mem::replace(&mut first, false));
    match env.iter().position(|(k, _)| k == KEY) {
        Some(slot) if joined.is_empty() => {
            env.remove(slot);
        }
        Some(slot) => env[slot].1 = joined,
        None => {}
    }
}

/// Join `:`-separated lists into one, in the order given, leaving out every empty element (a
/// leading, trailing or doubled `:`), which a search path reads as the working directory.
fn join_dirs<'a>(lists: impl IntoIterator<Item = &'a str>) -> String {
    lists
        .into_iter()
        .flat_map(|list| list.split(':'))
        .filter(|dir| !dir.is_empty())
        .collect::<Vec<_>>()
        .join(":")
}

/// Where sbx's own entries on a [`KEPT_LISTS`] key go, relative to the entries a project layer
/// sets on it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SbxSide {
    /// In front of the project's: what sbx puts there must be the one found.
    Front,
    /// After the project's: the project's are found first, and sbx's are still found.
    Back,
}

/// The list variables that a layer of sbx's own puts an entry on and that a project layer's value
/// for the same key keeps, on the side named here, instead of replacing.
///
/// `PYTHONPATH` carries the audio shim's directory (a `sitecustomize.py`, see
/// [`crate::sandbox::audio`]). A project that sets its own, `PYTHONPATH = "src"` in its mise `[env]`
/// or its `.sbx.toml` `[env]`, would otherwise drop the shim without a word, and with it PortAudio's
/// library lookup and a `certifi`-pinned client's trust in the proxy's CA. sbx's directory goes
/// first because the `sitecustomize` it holds must be the one Python imports: it runs the next one
/// on the path itself, a project directory's or the one the Python ships.
///
/// `LD_LIBRARY_PATH` carries the audio client libraries and a GPU bridge's (see
/// [`merge_loader_path`]). A project that sets its own would otherwise lose sound and the GPU
/// without a word. The project's directories go first, so a library both carry under one soname is
/// the project's, which is what setting the variable asks for, and sbx's follow, so what only they
/// carry is still found. The joined value has no empty element (see [`join_dirs`]), and a project
/// value with nothing else leaves sbx's alone.
///
/// The mise `[env]` value is kept with sbx's in the cage's environment only: a process that mise
/// itself starts, through a shim or `mise exec`, is handed the project's mise `[env]` again by
/// mise, whose value then stands alone and leaves sbx's entries out, which the launch says in a
/// note ([`kept_keys_mise_restates`]). The `.sbx.toml` `[env]` is not one mise reads, so a value
/// set there keeps sbx's entries for those too.
///
/// Every other key is the last writer's, lists among them: a GPU driver path a project sets
/// replaces sbx's, and `XDG_DATA_DIRS` has to, since the portal relies on it carrying sbx's single
/// entry (see `crate::sandbox::openuri`).
const KEPT_LISTS: &[(&str, SbxSide)] =
    &[("PYTHONPATH", SbxSide::Front), (LOADER_PATH, SbxSide::Back)];

/// The side sbx's entries go on for `key`, when it is a [`KEPT_LISTS`] key.
fn kept_side(key: &str) -> Option<SbxSide> {
    KEPT_LISTS
        .iter()
        .find(|(kept, _)| *kept == key)
        .map(|(_, side)| *side)
}

/// A project layer's `value` for a [`KEPT_LISTS`] key, with sbx's `ours` kept on `side`. A value
/// with no entry of its own leaves sbx's alone.
fn keep_ours(side: SbxSide, ours: &str, value: &str) -> String {
    match side {
        SbxSide::Front if value.is_empty() => ours.to_string(),
        SbxSide::Front => format!("{ours}:{value}"),
        SbxSide::Back => join_dirs([value, ours]),
    }
}

/// The [`KEPT_LISTS`] keys the project's mise `[env]` sets while a layer of sbx's own puts an
/// entry on them, each with its side and sbx's last word on it by [`EnvLayer`] precedence.
///
/// The cage's environment keeps that entry, but a program mise itself starts is handed mise's
/// value alone (see [`KEPT_LISTS`]), so the launch names what such a program goes without. A key
/// only the `.sbx.toml` `[env]` sets is left out: mise does not read that one.
fn kept_keys_mise_restates(
    layers: &[(EnvLayer, Vec<(String, String)>)],
) -> Vec<(&str, SbxSide, &str)> {
    let mise_sets = |key: &str| {
        layers
            .iter()
            .any(|(layer, env)| *layer == EnvLayer::Mise && env.iter().any(|(k, _)| k == key))
    };
    KEPT_LISTS
        .iter()
        .filter(|(key, _)| mise_sets(key))
        .filter_map(|(key, side)| sbx_last_word(layers, key).map(|ours| (*key, *side, ours)))
        .collect()
}

/// sbx's last word on `key`: the value the highest of its own layers sets, by [`EnvLayer`]
/// precedence, the project's layers left out.
fn sbx_last_word<'a>(
    layers: &'a [(EnvLayer, Vec<(String, String)>)],
    key: &str,
) -> Option<&'a str> {
    layers
        .iter()
        .filter(|(layer, _)| !layer.is_project())
        .flat_map(|(layer, env)| env.iter().map(move |entry| (*layer, entry)))
        .filter(|(_, (k, _))| k == key)
        .max_by_key(|(layer, _)| *layer)
        .map(|(_, (_, ours))| ours.as_str())
}

/// The note a launch prints for a [`kept_keys_mise_restates`] key: the key, sbx's entry on it and
/// where the cage's environment keeps it, which a program mise starts goes without, and where to
/// set the key instead.
fn mise_restates_note(key: &str, side: SbxSide, ours: &str) -> String {
    let place = match side {
        SbxSide::Front => "in front of it",
        SbxSide::Back => "after its entries",
    };
    format!(
        "the project's mise `[env]` sets `{key}`: the cage's environment keeps sbx's `{ours}` \
         {place}, but a program mise itself starts, through a shim or `mise exec`, is handed \
         mise's value alone, without it; set `{key}` in `.sbx.toml`'s `[env]` rather than in \
         mise's to keep it there too"
    )
}

/// The services of the host this cage reaches through a socket of sbx's, for the in-cage contract:
/// the ssh-agent broker when `ssh_agent_stands`, and the `brokers` that do.
///
/// A variable is named only where `env`, the environment the cage is given, still holds the value
/// that leads there: two brokers may claim one, and a configuration's own `[env]` is laid over
/// both, so the one a manifest declares can lead elsewhere.
fn fenced_services<'a>(
    ssh_agent_stands: bool,
    brokers: &'a [broker::Reachable],
    cfg: &'a crate::config::Resolved,
    env: &[(String, String)],
) -> Vec<FencedService<'a>> {
    let leads = |key: &str, there: &str| {
        env.iter()
            .rev()
            .find(|(k, _)| k == key)
            .is_some_and(|(_, value)| value == there)
    };
    let ssh_agent = ssh_agent_stands.then(|| FencedService {
        grant: ServiceGrant::SshAgent {
            confirm: cfg.ssh_agent_confirm,
        },
        socket: Path::new(sshagent::CAGE_UDS),
        vars: Some(sshagent::AUTH_SOCK_ENV)
            .into_iter()
            .filter(|key| leads(key, sshagent::CAGE_UDS))
            .collect(),
    });
    let brokers = brokers.iter().map(|broker| FencedService {
        grant: ServiceGrant::Broker {
            name: &broker.name,
            allow: cfg
                .brokers
                .iter()
                .find(|binding| binding.name == broker.name)
                .map_or(&[], |binding| binding.allow.as_slice()),
        },
        socket: &broker.dest,
        vars: broker
            .env
            .iter()
            .filter(|(key, there)| leads(key, there))
            .map(|(key, _)| key.as_str())
            .collect(),
    });
    ssh_agent.into_iter().chain(brokers).collect()
}

/// Layer the cage's extra environment by [`EnvLayer`] precedence, lowest first.
///
/// The caller may list its layers in any order — they are sorted here. Two entries carrying the
/// same layer keep the order they were given, since the sort is stable.
///
/// A project layer's value for a [`KEPT_LISTS`] key carries sbx's own value for that key on the
/// side the table names: the project keeps the final say on its entries, and sbx's stay.
fn extra_cage_env(mut layers: Vec<(EnvLayer, Vec<(String, String)>)>) -> Vec<(String, String)> {
    layers.sort_by_key(|(layer, _)| *layer);
    // sbx's own entries for the kept keys, in precedence order, so the last one is its last word.
    let ours: Vec<(String, String)> = layers
        .iter()
        .filter(|(layer, _)| !layer.is_project())
        .flat_map(|(_, env)| env)
        .filter(|(key, _)| kept_side(key).is_some())
        .cloned()
        .collect();
    let mut env = Vec::new();
    for (layer, entries) in layers {
        for (key, value) in entries {
            let mine = ours.iter().rev().find(|(k, _)| *k == key);
            let value = match (mine, kept_side(&key)) {
                (Some((_, mine)), Some(side)) if layer.is_project() => {
                    keep_ours(side, mine, &value)
                }
                _ => value,
            };
            env.push((key, value));
        }
    }
    env
}

#[cfg(test)]
mod tests;

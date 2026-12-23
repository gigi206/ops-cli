//! The ergonomics tripwire that tells a user a `[[binds]]` entry will not behave as written.
//!
//! A config bind whose destination *nests* with one of the cage's own structural mounts is not
//! reconciled the way an exact collision is: a descendant is mounted over and vanishes, an ancestor
//! exposes the host directory around sbx's own files. Neither is refused — the `binds` field is
//! trusted-only, so this is guidance rather than a control — and neither is visible from the
//! resulting cage, which is why it is said at validation time instead.
//!
//! Nothing here produces a mount. The warnings are prose read at validation time, one of them
//! ([`unestablishable_bind_warning`]) also dropping the bind it names; the one thing a launch reads
//! is [`bind_reaches_the_cage`], the same shadowing asked as a predicate for the in-cage contract.
//! The list all of them read, [`super::STRUCTURAL_DESTS`], stays with the mount plan that declares
//! it.

use super::{
    CAGE_CA_BUNDLE, DISTRO_SUPPLIED, LAUNCHER_DESTS, STRUCTURAL_DESTS, STRUCTURAL_SYMLINKS,
};
use std::path::Path;

/// How a config bind's destination overlaps the cage's own mount destinations.
enum Nesting {
    /// The bind sits at or under this structural path: the cage mounts over it, so the bind is
    /// shadowed and never appears inside.
    Shadowed(&'static str),
    /// The bind contains these structural paths, in list order, never empty, and none inside
    /// another: the cage mounts each of them over part of the bound directory, so those sub-paths
    /// inside the cage are sbx's, not the bind's.
    Contains(Vec<&'static str>),
}

/// How the canonical config-bind destination `dest` *nests* with the fixed structural mount
/// destinations — it is a strict ancestor or descendant of one — or `None` when it does not. An
/// *exact* match is deliberately not reported: that collision is reconciled correctly by
/// [`super::assemble`] (the structural mount wins — the control that stops a config bind displacing
/// `/nix`). A nesting overlap is *not* reconciled — a descendant is shadowed by the later mount and
/// vanishes; an ancestor over-exposes the host directory around the structural files — so it is the
/// footgun worth surfacing.
///
/// Shadowed is asked first, of every list, because a bind under one of sbx's mounts is not in the
/// cage at all, whatever it contains. Contains then names every mount inside the bind, not only the
/// first: each is a sub-path the cage shows as sbx's, and a note naming one would read as if it
/// were the only one.
fn structural_nesting_conflict(dest: &Path) -> Option<Nesting> {
    let under = |s: &str| dest != Path::new(s) && dest.starts_with(s);
    // The destinations only some launches mount, after the config binds like the structural ones and
    // shadowing a bind the same way — but with the exact match reported rather than passed over.
    // For a structural mount that collision is the control working (a config bind must not displace
    // `/nix`), and the user who wrote it learns nothing from being told. For one of these it is the
    // opposite: nobody writes `[[binds]] path = "/run/sbx-pulse"` meaning "let sbx replace this",
    // and what they get is a bind that does nothing, silently. See [`super::LAUNCHER_DESTS`].
    let shadowing = STRUCTURAL_DESTS
        .iter()
        .copied()
        .find(|s| under(s))
        .or_else(|| {
            LAUNCHER_DESTS
                .iter()
                .copied()
                .find(|s| dest == Path::new(s) || under(s))
        });
    if let Some(s) = shadowing {
        return Some(Nesting::Shadowed(s));
    }
    let inside: Vec<&'static str> = STRUCTURAL_DESTS
        .iter()
        .chain(LAUNCHER_DESTS)
        .copied()
        .filter(|s| Path::new(s) != dest && Path::new(s).starts_with(dest))
        .collect();
    // One inside another of them is mounted over sbx's own mount, not over the bind.
    let outermost: Vec<&'static str> = inside
        .iter()
        .copied()
        .filter(|s| !inside.iter().any(|o| o != s && Path::new(s).starts_with(o)))
        .collect();
    (!outermost.is_empty()).then_some(Nesting::Contains(outermost))
}

/// How many of the mounts a bind contains its note names before counting the rest: a bind of `/`
/// contains every one of them, and these notes reach `sbx config show`'s compact view.
const NAMED_MOUNTS: usize = 3;

/// `paths` as a note lists them: each in backquotes, the first [`NAMED_MOUNTS`] by name and the
/// rest as a count. Pure.
fn named_mounts(paths: &[&str]) -> String {
    let named: Vec<String> = paths
        .iter()
        .take(NAMED_MOUNTS)
        .map(|p| format!("`{p}`"))
        .collect();
    match (named.split_last(), paths.len().saturating_sub(NAMED_MOUNTS)) {
        (None, _) => String::new(),
        (Some((last, [])), 0) => last.clone(),
        (Some((last, rest)), 0) => format!("{} and {last}", rest.join(", ")),
        (Some(_), more) => format!("{} and {more} more", named.join(", ")),
    }
}

/// Whether a config bind at canonical `dest` is what the cage finds at that path, or `false` when a
/// mount every launch emits after the config binds replaces it: the project, at or under its root,
/// and a structural destination, at or under it. What a launch mounts besides is asked of
/// [`launch_mount_over`].
///
/// For the in-cage contract, which must not describe a bind the cage never sees. A read-only bind
/// inside the project is covered by the project's read-write mount, so listing it as refusing a
/// write would tell a process the opposite of what the mount does. The shadowing is the one
/// [`structural_nesting_warning`] names host-side, asked here as a yes or no; the exact collision
/// that warning passes over is included, since there the structural mount is what the cage finds.
///
/// `project` is the canonical project root, as for the warning.
pub(crate) fn bind_reaches_the_cage(dest: &Path, project: Option<&Path>) -> bool {
    project_over(dest, project).is_none() && !STRUCTURAL_DESTS.iter().any(|s| dest.starts_with(s))
}

/// Whether one of the mounts only some launches make ([`LAUNCHER_DESTS`]) replaces the config bind
/// at `dest` on this one, `mounted` being this launch's own list. The `[fs]` masks and the
/// directories held above them are in such a list too, over a bind rather than instead of it, and
/// count for nothing here.
pub(crate) fn launch_mount_over<'a>(
    dest: &Path,
    mounted: impl IntoIterator<Item = &'a Path>,
) -> bool {
    mounted
        .into_iter()
        .any(|m| dest.starts_with(m) && LAUNCHER_DESTS.iter().any(|s| m.starts_with(s)))
}

/// A warning when a config bind at canonical `dest` cannot be established, or `None` when it can.
/// The caller drops the bind on `Some`: a launch carrying it would fail in bwrap, before the cage
/// exists, with a message naming a path the user never wrote.
///
/// The case is a bind that **contains** one of sbx's own mounts it cannot make room for. sbx
/// mounts after the config binds, so each of its destinations under a bind has to be placed inside
/// the bound directory: a missing file or directory there must be created, which a read-only bind
/// refuses, and a symlink ([`STRUCTURAL_SYMLINKS`]) has to be created too, or replace an existing
/// entry, which bwrap refuses outright. The two binds a user most plausibly writes are both of this
/// shape: `/etc/ssl` holds sbx's `ca-bundle.crt`, which a Debian host does not carry, and `/etc`
/// holds the `/etc/localtime` link.
///
/// Dropped rather than refused, because that is the failure the `binds` field already has: fewer
/// binds, never a wider exposure, and the launch goes ahead. A declared distribution supplies the
/// paths in [`DISTRO_SUPPLIED`] itself, so `distro` takes them out of the question. Only the fixed
/// structural mounts are asked about: the [`LAUNCHER_DESTS`] are conditional, and dropping a bind
/// over one on a launch that does not make it would refuse something that works.
///
/// A **writable** bind is dropped for a link, which fails in any mode: one of sbx's own, since
/// bwrap refuses to replace an existing entry, and one the host has where sbx mounts
/// ([`Room::Link`]). It is dropped as well for a missing mountpoint the host will not let this uid
/// create ([`Room::Missing`]). One it will is created in the host directory itself (the
/// write-through the ancestor note of [`structural_nesting_warning`] names), and the bind is kept.
pub(crate) fn unestablishable_bind_warning(
    dest: &Path,
    writable: bool,
    distro: bool,
) -> Option<String> {
    let blocking = blocking_dest(dest, writable, distro, host_room)?;
    let obstacle = if STRUCTURAL_SYMLINKS.contains(&blocking) {
        Obstacle::OwnLink
    } else {
        Obstacle::on_host(Path::new(blocking))
    };
    Some(dropped_note(dest, blocking, obstacle))
}

/// The launch-time counterpart of [`unestablishable_bind_warning`], for the destinations mounted on
/// this launch only (the audio socket, the desktop portal and the GPU bridge under `/run`, the ALSA
/// and ssh configurations under `/etc`). Whether one is mounted is decided by the posture and by the
/// hardware found at the launch, so it cannot be asked where the configuration is folded: a `/run`
/// bind works on a launch that mounts none of them and fails on one that mounts any. `mounted` is
/// this launch's own list.
///
/// Whether the bind has room for one is read by [`Room`] as for the structural mounts; the launcher
/// lays no link of its own. A destination under a structural mount that itself lies inside the bind
/// is made in that mount rather than in the bind, so it blocks nothing.
pub(crate) fn launch_unestablishable_bind_warning<'a>(
    dest: &Path,
    writable: bool,
    mounted: impl IntoIterator<Item = &'a Path>,
) -> Option<String> {
    let blocking = blocked_launcher_dest(dest, writable, mounted, host_room)?;
    Some(dropped_note(
        dest,
        &blocking.display().to_string(),
        Obstacle::on_host(blocking),
    ))
}

/// The pure core of [`launch_unestablishable_bind_warning`], with the host taken as a closure.
pub(super) fn blocked_launcher_dest<'a>(
    dest: &Path,
    writable: bool,
    mounted: impl IntoIterator<Item = &'a Path>,
    room: impl Fn(&Path) -> Room,
) -> Option<&'a Path> {
    mounted.into_iter().find(|&m| {
        m != dest && m.starts_with(dest) && !covered_between(dest, m) && room(m).blocks(writable)
    })
}

/// What the host holds at a path sbx will mount on, which decides whether a bind above it can make
/// room: bwrap creates a missing mountpoint inside the bound directory, as this uid.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Room {
    /// An entry that is not a link is already there.
    Present,
    /// A symbolic link is there, which a mount cannot stand on: bubblewrap 0.12.0 refuses to, and an
    /// earlier one follows the link and makes the mountpoint where it leads.
    Link,
    /// Nothing is there, and this uid may write the nearest directory that exists above it.
    Creatable,
    /// Nothing is there, and the nearest directory that exists above it refuses this uid a write:
    /// root-owned, or on a read-only mount. Or the path cannot be looked at at all, under a file or
    /// under a directory this uid may not search, where nothing can be created either.
    Missing,
}

impl Room {
    /// Whether a bind of the given mode cannot hold a mountpoint here. A read-only bind cannot
    /// create anything, whatever the host would allow; a writable one creates what the host lets
    /// it.
    fn blocks(self, writable: bool) -> bool {
        match self {
            Room::Present => false,
            Room::Creatable => !writable,
            Room::Link | Room::Missing => true,
        }
    }
}

/// What this host holds at `p`, asked of the kernel ([`crate::pathfind::access_ok`]) rather than
/// read from mode bits, so ownership, ACLs and a read-only mount all count.
///
/// Only a path the kernel says is not there is asked about the directory above it. Any other
/// failure to look at `p` (a file where a directory belongs, a directory this uid may not search,
/// a loop of links) is a path nothing can be created at, and bwrap fails on it the same way. Once
/// `p` is absent, every entry above its first missing component could be looked at, so the walk up
/// ends on the nearest one that exists.
fn host_room(p: &Path) -> Room {
    match p.symlink_metadata() {
        Ok(meta) if meta.file_type().is_symlink() => return Room::Link,
        Ok(_) => return Room::Present,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(_) => return Room::Missing,
    }
    let nearest = p.ancestors().skip(1).find(|a| a.symlink_metadata().is_ok());
    match nearest {
        Some(dir) if crate::pathfind::access_ok(dir, libc::W_OK) => Room::Creatable,
        _ => Room::Missing,
    }
}

/// Whether a structural mount lies strictly inside the bind at `dest` and at or above `inner`, in
/// which case `inner`'s mountpoint is made in that mount rather than in the bind.
fn covered_between(dest: &Path, inner: &Path) -> bool {
    STRUCTURAL_DESTS
        .iter()
        .map(Path::new)
        .any(|s| s != dest && s != inner && s.starts_with(dest) && inner.starts_with(s))
}

/// Why a bind cannot hold one of sbx's own mounts, as [`dropped_note`] words it.
enum Obstacle {
    /// What sbx puts there is a link ([`STRUCTURAL_SYMLINKS`]).
    OwnLink,
    /// The host has a link there ([`Room::Link`]).
    HostLink,
    /// The host has nothing there, and nothing can be made in the bind.
    NoRoom,
}

impl Obstacle {
    /// The one a mount of sbx's at `p` meets on this host.
    fn on_host(p: &Path) -> Self {
        match host_room(p) {
            Room::Link => Obstacle::HostLink,
            Room::Present | Room::Creatable | Room::Missing => Obstacle::NoRoom,
        }
    }
}

/// The note naming a bind dropped because it holds `blocking`, one of sbx's own mounts it cannot
/// make room for, and the `obstacle` it meets there.
fn dropped_note(dest: &Path, blocking: &str, obstacle: Obstacle) -> String {
    let home = std::env::var_os("HOME").map(std::path::PathBuf::from);
    let shown = elided(dest, home.as_deref());
    let why = match obstacle {
        Obstacle::OwnLink => {
            "a link the sandbox creates there, which cannot be placed inside a bind"
        }
        Obstacle::HostLink => {
            "a path the sandbox mounts there, which is a symbolic link on this host, and a mount \
             cannot stand on one"
        }
        Obstacle::NoRoom => {
            "a path the sandbox mounts there, which this host does not have or does not let this \
             user reach, and which cannot be created inside the bind"
        }
    };
    let ca_note = if blocking == CAGE_CA_BUNDLE {
        "; the cage's TLS does not need it, since sbx binds its own CA bundle"
    } else {
        ""
    };
    format!(
        "bind `{shown}` is dropped: it contains `{blocking}`, {why}, so a launch could not \
         establish it. Bind a narrower path beside it instead{ca_note}"
    )
}

/// The pure core of [`unestablishable_bind_warning`]: the first structural destination strictly
/// under `dest` that a bind there cannot make room for, given `room`, which says what the host
/// holds at a path. Taken as a closure so the rule is exercised without a host.
pub(super) fn blocking_dest(
    dest: &Path,
    writable: bool,
    distro: bool,
    room: impl Fn(&Path) -> Room,
) -> Option<&'static str> {
    STRUCTURAL_DESTS.iter().copied().find(|&s| {
        let structural = Path::new(s);
        structural != dest
            && structural.starts_with(dest)
            && !(distro && DISTRO_SUPPLIED.contains(&s))
            && !covered_between(dest, structural)
            && (STRUCTURAL_SYMLINKS.contains(&s) || room(structural).blocks(writable))
    })
}

/// The project root when `dest` is at or under it, which the project's own mount, emitted after
/// every config bind, then covers. One definition for the warning and for the predicate, so the
/// contract never lists a bind the warning calls ineffective.
fn project_over<'a>(dest: &Path, project: Option<&'a Path>) -> Option<&'a Path> {
    project.filter(|p| dest.starts_with(p))
}

/// A bind path as a nesting note names it: the host home written `~`, everything else verbatim.
///
/// These notes reach `sbx config show`'s compact view, whose contract is counts by default and
/// expansion only under `--details`, and that view is what a user pastes into an issue or a support
/// channel. The home prefix is both the expansion the contract rules out and the segment that
/// identifies a machine and its user, so it is the segment that goes; the rest of the path is what
/// the note is *about* and stays, or the note could not be acted on.
///
/// `home` is passed rather than read here so the rule is a pure function of its inputs and can be
/// exercised without an ambient environment. A `home` of `/` is left alone: it is a prefix of every
/// absolute path, so eliding it would replace the whole tree with `~`.
pub(super) fn elided(path: &Path, home: Option<&Path>) -> String {
    let verbatim = || path.display().to_string();
    let Some(home) = home.filter(|h| h.parent().is_some()) else {
        return verbatim();
    };
    match path.strip_prefix(home) {
        Ok(rest) if rest.as_os_str().is_empty() => "~".to_string(),
        Ok(rest) => format!("~/{}", rest.display()),
        Err(_) => verbatim(),
    }
}

/// A warning when a config bind's canonical destination `dest` nests with one of the cage's own
/// structural mounts, or `None` when it does not. `writable` marks a `mode = "rw"` bind, which the
/// `Contains` case flags specially: a read-write ancestor bind grants the cage write-through to the
/// host files around the structural mount. The `binds` field is trusted-only, so this is an
/// ergonomics tripwire (the launch does not drop the bind), not a security control — it tells the
/// user their bind will not behave as a naive reading suggests.
pub(crate) fn structural_nesting_warning(
    dest: &Path,
    writable: bool,
    project: Option<&Path>,
) -> Option<String> {
    // Read once for every note this call may produce, so the three renderings can never disagree
    // on how a path is shown.
    let home = std::env::var_os("HOME").map(std::path::PathBuf::from);
    let shown = elided(dest, home.as_deref());
    // The project is a structural mount too — it is emitted with them, after every config bind —
    // but its path is a per-launch value rather than a constant, so it cannot live in the list
    // above. Only the shadowed direction is worth a word. A bind that *contains* the project is
    // the ordinary case (a bind of `$HOME`), and the project still lands correctly inside it.
    //
    // An exact collision warns here where it does not for the constants, and that difference is
    // the point: `[[binds]] path = "<project>", mode = "ro"` reads as making the project
    // read-only, and what actually happens is that the project's own read-write mount replaces it.
    // A bind that does the opposite of what it says is worth more than a bind that does nothing.
    if let Some(project) = project_over(dest, project) {
        let what = if dest == project {
            "is the project itself".to_string()
        } else {
            "sits inside the project".to_string()
        };
        return Some(format!(
            "bind `{shown}` {what}, which the cage mounts after it and over it — the bind has no \
             effect, whatever its mode. To narrow a path inside the project, use an `[fs] deny` \
             mask: those are applied after the project rather than before it"
        ));
    }
    structural_nesting_conflict(dest).map(|nesting| match nesting {
        Nesting::Shadowed(structural) => {
            let when = if LAUNCHER_DESTS.contains(&structural) {
                " on a launch that uses that mount"
            } else {
                ""
            };
            // A `/dev/*` path is the common case worth steering: a plain bind of a device node is
            // both shadowed here *and* (were it not) `nodev` — visible but unusable. `[devices]` is
            // the field that actually exposes a host device with device access.
            let dev_hint = if structural == "/dev" {
                " — to expose a host device with device access, use `[devices]` instead"
            } else {
                ""
            };
            format!(
                "bind `{shown}` sits at or under the sandbox's own mount `{structural}` — the cage mounts \
                 over it{when}, so the bind is shadowed and will not appear inside{dev_hint}"
            )
        }
        Nesting::Contains(inside) => {
            let around = |what: &str| {
                if writable {
                    format!(
                        " — and being read-write, the cage can write through to the host files \
                         around {what}"
                    )
                } else {
                    String::new()
                }
            };
            let on_some = inside.iter().all(|s| LAUNCHER_DESTS.contains(s));
            match inside.as_slice() {
                [structural] => format!(
                    "bind `{shown}` contains the sandbox's own mount `{structural}` — the cage \
                     mounts that path over part of it{}, so `{structural}` inside the cage is \
                     sbx's, not your bind's{}",
                    if on_some { " on a launch that uses that mount" } else { "" },
                    around("it"),
                ),
                _ => format!(
                    "bind `{shown}` contains the sandbox's own mounts {} — the cage mounts those \
                     paths over parts of it{}, so inside the cage they are sbx's, not your bind's{}",
                    named_mounts(&inside),
                    if on_some { " on a launch that uses those mounts" } else { "" },
                    around("them"),
                ),
            }
        }
    })
}

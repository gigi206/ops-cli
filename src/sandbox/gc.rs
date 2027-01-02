//! In-project store garbage collection.
//!
//! A project's own writable store (`<data>/projects/<id>/store`) grows as the agent
//! self-equips: every host-provisioned `nix:`/`flake:` build seeded here, every in-cage
//! `mise`/inline-flake install lands a closure there. Most of it stays referenced — the base
//! userland and the project's declared tools are gc-rooted at seed time (see
//! [`super::projectstore`]), mise installs root themselves — but a build superseded by a roll, and
//! a package removed outright, leave the previous closure unreferenced. This reclaims those.
//!
//! The stale roots come in two shapes, pruned before the sweep. An inline `[flakes.<name>]` flake
//! builds in-cage and registers a name-keyed `sbx-flake-<name>` root in the project store, which
//! [`prune_flake_roots`] drops once its name leaves the config (an edit self-cleans; a removal
//! cannot reach itself). A host-provisioned package (`nix:`, a remote `flake:`, the prebuilt trio)
//! carries a data-dir out-link that [`prune_project_package_roots`] drops on removal, while
//! [`prune_superseded_roots`] reconciles the per-project seed roots a roll supersedes. Then a plain
//! `nix-store --gc` against the project store sweeps: every live build carries a root whose target is
//! a `/nix/store/<hash>` path, which the relocated store resolves as one of its own, so the sweep
//! keeps the live set and collects the rest — no per-home enumeration. The default is a dry run: it
//! reports what would be freed with `--print-dead`, summed by `--query --size`, and collects only
//! when the caller asks. `--print-dead` itself still deletes an entry of the store directory nix has
//! no record of (nix 2.34), as every collection does.
//!
//! A project's store is the project's cage's to write, so `nix-store` runs on it in a cage of its
//! own ([`StoreAt::Project`]); the shared store, which no cage writes, is collected on the host.

use std::collections::{BTreeSet, HashSet};
use std::ffi::OsString;
use std::io;
use std::os::fd::{AsRawFd, OwnedFd};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use crate::sandbox::cagedir::open_beneath;
// Aliased: `crate::store` — the locks and the `Layout` — is read in this file too, and two
// modules spelled `store` a line apart read as one.
use crate::sandbox::distro::store as distro_store;

/// Where a store's `nix-store` runs.
pub(crate) enum StoreAt<'a> {
    /// On the host: the shared store, which no cage writes.
    Host {
        nix_store: &'a Path,
        store_dir: &'a Path,
    },
    /// In a cage of its own: a project's store, which the project's cage writes
    /// ([`super::projectstore::HeldStore`]).
    Project(&'a super::projectstore::HeldStore<'a>),
}

impl StoreAt<'_> {
    /// The store's directory, the `--store` nix is given.
    fn store_dir(&self) -> &Path {
        match self {
            StoreAt::Host { store_dir, .. } => store_dir,
            StoreAt::Project(held) => held.store_dir(),
        }
    }

    /// `nix-store --store <store> <args>`, daemonless (`NIX_REMOTE` empty). `roots` says the run
    /// searches the store's gc roots, which a project's cage must be given the host's answers for.
    fn command(&self, args: &[&std::ffi::OsStr], roots: bool) -> io::Result<Command> {
        match self {
            StoreAt::Host {
                nix_store,
                store_dir,
            } => {
                let mut cmd = Command::new(nix_store);
                cmd.env("NIX_REMOTE", "")
                    .arg("--store")
                    .arg(store_dir)
                    .args(args);
                Ok(cmd)
            }
            StoreAt::Project(held) => held.command(args, roots),
        }
    }
}

/// What a gc pass reclaimed (or would reclaim, in a dry run).
pub(crate) struct GcReport {
    /// Store paths the sweep collected, or would collect in a dry run.
    pub(crate) paths: usize,
    /// Bytes the collected paths occupied.
    pub(crate) bytes: u64,
}

/// Remove the in-cage `sbx-flake-<name>` gc roots whose inline flake is no longer declared.
///
/// Only an inline `[flakes.<name>]` flake builds in-cage and registers this name-keyed root,
/// overwritten each launch — so an edit (same name, new build) self-cleans, but a *removed* inline
/// flake's root lingers, pointing at a build nothing wants. This drops those roots so the following
/// sweep reclaims their builds. A remote `flake:` package is provisioned host-side and never writes
/// here — its data-dir out-link is pruned by [`prune_project_package_roots`] instead. `current` is
/// the set of currently-declared inline-flake names across the project's runtimes; any
/// `sbx-flake-<name>` root whose `<name>` is not in it is stale. Read-only unless `prune` (a dry run
/// lists what it would remove without touching anything). Returns the stale roots.
pub(crate) fn prune_flake_roots(
    store_dir: &Path,
    current: &BTreeSet<String>,
    prune: bool,
) -> Vec<PathBuf> {
    prune_gcroots(store_dir, prune, |entry| {
        entry
            .file_name()
            .to_str()
            .and_then(|n| n.strip_prefix("sbx-flake-"))
            .is_some_and(|name| !current.contains(name))
    })
}

/// Remove, or in a dry run list, the entries of a project store's `gcroots` directory that `stale`
/// picks, returning the paths a user finds them at.
///
/// That directory is in the tree the project's cage writes, so it is opened by [`open_beneath`]
/// from the store directory, following nothing, and listed and pruned through that descriptor: a
/// link the cage puts on the way, before or during the pass, never has a directory of the host
/// listed or its links removed. A directory that cannot be opened that way, absent or reached
/// through a link, yields nothing, which leaves every root in place; the collection that follows
/// refuses a store whose roots are reached through a link on its own
/// ([`super::projectstore::HeldStore`]).
fn prune_gcroots(
    store_dir: &Path,
    prune: bool,
    stale: impl Fn(&std::fs::DirEntry) -> bool,
) -> Vec<PathBuf> {
    let Ok(held) = open_beneath(store_dir, Path::new("nix/var/nix/gcroots")) else {
        return Vec::new();
    };
    let Ok(entries) = std::fs::read_dir(format!("/proc/self/fd/{}", held.as_raw_fd())) else {
        return Vec::new();
    };
    let shown = super::projectstore::gcroots_dir(store_dir);
    let mut pruned = Vec::new();
    for entry in entries.flatten() {
        if !stale(&entry) {
            continue;
        }
        let name = entry.file_name();
        if prune
            && !super::cagedir::entry(&held, &name).is_ok_and(|at| std::fs::remove_file(at).is_ok())
        {
            continue;
        }
        pruned.push(shown.join(name));
    }
    pruned
}

/// The out-link names each launch of a project declares
/// ([`super::packages::project_gcroot_names`]): the one with no app, and each app's, keyed by its
/// name. What [`prune_project_package_roots`] reconciles each launch's directory against
/// ([`super::packages::launch_roots_dir`]).
#[derive(Debug, Default)]
pub(crate) struct DeclaredRoots {
    /// The out-link names of the launch with no app.
    pub(crate) project: BTreeSet<String>,
    /// The out-link names of each app the project can launch, by the app's name.
    pub(crate) apps: std::collections::BTreeMap<String, BTreeSet<String>>,
}

/// Remove — or, in a dry run, list — the **data-dir** out-links of host-provisioned packages that
/// are no longer declared, in each launch's directory of the project `id`
/// ([`super::packages::launch_roots_dir`]). `packages::provision` (and the
/// `deb:`/`appimage:`/`tarball:` build paths) write one out-link per declared package there — bare
/// `<name>` for `nix:`, `deb-`/`appimage-`/`tarball-<name>` for a prebuilt — and never remove one
/// for a package the config drops, so a *removed* package leaks: [`project_keep_roots`] then still
/// reads its (possibly dangling) out-link into the keep-set, and [`prune_superseded_roots`] keeps
/// the per-project store copy it holds forever. This is the analogue of [`prune_flake_roots`] for
/// those directories. `declared` holds the out-link names each launch declares; an out-link
/// matching none of its own launch's is stale, and dropping it lets the same gc pass reclaim its
/// per-project copy. Each launch is judged by its own names: an app's out-link of a name the
/// project's launch also declares may root another build, and the directory of an app the project
/// no longer has is emptied, then removed.
///
/// **Multi-output.** `nix build --out-link <name>` links *every* output of a derivation, so one
/// `nix:` package roots `<name>` **and** siblings like `<name>-man`/`<name>-dev`. A sibling shares
/// the `<name>-` prefix, so it is kept whenever its base package is declared — otherwise a live
/// package's man/dev output would be deleted on every gc. A pruned root's sibling `.expr` stamp is
/// removed with it: a plain file the provisioners write beside a prebuilt root
/// ([`provision_expr`](crate::store::provision_expr)) and beside a `nix:` or `flake:` one built
/// from a pinned revision. Only a plain file is taken for it: a link of that name is the out-link
/// of another package, one named `<name>.expr`. The stamp of a *kept* root is never touched, and
/// nothing is removed unless `prune`.
pub(crate) fn prune_project_package_roots(
    data_gcroots: &Path,
    id: &str,
    declared: &DeclaredRoots,
    prune: bool,
) -> Vec<PathBuf> {
    let project = super::packages::project_roots_dir(data_gcroots, id);
    let mut removed = prune_launch_roots(&project, &declared.project, prune);
    // A link at that name is an old package's out-link, which the walk above judged.
    let apps = project.join(super::packages::APP_ROOTS);
    if !std::fs::symlink_metadata(&apps).is_ok_and(|meta| meta.is_dir()) {
        return removed;
    }
    let Ok(entries) = std::fs::read_dir(&apps) else {
        return removed;
    };
    let none = BTreeSet::new();
    for entry in entries.flatten() {
        if !entry.file_type().is_ok_and(|t| t.is_dir()) {
            continue;
        }
        let current = entry
            .file_name()
            .to_str()
            .and_then(|app| declared.apps.get(app))
            .unwrap_or(&none);
        removed.extend(prune_launch_roots(&entry.path(), current, prune));
        if prune {
            // Only a directory left empty goes; one that keeps a root fails, and stays.
            let _ = std::fs::remove_dir(entry.path());
        }
    }
    removed
}

/// [`prune_project_package_roots`] for one directory `dir` of out-links, against the names
/// `current` that what they were built for declares: a launch, or a plugin for its programs.
pub(crate) fn prune_launch_roots(
    dir: &Path,
    current: &BTreeSet<String>,
    prune: bool,
) -> Vec<PathBuf> {
    let entries = match std::fs::read_dir(dir) {
        Ok(e) => e,
        Err(_) => return Vec::new(),
    };
    let mut removed = Vec::new();
    for entry in entries.flatten() {
        // Only the out-link symlinks are package roots; the `.expr` stamp beside a prebuilt root is a
        // plain file, handled with its root below and otherwise left to a kept root.
        if !entry.file_type().is_ok_and(|t| t.is_symlink()) {
            continue;
        }
        let file_name = entry.file_name();
        let Some(name) = file_name.to_str() else {
            continue;
        };
        // Keep the out-link of a currently-declared package, and any multi-output sibling `<name>-…`.
        if current.iter().any(|n| {
            name == n
                || name
                    .strip_prefix(n.as_str())
                    .is_some_and(|r| r.starts_with('-'))
        }) {
            continue;
        }
        let path = entry.path();
        if prune {
            if std::fs::remove_file(&path).is_ok() {
                // Drop the sibling `.expr` stamp of a pruned root so a re-add rebuilds clean rather
                // than short-circuiting on a stamp whose out-link is gone. A link of that name is
                // another package's out-link, which this walk judges on its own turn.
                let mut stamp = path.clone().into_os_string();
                stamp.push(".expr");
                let stamp = PathBuf::from(stamp);
                if stamp
                    .symlink_metadata()
                    .is_ok_and(|meta| meta.file_type().is_file())
                {
                    let _ = std::fs::remove_file(stamp);
                }
                removed.push(path);
            }
        } else {
            removed.push(path);
        }
    }
    removed
}

/// The store-path basenames every *current* out-link of a project still points at — the keep-set a
/// per-project store gc reconciles its accumulated seed roots against. `data_gcroots` is
/// `<data>/gcroots`; every root family that can seed a per-project store is covered so the
/// keep-set is complete by construction: the project's own `projects/<id>/*` (the packages its
/// launch with no app provisioned), each app's `projects/<id>/apps/<app>/*` (the packages an `sbx
/// app` run from here provisioned), **and** the `nix:` tools one level down in
/// `projects/<id>/nix-tools/*`, the base userland and the gui/gpu/audio holes for
/// the project's channel revision `base_rev` (`{base,gui,gpu,audio}/<base_rev>/*`), and the in-cage
/// mise engine for each live engine revision (`mise/<mise_rev>/*` — mise is rooted on its *own*
/// revision, not the base one, so omitting it would drop the current mise). Each out-link points
/// at a `…/nix/store/<hash-name>` build; its basename is the key, matching a seed root's own file
/// name. An absent out-link contributes nothing. One whose target is missing still contributes the
/// name it records: the target is a store path of the store sbx built it in, which is not the host's
/// `/nix/store`, and a build the shared store no longer holds may be the project's only copy.
///
/// The `nix-tools` sub-directory is named rather than reached by descending:
/// [`nixhub::provision`](crate::sandbox::nixhub::provision) roots a `nix:` mise tool under
/// `projects/<id>/nix-tools/<pkg>`, kept apart from the native `[packages]` roots so the two tool
/// sources cannot collide on a shared name. This reads one directory per family, so a family one
/// level down has to be listed: without it every `nix:` tool would fall out of the keep-set, and
/// `sbx gc --prune` would drop its seed root and collect the tools the project declares.
///
/// The *reconciliation* of that directory is not here either, and looking for it here is how it
/// comes to read as absent: `prune_tool_roots`, in [`crate::sandbox::nixhub`], drops an out-link no
/// declared `nix:` tool answers to, on the launch path, ahead of the empty-declaration return that
/// would otherwise skip the one case that matters — the last tool being removed. So a stale root
/// lives until that project's next launch rather than until the next `sbx gc`, and this function's
/// only job is to keep the live ones.
///
/// The base families are keyed on **every live revision**, not on the caller's own. An installed
/// app carries its own `<data>/apps/<name>/nixpkgs.lock` and has its userland rooted under *that*
/// revision, so keying on one project's `base_rev` alone would have an app on another channel lose
/// its base to the sweep — and with it the store paths that app's home still points at, which is
/// the failure a per-app lock exists to make less frequent rather than to
/// cause. [`crate::store::live_base_revisions`] reads the whole set, and the callers pass it
/// because they hold the [`crate::store::Layout`] it derives from and this does not.
///
/// A family directory that does not exist roots nothing. One that cannot be read is an error, which
/// names it: the set would lack the builds it roots, and [`prune_superseded_roots`] would drop
/// their seed roots for the collection to take.
pub(crate) fn project_keep_roots(
    data_gcroots: &Path,
    id: &str,
    base_revs: &BTreeSet<String>,
    mise_revs: &BTreeSet<String>,
) -> io::Result<BTreeSet<OsString>> {
    let mut keep = BTreeSet::new();
    let mut add_targets = |dir: PathBuf| -> io::Result<()> {
        let entries = match std::fs::read_dir(&dir) {
            Ok(entries) => entries,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(e) => {
                return Err(io::Error::new(
                    e.kind(),
                    format!("cannot read {}: {e}", crate::diag::visible_path(&dir)),
                ));
            }
        };
        // Every entry is read too: a directory that lists and does not let its entries be read
        // gives the same short set as one that does not list.
        let named = |path: &Path, e: io::Error| {
            io::Error::new(
                e.kind(),
                format!("cannot read {}: {e}", crate::diag::visible_path(path)),
            )
        };
        for entry in entries {
            let entry = entry.map_err(|e| named(&dir, e))?;
            match std::fs::read_link(entry.path()) {
                Ok(target) => {
                    if let Some(base) = target.file_name() {
                        keep.insert(base.to_os_string());
                    }
                }
                // Not a link (a prebuilt root's `.expr` stamp), or gone since the listing.
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::InvalidInput | io::ErrorKind::NotFound
                    ) => {}
                Err(e) => return Err(named(&entry.path(), e)),
            }
        }
        Ok(())
    };
    let project = super::packages::project_roots_dir(data_gcroots, id);
    add_targets(project.clone())?;
    add_targets(project.join(super::nixhub::TOOL_ROOTS))?;
    // Each app's launch roots its builds one level further down, under a name another launch may
    // give another build ([`super::packages::launch_roots_dir`]). Every app's directory is read,
    // whether the app is still declared or not: until the prune drops its roots, they hold.
    let apps = project.join(super::packages::APP_ROOTS);
    let named = |path: &Path, e: io::Error| {
        io::Error::new(
            e.kind(),
            format!("cannot read {}: {e}", crate::diag::visible_path(path)),
        )
    };
    match std::fs::symlink_metadata(&apps) {
        // A link there is an old package's out-link, read above as a root like any other.
        Ok(meta) if meta.is_dir() => {
            for entry in std::fs::read_dir(&apps).map_err(|e| named(&apps, e))? {
                let entry = entry.map_err(|e| named(&apps, e))?;
                if entry
                    .file_type()
                    .map_err(|e| named(&entry.path(), e))?
                    .is_dir()
                {
                    add_targets(entry.path())?;
                }
            }
        }
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(named(&apps, e)),
    }
    for family in ["base", "gui", "gpu", "audio"] {
        for rev in base_revs {
            add_targets(data_gcroots.join(family).join(rev))?;
        }
    }
    for rev in mise_revs {
        add_targets(data_gcroots.join("mise").join(rev))?;
    }
    Ok(keep)
}

/// Prune — or, in a dry run, list — the per-project store's accumulated **seed** gc roots for
/// superseded builds, returning the roots dropped. `gcroot_roots` is
/// add-only: every seeded or provisioned path gets a permanent `gcroots/<hash-name>` root and a
/// newer build's root never displaces the older one, so each version a project ever provisioned
/// stays rooted and a plain `nix-store --gc` reports zero dead however many are superseded (its mark
/// phase honours every root). This reconciles those direct roots against `keep` — the store-path
/// basenames a current out-link still references (see [`project_keep_roots`]). A root whose file name
/// (which *is* the store-path basename it roots) is not in `keep` roots a build nothing current points
/// at; dropping it lets the following [`collect`] reclaim that build. nix recomputes reachability
/// during the sweep, so a shared dependency still reachable from a kept build survives even though its
/// own direct root was dropped. nix's own `auto/` indirect-root directory and the `sbx-flake-*` roots
/// [`prune_flake_roots`] owns are never touched. Destructive only when `prune`.
///
/// Deriving the keep-set at gc time — from the *union* of every out-link family a project ever
/// accumulated — is deliberate: a single launch's seed sees only its own subset (a base-only `sbx run`
/// would omit every app build), so this must never move to seed time.
pub(crate) fn prune_superseded_roots(
    store_dir: &Path,
    keep: &BTreeSet<OsString>,
    prune: bool,
) -> Vec<PathBuf> {
    prune_gcroots(store_dir, prune, |entry| {
        let name = entry.file_name();
        // nix's own indirect-root directory, and the flake roots `prune_flake_roots` owns, are
        // off-limits — this pass reconciles only the seed roots.
        if name == "auto" || name.to_str().is_some_and(|n| n.starts_with("sbx-flake-")) {
            return false;
        }
        // A seed root's file name is the store-path basename it roots; keep it while a current
        // out-link still points at that build. A seed root is a symlink; never remove a stray
        // directory or regular file that landed here.
        !keep.contains(&name) && entry.file_type().is_ok_and(|t| t.is_symlink())
    })
}

/// Drop, or in a dry run list, the project's seed roots no current out-link references: the
/// keep-set [`project_keep_roots`] reads, reconciled by [`prune_superseded_roots`]. A keep-set that
/// cannot be read is an error and prunes nothing, since every root it would lack would be dropped.
pub(crate) fn prune_superseded_project_roots(
    data_gcroots: &Path,
    id: &str,
    base_revs: &BTreeSet<String>,
    mise_revs: &BTreeSet<String>,
    store_dir: &Path,
    prune: bool,
) -> io::Result<Vec<PathBuf>> {
    let keep = project_keep_roots(data_gcroots, id, base_revs, mise_revs)?;
    Ok(prune_superseded_roots(store_dir, &keep, prune))
}

/// What deduplicating a store reclaimed.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(crate) struct OptimiseReport {
    pub(crate) bytes_freed: u64,
    pub(crate) inodes_freed: u64,
}

/// Deduplicate `store_dir`'s store: replace files with identical content by hardlinks to a single
/// copy, via `nix-store --optimise`.
///
/// This is where a per-project store's cost mostly comes from. A project's store is *seeded* from
/// the shared store by copy (or reflink, where the filesystem supports it) — never by hardlink,
/// since a same-uid write in the cage would then reach through the link and corrupt the shared
/// copy — so every seeded file arrives as a fresh inode, and identical content within the store is
/// held several times over. The shared store deduplicates as it is built; a seeded store does not.
///
/// Deduplicating **within one store** is sound where hardlinking *across* stores is not: nix keeps
/// its `.links` pool under the store root it was given, so this can only ever link a store's files
/// to each other. A cage that writes to one of them is writing into its own store, which it is
/// already free to do; no other project and not the shared store can be reached. Files that are
/// writable are left alone by nix as "suspicious", so anything deliberately mutable stays separate.
///
/// The gain is measured by walking the tree before and after rather than parsing nix's summary, so
/// the inode count — the figure that matters on a filesystem whose inode table cannot grow — is
/// reported alongside the bytes.
pub(crate) fn optimise(store: &StoreAt<'_>) -> io::Result<OptimiseReport> {
    let store_dir = store.store_dir();
    let before = tree_usage(store_dir);
    let out = store.command(&["--optimise".as_ref()], false)?.output()?;
    if !out.status.success() {
        return Err(io::Error::other(format!(
            "nix-store --optimise failed: {}",
            super::resolver::one_line(&out.stderr)
        )));
    }
    let after = tree_usage(store_dir);
    Ok(OptimiseReport {
        // Saturating: a concurrent write could grow the tree mid-pass, and a negative "gain" would
        // be a lie either way — report nothing reclaimed rather than wrap.
        bytes_freed: before.bytes.saturating_sub(after.bytes),
        inodes_freed: before.inodes.saturating_sub(after.inodes),
    })
}

/// Garbage-collect `store_dir`'s store: compute the dead paths and their size, and delete them
/// when `prune`. The dead set is found with `--gc --print-dead` (the mark phase without the
/// sweep), so a dry run measures exactly what a prune would remove. Daemonless (`NIX_REMOTE`
/// empty), like every other store operation. A dry run is not without effect: nix unlinks the
/// `gcroots/auto` links whose target is gone, on either pass.
pub(crate) fn collect(store: &StoreAt<'_>, prune: bool) -> io::Result<GcReport> {
    let dead = print_dead(store)?;
    let bytes = total_size(store, &dead)?;
    if prune && !dead.is_empty() {
        sweep(store)?;
    }
    Ok(GcReport {
        paths: dead.len(),
        bytes,
    })
}

/// [`collect`] on the shared store, whose builds are rooted by the out-links under `data_gcroots`,
/// `<data>/gcroots`: each is registered first ([`register_out_links`]). An out-link that cannot be
/// read is an error, and nothing is collected, since the build it roots would be.
pub(crate) fn collect_shared(
    store: &StoreAt<'_>,
    data_gcroots: &Path,
    prune: bool,
) -> io::Result<GcReport> {
    register_out_links(store.store_dir(), data_gcroots)?;
    collect(store, prune)
}

/// Registers in the store at `store_dir` each out-link under `data_gcroots` it has no registration
/// for.
///
/// nix roots an out-link by a link in its `gcroots/auto` that holds the out-link's absolute path,
/// and removes that link once the path is gone. A data directory that moved, copied into a volume by
/// `sbx storage migrate` or on a volume mounted under another name, holds every out-link and no
/// registration that leads to one. A launch does not make them again, since it finds its builds by
/// the out-links and runs no nix, so a collection would take everything the store holds.
///
/// The names nix gives its own registrations are a hash of the path, and any name does: these are
/// told apart from them, and one path always gets the same.
fn register_out_links(store_dir: &Path, data_gcroots: &Path) -> io::Result<()> {
    use sha2::Digest as _;
    use std::os::unix::ffi::OsStrExt as _;
    let named = |path: &Path, e: io::Error| {
        let path = crate::diag::visible_path(path);
        io::Error::new(e.kind(), format!("cannot read {path}: {e}"))
    };
    let listed = |dir: &Path| match std::fs::read_dir(dir) {
        Ok(entries) => entries
            .collect::<io::Result<Vec<_>>>()
            .map_err(|e| named(dir, e)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(e) => Err(named(dir, e)),
    };
    let auto = store_dir.join("nix/var/nix/gcroots/auto");
    let registered: BTreeSet<PathBuf> = listed(&auto)?
        .iter()
        .filter_map(|entry| std::fs::read_link(entry.path()).ok())
        .collect();
    let mut dirs = vec![data_gcroots.to_path_buf()];
    while let Some(dir) = dirs.pop() {
        for entry in listed(&dir)? {
            let path = entry.path();
            let kind = entry.file_type().map_err(|e| named(&path, e))?;
            if kind.is_dir() {
                dirs.push(path);
                continue;
            }
            if !kind.is_symlink() || registered.contains(&path) {
                continue;
            }
            let target = std::fs::read_link(&path).map_err(|e| named(&path, e))?;
            if !target.starts_with("/nix/store") {
                continue;
            }
            let digest = sha2::Sha256::digest(path.as_os_str().as_bytes());
            let name = format!("sbx-{}", crate::plugins::catalogue::to_hex(&digest));
            std::fs::create_dir_all(&auto)?;
            std::os::unix::fs::symlink(&path, auto.join(name))?;
        }
    }
    Ok(())
}

/// The store paths `nix-store --gc` would collect, without collecting them: nix still deletes an
/// entry of the store directory it has no record of, as on any collection. Only lines that are
/// store paths are kept; nix prints its progress ("finding roots…") on stderr.
fn print_dead(store: &StoreAt<'_>) -> io::Result<Vec<String>> {
    let out = store
        .command(&["--gc".as_ref(), "--print-dead".as_ref()], true)?
        .output()?;
    if !out.status.success() {
        return Err(io::Error::other(format!(
            "nix-store --gc --print-dead failed: {}",
            super::resolver::one_line(&out.stderr)
        )));
    }
    Ok(String::from_utf8_lossy(&out.stdout)
        .lines()
        .map(str::trim)
        .filter(|l| l.starts_with("/nix/store/"))
        .map(str::to_owned)
        .collect())
}

/// The summed size (bytes) of `paths` in `store_dir`'s store. Empty input is zero without
/// invoking nix.
///
/// `--query --size` prints one size per path in argv order and aborts at the *first* path it
/// rejects as invalid — an interrupted build leaves residue in the store dir (a `<store-path>.lock`
/// build lock, a `.chroot` build root) that `--gc --print-dead` reports yet which is not a
/// registered store object, so it trips this. One such entry must not derail the whole collection:
/// when nix names the path it stopped on, the sizes printed before it are summed, that path is
/// skipped, and sizing resumes after it. A rejected path costs only its share of the figure, which
/// is a report: `sweep` still deletes it with the rest.
///
/// Any other failure is an error, with nix's own words: a store nix cannot open, or a database it
/// cannot read, fails every batch alike, and skipping a path at a time would run one `nix-store`
/// per remaining path to report a figure none of them measured. [`collect`] returns it before
/// `sweep`, as it does a failed [`print_dead`]: a store nix cannot read is neither previewed nor
/// collected.
fn total_size(store: &StoreAt<'_>, paths: &[String]) -> io::Result<u64> {
    // Query in bounded windows: passing every dead path as one argv overflows the kernel's argv
    // limit (E2BIG) on a large store, which would abort the whole GC (including `--prune`). Store
    // paths are ~100 bytes each, so a few thousand per call stays well under any ARG_MAX.
    const BATCH: usize = 2048;
    let mut total = 0u64;
    let mut i = 0;
    while i < paths.len() {
        let end = (i + BATCH).min(paths.len());
        let mut args: Vec<&std::ffi::OsStr> = vec!["--query".as_ref(), "--size".as_ref()];
        args.extend(paths[i..end].iter().map(std::ffi::OsStr::new));
        let out = store.command(&args, false)?.output()?;
        let (bytes, consumed) = parse_size_batch(&String::from_utf8_lossy(&out.stdout));
        total = total.saturating_add(bytes);
        if out.status.success() {
            i = end;
            continue;
        }
        // nix sized the `consumed` leading paths, then stopped. When it names the next one, that
        // path is not a store object: skip it (its size is unknowable and it is residue) and
        // resume; the step is always at least one, so the loop terminates.
        let stderr = String::from_utf8_lossy(&out.stderr);
        let next = i + consumed;
        if next < end && stderr.contains(paths[next].as_str()) {
            i = next + 1;
        } else {
            return Err(io::Error::other(format!(
                "nix-store --query --size failed: {}",
                crate::diag::one_line(&stderr)
            )));
        }
    }
    Ok(total)
}

/// Fold one `--query --size` batch: sum the byte sizes it printed and count how many paths nix
/// processed. `--query --size` prints one integer per path in argv order and stops at the first
/// invalid path, so the line count is exactly the number of leading paths consumed — which locates
/// the rejected path (the next one) when the batch failed. A non-integer line still counts as a
/// consumed path but contributes no bytes, so a stray line never skews the resume offset.
///
/// The sum saturates, as does [`total_size`]'s. The sizes are read from the store's database, and a
/// project's is written by its cage: a size registered as `-1` is printed as `u64::MAX`, and two of
/// them would otherwise overflow, which `overflow-checks` turns into a panic of `sbx gc`, a dry run
/// included.
fn parse_size_batch(stdout: &str) -> (u64, usize) {
    let mut bytes = 0u64;
    let mut consumed = 0usize;
    for line in stdout.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        consumed += 1;
        if let Ok(size) = trimmed.parse::<u64>() {
            bytes = bytes.saturating_add(size);
        }
    }
    (bytes, consumed)
}

/// Delete every dead path in `store_dir`'s store.
fn sweep(store: &StoreAt<'_>) -> io::Result<()> {
    let status = store
        .command(&["--gc".as_ref()], true)?
        .stdout(std::process::Stdio::null())
        .status()?;
    if !status.success() {
        return Err(io::Error::other("nix-store --gc failed"));
    }
    Ok(())
}

/// Render a size whose walk left `unreadable` entries out ([`TreeUsage::unreadable`]): as
/// [`human_bytes`] does, and as a minimum when there is one, since the bytes of what could not be
/// read are missing from it.
pub(crate) fn human_bytes_read(bytes: u64, unreadable: u64) -> String {
    let size = human_bytes(bytes);
    match unreadable {
        0 => size,
        _ => format!("at least {size}"),
    }
}

/// Why a printed total is not what a removal returns, in the words the verbs share. Written once so
/// four surfaces cannot drift into describing the same gap differently; a verb prefixes it with
/// whatever is specific to what it just counted.
pub(crate) const SIZE_CAVEAT: &str = "a compressed volume, or blocks shared with another tree, \
                                      returns less to the disk: `sbx store --shared` reads what \
                                      each tree holds alone, `sbx storage status` what the volume \
                                      holds.";

/// Render `bytes` as a short human figure (e.g. `412.0 MiB`), for the gc report.
///
/// What every caller here is rendering is a **size of data**, counted from `st_blocks` by
/// [`tree_usage`]: it is not the space a removal returns. A compressing filesystem stored those
/// bytes smaller, and a block shared with another tree survives until its last reference goes, so
/// the disk gets back less than the figure on both counts. A verb that prints a total built from
/// this must say so and point at `sbx storage status`, which asks the filesystem instead of
/// counting blocks; [`SIZE_CAVEAT`] is the sentence to print.
pub(crate) fn human_bytes(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut size = bytes as f64;
    let mut unit = 0;
    while size >= 1024.0 && unit < UNITS.len() - 1 {
        size /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{bytes} B")
    } else {
        format!("{size:.1} {}", UNITS[unit])
    }
}

/// The outcome of a cross-project reap over the runtime trees under `<data>/projects/`.
pub(crate) struct ReapReport {
    /// Trees whose project directory is gone (its parent still present, no live session holds it):
    /// reclaimed when pruning, otherwise listed.
    pub(crate) dead: Vec<DeadTree>,
    /// Trees with no marker — their project path predates marker-recording and is unknown, so
    /// deadness cannot be verified: listed for a manual decision, reclaimed only when the caller
    /// opts in with `--markerless` (the entries actually removed land in `reaped_unidentified`).
    pub(crate) unidentified: Vec<UnidentifiedTree>,
    /// Markerless trees reclaimed under the `--markerless` opt-in. Empty unless the caller passed
    /// `prune_unidentified`; the trees in this list have already been removed.
    pub(crate) reaped_unidentified: Vec<UnidentifiedTree>,
    /// Trees a prune was asked to reclaim and could not (the tree directory, and the reason),
    /// reported rather than swallowed — the same shape [`AppPurgeReport`] uses, for the same
    /// reason. A recursive removal fails on a tree holding a mount point, or a subdirectory another
    /// uid owns, and it can fail *part-way*: what is left behind is then neither the whole tree nor
    /// nothing. Announcing those bytes as freed states a figure the disk does not agree with, and
    /// hides the one tree that keeps failing, since it is named as reclaimed on every run. Always
    /// empty in a dry run, where nothing was attempted.
    pub(crate) failed: Vec<(PathBuf, io::Error)>,
    /// Trees nothing read says the project of is gone or not (the tree directory, and the reason):
    /// no sweep removes one, neither as dead nor under the `--markerless` opt-in, which covers trees
    /// that predate the marker rather than ones whose marker failed to read.
    pub(crate) unreadable: Vec<(PathBuf, Unjudged)>,
    /// The store lock files of the trees a prune came to remove and found in use: another holder
    /// had the lock, a launch setting the project up or a cage shown the file. Kept, and named for
    /// what holds them. Always empty in a dry run, which takes no lock.
    pub(crate) busy: Vec<PathBuf>,
    /// The store lock files a prune could not take, and the reason: their trees were left as they
    /// were. Always empty in a dry run.
    pub(crate) unlocked: Vec<(PathBuf, io::Error)>,
    /// The tree a prune had locked when the session registry could not be read, and the reason. The
    /// prune stopped there: that tree and the ones it had not come to yet were left as they were.
    pub(crate) stopped: Option<(PathBuf, io::Error)>,
}

/// Why whether a tree's project is gone could not be told.
#[derive(Debug)]
pub(crate) enum Unjudged {
    /// The tree's marker is there and cannot be read, or names no usable path, so which project it
    /// belongs to is unknown.
    Marker(io::Error),
    /// The marker names this project, and it cannot be looked at ([`project_is_gone`]).
    Project(PathBuf, io::Error),
}

/// What a prune does with the trees that carry no marker ([`reap_dead_projects`]).
#[derive(Clone, Copy)]
pub(crate) enum Markerless<'a> {
    /// Leaves them, and names them.
    Keep,
    /// Removes them, but for the tree of the id given: the one of the directory the caller stands
    /// in, which it knows to be in use where the tree itself cannot say.
    Reap { except: Option<&'a str> },
}

/// What a prune holds while it removes a tree ([`reap_dead_projects`]): the tree's store lock, and
/// the ids of the sessions live once it was taken.
pub(crate) type TreeHold =
    super::projectstore::Attempt<(super::projectstore::ProjectStoreLock, BTreeSet<String>)>;

/// Why a prune could not hold a tree it came to remove ([`reap_dead_projects`]).
pub(crate) enum HoldError {
    /// The tree's store lock could not be taken: the lock file, and the reason.
    Lock(PathBuf, io::Error),
    /// The session registry could not be read once the lock was held.
    Registry(io::Error),
}

/// What a sweep makes of a tree from its marker.
enum SweepClass {
    /// Identified, and its project is gone, with its parent still present.
    Dead(PathBuf),
    /// No marker: its project is unknown.
    Markerless,
    /// Identified and still live, or only its mount is absent.
    Kept,
}

impl SweepClass {
    fn of(dir: &Path) -> Result<Self, Unjudged> {
        let Some(path) = read_marker(dir).map_err(Unjudged::Marker)? else {
            return Ok(Self::Markerless);
        };
        match project_is_gone(&path) {
            Ok(true) => Ok(Self::Dead(path)),
            Ok(false) => Ok(Self::Kept),
            Err(e) => Err(Unjudged::Project(path, e)),
        }
    }
}

/// A reclaimable dead project tree: the recorded project path that is gone, and the tree's size.
pub(crate) struct DeadTree {
    pub(crate) path: PathBuf,
    pub(crate) bytes: u64,
}

/// A tree whose project path is unknown (no marker): its on-disk location and size.
pub(crate) struct UnidentifiedTree {
    pub(crate) dir: PathBuf,
    pub(crate) bytes: u64,
}

/// Reclaim — or, in a dry run, report — the runtime trees under `projects_dir` whose project is
/// gone. A tree is reclaimed only when every safety condition holds: it carries a `project` marker
/// (so its project path is known), that path no longer exists, **its parent directory still does**
/// (a cheap guard against reaping when a whole enclosing structure is gone — see [`project_is_gone`]
/// for what that does and does not catch, notably that it is not a reliable unmount check), and no
/// live session holds it (`live_ids`, the ids of running sessions).
///
/// A tree with no usable marker is **never** reclaimed on deadness, because its path is unknown and
/// deadness cannot be verified. It is reclaimed only under the explicit [`Markerless::Reap`] opt-in
/// — a fail-closed escape hatch (`sbx projects rm --markerless --yes`) that reaps markerless trees
/// *without* a deadness proof, after the live-session guard has already excluded any tree a running
/// session holds. The caller owns that risk: a markerless tree belonging to a project still in use
/// (a pre-marker launch, or a marker write that failed) would be lost, so the flag is never the
/// default.
///
/// The two switches are **independent**: `prune` reaps the dead (marker-identified, gone) trees and
/// `unidentified_trees` says whether the markerless ones go, so a caller can sweep either category alone or
/// both. With neither set the call is a pure dry run — it computes the same sets and changes nothing.
///
/// What a prune reports is what it removed: a tree whose removal fails lands in
/// [`ReapReport::failed`] with its error, never in `dead`/`reaped_unidentified`.
///
/// Each tree is sized by `measure` before it is removed, so what is reported is the caller's figure
/// for what a removal gives back ([`Reclaim::bytes`]).
///
/// A prune removes a tree only under its store lock, which `hold` takes without waiting and hands
/// back with the session ids live from then on. A launch takes that lock before it writes the
/// tree's marker and keeps it until its session is recorded, so a tree whose lock is held is in use
/// and stays ([`ReapReport::busy`]), and one whose lock is taken is judged again from the sessions
/// and the marker read under it: a launch can have recorded its session, or written its marker,
/// since the first look. The store lock is the last entry removed, for a launch that opens it
/// meanwhile to wait. A dry run takes no lock, since taking one creates its file. A lock that
/// cannot be taken leaves its tree as it was ([`ReapReport::unlocked`]); a registry that cannot be
/// read under one stops the prune, since no tree after it could be judged either
/// ([`ReapReport::stopped`]).
///
/// A `projects_dir` that does not exist yet holds no tree, and the report is empty. One that cannot
/// be read is an error: an empty report would say there is nothing to reclaim.
pub(crate) fn reap_dead_projects(
    projects_dir: &Path,
    live_ids: &BTreeSet<String>,
    prune: bool,
    unidentified_trees: Markerless<'_>,
    measure: &dyn Fn(&Path) -> u64,
    hold: &dyn Fn(&Path) -> Result<TreeHold, HoldError>,
) -> io::Result<ReapReport> {
    let mut dead = Vec::new();
    let mut busy = Vec::new();
    let mut unlocked = Vec::new();
    let mut stopped = None;
    let mut unidentified = Vec::new();
    let mut reaped_unidentified = Vec::new();
    let mut failed = Vec::new();
    let mut unreadable = Vec::new();
    let entries = match std::fs::read_dir(projects_dir) {
        Ok(e) => e,
        // No projects tree yet — nothing to reap.
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            return Ok(ReapReport {
                dead,
                unidentified,
                reaped_unidentified,
                failed,
                unreadable,
                busy,
                unlocked,
                stopped,
            });
        }
        Err(e) => return Err(e),
    };
    for entry in entries.flatten() {
        let dir = entry.path();
        if !entry.file_type().map(|t| t.is_dir()).unwrap_or(false) {
            continue;
        }
        // A live session still using this tree: never touch it, whatever its marker says — this
        // guard also protects the `--markerless` path below, which reaps without a deadness proof.
        let id = dir.file_name().and_then(|n| n.to_str()).map(str::to_owned);
        let live = |ids: &BTreeSet<String>| id.as_ref().is_some_and(|id| ids.contains(id));
        if live(live_ids) {
            continue;
        }
        let class = match SweepClass::of(&dir) {
            Ok(class) => class,
            Err(why) => {
                unreadable.push((dir, why));
                continue;
            }
        };
        // A dead tree is reclaimable, and a markerless one is reported for a manual decision, or
        // reclaimed too under the `--markerless` opt-in (`unidentified_trees`, independent of the
        // dead reap), with no deadness proof: the caller accepts that risk.
        let remove = match class {
            SweepClass::Dead(_) => prune,
            SweepClass::Markerless => match unidentified_trees {
                Markerless::Keep => false,
                Markerless::Reap { except } => except.is_none() || except != id.as_deref(),
            },
            SweepClass::Kept => continue,
        };
        if !remove {
            let bytes = measure(&dir);
            if let SweepClass::Dead(path) = class {
                dead.push(DeadTree { path, bytes });
            } else {
                unidentified.push(UnidentifiedTree { bytes, dir });
            }
            continue;
        }
        let (_lock, now_live) = match hold(&dir) {
            Ok(super::projectstore::Attempt::Held(held)) => held,
            Ok(super::projectstore::Attempt::Busy) => {
                busy.push(dir.join(super::projectstore::STORE_LOCK));
                continue;
            }
            Ok(super::projectstore::Attempt::Gone) => continue,
            Err(HoldError::Lock(lock, e)) => {
                unlocked.push((lock, e));
                continue;
            }
            Err(HoldError::Registry(e)) => {
                stopped = Some((dir, e));
                break;
            }
        };
        if live(&now_live) {
            continue;
        }
        let class = match SweepClass::of(&dir) {
            Ok(now @ SweepClass::Dead(_)) if matches!(class, SweepClass::Dead(_)) => now,
            Ok(now @ SweepClass::Markerless) if matches!(class, SweepClass::Markerless) => now,
            Ok(_) => continue,
            Err(why) => {
                unreadable.push((dir, why));
                continue;
            }
        };
        let bytes = measure(&dir);
        // Reclaimed is what the removal did, not what it was asked to do: the failure carries the
        // tree and its reason into `failed`, for the reason that field gives.
        if let Err(e) = remove_project_tree(&dir) {
            failed.push((dir, e));
            continue;
        }
        if let SweepClass::Dead(path) = class {
            dead.push(DeadTree { path, bytes });
        } else {
            reaped_unidentified.push(UnidentifiedTree { bytes, dir });
        }
    }
    Ok(ReapReport {
        dead,
        unidentified,
        reaped_unidentified,
        failed,
        unreadable,
        busy,
        unlocked,
        stopped,
    })
}

/// The canonical project path recorded in `<dir>/project`. `None` when there is no marker: the
/// tree predates marker recording, and is treated as unidentified, never reaped on a path that
/// cannot be trusted.
///
/// A marker that is there and cannot be read, or that names no project a launch could have
/// recorded, is an error: empty, relative, holding a NUL byte, or longer than any path. Read as
/// absent, it would make a tree whose project is known look like one that predates the marker,
/// which `--markerless` removes without a deadness proof; read as a path, a NUL byte names a file
/// that cannot exist, so the tree would read as dead. A newline is a byte a directory name may
/// hold, and [`write_marker`](super::projectstore::write_marker) stores the path's bytes as they
/// are, so it is kept.
pub(crate) fn read_marker(dir: &Path) -> io::Result<Option<PathBuf>> {
    use std::io::Read as _;
    use std::os::unix::ffi::OsStrExt;
    let file = match std::fs::File::open(dir.join(super::projectstore::PROJECT_MARKER)) {
        Ok(file) => file,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    // A canonical path is at most `PATH_MAX` bytes, so one byte more is enough to tell a marker
    // longer than any path, and the read stays bounded whatever the file holds.
    let max = libc::PATH_MAX as usize;
    let mut bytes = Vec::new();
    file.take(max as u64 + 1).read_to_end(&mut bytes)?;
    let unusable = |why: &str| {
        Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("the marker {why}, so it names no project"),
        ))
    };
    if bytes.is_empty() {
        return unusable("is empty");
    }
    if bytes.len() > max {
        return unusable("is longer than any path");
    }
    if bytes.contains(&0) {
        return unusable("holds a NUL byte");
    }
    let path = PathBuf::from(std::ffi::OsStr::from_bytes(&bytes));
    if !path.is_absolute() {
        return unusable("holds a relative path");
    }
    Ok(Some(path))
}

/// The outcome of [`reap_one`] — a targeted reap of a single named project tree. The caller names
/// the id, so unlike [`reap_dead_projects`] no deadness proof is required: the user *is* the
/// proof. The live-session guard still holds (`Live`), and a missing id is reported (`NotFound`)
/// so a typo never silently succeeds.
#[derive(Debug)]
pub(crate) enum ReapOneOutcome {
    /// No tree directory exists for that id.
    NotFound,
    /// A running session holds the tree — never touch it.
    Live,
    /// The tree was identified and (when `prune`) removed. `bytes` is what the removal gives back,
    /// as the caller's `measure` sized it.
    Tree { dir: PathBuf, bytes: u64 },
    /// The tree was identified and the removal failed — the directory, and the reason. Its own
    /// outcome rather than a `Tree` with a discarded error: the caller prints `removed` for a
    /// `Tree`, so folding the two would announce a reclamation that did not happen (and, since a
    /// recursive delete can fail part-way, a byte figure that is wrong in either direction). Never
    /// returned in a dry run, where nothing is attempted.
    Failed { dir: PathBuf, error: io::Error },
}

/// Whether `id` is safe to use as a project-tree directory name — a single, ordinary path
/// component with no separator, no `.`/`..`, and no absolute form. This is the anti-traversal
/// guard every caller that joins a user-supplied name onto a directory shares: `sbx projects show`
/// and `sbx projects rm` for a project id, the app-home purge behind `sbx app rm` for an app
/// name, the `<name>.toml` the three import verbs write under the config directory
/// ([`crate::cli::install_named_file`]), and the one they read beside a catalogue for a reference
/// the imported file names ([`crate::cli::fragment_beside`]). A tree id or an app
/// name is joined onto the data directory and fed to a recursive delete, so a value like `/etc`
/// (which `Path::join` treats as absolute and *replaces* the base with) or `../x` (which escapes
/// the tree) must never reach the `join`. A real id is a 16-hex hash, but the check does
/// not hard-code that — any legitimate directory name under `projects/` is one normal component;
/// anything that is not is refused.
pub(crate) fn is_safe_tree_id(id: &str) -> bool {
    use std::path::Component;
    let mut comps = Path::new(id).components();
    matches!(comps.next(), Some(Component::Normal(c)) if c == std::ffi::OsStr::new(id))
        && comps.next().is_none()
}

/// Remove the project tree `dir`, whose store lock the caller holds, through
/// [`set_aside_and_remove`]: a launch copies in no store path that is there already, and mise takes
/// a tool's version for installed when its directory is there, so neither may meet part of one at
/// its name. The marker outlives everything but the lock, so a tree whose removal was cut short is
/// still told by its project, and the next sweep takes it.
fn remove_project_tree(dir: &Path) -> io::Result<()> {
    use super::projectstore::{PROJECT_MARKER, STORE_LOCK};
    set_aside_and_remove(dir, &[PROJECT_MARKER, STORE_LOCK].map(std::ffi::OsStr::new))
}

/// Reap — or, in a dry run, measure — one named project tree. The caller supplies the id, so this
/// needs no marker and no deadness check: it works on markerless trees too, and on trees a marker
/// would call idle (the user named it, overriding the "keep" default). The only guard is the
/// live-session one — a tree a running session holds is refused, the same guard [`reap_dead_projects`]
/// applies. Destructive only when `prune`, and a removal that fails is reported as
/// [`ReapOneOutcome::Failed`] rather than as a removal.
///
/// The tree's store lock ([`super::projectstore::STORE_LOCK`]), which the caller holds for the
/// removal, is the last entry removed: a launch that opens it meanwhile waits for the removal,
/// where one that found it already unlinked would create it again and set its project up in a
/// tree being removed.
pub(crate) fn reap_one(
    projects_dir: &Path,
    id: &str,
    live_ids: &BTreeSet<String>,
    prune: bool,
    measure: &dyn Fn(&Path) -> u64,
) -> ReapOneOutcome {
    // The id names a directory *under* `projects_dir` and reaches `force_remove_dir_all` — so it
    // must be a single, ordinary path component. Reject anything with a separator, a `..`, or an
    // absolute form before the `join`: `projects_dir.join("/etc")` would *replace* the base and
    // `join("../x")` would escape it, turning a mistyped id into a recursive delete outside the
    // tree. Defense at the sink (the CLI validates too, with a clearer message).
    if !is_safe_tree_id(id) {
        return ReapOneOutcome::NotFound;
    }
    let dir = projects_dir.join(id);
    if !dir.is_dir() {
        return ReapOneOutcome::NotFound;
    }
    if live_ids.contains(id) {
        return ReapOneOutcome::Live;
    }
    let bytes = measure(&dir);
    if prune && let Err(error) = remove_project_tree(&dir) {
        return ReapOneOutcome::Failed { dir, error };
    }
    ReapOneOutcome::Tree { dir, bytes }
}

/// One app state directory a purge removed, and the bytes it freed.
pub(crate) struct PurgedHome {
    pub(crate) path: PathBuf,
    pub(crate) bytes: u64,
    /// Whether this tree actually carried a `home/`. A per-app tree holds more than a home — the
    /// app's channel lock — so an app that has only ever been pinned has a
    /// tree to remove and no home in it. Reported apart, or the purge would name mise tools and
    /// login state that were never there.
    pub(crate) carried_home: bool,
}

/// The outcome of purging an app's isolated home directories: what was removed, and what could not
/// be. Best-effort by design — one directory that fails to remove never stops the others.
pub(crate) struct AppPurgeReport {
    /// Homes removed, each with the bytes it freed.
    pub(crate) removed: Vec<PurgedHome>,
    /// Homes that existed but could not be removed, or were left since their project's store lock
    /// was not taken (path and the reason), reported not swallowed.
    pub(crate) failed: Vec<(PathBuf, io::Error)>,
    /// The places a home of the app could be and that could not be read, each named in its error:
    /// the global home, `<data>/projects/`, which holds every per-project one, or an entry of it
    /// whose type could not be read. What is there was neither found nor removed, so the purge is
    /// not complete.
    pub(crate) unlisted: Vec<io::Error>,
}

impl AppPurgeReport {
    /// No home was found at all (nothing removed, nothing failed) — the caller uses this to tell a
    /// genuine no-op (a typo, an app that left no runtime state) from a successful purge.
    pub(crate) fn found_nothing(&self) -> bool {
        self.removed.is_empty() && self.failed.is_empty()
    }

    /// Total bytes reclaimed across the removed homes.
    pub(crate) fn freed(&self) -> u64 {
        self.removed.iter().map(|h| h.bytes).sum()
    }
}

/// Whether `path` is a directory, a link followed: `false` when nothing is there or something other
/// than a directory is, and an error naming the path when it cannot be looked at. What a refused
/// lookup hides may be an app's home, so a listing or a purge that read it as absent would take
/// part of the app for all of it.
pub(crate) fn directory_at(path: &Path) -> io::Result<bool> {
    match std::fs::metadata(path) {
        Ok(meta) => Ok(meta.is_dir()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(io::Error::new(
            e.kind(),
            format!("cannot read {}: {e}", crate::diag::visible_path(path)),
        )),
    }
}

/// `e`, met reading `path`, as an error that names it.
pub(crate) fn unreadable(path: &Path, e: io::Error) -> io::Error {
    io::Error::new(
        e.kind(),
        format!("cannot read {}: {e}", crate::diag::visible_path(path)),
    )
}

/// An entry of a listing of the data directory, as its readers use it: what
/// [`std::fs::DirEntry`] gives, and what a test stands in for where std has no way to make it fail,
/// its type, which std reads from the listing or, when the listing does not say, by an `lstat`.
pub(super) trait ListedEntry {
    /// The entry's path: the listed directory joined with its name.
    fn path(&self) -> PathBuf;
    /// The entry's name.
    fn file_name(&self) -> std::ffi::OsString;
    /// The entry's type, a link not followed.
    fn file_type(&self) -> io::Result<std::fs::FileType>;
}

impl ListedEntry for std::fs::DirEntry {
    fn path(&self) -> PathBuf {
        std::fs::DirEntry::path(self)
    }

    fn file_name(&self) -> std::ffi::OsString {
        std::fs::DirEntry::file_name(self)
    }

    fn file_type(&self) -> io::Result<std::fs::FileType> {
        std::fs::DirEntry::file_type(self)
    }
}

/// Whether the listed `entry` is a directory, a link not followed: `false` for one gone since it
/// was listed, and an error naming it when its type cannot be read, since what it hides may be an
/// app's home or a project's tree.
pub(super) fn entry_is_dir(entry: &impl ListedEntry) -> io::Result<bool> {
    match entry.file_type() {
        Ok(kind) => Ok(kind.is_dir()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(unreadable(&entry.path(), e)),
    }
}

/// What the readers' tests list with: an entry whose type cannot be read, which std reads from
/// the listing itself on every filesystem a test can set up.
#[cfg(test)]
pub(crate) mod listing_doubles {
    use super::ListedEntry;
    use std::io;
    use std::path::{Path, PathBuf};

    /// A listed entry, its type failing with `fails` when that is set.
    pub(in crate::sandbox) struct Untyped {
        /// The entry as std listed it.
        entry: std::fs::DirEntry,
        /// The error its type fails with, if any.
        fails: Option<io::ErrorKind>,
    }

    impl ListedEntry for Untyped {
        fn path(&self) -> PathBuf {
            self.entry.path()
        }

        fn file_name(&self) -> std::ffi::OsString {
            self.entry.file_name()
        }

        fn file_type(&self) -> io::Result<std::fs::FileType> {
            match self.fails {
                Some(kind) => Err(io::Error::from(kind)),
                None => self.entry.file_type(),
            }
        }
    }

    /// A `read_dir` that lists each directory as it is, the entry at `at` with a type that fails
    /// with `kind`.
    pub(in crate::sandbox) fn listing_untyped_at(
        at: PathBuf,
        kind: io::ErrorKind,
    ) -> impl Fn(&Path) -> io::Result<std::vec::IntoIter<io::Result<Untyped>>> {
        move |dir: &Path| {
            let entries: Vec<_> = std::fs::read_dir(dir)?
                .map(|entry| {
                    entry.map(|entry| {
                        let fails = (entry.path() == at).then_some(kind);
                        Untyped { entry, fails }
                    })
                })
                .collect();
            Ok(entries.into_iter())
        }
    }

    /// A `read_dir` that lists each directory as it is, except `failing`, whose listing gives its
    /// first `kept` entries, then an entry that cannot be read (EIO), and nothing after it: the
    /// shape std's `ReadDir` gives, which ends at its first error.
    pub(crate) fn listing_cut_in(
        failing: PathBuf,
        kept: usize,
    ) -> impl Fn(&Path) -> io::Result<std::vec::IntoIter<io::Result<std::fs::DirEntry>>> {
        move |dir: &Path| {
            let mut entries: Vec<_> = std::fs::read_dir(dir)?.collect();
            if dir == failing {
                entries.truncate(kept);
                entries.push(Err(io::Error::from_raw_os_error(libc::EIO)));
            }
            Ok(entries.into_iter())
        }
    }
}

/// The entries `read_dir` lists in `dir`, with an entry it could not read as an error naming `dir`,
/// as `dir` itself is ([`unreadable`]): a listing that fails part of the way through is one that
/// could not be read whole, and std's `ReadDir` lists nothing after such an error. `None` when
/// `dir` does not exist.
pub(crate) fn listed<I, E>(
    read_dir: &impl Fn(&Path) -> io::Result<I>,
    dir: PathBuf,
) -> io::Result<Option<impl Iterator<Item = io::Result<E>>>>
where
    I: Iterator<Item = io::Result<E>>,
{
    match read_dir(&dir) {
        Ok(entries) => Ok(Some(
            entries.map(move |entry| entry.map_err(|e| unreadable(&dir, e))),
        )),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(unreadable(&dir, e)),
    }
}

/// The directories [`purge_app_homes`] removes for app `name`, those that exist: the global
/// `<data>/apps/<name>/` and every `<data>/projects/<id>/apps/<name>/`. One definition, so a report
/// of what a purge frees measures the very trees the purge deletes.
///
/// `name` must already have passed [`is_safe_tree_id`]: it is joined as given.
///
/// A global home that does not exist, a data directory with no `projects/` yet, and a project tree
/// the app has not run in hold nothing. A place that cannot be read, or listed whole, that
/// directory or a tree in it, is an error which names it: what is there is the app's too, and a
/// list without it would measure, or purge, part of the app as if it were all of it.
pub(crate) fn app_trees(data_dir: &Path, name: &str) -> io::Result<Vec<PathBuf>> {
    let (trees, mut unlisted) = app_trees_found(data_dir, name);
    match unlisted.pop() {
        Some(e) => Err(e),
        None => Ok(trees),
    }
}

/// [`app_trees`], with the trees that were found kept beside the places that could not be read,
/// for a caller that acts on what it found and reports the rest.
fn app_trees_found(data_dir: &Path, name: &str) -> (Vec<PathBuf>, Vec<io::Error>) {
    app_trees_found_read_by(data_dir, name, |dir| std::fs::read_dir(dir))
}

/// [`app_trees_found`], with `read_dir` listing `projects/`: where a test stands an entry that
/// cannot be read among real ones, which no filesystem a test can set up yields.
fn app_trees_found_read_by<I, E>(
    data_dir: &Path,
    name: &str,
    read_dir: impl Fn(&Path) -> io::Result<I>,
) -> (Vec<PathBuf>, Vec<io::Error>)
where
    I: Iterator<Item = io::Result<E>>,
    E: ListedEntry,
{
    let mut trees = Vec::new();
    let mut unlisted = Vec::new();
    let mut per_project = Vec::new();
    match listed(&read_dir, data_dir.join("projects")) {
        Ok(Some(entries)) => {
            for entry in entries {
                match entry.and_then(|entry| entry_is_dir(&entry).map(|dir| (dir, entry))) {
                    Ok((true, entry)) => per_project.push(entry.path().join("apps").join(name)),
                    Ok((false, _)) => {}
                    Err(e) => unlisted.push(e),
                }
            }
        }
        Ok(None) => {}
        Err(e) => unlisted.push(e),
    }
    for tree in std::iter::once(data_dir.join("apps").join(name)).chain(per_project) {
        match directory_at(&tree) {
            Ok(true) => trees.push(tree),
            Ok(false) => {}
            Err(e) => unlisted.push(e),
        }
    }
    (trees, unlisted)
}

/// The store locks of every project holding a tree of app `name`, taken exclusive in id order, for
/// a purge of the app to hold while it reads the registry and removes the app's homes.
///
/// A launch of the app still setting up is in no session record yet: it holds its project's store
/// lock shared from before it creates the app's directories until its session is recorded. Every
/// launch creates the app's tree in the project it runs in, so these locks cover a relaunch in any
/// project the app has run in, and the global home it writes as well. A first launch of the app in
/// a project where it has no tree yet takes a lock this does not hold, and neither does a relaunch
/// in a project behind a place that could not be read. The projects are those a purge and a prune
/// act in: a directory under `projects/` in its own right, since taking a lock creates its file in
/// it, whose tree of the app is a directory ([`directory_at`]). A tree gone by the time its lock is
/// granted yields none, and the locks are taken in id order, so two purges cannot each hold a lock
/// the other waits for.
///
/// A projects directory that cannot be read or listed whole, and a project's tree of the app that
/// cannot be looked at, are reported in [`AppProjectLocks::unlisted`], with the locks taken
/// elsewhere kept: a project behind them may have a tree of the app's whose lock is not held, so a
/// purge removes no tree of a project whose lock it does not hold then ([`purge_app_homes`]), and
/// a prune refuses the app ([`AppProjectLocks::whole`]). The global home belongs to no project, so
/// the purge removes it all the same, under a launch of the app setting up in such a project if
/// there is one. A name under `projects/` that is not UTF-8 is no launch's, whose ids are hex, and
/// has no lock.
pub(crate) fn lock_app_projects(
    layout: &crate::store::Layout,
    name: &str,
    waiting: &dyn Fn(&Path),
) -> io::Result<AppProjectLocks> {
    lock_app_projects_read_by(layout, name, waiting, |dir| std::fs::read_dir(dir))
}

/// [`lock_app_projects`], with `read_dir` listing `projects/`: where a test cuts the listing
/// short, as std's `ReadDir` does on an error, which no filesystem a test can set up yields.
fn lock_app_projects_read_by<I, E>(
    layout: &crate::store::Layout,
    name: &str,
    waiting: &dyn Fn(&Path),
    read_dir: impl Fn(&Path) -> io::Result<I>,
) -> io::Result<AppProjectLocks>
where
    I: Iterator<Item = io::Result<E>>,
    E: ListedEntry,
{
    let mut unlisted = Vec::new();
    let mut ids = Vec::new();
    match listed(&read_dir, layout.data_dir().join("projects")) {
        Ok(Some(entries)) => {
            for entry in entries {
                let entry = match entry {
                    Ok(entry) => entry,
                    Err(e) => {
                        unlisted.push(e);
                        continue;
                    }
                };
                // A link or a file under `projects/` is no launch's tree, and an entry whose type
                // cannot be read may be a link, its lock then created through it.
                match entry_is_dir(&entry) {
                    Ok(true) => {}
                    Ok(false) => continue,
                    Err(e) => {
                        unlisted.push(e);
                        continue;
                    }
                }
                match directory_at(&entry.path().join("apps").join(name)) {
                    Ok(true) => {}
                    Ok(false) => continue,
                    Err(e) => {
                        unlisted.push(e);
                        continue;
                    }
                }
                if let Ok(id) = entry.file_name().into_string() {
                    ids.push(id);
                }
            }
        }
        Ok(None) => {}
        Err(e) => unlisted.push(e),
    }
    ids.sort();
    let mut held = Vec::new();
    let mut locked = BTreeSet::new();
    for id in ids {
        if let Some(lock) = super::projectstore::lock_project_store(layout, &id, waiting)? {
            held.push(lock);
            locked.insert(id);
        }
    }
    Ok(AppProjectLocks {
        _held: held,
        locked,
        unlisted,
    })
}

/// The store locks [`lock_app_projects`] took, held until this is dropped, and what it could not
/// read to take them all.
pub(crate) struct AppProjectLocks {
    /// The locks.
    _held: Vec<super::projectstore::ProjectStoreLock>,
    /// The projects whose lock is held.
    locked: BTreeSet<String>,
    /// What could not be read, each error naming its place.
    pub(crate) unlisted: Vec<io::Error>,
}

impl AppProjectLocks {
    /// The projects a purge may remove a tree of the app's in, when only some may: those whose
    /// lock is held, once a place the locks read could not be read. `None` when every place
    /// could, and the purge removes every tree it finds, a first launch's since then among them,
    /// as app.md says.
    fn locked_only(&self) -> Option<&BTreeSet<String>> {
        (!self.unlisted.is_empty()).then_some(&self.locked)
    }

    /// Why the lock of a project not among those held was not taken, for a tree a purge leaves:
    /// every place that could not be read, each by its name.
    fn not_taken(&self) -> io::Error {
        let places: Vec<String> = self.unlisted.iter().map(ToString::to_string).collect();
        io::Error::other(format!(
            "its project's store lock was not taken, since {}",
            places.join("; ")
        ))
    }

    /// The locks, or the first place that could not be read, for a verb that acts on every tree
    /// of the app or on none.
    pub(crate) fn whole(mut self) -> io::Result<Self> {
        if self.unlisted.is_empty() {
            Ok(self)
        } else {
            Err(self.unlisted.remove(0))
        }
    }
}

/// Remove app `name`'s isolated runtime directories — the global home `<data>/apps/<name>/` (shared
/// across projects) and each per-project directory `<data>/projects/<id>/apps/<name>/`. The whole
/// `apps/<name>/` subtree is removed at each site, so it reclaims everything an app keeps there: a
/// per-project (`home_scope = "project"`) app's home, and — for a **global** app — its per-project
/// mise pool (`mise/`, the `nix:`-via-mise self-equips kept `/nix`-aligned per project beside the
/// shared store), which sits under the same `apps/<name>/` dir and so goes with it. These hold the
/// app's mise data (the tools its `mise:` backends installed), its config, and its login/session
/// state — all app-exclusive, so removing them frees that state immediately. The shared per-project
/// nix store, which backs *every* app in a project, is deliberately **not** touched here; `sbx gc`
/// owns its reclamation (a purged app's `nix:`/`flake:` closures — the pool's included — become
/// collectable once their in-pool out-links are removed with the pool).
///
/// `name` reaches [`force_remove_dir_all`], so the same single-ordinary-component guard the reap
/// sink applies ([`is_safe_tree_id`]) is re-applied here before any `join`: a separator, a `..`, or
/// an absolute form would turn the join into a delete outside the data directory. The CLI validates
/// the name too (with a clearer message); this is defense at the sink. Best-effort per directory.
///
/// The app's global tree also holds its channel lock, which a launch pins a first revision into and
/// `sbx upgrade` rolls, each under the lock's writer guard ([`crate::store::hold_lock_for_write`]),
/// neither under a project's store lock. Its removal holds that guard, after `waiting` is given the
/// guard's file when another writer has it, and unlinks it last: a writer that opens it meanwhile
/// waits for the removal, where one that found it unlinked would create it again and be granted it
/// beside the writer still holding the one removed. A home gone while this waited is passed over,
/// and one that is a link is removed as the link, its guard left where the link points.
///
/// `locks` are the store locks of the app's projects ([`lock_app_projects`]), held by the caller.
/// When they could not all be taken, a project's tree is removed only if its project's lock is
/// held, since a launch of the app setting up there holds that lock and would have its tree
/// removed under it: any other is left, and reported in [`AppPurgeReport::failed`] with every
/// place that kept the locks from being taken.
pub(crate) fn purge_app_homes(
    data_dir: &Path,
    name: &str,
    waiting: &dyn Fn(&Path),
    locks: &AppProjectLocks,
) -> AppPurgeReport {
    purge_app_homes_read_by(data_dir, name, waiting, locks, |dir| std::fs::read_dir(dir))
}

/// [`purge_app_homes`], finding the trees by [`app_trees_found_read_by`] with `read_dir`.
fn purge_app_homes_read_by<I, E>(
    data_dir: &Path,
    name: &str,
    waiting: &dyn Fn(&Path),
    locks: &AppProjectLocks,
    read_dir: impl Fn(&Path) -> io::Result<I>,
) -> AppPurgeReport
where
    I: Iterator<Item = io::Result<E>>,
    E: ListedEntry,
{
    let mut removed = Vec::new();
    let mut failed = Vec::new();
    // Defense at the sink: `name` is about to be joined onto a path that reaches a recursive delete.
    if !is_safe_tree_id(name) {
        return AppPurgeReport {
            removed,
            failed,
            unlisted: Vec::new(),
        };
    }
    // The global home, then each per-project home under an existing project tree. Best-effort, as
    // every other failure here: a place that cannot be read leaves what was found elsewhere the
    // app's to purge, and the report says what could not be found.
    let (trees, unlisted) = app_trees_found_read_by(data_dir, name, read_dir);
    let global = data_dir.join("apps").join(name);
    let projects = data_dir.join("projects");
    for dir in trees {
        // A project's tree whose lock is not held, once the locks could not all be taken: a
        // launch of the app setting up there would have its tree removed under it.
        let project = dir
            .strip_prefix(&projects)
            .ok()
            .and_then(|rest| rest.components().next());
        if let (Some(locked), Some(project)) = (locks.locked_only(), project)
            && !locked.contains(project.as_os_str().to_string_lossy().as_ref())
        {
            failed.push((dir, locks.not_taken()));
            continue;
        }
        // Only in a home that is a directory in its own right: a link is removed as itself, and the
        // guard taken through it would be created in the directory it names.
        let own = std::fs::symlink_metadata(&dir).is_ok_and(|m| m.is_dir());
        let guard = (dir == global && own).then(|| crate::store::app_channel_guard(&dir));
        let _writing = match &guard {
            Some(guard) => match super::projectstore::flock_existing_at(guard, true, waiting) {
                Ok(Some(held)) => Some(held),
                Ok(None) => continue,
                Err(e) => {
                    failed.push((dir, e));
                    continue;
                }
            },
            None => None,
        };
        let bytes = tree_size(&dir);
        let carried_home = dir.join("home").is_dir();
        let last = guard.as_deref().and_then(Path::file_name);
        match set_aside_and_remove(&dir, last.as_slice()) {
            Ok(()) => removed.push(PurgedHome {
                path: dir,
                bytes,
                carried_home,
            }),
            Err(e) => failed.push((dir, e)),
        }
    }
    AppPurgeReport {
        removed,
        failed,
        unlisted,
    }
}

/// One app that has isolated runtime state on disk — its home(s) under the data directory. The
/// read-only counterpart of [`purge_app_homes`], for the `sbx app list` view: it lets a user see
/// which apps have installed tools/login state (even ones with no imported profile) before deciding
/// what to purge. An app may have a global home (shared across projects), per-project homes, or both.
///
/// A per-project tree carries a **home** only for a `home_scope = "project"` app. A
/// `home_scope = "global"` app keeps its single home under `<data>/apps/<name>/` yet still gets a
/// per-project **mise pool** (`<data>/projects/<id>/apps/<name>/mise`, its install pool kept aligned
/// with that project's `/nix` store). The two are counted separately, so a bare pool is never
/// reported as a second isolated home; both are sized into [`project_bytes`], the disk a purge
/// reclaims.
///
/// A pool that holds **no tool** is not counted at all: every launch creates the pool dir (the
/// writable bind needs an existing source), so an app that has merely *run* in a project carries an
/// empty pool there, and reporting it would say the app has per-project state it does not. Only a
/// pool the agent actually self-equipped into is state worth listing. Its size still counts (it is
/// a handful of directory blocks, and a purge does remove it).
///
/// [`project_bytes`]: InstalledApp::project_bytes
pub(crate) struct InstalledApp {
    pub(crate) name: String,
    /// Size of the global home `<data>/apps/<name>/`, or `None` when there is none.
    pub(crate) global_bytes: Option<u64>,
    /// Number of per-project trees carrying a real home `<data>/projects/<id>/apps/<name>/home`.
    pub(crate) project_homes: usize,
    /// Number of per-project trees carrying a mise pool with at least one installed tool, and no
    /// home of their own. An empty pool — the dir every launch creates — is not counted.
    pub(crate) project_pools: usize,
    /// Total size across every per-project tree: homes, tool-bearing pools, and empty pools alike.
    pub(crate) project_bytes: u64,
    /// The entries of those trees the walk could not read, whose bytes both sizes lack
    /// ([`TreeUsage::unreadable`]).
    pub(crate) unreadable: u64,
}

impl InstalledApp {
    /// Total disk a full `sbx app rm <name> --purge` would free (global + every per-project tree).
    pub(crate) fn total_bytes(&self) -> u64 {
        self.global_bytes.unwrap_or(0) + self.project_bytes
    }
}

/// Whether a mise pool dir holds at least one installed tool — the test that separates a pool worth
/// reporting from the empty one every launch creates. The pool *is* mise's data dir, so its tools
/// live directly under `<pool>/installs/` (unlike a home, whose mise data sits under
/// `.local/share/mise`). A pool with no `installs/`, or an empty one, carries only the plugin symlink
/// and the migration markers a launch writes — nothing the user installed.
fn pool_holds_a_tool(pool: &Path) -> bool {
    std::fs::read_dir(pool.join("installs")).is_ok_and(|mut e| e.next().is_some())
}

/// Enumerate the apps with isolated state on disk, grouped and sized by name. Scans the global homes
/// under `<data>/apps/` and the per-project trees under `<data>/projects/<id>/apps/`, sizing each
/// with [`tree_usage`] and classifying a tree as a home when it carries a `home/` dir (the same test
/// [`app_home_dirs`] applies), else — under a project — as a mise pool, counted only when the pool
/// holds an installed tool ([`pool_holds_a_tool`]). Sorted by name. Read-only; a missing tree is
/// simply no state. Sizing is a recursive stat, so a very large mise data dir makes this
/// proportionally slower — acceptable for an interactive management listing, where the size is the
/// point (it drives the purge decision).
///
/// The `home/` test applies to the global tree for the same reason it applies to a per-project one:
/// `<data>/apps/<name>/` holds more than a home (the app's channel lock), so
/// its mere existence does not mean the app has installed anything. An app that has only ever had
/// its revision pinned would otherwise be listed as carrying isolated state, and its size offered
/// as disk a purge would reclaim.
///
/// [`app_home_dirs`]: super::inspect::app_home_dirs
///
/// A data directory with no `apps/` or no `projects/` yet, and a project tree with no `apps/`, hold
/// no home there. One of those that cannot be read or listed whole, or a `home/` that cannot be
/// looked at, is an error which names it: the homes in it are installed too, and a list without
/// them would say an app has nothing on disk while its login state is still there.
pub(crate) fn installed_app_homes(data_dir: &Path) -> io::Result<Vec<InstalledApp>> {
    installed_app_homes_read_by(data_dir, |dir| std::fs::read_dir(dir))
}

/// [`installed_app_homes`], with `read_dir` listing each directory it walks: where a test stands an
/// entry that cannot be read between real ones, which no filesystem a test can set up yields.
fn installed_app_homes_read_by<I, E>(
    data_dir: &Path,
    read_dir: impl Fn(&Path) -> io::Result<I>,
) -> io::Result<Vec<InstalledApp>>
where
    I: Iterator<Item = io::Result<E>>,
    E: ListedEntry,
{
    use std::collections::BTreeMap;
    let mut apps: BTreeMap<String, InstalledApp> = BTreeMap::new();
    let app_of = |name: &str| InstalledApp {
        name: name.to_string(),
        global_bytes: None,
        project_homes: 0,
        project_pools: 0,
        project_bytes: 0,
        unreadable: 0,
    };
    // An entry a listing could not read is an error naming the directory, as the directory is, and
    // one whose type cannot be read an error naming it: the homes behind it are installed too
    // ([`listed`], [`entry_is_dir`]).

    // Global homes: <data>/apps/<name>/, when it actually carries one.
    if let Some(entries) = listed(&read_dir, data_dir.join("apps"))? {
        for entry in entries {
            let entry = entry?;
            if !entry_is_dir(&entry)? {
                continue;
            }
            if !directory_at(&entry.path().join("home"))? {
                continue;
            }
            if let Some(name) = entry.file_name().to_str() {
                let usage = tree_usage(&entry.path());
                let app = apps.entry(name.to_string()).or_insert_with(|| app_of(name));
                app.global_bytes = Some(usage.bytes);
                app.unreadable += usage.unreadable;
            }
        }
    }

    // Per-project trees: <data>/projects/<id>/apps/<name>/ — a home only when it carries `home/`,
    // otherwise the global app's mise pool for that project.
    if let Some(projects) = listed(&read_dir, data_dir.join("projects"))? {
        for project in projects {
            let project = project?;
            if !entry_is_dir(&project)? {
                continue;
            }
            let Some(entries) = listed(&read_dir, project.path().join("apps"))? else {
                continue;
            };
            for entry in entries {
                let entry = entry?;
                if !entry_is_dir(&entry)? {
                    continue;
                }
                if let Some(name) = entry.file_name().to_str() {
                    let path = entry.path();
                    let usage = tree_usage(&path);
                    let app = apps.entry(name.to_string()).or_insert_with(|| app_of(name));
                    if directory_at(&path.join("home"))? {
                        app.project_homes += 1;
                    } else if pool_holds_a_tool(&path.join("mise")) {
                        app.project_pools += 1;
                    }
                    app.project_bytes += usage.bytes;
                    app.unreadable += usage.unreadable;
                }
            }
        }
    }

    Ok(apps.into_values().collect())
}

/// Open `name` as a directory, refusing a symlink at that component — relative to `parent` when one
/// is given, and from the filesystem root otherwise.
pub(crate) fn open_dir_nofollow(
    parent: Option<&OwnedFd>,
    name: &std::ffi::CStr,
) -> io::Result<OwnedFd> {
    open_dir_as(libc::O_RDONLY, parent, name)
}

/// Open the entry `name` of the directory `parent` for reading, whatever it is, refusing a symlink
/// at that component (`ELOOP`): the caller reads what it got from the descriptor's own `fstat`. The
/// open does not wait, so a FIFO swapped in under the name answers at once rather than holding the
/// caller until a writer appears, and the descriptor does not survive an `exec`.
pub(crate) fn open_entry_nofollow(parent: &OwnedFd, name: &std::ffi::CStr) -> io::Result<OwnedFd> {
    use std::os::fd::FromRawFd;

    let flags = libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC;
    // SAFETY: `parent` is a live descriptor and `name` is NUL-terminated and valid for the call. The
    // returned descriptor is taken ownership of immediately below.
    let fd = unsafe { libc::openat(parent.as_raw_fd(), name.as_ptr(), flags) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fd` is a fresh, owned descriptor this thread just opened.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// [`open_dir_nofollow`] as an `O_PATH` handle, which opens a directory whatever its mode: a
/// removal can then make it writable through the handle before it reads it.
fn open_dir_handle(parent: Option<&OwnedFd>, name: &std::ffi::CStr) -> io::Result<OwnedFd> {
    open_dir_as(libc::O_PATH, parent, name)
}

/// The open behind [`open_dir_nofollow`] and [`open_dir_handle`], with `access` the one flag that
/// tells them apart: a directory, never a link at `name`, and a descriptor that does not survive an
/// `exec`.
fn open_dir_as(
    access: libc::c_int,
    parent: Option<&OwnedFd>,
    name: &std::ffi::CStr,
) -> io::Result<OwnedFd> {
    use std::os::fd::FromRawFd;

    let flags = access | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
    // SAFETY: `name` is NUL-terminated and valid for the call, and `parent` — when given — is a live
    // descriptor. The returned descriptor is taken ownership of immediately below.
    let fd = unsafe {
        match parent {
            Some(dir) => libc::openat(dir.as_raw_fd(), name.as_ptr(), flags),
            None => libc::open(name.as_ptr(), flags),
        }
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fd` is a fresh, owned descriptor this thread just opened.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// Remove `name` from the directory `dir` refers to, whatever it holds.
///
/// Every step goes through the descriptor: `fstatat` reads the entry's own type without following
/// it, a directory is opened from `dir` with `O_NOFOLLOW` and emptied through that handle by
/// [`empty_dir`], which removes each of its entries here in turn, and `unlinkat` removes the entry
/// itself. So at every depth a name is resolved once, from the descriptor of the directory that
/// holds it, and never again as part of a longer path: a directory the cage swaps for a link while
/// this runs is refused where it is met, and what was opened is what is emptied.
///
/// A symlink is unlinked rather than followed, which is the rule [`force_remove_dir_all`] states for
/// a root it is handed: what the caller named is gone, and what it pointed at is untouched.
pub(super) fn remove_child(dir: &OwnedFd, name: &std::ffi::OsStr) -> io::Result<()> {
    use std::os::unix::ffi::OsStrExt;

    let c = std::ffi::CString::new(name.as_bytes()).map_err(io::Error::other)?;
    let is_dir = is_dir_at(dir, &c)?;
    if is_dir {
        // A link swapped in since the `fstatat` fails this open rather than being followed.
        empty_dir(&open_dir_handle(Some(dir), &c)?, &[])?;
    }
    unlink_at(dir, &c, is_dir)
}

/// [`remove_child`] for what a program finds by its name: a directory leaves its own name for one
/// beside it ([`move_up`]) before it is emptied, and the rename is flushed first. A removal that
/// fails or is cut short part-way then leaves no tool that mise takes for installed because its
/// directory is there, and no directory an app would go on using with half of what it held.
///
/// The error says under which name the rest is. A directory that cannot leave its name keeps it, with
/// all it holds.
fn remove_whole(dir: &OwnedFd, name: &std::ffi::OsStr) -> io::Result<()> {
    let aside = leave_name(dir, name)?;
    flush_names(dir);
    remove_left(dir, name, &aside)
}

/// The first step of [`remove_whole`]: `name` leaves its name in `dir` when it is a directory. The
/// name it has from then on, its own for anything else, whose removal is one step.
fn leave_name(dir: &OwnedFd, name: &std::ffi::OsStr) -> io::Result<OsString> {
    use std::os::unix::ffi::OsStrExt;

    let c = std::ffi::CString::new(name.as_bytes()).map_err(io::Error::other)?;
    if is_dir_at(dir, &c)? {
        move_up(dir, &c, dir)
    } else {
        Ok(name.to_owned())
    }
}

/// The second step of [`remove_whole`]: the names of `dir` reach the disk as they are now.
fn flush_names(dir: &OwnedFd) {
    super::atomicfile::sync_dir(Path::new(&format!("/proc/self/fd/{}", dir.as_raw_fd())));
}

/// The last step of [`remove_whole`]: remove from `dir` what `name` was, now at `aside`.
fn remove_left(dir: &OwnedFd, name: &std::ffi::OsStr, aside: &std::ffi::OsStr) -> io::Result<()> {
    remove_child(dir, aside).map_err(|e| {
        if name == aside {
            return e;
        }
        let left = aside.to_string_lossy();
        io::Error::new(
            e.kind(),
            format!("{e}; what is left of it is `{left}`, beside it"),
        )
    })
}

/// Whether `name` in the directory `dir` refers to is itself a directory, read with `fstatat`
/// without following it.
fn is_dir_at(dir: &OwnedFd, name: &std::ffi::CStr) -> io::Result<bool> {
    // SAFETY: `stat` is a plain C struct of integer fields, for which all-zero is a valid value; the
    // call below overwrites it before any field is read.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: `dir` is a live directory descriptor and `name` is a NUL-terminated name valid for the
    // call, which writes `st` only when it reports success.
    if unsafe {
        libc::fstatat(
            dir.as_raw_fd(),
            name.as_ptr(),
            &mut st,
            libc::AT_SYMLINK_NOFOLLOW,
        )
    } < 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(st.st_mode & libc::S_IFMT == libc::S_IFDIR)
}

/// Remove `name` from the directory `dir` refers to with `unlinkat`: a directory, which must be
/// empty by now, with `AT_REMOVEDIR`.
fn unlink_at(dir: &OwnedFd, name: &std::ffi::CStr, is_dir: bool) -> io::Result<()> {
    let flag = if is_dir { libc::AT_REMOVEDIR } else { 0 };
    // SAFETY: `dir` is a live directory descriptor and `name` is a NUL-terminated name valid for the
    // call.
    if unsafe { libc::unlinkat(dir.as_raw_fd(), name.as_ptr(), flag) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// What a sweep of an app's home or pool took, or would take, and what it could not.
pub(crate) struct Taken<T> {
    pub(crate) gone: Vec<T>,
    /// Each names what it is about: an entry that is still there, whole or in part, or a directory
    /// that could not be looked into, whose entries were neither listed nor taken.
    pub(crate) failed: Vec<io::Error>,
}

impl<T> Taken<T> {
    pub(crate) fn nothing() -> Self {
        Self {
            gone: Vec::new(),
            failed: Vec::new(),
        }
    }
}

/// What the earlier steps of a prune took from one home, as paths relative to it that no link leads
/// through.
///
/// Each step reads the home as the ones before it leave it. A preview removes nothing, so it leaves
/// the home as it was, and what a step finds under one of these paths is what `--yes` would no
/// longer find: a preview without them names an entry twice, and counts its size twice.
#[derive(Default)]
pub(crate) struct Swept(Vec<PathBuf>);

impl Swept {
    /// Whether `rel`, or a directory it is in, was taken.
    fn covers(&self, rel: &Path) -> bool {
        self.0.iter().any(|taken| rel.starts_with(taken))
    }

    /// What was taken from inside `rel`, as the paths a walk meets that reads `rel` at `at`.
    fn inside(&self, rel: &Path, at: &Path) -> Vec<PathBuf> {
        let within = self
            .0
            .iter()
            .filter_map(|taken| taken.strip_prefix(rel).ok());
        within.map(|below| at.join(below)).collect()
    }
}

/// `e`, met removing `name`, as an error that names it.
fn unremoved(name: &str, e: io::Error) -> io::Error {
    let name = crate::diag::visible(name);
    io::Error::new(e.kind(), format!("cannot remove `{name}`: {e}"))
}

/// The directory at `at` as `opened`, for a sweep to go through, or `None` when there is none to go
/// through: nothing at that name, or something no launch left there, a link above all, which is
/// left as it is. One that is there and cannot be opened goes to `failed`.
fn swept_dir(
    opened: io::Result<OwnedFd>,
    at: &Path,
    failed: &mut Vec<io::Error>,
) -> Option<OwnedFd> {
    let e = match opened {
        Ok(dir) => return Some(dir),
        Err(e) => e,
    };
    let none_there = matches!(
        e.kind(),
        io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
    ) || super::cagedir::wrong_kind_found(&e).is_some();
    if !none_there {
        failed.push(unreadable(at, e));
    }
    None
}

/// One mise tool `sbx app prune` would remove (or removed) from an app home — a tool the app's
/// config does not declare (a leftover from a former profile, or one pulled in by hand).
pub(crate) struct PrunedTool {
    /// The tool's real backend token (`pipx:demo-agent`), for the report.
    pub(crate) token: String,
    /// On-disk size of the install that was (or would be) freed.
    pub(crate) bytes: u64,
}

/// Remove the mise tools an app's home carries that its config does **not** declare — `sbx app
/// prune`. `declared` is the app's declared `mise:` tokens; any installed tool not matching one is
/// undeclared and pruned: its install dir under `<home>/.local/share/mise/installs/` is deleted, and
/// (so it does not re-equip at the next launch) its entry is dropped from the home's
/// `<home>/.config/mise/config.toml` `[tools]`. With `apply = false` nothing is removed — the return
/// is the preview of what would go. Read-only when previewing; a targeted cleanup when applying.
/// What went, or would, is added to `swept`.
pub(crate) fn prune_app_tools(
    home: &Path,
    declared: &[&str],
    apply: bool,
    swept: &mut Swept,
) -> Taken<PrunedTool> {
    // `home` is the cage's own `$HOME` (a plain writable `Mount::Bind`), so `.local`, `.local/share`,
    // `.local/share/mise` and `installs` are ordinary directories untrusted in-cage code owns and can
    // replace with a symlink. [`force_remove_dir_all`]'s guard is about the root it is *handed* — it
    // lstats that one path — and the root here is `<installs>/<tool>`, whose last component is a real
    // directory. A link above it is where nothing on that chain looks, and `read_dir` would then
    // enumerate somebody else's directory as "installed tools" for a recursive delete.
    //
    // So the enumeration root is opened once, component by component and following nothing, and both
    // the listing and every removal go through that descriptor. Resolving it to a path instead would
    // be true only at the instant of the answer: `tree_size` walks each candidate before it goes, and
    // a name re-resolved after that walk is a name the cage has had a walk's worth of time to move.
    let mut taken = Taken::nothing();
    let rel = Path::new(".local/share/mise/installs");
    let installs = home.join(rel);
    let opened = open_beneath(home, rel);
    let Some(root) = swept_dir(opened, &installs, &mut taken.failed) else {
        return taken;
    };
    let listing = PathBuf::from(format!("/proc/self/fd/{}", root.as_raw_fd()));
    let mut removed_any = false;
    for tool in super::inspect::mise_installed_in(&listing) {
        if declared.iter().any(|d| tool.is(d)) {
            continue; // declared — keep it.
        }
        // Joined from the on-disk name, never the sanitised display form: sanitising is not
        // reversible, so a directory whose real name carries a filtered byte would be looked for at
        // a path that does not exist and silently never removed.
        let dir = installs.join(&tool.dir_name);
        let bytes = tree_size(&dir);
        // Reported only when the install actually went — the rule [`prune_rev_dirs`] states, at the
        // verb that prints a freed total. A failed removal named as pruned tells the user bytes
        // were reclaimed that are still on the disk, and hides the one install that keeps failing,
        // since it is named as gone on every run. With `apply` off this is a plan, and every
        // candidate belongs in it.
        if apply {
            let removed = remove_whole(&root, &tool.dir_name);
            // One that left its name is no longer installed, whatever is left of it.
            removed_any |= removed.is_ok() || !listing.join(&tool.dir_name).exists();
            if let Err(e) = removed {
                taken.failed.push(unremoved(tool.label(), e));
                continue;
            }
        }
        swept.0.push(rel.join(&tool.dir_name));
        taken.gone.push(PrunedTool {
            token: tool.label().to_string(),
            bytes,
        });
    }
    // Drop the pruned tools from the home's mise config so a later launch does not re-equip them.
    // Confined for the same reason and by the same rule: `.config/mise/` is the cage's too, and this
    // one *writes*. A config left as it was is said, since the next launch installs again what this
    // just removed.
    if apply
        && removed_any
        && let Err(e) = prune_mise_config(home, declared)
    {
        crate::diag::warn(&format!(
            "the pruned tools are still listed in `{}`, so the next launch installs them again: {e}",
            crate::diag::visible_path(&home.join(".config/mise/config.toml"))
        ));
    }
    taken
}

/// What the mise files that govern a pool ask for: the version specs of each tool, by its
/// [`mise_key`](super::inspect::mise_key), so one is looked up from the directory name on disk,
/// which reduces to the same key.
///
/// `"aqua:anthropics/claude-code" = "2.1.266"` yields `aquaanthropicsclaudecode -> ["2.1.266"]`.
/// A spec may name a version, or an alias (`latest`, `2`) the pool resolves; both are kept verbatim,
/// since resolving one needs the pool this is matched against.
///
/// A tool asked for in a form that names no entry of the pool ([`entry_named`]) is **unknown**, and
/// stays so whatever the other files say of it: the version that form resolves to cannot be told
/// from the ones nothing asks for.
#[derive(Clone, Debug, Default, PartialEq)]
pub(crate) struct ToolSpecs(std::collections::BTreeMap<String, Option<Vec<String>>>);

impl ToolSpecs {
    /// Adds what a file asks of `tool`, `None` when it cannot be told. The `[options]` a name may
    /// carry are no part of the tool's, and may change which entry a version names.
    fn ask(&mut self, tool: &str, versions: Option<Vec<String>>) {
        let (tool, options) = super::packages::split_options(tool);
        let versions = versions.filter(|_| options.is_none());
        self.add(super::inspect::mise_key(&tool), versions);
    }

    fn add(&mut self, key: String, versions: Option<Vec<String>>) {
        let known = self.0.entry(key).or_insert_with(|| Some(Vec::new()));
        match (known.as_mut(), versions) {
            (Some(known), Some(more)) => known.extend(more),
            _ => *known = None,
        }
    }

    /// Adds what another file asks for.
    pub(crate) fn extend(&mut self, other: Self) {
        for (key, versions) in other.0 {
            self.add(key, versions);
        }
    }

    /// The tools asked for, in whatever version, each by its
    /// [`mise_key`](super::inspect::mise_key), which
    /// [`InstalledTool::is`](super::inspect::InstalledTool::is) compares as it does a token.
    pub(crate) fn tools(&self) -> impl Iterator<Item = &str> {
        self.0.keys().map(String::as_str)
    }

    /// The specs of the tool `key`, or `None` when no file asks for it or it is unknown.
    fn known(&self, key: &str) -> Option<&[String]> {
        self.0.get(key)?.as_deref()
    }
}

/// The entry of a tool's install directory that a version written `text` names: `text` itself, a
/// version or one of the links mise writes beside it, or what follows `prefix:`, which mise links
/// there too. `None` for a form that names none by its own text: a commit (`ref:main`), a version
/// counted back from another (`sub-1:27`), a path, a template, a range.
fn entry_named(text: &str) -> Option<String> {
    let name = text.strip_prefix("prefix:").unwrap_or(text);
    let plain = name.starts_with(|c: char| c.is_ascii_alphanumeric())
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '+'));
    plain.then(|| name.to_string())
}

/// The entries a value of the `[tools]` table names: a string, a table of options with the version
/// under `version` or `prefix`, or a list of either. `None` when it is anything else, holds
/// anything else, or names nothing.
fn entries_named(value: &toml::Value) -> Option<Vec<String>> {
    match value {
        toml::Value::String(text) => Some(vec![entry_named(text)?]),
        toml::Value::Table(options) => {
            let version = options.get("version").or_else(|| options.get("prefix"))?;
            Some(vec![entry_named(version.as_str()?)?])
        }
        toml::Value::Array(values) if !values.is_empty() => {
            let each: Option<Vec<_>> = values.iter().map(entries_named).collect();
            Some(each?.concat())
        }
        _ => None,
    }
}

/// The [`ToolSpecs`] of a home's mise config, its `[tools]` table.
///
/// The file sits in the cage's writable home, so it is read through
/// [`super::inspect::read_cage_file`]. An absent file yields nothing. Anything else that is not a
/// readable TOML file within [`super::inspect::CAGE_MISE_CONFIG_CAP`] is an error, not an empty
/// answer: what it asks for is unknown, and a sweep that read it as nothing would delete what it
/// asks to keep.
pub(crate) fn mise_tool_specs(path: &Path) -> io::Result<ToolSpecs> {
    match super::inspect::read_cage_file(path, super::inspect::CAGE_MISE_CONFIG_CAP)? {
        Some(body) => tool_specs_of(path, &body),
        None => Ok(ToolSpecs::default()),
    }
}

/// [`mise_tool_specs`] for a mise file of the project, read through the gate the trust hash reads
/// it with ([`crate::config::safety::read_safe_bytes`]): a regular file of ours, bounded, a link
/// followed as it would be for the `.sbx.toml` beside it. The same answers otherwise, a file a
/// project has where a directory on the way to `path` would be leaving it as absent.
pub(crate) fn project_mise_tool_specs(path: &Path) -> io::Result<ToolSpecs> {
    use io::ErrorKind::{NotADirectory, NotFound};
    match crate::config::safety::read_safe_bytes(path) {
        Ok(body) => tool_specs_of(path, &body),
        Err(e) if matches!(e.kind(), NotFound | NotADirectory) => Ok(ToolSpecs::default()),
        Err(e) => Err(e),
    }
}

/// The `[tools]` specs of a mise config's bytes, as [`mise_tool_specs`] describes them, or the
/// lines of a `.tool-versions`, the one mise file that is not TOML. A body that does not parse is
/// an error naming `path` and not its content, which the cage wrote.
fn tool_specs_of(path: &Path, body: &[u8]) -> io::Result<ToolSpecs> {
    let mut specs = ToolSpecs::default();
    let unparsable = || {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "`{}` does not parse as a mise config",
                crate::diag::visible_path(path)
            ),
        )
    };
    let text = std::str::from_utf8(body).map_err(|_| unparsable())?;
    // asdf's format, which mise reads too: `<tool> <version>...` per line, `#` opening a comment.
    if path.file_name() == Some(std::ffi::OsStr::new(".tool-versions")) {
        for line in text.lines() {
            let mut words = line
                .split('#')
                .next()
                .unwrap_or_default()
                .split_whitespace();
            if let Some(tool) = words.next() {
                let versions: Option<Vec<_>> = words.map(entry_named).collect();
                specs.ask(tool, versions.filter(|named| !named.is_empty()));
            }
        }
        return Ok(specs);
    }
    let doc = text.parse::<toml::Table>().map_err(|_| unparsable())?;
    let Some(toml::Value::Table(tools)) = doc.get("tools") else {
        return Ok(specs);
    };
    for (key, value) in tools {
        specs.ask(key, entries_named(value));
    }
    Ok(specs)
}

/// One installed version `sbx app prune --stale` would remove (or removed) from a mise pool.
pub(crate) struct PrunedVersion {
    /// The tool's backend token (`aqua:anthropics/claude-code`), for the report.
    pub(crate) token: String,
    /// The version directory that was (or would be) freed, in the sanitised form a report prints;
    /// the removal itself joins the name as it is written on disk.
    pub(crate) version: String,
    /// Its on-disk size.
    pub(crate) bytes: u64,
}

/// Remove, from a mise `installs/` directory, the versions no activation asks for — `sbx app prune
/// --stale`.
///
/// `wanted` holds the version specs the activations that govern this pool carry. A spec is resolved *against the pool*: mise
/// writes `latest`, `2` and `2.1` as symlinks beside the version directory they name, so a spec is
/// matched by following the entry it names rather than by comparing strings, and a pool whose
/// `latest` points elsewhere does not keep a version alive under that name. A pool may hold no such
/// link: `2` then keeps what mise would take for it, the versions that begin with `2.` or `2-`, and
/// a name such as `latest` keeps every version, since nothing here says which one it is.
///
/// A tool with **no** spec, or one that is unknown ([`ToolSpecs`]), is left entirely alone. Having no spec does not mean nothing wants it: it
/// equally means the activation that does was not among the files read, and deleting on that
/// reading would take a tool a project still asks for. What an app does not declare at all is
/// [`prune_app_tools`]'s question, answered from the app's config rather than from this pool.
///
/// Alias symlinks pointing at a removed version go with it, so the pool is not left with links to
/// nothing. With `apply = false` nothing is removed.
///
/// The pool is `rel` under `anchor`, the directory a cage has as its mount point: a home, or a
/// global app's per-project pool. Everything below the anchor is the cage's to rewrite, so it is
/// read the way [`prune_app_tools`] reads it: `installs` and each tool directory are opened through
/// [`open_beneath`], following nothing, and the listings, the sizes and the removals go through those
/// descriptors. A link planted at `installs`, at an ancestor of it or at a tool, is refused where it
/// is met, rather than turning somebody else's directories into versions to delete.
///
/// `swept` is what the same prune took under `anchor` before.
pub(crate) fn prune_stale_versions(
    anchor: &Path,
    rel: &Path,
    wanted: &ToolSpecs,
    apply: bool,
    swept: &Swept,
) -> Taken<PrunedVersion> {
    use std::os::unix::ffi::OsStrExt;

    let mut taken = Taken::nothing();
    let pool = anchor.join(rel);
    let Some(root) = swept_dir(open_beneath(anchor, rel), &pool, &mut taken.failed) else {
        return taken;
    };
    let listing = PathBuf::from(format!("/proc/self/fd/{}", root.as_raw_fd()));
    for tool in super::inspect::mise_installed_in(&listing) {
        let Some(specs) = wanted.known(&super::inspect::mise_key(&tool.name)) else {
            continue;
        };
        let tool_rel = rel.join(&tool.dir_name);
        if swept.covers(&tool_rel) {
            continue;
        }
        let Ok(name) = std::ffi::CString::new(tool.dir_name.as_bytes()) else {
            continue;
        };
        let opened = open_dir_nofollow(Some(&root), &name);
        let at = pool.join(&tool.dir_name);
        let Some(tool_fd) = swept_dir(opened, &at, &mut taken.failed) else {
            continue;
        };
        let tool_dir = PathBuf::from(format!("/proc/self/fd/{}", tool_fd.as_raw_fd()));
        // The version directories are read from disk here rather than taken from the model, whose
        // names are sanitised for display: sanitising is not reversible, so a name that is not
        // sanitise-stable would be joined to a path that does not exist — never removed, yet named
        // as prunable on every dry run — and would not match the raw name an alias link resolves
        // to either. The same distinction `InstalledTool::dir_name` draws for the tool directory.
        // The report carries the sanitised form; the filesystem sees the name as it is written.
        let entries = match std::fs::read_dir(&tool_dir) {
            Ok(entries) => entries,
            Err(e) => {
                taken.failed.push(unreadable(&at, e));
                continue;
            }
        };
        let mut versions: Vec<std::ffi::OsString> = entries
            .flatten()
            .filter(|v| v.file_type().map(|t| t.is_dir()).unwrap_or(false))
            .map(|v| v.file_name())
            .collect();
        versions.sort();
        let asked = specs
            .iter()
            .filter(|spec| !swept.covers(&tool_rel.join(spec)));
        let Some(live) = versions_asked_for(&tool_dir, &versions, asked) else {
            continue;
        };
        for version in &versions {
            let name = version.to_string_lossy();
            let version_rel = tool_rel.join(version);
            if live.contains(version) || swept.covers(&version_rel) {
                continue;
            }
            let version_dir = tool_dir.join(version);
            let already = swept.inside(&version_rel, &version_dir);
            let bytes = tree_usage_without(&version_dir, &already).bytes;
            if apply {
                let removed = remove_whole(&tool_fd, version);
                // After a removal that failed too: the version may have left its name all the same.
                drop_dangling_aliases(&tool_fd);
                if let Err(e) = removed {
                    let version = format!("{}@{name}", tool.label());
                    taken.failed.push(unremoved(&version, e));
                    continue;
                }
            }
            taken.gone.push(PrunedVersion {
                token: tool.label().to_string(),
                version: crate::sandbox::sanitize(&name),
                bytes,
            });
        }
    }
    taken
}

/// Which of the `versions` installed in a tool's directory `tool_dir` the `specs` ask for, by the
/// rule [`prune_stale_versions`] states; `None` when one of them does not say which.
fn versions_asked_for<'a>(
    tool_dir: &Path,
    versions: &[std::ffi::OsString],
    specs: impl Iterator<Item = &'a String>,
) -> Option<std::collections::BTreeSet<std::ffi::OsString>> {
    let mut live = std::collections::BTreeSet::new();
    for spec in specs {
        // The version itself, or an alias link to it. Reading the link is what makes `latest` mean
        // the version it currently points at.
        let named = match std::fs::read_link(tool_dir.join(spec)) {
            Ok(target) => target.file_name().map(std::ffi::OsStr::to_os_string),
            Err(_) => Some(spec.into()),
        };
        if let Some(version) = named.filter(|named| versions.contains(named)) {
            live.insert(version);
        } else if spec.starts_with(|c: char| c.is_ascii_digit()) {
            let of_it = |version: &&std::ffi::OsString| {
                let version = version.to_string_lossy();
                let rest = version.strip_prefix(spec.as_str());
                rest.is_some_and(|rest| rest.starts_with(['.', '-']))
            };
            live.extend(versions.iter().filter(of_it).cloned());
        } else {
            return None;
        }
    }
    Some(live)
}

/// Remove the alias symlinks in a tool's install directory whose target no longer exists. mise
/// writes `latest`, `2` and `2.1` beside the version they name, so removing that version leaves
/// links to nothing, and a `mise which` following one reports a path rather than an absence. The
/// directory is the one `tool` was opened on, whatever its name has become since.
fn drop_dangling_aliases(tool: &OwnedFd) {
    let tool_dir = PathBuf::from(format!("/proc/self/fd/{}", tool.as_raw_fd()));
    let Ok(entries) = std::fs::read_dir(&tool_dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let is_link = std::fs::symlink_metadata(&path)
            .map(|m| m.file_type().is_symlink())
            .unwrap_or(false);
        if is_link && !path.exists() {
            let _ = std::fs::remove_file(&path);
        }
    }
}

/// One entry `sbx app prune --drop` or `--reset` would take (or took) from a home.
pub(crate) struct DroppedEntry {
    /// The entry's path relative to the home.
    pub(crate) rel: String,
    /// On-disk size of the tree that was (or would be) freed.
    pub(crate) bytes: u64,
}

/// Remove the entries `rels` names from `home` — `sbx app prune --drop`.
///
/// Nothing about a name is interpreted. What a directory holds is the reader's to judge, which is
/// the same reason `sbx app show` lists a home rather than sorting it: an app's own data and a
/// package manager's downloads sit side by side under one parent and are told apart by nothing a
/// name reveals. So this removes what it is told to, and the safety is in the caller asking twice
/// rather than in a rule about which names are safe.
///
/// A name is admitted from where it resolves: one climbing out with `..`, one whose parent the cage
/// replaced with a link, and a link that leads out of the home are skipped rather than followed. A
/// name that does not exist reports nothing, which is not an error — a home that never held it is
/// the ordinary case. A link admitted is an entry of its own, one that leads nowhere included: its
/// size is the link's, and what it points at stays unless it is named too.
///
/// Admission is not what confines the removal, though. A `rel` reaching a nested entry
/// (`.local/share/pnpm`) has components above it the cage owns, the entry is *sized* before it is
/// taken, and a name re-resolved after that walk is a name the cage has had a walk's worth of time
/// to move. So the directory holding each entry is opened through [`open_beneath`] **before**
/// anything is sized, and the removal goes through that descriptor.
///
/// A name nested inside another named entry is dropped from the list, because the sizes come from
/// one walk and a part inside a part would be counted by neither correctly. The outer one removes
/// it anyway. So is one inside what `swept` holds, and what `swept` holds inside a named entry is
/// left out of its size: an earlier step reported both. What went, or would, is added to it.
///
/// What an earlier removal set aside and did not finish with ([`remove_whole`]) is taken too, in the
/// directories the names are in: the name it went by is gone, so asking again would find nothing.
pub(crate) fn drop_home_entries(
    home: &Path,
    rels: &[String],
    apply: bool,
    swept: &mut Swept,
) -> Taken<DroppedEntry> {
    let mut failed = Vec::new();
    // What is not there is nothing to take; anything else that stops the look is said.
    let mut there = |looked: io::Result<PathBuf>, at: &Path| match looked {
        Ok(path) => Some(path),
        Err(e) => {
            if !matches!(
                e.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
            ) {
                failed.push(unreadable(at, e));
            }
            None
        }
    };
    let Some(real_home) = there(home.canonicalize(), home) else {
        return Taken {
            gone: Vec::new(),
            failed,
        };
    };
    let mut admitted = Vec::new();
    let mut parents = BTreeSet::new();
    for rel in rels {
        let (Some(parent), Some(name)) = (Path::new(rel).parent(), Path::new(rel).file_name())
        else {
            continue;
        };
        let at = home.join(parent);
        let Some(at) = there(at.canonicalize(), &at) else {
            continue;
        };
        let path = at.join(name);
        let leads_out = path
            .canonicalize()
            .is_ok_and(|to| !to.starts_with(&real_home));
        if !at.starts_with(&real_home) {
            continue;
        }
        parents.insert((parent, at));
        if leads_out {
            continue;
        }
        if path
            .strip_prefix(&real_home)
            .is_ok_and(|rel| swept.covers(rel))
        {
            continue;
        }
        if there(path.symlink_metadata().map(|_| path.clone()), &path).is_some() {
            admitted.push((rel, parent, path, name));
        }
    }
    let mut named: Vec<Named> = Vec::new();
    for (rel, parent, path, name) in admitted {
        let opened = open_beneath(home, parent);
        let Some(dir) = swept_dir(opened, &home.join(parent), &mut failed) else {
            continue;
        };
        named.push(Named {
            rel: rel.clone(),
            path,
            dir: std::rc::Rc::new(dir),
            name: name.to_owned(),
        });
    }
    for (parent, at) in parents {
        let Ok(dir) = open_beneath(home, parent).map(std::rc::Rc::new) else {
            continue;
        };
        let held = directories_in(Path::new(&format!("/proc/self/fd/{}", dir.as_raw_fd())));
        let names = held.iter().filter_map(|path| path.file_name());
        named.extend(names.filter(|name| is_set_aside(name)).map(|name| Named {
            rel: parent.join(name).to_string_lossy().into_owned(),
            path: at.join(name),
            dir: std::rc::Rc::clone(&dir),
            name: name.to_owned(),
        }));
    }
    // Shallowest first, so the nested-inside check below keeps the outer entry.
    named.sort_by(|a, b| a.path.cmp(&b.path));
    let mut kept: Vec<Named> = Vec::new();
    for entry in named {
        if kept.iter().any(|other| entry.path.starts_with(&other.path)) {
            continue;
        }
        kept.push(entry);
    }
    remove_named(&real_home, kept, apply, failed, swept)
}

/// Remove everything a home holds, leaving the home itself — `sbx app prune --reset`.
///
/// Nothing is spared, including the app's configuration and its login state. That is the verb: what
/// survives is what the app *declares*, and the next launch builds the home again from it. Removing
/// the declaration too is `sbx app rm --purge`, which is a different question.
///
/// An entry holding nothing is reported all the same, unlike in
/// [`super::inspect::home_composition`], which drops it: there the zero says the entry is not worth
/// a line, here it says the entry goes.
///
/// A home that is there and cannot be listed is a failure, never an empty one.
pub(crate) fn reset_home(home: &Path, apply: bool) -> Taken<DroppedEntry> {
    let mut taken = Taken::nothing();
    // The home is listed and emptied through one descriptor, opened before the sizing walk. Every
    // name here is a single component, so what a name could reach is not the exposure — the exposure
    // is the entry itself being renamed away and a link left in its place while the sizing runs, and
    // a descriptor plus `unlinkat` is what that cannot move.
    let opened = open_beneath(home, Path::new("")).and_then(|dir| {
        let listing = PathBuf::from(format!("/proc/self/fd/{}", dir.as_raw_fd()));
        Ok((home.canonicalize()?, std::fs::read_dir(listing)?, dir))
    });
    let (real_home, entries, dir) = match opened {
        Ok(opened) => opened,
        Err(e) => {
            if e.kind() != io::ErrorKind::NotFound {
                taken.failed.push(unreadable(home, e));
            }
            return taken;
        }
    };
    let mut names: Vec<OsString> = Vec::new();
    for entry in entries {
        match entry {
            Ok(entry) => names.push(entry.file_name()),
            Err(e) => taken.failed.push(unreadable(home, e)),
        }
    }
    names.sort();
    let dir = std::rc::Rc::new(dir);
    let named = names
        .into_iter()
        .map(|name| Named {
            // The cage chose this name, and the report prints it; the removal goes by `name`.
            rel: crate::sandbox::sanitize(&name.to_string_lossy()),
            path: real_home.join(&name),
            dir: std::rc::Rc::clone(&dir),
            name,
        })
        .collect();
    remove_named(
        &real_home,
        named,
        apply,
        taken.failed,
        &mut Swept::default(),
    )
}

/// One entry a removal was asked for, resolved both ways it has to be.
struct Named {
    /// The name to report it under: as the caller wrote it for `--drop`, filtered for display for
    /// `--reset`, whose names the cage wrote.
    rel: String,
    /// Where its size is read from. Sizing removes nothing, so it stays a path: a component swapped
    /// under it costs a miscounted byte, never a deletion somewhere else.
    path: PathBuf,
    /// The directory holding the entry, opened before any sizing, and the entry's own name in it.
    /// The removal goes through these two and never through `path`. The entries of one directory
    /// share its descriptor: a home can hold more of them than a process may have files open.
    dir: std::rc::Rc<OwnedFd>,
    name: OsString,
}

/// The removal both entry points share: size the whole set in one walk, then take each and report
/// only what actually went, beside what did not, which is added to `failed`.
///
/// One walk rather than one per entry, so a file linked into two of them is counted once: two
/// entries of a home may share a file, and sizing them apart would report those bytes twice. That
/// walk is also the window this is written around — it is why each entry arrives holding a
/// descriptor rather than a name to be resolved again once the walk is done.
///
/// The steps of [`remove_whole`] are each taken for the whole set before the next, so that the names
/// of a directory are flushed once: a flush waits for the disk, and a cage may have made a home of
/// many thousand entries.
///
/// What `swept` holds is left out of the sizes, and what went, or would, is added to it.
fn remove_named(
    root: &Path,
    named: Vec<Named>,
    apply: bool,
    mut failed: Vec<io::Error>,
    swept: &mut Swept,
) -> Taken<DroppedEntry> {
    let paths: Vec<PathBuf> = named.iter().map(|entry| entry.path.clone()).collect();
    let already = swept.inside(Path::new(""), root);
    let (_, sizes) = tree_usage_parts_without(root, &paths, &already);
    let mut left = Vec::new();
    if apply {
        left.extend(
            named
                .iter()
                .map(|entry| leave_name(&entry.dir, &entry.name)),
        );
        let mut flushed = BTreeSet::new();
        for entry in &named {
            if flushed.insert(entry.dir.as_raw_fd()) {
                flush_names(&entry.dir);
            }
        }
    }
    let mut left = left.into_iter();
    let mut gone = Vec::new();
    for (entry, size) in named.into_iter().zip(sizes) {
        let removed = match left.next() {
            Some(aside) => aside.and_then(|aside| remove_left(&entry.dir, &entry.name, &aside)),
            None => Ok(()),
        };
        if let Err(e) = removed {
            failed.push(unremoved(&entry.rel, e));
            continue;
        }
        if let Ok(rel) = entry.path.strip_prefix(root) {
            swept.0.push(rel.to_path_buf());
        }
        gone.push(DroppedEntry {
            rel: entry.rel,
            bytes: size.bytes,
        });
    }
    Taken { gone, failed }
}

/// Remove from the mise `config.toml` of `home` every `[tools]` entry whose token the app does not
/// declare, leaving the declared ones (and any other section) untouched. Nothing to do, and `Ok`,
/// when the file is absent, is not TOML, has no `[tools]`, or keeps every entry. The file is
/// machine-generated by `mise use`, so a reserialize loses no meaningful formatting.
///
/// The cage writes `.config/mise/`, so that directory is opened by [`open_beneath`] from the home,
/// following nothing, and the file is read and replaced through its descriptor: read by
/// [`super::inspect::read_cage_file`], which takes nothing but a bounded regular file, and replaced
/// by [`super::atomicfile::write_atomic`], a new file written beside it and renamed over it. A link
/// the cage puts on the way, before the pass or during it, never has a file of the host written,
/// and a write that fails part way leaves the old file whole. A directory or file that is not what
/// the cage's mise leaves is an error, as is a failed write.
fn prune_mise_config(home: &Path, declared: &[&str]) -> io::Result<()> {
    let dir = match open_beneath(home, Path::new(".config/mise")) {
        Ok(dir) => dir,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
    };
    let file = super::cagedir::entry(&dir, std::ffi::OsStr::new("config.toml"))?;
    let Some(body) = super::inspect::read_cage_file(&file, super::inspect::CAGE_MISE_CONFIG_CAP)?
    else {
        return Ok(());
    };
    let Some(mut doc) = String::from_utf8(body)
        .ok()
        .and_then(|body| body.parse::<toml::Table>().ok())
    else {
        return Ok(());
    };
    let Some(toml::Value::Table(tools)) = doc.get_mut("tools") else {
        return Ok(());
    };
    let before = tools.len();
    let tool = |token: &str| super::inspect::mise_key(&super::packages::mise_tool_key(token));
    let keep: Vec<String> = declared.iter().map(|d| tool(d)).collect();
    tools.retain(|key, _| keep.contains(&tool(key)));
    if tools.len() == before {
        return Ok(());
    }
    let out = toml::to_string(&doc).map_err(io::Error::other)?;
    super::atomicfile::write_atomic(&file, out.as_bytes())
}

/// The state of one project tree, for `sbx path`'s per-project annotation. The non-destructive,
/// finer-grained counterpart of [`reap_dead_projects`] (which folds `Live` and `Idle` into "keep"):
/// `Live` (a running session holds it), `Idle` (no session, the marker points at a project
/// directory that still exists), `Dead` (the marker points at a gone path — reclaimable by
/// `sbx projects rm --dead`), or `Markerless` (no marker — a pre-marker orphan, identity unknown).
///
/// `sbx gc` is deliberately not the verb named here: it sweeps the shared store and the runtime
/// dirs, and leaves a per-project tree alone whatever its state, because a tree carries a project's
/// own home and store rather than reproducible cache. Reclaiming one is always an explicit
/// `sbx projects rm`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum TreeState {
    Live,
    Idle,
    Dead,
    Markerless,
    /// The registry could not be read, so liveness is not known for any tree. Distinct from `Idle`,
    /// which is a *finding* — that no session holds this tree — and would be a claim nothing
    /// checked. A verb that deletes on this distinction refuses instead of acting on it.
    Unknown,
    /// The tree's marker is there and cannot be read, or names no usable path, so which project it
    /// belongs to is unknown; or the project it names cannot be looked at, so whether it is gone is
    /// ([`Unjudged`]). Distinct from `Markerless`, a tree that predates the marker: no sweep removes
    /// this one.
    Unreadable,
}

impl TreeState {
    /// The short tag rendered beside a project's path by `sbx path`.
    pub(crate) fn label(self) -> &'static str {
        match self {
            TreeState::Live => "live",
            TreeState::Idle => "idle",
            TreeState::Dead => "dead",
            TreeState::Markerless => "markerless",
            TreeState::Unknown => "unknown",
            TreeState::Unreadable => "unreadable",
        }
    }
}

/// Written as its [`label`](TreeState::label), the same word the text listings print.
impl serde::Serialize for TreeState {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.label())
    }
}

/// A project tree's classification plus the last time it was touched, for `sbx path`'s per-project
/// annotation. `last_used` is the marker file's mtime when present (the last launch, since the
/// marker is rewritten each seed), else the tree directory's mtime — the best available proxy for
/// "when was this last used". `UNIX_EPOCH` is the fallback when even the dir's mtime is unreadable.
/// `project_path` is the canonical project path the marker records, when there is a marker — the
/// answer to "which project does this id belong to?" For a markerless tree it is `None` (unknown).
#[derive(Clone, Debug)]
pub(crate) struct TreeClassification {
    pub(crate) state: TreeState,
    pub(crate) last_used: std::time::SystemTime,
    pub(crate) project_path: Option<PathBuf>,
}

/// Classify one project tree non-destructively — the read-only counterpart of the reap decision.
/// `live_ids` is the set of project ids a running session holds (the same set [`reap_dead_projects`]
/// uses to guard a live tree), so a tree in use now reads `Live` rather than its marker-based state.
/// The marker is always read (when present) for `project_path`, so a `Live` tree still reports which
/// project it belongs to — the marker was written at the launch that is now live.
pub(crate) fn classify_tree(dir: &Path, live_ids: Option<&BTreeSet<String>>) -> TreeClassification {
    let id = dir.file_name().and_then(|n| n.to_str());
    let marker = dir.join(super::projectstore::PROJECT_MARKER);
    let last_used = mtime_of(&marker)
        .or_else(|| mtime_of(dir))
        .unwrap_or(std::time::SystemTime::UNIX_EPOCH);
    let recorded = read_marker(dir);
    // `None` is not an empty set. Without the registry every branch below would report a tree as
    // unheld, which is the one thing that was never checked.
    let state = match live_ids {
        None => TreeState::Unknown,
        Some(live) if id.is_some_and(|id| live.contains(id)) => TreeState::Live,
        Some(_) => match &recorded {
            Err(_) => TreeState::Unreadable,
            Ok(Some(path)) => match project_is_gone(path) {
                Ok(true) => TreeState::Dead,
                Ok(false) => TreeState::Idle,
                Err(_) => TreeState::Unreadable,
            },
            Ok(None) => TreeState::Markerless,
        },
    };
    let project_path = recorded.ok().flatten();
    TreeClassification {
        state,
        last_used,
        project_path,
    }
}

/// A file's mtime, if it exists and the metadata reads. `symlink_metadata` so a symlinked marker
/// reports the link's time, not its target's — a marker is a regular file in practice, so this
/// only matters as defense-in-depth.
fn mtime_of(path: &Path) -> Option<std::time::SystemTime> {
    std::fs::symlink_metadata(path)
        .ok()
        .and_then(|m| m.modified().ok())
}

/// Whether a recorded project `path` is gone in the way that makes its tree a reclamation
/// candidate: the path itself is absent, but its parent directory still exists. The parent check is
/// a cheap guard that keeps a tree when even the project's *parent* directory has also vanished — a
/// sign a whole enclosing structure (a workspace or an entire mount tree) was removed, not just one
/// project. It does **not** reliably detect an unmounted filesystem: a mountpoint directory usually
/// persists when its filesystem is detached, so a project beneath it has an absent path but a
/// present parent, and would be treated as gone. The dry-run default — the user sees the path listed
/// before `--prune` — is the real backstop for that case.
///
/// A project that is there and cannot be looked at is an error, not an absence: under a directory
/// closed to this user, or on a mount whose server does not answer, the tree holds the homes of a
/// project in use.
fn project_is_gone(path: &Path) -> io::Result<bool> {
    let looked_at = |path: &Path| match std::fs::metadata(path) {
        Ok(meta) => Ok(Some(meta)),
        Err(e)
            if matches!(
                e.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
            ) =>
        {
            Ok(None)
        }
        Err(e) => Err(e),
    };
    // The filesystem root has no parent — never treat it as a deleted project.
    let Some(parent) = path.parent() else {
        return Ok(false);
    };
    Ok(looked_at(path)?.is_none() && looked_at(parent)?.is_some_and(|meta| meta.is_dir()))
}

/// Remove a directory tree, forcing each directory writable first. The nix store leaves its path
/// directories read-only (`0555`), so a plain `remove_dir_all` cannot unlink their entries; this
/// chmods each directory owner-writable before reading it. Symlinks are unlinked, never followed.
///
/// Below the root, the walk is [`remove_child`]'s: every directory is opened from the descriptor of
/// the one holding it, so the tree may be one a cage can still write. The runtime sweep removes the
/// portal's and the forwarder's directories, both bound read-write into a cage that can outlive its
/// launcher, and a walk that re-resolved `sub/…` by path would follow a `sub` swapped for a link
/// between checking it and reading it. Above the root, nothing is checked: the components leading
/// to `path` are resolved by path, so they must be directories no cage writes.
///
/// **Including the one it is handed.** `set_permissions` and `read_dir` both resolve the path they
/// are given, so a symlink passed as the root would send the whole recursive removal to wherever it
/// points. The callers do not close that, since some guard the root with nothing, or with an
/// `is_dir` or an `exists` that follow. A guarantee this function states is a guarantee it has to
/// hold, whichever caller reaches it.
///
/// A symlink root is therefore *unlinked*, which is what "never followed" means for an entry, and
/// reported as done: what the caller asked to remove is gone, and nothing outside was touched.
pub(crate) fn force_remove_dir_all(path: &Path) -> io::Result<()> {
    remove_tree(path, |root| empty_dir(root, &[]))
}

/// [`force_remove_dir_all`] for a tree some other program reads by the names in it: every directory
/// the root holds leaves its name ([`set_entries_aside`]) before the first of them is emptied. A
/// removal is thousands of steps, and one that fails or is cut short part-way then leaves nothing
/// half-emptied where it would be taken for whole. What it leaves is removed by
/// [`sweep_set_aside`], or by the next removal of the same tree. The renames are flushed before
/// anything is removed, so a power cut cannot keep a removal and lose the rename it followed.
///
/// The entries of the root named in `last` keep their names, and are unlinked after every other one,
/// in that order. A lock file the caller holds for the removal stays where whoever opens it meets
/// that hold and waits, until nothing else is left to remove.
fn set_aside_and_remove(path: &Path, last: &[&std::ffi::OsStr]) -> io::Result<()> {
    remove_tree(path, |root| {
        set_entries_aside(root)?;
        super::atomicfile::sync_dir(&made_writable(root));
        empty_dir(root, last)
    })
}

/// Remove the tree `path`, its root opened once and handed to `empty`, which takes what it holds.
/// The rest of [`force_remove_dir_all`]'s promise about the root is kept here.
fn remove_tree(path: &Path, empty: impl FnOnce(&OwnedFd) -> io::Result<()>) -> io::Result<()> {
    use std::os::unix::ffi::OsStrExt;

    // `symlink_metadata` is the lstat: it reads the link itself where `metadata` would read its
    // target. A root that does not exist at all falls through, so the error comes from the open
    // and says what it always said. A link swapped in after the lstat fails that open, which
    // refuses one at the last component.
    if let Ok(meta) = std::fs::symlink_metadata(path)
        && meta.file_type().is_symlink()
    {
        return std::fs::remove_file(path);
    }
    let root = std::ffi::CString::new(path.as_os_str().as_bytes()).map_err(io::Error::other)?;
    empty(&open_dir_handle(None, &root)?)?;
    std::fs::remove_dir(path)
}

/// Take every directory the directory `dir` holds from its name, by a rename within `dir`
/// ([`move_up`]). A file is left where it is, a lock its holder counts on among them: removing it is
/// one step.
///
/// The first that stays at its name, a mount point for one, is an error that names it, and no
/// directory has lost anything by then: each is whole, at its name or aside.
fn set_entries_aside(dir: &OwnedFd) -> io::Result<()> {
    use std::os::unix::ffi::OsStrExt;
    let names = std::fs::read_dir(made_writable(dir))?
        .map(|entry| entry.map(|e| e.file_name()))
        .collect::<io::Result<Vec<_>>>()?;
    for name in names {
        let entry = std::ffi::CString::new(name.as_bytes()).map_err(io::Error::other)?;
        if is_dir_at(dir, &entry)? {
            move_up(dir, &entry, dir).map_err(|e| {
                let name = crate::diag::visible(&name.to_string_lossy());
                io::Error::new(e.kind(), format!("cannot set `{name}` aside: {e}"))
            })?;
        }
    }
    Ok(())
}

/// What the name [`move_up`] gives an entry begins with, before the number it draws.
const SET_ASIDE: &str = ".sbx-removing-";

/// Whether `name` is one [`move_up`] gives.
pub(super) fn is_set_aside(name: &std::ffi::OsStr) -> bool {
    name.to_str()
        .and_then(|name| name.strip_prefix(SET_ASIDE))
        .is_some_and(|drawn| drawn.len() == 32 && drawn.bytes().all(|b| b.is_ascii_hexdigit()))
}

/// What removals cut short left set aside in the project tree `tree`, and in the trees apps have in
/// it ([`set_aside_and_remove`]). Best-effort: a directory that cannot be read has none to give.
///
/// A removal holds the tree's store lock from its first rename to its last unlink, so whoever holds
/// that lock, shared or not, sees nothing a removal is still at.
fn set_aside_under(tree: &Path) -> Vec<PathBuf> {
    let mut roots = directories_in(&tree.join("apps"));
    roots.push(tree.to_path_buf());
    let entries = roots.iter().flat_map(|root| directories_in(root));
    entries
        .filter(|path| path.file_name().is_some_and(is_set_aside))
        .collect()
}

/// The directories `dir` holds, no link followed, and none when it cannot be read.
fn directories_in(dir: &Path) -> Vec<PathBuf> {
    let entries = std::fs::read_dir(dir).into_iter().flatten().flatten();
    entries
        .filter(|entry| entry.file_type().is_ok_and(|kind| kind.is_dir()))
        .map(|entry| entry.path())
        .collect()
}

/// Remove what [`set_aside_under`] finds in the project tree `tree`, for a launch that holds its
/// store lock. Said when there is any, since a store can take a while to go. Best-effort: a launch
/// beside this one may be removing the same.
pub(crate) fn sweep_set_aside(tree: &Path) {
    let left = set_aside_under(tree);
    if !left.is_empty() {
        crate::diag::note("removing what an unfinished removal left of this project's tree");
    }
    for left in left {
        let _ = force_remove_dir_all(&left);
    }
}

/// Sweep — or, in a dry run, list — what removals cut short left set aside in every project's tree
/// and in every app's global one, with the bytes each gives back. For the trees nothing launches in
/// any more: a launch sweeps its own project's ([`sweep_set_aside`]).
///
/// A tree whose lock is held is passed over: a removal may be at it, or a launch sweeping it. The
/// lock is the one the removal of such a tree holds, a project's store lock or the writer guard of
/// an app's channel lock, and is not made where it is not there. What stays is not counted, as in
/// [`sweep_distro_trees`].
pub(crate) fn sweep_all_set_aside(data_dir: &Path, prune: bool) -> Vec<(PathBuf, u64)> {
    use super::projectstore::{Attempt, STORE_LOCK, try_flock_there};
    let projects = directories_in(&data_dir.join("projects"))
        .into_iter()
        .map(|tree| (tree.join(STORE_LOCK), tree));
    let apps = directories_in(&data_dir.join("apps"))
        .into_iter()
        .map(|tree| (crate::store::app_channel_guard(&tree), tree));
    let mut freed = Vec::new();
    for (lock, tree) in projects.chain(apps) {
        // Looked for before the lock is taken, so that a tree with nothing to sweep keeps no launch
        // waiting, and again under it.
        if set_aside_under(&tree).is_empty() {
            continue;
        }
        let held = try_flock_there(&lock);
        if !matches!(held, Ok(Attempt::Held(_) | Attempt::Gone)) {
            continue;
        }
        for left in set_aside_under(&tree) {
            let bytes = tree_size(&left);
            if !prune || force_remove_dir_all(&left).is_ok() {
                freed.push((left, bytes));
            }
        }
    }
    freed
}

/// Take everything the directory `dir` holds, leaving the directory itself: [`force_remove_dir_all`]
/// minus its last step, which each caller takes its own way (`rmdir` on the root it opened, or
/// `unlinkat` from the parent's descriptor in [`remove_child`]).
///
/// Each directory is made owner-writable and listed through `/proc/self/fd/<n>`, which names the
/// inode its handle holds rather than a path, and each entry is removed from that handle: a file
/// by `unlinkat`, a directory opened from it with `O_NOFOLLOW`, emptied the same way, then
/// unlinked. The walk is a loop over a stack of levels on the heap, not a recursion: a cage can
/// make a tree as deep as it likes in a directory it writes, and one native stack frame per level
/// aborts the process on a stack overflow, which nothing can report. Each level holds its handle
/// open, so a directory met [`LEVELS_HELD`] levels down is moved up to `dir` and emptied from there
/// ([`move_up`]). One that cannot be moved is gone down into where it is, as far as the process may
/// open files.
///
/// `last` names entries of `dir` itself that are removed after every other one, in that order.
fn empty_dir(dir: &OwnedFd, last: &[&std::ffi::OsStr]) -> io::Result<()> {
    use std::os::unix::ffi::OsStrExt;

    /// A directory being emptied: its handle, the entries still to remove from it, and the name it
    /// has in the level above, which the root does not have (its caller removes it).
    struct Level {
        handle: OwnedFd,
        pending: Vec<std::ffi::OsString>,
        name: Option<std::ffi::CString>,
    }
    let read = |handle: OwnedFd, name: Option<std::ffi::CString>| -> io::Result<Level> {
        let pending = std::fs::read_dir(made_writable(&handle))?
            .map(|entry| entry.map(|e| e.file_name()))
            .collect::<io::Result<_>>()?;
        Ok(Level {
            handle,
            pending,
            name,
        })
    };

    let mut root = read(dir.try_clone()?, None)?;
    // Entries are taken from the end of `pending`, so those to remove last go to its front, each
    // before the one it follows.
    for last in last {
        if let Some(at) = root.pending.iter().position(|e| e == last) {
            let entry = root.pending.remove(at);
            root.pending.insert(0, entry);
        }
    }
    let mut stack = vec![root];
    while let Some(mut level) = stack.pop() {
        let Some(entry) = level.pending.pop() else {
            // Emptied: unlinked from the level above, the root left to its caller.
            if let (Some(name), Some(parent)) = (level.name, stack.last()) {
                drop(level.handle);
                unlink_at(&parent.handle, &name, true)?;
            }
            continue;
        };
        let name = std::ffi::CString::new(entry.as_bytes()).map_err(io::Error::other)?;
        if is_dir_at(&level.handle, &name)? {
            // A link swapped in since the `fstatat` fails this open rather than being followed.
            let handle = open_dir_handle(Some(&level.handle), &name)?;
            if stack.len() >= LEVELS_HELD {
                // Moving a directory writes the `..` it holds, which its own mode must allow.
                made_writable(&handle);
                if let Ok(name) = move_up(&level.handle, &name, dir) {
                    stack[0].pending.push(name);
                    stack.push(level);
                    continue;
                }
            }
            let below = read(handle, Some(name))?;
            stack.push(level);
            stack.push(below);
        } else {
            unlink_at(&level.handle, &name, false)?;
            stack.push(level);
        }
    }
    Ok(())
}

/// The levels [`empty_dir`] holds open at once, a descriptor each: more than the trees people and
/// programs make have, and far fewer than the files any process may open.
const LEVELS_HELD: usize = 128;

/// Make the directory `handle` holds writable by its owner, as far as this user may, and return the
/// path that names it by that handle.
fn made_writable(handle: &OwnedFd) -> PathBuf {
    use std::os::unix::fs::PermissionsExt;
    let held = PathBuf::from(format!("/proc/self/fd/{}", handle.as_raw_fd()));
    // `chmod` through the descriptor's own entry acts on the inode it holds, where `fchmod` refuses
    // an `O_PATH` handle.
    let _ = std::fs::set_permissions(&held, std::fs::Permissions::from_mode(0o700));
    held
}

/// Move the entry `name` of the directory `from` into `to` and return the name it has there. An
/// error leaves it where it is, on another filesystem for one. Both ends are resolved from a
/// handle and no link is followed, so what a cage swaps in meanwhile is moved as the entry it is.
/// The name is drawn at random and tried once: one that could be told beforehand would be taken by a
/// cage that still writes there.
fn move_up(from: &OwnedFd, name: &std::ffi::CStr, to: &OwnedFd) -> io::Result<std::ffi::OsString> {
    use aws_lc_rs::rand::{SecureRandom as _, SystemRandom};
    let mut drawn = [0; 16];
    SystemRandom::new()
        .fill(&mut drawn)
        .map_err(|_| io::Error::other("no random number could be drawn"))?;
    let up = format!("{SET_ASIDE}{:032x}", u128::from_ne_bytes(drawn));
    let target = std::ffi::CString::new(up.as_str()).map_err(io::Error::other)?;
    // SAFETY: both descriptors are live directories and both names are NUL-terminated and valid for
    // the call.
    let done = unsafe {
        libc::renameat(
            from.as_raw_fd(),
            name.as_ptr(),
            to.as_raw_fd(),
            target.as_ptr(),
        )
    };
    if done == 0 {
        Ok(up.into())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// What a tree occupies on disk: its allocated bytes and the number of distinct inodes it holds.
///
/// Both figures are what the host filesystem actually spends, so both count a **hardlinked file
/// once**, however many links point at it — the `du` semantic. That matters everywhere in sbx: a
/// nix store deduplicates identical files into `.links`, so summing per directory entry would
/// report roughly twice the truth for any optimised store.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(crate) struct TreeUsage {
    /// Allocated bytes, from each file's block count (so a sparse file counts what it occupies,
    /// not its apparent length).
    pub(crate) bytes: u64,
    /// Distinct inodes — the metric an inode-bounded filesystem (ext4 sizes its table at mkfs)
    /// actually runs out of.
    pub(crate) inodes: u64,
    /// Entries the walk could not read — a directory it could not list, an entry it could not
    /// examine, a tree nested deeper than a path can name — whose bytes and inodes are missing from
    /// the two figures above. An entry that vanished during the walk is not one of them: it no
    /// longer holds anything.
    pub(crate) unreadable: u64,
}

/// The on-disk usage of a tree — allocated bytes and distinct inodes — walked once.
///
/// Symlinks are not followed. Best-effort: an unreadable entry is skipped rather than failing the
/// report, and counted in [`TreeUsage::unreadable`] so the report can say its figures fall short. A
/// file with several links is counted once per call, tracked by `(dev, ino)`; the set
/// only ever holds multiply-linked files, so it stays small on a tree with none. Per-call dedup is
/// the correct scope here because sbx's trees never share inodes with one another: hardlinking the
/// shared store into a project store was rejected by design (a same-uid write would reach through
/// the link and corrupt the shared copy), the seed is a reflink-or-copy that yields fresh inodes,
/// and a nix store's `.links` pool lives under its own store root.
///
/// **Not reflink-aware**: a copy-on-write file reports its full block count even when it shares
/// every extent with another tree, because `st_blocks` does not see extent sharing (`du` has the
/// same blind spot) and asking the extents takes an open and a query per file. On a filesystem
/// with reflink the per-tree figures are therefore an upper bound, and their sum can exceed what
/// the filesystem reports as used.
///
/// **Nor compression-aware**, for the same reason and with the same effect: `st_blocks` counts what
/// a file occupies before its extents are compressed, so on a compressing volume a tree reports
/// more than removing it frees. Neither gap is measurable from here, which is why a verb printing
/// these figures carries [`SIZE_CAVEAT`] rather than adjusting them. [`super::extents`] reads what
/// a block count cannot, for the reports that ask for it.
pub(crate) fn tree_usage(path: &Path) -> TreeUsage {
    tree_usage_without(path, &[])
}

/// [`tree_usage`] with the subtrees `without` names, by the paths the walk meets them at, left out.
fn tree_usage_without(path: &Path, without: &[PathBuf]) -> TreeUsage {
    tree_usage_beside(path, without, &mut HashSet::new())
}

/// The bytes the trees `paths` take together, a file linked into several of them counted once.
pub(crate) fn trees_size(paths: impl Iterator<Item = PathBuf>) -> u64 {
    let mut seen = HashSet::new();
    paths
        .map(|path| tree_usage_beside(&path, &[], &mut seen).bytes)
        .sum()
}

/// [`tree_usage_without`], with the multiply-linked files already counted in `seen`, which the ones
/// met here are added to.
fn tree_usage_beside(
    path: &Path,
    without: &[PathBuf],
    seen: &mut HashSet<(u64, u64)>,
) -> TreeUsage {
    use std::os::unix::fs::MetadataExt;
    let mut usage = TreeUsage::default();
    // The root counts as part of what the tree occupies — removing the tree removes it too.
    let root = match path.symlink_metadata() {
        Ok(root) => root,
        Err(e) => {
            usage.unreadable += unread(&e);
            return usage;
        }
    };
    if !root.is_dir() && root.nlink() > 1 && !seen.insert((root.dev(), root.ino())) {
        return usage;
    }
    usage.bytes += root.blocks() * 512;
    usage.inodes += 1;
    // A root that is not a directory is what it is and nothing more. The check is on the link's own
    // metadata, so a symlink handed in here reports the link rather than the tree it points at:
    // `read_dir` resolves it, and a caller sizing what a removal will free would otherwise be told
    // the target's figures for an entry whose removal only unlinks the name.
    if !root.is_dir() {
        return usage;
    }
    let skip = without.iter().map(PathBuf::as_path).collect();
    accumulate_usage(path, &skip, seen, &mut usage);
    usage
}

/// The on-disk usage of a tree with the usage of named subtrees broken out of it, in **one** walk.
///
/// Every `parts` entry must be a path inside `root`. Each comes back with the figures
/// [`tree_usage`] would report for that subtree alone, and the total is what [`tree_usage`] would
/// report for the whole tree — so a caller that wants both a tree and a breakdown of it does not
/// lstat the nested part twice (a seeded nix store and a mise pool are 10^4–10^5 inodes each). The
/// remainder a caller derives as `total - parts` is exact rather than a difference of independently
/// deduplicated figures, because the hardlink set is shared across the whole walk.
///
/// A part that does not exist reports zero. A part that cannot be examined reports itself unreadable
/// and is left to the walk of the rest, which meets it where [`tree_usage`] would: every entry is
/// read by one walk only, so the total's unreadable count is the whole tree's as well. A part nested
/// inside another part is not supported: the two would each count the shared entries once, and the
/// total would count them once.
pub(crate) fn tree_usage_parts(root: &Path, parts: &[PathBuf]) -> (TreeUsage, Vec<TreeUsage>) {
    tree_usage_parts_without(root, parts, &[])
}

/// [`tree_usage_parts`] with the subtrees `without` names left out, of the parts and of the total.
fn tree_usage_parts_without(
    root: &Path,
    parts: &[PathBuf],
    without: &[PathBuf],
) -> (TreeUsage, Vec<TreeUsage>) {
    use std::os::unix::fs::MetadataExt;
    let mut total = TreeUsage::default();
    let mut split = vec![TreeUsage::default(); parts.len()];
    // The root counts as part of what the tree occupies — removing the tree removes it too.
    let meta = match root.symlink_metadata() {
        Ok(meta) => meta,
        Err(e) => {
            total.unreadable += unread(&e);
            return (total, split);
        }
    };
    total.bytes += meta.blocks() * 512;
    total.inodes += 1;
    let mut seen = HashSet::new();
    let mut skip: HashSet<&Path> = without.iter().map(PathBuf::as_path).collect();
    // The named subtrees first, each into its own figures, so a part reports exactly what it would
    // have on its own; the walk of the rest then skips them rather than visiting them again.
    let mut walked: Vec<&Path> = Vec::new();
    for (usage, part) in split.iter_mut().zip(parts) {
        let part_meta = match part.symlink_metadata() {
            Ok(part_meta) => part_meta,
            Err(e) => {
                usage.unreadable += unread(&e);
                continue;
            }
        };
        usage.bytes += part_meta.blocks() * 512;
        usage.inodes += 1;
        // Descended into only when the part is a directory in its own right — a part that is a
        // symlink is sized as the link, for the reason [`tree_usage`] gives for its root.
        if part_meta.is_dir() {
            accumulate_usage(part, &skip, &mut seen, usage);
        }
        total.bytes += usage.bytes;
        total.inodes += usage.inodes;
        total.unreadable += usage.unreadable;
        walked.push(part);
    }
    skip.extend(walked);
    // ...and the rest of the tree, skipping the parts already accounted for above.
    if meta.is_dir() {
        accumulate_usage(root, &skip, &mut seen, &mut total);
    }
    (total, split)
}

/// What an error met by a size walk adds to [`TreeUsage::unreadable`]: one entry whose figures are
/// missing, unless the entry vanished since it was listed and so holds nothing any longer.
fn unread(e: &io::Error) -> u64 {
    u64::from(e.kind() != io::ErrorKind::NotFound)
}

/// Add up everything under the directory `path` into `usage`, `skip` aside. That is a set, looked up
/// for each entry met: it may name every entry of a home, whose number a cage chooses.
///
/// The directories still to list are held on the heap rather than in a native frame each: the walk
/// descends into trees a cage writes, whose depth it does not choose, and one frame per level
/// overran the stack of a thread that is not the main one (2 MiB by default) on a chain of two
/// thousand directories. Each directory is listed to its end before the next is opened, so the
/// walk holds one descriptor whatever the depth.
fn accumulate_usage(
    path: &Path,
    skip: &HashSet<&Path>,
    seen: &mut HashSet<(u64, u64)>,
    usage: &mut TreeUsage,
) {
    use std::os::unix::fs::MetadataExt;
    let mut pending = vec![path.to_path_buf()];
    while let Some(dir) = pending.pop() {
        let entries = match std::fs::read_dir(&dir) {
            Ok(entries) => entries,
            Err(e) => {
                usage.unreadable += unread(&e);
                continue;
            }
        };
        for entry in entries {
            let entry = match entry {
                Ok(entry) => entry,
                Err(e) => {
                    usage.unreadable += unread(&e);
                    continue;
                }
            };
            let child = entry.path();
            if skip.contains(child.as_path()) {
                continue;
            }
            // A directory whose own entry cannot be examined cannot be listed either, so it is
            // counted once here rather than descended into.
            let m = match child.symlink_metadata() {
                Ok(m) => m,
                Err(e) => {
                    usage.unreadable += unread(&e);
                    continue;
                }
            };
            // Only a multiply-linked file can be reached twice, so only those need remembering.
            if !m.is_dir() && m.nlink() > 1 && !seen.insert((m.dev(), m.ino())) {
                continue;
            }
            usage.bytes += m.blocks() * 512;
            usage.inodes += 1;
            if m.is_dir() {
                pending.push(child);
            }
        }
    }
}

/// The on-disk size of a tree in bytes — [`tree_usage`] with the inode count dropped.
pub(crate) fn tree_size(path: &Path) -> u64 {
    tree_usage(path).bytes
}

/// What removing a project tree gives back, for every surface that names that figure: `sbx
/// projects` lists it, `show` reports it, and `rm` announces it.
///
/// The answer turns on how the tree's store was seeded. Seeding reflinks each path from the shared
/// store where the filesystem supports it and copies it where it does not (`projectstore`), and
/// the two differ by the whole store: a reflinked store shares its data extents with the shared
/// one, so removing it returns only what was built in the tree, while a copied store returns every
/// byte it holds. The seed records which it did ([`super::projectstore::seed_mode`]); a tree seeded
/// before that record was kept falls back on the filesystem's verdict, probed at most once per
/// reader and only when such a tree is met, and a probe that cannot run counts the whole tree, the
/// upper bound. File data only: the metadata the filesystem keeps for the tree's inodes is freed
/// too and is not counted.
pub(crate) struct Reclaim {
    /// The store path names the shared store holds.
    shared: std::collections::HashSet<OsString>,
    /// Where the project trees live, for the fallback probe.
    projects_dir: PathBuf,
    /// The fallback verdict, probed on the first tree that has no record.
    probed: std::cell::OnceCell<bool>,
}

impl Reclaim {
    /// Read the shared store's names. Nothing is probed yet.
    pub(crate) fn for_layout(layout: &crate::store::Layout) -> Self {
        Reclaim {
            shared: super::inspect::shared_store_names(&layout.store_dir()),
            projects_dir: layout.data_dir().join("projects"),
            probed: std::cell::OnceCell::new(),
        }
    }

    /// Whether the tree at `dir` had its store paths cloned rather than copied: its own record, or
    /// the filesystem's verdict where it has none.
    fn cloned(&self, dir: &Path) -> bool {
        super::projectstore::seed_mode(dir).unwrap_or_else(|| {
            *self
                .probed
                .get_or_init(|| super::reflink_verdict(&self.projects_dir) == Some(true))
        })
    }

    /// What removing the tree at `dir` gives back, from figures its caller already walked:
    /// `total` for the whole tree and `seeded` for its [`seeded_store`].
    pub(crate) fn given_usage(&self, dir: &Path, total: u64, seeded: u64) -> u64 {
        if !self.cloned(dir) {
            return total;
        }
        total
            .saturating_sub(seeded)
            .saturating_add(self.built_here(dir))
    }

    /// The bytes of the tree's store paths the shared store does not have, against the names this
    /// reader holds ([`super::inspect::store_built_here_against`]).
    pub(crate) fn built_here(&self, dir: &Path) -> u64 {
        super::inspect::store_built_here_against(dir, &self.shared)
    }

    /// [`Reclaim::given_usage`] for a caller that already holds the built-here figure, so neither
    /// the shared store's names nor the built-here paths are read a second time.
    pub(crate) fn given_figures(
        &self,
        dir: &Path,
        total: u64,
        seeded: u64,
        built_here: u64,
    ) -> u64 {
        if !self.cloned(dir) {
            return total;
        }
        total.saturating_sub(seeded).saturating_add(built_here)
    }

    /// What removing the tree at `dir` gives back, walking it once.
    pub(crate) fn bytes(&self, dir: &Path) -> u64 {
        let (total, parts) = tree_usage_parts(dir, &[seeded_store(dir)]);
        self.given_usage(dir, total.bytes, parts[0].bytes)
    }
}

/// The part of the project tree at `dir` that seeding fills from the shared store: its store
/// paths, `store/nix/store`, and nothing else under `store/`.
///
/// The rest of that directory is the tree's own. `nix/var` holds the store's database, its roots
/// and its profiles, written for this tree alone and shared with nothing, so counting it as seeded
/// would leave its bytes out of what a removal gives back. Read by every figure that sets the seed
/// apart ([`Reclaim`], `sbx projects show`), and the same directory
/// [`super::inspect::store_built_here_against`] reads the built-here paths from.
pub(crate) fn seeded_store(dir: &Path) -> PathBuf {
    dir.join("store/nix/store")
}

/// Prune — or, in a dry run, list — the stale gc roots of the **shared** store, returning the root
/// directories dropped. The shared store keeps one closure per channel revision and per project, so
/// it is rooted under `<data>/gcroots/`: `base/<rev>/`, `gui/<rev>/`, `gpu/<rev>/`, and
/// `audio/<rev>/` (all four keyed by the base channel revision — a hole's userspace is provisioned
/// against the same channel as the base), `mise/<rev>/` (the engine revision), and `projects/<id>/`
/// (a project's declared `[packages]` and `nix:` tools). A rev directory not in its live set, and a
/// project directory whose runtime tree under `projects_dir` is gone, are stale: dropping the root
/// lets the following `nix-store --gc` collect the closure it held. Destructive only when
/// `prune`. The live sets must be computed *before* this runs (and after any dead-tree reap, so a
/// reaped project's pin no longer counts) — see
/// [`crate::store::live_base_revisions`] / [`live_mise_revisions`](crate::store::live_mise_revisions).
pub(crate) fn prune_shared_gcroots(
    gcroots_dir: &Path,
    projects_dir: &Path,
    live_base: &BTreeSet<String>,
    live_mise: &BTreeSet<String>,
    prune: bool,
) -> Vec<PathBuf> {
    let mut removed = Vec::new();
    // base and the gui/gpu/audio hole userspaces are all keyed by the base channel revision: a
    // hole's closure (fonts, mesa, the audio libraries) is built against the same channel as the
    // base, so a base revision leaving the live set strands every hole built for it too. The family
    // list is the one `project_keep_roots` uses, so the two cannot drift.
    for family in ["base", "gui", "gpu", "audio"] {
        prune_rev_dirs(&gcroots_dir.join(family), live_base, prune, &mut removed);
    }
    prune_rev_dirs(&gcroots_dir.join("mise"), live_mise, prune, &mut removed);

    // Per-project roots: stale once the project's runtime tree is gone (the dead-tree reaper removes
    // the tree but not these shared-store roots, so they are reclaimed here).
    if let Ok(entries) = std::fs::read_dir(super::packages::all_project_roots(gcroots_dir)) {
        for entry in entries.flatten() {
            if projects_dir.join(entry.file_name()).exists() {
                continue; // the project still exists — keep its tools rooted
            }
            // Only what went, for the reason [`prune_rev_dirs`] gives.
            if prune && force_remove_dir_all(&entry.path()).is_err() {
                continue;
            }
            removed.push(entry.path());
        }
    }
    removed
}

/// Drop each revision-keyed root under `dir` whose revision is not in `live`. The entry's name is
/// the revision; one outside the live set roots a channel revision nothing references any more.
/// [`force_remove_dir_all`] removes the entry whether it is a directory of out-links or a bare
/// out-link.
fn prune_rev_dirs(dir: &Path, live: &BTreeSet<String>, prune: bool, removed: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let Some(rev) = entry.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        if live.contains(&rev) {
            continue;
        }
        // Reported only when it actually went. With `prune` off this is a plan and every candidate
        // belongs in it; with `prune` on it is a report, and a failed removal reported as one makes
        // `sbx gc` announce bytes that are still on the disk — and hides the entry that keeps
        // failing, since it is named as gone every time. The removal handles a directory or a
        // symlink and fails on a regular file, which is how a stray file where a revision belongs
        // stays for good while being announced as removed on every run.
        if prune && force_remove_dir_all(&entry.path()).is_err() {
            continue;
        }
        removed.push(entry.path());
    }
}

/// The per-launch runtime directories under the data dir, each with the filename prefixes whose
/// entries are keyed by the **launcher pid**.
///
/// These hold a launch's live plumbing — the egress MITM CA and its proxy/control/report sockets, the
/// ssh-agent broker's socket, the broker plugins' sockets and their shared record, the signer
/// feed's socket, the inbound forwarder's socket dir, the in-cage portal's runtime dir, the
/// process-observation sockets, the declared-operations plane's socket dir — all of which a clean
/// exit unlinks through an RAII guard. A `Drop` does not run on a
/// signal, and a cage normally ends on one (Ctrl-C, `sbx session stop`'s SIGTERM→SIGKILL, a
/// detached launch killed later), so the guard covers the minority case and the rest accumulate.
/// [`sweep_runtime_dirs`] is the backstop: the same doctrine the session registry already applies
/// to its records — treat what is on disk as a hint, validate it by liveness, self-heal.
///
/// An empty prefix matches a bare-pid name (the portal's and the task plane's `<pid>/` directories).
/// The task plane prunes itself more precisely — on the `(pid, start_ticks)` pair, at every launch
/// and every read — but it is listed here too, because this is the sweep for a data directory
/// nothing launches from and nothing reads any more, which is exactly where its own healing stops. `<data>/egress`'s
/// `stats-<pid>-<ticks>` is deliberately **absent** from this table: its data outlives the session,
/// so it is not swept but **folded** — see [`super::egress_stats::compact`], which the same pass
/// runs. Deleting it would discard what `sbx net stats` aggregates (`sbx net stats --reset` remains
/// the way to actually discard it).
///
/// A lens's `record-<pid>-<ticks>.log` is absent from this table for the same reason
/// `stats-<pid>-<ticks>` is, and for a different one. The same: its data outlives the session, so a
/// sweep keyed on liveness would delete it at the exact moment it became the only answer to "what
/// did that session do". The different: a record is not folded either — two sessions' events are not
/// additive the way two sessions' counters are, and a merged file would lose the one thing a record
/// is read for, which is what happened in order. Its ceiling is therefore its own, applied by
/// [`super::lens::Recorder::create`] when a new record is opened: the oldest finished ones past
/// [`super::lens::RECORD_KEEP`] are dropped. Neither name is identifiable by [`runtime_entry_pid`]
/// anyway — the tail of both is not a bare number — so a prefix list that grew one could not sweep
/// them by accident.
const RUNTIME_DIRS: &[(&str, &[&str])] = &[
    (
        "egress",
        &["ca-", "proxy-", "control-", "ctl-", "hosts-", "sshcfg-"],
    ),
    ("ssh-agent", &["agent-", "control-"]),
    // The broker plugins' record socket, and the per-launch directory their own sockets live in
    // (the empty prefix, as for the portal and the task plane).
    ("broker", &["control-", ""]),
    // The signer feed's socket. Nothing else is written here.
    ("signer", &["control-"]),
    // The socket of a web console, which is killed rather than ended.
    ("web", &["control-"]),
    ("forward", &["fwd-"]),
    ("portal", &[""]),
    ("proc", &["control-", "notif-"]),
    // The filesystem lens's control socket, and the directory a launch stages its `[fs]` mask
    // decoys in (two entries, whatever the size of the policy).
    ("fs", &["control-", "mask-"]),
    ("tasks", &[""]),
    // The files a cage reads its identity, its hosts table and its URL router from, one directory
    // per cage: `<pid>.<n>`.
    ("etc", &[""]),
];

/// The launcher pid a runtime entry is keyed by, given the `prefixes` of its directory — or `None`
/// when the name is not one this sweep recognises, which keeps it.
///
/// A name matches when it carries one of the prefixes and what follows, up to the first `.` (the
/// `.sock`/`.pem` extension), parses as a pid. Everything else — an unprefixed name, a
/// `stats-<pid>-<ticks>` (whose tail is not a bare number), a flush intermediate — yields `None`
/// and is left alone: the sweep only ever removes what it positively identified.
fn runtime_entry_pid(name: &str, prefixes: &[&str]) -> Option<u32> {
    prefixes.iter().find_map(|prefix| {
        let rest = name.strip_prefix(prefix)?;
        let stem = rest.split('.').next()?;
        stem.parse().ok()
    })
}

/// Sweep — or, in a dry run, list — the unpacked distribution root filesystems nothing names any
/// more. Returns `(digest directory name, bytes)` for each, largest first.
///
/// A tree is kept when either of two things still points at it, and the two answer different
/// questions:
///
/// * **a lock names its digest** — the global `distro.lock`, or any project's. That is the tree the
///   *next* launch of that scope wants, and freeing it would make the next launch re-fetch an image
///   it already has.
/// * **a live session holds it** — a marker under `<tree>/roots/<project id>` whose project has a
///   session running. That is the tree a *running* cage is executing from, which is not the same
///   thing: the two diverge for as long as a session outlives an `sbx upgrade distro`, and freeing
///   one under a live cage leaves it mounted on nothing, its own shell gone mid-command.
///
/// A marker whose project has no live session holds the tree while a launch of that project holds
/// its store lock, as it does from `build` until its session is recorded ([`sweep_distro_roots`]).
/// Otherwise it holds nothing and is removed on a prune, whether or not its tree survives. That is
/// what keeps the markers from accumulating without a teardown hook: they are read against
/// liveness rather than maintained.
///
/// A staging directory left by an unpack or a removal that did not finish
/// ([`distro_store::partial_staging_name`]) is swept on the same rule the runtime directories use,
/// by the pid its name carries — no lock or marker will ever name one, and nothing else reaps them.
/// One whose name this version cannot read is not put through the published-tree rule, which makes
/// no liveness check; it is held until [`UNREADABLE_STAGING_MAX_AGE`] has passed with nothing
/// touching it, and reclaimed then — otherwise nothing would ever reclaim it at all.
///
/// Best-effort throughout: an unreadable directory is skipped and a failed removal is not an error,
/// because this is housekeeping and never a reason to fail the caller. A distribution lock that
/// cannot be read is the exception that frees less, not more: no published tree is freed then
/// ([`locked_distro_digests`]), and the warning says why. A tree whose markers cannot be read, or
/// listed whole, is the other: it is not freed, since a live session's may be among them
/// ([`sweep_distro_roots`]), and the warning names the directory. Every removal is
/// [`force_remove_dir_all`]'s: an image may leave a directory its owner cannot write, and a
/// `[distro] run` writes the tree from a cage, as deep as it likes. A removal that failed is
/// left out of the returned vector instead, on the rule [`prune_rev_dirs`] states — these bytes are
/// the freed total `sbx gc` prints, and a tree still on the disk must not be counted into it.
pub(crate) fn sweep_distro_trees(
    data_dir: &Path,
    live_projects: &std::collections::BTreeSet<String>,
    prune: bool,
) -> Vec<(String, u64)> {
    sweep_distro_trees_with(data_dir, live_projects, prune, &force_remove_dir_all)
}

/// Remove the published tree `path` through `remove`, once it is taken from its name
/// ([`distro_store::set_aside`]) under the lock a launch adds mountpoints to a tree and places one
/// under: a launch finds the tree whole or gone, and never waits for the removal. What a removal
/// that failed, or was cut short, leaves has the name of a staging, and is swept as one.
fn remove_published(path: &Path, remove: &dyn Fn(&Path) -> io::Result<()>) -> io::Result<()> {
    let lock = path.with_file_name(distro_store::MOUNTPOINTS_LOCK);
    let alone = crate::sandbox::projectstore::flock_at(&lock, true, None)?;
    let aside = distro_store::set_aside(path)?;
    drop(alone);
    remove(&aside)
}

/// [`sweep_distro_trees`], with `remove` taking each entry it frees: where a test stops a removal
/// part-way.
fn sweep_distro_trees_with(
    data_dir: &Path,
    live_projects: &std::collections::BTreeSet<String>,
    prune: bool,
    remove: &dyn Fn(&Path) -> io::Result<()>,
) -> Vec<(String, u64)> {
    let dir = data_dir.join("distro");
    let Ok(entries) = std::fs::read_dir(&dir) else {
        return Vec::new();
    };
    // A published tree is freed only against a complete set of what the locks name. One that
    // cannot be read leaves the published trees where they are; the stagings below are swept on
    // their own rule, which no lock enters.
    let locked = match locked_distro_digests(data_dir) {
        Ok(locked) => Some(locked),
        Err(e) => {
            crate::diag::warn(&format!(
                "sbx gc: {e}, so no unpacked distribution tree is freed"
            ));
            None
        }
    };
    let mut freed: Vec<(String, u64)> = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        let path = entry.path();
        if let Some(pid) = partial_unpack_pid(&name) {
            // An unpack or a removal that did not finish. Its own process would have removed it; that
            // it is here means that process is gone, or is still at it, which its pid tells.
            if !crate::session::pid_is_live(pid) {
                let usage = crate::sandbox::tree_usage(&path);
                if prune && remove(&path).is_err() {
                    continue;
                }
                freed.push((name, usage.bytes));
            }
            continue;
        }
        // Both spellings of a tree: one taken as published, and one derived by a `[distro] run`.
        // A derived key hashes its base and its commands together, so the two never collide and
        // both are swept on the same rule.
        if !name.starts_with("sha256-") && !name.starts_with("derived-sha256-") {
            continue;
        }
        // A staging the branch above could not read is still a staging, and the rule from here down
        // is the one for a *published* tree: no owner, so no liveness check. It is decided on its
        // age instead, which is the one measure of abandonment left when the name says nothing.
        if name.contains(distro_store::PARTIAL_INFIX) {
            if !staging_is_abandoned(&path) {
                continue;
            }
            let usage = crate::sandbox::tree_usage(&path);
            if prune && remove(&path).is_err() {
                continue;
            }
            freed.push((name, usage.bytes));
            continue;
        }
        let roots = path.join(distro_store::ROOTS_DIR);
        // The locks are held to the end of this tree's turn, its removal included.
        let Holders {
            held,
            locks: _locks,
        } = match sweep_distro_roots(data_dir, &roots, live_projects, prune) {
            Ok(holders) => holders,
            Err(e) => {
                crate::diag::warn(&format!(
                    "sbx gc: {e}, so the unpacked distribution tree {} is not freed",
                    crate::diag::visible_path(&path)
                ));
                Holders {
                    held: true,
                    locks: Vec::new(),
                }
            }
        };
        let Some(locked) = &locked else {
            continue;
        };
        if held || locked.contains(&name) {
            continue;
        }
        let usage = crate::sandbox::tree_usage(&path);
        // Only what actually went is reported: a tree the removal left on the disk would otherwise
        // be announced as freed on this run and on every run after it.
        if prune && remove_published(&path, remove).is_err() {
            continue;
        }
        freed.push((name, usage.bytes));
    }
    freed.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    freed
}

/// Every digest a distribution lock records: the shared one, and each project's. Read across
/// sources rather than scoped to a locator, because the question is which trees are still spoken
/// for, not which one a given configuration would choose today.
///
/// An error when the projects directory, an entry of it or a lock cannot be read, or a lock is
/// there and records no key: the tree that lock names would be missing from the set, and freed.
/// No lock, and an entry that is not a directory, record nothing.
fn locked_distro_digests(data_dir: &Path) -> io::Result<BTreeSet<String>> {
    use crate::sandbox::distro::store::DISTRO_LOCK;
    let mut out = BTreeSet::new();
    let mut take = |path: PathBuf| -> io::Result<()> {
        if let Some((_, Some(key))) = crate::store::read_lock_lines(&path)? {
            // The same mapping the store uses to name the directory, so a lock and a tree agree
            // whichever spelling the key carries.
            out.insert(key.replace(':', "-"));
            return Ok(());
        }
        match std::fs::symlink_metadata(&path) {
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
                ) =>
            {
                Ok(())
            }
            Err(e) => Err(io::Error::new(
                e.kind(),
                format!("cannot read {}: {e}", path.display()),
            )),
            Ok(_) => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "{} records no image, so which tree it keeps is unknown",
                    crate::diag::visible_path(&path)
                ),
            )),
        }
    };
    take(data_dir.join(DISTRO_LOCK))?;
    let projects = data_dir.join("projects");
    let unlisted = |e: io::Error| {
        io::Error::new(
            e.kind(),
            format!("cannot read {}: {e}", crate::diag::visible_path(&projects)),
        )
    };
    match std::fs::read_dir(&projects) {
        Ok(entries) => {
            for project in entries {
                take(project.map_err(unlisted)?.path().join(DISTRO_LOCK))?;
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(unlisted(e)),
    }
    Ok(out)
}

/// What the markers of a distribution tree say ([`sweep_distro_roots`]).
struct Holders<L> {
    /// Whether one of them still holds the tree.
    held: bool,
    /// The store locks taken to tell, which keep a launch of those projects from recording itself
    /// on the tree until the sweep is done with it.
    locks: Vec<L>,
}

/// Whether a marker in `roots` still holds its tree, removing on a prune those that hold nothing.
///
/// A marker holds the tree when its project has a live session, or a launch of it that has not
/// recorded one yet: such a launch wrote the marker while it prepared, and holds its project's
/// store lock from `build` until its session is recorded. So the lock of each project with no
/// live session is tried, without waiting: held elsewhere, the marker holds; taken, the registry
/// is read again under it, and a launch that recorded itself and let its lock go between the two
/// reads is live by then. A project with no lock file has no lock held, and is tried once more
/// after that read, since a first launch may have made it and taken it meanwhile. The locks taken
/// are handed back on a prune, for the caller to keep until it has freed the tree or kept it; a
/// dry run lets them go at once.
///
/// No `roots` directory holds nothing. One that cannot be read, or listed whole ([`listed`]), a
/// lock that cannot be tried, and a registry that cannot be read again are errors, which the
/// caller reads as held: the marker it could not judge may be the one a live session's tree has.
fn sweep_distro_roots(
    data_dir: &Path,
    roots: &Path,
    live_projects: &std::collections::BTreeSet<String>,
    prune: bool,
) -> io::Result<Holders<super::projectstore::ProjectStoreLock>> {
    let projects = data_dir.join("projects");
    sweep_distro_roots_with(
        roots,
        live_projects,
        prune,
        |dir| std::fs::read_dir(dir),
        |holder| {
            let tree = projects.join(holder);
            let lock = tree.join(super::projectstore::STORE_LOCK);
            let cannot = |e: io::Error| {
                io::Error::new(
                    e.kind(),
                    format!("cannot lock {}: {e}", crate::diag::visible_path(&lock)),
                )
            };
            // No lock file is no lock held: a launch makes it to take it. Tried, it would be made.
            match std::fs::symlink_metadata(&lock) {
                Err(e) if e.kind() == io::ErrorKind::NotFound => {
                    return Ok(super::projectstore::Attempt::Gone);
                }
                Err(e) => return Err(cannot(e)),
                Ok(_) => {}
            }
            super::projectstore::try_lock_tree_store(&tree).map_err(cannot)
        },
        || {
            crate::session::Registry::at(data_dir)
                .live_project_ids()
                .map_err(|e| {
                    io::Error::new(e.kind(), format!("cannot read the session registry: {e}"))
                })
        },
    )
}

/// [`sweep_distro_roots`], with `read_dir` listing `roots`, `lock` trying the store lock of the
/// project a marker names, and `live_now` reading the live projects again: where a test cuts the
/// listing short as std's `ReadDir` does, holds a lock, or records a session between two reads.
fn sweep_distro_roots_with<I, L>(
    roots: &Path,
    live_projects: &std::collections::BTreeSet<String>,
    prune: bool,
    read_dir: impl Fn(&Path) -> io::Result<I>,
    lock: impl Fn(&std::ffi::OsStr) -> io::Result<super::projectstore::Attempt<L>>,
    live_now: impl Fn() -> io::Result<std::collections::BTreeSet<String>>,
) -> io::Result<Holders<L>>
where
    I: Iterator<Item = io::Result<std::fs::DirEntry>>,
{
    use super::projectstore::Attempt;
    let mut holders = Holders {
        held: false,
        locks: Vec::new(),
    };
    let Some(entries) = listed(&read_dir, roots.to_path_buf())? else {
        return Ok(holders);
    };
    // Each marker no live session holds, and whether its project had no lock to take.
    let mut unheld = Vec::new();
    for entry in entries {
        let holder = entry?.file_name();
        if live_projects.contains(holder.to_string_lossy().as_ref()) {
            holders.held = true;
            continue;
        }
        match lock(&holder)? {
            Attempt::Busy => holders.held = true,
            Attempt::Held(taken) => {
                holders.locks.push(taken);
                unheld.push((holder, false));
            }
            Attempt::Gone => unheld.push((holder, true)),
        }
    }
    if !unheld.is_empty() {
        let live = live_now()?;
        for (holder, lockless) in unheld {
            if live.contains(holder.to_string_lossy().as_ref()) {
                holders.held = true;
                continue;
            }
            // A project with no lock a moment ago may have one now, taken by a first launch that
            // has recorded its marker again since: any answer but none holds the tree.
            if lockless && !matches!(lock(&holder)?, Attempt::Gone) {
                holders.held = true;
                continue;
            }
            if prune {
                let _ = std::fs::remove_file(roots.join(&holder));
            }
        }
    }
    // A dry run removes nothing, so keeps no launch waiting while the tree is measured.
    if !prune {
        holders.locks.clear();
    }
    Ok(holders)
}

/// The pid in a staging name built by [`distro_store::partial_staging_name`], or `None` for
/// anything else.
///
/// The name carries a sequence number after the pid, so only the **first** component of the tail is
/// the pid. Parsing the whole tail would answer `None`, since `1234.7` is not a `u32`, and a
/// staging directory would then fall to the rule below for a published tree — which reclaims
/// without asking whether anything still owns it.
///
/// A tail of the pid alone answers as well: a data directory outlives the version that filled it,
/// and an sbx that writes no sequence number may have left one.
fn partial_unpack_pid(name: &str) -> Option<u32> {
    let (head, tail) = name.rsplit_once(distro_store::PARTIAL_INFIX)?;
    if !head.starts_with("sha256-") && !head.starts_with("derived-sha256-") {
        return None;
    }
    tail.split('.').next()?.parse().ok()
}

/// How long a staging directory whose name this version cannot read must sit untouched before it is
/// reclaimed on its age alone.
///
/// The pid a staging's name carries is what says whether anything still owns it, and a spelling
/// this version cannot parse leaves only the clock. Seven days is orders of magnitude past the
/// longest unpack or removal — a large image over a slow link is minutes — so a directory this old
/// is not one being filled or emptied. The alternative it replaces is a leak with no reader: nothing else reaps these,
/// and a name written by a later sbx would otherwise sit in the data directory for ever, since that
/// later sbx writes its own spelling rather than coming back for this one.
const UNREADABLE_STAGING_MAX_AGE: Duration = Duration::from_secs(7 * 24 * 3600);

/// A day, for the tests that place a staging either side of the ceiling above.
#[cfg(test)]
const ONE_DAY: Duration = Duration::from_secs(24 * 3600);

/// Whether a staging directory has been untouched long enough to be reclaimed without knowing whose
/// it was.
///
/// The mtime read is the staging **root's**, which an unpack sets when it creates the two
/// directories it fills (`blobs`, `rootfs`) and then leaves alone: what it dates is therefore the
/// start of the unpack, not its progress, and that is the conservative end of the measurement.
///
/// Unreadable metadata, or a clock that has moved backwards since the directory was written, answer
/// `false`: an age that cannot be measured is not an age past the ceiling, and the directory stays.
/// A staging kept one pass too long costs disk; one removed while it is being filled costs the
/// provision that is filling it.
fn staging_is_abandoned(path: &Path) -> bool {
    mtime_of(path)
        .and_then(|t| t.elapsed().ok())
        .is_some_and(|age| age >= UNREADABLE_STAGING_MAX_AGE)
}

/// Sweep — or, in a dry run, list — the entries of the per-launch runtime directories
/// ([`RUNTIME_DIRS`]) whose launcher pid is gone. Returns what was (or would be) removed.
///
/// Liveness is by bare pid, the only key these names carry: a pid still taken keeps its entry, so
/// a *reused* pid merely delays a stale entry to a later pass. The error that would matter — a
/// live launch losing its socket — cannot happen, because a live launcher's pid always reads as
/// live. An absent or unreadable directory is skipped, and each removal is best-effort: this is
/// housekeeping, never a reason to fail the caller.
pub(crate) fn sweep_runtime_dirs(data_dir: &Path, prune: bool) -> Vec<PathBuf> {
    sweep_runtime_dirs_with(data_dir, prune, &crate::session::pid_is_live)
}

/// Fold the finished sessions' egress counters into one file per project — or, in a dry run, report
/// what would be folded. Returns the files that went away.
///
/// Deliberately **not** part of [`sweep_runtime_dirs`], and reported apart from it, because it is a
/// different event: a swept file is gone with its contents, while a folded one has been added into
/// the file that replaces it. One number for both would tell a user that counters they still have
/// were discarded.
pub(crate) fn fold_egress_counters(data_dir: &Path, prune: bool) -> Vec<PathBuf> {
    super::egress_stats::compact(&data_dir.join("egress"), prune)
}

/// [`sweep_runtime_dirs`] with the liveness predicate injected, so the sweep is testable without
/// spawning processes.
fn sweep_runtime_dirs_with(
    data_dir: &Path,
    prune: bool,
    is_live: &dyn Fn(u32) -> bool,
) -> Vec<PathBuf> {
    let mut removed = Vec::new();
    for (dir_name, prefixes) in RUNTIME_DIRS {
        let dir = data_dir.join(dir_name);
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let name = entry.file_name();
            let Some(name) = name.to_str() else {
                continue;
            };
            let Some(pid) = runtime_entry_pid(name, prefixes) else {
                continue;
            };
            if is_live(pid) {
                continue;
            }
            let path = entry.path();
            if prune {
                // A directory entry (the portal's runtime dir, the forwarder's socket dir) needs the
                // recursive removal; a socket or the CA file is a plain unlink. Try the file form
                // first — the common case — and fall back rather than stat'ing every entry. Reported
                // only when it went, as [`prune_rev_dirs`] reports: an entry that stays would be
                // counted removed again on every pass.
                if std::fs::remove_file(&path).is_err() && force_remove_dir_all(&path).is_err() {
                    continue;
                }
            }
            removed.push(path);
        }
    }
    removed
}

#[cfg(test)]
mod tests {
    use super::listing_doubles::listing_cut_in;
    use super::*;
    use crate::testutil::TmpDir;

    /// `sbx app prune` deletes, and the tree it deletes from is the cage's own `$HOME`. So the
    /// enumeration root is a path untrusted in-cage code can replace — and it is the *ancestor* that
    /// matters, because `force_remove_dir_all` lstats only the root it is handed, and the roots this
    /// verb hands it (`<installs>/<tool>`) end in a component that really is a directory.
    ///
    /// A link planted at `installs` would otherwise make `read_dir` enumerate somebody else's
    /// directory as "installed tools" and delete each entry recursively.
    #[test]
    fn prune_refuses_an_app_home_whose_mise_dir_was_pointed_out_of_it() {
        let tmp = TmpDir::new();
        let home = tmp.path().join("home");
        let outside = tmp.path().join("outside");
        std::fs::create_dir_all(outside.join("Documents/notes")).unwrap();
        std::fs::write(outside.join("Documents/notes/keep.txt"), b"mine").unwrap();
        std::fs::create_dir_all(home.join(".local/share/mise")).unwrap();
        std::os::unix::fs::symlink(&outside, home.join(".local/share/mise/installs")).unwrap();

        // Nothing under `outside` is declared, so every entry would have been pruned.
        let pruned = prune_app_tools(&home, &[], true, &mut Swept::default()).gone;

        assert!(
            pruned.is_empty(),
            "an installs dir resolving outside the home must yield no prunable tools, got {:?}",
            pruned.iter().map(|p| &p.token).collect::<Vec<_>>()
        );
        assert!(
            outside.join("Documents/notes/keep.txt").exists(),
            "the host directory the link pointed at was deleted"
        );
        assert!(
            std::fs::symlink_metadata(home.join(".local/share/mise/installs"))
                .unwrap()
                .file_type()
                .is_symlink(),
            "the planted link itself must be left alone, not removed"
        );
    }

    /// A tool directory whose real name is not sanitise-stable must still be removed. The cage
    /// writes `installs/` itself, so it chooses these names, and `mise_installed_in` sanitises them
    /// on the way in — a filter that is not reversible. Deleting through the sanitised form looks
    /// for a path that does not exist: the removal fails, and the tool is silently left installed
    /// on every run, which is exactly the state a payload wants for a tool it planted.
    #[test]
    fn prune_removes_a_tool_whose_real_directory_name_does_not_survive_sanitising() {
        let tmp = TmpDir::new();
        let home = tmp.path().join("home");
        let installs = home.join(".local/share/mise/installs");
        // A name carrying a control byte: `sanitize` rewrites it, so the sanitised form names no
        // directory on disk.
        let planted = "drop\u{7}me";
        assert_ne!(
            crate::sandbox::sanitize(planted),
            planted,
            "the fixture only tests anything if this name is actually rewritten"
        );
        std::fs::create_dir_all(installs.join(planted).join("1.0")).unwrap();
        std::fs::write(installs.join(planted).join("1.0").join("bin"), b"x").unwrap();

        let pruned = prune_app_tools(&home, &[], true, &mut Swept::default()).gone;

        assert_eq!(pruned.len(), 1, "the planted tool is prunable");
        assert!(
            !installs.join(planted).exists(),
            "the tool must be removed by its real name, not looked for under the sanitised one"
        );
    }

    /// The ordinary case still works: a real installs dir under the home prunes what the app does
    /// not declare and keeps what it does. Without this the guard above could be satisfied by a
    /// function that always refuses.
    #[test]
    fn prune_removes_only_the_undeclared_tools_of_a_real_home() {
        let tmp = TmpDir::new();
        let home = tmp.path().join("home");
        let installs = home.join(".local/share/mise/installs");
        for tool in ["keep-me", "drop-me"] {
            std::fs::create_dir_all(installs.join(tool).join("1.0")).unwrap();
            std::fs::write(installs.join(tool).join("1.0").join("bin"), b"x").unwrap();
        }

        let pruned = prune_app_tools(&home, &["keep-me"], true, &mut Swept::default()).gone;

        assert_eq!(
            pruned.iter().map(|p| p.token.clone()).collect::<Vec<_>>(),
            vec!["drop-me".to_string()],
            "only the undeclared tool is pruned"
        );
        assert!(installs.join("keep-me").exists(), "the declared tool stays");
        assert!(
            !installs.join("drop-me").exists(),
            "the undeclared one goes"
        );
    }

    /// mise installs a tool it builds in under its bare name, and records it so, whichever name
    /// declares it, and names no version nor option there. Declared with any of them, it is kept, in
    /// the pool and in the config.
    #[test]
    fn prune_keeps_a_tool_declared_with_more_than_its_name() {
        for declared in [
            "core:demo-runtime",
            "demo-runtime@lts",
            "demo-runtime[variant=slim]",
            "core:demo-runtime[variant=slim]@2",
        ] {
            keeps_the_tool_declared_as(declared);
        }
    }

    fn keeps_the_tool_declared_as(declared: &str) {
        let tmp = TmpDir::new();
        let home = tmp.path().join("home");
        let installs = home.join(".local/share/mise/installs");
        for tool in ["demo-runtime", "drop-me"] {
            std::fs::create_dir_all(installs.join(tool).join("2.0")).unwrap();
        }
        let config = home.join(".config/mise/config.toml");
        std::fs::create_dir_all(config.parent().unwrap()).unwrap();
        std::fs::write(
            &config,
            "[tools]\ndemo-runtime = \"2.0\"\ndrop-me = \"1\"\n",
        )
        .unwrap();

        let pruned = prune_app_tools(&home, &[declared], true, &mut Swept::default()).gone;

        let pruned: Vec<&str> = pruned.iter().map(|p| p.token.as_str()).collect();
        assert_eq!(pruned, ["drop-me"], "{declared}");
        assert!(installs.join("demo-runtime/2.0").exists(), "{declared}");
        let doc: toml::Table = std::fs::read_to_string(&config).unwrap().parse().unwrap();
        let kept: Vec<&String> = doc["tools"].as_table().unwrap().keys().collect();
        assert_eq!(kept, ["demo-runtime"], "{declared}");
    }

    /// mise reads the `[options]` of a tool from the key of its config entry as well, so an entry
    /// written that way is the declared tool's.
    #[test]
    fn prune_keeps_the_config_entry_whose_key_carries_options() {
        let tmp = TmpDir::new();
        let home = tmp.path().join("home");
        std::fs::create_dir_all(home.join(".local/share/mise/installs/drop-me/1.0")).unwrap();
        let config = home.join(".config/mise/config.toml");
        std::fs::create_dir_all(config.parent().unwrap()).unwrap();
        std::fs::write(
            &config,
            "[tools]\n\"keep-me[variant=slim]\" = \"1\"\ndrop-me = \"1\"\n",
        )
        .unwrap();

        prune_app_tools(&home, &["keep-me"], true, &mut Swept::default());

        let doc: toml::Table = std::fs::read_to_string(&config).unwrap().parse().unwrap();
        let kept: Vec<&String> = doc["tools"].as_table().unwrap().keys().collect();
        assert_eq!(kept, ["keep-me[variant=slim]"]);
    }

    /// The home's mise config loses the pruned tool's entry, and keeps the declared one and every
    /// other table, so the next launch does not install the pruned tool again.
    #[test]
    fn prune_drops_the_pruned_tool_from_the_homes_mise_config() {
        let tmp = TmpDir::new();
        let home = tmp.path().join("home");
        let installs = home.join(".local/share/mise/installs");
        std::fs::create_dir_all(installs.join("drop-me/1.0")).unwrap();
        let config = home.join(".config/mise/config.toml");
        std::fs::create_dir_all(config.parent().unwrap()).unwrap();
        std::fs::write(
            &config,
            "[tools]\nkeep-me = \"1\"\ndrop-me = \"1\"\n\n[settings]\nexperimental = true\n",
        )
        .unwrap();

        prune_app_tools(&home, &["keep-me"], true, &mut Swept::default());

        let doc: toml::Table = std::fs::read_to_string(&config).unwrap().parse().unwrap();
        let tools = doc["tools"].as_table().unwrap();
        assert_eq!(tools.keys().collect::<Vec<_>>(), ["keep-me"]);
        assert_eq!(doc["settings"]["experimental"].as_bool(), Some(true));
        let left: Vec<_> = std::fs::read_dir(config.parent().unwrap())
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(left, ["config.toml"], "no temp is left beside it");
    }

    /// Raises its flag when dropped, so that a panic beside a thread that runs until the flag is up
    /// ends that thread too: the scope holding both waits for it.
    struct Raised<'a>(&'a std::sync::atomic::AtomicBool);

    impl Drop for Raised<'_> {
        fn drop(&mut self) {
            self.0.store(true, std::sync::atomic::Ordering::Relaxed);
        }
    }

    /// The cage writes `.config/mise/`. A thread plays it, exchanging that directory with a link to
    /// a directory of the host in a loop while the prune rewrites the config: the host's file is
    /// never written, whichever name the directory holds when the write happens.
    #[test]
    fn a_mise_config_directory_swapped_for_a_link_mid_prune_has_no_host_file_written() {
        use std::os::unix::ffi::OsStrExt;
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

        const TRIALS: usize = 200;
        let body = "[tools]\nkeep-me = \"1\"\ndrop-me = \"1\"\n";
        let base = TmpDir::new();
        let outside = base.path().join("outside");
        std::fs::create_dir(&outside).unwrap();
        std::fs::write(outside.join("config.toml"), body).unwrap();
        let home = base.path().join("home");
        let config_dir = home.join(".config");
        let mise = std::ffi::CString::new(config_dir.join("mise").as_os_str().as_bytes()).unwrap();
        let alt = std::ffi::CString::new(config_dir.join("alt").as_os_str().as_bytes()).unwrap();

        let exchanged = AtomicUsize::new(0);
        for trial in 0..TRIALS {
            std::fs::create_dir_all(home.join(".local/share/mise/installs/drop-me/1.0")).unwrap();
            std::fs::create_dir_all(config_dir.join("mise")).unwrap();
            std::fs::write(config_dir.join("mise/config.toml"), body).unwrap();
            std::os::unix::fs::symlink(&outside, config_dir.join("alt")).unwrap();

            let stop = AtomicBool::new(false);
            std::thread::scope(|s| {
                let _stopped = Raised(&stop);
                s.spawn(|| {
                    while !stop.load(Ordering::Relaxed) {
                        // SAFETY: the raw `renameat2` is given its documented argument list, two
                        // `AT_FDCWD`-relative paths and the `RENAME_EXCHANGE` flag; both `CString`s
                        // outlive the call and the kernel only reads them.
                        let rc = unsafe {
                            libc::syscall(
                                libc::SYS_renameat2,
                                libc::AT_FDCWD,
                                mise.as_ptr(),
                                libc::AT_FDCWD,
                                alt.as_ptr(),
                                libc::RENAME_EXCHANGE,
                            )
                        };
                        if rc == 0 {
                            exchanged.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                });
                prune_app_tools(&home, &["keep-me"], true, &mut Swept::default());
            });

            assert_eq!(
                std::fs::read_to_string(outside.join("config.toml")).unwrap(),
                body,
                "trial {trial}: the prune wrote through the swapped link into the host's file"
            );
            assert_eq!(
                std::fs::read_dir(&outside).unwrap().count(),
                1,
                "trial {trial}: the prune left a file in the host's directory"
            );
            // The swapper has stopped, so the home has no other writer.
            std::fs::remove_dir_all(&home).unwrap();
        }
        assert!(
            exchanged.load(Ordering::Relaxed) > 0,
            "no exchange succeeded: the fixture's filesystem may not support RENAME_EXCHANGE"
        );
    }

    /// Build a pool holding `tool` at each of `versions`, with mise's alias links (`latest` and the
    /// truncations) pointing at the first one, the way mise writes them.
    fn pool_with(installs: &Path, tool: &str, versions: &[&str], aliases: &[(&str, &str)]) {
        for v in versions {
            let dir = installs.join(tool).join(v);
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(dir.join("bin"), vec![b'x'; 2048]).unwrap();
        }
        for (alias, target) in aliases {
            std::os::unix::fs::symlink(format!("./{target}"), installs.join(tool).join(alias))
                .unwrap();
        }
    }

    /// What an activation that names `versions` of `tool` asks for.
    fn asking(tool: &str, versions: &[&str]) -> ToolSpecs {
        let mut specs = ToolSpecs::default();
        let versions = versions.iter().map(|v| v.to_string()).collect();
        specs.ask(tool, Some(versions));
        specs
    }

    /// Every way a mise file asks for a version keeps that version, or the whole tool where its text
    /// does not say which entry of the pool it means: none is read as asking for nothing. Another
    /// file naming a version of the same tool does not make the first one's known.
    #[test]
    fn stale_prune_never_drops_what_a_file_asks_for_in_a_form_of_its_own() {
        let known = [
            ("node = \"2\"", vec!["1.0.0"]),
            ("node = \"prefix:2\"", vec!["1.0.0"]),
            ("node = { prefix = \"2\" }", vec!["1.0.0"]),
            (
                "node = { version = \"2\", os = [\"linux\"] }",
                vec!["1.0.0"],
            ),
            ("node = [{ version = \"2\" }]", vec!["1.0.0"]),
            ("node = [\"1.0.0\", { version = \"2\" }]", vec![]),
            ("node = [\"1.0.0\", \"prefix:2\"]", vec![]),
        ];
        let unknown = [
            "node = \"ref:main\"",
            "node = { ref = \"main\" }",
            "node = \"sub-1:3\"",
            "node = \"path:/usr\"",
            "node = { path = \"/usr\" }",
            "node = \"{{ env.NODE }}\"",
            "node = \"..\"",
            "node = []",
            "node = [\"1.0.0\", { path = \"/usr\" }]",
            "node = 2",
        ];
        let dropped = |wanted: &ToolSpecs| -> Vec<String> {
            let tmp = TmpDir::new();
            pool_with(
                &tmp.path().join("installs"),
                "node",
                &["1.0.0", "2.1.0"],
                &[("1", "1.0.0"), ("2", "2.1.0"), ("latest", "2.1.0")],
            );
            prune_stale_versions(
                tmp.path(),
                Path::new("installs"),
                wanted,
                true,
                &Swept::default(),
            )
            .gone
            .into_iter()
            .map(|p| p.version)
            .collect()
        };
        let read =
            |name: &str, body: &str| tool_specs_of(Path::new(name), body.as_bytes()).unwrap();
        for (line, stale) in known {
            let specs = read("mise.toml", &format!("[tools]\n{line}\n"));
            assert_eq!(dropped(&specs), stale, "{line}");
        }
        for line in unknown {
            let mut specs = read("mise.toml", &format!("[tools]\n{line}\n"));
            assert!(dropped(&specs).is_empty(), "{line}");
            specs.extend(asking("node", &["2.1.0"]));
            assert!(dropped(&specs).is_empty(), "{line}, then a version");
            let mut specs = asking("node", &["2.1.0"]);
            specs.extend(read("mise.toml", &format!("[tools]\n{line}\n")));
            assert!(dropped(&specs).is_empty(), "a version, then {line}");
        }
        for line in ["node", "node ref:main", "node 1.0.0 path:/usr"] {
            let specs = read(".tool-versions", line);
            assert!(dropped(&specs).is_empty(), "{line}");
        }
        assert_eq!(dropped(&read(".tool-versions", "node 2")), ["1.0.0"]);
    }

    /// The version an activation names stays and the others go. This is the whole verb: a pool
    /// carrying a version nothing asks for is holding it for no reader.
    #[test]
    fn stale_prune_keeps_the_version_an_activation_names() {
        let tmp = TmpDir::new();
        let installs = tmp.path().join("installs");
        pool_with(&installs, "demo-tool", &["1.0.0", "2.0.0"], &[]);
        let wanted = asking("demo-tool", &["2.0.0"]);

        let pruned = prune_stale_versions(
            tmp.path(),
            Path::new("installs"),
            &wanted,
            true,
            &Swept::default(),
        )
        .gone;

        assert_eq!(
            pruned.iter().map(|p| p.version.clone()).collect::<Vec<_>>(),
            vec!["1.0.0".to_string()],
            "only the version nothing asks for goes"
        );
        assert!(
            installs.join("demo-tool/2.0.0").exists(),
            "the named one stays"
        );
        assert!(!installs.join("demo-tool/1.0.0").exists(), "the other goes");
    }

    /// A version directory is named by the cage, so its name is not always sanitise-stable — and a
    /// sanitised name joined to a path names nothing. Such a version has to be removed by the name
    /// it actually has, and an alias pointing at one has to keep it alive, or a dry run promises a
    /// removal every run and no run performs it.
    #[test]
    fn stale_prune_removes_a_version_whose_name_the_display_filter_changes() {
        let tmp = TmpDir::new();
        let installs = tmp.path().join("installs");
        let raw = "1.0\rfake";
        pool_with(&installs, "demo-tool", &[raw, "2.0.0"], &[]);
        let wanted = asking("demo-tool", &["2.0.0"]);

        let pruned = prune_stale_versions(
            tmp.path(),
            Path::new("installs"),
            &wanted,
            true,
            &Swept::default(),
        )
        .gone;

        assert_eq!(
            pruned.iter().map(|p| p.version.clone()).collect::<Vec<_>>(),
            vec![crate::sandbox::sanitize(raw)],
            "the report names it in the form a terminal may see"
        );
        assert!(
            !installs.join("demo-tool").join(raw).exists(),
            "the directory it was reported for is the one that went"
        );
        assert!(
            installs.join("demo-tool/2.0.0").exists(),
            "the version an activation names stays"
        );
    }

    /// The same name through an alias: what keeps a version alive is the entry the link resolves
    /// to, which is the raw directory name and never its display form.
    #[test]
    fn stale_prune_keeps_a_version_an_alias_names_whatever_its_name_carries() {
        let tmp = TmpDir::new();
        let installs = tmp.path().join("installs");
        let raw = "1.0\rfake";
        pool_with(&installs, "demo-tool", &[raw], &[("latest", raw)]);
        let wanted = asking("demo-tool", &["latest"]);

        let pruned = prune_stale_versions(
            tmp.path(),
            Path::new("installs"),
            &wanted,
            true,
            &Swept::default(),
        )
        .gone;

        assert!(
            pruned.is_empty(),
            "the alias asks for it, got {:?}",
            pruned.iter().map(|p| p.version.clone()).collect::<Vec<_>>()
        );
        assert!(installs.join("demo-tool").join(raw).is_dir());
    }

    /// An activation may name an alias rather than a version, and mise writes aliases as links
    /// beside the version. Matching the spec as a string would call the version stale although
    /// `latest` is exactly what asks for it.
    #[test]
    fn stale_prune_follows_an_alias_to_the_version_it_names() {
        let tmp = TmpDir::new();
        let installs = tmp.path().join("installs");
        pool_with(&installs, "demo-tool", &["3.1.4"], &[("latest", "3.1.4")]);
        let wanted = asking("demo-tool", &["latest"]);

        let pruned = prune_stale_versions(
            tmp.path(),
            Path::new("installs"),
            &wanted,
            true,
            &Swept::default(),
        )
        .gone;

        assert!(
            pruned.is_empty(),
            "a version reached through an alias is asked for, got {:?}",
            pruned.iter().map(|p| &p.version).collect::<Vec<_>>()
        );
        assert!(installs.join("demo-tool/3.1.4").exists());
    }

    /// A pool does not always hold the link an activation names. A name that is no version then
    /// keeps every version, one of them being what it means, and the start of a version keeps those
    /// mise would take for it. A whole version that is not installed keeps nothing: the pool is
    /// behind, and what it holds is what the sweep is for.
    #[test]
    fn stale_prune_keeps_what_a_name_with_no_link_may_mean() {
        let held = ["0.2.2-rc.1", "0.3.0-rc.5", "0.31.0"];
        let gone = |links: &[(&str, &str)], spec: &str| {
            let tmp = TmpDir::new();
            pool_with(&tmp.path().join("installs"), "demo-tool", &held, links);
            let wanted = asking("demo-tool", &[spec]);
            let none = Swept::default();
            let rel = Path::new("installs");
            let pruned = prune_stale_versions(tmp.path(), rel, &wanted, false, &none).gone;
            let versions: Vec<_> = pruned.into_iter().map(|p| p.version).collect();
            versions
        };
        let nothing: [&str; 0] = [];
        assert_eq!(gone(&[], "latest"), nothing);
        assert_eq!(gone(&[], "lts"), nothing);
        assert_eq!(gone(&[], "0.3"), ["0.2.2-rc.1", "0.31.0"]);
        assert_eq!(gone(&[], "0.3.0"), ["0.2.2-rc.1", "0.31.0"]);
        assert_eq!(gone(&[], "0.4.0"), held);
        // A link to a version that is not there says no more than none.
        assert_eq!(gone(&[("latest", "0.4.0")], "latest"), nothing);
        assert_eq!(gone(&[("0", "0.4.0")], "0"), nothing);
        assert_eq!(gone(&[("0", "0.31.0")], "0"), ["0.2.2-rc.1", "0.3.0-rc.5"]);
    }

    /// A tool with no spec at all is left alone. Having no spec does not prove nothing wants it: it
    /// equally means the file that asks for it was not among those read, and deleting on that
    /// reading would take a tool a project still needs.
    #[test]
    fn stale_prune_leaves_a_tool_no_activation_mentions_untouched() {
        let tmp = TmpDir::new();
        let installs = tmp.path().join("installs");
        pool_with(&installs, "unmentioned", &["1.0.0"], &[]);
        let wanted = asking("other-tool", &["9.9.9"]);

        let pruned = prune_stale_versions(
            tmp.path(),
            Path::new("installs"),
            &wanted,
            true,
            &Swept::default(),
        )
        .gone;

        assert!(
            pruned.is_empty(),
            "a tool with no spec is not this verb's business"
        );
        assert!(installs.join("unmentioned/1.0.0").exists());
    }

    /// Removing a version leaves the links mise wrote beside it pointing at nothing, and a `mise
    /// which` following one reports a path where there is no file. They go with it.
    #[test]
    fn stale_prune_drops_the_aliases_that_pointed_at_what_it_removed() {
        let tmp = TmpDir::new();
        let installs = tmp.path().join("installs");
        pool_with(
            &installs,
            "demo-tool",
            &["1.0.0", "2.0.0"],
            &[("latest", "1.0.0"), ("2", "2.0.0")],
        );
        let wanted = asking("demo-tool", &["2.0.0"]);

        let pruned = prune_stale_versions(
            tmp.path(),
            Path::new("installs"),
            &wanted,
            true,
            &Swept::default(),
        )
        .gone;

        assert_eq!(pruned.len(), 1);
        assert!(
            std::fs::symlink_metadata(installs.join("demo-tool/latest")).is_err(),
            "the link to the removed version must go with it"
        );
        assert!(
            installs.join("demo-tool/2").exists(),
            "a link to a version that stays is untouched"
        );
    }

    /// A directory `victim` outside every pool, holding a version-shaped `v1` with a file in it: what a
    /// link planted in a pool points the sweep at. An activation naming `victim` at a version that
    /// does not exist makes every directory under it stale.
    fn victim_under(outside: &Path) -> ToolSpecs {
        std::fs::create_dir_all(outside.join("victim/v1")).unwrap();
        std::fs::write(outside.join("victim/v1/keep.txt"), b"mine").unwrap();
        asking("victim", &["none"])
    }

    /// Neither a preview nor an applied sweep of the pool `rel` names under `anchor` reaches
    /// `victim`, and the link planted at `link` is left as it was.
    fn assert_the_sweep_stays_in(anchor: &Path, rel: &str, link: &Path, outside: &Path) {
        let wanted = victim_under(outside);
        for apply in [false, true] {
            let pruned =
                prune_stale_versions(anchor, Path::new(rel), &wanted, apply, &Swept::default())
                    .gone;
            assert!(
                pruned.is_empty(),
                "a pool reached through a link must yield nothing (apply = {apply}), got {:?}",
                pruned.iter().map(|p| &p.version).collect::<Vec<_>>()
            );
        }
        assert!(
            outside.join("victim/v1/keep.txt").exists(),
            "the host directory the link pointed at was deleted"
        );
        assert!(
            std::fs::symlink_metadata(link)
                .unwrap()
                .file_type()
                .is_symlink(),
            "the planted link itself must be left alone"
        );
    }

    /// `sbx app prune --stale` deletes from the cage's own `$HOME`, and the cage writes both
    /// inputs: the pool and the activation that says which versions are stale. A link planted at
    /// `installs` would otherwise make the sweep read another directory as the pool and delete what
    /// the activation does not name, recursively.
    #[test]
    fn stale_prune_refuses_a_home_whose_installs_was_pointed_out_of_it() {
        let tmp = TmpDir::new();
        let home = tmp.path().join("home");
        let outside = tmp.path().join("outside");
        std::fs::create_dir_all(home.join(".local/share/mise")).unwrap();
        let link = home.join(".local/share/mise/installs");
        std::os::unix::fs::symlink(&outside, &link).unwrap();

        assert_the_sweep_stays_in(&home, ".local/share/mise/installs", &link, &outside);
    }

    /// The files that say which versions `--stale` keeps are read without waiting and within a
    /// bound, and one that is there but not read is an error, never an empty answer: the specs are
    /// a union, so an empty answer would narrow it and the sweep would delete what the file asks to
    /// keep.
    #[test]
    fn a_mise_file_that_cannot_be_read_is_an_error_not_an_empty_answer() {
        use std::time::Duration;
        let tmp = TmpDir::new();
        let at = |name: &str| tmp.path().join(name);
        let within = |name: &str, read: fn(&Path) -> io::Result<_>, path: PathBuf| {
            crate::testutil::returns_within(
                Duration::from_secs(10),
                &format!("reading {name}"),
                move || read(&path),
            )
        };

        // What reads as nothing, and what reads as specs, through either reader.
        for read in [mise_tool_specs, project_mise_tool_specs] {
            assert_eq!(read(&at("absent")).unwrap(), ToolSpecs::default());
        }
        std::fs::write(
            at("config.toml"),
            "[tools]\n\"aqua:demo/keep\" = \"1.0.0\"\n",
        )
        .unwrap();
        for read in [mise_tool_specs, project_mise_tool_specs] {
            assert_eq!(
                read(&at("config.toml"))
                    .unwrap()
                    .known(&crate::sandbox::inspect::mise_key("aqua-demo-keep")),
                Some(&["1.0.0".to_string()][..])
            );
        }
        // A project with a file where a directory on the way would be has no mise file there.
        assert_eq!(
            project_mise_tool_specs(&at("config.toml/mise.toml")).unwrap(),
            ToolSpecs::default()
        );
        // The one mise file of a project that is not TOML is read in its own format.
        std::fs::write(
            at(".tool-versions"),
            "# pinned\nnode 20.1.0 18.0.0 # two\ngithub:vinhnx/VTCode 1.0.0\n\n",
        )
        .unwrap();
        let specs = project_mise_tool_specs(&at(".tool-versions")).unwrap();
        assert_eq!(
            specs.known(&crate::sandbox::inspect::mise_key("node")),
            Some(&["20.1.0".to_string(), "18.0.0".to_string()][..])
        );
        // Found under the directory mise installs it in, as the sweep looks it up.
        assert_eq!(
            specs.known(&crate::sandbox::inspect::mise_key("github-vinhnx-vt-code")),
            Some(&["1.0.0".to_string()][..])
        );

        // Options a name carries are not in the name the tool is installed under. They may change
        // what a version names, so its versions are left alone as unknown ones are.
        std::fs::write(
            at("options.toml"),
            "[tools]\n\"github:demo/tool[bin=demo]\" = \"1.0.0\"\njq = \"1.7.1\"\n",
        )
        .unwrap();
        let specs = project_mise_tool_specs(&at("options.toml")).unwrap();
        let [tool, jq] = ["github:demo/tool", "jq"].map(crate::sandbox::inspect::mise_key);
        let mut asked = vec![tool.as_str(), jq.as_str()];
        asked.sort();
        assert_eq!(specs.tools().collect::<Vec<_>>(), asked);
        assert_eq!(specs.known(&tool), None);
        assert_eq!(specs.known(&jq), Some(&["1.7.1".to_string()][..]));

        std::fs::write(at("broken.toml"), "[tools\n").unwrap();
        crate::testutil::make_fifo(&at("fifo"));
        std::os::unix::fs::symlink(at("config.toml"), at("link.toml")).unwrap();
        let mut large = String::from("[tools]\n\"aqua:demo/keep\" = \"1.0.0\"\n#");
        large.push_str(&"#".repeat(super::super::inspect::CAGE_MISE_CONFIG_CAP as usize));
        std::fs::write(at("large.toml"), large).unwrap();

        // A home's activation, which the cage writes: a link is not followed either.
        for name in ["broken.toml", "fifo", "link.toml", "large.toml"] {
            assert!(
                within(name, mise_tool_specs, at(name)).is_err(),
                "a home's {name} was read as an answer"
            );
        }
        // A project's mise file, through the gate the trust hash reads it with: a link is followed
        // there, as it is for the `.sbx.toml` beside it, and the rest is refused the same way.
        assert!(within("link.toml", project_mise_tool_specs, at("link.toml")).is_ok());
        for name in ["broken.toml", "fifo", "large.toml"] {
            assert!(
                within(name, project_mise_tool_specs, at(name)).is_err(),
                "a project's {name} was read as an answer"
            );
        }
    }

    /// The same link one level up: `installs` is a real directory, but under a `mise` that is not
    /// the home's. Refusing a link only at the last component would let this one through.
    #[test]
    fn stale_prune_refuses_a_home_whose_mise_dir_was_pointed_out_of_it() {
        let tmp = TmpDir::new();
        let home = tmp.path().join("home");
        let outside = tmp.path().join("outside");
        std::fs::create_dir_all(home.join(".local/share")).unwrap();
        std::fs::create_dir_all(outside.join("installs")).unwrap();
        let link = home.join(".local/share/mise");
        std::os::unix::fs::symlink(&outside, &link).unwrap();

        assert_the_sweep_stays_in(
            &home,
            ".local/share/mise/installs",
            &link,
            &outside.join("installs"),
        );
    }

    /// A global app's per-project pool is the cage's too: the pool directory is its mount point, and
    /// `installs` under it is swept by the same function.
    #[test]
    fn stale_prune_refuses_a_pool_whose_installs_was_pointed_out_of_it() {
        let tmp = TmpDir::new();
        let pool = tmp.path().join("mise");
        let outside = tmp.path().join("outside");
        std::fs::create_dir_all(&pool).unwrap();
        let link = pool.join("installs");
        std::os::unix::fs::symlink(&outside, &link).unwrap();

        assert_the_sweep_stays_in(&pool, "installs", &link, &outside);
    }

    /// A home with `.rustup`, `.npm` and `.config`, each holding one file of the given size.
    fn home_with(root: &Path, entries: &[(&str, usize)]) -> PathBuf {
        let home = root.join("home");
        for (rel, bytes) in entries {
            let dir = home.join(rel);
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(dir.join("f"), vec![b'x'; *bytes]).unwrap();
        }
        home
    }

    #[test]
    fn drop_takes_what_it_is_named_and_leaves_the_rest() {
        let tmp = TmpDir::new();
        let home = home_with(
            tmp.path(),
            &[(".rustup", 4096), (".npm", 2048), (".config", 128)],
        );

        let taken = drop_home_entries(
            &home,
            &[".rustup".to_string(), ".npm".to_string()],
            true,
            &mut Swept::default(),
        )
        .gone;

        let named: Vec<&str> = taken.iter().map(|e| e.rel.as_str()).collect();
        assert_eq!(named, [".npm", ".rustup"]);
        assert!(!home.join(".rustup").exists());
        assert!(!home.join(".npm").exists());
        assert!(
            home.join(".config/f").exists(),
            "an entry nobody named was taken"
        );
    }

    #[test]
    fn drop_reaches_a_nested_entry_by_its_relative_path() {
        // The name `sbx app show` prints once the view has descended, which is the only name a
        // reader has for what sits under a passthrough directory.
        let tmp = TmpDir::new();
        let home = home_with(
            tmp.path(),
            &[(".local/share/pnpm", 4096), (".local/share/ours", 2048)],
        );

        let taken = drop_home_entries(
            &home,
            &[".local/share/pnpm".to_string()],
            true,
            &mut Swept::default(),
        )
        .gone;

        assert_eq!(
            taken.len(),
            1,
            "expected one entry, got {taken:?}",
            taken = taken.len()
        );
        assert!(!home.join(".local/share/pnpm").exists());
        assert!(home.join(".local/share/ours/f").exists());
    }

    #[test]
    fn drop_refuses_a_name_that_resolves_out_of_the_home() {
        let tmp = TmpDir::new();
        let outside = tmp.path().join("outside");
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(outside.join("keep.txt"), b"mine").unwrap();
        let home = home_with(tmp.path(), &[(".npm", 128)]);
        std::os::unix::fs::symlink(&outside, home.join(".escape")).unwrap();

        let taken = drop_home_entries(
            &home,
            &["../outside".to_string(), ".escape".to_string()],
            true,
            &mut Swept::default(),
        )
        .gone;

        assert!(taken.is_empty(), "a name leaving the home was acted on");
        assert!(outside.join("keep.txt").exists());
    }

    /// The window this verb is written around, scheduled instead of raced.
    ///
    /// A drop resolves the entry it was named, then **sizes** it, then removes it. The sizing is a
    /// full walk of the tree about to go, so anything holding the home between the resolution and
    /// the removal has that walk's worth of time to rename a directory away and leave a link
    /// pointing out of the home in its place. A removal that re-read the name would then be sent
    /// wherever the link points, with the containment check already behind it and passed.
    ///
    /// The two calls the implementation makes back to back are made here with the swap between
    /// them, which is the same order the race produces and needs no timing to reach. What must hold
    /// is that the descriptor still names the directory it was opened on: the real tree goes, under
    /// the name it was renamed to, and what the link points at is not touched.
    #[test]
    fn a_removal_follows_the_descriptor_it_opened_and_not_the_name_it_was_given() {
        let tmp = TmpDir::new();
        let outside = tmp.path().join("outside");
        std::fs::create_dir_all(outside.join("pnpm/keep")).unwrap();
        std::fs::write(outside.join("pnpm/keep/theirs"), b"not mine to take").unwrap();
        let home = home_with(tmp.path(), &[(".local/share/pnpm", 4096)]);

        // What the implementation opens before it sizes anything.
        let dir = open_beneath(&home, Path::new(".local/share")).expect("the home holds it");

        // The swap, in the window the sizing walk opens.
        let share = home.join(".local/share");
        let stash = home.join("stash");
        std::fs::rename(&share, &stash).unwrap();
        std::os::unix::fs::symlink(&outside, &share).unwrap();

        remove_child(&dir, std::ffi::OsStr::new("pnpm")).expect("the entry is removed");

        assert!(
            outside.join("pnpm/keep/theirs").exists(),
            "the removal followed a link planted after the name was resolved"
        );
        assert!(
            !stash.join("pnpm").exists(),
            "the removal did not reach the directory the descriptor was opened on"
        );
    }

    /// `..` is not a symlink, so `O_NOFOLLOW` does not refuse it: a walk that took components as
    /// they came would climb out of the home into the data dir beside it, where the other apps'
    /// homes are. The refusal has to be on the component's kind.
    ///
    /// `.` is the other half of that, and it goes the other way: it names the directory the walk
    /// already stands in, so accepting it reaches nowhere new — and refusing it would drop
    /// `./.npm`, which is a name a user writes, on a verb that would then say nothing about having
    /// skipped it.
    #[test]
    fn the_walk_refuses_a_component_that_is_not_a_plain_name() {
        let tmp = TmpDir::new();
        let home = home_with(tmp.path(), &[(".npm", 128)]);

        for rel in ["..", "../..", ".npm/../..", "/etc", "/"] {
            assert!(
                open_beneath(&home, Path::new(rel)).is_err(),
                "the walk accepted `{rel}`"
            );
        }
        for rel in [".npm", "./.npm", ".", ""] {
            assert!(
                open_beneath(&home, Path::new(rel)).is_ok(),
                "the walk refused `{rel}`"
            );
        }
    }

    /// A name a user writes with a `./` in front of it reaches the same entry as one without.
    #[test]
    fn drop_takes_a_name_written_against_the_home_it_is_read_from() {
        let tmp = TmpDir::new();
        let home = home_with(tmp.path(), &[(".npm", 2048), (".config", 128)]);

        let taken =
            drop_home_entries(&home, &["./.npm".to_string()], true, &mut Swept::default()).gone;

        let named: Vec<&str> = taken.iter().map(|e| e.rel.as_str()).collect();
        assert_eq!(named, ["./.npm"]);
        assert!(!home.join(".npm").exists());
        assert!(home.join(".config/f").exists());
    }

    /// A link on the way down is refused at the step that meets it, rather than traversed — the
    /// static half of the same question the scheduled race above asks.
    #[test]
    fn the_walk_refuses_a_link_planted_on_the_way_down() {
        let tmp = TmpDir::new();
        let outside = tmp.path().join("outside");
        std::fs::create_dir_all(outside.join("pnpm")).unwrap();
        let home = home_with(tmp.path(), &[(".config", 128)]);
        std::fs::create_dir_all(home.join(".local")).unwrap();
        std::os::unix::fs::symlink(&outside, home.join(".local/share")).unwrap();

        assert!(
            open_beneath(&home, Path::new(".local/share")).is_err(),
            "the walk traversed a link the cage planted"
        );
        assert!(
            open_beneath(&home, Path::new(".local/share/pnpm")).is_err(),
            "the walk reached through a link the cage planted"
        );
    }

    #[test]
    fn drop_counts_an_entry_named_inside_another_only_once() {
        // Both names reach the same bytes; sizing them as two parts of one walk would report the
        // inner one as empty, and the outer removes it regardless.
        let tmp = TmpDir::new();
        let home = home_with(tmp.path(), &[(".local/share/pnpm", 4096)]);

        let taken = drop_home_entries(
            &home,
            &[".local/share/pnpm".to_string(), ".local".to_string()],
            false,
            &mut Swept::default(),
        )
        .gone;

        let named: Vec<&str> = taken.iter().map(|e| e.rel.as_str()).collect();
        assert_eq!(named, [".local"]);
        assert!(taken[0].bytes >= 4096, "the outer entry lost its size");
    }

    #[test]
    fn drop_previews_without_removing_anything() {
        let tmp = TmpDir::new();
        let home = home_with(tmp.path(), &[(".rustup", 4096)]);

        let taken = drop_home_entries(
            &home,
            &[".rustup".to_string()],
            false,
            &mut Swept::default(),
        )
        .gone;

        assert_eq!(taken.len(), 1);
        assert!(home.join(".rustup/f").exists(), "a preview removed a tree");
    }

    /// What a sweep could not take is named beside what it took, and is still counted nowhere: a
    /// removal its directory refuses, and a directory that cannot be looked into.
    #[test]
    fn a_sweep_names_what_it_could_not_take() {
        use std::os::unix::fs::PermissionsExt as _;
        let tmp = TmpDir::new();
        let home = home_with(tmp.path(), &[(".cache/deep", 128), (".npm", 128)]);
        let installs = home.join(".local/share/mise/installs");
        pool_with(&installs, "demo-tool", &["1.0.0", "2.0.0"], &[]);
        let mode = |at: &Path, m| {
            std::fs::set_permissions(at, std::fs::Permissions::from_mode(m)).unwrap();
        };
        // What the sweep says of `at` closed to `m`: how much it took, and its failures.
        let with = |at: &Path, m, sweep: &dyn Fn() -> (usize, Vec<io::Error>)| {
            mode(at, m);
            let (gone, failed) = sweep();
            mode(at, 0o700);
            let failed: Vec<String> = failed.iter().map(|e| e.to_string()).collect();
            (gone, failed.join("\n"))
        };
        mode(&home, 0o000);
        let refused = std::fs::read_dir(&home).is_err();
        mode(&home, 0o700);
        if !refused {
            skip_incapable!("running as root, which its own modes do not refuse");
            return;
        }
        let reset = |apply| {
            let home = &home;
            move || {
                let taken = reset_home(home, apply);
                (taken.gone.len(), taken.failed)
            }
        };
        let drop = || {
            let rels = [".npm".to_string(), ".cache/deep".to_string()];
            let taken = drop_home_entries(&home, &rels, true, &mut Swept::default());
            (taken.gone.len(), taken.failed)
        };
        let tools = || {
            let taken = prune_app_tools(&home, &[], true, &mut Swept::default());
            (taken.gone.len(), taken.failed)
        };
        let versions = || {
            let wanted = asking("demo-tool", &["2.0.0"]);
            let at = Path::new(".local/share/mise/installs");
            let taken = prune_stale_versions(&home, at, &wanted, true, &Swept::default());
            (taken.gone.len(), taken.failed)
        };
        for (what, at, m, sweep, gone, says) in [
            (
                "an unlisted home, previewed",
                &home,
                0o000,
                &reset(false) as &dyn Fn() -> _,
                0,
                vec!["cannot read"],
            ),
            (
                "a drop in it",
                &home,
                0o000,
                &drop,
                0,
                vec![".npm", ".cache"],
            ),
            (
                "a version its tool keeps",
                &installs.join("demo-tool"),
                0o500,
                &versions,
                0,
                vec!["cannot remove `demo-tool@1.0.0`"],
            ),
            (
                "a tool that is not listed",
                &installs.join("demo-tool"),
                0o000,
                &versions,
                0,
                vec!["cannot read", "installs/demo-tool"],
            ),
            (
                "a tool its pool keeps",
                &installs,
                0o500,
                &tools,
                0,
                vec!["cannot remove `demo-tool`"],
            ),
            (
                "a pool that is not listed",
                &installs,
                0o000,
                &tools,
                0,
                vec!["cannot read", "mise/installs"],
            ),
            (
                "an entry the home keeps",
                &home,
                0o500,
                &reset(true),
                0,
                vec![
                    "cannot remove `.cache`",
                    "cannot remove `.local`",
                    "cannot remove `.npm`",
                ],
            ),
        ] {
            let (took, failed) = with(at, m, sweep);
            assert_eq!(took, gone, "{what}");
            for part in says {
                assert!(failed.contains(part), "{what}: {failed:?} without {part}");
            }
        }
        assert_eq!(
            reset(true)().0,
            3,
            "the entries are still there to be taken"
        );
    }

    /// A link is an entry of its own: dropping it takes the link, at the link's size, and dropping
    /// it with what it points at takes both. One that leads nowhere is taken as any other.
    #[test]
    fn drop_takes_a_link_and_not_what_it_points_at() {
        let tmp = TmpDir::new();
        let home = home_with(tmp.path(), &[("b", 65536)]);
        for (link, to) in [("a", "b"), ("nowhere", "gone")] {
            std::os::unix::fs::symlink(to, home.join(link)).unwrap();
        }
        let drop = |names: &[&str], apply| {
            let rels: Vec<String> = names.iter().map(|n| n.to_string()).collect();
            let taken = drop_home_entries(&home, &rels, apply, &mut Swept::default());
            assert!(taken.failed.is_empty(), "{:?}", taken.failed);
            taken.gone
        };
        let [link] = &drop(&["a"], false)[..] else {
            panic!("the link alone is taken");
        };
        assert!(link.bytes < 65536, "a link announced as what it points at");
        assert_eq!(drop(&["a", "nowhere"], true).len(), 2);
        assert!(home.join("b/f").is_file(), "what the link pointed at went");
        std::os::unix::fs::symlink("b", home.join("a")).unwrap();
        assert_eq!(drop(&["a", "b"], true).len(), 2);
        assert_eq!(std::fs::read_dir(&home).unwrap().count(), 0);
    }

    /// The path of [`empty_a_home_wider_than_the_files_it_may_open`], for the process that runs it.
    const WIDE_HOME: &str = concat!(
        module_path!(),
        "::empty_a_home_wider_than_the_files_it_may_open"
    );

    /// A home with more entries than a process may have files open is emptied whole, and sized whole.
    /// In a process of its own, whose limit no other test shares.
    #[test]
    fn a_reset_empties_a_home_wider_than_the_files_it_may_open() {
        let ran = crate::testutil::run_alone(WIDE_HOME);
        assert!(ran.ended_well(), "{}{}", ran.stdout, ran.stderr);
    }

    /// The process [`a_reset_empties_a_home_wider_than_the_files_it_may_open`] runs.
    #[test]
    #[ignore = "run in a process of its own by a_reset_empties_a_home_wider_than_the_files_it_may_open"]
    fn empty_a_home_wider_than_the_files_it_may_open() {
        crate::testutil::when_run_alone(|dir| {
            let names: Vec<String> = (0..200).map(|n| format!("e{n:03}")).collect();
            let entries: Vec<(&str, usize)> = names.iter().map(|n| (n.as_str(), 1)).collect();
            let home = home_with(Path::new(dir), &entries);
            let limit = libc::rlimit {
                rlim_cur: 64,
                rlim_max: 64,
            };
            // SAFETY: `limit` is a live, initialised `rlimit` for the duration of the call, which
            // reads it.
            if unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &limit) } != 0 {
                return Err(io::Error::last_os_error());
            }
            let taken = reset_home(&home, true);
            assert!(taken.failed.is_empty(), "{:?}", taken.failed);
            assert_eq!(taken.gone.len(), names.len());
            assert_eq!(std::fs::read_dir(&home)?.count(), 0);
            Ok(())
        });
    }

    #[test]
    fn a_reset_empties_the_home_and_keeps_the_home() {
        let tmp = TmpDir::new();
        let home = home_with(
            tmp.path(),
            &[(".rustup", 4096), (".config", 128), (".local/share", 512)],
        );
        std::fs::write(home.join(".bash_history"), b"one line").unwrap();

        let taken = reset_home(&home, true).gone;

        let mut named: Vec<&str> = taken.iter().map(|e| e.rel.as_str()).collect();
        named.sort_unstable();
        assert_eq!(named, [".bash_history", ".config", ".local", ".rustup"]);
        assert!(home.is_dir(), "the home itself must survive its reset");
        assert_eq!(
            std::fs::read_dir(&home).unwrap().count(),
            0,
            "the home still holds something after a reset"
        );
    }

    #[test]
    fn a_reset_previews_without_removing_anything() {
        let tmp = TmpDir::new();
        let home = home_with(tmp.path(), &[(".config", 128)]);

        let taken = reset_home(&home, false).gone;

        assert_eq!(taken.len(), 1);
        assert!(
            home.join(".config/f").exists(),
            "a preview emptied the home"
        );
    }

    /// A reset reports every entry of a home by name, and the cage names them: the report carries
    /// the filtered form a terminal may see, while the entry itself goes by the name it has.
    #[test]
    fn a_reset_reports_a_cage_chosen_name_filtered_and_still_removes_it() {
        let tmp = TmpDir::new();
        let raw = "r\x1b[31mx";
        let home = home_with(tmp.path(), &[(raw, 128)]);

        let taken = reset_home(&home, true).gone;

        assert_eq!(
            taken.iter().map(|e| e.rel.clone()).collect::<Vec<_>>(),
            vec![crate::sandbox::sanitize(raw)]
        );
        assert!(!taken[0].rel.contains('\x1b'));
        assert!(
            std::fs::symlink_metadata(home.join(raw)).is_err(),
            "the entry reported must be the one that went"
        );
    }

    /// A reader over `projects`, with the shared store holding `shared`.
    fn reclaim_over(projects: &Path, shared: &[&str]) -> Reclaim {
        Reclaim {
            shared: shared.iter().map(OsString::from).collect(),
            projects_dir: projects.to_path_buf(),
            probed: std::cell::OnceCell::new(),
        }
    }

    /// What a removal gives back turns on how the store was seeded, as the seed recorded it:
    /// reflinked, the seeded store shares its data with the shared one and gives nothing back, so
    /// only the rest of the tree counts; copied, every byte does. Announcing the whole tree on a
    /// filesystem that reflinks would name a figure the disk never gets back.
    #[test]
    fn what_a_removal_gives_back_follows_how_the_store_was_seeded() {
        let tmp = TmpDir::new();
        let reclaim = reclaim_over(tmp.path(), &[]);
        let tree = |mode: &str| {
            let dir = tmp.path().join(mode);
            std::fs::create_dir_all(dir.join("store")).unwrap();
            std::fs::write(dir.join("store/seeded-by"), format!("{mode}\n")).unwrap();
            dir
        };
        assert_eq!(reclaim.given_usage(&tree("reflink"), 1000, 800), 200);
        assert_eq!(reclaim.given_usage(&tree("copy"), 1000, 800), 1000);
    }

    /// Only the store paths are seeded. The store's database under `nix/var` is written for the
    /// tree alone, so a removal gives it back even where the paths beside it are shared.
    #[test]
    fn the_store_database_counts_as_the_trees_own() {
        let tmp = TmpDir::new();
        let dir = tmp.path().join("tree");
        let path = seeded_store(&dir).join("abc-hello");
        let db = dir.join("store/nix/var/nix/db");
        std::fs::create_dir_all(&path).unwrap();
        std::fs::create_dir_all(&db).unwrap();
        std::fs::write(path.join("payload"), vec![b'x'; 64 * 1024]).unwrap();
        std::fs::write(db.join("db.sqlite"), vec![b'y'; 64 * 1024]).unwrap();
        std::fs::write(dir.join("store/seeded-by"), "reflink\n").unwrap();
        let reclaim = reclaim_over(tmp.path(), &["abc-hello"]);
        let seeded = tree_size(&seeded_store(&dir));
        let freed = reclaim.bytes(&dir);
        assert_eq!(freed, tree_size(&dir) - seeded);
        assert!(
            freed >= 64 * 1024,
            "the database is the tree's own and counts: {freed}"
        );
    }

    /// A tree seeded before the record was kept falls back on the filesystem's verdict, probed
    /// once for every such tree a reader meets, and never for a tree that carries a record.
    #[test]
    fn a_tree_without_a_record_falls_back_on_one_probe() {
        let tmp = TmpDir::new();
        let reclaim = reclaim_over(tmp.path(), &[]);
        let recorded = tmp.path().join("recorded");
        std::fs::create_dir_all(recorded.join("store")).unwrap();
        std::fs::write(recorded.join("store/seeded-by"), "copy\n").unwrap();
        assert_eq!(reclaim.given_usage(&recorded, 1000, 800), 1000);
        assert!(reclaim.probed.get().is_none(), "a record needs no probe");

        let legacy = tmp.path().join("legacy");
        std::fs::create_dir_all(&legacy).unwrap();
        let _ = reclaim.given_usage(&legacy, 1000, 800);
        assert!(
            reclaim.probed.get().is_some(),
            "a tree with no record is probed for"
        );
    }

    /// The breakdown a report asks for — a tree, and two of its subtrees — has to add up: each part
    /// reports what sizing it alone would report, the total reports what sizing the whole tree
    /// alone would report, and what is left over is the rest of the tree. Sizing the tree and then
    /// each part separately would walk the nested inodes twice.
    #[test]
    fn tree_usage_parts_splits_a_tree_without_walking_it_twice() {
        let tmp = TmpDir::new();
        let root = tmp.path().join("tree");
        for sub in ["store", "home", "other"] {
            std::fs::create_dir_all(root.join(sub)).unwrap();
            std::fs::write(root.join(sub).join("payload"), vec![b'x'; 4096]).unwrap();
        }

        let parts = [root.join("store"), root.join("home")];
        let (total, split) = tree_usage_parts(&root, &parts);

        assert_eq!(
            split[0],
            tree_usage(&root.join("store")),
            "store, on its own"
        );
        assert_eq!(split[1], tree_usage(&root.join("home")), "home, on its own");
        assert_eq!(total, tree_usage(&root), "the whole tree, walked once");
        // The remainder is `other/` and its payload, plus the root directory itself.
        assert_eq!(
            total.inodes - split[0].inodes - split[1].inodes,
            3,
            "what is left over is the rest of the tree, counted once"
        );

        // A part that is not there reports zero rather than borrowing from the total.
        let (again, missing) = tree_usage_parts(&root, &[root.join("absent")]);
        assert_eq!(missing[0], TreeUsage::default());
        assert_eq!(again, total);
    }

    /// An entry the size walk cannot read is counted, never passed over in silence: its bytes are
    /// missing from the figures, and a report has to be able to say so. One shape per place the walk
    /// can fail, each also read through the breakdown, whose total stays the whole tree's.
    #[test]
    fn an_entry_the_size_walk_cannot_read_is_counted() {
        use std::os::unix::fs::PermissionsExt;
        let mode = |p: &Path, m: u32| {
            std::fs::set_permissions(p, std::fs::Permissions::from_mode(m)).unwrap();
        };
        let tmp = TmpDir::new();
        let outer = tmp.path().join("outer");
        let root = outer.join("tree");
        for sub in ["store", "home"] {
            std::fs::create_dir_all(root.join(sub).join("deep")).unwrap();
            std::fs::write(root.join(sub).join("payload"), b"x").unwrap();
        }
        let parts = [root.join("store"), root.join("home")];
        let walk = || (tree_usage(&root), tree_usage_parts(&root, &parts));

        // A directory that cannot be listed, inside a part.
        let deep = root.join("home/deep");
        mode(&deep, 0o000);
        if std::fs::read_dir(&deep).is_ok() {
            mode(&deep, 0o700);
            skip_incapable!("running as root, which reads a directory its mode refuses");
            return;
        }
        let (whole, (total, split)) = walk();
        mode(&deep, 0o700);
        assert_eq!(whole.unreadable, 1, "{whole:?}");
        assert_eq!(split[1].unreadable, 1, "the part that holds it: {split:?}");
        assert_eq!(total, whole, "the breakdown's total is the whole tree's");

        // A directory that can be listed but not searched: each entry in it, a file and a directory
        // alike, cannot be examined, and each counts once.
        mode(&root.join("home"), 0o400);
        let (whole, (total, split)) = walk();
        mode(&root.join("home"), 0o700);
        assert_eq!(whole.unreadable, 2, "{whole:?}");
        assert_eq!(split[1].unreadable, 2, "{split:?}");
        assert_eq!(total, whole);

        // A part that cannot be examined, the tree above it not searchable: the part says so, and
        // the walk of the rest counts it where the whole tree's walk does.
        mode(&root, 0o400);
        let (whole, (total, split)) = walk();
        mode(&root, 0o700);
        assert_eq!(whole.unreadable, 2, "{whole:?}");
        assert_eq!(
            (split[0].unreadable, split[1].unreadable),
            (1, 1),
            "{split:?}"
        );
        assert_eq!(total, whole);

        // A root that cannot be examined at all.
        mode(&outer, 0o600);
        let (whole, (total, _)) = walk();
        mode(&outer, 0o700);
        assert_eq!(whole.unreadable, 1, "{whole:?}");
        assert_eq!(total, whole);

        // A root that is not there is nothing unread.
        assert_eq!(tree_usage(&tmp.path().join("absent")), TreeUsage::default());
    }

    /// A cage can make a tree as deep as it likes in a directory it writes, and `sbx store` sizes
    /// its subtrees on threads of their own: a walk taking one native frame per level would abort
    /// the process there. The walk runs on a small stack, which a few thousand levels overflow; the
    /// tree stays shallow enough for every path in it to resolve, for the reason
    /// `a_tree_deeper_than_its_stack_is_removed` gives.
    #[test]
    fn a_tree_deeper_than_its_stack_is_sized() {
        crate::testutil::hold_a_descriptor_a_level();
        let tmp = TmpDir::new();
        let root = tmp.path().join("deep");
        let mut dir = root.clone();
        for _ in 0..1_800 {
            dir.push("a");
        }
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("bottom"), b"x").unwrap();

        let sizing = root.clone();
        let usage = std::thread::Builder::new()
            .stack_size(128 * 1024)
            .spawn(move || tree_usage(&sizing))
            .unwrap()
            .join()
            .unwrap();
        force_remove_dir_all(&root).expect("the deep tree is removed");
        assert_eq!(
            (usage.inodes, usage.unreadable),
            (1 + 1_800 + 1, 0),
            "every level and the file at the bottom: {usage:?}"
        );
    }

    /// A symlink is sized as the link, never as the tree it points at — the root of the walk as
    /// much as an entry inside it. A cage writes these names itself (`.cache -> /nix/store`), and a
    /// removal that reports the target's figures promises bytes that unlinking a name never frees,
    /// while a link inside a tree would count the same files twice.
    #[test]
    fn tree_usage_does_not_walk_through_a_symlink_root_or_part() {
        let tmp = TmpDir::new();
        let target = tmp.path().join("target");
        std::fs::create_dir_all(target.join("sub")).unwrap();
        std::fs::write(target.join("sub/payload"), vec![b'x'; 64 * 1024]).unwrap();
        let big = tree_usage(&target);
        assert!(big.inodes >= 3, "the target tree is the large one");

        let home = tmp.path().join("home");
        std::fs::create_dir_all(&home).unwrap();
        std::os::unix::fs::symlink(&target, home.join("cache")).unwrap();

        let link = tree_usage(&home.join("cache"));
        assert_eq!(
            link.inodes, 1,
            "a symlink root is one entry, not the tree it names"
        );
        assert!(link.bytes < big.bytes, "nor the tree's bytes: {link:?}");

        // The same through the breakdown: the part is the link, and the whole home is the link plus
        // the directory holding it.
        let (whole, parts) = tree_usage_parts(&home, &[home.join("cache")]);
        assert_eq!(parts[0], link);
        assert_eq!(whole.inodes, 2, "the home and the link it holds");
    }

    /// A hardlinked file occupies one inode and one set of blocks however many names point at it,
    /// so the walk must count it once — the property that makes every reported size honest for a
    /// nix store, which deduplicates identical content into `.links`.
    #[test]
    fn tree_usage_counts_a_hardlinked_file_once() {
        let tmp = TmpDir::new();
        let root = tmp.path().join("tree");
        std::fs::create_dir_all(root.join("sub")).unwrap();

        // One 8 KiB payload, reachable under three names in two directories.
        let payload = vec![b'x'; 8192];
        std::fs::write(root.join("original"), &payload).unwrap();
        std::fs::hard_link(root.join("original"), root.join("link-a")).unwrap();
        std::fs::hard_link(root.join("original"), root.join("sub/link-b")).unwrap();

        let linked = tree_usage(&root);

        // The same tree with the two extra names removed: identical occupancy, since the links
        // never held storage of their own.
        let plain = tmp.path().join("plain");
        std::fs::create_dir_all(plain.join("sub")).unwrap();
        std::fs::write(plain.join("original"), &payload).unwrap();
        let unlinked = tree_usage(&plain);

        assert_eq!(
            linked, unlinked,
            "the two extra links must add neither bytes nor inodes"
        );
        // Teeth on the absolute count too, so a walk that silently skipped files cannot pass:
        // `tree/`, `tree/sub/`, and the single payload inode.
        assert_eq!(linked.inodes, 3);
        assert!(
            linked.bytes >= 8192,
            "the payload's blocks are counted once"
        );
    }

    /// The declared-operations plane is swept here too.
    ///
    /// It prunes itself on every launch and every read, which covers a machine in use. This sweep is
    /// for the other case — a data directory nothing launches from any more, where nothing will ever
    /// trigger that healing — so leaving it out would mean `sbx gc` cleaning every runtime directory
    /// except one.
    #[test]
    fn the_task_planes_directory_is_swept_with_the_rest() {
        assert_eq!(
            runtime_entry_pid("1234", &[""]),
            Some(1234),
            "a task plane directory is named by a bare pid, like the portal's"
        );
        assert!(
            RUNTIME_DIRS.iter().any(|(dir, _)| *dir == "tasks"),
            "the task plane must be in the sweep: {RUNTIME_DIRS:?}"
        );
    }

    /// A per-invocation proxy's files are collected with the session that made them.
    ///
    /// A task's proxy names its artifacts `<pid>.t<n>` so that two invocations of one session do not
    /// race for the same paths. That suffix has to stay readable *here*, because this sweep is the
    /// only thing that removes them: a `SIGKILL`ed session runs no `Drop`, and each invocation
    /// leaves a ~460 KB CA behind. A name this cannot parse is kept forever, so the two modules
    /// agree on the separator, and this test is where that agreement is written down.
    #[test]
    fn a_per_invocation_proxys_files_are_swept_with_their_session() {
        let egress = prefixes_of("egress");
        assert_eq!(runtime_entry_pid("ca-1234.t0.pem", egress), Some(1234));
        for socket in crate::sandbox::egress::sockets(Path::new("/d"), 1234, ".t499") {
            let name = socket.file_name().unwrap().to_str().unwrap();
            assert_eq!(runtime_entry_pid(name, egress), Some(1234), "{name}");
        }
        // The session's own proxy carries no suffix at all, and still reads the same.
        assert_eq!(runtime_entry_pid("ca-1234.pem", egress), Some(1234));

        // A task that declares `spawn` stands up an exec supervisor of its own, whose socket lands
        // in `<data>/proc/` with the same per-invocation suffix. The separator is what makes it
        // sweepable, and the same regression is available in this directory as in the egress one.
        let proc = prefixes_of("proc");
        assert_eq!(runtime_entry_pid("notif-1234.t3.sock", proc), Some(1234));
        assert_eq!(runtime_entry_pid("notif-1234.sock", proc), Some(1234));
    }

    /// The prefixes [`RUNTIME_DIRS`] gives the directory `dir`.
    fn prefixes_of(dir: &str) -> &'static [&'static str] {
        let mut found = RUNTIME_DIRS.iter().filter(|(name, _)| *name == dir);
        found.next().expect("a directory of the sweep").1
    }

    #[test]
    fn runtime_entry_pid_reads_only_the_names_it_owns() {
        // the egress files, each keyed by the launcher pid before its extension
        let egress = prefixes_of("egress");
        assert_eq!(runtime_entry_pid("ca-1234.pem", egress), Some(1234));
        assert_eq!(runtime_entry_pid("proxy-1234.sock", egress), Some(1234));
        assert_eq!(runtime_entry_pid("control-99.sock", egress), Some(99));

        // The stats files share the directory but NOT the sweep: they outlive their session as
        // `sbx net stats`' data. Neither the file nor a flush intermediate may ever be identified.
        assert_eq!(runtime_entry_pid("stats-1234-99887766", egress), None);
        assert_eq!(runtime_entry_pid("stats-1234-99887766.tmp.0", egress), None);

        // The other directories' shapes.
        let of = |dir: &str, name: &str| runtime_entry_pid(name, prefixes_of(dir));
        assert_eq!(of("forward", "fwd-77"), Some(77));
        assert_eq!(of("proc", "notif-77.sock"), Some(77));
        // A bare-pid directory name (the portal's) matches the empty prefix.
        assert_eq!(of("portal", "4242"), Some(4242));
        // So does the directory a cage's own files are staged in, whatever its number.
        assert_eq!(of("etc", "1234.7"), Some(1234));

        // Anything not positively identified is left alone — the sweep never guesses.
        assert_eq!(runtime_entry_pid("ca-notapid.pem", egress), None);
        assert_eq!(runtime_entry_pid("README", egress), None);
        assert_eq!(runtime_entry_pid("ca-.pem", egress), None);
        assert_eq!(runtime_entry_pid("notes.txt", &[""]), None);
    }

    #[test]
    fn sweep_runtime_dirs_removes_only_the_entries_of_dead_launches() {
        use std::os::unix::fs::PermissionsExt;
        let data = TmpDir::new();
        let root = data.path();
        let egress = root.join("egress");
        let forward = root.join("forward");
        let portal = root.join("portal");
        let sshagent = root.join("ssh-agent");
        let fs = root.join("fs");
        std::fs::create_dir_all(&fs).unwrap();
        std::fs::create_dir_all(&egress).unwrap();
        std::fs::create_dir_all(&forward).unwrap();
        std::fs::create_dir_all(&portal).unwrap();
        std::fs::create_dir_all(&sshagent).unwrap();

        // pid 1 is live, pid 2 is gone.
        for name in ["ca-1.pem", "proxy-1.sock", "ca-2.pem", "control-2.sock"] {
            std::fs::write(egress.join(name), b"x").unwrap();
        }
        // The files a cage is given of the proxy's names and of its ssh configuration, and the two
        // sockets of the exec supervisor.
        let proc = root.join("proc");
        std::fs::create_dir_all(&proc).unwrap();
        let mut others = Vec::new();
        for (dir, name) in [
            (&egress, "hosts-"),
            (&egress, "sshcfg-"),
            (&proc, "control-"),
            (&proc, "notif-"),
        ] {
            let [live, dead] = [1, 2].map(|pid| dir.join(format!("{name}{pid}.sock")));
            std::fs::write(&live, b"x").unwrap();
            std::fs::write(&dead, b"x").unwrap();
            others.push((live, dead));
        }
        // The stats of BOTH launches, and an unrecognised file, must survive either way.
        std::fs::write(egress.join("stats-1-111"), b"x").unwrap();
        std::fs::write(egress.join("stats-2-222"), b"x").unwrap();
        std::fs::write(egress.join("keepme"), b"x").unwrap();
        // Directory-shaped entries: the forwarder's socket dir and the portal's runtime dir.
        std::fs::create_dir_all(forward.join("fwd-2").join("nested")).unwrap();
        std::fs::create_dir(portal.join("1")).unwrap();
        std::fs::create_dir(portal.join("2")).unwrap();
        // The ssh-agent broker's socket, which a signal-killed session leaves behind (its guard's
        // `Drop` never runs) — the case this backstop exists for.
        std::fs::write(sshagent.join("agent-1.sock"), b"x").unwrap();
        std::fs::write(sshagent.join("agent-2.sock"), b"x").unwrap();
        // …and its decision-log socket beside it, which is left behind the same way.
        std::fs::write(sshagent.join("control-1.sock"), b"x").unwrap();
        std::fs::write(sshagent.join("control-2.sock"), b"x").unwrap();
        // A launch's brokers: the record socket they share, and the directory their own sockets
        // live in. A signal-killed session leaves both, which is what this backstop is for.
        let broker = root.join("broker");
        std::fs::create_dir_all(broker.join("1")).unwrap();
        std::fs::create_dir_all(broker.join("2")).unwrap();
        std::fs::write(broker.join("1").join("gpg-agent.sock"), b"x").unwrap();
        std::fs::write(broker.join("2").join("gpg-agent.sock"), b"x").unwrap();
        std::fs::write(broker.join("control-1.sock"), b"x").unwrap();
        std::fs::write(broker.join("control-2.sock"), b"x").unwrap();
        // The signer feed's socket, left behind the same way.
        let signer = root.join("signer");
        std::fs::create_dir_all(&signer).unwrap();
        std::fs::write(signer.join("control-1.sock"), b"x").unwrap();
        std::fs::write(signer.join("control-2.sock"), b"x").unwrap();
        // The socket of a web console, whose launcher is the console itself.
        let web = root.join("web");
        std::fs::create_dir_all(&web).unwrap();
        std::fs::write(web.join("control-1.sock"), b"x").unwrap();
        // In a volume it is a link, which leads nowhere once the console is gone.
        std::os::unix::fs::symlink("/gone", web.join("control-2.sock")).unwrap();
        // The filesystem lens's log socket, and the `[fs]` mask decoys — a directory holding a
        // mode-000 file, which the removal has to cope with rather than trip on.
        std::fs::write(fs.join("control-1.sock"), b"x").unwrap();
        std::fs::write(fs.join("control-2.sock"), b"x").unwrap();
        for pid in [1, 2] {
            let dir = fs.join(format!("mask-{pid}"));
            std::fs::create_dir_all(dir.join("dir")).unwrap();
            std::fs::write(dir.join("file"), b"").unwrap();
            std::fs::set_permissions(dir.join("file"), std::fs::Permissions::from_mode(0o000))
                .unwrap();
        }

        // The files each cage reads in its `/etc`, one directory per cage a launch has made.
        let etc = root.join("etc");
        for cage in ["1.0", "2.0", "2.7"] {
            std::fs::create_dir_all(etc.join(cage).join("open")).unwrap();
            std::fs::write(etc.join(cage).join("open/xdg-open"), b"x").unwrap();
        }

        let live = |pid: u32| pid == 1;

        // A dry run identifies the dead entries and changes nothing.
        let listed = sweep_runtime_dirs_with(root, false, &live);
        assert_eq!(
            listed.len(),
            14 + others.len(),
            "ca-2, control-2, fwd-2, portal/2, agent-2, ssh-agent/control-2, broker/2, \
             broker/control-2, signer/control-2, web/control-2, fs/control-2, fs/mask-2, etc/2.0, \
             etc/2.7, and the {} others: {listed:?}",
            others.len()
        );
        assert!(
            egress.join("ca-2.pem").exists(),
            "a dry run removes nothing"
        );
        assert!(forward.join("fwd-2").exists());

        // The sweep removes exactly those — files and directories alike.
        let removed = sweep_runtime_dirs_with(root, true, &live);
        assert_eq!(removed.len(), 14 + others.len());
        for (live, dead) in &others {
            assert!(live.exists() && !dead.exists(), "{}", dead.display());
        }
        assert!(
            etc.join("1.0/open/xdg-open").exists(),
            "a live launch keeps the files its cage reads"
        );
        assert!(!etc.join("2.0").exists() && !etc.join("2.7").exists());
        assert!(
            !broker.join("2").exists() && !broker.join("control-2.sock").exists(),
            "a dead launch's broker sockets and their shared record go together"
        );
        assert!(
            broker.join("1").join("gpg-agent.sock").exists()
                && broker.join("control-1.sock").exists(),
            "a live launch keeps both"
        );
        assert!(!signer.join("control-2.sock").exists());
        assert!(signer.join("control-1.sock").exists());
        assert!(web.join("control-2.sock").symlink_metadata().is_err());
        assert!(web.join("control-1.sock").exists());
        assert!(
            !fs.join("mask-2").exists(),
            "a dead launch's mask decoys go, mode-000 file and all"
        );
        assert!(!fs.join("control-2.sock").exists());
        assert!(
            fs.join("mask-1").exists() && fs.join("control-1.sock").exists(),
            "a live launch keeps the decoys its cage is mounted from"
        );
        assert!(!egress.join("ca-2.pem").exists());
        assert!(!egress.join("control-2.sock").exists());
        assert!(!sshagent.join("agent-2.sock").exists());
        assert!(!sshagent.join("control-2.sock").exists());
        assert!(
            sshagent.join("agent-1.sock").exists() && sshagent.join("control-1.sock").exists(),
            "a live launch keeps its broker socket and its log socket"
        );
        assert!(
            !forward.join("fwd-2").exists(),
            "a directory entry is removed recursively"
        );
        assert!(!portal.join("2").exists());

        // The live launch keeps its plumbing, and the stats of the DEAD launch survive too.
        assert!(
            egress.join("ca-1.pem").exists(),
            "a live launch is never touched"
        );
        assert!(egress.join("proxy-1.sock").exists());
        assert!(portal.join("1").exists());
        assert!(egress.join("stats-1-111").exists());
        assert!(
            egress.join("stats-2-222").exists(),
            "a dead launch's stats outlive it — they are `sbx net stats`' data"
        );
        assert!(
            egress.join("keepme").exists(),
            "an unrecognised name is left alone"
        );

        // Idempotent: a second sweep finds nothing left.
        assert!(sweep_runtime_dirs_with(root, true, &live).is_empty());
    }

    /// A cage can make a tree as deep as it likes in a directory it writes, and every removal of
    /// such a directory goes through [`force_remove_dir_all`]: a walk taking one native stack frame
    /// per level would abort the process on a stack overflow. The removal runs on a small stack,
    /// which a few thousand levels overflow, so the tree stays shallow enough for every path in it
    /// to resolve: nix's search for runtime roots reads every descriptor of this process, and one
    /// on a path longer than `PATH_MAX` fails it for a test running nix at the same time.
    #[test]
    fn a_tree_deeper_than_its_stack_is_removed() {
        let tmp = TmpDir::new();
        let root = tmp.path().join("deep");
        let mut dir = root.clone();
        for _ in 0..1_800 {
            dir.push("a");
        }
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("bottom"), b"x").unwrap();

        let removing = root.clone();
        let removed = std::thread::Builder::new()
            .stack_size(128 * 1024)
            .spawn(move || force_remove_dir_all(&removing))
            .unwrap()
            .join()
            .unwrap();
        removed.expect("the deep tree is removed");
        assert!(!root.exists());
    }

    /// A directory is moved up whole, under another name each time, and one that is no longer there
    /// is not said to be.
    #[test]
    fn a_directory_moved_up_is_found_under_the_name_it_was_given() {
        let tmp = TmpDir::new();
        let open = |path: &Path| {
            use std::os::unix::ffi::OsStrExt as _;
            let path = std::ffi::CString::new(path.as_os_str().as_bytes()).unwrap();
            open_dir_handle(None, &path).unwrap()
        };
        let mut names = HashSet::new();
        for _ in 0..2 {
            std::fs::create_dir_all(tmp.path().join("below/dir/in")).unwrap();
            let (from, to) = (open(&tmp.path().join("below")), open(tmp.path()));
            let up = move_up(&from, c"dir", &to).expect("it is moved");
            assert!(tmp.path().join(&up).join("in").is_dir());
            assert!(!tmp.path().join("below/dir").exists());
            assert!(move_up(&from, c"dir", &to).is_err());
            names.insert(up);
        }
        assert_eq!(names.len(), 2);
    }

    /// An entry the sweep cannot remove stays, and is not counted among those removed: the count
    /// `sbx gc` prints is what went.
    #[test]
    fn sweep_runtime_dirs_reports_only_what_it_removed() {
        use std::os::unix::fs::PermissionsExt as _;
        let data = TmpDir::new();
        let egress = data.path().join("egress");
        std::fs::create_dir_all(&egress).unwrap();
        std::fs::write(egress.join("ca-4242.pem"), b"x").unwrap();
        // An entry cannot be unlinked from a directory its mode keeps read-only.
        let mode = |m| std::fs::set_permissions(&egress, std::fs::Permissions::from_mode(m));
        mode(0o555).unwrap();
        if std::fs::File::create(egress.join("probe")).is_ok() {
            mode(0o700).unwrap();
            skip_incapable!("running as root, which writes into a directory its mode refuses");
            return;
        }
        let removed = sweep_runtime_dirs_with(data.path(), true, &|_| false);
        mode(0o700).unwrap();
        assert!(
            egress.join("ca-4242.pem").exists(),
            "the fixture's removal was expected to fail"
        );
        assert!(removed.is_empty(), "{removed:?}");
    }

    /// The task plane's sweep lock lives among the session directories it guards, and holds only
    /// while nothing removes it: a lock file swept away while held is created afresh by the next
    /// taker, which then holds a lock of its own beside the first. This sweep takes a dead
    /// session's directory there and leaves the lock.
    #[test]
    fn the_task_planes_sweep_lock_outlives_the_runtime_sweep() {
        use crate::sandbox::task_control::{SWEEP_LOCK, tasks_dir};
        let data = TmpDir::new();
        let tasks = tasks_dir(data.path());
        std::fs::create_dir_all(tasks.join("4242")).unwrap();
        std::fs::write(tasks.join(SWEEP_LOCK), b"").unwrap();
        let removed = sweep_runtime_dirs_with(data.path(), true, &|_| false);
        assert_eq!(
            removed,
            vec![tasks.join("4242")],
            "a dead session's directory goes"
        );
        assert!(tasks.join(SWEEP_LOCK).exists(), "the sweep lock stays");
    }

    #[test]
    fn sweep_runtime_dirs_tolerates_absent_directories() {
        let data = TmpDir::new();
        // None of the runtime directories exist yet (a fresh data dir) — the sweep is a no-op, not
        // an error, so it can run unconditionally at the head of every launch.
        assert!(sweep_runtime_dirs_with(data.path(), true, &|_| false).is_empty());
    }

    #[test]
    fn prune_flake_roots_drops_only_removed_packages() {
        let store = TmpDir::new();
        let gcroots = store.path().join("nix/var/nix/gcroots");
        std::fs::create_dir_all(&gcroots).unwrap();
        // two flake roots, plus a base/tool root and nix's own auto dir that must be untouched
        for name in ["sbx-flake-hello", "sbx-flake-gone", "abcd-coreutils"] {
            std::os::unix::fs::symlink("/nix/store/x", gcroots.join(name)).unwrap();
        }
        std::fs::create_dir(gcroots.join("auto")).unwrap();

        let current = BTreeSet::from(["hello".to_string()]);

        // a dry run lists the stale root without removing it
        let listed = prune_flake_roots(store.path(), &current, false);
        assert_eq!(listed.len(), 1);
        assert!(gcroots.join("sbx-flake-gone").symlink_metadata().is_ok());

        // a prune removes exactly the removed package's root
        let removed = prune_flake_roots(store.path(), &current, true);
        assert_eq!(removed.len(), 1);
        assert!(gcroots.join("sbx-flake-gone").symlink_metadata().is_err());
        // the current flake root, the base root, and nix's auto dir are all left alone
        assert!(gcroots.join("sbx-flake-hello").symlink_metadata().is_ok());
        assert!(gcroots.join("abcd-coreutils").symlink_metadata().is_ok());
        assert!(gcroots.join("auto").is_dir());
    }

    #[test]
    fn prune_project_package_roots_keeps_declared_and_multi_output_siblings() {
        let data = TmpDir::new();
        let gcroots = data.path().join("gcroots");
        let id = "proj1";
        let proj = gcroots.join("projects").join(id);
        std::fs::create_dir_all(&proj).unwrap();

        // A bare-`nix:` root and its multi-output sibling (`nix build --out-link gzip` links `gzip`
        // AND `gzip-man`); a declared prebuilt root with its `.expr` stamp; and a removed prebuilt
        // root, also with a stamp. Plus a stray non-symlink that must never be touched.
        let link = |name: &str| {
            std::os::unix::fs::symlink(format!("/nix/store/h-{name}"), proj.join(name)).unwrap();
        };
        for name in ["gzip", "gzip-man", "deb-cursor", "tarball-gone"] {
            link(name);
        }
        std::fs::write(proj.join("deb-cursor.expr"), b"stampA").unwrap();
        std::fs::write(proj.join("tarball-gone.expr"), b"stampB").unwrap();
        std::fs::write(proj.join("README"), b"note").unwrap();

        // gzip (and its -man sibling) and deb-cursor stay declared; tarball-gone is removed.
        let current = DeclaredRoots {
            project: BTreeSet::from(["gzip".to_string(), "deb-cursor".to_string()]),
            ..DeclaredRoots::default()
        };

        // A dry run lists exactly the removed root, removing nothing (not even its stamp).
        let listed = prune_project_package_roots(&gcroots, id, &current, false);
        assert_eq!(listed.len(), 1);
        assert!(listed[0].ends_with("tarball-gone"));
        assert!(proj.join("tarball-gone").symlink_metadata().is_ok());
        assert!(proj.join("tarball-gone.expr").exists());

        // A prune drops only the removed root, and its `.expr` stamp with it.
        let removed = prune_project_package_roots(&gcroots, id, &current, true);
        assert_eq!(removed.len(), 1);
        assert!(proj.join("tarball-gone").symlink_metadata().is_err());
        assert!(!proj.join("tarball-gone.expr").exists());

        // The declared roots, the multi-output sibling, the kept root's stamp, and the stray plain
        // file all survive.
        assert!(proj.join("gzip").symlink_metadata().is_ok());
        assert!(proj.join("gzip-man").symlink_metadata().is_ok());
        assert!(proj.join("deb-cursor").symlink_metadata().is_ok());
        assert!(proj.join("deb-cursor.expr").exists());
        assert!(proj.join("README").exists());

        // An absent project directory is a clean no-op, never an error.
        assert!(prune_project_package_roots(&gcroots, "nope", &current, true).is_empty());
    }

    /// A pruned root's stamp is a plain file. A link named like it is the out-link of another
    /// package, one named `<name>.expr`, and a prune of `<name>` that took it for the stamp deleted
    /// the root of a package still declared.
    #[test]
    fn pruning_a_root_keeps_the_out_link_of_a_package_named_like_its_stamp() {
        let data = TmpDir::new();
        let gcroots = data.path().join("gcroots");
        let id = "proj1";
        let proj = gcroots.join("projects").join(id);
        std::fs::create_dir_all(&proj).unwrap();
        std::os::unix::fs::symlink("/nix/store/h-jq", proj.join("jq")).unwrap();
        // The output it roots is a single file, as a derivation may build: the link resolves to a
        // plain file, and only the link itself says it is no stamp.
        let output = data.path().join("h-jq.expr");
        std::fs::write(&output, b"#!/bin/sh\n").unwrap();
        std::os::unix::fs::symlink(&output, proj.join("jq.expr")).unwrap();
        let current = DeclaredRoots {
            project: BTreeSet::from(["jq.expr".to_string()]),
            ..DeclaredRoots::default()
        };
        let removed = prune_project_package_roots(&gcroots, id, &current, true);
        assert_eq!(removed, [proj.join("jq")]);
        assert!(
            proj.join("jq.expr").symlink_metadata().is_ok(),
            "the declared package `jq.expr` keeps its out-link"
        );
    }

    /// Each launch's directory is judged by the names that launch declares: the project's own by
    /// the baseline's, an app's by that app's merged set. An out-link a launch left under a name
    /// another launch declares is no longer kept for it, and an app the project no longer has
    /// keeps nothing, nor its directory once emptied.
    #[test]
    fn prune_project_package_roots_judges_each_launch_by_its_own_names() {
        let data = TmpDir::new();
        let gcroots = data.path().join("gcroots");
        let id = "proj1";
        let proj = gcroots.join("projects").join(id);
        let link = |dir: &Path, name: &str| {
            std::fs::create_dir_all(dir).unwrap();
            std::os::unix::fs::symlink(format!("/nix/store/h-{name}"), dir.join(name)).unwrap();
        };
        // The project's own launch declares `node`; `core` there is an app's, rooted before each
        // app had a directory of its own.
        link(&proj, "node");
        link(&proj, "core");
        link(&proj.join("apps/alpha"), "core");
        link(&proj.join("apps/alpha"), "node");
        link(&proj.join("apps/alpha"), "gone");
        link(&proj.join("apps/removed"), "core");
        link(&proj.join("apps/removed"), "node");
        let declared = DeclaredRoots {
            project: BTreeSet::from(["node".to_string()]),
            apps: [(
                "alpha".to_string(),
                BTreeSet::from(["node".to_string(), "core".to_string()]),
            )]
            .into(),
        };

        let mut listed = prune_project_package_roots(&gcroots, id, &declared, false);
        listed.sort();
        let mut stale = vec![
            proj.join("core"),
            proj.join("apps/alpha/gone"),
            proj.join("apps/removed/core"),
            proj.join("apps/removed/node"),
        ];
        stale.sort();
        assert_eq!(listed, stale, "a dry run lists each launch's stale roots");
        assert!(proj.join("apps/removed/core").symlink_metadata().is_ok());

        let mut removed = prune_project_package_roots(&gcroots, id, &declared, true);
        removed.sort();
        assert_eq!(removed, stale);
        for kept in ["node", "apps/alpha/core", "apps/alpha/node"] {
            assert!(proj.join(kept).symlink_metadata().is_ok(), "{kept} is kept");
        }
        assert!(
            !proj.join("apps/removed").exists(),
            "the emptied directory of an app the project no longer has goes"
        );
        assert!(proj.join("apps/alpha").is_dir());
    }

    #[test]
    fn prune_superseded_roots_drops_only_roots_no_current_out_link_keeps() {
        let store = TmpDir::new();
        let gcroots = store.path().join("nix/var/nix/gcroots");
        std::fs::create_dir_all(&gcroots).unwrap();
        // Seed roots: two current (a keep out-link points at them) and two superseded (nothing does).
        for name in [
            "aaa-glibc-2.42-67",
            "bbb-mise-2026.7.5",
            "ccc-mise-2026.6.0", // an older engine — superseded
            "ddd-chromium-old",  // a rolled-away app build — superseded
        ] {
            std::os::unix::fs::symlink(format!("/nix/store/{name}"), gcroots.join(name)).unwrap();
        }
        // Off-limits: nix's own indirect-root dir and a flake root owned by `prune_flake_roots`.
        std::fs::create_dir(gcroots.join("auto")).unwrap();
        std::os::unix::fs::symlink("/nix/store/x", gcroots.join("sbx-flake-hello")).unwrap();

        let keep = BTreeSet::from([
            OsString::from("aaa-glibc-2.42-67"),
            OsString::from("bbb-mise-2026.7.5"),
        ]);

        // A dry run lists the superseded roots without removing anything.
        let listed = prune_superseded_roots(store.path(), &keep, false);
        assert_eq!(listed.len(), 2);
        assert!(gcroots.join("ccc-mise-2026.6.0").symlink_metadata().is_ok());

        // A prune drops exactly the two superseded roots.
        let removed = prune_superseded_roots(store.path(), &keep, true);
        assert_eq!(removed.len(), 2);
        assert!(
            gcroots
                .join("ccc-mise-2026.6.0")
                .symlink_metadata()
                .is_err()
        );
        assert!(gcroots.join("ddd-chromium-old").symlink_metadata().is_err());
        // The current builds, the flake root, and nix's auto dir are untouched.
        assert!(gcroots.join("aaa-glibc-2.42-67").symlink_metadata().is_ok());
        assert!(gcroots.join("bbb-mise-2026.7.5").symlink_metadata().is_ok());
        assert!(gcroots.join("sbx-flake-hello").symlink_metadata().is_ok());
        assert!(gcroots.join("auto").is_dir());
    }

    #[test]
    fn a_link_the_cage_put_on_the_way_to_gcroots_has_nothing_it_leads_to_pruned() {
        // The project's cage writes its store. A link at `gcroots`, or above it at `var`, leads to a
        // directory of the host: neither pass lists it or removes the links it holds.
        for linked in ["nix/var/nix/gcroots", "nix/var"] {
            let store = TmpDir::new();
            let elsewhere = TmpDir::new();
            let held = if linked == "nix/var" {
                elsewhere.path().join("nix/gcroots")
            } else {
                elsewhere.path().to_path_buf()
            };
            std::fs::create_dir_all(&held).unwrap();
            for name in ["sbx-flake-gone", "ccc-mise-2026.6.0"] {
                std::os::unix::fs::symlink("/nix/store/x", held.join(name)).unwrap();
            }
            let at = store.path().join(linked);
            std::fs::create_dir_all(at.parent().unwrap()).unwrap();
            std::os::unix::fs::symlink(elsewhere.path(), &at).unwrap();

            for prune in [false, true] {
                assert!(prune_flake_roots(store.path(), &BTreeSet::new(), prune).is_empty());
                assert!(prune_superseded_roots(store.path(), &BTreeSet::new(), prune).is_empty());
            }
            for name in ["sbx-flake-gone", "ccc-mise-2026.6.0"] {
                assert!(
                    held.join(name).symlink_metadata().is_ok(),
                    "{name}, reached through `{linked}`, is still there"
                );
            }
        }
    }

    /// A fixture with one out-link in every family [`project_keep_roots`] reads, and the seed root
    /// of the base build (`h2-build`, the third family's) in a project store.
    fn keep_roots_fixture(data: &Path) -> (PathBuf, Vec<PathBuf>, PathBuf) {
        let gcroots = data.join("gcroots");
        let families = vec![
            gcroots.join("projects/p/nix-tools"),
            gcroots.join("projects/p"),
            gcroots.join("base/rev1"),
            gcroots.join("gui/rev1"),
            gcroots.join("gpu/rev1"),
            gcroots.join("audio/rev1"),
            gcroots.join("mise/mrev1"),
            gcroots.join("projects/p/apps/alpha"),
        ];
        for (n, dir) in families.iter().enumerate() {
            std::fs::create_dir_all(dir).unwrap();
            std::os::unix::fs::symlink(format!("/nix/store/h{n}-build"), dir.join("link")).unwrap();
        }
        let roots = data.join("store/nix/var/nix/gcroots");
        std::fs::create_dir_all(&roots).unwrap();
        std::os::unix::fs::symlink("/nix/store/h2-build", roots.join("h2-build")).unwrap();
        (gcroots, families, roots.join("h2-build"))
    }

    /// One name rooted by the project's launch and by two apps' holds three builds, and each is
    /// kept: an app's directory is read as a family of its own.
    #[test]
    fn project_keep_roots_keeps_every_launchs_build_of_one_name() {
        let data = TmpDir::new();
        let gcroots = data.path().join("gcroots");
        let proj = gcroots.join("projects/p");
        for (dir, target) in [
            (proj.clone(), "h1-hello"),
            (proj.join("apps/alpha"), "h2-cowsay"),
            (proj.join("apps/beta"), "h3-figlet"),
        ] {
            std::fs::create_dir_all(&dir).unwrap();
            std::os::unix::fs::symlink(format!("/nix/store/{target}"), dir.join("core")).unwrap();
        }
        let none = BTreeSet::new();
        let keep = project_keep_roots(&gcroots, "p", &none, &none).unwrap();
        assert_eq!(
            keep,
            BTreeSet::from(["h1-hello".into(), "h2-cowsay".into(), "h3-figlet".into()])
        );
    }

    /// The apps' directory that cannot be listed leaves the keep-set unknown rather than without
    /// every app's builds, as any family of roots does.
    #[test]
    fn project_keep_roots_fails_on_an_apps_directory_it_cannot_read() {
        use std::os::unix::fs::PermissionsExt as _;
        let data = TmpDir::new();
        let gcroots = data.path().join("gcroots");
        let apps = gcroots.join("projects/p/apps");
        std::fs::create_dir_all(apps.join("alpha")).unwrap();
        std::os::unix::fs::symlink("/nix/store/h1-hello", apps.join("alpha/core")).unwrap();
        let set = |m| std::fs::set_permissions(&apps, std::fs::Permissions::from_mode(m));
        set(0o000).unwrap();
        if std::fs::read_dir(&apps).is_ok() {
            set(0o700).unwrap();
            skip_incapable!("running as root, which reads a directory its mode refuses");
            return;
        }
        let none = BTreeSet::new();
        let keep = project_keep_roots(&gcroots, "p", &none, &none);
        set(0o700).unwrap();
        let named = format!("cannot read {}: ", apps.display());
        assert!(
            keep.as_ref().is_err_and(|e| e.to_string().contains(&named)),
            "{keep:?}"
        );
    }

    /// A family of roots that cannot be read leaves the keep-set unknown rather than smaller: a
    /// smaller one has the sweep drop the seed roots of the builds that family holds. That is so
    /// of a directory that does not list, and of one that lists and does not let its entries be
    /// read. A family that does not exist roots nothing.
    #[test]
    fn project_keep_roots_fails_on_a_family_it_cannot_read() {
        use std::os::unix::fs::PermissionsExt as _;
        let data = TmpDir::new();
        let (gcroots, families, _) = keep_roots_fixture(data.path());
        let base_revs = BTreeSet::from(["rev1".to_string()]);
        let mise_revs = BTreeSet::from(["mrev1".to_string()]);
        let keep = project_keep_roots(&gcroots, "p", &base_revs, &mise_revs).unwrap();
        assert_eq!(keep.len(), families.len());
        let absent =
            project_keep_roots(&gcroots, "p", &BTreeSet::from(["none".into()]), &mise_revs);
        assert!(absent.is_ok_and(|k| !k.contains(&OsString::from("h2-build"))));

        for dir in &families {
            for mode in [0o000, 0o444] {
                let set = |m| std::fs::set_permissions(dir, std::fs::Permissions::from_mode(m));
                set(mode).unwrap();
                if std::fs::read_link(dir.join("link")).is_ok() {
                    set(0o700).unwrap();
                    skip_incapable!("running as root, which reads a directory its mode refuses");
                    return;
                }
                let keep = project_keep_roots(&gcroots, "p", &base_revs, &mise_revs);
                set(0o700).unwrap();
                // A directory that does not list is named itself; one that lists names the entry
                // it could not read, whichever the listing gave first.
                let named = match mode {
                    0o000 => format!("cannot read {}: ", dir.display()),
                    _ => format!("cannot read {}/", dir.display()),
                };
                assert!(
                    keep.as_ref().is_err_and(|e| e.to_string().contains(&named)),
                    "{} at {mode:o}: {keep:?}",
                    dir.display()
                );
            }
        }
    }

    /// The sweep a keep-set it cannot read would short prunes nothing: the seed root of the build
    /// an unreadable family holds stays.
    #[test]
    fn a_superseded_sweep_over_an_unreadable_family_prunes_nothing() {
        use std::os::unix::fs::PermissionsExt as _;
        let data = TmpDir::new();
        let (gcroots, _, seed_root) = keep_roots_fixture(data.path());
        let base = gcroots.join("base/rev1");
        let store = data.path().join("store");
        for mode in [0o000, 0o444] {
            let set = |m| std::fs::set_permissions(&base, std::fs::Permissions::from_mode(m));
            set(mode).unwrap();
            if std::fs::read_link(base.join("link")).is_ok() {
                set(0o700).unwrap();
                skip_incapable!("running as root, which reads a directory its mode refuses");
                return;
            }
            let pruned = prune_superseded_project_roots(
                &gcroots,
                "p",
                &BTreeSet::from(["rev1".to_string()]),
                &BTreeSet::from(["mrev1".to_string()]),
                &store,
                true,
            );
            set(0o700).unwrap();
            assert!(pruned.is_err(), "{mode:o}: {pruned:?}");
            assert!(
                seed_root.symlink_metadata().is_ok(),
                "{mode:o}: the seed root was dropped"
            );
        }
    }

    #[test]
    fn project_keep_roots_unions_every_out_link_family_including_mise_on_its_own_rev() {
        let data = TmpDir::new();
        let gcroots = data.path().join("gcroots");
        let (id, base_rev, mise_rev) = ("proj1", "baserev", "miserev");

        // One out-link per family, each pointing at a distinct `/nix/store/<hash>-<name>` build. The
        // out-link *file name* (name-keyed) differs from the target basename — the keep-set keys on
        // the target's basename, which is what a seed root's own file name is.
        let link = |dir: std::path::PathBuf, link_name: &str, target_base: &str| {
            std::fs::create_dir_all(&dir).unwrap();
            std::os::unix::fs::symlink(format!("/nix/store/{target_base}"), dir.join(link_name))
                .unwrap();
        };
        link(
            gcroots.join("projects").join(id),
            "deb-app",
            "h1-app-desktop",
        );
        link(
            gcroots.join("base").join(base_rev),
            "glibc",
            "h2-glibc-2.42",
        );
        link(
            gcroots.join("gui").join(base_rev),
            "fonts",
            "h3-dejavu-fonts",
        );
        link(gcroots.join("gpu").join(base_rev), "mesa", "h4-mesa-26.1");
        link(gcroots.join("audio").join(base_rev), "pa", "h5-portaudio");
        // mise is rooted on the *engine* revision, distinct from the base one.
        link(
            gcroots.join("mise").join(mise_rev),
            "mise",
            "h6-mise-2026.7.5",
        );
        // A `nix:` mise tool is rooted one level down, in its own sub-directory (`nixhub::provision`)
        // so it cannot collide with a native `[packages]` root on a shared name. A keep-set that
        // reads only `projects/<id>` misses every one of them, and the prune that follows drops the
        // seed roots of the tools the project declares.
        link(
            gcroots.join("projects").join(id).join("nix-tools"),
            "ripgrep",
            "h7-ripgrep-14.1.1",
        );
        // A revision NOT in the keep set (a stale base rev) must not contribute — its build is exactly
        // what a prune should reclaim.
        link(
            gcroots.join("base").join("oldrev"),
            "glibc",
            "old-glibc-2.41",
        );

        let mise_revs = BTreeSet::from([mise_rev.to_string()]);
        let base_revs = BTreeSet::from([base_rev.to_string()]);
        let keep = project_keep_roots(&gcroots, id, &base_revs, &mise_revs)
            .expect("read the fixture's roots");

        for base in [
            "h1-app-desktop",
            "h2-glibc-2.42",
            "h3-dejavu-fonts",
            "h4-mesa-26.1",
            "h5-portaudio",
            "h6-mise-2026.7.5",
            "h7-ripgrep-14.1.1",
        ] {
            assert!(keep.contains(&OsString::from(base)), "missing {base}");
        }
        // The stale-rev build is excluded, so a later prune can reclaim it.
        assert!(!keep.contains(&OsString::from("old-glibc-2.41")));
        assert_eq!(keep.len(), 7);
    }

    /// An app on a revision of its own keeps its base, instead of losing it to the project's sweep.
    ///
    /// An installed app carries `<data>/apps/<name>/nixpkgs.lock` and has its userland rooted under
    /// that revision, which no project lock records. Keyed on the project's revision alone, the
    /// keep-set would omit every root under the app's — so `sbx gc --prune` would reclaim the store
    /// paths that app's home still points at, and its next launch would find them gone. The callers
    /// therefore pass the whole live set.
    #[test]
    fn a_base_revision_only_an_app_is_on_is_kept() {
        let dir = TmpDir::new();
        let gcroots = dir.path().join("gcroots");
        let (id, project_rev, app_rev) = ("proj-1", "revA", "revB");
        let link = |dir: PathBuf, name: &str, target: &str| {
            std::fs::create_dir_all(&dir).unwrap();
            std::os::unix::fs::symlink(Path::new("/nix/store").join(target), dir.join(name))
                .unwrap();
        };
        link(gcroots.join("base").join(project_rev), "glibc", "a-glibc");
        link(gcroots.join("base").join(app_rev), "glibc", "b-glibc");

        // The project's revision alone: the app's base is not in the keep-set, so a prune takes it.
        let only_project = project_keep_roots(
            &gcroots,
            id,
            &BTreeSet::from([project_rev.to_string()]),
            &BTreeSet::new(),
        )
        .expect("read the fixture's roots");
        assert!(!only_project.contains(&OsString::from("b-glibc")));

        // The live set, which is what a caller holding a `Layout` now passes.
        let live = project_keep_roots(
            &gcroots,
            id,
            &BTreeSet::from([project_rev.to_string(), app_rev.to_string()]),
            &BTreeSet::new(),
        )
        .expect("read the fixture's roots");
        assert!(
            live.contains(&OsString::from("a-glibc")) && live.contains(&OsString::from("b-glibc")),
            "both revisions' bases are live and must be kept: {live:?}"
        );
    }

    /// A path nix names as not valid is skipped and the others are sized. A failure that names no
    /// path ends the sizing with nix's own words after one call, rather than one call per path.
    #[test]
    fn total_size_skips_a_rejected_path_and_stops_on_any_other_failure() {
        use crate::testutil::{result_past_etxtbsy, sh_word, write_script};
        let tmp = TmpDir::new();
        let calls = tmp.path().join("calls");
        let fake = tmp.path().join("nix-store");
        // Called as `--store <dir> --query --size <paths>`. A path ending in `.lock` is not a store
        // object; one holding `broken` stands for a store nix cannot read.
        write_script(
            &fake,
            &format!(
                r#"echo call >> {calls}
shift 4
for p in "$@"; do
  case "$p" in
    *.lock) echo "error: path '$p' is not valid" >&2; exit 1 ;;
    *broken*) echo "error: database disk image is malformed" >&2; exit 1 ;;
    *) echo 10 ;;
  esac
done"#,
                calls = sh_word(&calls)
            ),
        );
        let store_dir = tmp.path().join("store");
        let store = StoreAt::Host {
            nix_store: &fake,
            store_dir: &store_dir,
        };
        let paths = |names: &[&str]| -> Vec<String> {
            names.iter().map(|n| format!("/nix/store/{n}")).collect()
        };
        let calls_made = || std::fs::read_to_string(&calls).map_or(0, |s| s.lines().count());

        let residue = paths(&["a", "b.lock", "c"]);
        let sized = result_past_etxtbsy("the stand-in nix-store", || total_size(&store, &residue));
        assert_eq!(sized.unwrap(), 20);

        let before = calls_made();
        let broken = paths(&["broken-1", "broken-2", "broken-3"]);
        let failed = result_past_etxtbsy("the stand-in nix-store", || total_size(&store, &broken));
        assert!(
            failed
                .as_ref()
                .is_err_and(|e| e.to_string().contains("database disk image is malformed")),
            "{failed:?}"
        );
        assert_eq!(calls_made() - before, 1, "one call, not one per path");
    }

    #[test]
    fn parse_size_batch_sums_valid_and_locates_the_reject() {
        // a fully-valid batch: every size summed, every path counted
        assert_eq!(parse_size_batch("10\n20\n30\n"), (60, 3));
        // nix aborted after one valid path (the leftover-lock case): the one size is summed and one
        // path counted, so `total_size` skips the path right after it and resumes
        assert_eq!(parse_size_batch("2208\n"), (2208, 1));
        // an abort on the very first path prints nothing: zero summed, zero consumed → skip index 0
        assert_eq!(parse_size_batch(""), (0, 0));
        // a blank line is ignored entirely; a non-integer line still marks a consumed path but adds
        // no bytes, keeping the skip offset aligned with nix's argv position
        assert_eq!(parse_size_batch("5\n\n7\n"), (12, 2));
        assert_eq!(parse_size_batch("5\ngarbage\n7\n"), (12, 3));
    }

    #[test]
    fn a_size_the_database_holds_as_negative_saturates_the_sum() {
        // `nix-store --query --size` prints a `narSize` registered as -1 as `u64::MAX`, and a
        // project's database is the cage's to write.
        let max = u64::MAX.to_string();
        assert_eq!(
            parse_size_batch(&format!("{max}\n{max}\n7\n")),
            (u64::MAX, 3)
        );
    }

    #[test]
    fn human_bytes_scales_units() {
        assert_eq!(human_bytes(0), "0 B");
        assert_eq!(human_bytes(512), "512 B");
        assert_eq!(human_bytes(1024), "1.0 KiB");
        assert_eq!(human_bytes(1024 * 1024), "1.0 MiB");
        assert_eq!(human_bytes(3 * 1024 * 1024 * 1024), "3.0 GiB");
    }

    /// Create a runtime tree `projects/<id>/` with a read-only nix-style store subdir (so a prune
    /// exercises the writable-forcing removal) and, optionally, a `project` marker pointing at
    /// `marker`.
    fn make_tree(projects: &Path, id: &str, marker: Option<&Path>) {
        use std::os::unix::fs::PermissionsExt;
        let dir = projects.join(id);
        let store_path = dir.join("store/nix/store/abcd");
        std::fs::create_dir_all(&store_path).unwrap();
        std::fs::write(store_path.join("f"), b"data").unwrap();
        // the nix store leaves path directories read-only; the reaper must still remove them
        std::fs::set_permissions(&store_path, std::fs::Permissions::from_mode(0o555)).unwrap();
        if let Some(path) = marker {
            use std::os::unix::ffi::OsStrExt;
            std::fs::write(
                dir.join(super::super::projectstore::PROJECT_MARKER),
                path.as_os_str().as_bytes(),
            )
            .unwrap();
        }
    }

    /// A marker names a project only when it holds a path a launch could have recorded. Each other
    /// shape is an error rather than no marker, which `--markerless` would remove, or a path, which
    /// a NUL byte makes absent and so dead. A newline is kept: a directory name may end in one.
    #[test]
    fn read_marker_accepts_only_a_path_a_launch_could_record() {
        use std::os::unix::ffi::OsStrExt;
        let tmp = TmpDir::new();
        let marker = tmp.path().join(super::super::projectstore::PROJECT_MARKER);
        assert_eq!(read_marker(tmp.path()).unwrap(), None, "no marker");

        let long = format!("/{}", "a".repeat(libc::PATH_MAX as usize));
        for (bytes, shape) in [
            (&b""[..], "is empty"),
            (&b"work/proj"[..], "holds a relative path"),
            (&b"/work/proj\0x"[..], "holds a NUL byte"),
            (long.as_bytes(), "is longer than any path"),
        ] {
            std::fs::write(&marker, bytes).unwrap();
            let read = read_marker(tmp.path());
            assert!(
                read.as_ref().is_err_and(|e| {
                    e.kind() == io::ErrorKind::InvalidData && e.to_string().contains(shape)
                }),
                "{shape}: {read:?}"
            );
        }

        for bytes in [&b"/work/proj"[..], &b"/work/proj\n"[..]] {
            std::fs::write(&marker, bytes).unwrap();
            let read = read_marker(tmp.path()).unwrap().expect("a recorded path");
            assert_eq!(read.as_os_str().as_bytes(), bytes);
        }
    }

    /// A project under a directory closed to this user is there, and sbx cannot see it: its tree,
    /// which holds the project's homes, is not taken for one whose project is gone. The parent alone
    /// answers, as it does above a mount that stopped answering.
    #[test]
    fn a_project_that_cannot_be_looked_at_is_not_gone() {
        use std::os::unix::fs::PermissionsExt as _;
        let base = TmpDir::new();
        let projects = base.path().join("projects");
        let workspace = base.path().join("workspace");
        let project = workspace.join("proj");
        std::fs::create_dir_all(&project).unwrap();
        make_tree(&projects, "1111111111111111", Some(&project));
        let tree = projects.join("1111111111111111");
        let mode = |m| {
            std::fs::set_permissions(&workspace, std::fs::Permissions::from_mode(m)).unwrap();
        };
        mode(0o000);
        if project.exists() {
            mode(0o700);
            skip_incapable!("running as root, which looks into any directory");
            return;
        }
        let none = BTreeSet::new();
        let state = classify_tree(&tree, Some(&none)).state;
        let report = reap_dead_projects(
            &projects,
            &none,
            true,
            Markerless::Reap { except: None },
            &tree_size,
            &hold_as(&none),
        )
        .expect("read the fixture's projects directory");
        mode(0o700);
        assert!(tree.is_dir(), "the tree of a project in use was removed");
        assert!(report.dead.is_empty());
        assert_eq!(state, TreeState::Unreadable);
        match &report.unreadable[..] {
            [(dir, Unjudged::Project(named, e))] => {
                assert_eq!((dir, named), (&tree, &project));
                assert_eq!(e.kind(), io::ErrorKind::PermissionDenied);
            }
            other => panic!("the sweep does not say why it left the tree: {other:?}"),
        }
        // Something that is no directory where the project's parent was is a structure gone whole,
        // as is no parent at all.
        std::fs::remove_dir_all(&workspace).unwrap();
        std::fs::write(&workspace, "").unwrap();
        assert_eq!(
            classify_tree(&tree, Some(&none)).state,
            TreeState::Idle,
            "a parent that is a file"
        );
    }

    /// The tree the caller stands in is known to be in use though it carries no marker, so a sweep
    /// of such trees leaves it, and names it as the ones it was not asked to remove.
    #[test]
    fn a_markerless_sweep_leaves_the_tree_it_is_told_to() {
        let base = TmpDir::new();
        let projects = base.path().join("projects");
        for id in ["1111111111111111", "2222222222222222"] {
            make_tree(&projects, id, None);
        }
        let none = BTreeSet::new();
        let report = reap_dead_projects(
            &projects,
            &none,
            false,
            Markerless::Reap {
                except: Some("1111111111111111"),
            },
            &tree_size,
            &hold_as(&none),
        )
        .expect("read the fixture's projects directory");
        let kept = projects.join("1111111111111111");
        assert!(kept.is_dir() && !projects.join("2222222222222222").exists());
        assert_eq!(report.reaped_unidentified.len(), 1);
        let named: Vec<&PathBuf> = report.unidentified.iter().map(|t| &t.dir).collect();
        assert_eq!(named, [&kept]);
    }

    #[test]
    fn reap_dead_projects_reclaims_only_a_gone_project_with_a_present_parent() {
        let base = TmpDir::new();
        let projects = base.path().join("projects");

        // a LIVE project — its marker points at an existing directory
        let live_proj = base.path().join("live-proj");
        std::fs::create_dir_all(&live_proj).unwrap();
        make_tree(&projects, "1111111111111111", Some(&live_proj));

        // a DEAD project — path absent, but its parent (a workspace) still exists
        let workspace = base.path().join("workspace");
        std::fs::create_dir_all(&workspace).unwrap();
        let dead_path = workspace.join("gone-proj"); // never created
        make_tree(&projects, "2222222222222222", Some(&dead_path));

        // a project whose ENCLOSING tree is gone — path absent AND its parent absent too, so the
        // parent-exists guard keeps it (this is the case the guard actually catches — not a
        // persistent-mountpoint unmount, which it does not)
        let enclosing_gone = base.path().join("removed/workspace/proj"); // no component exists
        make_tree(&projects, "3333333333333333", Some(&enclosing_gone));

        // a BUSY dead project — path gone, parent present, but a live session holds the id
        let busy_path = workspace.join("busy-proj");
        make_tree(&projects, "4444444444444444", Some(&busy_path));

        // an UNIDENTIFIED tree — no marker at all
        make_tree(&projects, "5555555555555555", None);

        let live = BTreeSet::from(["4444444444444444".to_string()]);

        // dry run: the one dead tree and the one unidentified tree are reported, nothing removed
        let report = reap_dead_projects(
            &projects,
            &live,
            false,
            Markerless::Keep,
            &tree_size,
            &hold_as(&live),
        )
        .expect("read the fixture's projects directory");
        assert_eq!(report.dead.len(), 1, "exactly one tree is reclaimable");
        assert_eq!(report.dead[0].path, dead_path);
        assert_eq!(
            report.unidentified.len(),
            1,
            "the markerless tree is listed"
        );
        assert!(
            report.reaped_unidentified.is_empty(),
            "no opt-in, no reaping"
        );
        assert!(report.dead[0].bytes > 0, "the dead tree's size is measured");
        assert!(
            projects.join("2222222222222222").is_dir(),
            "a dry run removed a tree"
        );

        // prune: only the dead, present-parent, not-busy, identified tree is removed
        let report = reap_dead_projects(
            &projects,
            &live,
            true,
            Markerless::Keep,
            &tree_size,
            &hold_as(&live),
        )
        .expect("read the fixture's projects directory");
        assert_eq!(report.dead.len(), 1);
        assert!(
            !projects.join("2222222222222222").exists(),
            "the dead tree (read-only store dirs and all) was not reclaimed"
        );
        assert!(
            projects.join("1111111111111111").is_dir(),
            "a live project was reclaimed"
        );
        assert!(
            projects.join("3333333333333333").is_dir(),
            "a tree whose parent is also absent was reclaimed — the parent-exists guard failed"
        );
        assert!(
            projects.join("4444444444444444").is_dir(),
            "a busy project (held by a live session) was reclaimed"
        );
        assert!(
            projects.join("5555555555555555").is_dir(),
            "an unidentified (markerless) tree was reclaimed"
        );
    }

    /// A prune's hold on a tree: its store lock, taken as `sbx projects rm` takes it, and `live` as
    /// the sessions live once it is held.
    fn hold_as(live: &BTreeSet<String>) -> impl Fn(&Path) -> Result<TreeHold, HoldError> + '_ {
        use super::super::projectstore::{Attempt, STORE_LOCK, try_lock_tree_store};
        move |dir| {
            let lock =
                try_lock_tree_store(dir).map_err(|e| HoldError::Lock(dir.join(STORE_LOCK), e))?;
            Ok(match lock {
                Attempt::Held(lock) => Attempt::Held((lock, live.clone())),
                Attempt::Busy => Attempt::Busy,
                Attempt::Gone => Attempt::Gone,
            })
        }
    }

    /// A dead tree and a markerless one, under `projects`, whose markers `workspace` holds the
    /// paths of: the dead one names a project that is gone.
    fn dead_and_markerless(projects: &Path, workspace: &Path) -> [(&'static str, PathBuf); 2] {
        std::fs::create_dir_all(workspace).unwrap();
        make_tree(projects, "dddddddddddddddd", Some(&workspace.join("gone")));
        make_tree(projects, "eeeeeeeeeeeeeeee", None);
        [
            ("dddddddddddddddd", projects.join("dddddddddddddddd")),
            ("eeeeeeeeeeeeeeee", projects.join("eeeeeeeeeeeeeeee")),
        ]
    }

    /// A session recorded after the sweep's first look, by a launch that has let the store lock go
    /// since, is seen once the sweep holds the lock: neither the dead tree nor the markerless one
    /// it holds is removed.
    #[test]
    fn a_prune_reads_the_sessions_again_once_it_holds_a_trees_lock() {
        let base = TmpDir::new();
        let projects = base.path().join("projects");
        let trees = dead_and_markerless(&projects, &base.path().join("w"));
        let now_live = trees.iter().map(|(id, _)| id.to_string()).collect();
        let report = reap_dead_projects(
            &projects,
            &BTreeSet::new(),
            true,
            Markerless::Reap { except: None },
            &tree_size,
            &hold_as(&now_live),
        )
        .expect("the projects directory is read");
        for (id, dir) in &trees {
            assert!(
                dir.is_dir(),
                "{id}: a tree a session held once the lock was taken went"
            );
        }
        assert!(
            report.dead.is_empty() && report.reaped_unidentified.is_empty(),
            "a tree a session held was reported reclaimed"
        );
    }

    /// A marker written after the sweep's first look, by a launch of a project that is there, is
    /// read once the sweep holds the lock: the tree is that project's, neither dead nor markerless.
    #[test]
    fn a_prune_reads_the_marker_again_once_it_holds_a_trees_lock() {
        use std::os::unix::ffi::OsStrExt;
        let base = TmpDir::new();
        let projects = base.path().join("projects");
        let workspace = base.path().join("w");
        let trees = dead_and_markerless(&projects, &workspace);
        let there = workspace.join("there");
        std::fs::create_dir_all(&there).unwrap();
        let none = BTreeSet::new();
        let launched = |dir: &Path| {
            std::fs::write(
                dir.join(super::super::projectstore::PROJECT_MARKER),
                there.as_os_str().as_bytes(),
            )
            .unwrap();
            hold_as(&none)(dir)
        };
        let report = reap_dead_projects(
            &projects,
            &none,
            true,
            Markerless::Reap { except: None },
            &tree_size,
            &launched,
        )
        .expect("the projects directory is read");
        for (id, dir) in &trees {
            assert!(
                dir.is_dir(),
                "{id}: a tree a launch had recorded its project in went"
            );
        }
        assert!(
            report.dead.is_empty() && report.reaped_unidentified.is_empty(),
            "a tree a launch had recorded its project in was reported reclaimed"
        );
    }

    /// A tree judged otherwise under its lock than at the first look is left to the sweep that
    /// judges it so: a markerless tree whose marker now names a gone project is not removed by the
    /// markerless sweep alone, nor a dead tree whose marker is now gone by the dead sweep alone.
    #[test]
    fn a_tree_judged_otherwise_under_its_lock_is_left_to_the_sweep_for_it() {
        use std::os::unix::ffi::OsStrExt;
        let marker = super::super::projectstore::PROJECT_MARKER;
        let none = BTreeSet::new();

        let base = TmpDir::new();
        let projects = base.path().join("projects");
        let gone = base.path().join("w").join("gone-too");
        let [_, (_, markerless)] = dead_and_markerless(&projects, &base.path().join("w"));
        let now_dead = |dir: &Path| {
            std::fs::write(dir.join(marker), gone.as_os_str().as_bytes()).unwrap();
            hold_as(&none)(dir)
        };
        let report = reap_dead_projects(
            &projects,
            &none,
            false,
            Markerless::Reap { except: None },
            &tree_size,
            &now_dead,
        )
        .expect("the projects directory is read");
        assert!(
            markerless.is_dir(),
            "the markerless sweep removed a tree judged dead"
        );
        assert!(
            report.reaped_unidentified.is_empty() && report.dead.iter().all(|t| t.path != gone),
            "the markerless sweep reported a tree judged dead"
        );

        let base = TmpDir::new();
        let projects = base.path().join("projects");
        let [(_, dead), _] = dead_and_markerless(&projects, &base.path().join("w"));
        let now_markerless = |dir: &Path| {
            std::fs::remove_file(dir.join(marker)).unwrap();
            hold_as(&none)(dir)
        };
        let report = reap_dead_projects(
            &projects,
            &none,
            true,
            Markerless::Keep,
            &tree_size,
            &now_markerless,
        )
        .expect("the projects directory is read");
        assert!(
            dead.is_dir(),
            "the dead sweep removed a tree judged markerless"
        );
        assert!(
            report.dead.is_empty() && report.reaped_unidentified.is_empty(),
            "the dead sweep reported a tree judged markerless"
        );
    }

    /// A tree whose store lock cannot be taken is left as it was and named by its lock file, and a
    /// session registry that cannot be read under a lock stops the prune with that tree.
    #[test]
    fn a_prune_that_cannot_hold_a_tree_leaves_it_and_says_why() {
        let base = TmpDir::new();
        let projects = base.path().join("projects");
        let trees = dead_and_markerless(&projects, &base.path().join("w"));
        let none = BTreeSet::new();
        let refused = |dir: &Path| {
            Err(HoldError::Lock(
                dir.join("store.lock"),
                io::Error::from(io::ErrorKind::PermissionDenied),
            ))
        };
        let report = reap_dead_projects(
            &projects,
            &none,
            true,
            Markerless::Reap { except: None },
            &tree_size,
            &refused,
        )
        .expect("the projects directory is read");
        let mut locks: Vec<_> = report
            .unlocked
            .iter()
            .map(|(lock, _)| lock.clone())
            .collect();
        locks.sort();
        assert_eq!(locks, trees.map(|(_, dir)| dir.join("store.lock")));
        assert!(
            report.failed.is_empty(),
            "a tree never touched was reported as a failed removal"
        );
        assert!(report.stopped.is_none());

        let held = std::cell::Cell::new(0);
        let unread = |_: &Path| {
            held.set(held.get() + 1);
            Err(HoldError::Registry(io::Error::other("unreadable")))
        };
        let report = reap_dead_projects(
            &projects,
            &none,
            true,
            Markerless::Reap { except: None },
            &tree_size,
            &unread,
        )
        .expect("the projects directory is read");
        assert_eq!(
            held.get(),
            1,
            "the prune went on past an unreadable registry"
        );
        let (at, _) = report
            .stopped
            .expect("the prune stopped on the unreadable registry");
        assert!(at.is_dir(), "the tree it stopped on went");
        assert!(report.dead.is_empty() && report.reaped_unidentified.is_empty());
        assert!(
            report.failed.is_empty() && report.unlocked.is_empty(),
            "the stop was reported as a removal that failed"
        );
    }

    /// A prune takes each tree's store lock last, the dead and the markerless alike, for a launch
    /// that opens it meanwhile to wait for the removal.
    #[test]
    fn a_prune_removes_each_trees_store_lock_last() {
        let base = TmpDir::new();
        let projects = base.path().join("projects");
        let trees = dead_and_markerless(&projects, &base.path().join("w"));
        let none = BTreeSet::new();
        for (i, (id, dir)) in trees.iter().enumerate() {
            for name in ["home/.profile", "etc/passwd"] {
                std::fs::create_dir_all(dir.join(name).parent().unwrap()).unwrap();
                std::fs::write(dir.join(name), b"").unwrap();
            }
            std::fs::write(dir.join("store.lock"), b"").unwrap();
            list_a_file_before(dir, &["store.lock"]);
            let unlinked = unlinked_in_order(dir, || {
                let (dead, markerless) = (i == 0, i == 1);
                reap_dead_projects(
                    &projects,
                    &none,
                    dead,
                    if markerless {
                        Markerless::Reap { except: None }
                    } else {
                        Markerless::Keep
                    },
                    &tree_size,
                    &hold_as(&none),
                )
                .expect("the projects directory is read");
            });
            assert!(!dir.exists(), "{id}: the tree was not removed");
            assert_eq!(
                unlinked.last().map(std::ffi::OsString::as_os_str),
                Some(std::ffi::OsStr::new("store.lock")),
                "{id}: the store lock was unlinked before the rest of the tree: {unlinked:?}"
            );
        }
    }

    /// A tree whose store lock a launch holds is being set up, and is no tree to sweep: a first
    /// launch takes that lock, which creates the tree, before it writes the project's marker, so
    /// the tree is markerless in between, and it is the launch's.
    #[test]
    fn the_markerless_sweep_leaves_a_tree_a_launch_is_setting_up() {
        let base = TmpDir::new();
        let layout = crate::store::Layout::under(base.path());
        let projects = layout.data_dir().join("projects");
        let id = "aaaaaaaaaaaaaaaa";
        let launch = super::super::projectstore::hold_project_store(&layout, id, &|_| {}).unwrap();
        std::fs::create_dir_all(projects.join(id).join("home")).unwrap();
        let report = reap_dead_projects(
            &projects,
            &BTreeSet::new(),
            false,
            Markerless::Reap { except: None },
            &tree_size,
            &hold_as(&BTreeSet::new()),
        )
        .expect("the projects directory is read");
        assert!(
            projects.join(id).join("home").is_dir(),
            "the markerless sweep removed a tree a launch was setting up"
        );
        assert!(
            report.reaped_unidentified.is_empty(),
            "a tree a launch was setting up was reported swept"
        );
        assert_eq!(
            report.busy,
            [projects.join(id).join("store.lock")],
            "the tree in use is named by its lock file"
        );
        drop(launch);
    }

    /// Hang a filesystem of its own at the directory `at`, which no removal in this namespace can
    /// then take, nor move.
    fn mount_at(at: &Path) -> io::Result<()> {
        let mounted = Command::new("mount")
            .args(["-t", "tmpfs", "tmpfs"])
            .arg(at)
            .status()?;
        assert!(mounted.success(), "a mount at {}", at.display());
        Ok(())
    }

    /// A removal that stops part-way leaves nothing half-emptied at a name something reads: no
    /// store path a launch would skip for being there, no version mise would take for installed.
    /// The marker and the store lock are still there, so the next sweep knows the tree for a dead
    /// project's and finishes it. Run in mounts of its own, where a mount point stops each removal
    /// where the test puts it.
    #[test]
    fn a_removal_stopped_part_way_leaves_nothing_half_emptied_at_its_name() {
        for entry in [
            "a_mount_deep_in_the_tree",
            "a_mount_at_the_top_of_the_tree",
            "mounts_deep_in_a_home",
        ] {
            let dir = TmpDir::new();
            let ran = crate::testutil::alone_with_mounts(
                &format!("{}::{entry}", module_path!()),
                dir.path(),
                entry,
            );
            if let Err(why) = ran {
                skip_incapable!("skipping {entry}: {why}");
            }
        }
    }

    /// The names at the root of `tree`, sorted, those a removal set aside told as `aside`.
    fn names_at(tree: &Path) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(tree)
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .map(|name| match is_set_aside(&name) {
                true => "aside".into(),
                false => name.into_string().unwrap(),
            })
            .collect();
        names.sort();
        names
    }

    /// Run by [`a_removal_stopped_part_way_leaves_nothing_half_emptied_at_its_name`]; anywhere else
    /// it does nothing.
    #[test]
    #[ignore = "run alone, as root of namespaces of its own"]
    fn a_mount_deep_in_the_tree() {
        crate::testutil::when_run_alone(|base| {
            let base = Path::new(base);
            let projects = base.join("projects");
            let none = BTreeSet::new();
            let sweep = |id: &str| {
                let tree = projects.join(id);
                std::fs::create_dir_all(tree.join("store/nix/store/abcd/lib"))?;
                std::fs::create_dir_all(tree.join("apps/demo/mise/installs/jq/1.7.1/bin"))?;
                std::fs::write(tree.join("tools.lock"), b"")?;
                std::fs::write(tree.join("store.lock"), b"")?;
                mount_at(&tree.join("store/nix/store/abcd/lib"))?;
                io::Result::Ok(tree)
            };

            // Named, on a project that is still there.
            let real = base.join("real");
            std::fs::create_dir(&real)?;
            make_tree(&projects, "aaaaaaaaaaaaaaaa", Some(&real));
            let tree = sweep("aaaaaaaaaaaaaaaa")?;
            let out = reap_one(&projects, "aaaaaaaaaaaaaaaa", &none, true, &tree_size);
            assert!(matches!(out, ReapOneOutcome::Failed { .. }), "{out:?}");
            let left = names_at(&tree);
            assert!(
                left.contains(&"aside".into())
                    && ["project", "store.lock"]
                        .iter()
                        .all(|kept| left.contains(&(*kept).into()))
                    && !left.contains(&"store".into())
                    && !left.contains(&"apps".into()),
                "{left:?}"
            );

            // A launch sweeps what is aside, once nothing hangs there, and takes nothing else.
            let aside = set_aside_under(&tree);
            let hung = aside
                .iter()
                .map(|at| at.join("nix/store/abcd/lib"))
                .find(|at| at.is_dir())
                .expect("the mount moved with what holds it");
            assert!(Command::new("umount").arg(&hung).status()?.success());
            std::fs::create_dir_all(tree.join("store/nix/store/efgh"))?;
            sweep_set_aside(&tree);
            let left = names_at(&tree);
            assert!(!left.contains(&"aside".into()), "{left:?}");
            assert!(tree.join("store/nix/store/efgh").is_dir() && tree.join("project").is_file());

            // Swept, for a project that is gone: the next sweep still knows it for one.
            make_tree(&projects, "dddddddddddddddd", Some(&base.join("gone")));
            let tree = sweep("dddddddddddddddd")?;
            let reap = || {
                reap_dead_projects(
                    &projects,
                    &none,
                    true,
                    Markerless::Keep,
                    &tree_size,
                    &hold_as(&none),
                )
            };
            let report = reap()?;
            assert_eq!(report.failed.len(), 1);
            assert!(!tree.join("store").exists() && !tree.join("apps").exists());
            let report = reap()?;
            assert_eq!(report.failed.len(), 1, "it is a dead project's no more");

            // An app's trees, its global one and one in a project.
            for tree in [base.join("apps/demo"), base.join("projects/p1/apps/demo")] {
                let bin = tree.join("home/installs/jq/1.7.1/bin");
                std::fs::create_dir_all(&bin)?;
                std::fs::write(bin.with_file_name("jq"), b"")?;
                mount_at(&bin)?;
                let report = purge_app_homes(base, "demo", &|_| {}, &whole_locks());
                assert!(
                    report.failed.iter().any(|(dir, _)| *dir == tree),
                    "{}: {:?}",
                    tree.display(),
                    report.failed
                );
                assert!(!tree.join("home").exists(), "{}", tree.display());
                assert_eq!(set_aside_under(&tree).len(), 1);
            }
            Ok(())
        });
    }

    /// Run by [`a_removal_stopped_part_way_leaves_nothing_half_emptied_at_its_name`]; anywhere else
    /// it does nothing. A directory that cannot leave its name stops the removal before anything is
    /// removed, and is named.
    #[test]
    #[ignore = "run alone, as root of namespaces of its own"]
    fn a_mount_at_the_top_of_the_tree() {
        crate::testutil::when_run_alone(|base| {
            let projects = Path::new(base).join("projects");
            make_tree(&projects, "aaaaaaaaaaaaaaaa", None);
            let tree = projects.join("aaaaaaaaaaaaaaaa");
            std::fs::create_dir(tree.join("home"))?;
            mount_at(&tree.join("home"))?;
            std::fs::write(tree.join("home/.profile"), b"")?;
            std::fs::write(tree.join("tools.lock"), b"")?;
            let out = reap_one(
                &projects,
                "aaaaaaaaaaaaaaaa",
                &BTreeSet::new(),
                true,
                &tree_size,
            );
            let ReapOneOutcome::Failed { error, .. } = out else {
                panic!("a mount point went: {out:?}");
            };
            assert!(error.to_string().contains("`home`"), "{error}");
            assert!(tree.join("home/.profile").is_file() && tree.join("tools.lock").is_file());
            let store = set_aside_under(&tree).pop().unwrap_or(tree.join("store"));
            assert!(
                store.join("nix/store/abcd/f").is_file(),
                "the store is whole"
            );
            Ok(())
        });
    }

    /// Run by [`a_removal_stopped_part_way_leaves_nothing_half_emptied_at_its_name`]; anywhere else
    /// it does nothing. Each way a prune takes from a home: a tool, a version of one, a named entry
    /// and the whole home. What could not be taken says where it is, answers for no tool, and goes
    /// with the same prune once nothing hangs in it.
    #[test]
    #[ignore = "run alone, as root of namespaces of its own"]
    fn mounts_deep_in_a_home() {
        crate::testutil::when_run_alone(|base| {
            let base = Path::new(base);
            let rel = Path::new(".local/share/mise/installs");
            let takes = |home: &Path, way: &str| -> (usize, Vec<String>) {
                let mut swept = Swept::default();
                let (gone, failed) = match way {
                    "tool" => {
                        let taken = prune_app_tools(home, &[], true, &mut swept);
                        (taken.gone.len(), taken.failed)
                    }
                    "version" => {
                        let wanted = asking("jq", &["2.0"]);
                        let taken = prune_stale_versions(home, rel, &wanted, true, &swept);
                        (taken.gone.len(), taken.failed)
                    }
                    "entry" => {
                        let rels = [".local/share/mise".to_string()];
                        let taken = drop_home_entries(home, &rels, true, &mut swept);
                        (taken.gone.len(), taken.failed)
                    }
                    _ => {
                        let taken = reset_home(home, true);
                        (taken.gone.len(), taken.failed)
                    }
                };
                (gone, failed.iter().map(ToString::to_string).collect())
            };
            for (way, at, from) in [
                ("tool", ".local/share/mise/installs", "jq"),
                ("version", ".local/share/mise/installs/jq", "1.0"),
                ("entry", ".local/share", "mise"),
                ("home", "", ".local"),
            ] {
                let home = base.join(way);
                let bin = home.join(rel).join("jq/1.0/bin");
                std::fs::create_dir_all(&bin)?;
                std::fs::write(bin.with_file_name("a"), b"x")?;
                std::fs::write(bin.with_file_name("z"), b"x")?;
                std::os::unix::fs::symlink("./1.0", home.join(rel).join("jq/latest"))?;
                let config = home.join(".config/mise/config.toml");
                std::fs::create_dir_all(config.parent().unwrap())?;
                std::fs::write(&config, "[tools]\njq = \"1.0\"\n")?;
                mount_at(&bin)?;

                let (gone, failed) = takes(&home, way);
                // What else the home held goes all the same.
                let others = usize::from(way == "home");
                assert_eq!((gone, failed.len()), (others, 1), "{way}: {failed:?}");
                if way == "tool" {
                    let config = std::fs::read_to_string(&config)?;
                    assert!(!config.contains("jq"), "installed again: {config}");
                }
                let at = home.join(at);
                assert!(!at.join(from).exists(), "{way}: in part at its name");
                let aside = directories_in(&at)
                    .into_iter()
                    .find(|path| path.file_name().is_some_and(is_set_aside))
                    .expect("the rest is beside it");
                let named = aside.file_name().unwrap().to_string_lossy().into_owned();
                assert!(
                    failed[0].contains(&format!("`{named}`")),
                    "{way}: {failed:?}"
                );
                assert!(at.join("latest").symlink_metadata().is_err(), "{way}");
                let tools = super::super::inspect::mise_installed(&home);
                assert!(
                    tools
                        .iter()
                        .all(|tool| tool.versions.is_empty() && tool.token.is_none()),
                    "{way}: what is left answers for a tool"
                );

                let hung = Command::new("find")
                    .arg(&aside)
                    .args(["-name", "bin"])
                    .output()?
                    .stdout;
                let hung = String::from_utf8(hung).expect("a path of the test's");
                assert!(Command::new("umount").arg(hung.trim()).status()?.success());
                assert_eq!(takes(&home, way), (1, Vec::new()), "{way}, asked again");
                assert!(!aside.exists(), "{way}");
            }
            Ok(())
        });
    }

    /// `--drop` takes what an earlier removal left of a neighbour of the entry it names, in the same
    /// directory, whether or not the entry is still there, and shows it first in a preview. A name
    /// close to one stays, and so does one in a directory nothing was named in.
    #[test]
    fn drop_takes_what_an_earlier_removal_left_beside_the_entry() {
        let tmp = TmpDir::new();
        let aside = format!("{SET_ASIDE}{}", "a".repeat(32));
        let [top, nested, elsewhere, close] = [
            aside.clone(),
            format!(".cache/{aside}"),
            format!(".config/{aside}"),
            format!("{SET_ASIDE}{}", "a".repeat(31)),
        ];
        let all = [&top, &nested, &elsewhere, &close].map(|rel| (rel.as_str(), 64));
        let home = home_with(tmp.path(), &all);
        let drop = |apply| {
            let rels = [".rustup", ".cache/pnpm", ".cache/uv"].map(str::to_string);
            let taken = drop_home_entries(&home, &rels, apply, &mut Swept::default());
            assert!(taken.failed.is_empty());
            taken.gone.into_iter().map(|entry| entry.rel).collect()
        };
        let named: Vec<String> = drop(false);
        assert_eq!(named, [nested.clone(), top.clone()]);
        assert!(home.join(&top).is_dir());
        assert_eq!(drop(true), named);
        assert!(!home.join(&top).exists() && !home.join(&nested).exists());
        assert!(home.join(&elsewhere).is_dir() && home.join(&close).is_dir());
    }

    /// What a removal cut short set aside is swept wherever such a tree is, and nothing else: a name
    /// close to one, and a file, are not its. A tree whose lock is held is passed over, by a dry run
    /// too, and no lock file is made to ask.
    #[test]
    fn what_a_removal_set_aside_is_swept_once_nothing_holds_its_tree() {
        use crate::sandbox::projectstore::{STORE_LOCK, flock_at};
        let data = TmpDir::new();
        let drawn = |digit: &str| format!("{SET_ASIDE}{}", digit.repeat(32));
        let [project, global] = ["projects/p1", "apps/demo"].map(|at| data.path().join(at));
        let nested = project.join("apps/demo");
        let aside = [&project, &nested, &global].map(|tree| {
            let aside = tree.join(drawn("a"));
            mk_home(&aside);
            aside
        });
        let kept = [
            project.join(format!("{SET_ASIDE}{}", "a".repeat(31))),
            project.join(format!("{SET_ASIDE}{}", "g".repeat(32))),
            nested.join("home"),
            global.join("home"),
            data.path().join("projects").join(drawn("b")),
        ];
        kept.iter().for_each(|dir| mk_home(dir));
        std::fs::write(project.join(drawn("c")), b"").unwrap();
        let sweep = |prune| {
            let mut paths: Vec<_> = sweep_all_set_aside(data.path(), prune)
                .into_iter()
                .inspect(|(path, bytes)| assert!(*bytes > 0, "{path:?}"))
                .map(|(path, _)| path)
                .collect();
            paths.sort();
            paths
        };
        let all = {
            let mut all = aside.to_vec();
            all.sort();
            all
        };

        assert_eq!(sweep(false), all);
        assert!(aside.iter().all(|dir| dir.is_dir()), "a dry run removes");
        let locks = [
            project.join(STORE_LOCK),
            crate::store::app_channel_guard(&global),
        ];
        assert!(locks.iter().all(|lock| !lock.exists()), "a lock was made");

        // Held as a removal holds it, or as a launch does.
        let held = [
            flock_at(&locks[0], false, None).unwrap(),
            flock_at(&locks[1], true, None).unwrap(),
        ];
        for prune in [false, true] {
            assert!(sweep(prune).is_empty(), "prune: {prune}");
        }
        drop(held);
        let mut swept = Vec::new();
        crate::testutil::once_forks_let_go(|| {
            swept.extend(sweep(true));
            swept.len() == all.len()
        });
        swept.sort();
        assert_eq!(swept, all);
        assert!(aside.iter().all(|dir| !dir.exists()));
        assert!(kept.iter().all(|dir| dir.join("state").is_file()));
        assert!(project.join(drawn("c")).is_file());
        assert!(sweep(true).is_empty());
    }

    /// The names unlinked from the directory `dir` while `remove` runs, in the order the kernel
    /// reported them.
    fn unlinked_in_order(dir: &Path, remove: impl FnOnce()) -> Vec<std::ffi::OsString> {
        use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
        use std::os::unix::ffi::OsStrExt;
        // SAFETY: `inotify_init1` with valid flags returns a new fd or -1.
        let fd = unsafe { libc::inotify_init1(libc::IN_NONBLOCK | libc::IN_CLOEXEC) };
        assert!(fd >= 0, "an inotify instance could be created");
        // SAFETY: the descriptor just returned, owned here and closed once, on drop.
        let fd = unsafe { OwnedFd::from_raw_fd(fd) };
        let path = std::ffi::CString::new(dir.as_os_str().as_bytes()).unwrap();
        // SAFETY: a live inotify descriptor and a NUL-terminated path valid for the call.
        let wd = unsafe { libc::inotify_add_watch(fd.as_raw_fd(), path.as_ptr(), libc::IN_DELETE) };
        assert!(wd >= 0, "the directory could be watched");
        remove();
        let mut names = Vec::new();
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            // SAFETY: `buf` is writable for its whole length, which is what the read is given.
            let n = unsafe { libc::read(fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len()) };
            let Ok(n) = usize::try_from(n) else { break };
            if n == 0 {
                break;
            }
            let mut at = 0;
            while at < n {
                // SAFETY: the kernel wrote whole events, each a header and then `len` name bytes.
                let event: libc::inotify_event =
                    unsafe { std::ptr::read_unaligned(buf[at..].as_ptr().cast()) };
                let name = at + std::mem::size_of::<libc::inotify_event>();
                let bytes = &buf[name..name + event.len as usize];
                if event.mask & libc::IN_DELETE != 0 {
                    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
                    names.push(std::ffi::OsStr::from_bytes(&bytes[..end]).to_os_string());
                }
                at = name + event.len as usize;
            }
        }
        names
    }

    /// Add files to `dir` until the first file it lists is none of `names`.
    ///
    /// A removal takes a directory's entries from the end of its listing, so a file listed before
    /// every other entry goes last with nothing asking for it, and a test of the order then passes
    /// whatever the removal does. A directory listed first does not do: the removal renames it, and
    /// its new name may be listed anywhere.
    ///
    /// A filesystem lists by a hash of the name, or by age from either end, so each pass adds a
    /// file and then gives `names` their names again.
    fn list_a_file_before(dir: &Path, names: &[&str]) {
        let first_is_named = || {
            let first = std::fs::read_dir(dir)
                .unwrap()
                .map(|entry| entry.unwrap())
                .find(|entry| entry.file_type().unwrap().is_file())
                .expect("a directory with a file");
            names.iter().any(|name| first.file_name() == *name)
        };
        for filler in 0..8192 {
            if !first_is_named() {
                return;
            }
            std::fs::write(dir.join(format!("filler-{filler}")), b"").unwrap();
            if !first_is_named() {
                return;
            }
            for name in names {
                let (at, aside) = (dir.join(name), dir.join(format!("{name}.aside")));
                std::fs::rename(&at, &aside).unwrap();
                std::fs::rename(&aside, &at).unwrap();
            }
        }
        panic!("{} lists one of {names:?} before every file", dir.display());
    }

    /// A named tree's store lock is the last entry its removal takes. A launch that opens the lock
    /// file while the rest of the tree goes meets the removal's hold on it and waits, where a lock
    /// file already unlinked would be created afresh at its name and granted at once, to a launch
    /// that would then set its project up in a tree being removed.
    #[test]
    fn reap_one_removes_the_store_lock_after_everything_else_in_the_tree() {
        let base = TmpDir::new();
        let projects = base.path().join("projects");
        let tree = projects.join("aaaaaaaaaaaaaaaa");
        for dir in ["store/nix", "home", "apps/demo", "mise-config"] {
            std::fs::create_dir_all(tree.join(dir)).unwrap();
        }
        for name in [
            "project",
            "store.lock",
            "tools.lock",
            "tools.lock.write-lock",
        ] {
            std::fs::write(tree.join(name), b"").unwrap();
        }
        list_a_file_before(&tree, &["project", "store.lock"]);
        let held = std::fs::read_dir(&tree).unwrap().count();
        let unlinked = unlinked_in_order(&tree, || {
            let out = reap_one(
                &projects,
                "aaaaaaaaaaaaaaaa",
                &BTreeSet::new(),
                true,
                &tree_size,
            );
            assert!(
                matches!(out, ReapOneOutcome::Tree { .. }),
                "the named tree is removed, got {out:?}"
            );
        });
        assert_eq!(
            unlinked.len(),
            held,
            "every entry of the tree is reported: {unlinked:?}"
        );
        assert!(
            unlinked.ends_with(&["project".into(), "store.lock".into()]),
            "the marker, then the store lock, go after the rest of the tree: {unlinked:?}"
        );
    }

    /// `reap_one` targets a single named tree. The caller names the id, so no deadness proof and
    /// no marker are needed — it reaps markerless and idle trees alike. The only guard is the
    /// live-session one; a missing id is reported so a typo never silently succeeds.
    #[test]
    fn reap_one_targets_a_named_tree_with_only_the_live_guard() {
        let base = TmpDir::new();
        let projects = base.path().join("projects");
        std::fs::create_dir_all(&projects).unwrap();

        // a markerless tree (no marker) — reaped because the user named it, not because it is dead
        make_tree(&projects, "aaaaaaaaaaaaaaaa", None);
        // an idle tree (marker points at an existing project) — also reaped when named
        let real = base.path().join("real");
        std::fs::create_dir_all(&real).unwrap();
        make_tree(&projects, "bbbbbbbbbbbbbbbb", Some(&real));
        // a tree a live session holds — refused
        make_tree(&projects, "cccccccccccccccc", None);
        let live = BTreeSet::from(["cccccccccccccccc".to_string()]);

        // a missing id is reported, never silently succeeding.
        match reap_one(&projects, "deadbeefdeadbeef", &live, true, &tree_size) {
            ReapOneOutcome::NotFound => {}
            other => panic!("a missing id must be NotFound, got {other:?}"),
        }

        // a live id is refused.
        match reap_one(&projects, "cccccccccccccccc", &live, true, &tree_size) {
            ReapOneOutcome::Live => {}
            other => panic!("a live tree must be refused, got {other:?}"),
        }
        assert!(
            projects.join("cccccccccccccccc").is_dir(),
            "a live tree was reaped despite the guard"
        );

        // dry run on a markerless tree: reported as a Tree, not removed.
        let out = reap_one(&projects, "aaaaaaaaaaaaaaaa", &live, false, &tree_size);
        let ReapOneOutcome::Tree { dir, bytes } = out else {
            panic!("markerless tree must be a Tree outcome, got {out:?}")
        };
        assert!(dir.ends_with("aaaaaaaaaaaaaaaa"));
        assert!(bytes > 0, "the tree's size is measured");
        assert!(
            projects.join("aaaaaaaaaaaaaaaa").is_dir(),
            "a dry run removed a named tree"
        );

        // prune on an idle tree (marker points at an existing project): reaped anyway, because the
        // user named it — `reap_one` does not apply the deadness check `reap_dead_projects` does.
        let out = reap_one(&projects, "bbbbbbbbbbbbbbbb", &live, true, &tree_size);
        assert!(matches!(out, ReapOneOutcome::Tree { .. }));
        assert!(
            !projects.join("bbbbbbbbbbbbbbbb").exists(),
            "an idle named tree was not reaped"
        );
        // the live tree is still there.
        assert!(projects.join("cccccccccccccccc").is_dir());
    }

    /// `is_safe_tree_id` accepts a single ordinary component (a real id) and refuses every path-ish
    /// form — the anti-traversal guard the project-id verbs share.
    #[test]
    fn is_safe_tree_id_rejects_traversal_and_absolute_ids() {
        // Real ids (16-hex) and any single component are fine.
        assert!(is_safe_tree_id("0123456789abcdef"));
        assert!(is_safe_tree_id("markerlessid"));
        // Traversal, absolute, separators, and the dot forms are all refused.
        for bad in [
            "",
            ".",
            "..",
            "/etc",
            "../etc",
            "../../home",
            "a/b",
            "foo/../bar",
            "sub/",
            "/",
        ] {
            assert!(!is_safe_tree_id(bad), "must refuse `{bad}`");
        }
    }

    /// The per-project mise pool a global app self-equips into lives at
    /// `projects/<id>/apps/<name>/mise`, under the project tree `reap_one` (and so `sbx projects rm`)
    /// removes wholesale. Pin that it is reclaimed with the tree — a future move of the pool out from
    /// under `projects/<id>/` would leak it past a project removal, and fail here.
    #[test]
    fn reap_one_reclaims_a_projects_per_project_mise_pool() {
        let base = TmpDir::new();
        let projects = base.path().join("projects");
        std::fs::create_dir_all(&projects).unwrap();

        make_tree(&projects, "aaaaaaaaaaaaaaaa", None);
        // a global app's per-project mise pool nested in the tree
        let pool = projects.join("aaaaaaaaaaaaaaaa/apps/ag/mise/installs/nix-jq/1.0");
        std::fs::create_dir_all(&pool).unwrap();
        std::fs::write(pool.join("f"), b"x").unwrap();

        let live = BTreeSet::new();
        let out = reap_one(&projects, "aaaaaaaaaaaaaaaa", &live, true, &tree_size);
        assert!(matches!(out, ReapOneOutcome::Tree { .. }));
        assert!(!projects.join("aaaaaaaaaaaaaaaa").exists());
        // teeth: the mise pool went with the tree
        assert!(!projects.join("aaaaaaaaaaaaaaaa/apps/ag/mise").exists());
    }

    /// `reap_one` refuses a traversal/absolute id at the sink — it never joins it onto `projects/`
    /// nor deletes anything, even with `prune`. Teeth: a real directory that a naive `join` of the
    /// id would have reached is left untouched.
    #[test]
    fn reap_one_refuses_a_traversal_id_without_deleting() {
        let base = TmpDir::new();
        let projects = base.path().join("projects");
        std::fs::create_dir_all(&projects).unwrap();
        // A sibling of `projects/` that `projects.join("../victim")` would resolve to.
        let victim = base.path().join("victim");
        std::fs::create_dir_all(&victim).unwrap();
        let live = BTreeSet::new();

        match reap_one(&projects, "../victim", &live, true, &tree_size) {
            ReapOneOutcome::NotFound => {}
            other => panic!("a traversal id must be NotFound, got {other:?}"),
        }
        assert!(victim.is_dir(), "the traversal target must be untouched");

        // An absolute id would `join`-replace the base; it too is refused, nothing removed.
        match reap_one(&projects, "/", &live, true, &tree_size) {
            ReapOneOutcome::NotFound => {}
            other => panic!("an absolute id must be NotFound, got {other:?}"),
        }
        assert!(victim.is_dir(), "still untouched after an absolute id");
    }

    /// `--markerless` reaps markerless trees without a deadness proof — but the live-session guard
    /// still holds (a markerless tree a running session uses is never touched), and a dry run with
    /// the opt-in reports them without removing them.
    #[test]
    fn reap_dead_projects_unidentified_opt_in_reaps_markerless_trees() {
        let base = TmpDir::new();
        let projects = base.path().join("projects");
        std::fs::create_dir_all(&projects).unwrap();

        // a markerless tree nothing holds — ripe for the opt-in reap
        make_tree(&projects, "aaaaaaaaaaaaaaaa", None);
        // a markerless tree a LIVE session still holds — the guard must protect it even under the
        // opt-in, since `--markerless` reaps without a deadness proof, not without a liveness one
        make_tree(&projects, "bbbbbbbbbbbbbbbb", None);
        let live = BTreeSet::from(["bbbbbbbbbbbbbbbb".to_string()]);

        // dry run (neither switch): both reported as candidates, neither removed
        let report = reap_dead_projects(
            &projects,
            &live,
            false,
            Markerless::Keep,
            &tree_size,
            &hold_as(&live),
        )
        .expect("read the fixture's projects directory");
        assert_eq!(
            report.unidentified.len(),
            1,
            "only the unheld markerless tree is a candidate; the live one is guarded away"
        );
        assert!(
            report.reaped_unidentified.is_empty(),
            "dry run reaped nothing"
        );
        assert!(
            projects.join("aaaaaaaaaaaaaaaa").is_dir(),
            "a dry run removed a markerless tree"
        );
        assert!(
            projects.join("bbbbbbbbbbbbbbbb").is_dir(),
            "the live markerless tree disappeared in a dry run"
        );

        // the markerless opt-in reaps the unheld markerless tree with the dead-prune OFF — the two
        // switches are independent — and the live one is still kept
        let report = reap_dead_projects(
            &projects,
            &live,
            false,
            Markerless::Reap { except: None },
            &tree_size,
            &hold_as(&live),
        )
        .expect("read the fixture's projects directory");
        assert_eq!(
            report.reaped_unidentified.len(),
            1,
            "the unheld markerless tree was reaped"
        );
        assert!(
            report.reaped_unidentified[0]
                .dir
                .ends_with("aaaaaaaaaaaaaaaa"),
            "the reaped tree is the unheld one"
        );
        assert!(
            report.unidentified.is_empty(),
            "no markerless tree left unreported"
        );
        assert!(
            !projects.join("aaaaaaaaaaaaaaaa").exists(),
            "the unheld markerless tree was not removed"
        );
        assert!(
            projects.join("bbbbbbbbbbbbbbbb").is_dir(),
            "the live markerless tree was reaped despite the guard"
        );
    }

    /// A symlink handed in as the **root** is unlinked, not followed.
    ///
    /// A symlink found while walking has a test of its own, and is safe because `file_type` reads
    /// the entry without dereferencing. The root is the other half of the same sentence:
    /// `set_permissions` and `read_dir` both resolve what they are given. The target here is a
    /// directory with a file in it, since that is what the recursion would descend into and empty.
    #[test]
    fn a_symlink_given_as_the_root_is_unlinked_rather_than_followed() {
        let base = TmpDir::new();
        let outside = base.path().join("outside");
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(outside.join("keep"), b"x").unwrap();

        let root = base.path().join("root-link");
        std::os::unix::fs::symlink(&outside, &root).unwrap();

        force_remove_dir_all(&root).expect("a symlink root is removed, not refused");
        assert!(
            !root.exists() && std::fs::symlink_metadata(&root).is_err(),
            "the link itself must be gone"
        );
        assert!(
            outside.join("keep").exists(),
            "the recursion followed the root link and emptied its target"
        );
    }

    /// A tree a cage can still write is emptied while the cage swaps a directory in it for a link.
    ///
    /// The runtime sweep removes the portal's and the forwarder's directories once their launcher
    /// is gone, and both are bound read-write into a cage that can outlive that launcher. The
    /// swapper below plays that cage: it exchanges `sub`, a real directory, with `alt`, a link to a
    /// canary beside the tree, as fast as `renameat2(RENAME_EXCHANGE)` allows. The canary holds
    /// the same names as `sub`, so a removal that resolves `sub` by name at any step after it
    /// checked it lands in the canary.
    ///
    /// What is asserted is the canary, not the removal's result: a removal raced this way may fail,
    /// and failing is not escaping.
    ///
    /// Each trial starts the removal only once the swapper has exchanged the two names in it:
    /// started first, the removal can unlink one of them before that first exchange, which the
    /// order a directory lists its entries in decides, and the trial then races nothing. A
    /// filesystem that refuses `RENAME_EXCHANGE` is named rather than passed for want of a race.
    #[test]
    fn a_directory_swapped_for_a_link_mid_removal_does_not_carry_it_out_of_the_tree() {
        use std::os::unix::ffi::OsStrExt;
        use std::sync::atomic::{AtomicBool, AtomicI32, AtomicUsize, Ordering};

        const FILES: usize = 256;
        const TRIALS: usize = 20;
        let base = TmpDir::new();
        let canary = base.path().join("canary");
        std::fs::create_dir(&canary).unwrap();
        for i in 0..FILES {
            std::fs::write(canary.join(format!("f{i}")), b"keep").unwrap();
        }
        let root = base.path().join("tree");
        let sub = std::ffi::CString::new(root.join("sub").as_os_str().as_bytes()).unwrap();
        let alt = std::ffi::CString::new(root.join("alt").as_os_str().as_bytes()).unwrap();

        let exchanged = AtomicUsize::new(0);
        let refused = AtomicI32::new(0);
        for trial in 0..TRIALS {
            std::fs::create_dir_all(root.join("sub")).unwrap();
            for i in 0..FILES {
                std::fs::write(root.join(format!("sub/f{i}")), b"x").unwrap();
            }
            std::os::unix::fs::symlink(&canary, root.join("alt")).unwrap();

            let stop = AtomicBool::new(false);
            let before = exchanged.load(Ordering::Relaxed);
            std::thread::scope(|s| {
                let _stopped = Raised(&stop);
                s.spawn(|| {
                    while !stop.load(Ordering::Relaxed) {
                        // SAFETY: the raw `renameat2` is given its documented argument list, two
                        // `AT_FDCWD`-relative paths and the `RENAME_EXCHANGE` flag; both `CString`s
                        // outlive the call and the kernel only reads them. A failure (one of the
                        // names already removed) is the race running its course.
                        let rc = unsafe {
                            libc::syscall(
                                libc::SYS_renameat2,
                                libc::AT_FDCWD,
                                sub.as_ptr(),
                                libc::AT_FDCWD,
                                alt.as_ptr(),
                                libc::RENAME_EXCHANGE,
                            )
                        };
                        if rc == 0 {
                            exchanged.fetch_add(1, Ordering::Relaxed);
                        } else {
                            let errno = std::io::Error::last_os_error().raw_os_error();
                            refused.store(errno.unwrap_or(0), Ordering::Relaxed);
                        }
                    }
                });
                let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
                while exchanged.load(Ordering::Relaxed) == before {
                    if std::time::Instant::now() > deadline {
                        let errno = refused.load(Ordering::Relaxed);
                        assert_ne!(
                            errno,
                            libc::EINVAL,
                            "the fixture's filesystem does not support RENAME_EXCHANGE"
                        );
                        panic!(
                            "trial {trial}: the swapper never exchanged the names (errno {errno})"
                        );
                    }
                    std::thread::yield_now();
                }
                let _ = force_remove_dir_all(&root);
            });

            let kept = (0..FILES)
                .filter(|i| canary.join(format!("f{i}")).exists())
                .count();
            assert_eq!(
                kept, FILES,
                "trial {trial}: the removal followed the swapped link into the canary"
            );
            // The swapper has stopped, so what is left of the tree has no other writer.
            let _ = std::fs::remove_dir_all(&root);
        }
    }

    /// A directory whose mode refuses even its owner's reads is emptied all the same. The cage can
    /// leave one below a tree it writes, and a removal that opened it for reading before making it
    /// writable would stop there and leave the tree behind.
    #[test]
    fn a_directory_left_mode_0000_below_the_root_is_still_removed() {
        use std::os::unix::fs::PermissionsExt;
        let base = TmpDir::new();
        let tree = base.path().join("tree");
        let shut = tree.join("a/shut");
        std::fs::create_dir_all(shut.join("inner")).unwrap();
        std::fs::write(shut.join("inner/file"), b"x").unwrap();
        std::fs::set_permissions(&shut, std::fs::Permissions::from_mode(0o000)).unwrap();

        force_remove_dir_all(&tree).expect("a mode-0000 directory is made writable, then emptied");
        assert!(!tree.exists(), "the tree was left behind");
    }

    #[test]
    fn force_remove_dir_all_clears_read_only_dirs_and_unlinks_symlinks() {
        use std::os::unix::fs::PermissionsExt;
        let base = TmpDir::new();
        let tree = base.path().join("tree");
        let store = tree.join("store/nix/store/xxxx");
        std::fs::create_dir_all(&store).unwrap();
        std::fs::write(store.join("file"), b"x").unwrap();
        // A symlink to a real file outside the tree must be unlinked, never followed. The target is
        // the test's own, in the fixture beside the tree rather than somewhere on the host: a host
        // path is one the test cannot promise exists, and one a test process could not delete even
        // if the walk did follow the link — so the assertion below would hold whatever happened,
        // which is no assertion at all.
        let outside = base.path().join("outside");
        std::fs::write(&outside, b"target").unwrap();
        std::os::unix::fs::symlink(&outside, tree.join("link")).unwrap();
        // nix-style read-only directory
        std::fs::set_permissions(&store, std::fs::Permissions::from_mode(0o555)).unwrap();

        force_remove_dir_all(&tree).unwrap();
        assert!(!tree.exists(), "the read-only tree was not removed");
        assert!(
            outside.exists(),
            "a symlink target was followed and deleted"
        );
    }

    /// The shared store's builds are rooted by the out-links of the data directory it is in, wherever
    /// that directory was when nix registered them: after a migration into a volume, or on a volume
    /// mounted elsewhere, every registration leads to where it was, and a collection took all the
    /// store holds, a dry run removing the registrations by itself.
    #[test]
    fn the_shared_store_keeps_its_builds_once_the_data_directory_moved() {
        use std::os::unix::fs::symlink;
        let Some(nix_store) = crate::store::resolve_nix_store(None) else {
            skip_incapable!("skipping a collection of a moved data directory: no nix-store");
            return;
        };
        let base = TmpDir::new();
        let data = base.join("volume/sbx");
        let store_dir = data.join("store");
        let add = |name: &str| {
            let file = base.join(name);
            std::fs::write(&file, format!("{name}\n")).unwrap();
            let out = Command::new(&nix_store)
                .env("NIX_REMOTE", "")
                .arg("--store")
                .arg(&store_dir)
                .arg("--add")
                .arg(&file)
                .output()
                .unwrap();
            let said = String::from_utf8_lossy(&out.stderr);
            assert!(out.status.success(), "{said}");
            PathBuf::from(String::from_utf8(out.stdout).unwrap().trim())
        };
        let [base_build, tool, orphan] = ["base-build", "tool", "orphan"].map(add);
        let gcroots = data.join("gcroots");
        let auto = store_dir.join("nix/var/nix/gcroots/auto");
        std::fs::create_dir_all(&auto).unwrap();
        for (link, built) in [
            ("base/rev/busybox", &base_build),
            ("projects/id/apps/demo/tool", &tool),
        ] {
            let link = Path::new(link);
            std::fs::create_dir_all(gcroots.join(link).parent().unwrap()).unwrap();
            symlink(built, gcroots.join(link)).unwrap();
            // As nix registered it, where the data directory was.
            let was = base.join("home/sbx/gcroots").join(link);
            symlink(was, auto.join(built.file_name().unwrap())).unwrap();
        }
        // Beside an out-link, and rooting nothing.
        std::fs::write(gcroots.join("base/rev/busybox.expr"), "stamp").unwrap();
        symlink("/etc/hostname", gcroots.join("base/rev/elsewhere")).unwrap();

        let store = StoreAt::Host {
            nix_store: &nix_store,
            store_dir: &store_dir,
        };
        let held = |path: &Path| store_dir.join(path.strip_prefix("/").unwrap()).exists();
        let dead = [false, false, true, true].map(|prune| {
            let report = collect_shared(&store, &gcroots, prune).unwrap();
            assert!(held(&base_build), "prune {prune}: the base is gone");
            assert!(held(&tool), "prune {prune}: a project's tool is gone");
            report.paths
        });
        assert_eq!(dead, [1, 1, 1, 0], "the one build no out-link leads to");
        assert!(!held(&orphan));
        assert_eq!(
            std::fs::read_dir(&auto).unwrap().count(),
            2,
            "one registration for each out-link, made once"
        );

        // An out-link that goes takes its registration with it.
        std::fs::remove_file(gcroots.join("projects/id/apps/demo/tool")).unwrap();
        assert_eq!(collect_shared(&store, &gcroots, true).unwrap().paths, 1);
        assert!(held(&base_build) && !held(&tool));
        assert_eq!(std::fs::read_dir(&auto).unwrap().count(), 1);
    }

    /// Out-links that cannot be listed stop the collection: the builds they root would go.
    #[test]
    fn out_links_that_cannot_be_read_stop_the_collection_of_the_shared_store() {
        use std::os::unix::fs::PermissionsExt as _;
        let base = TmpDir::new();
        let gcroots = base.join("gcroots");
        let ran = base.join("ran");
        let store = StoreAt::Host {
            nix_store: &ran,
            store_dir: &base.join("store"),
        };
        let refused_over = |at: &Path| {
            let collected = collect_shared(&store, &gcroots, true).map(|report| report.paths);
            let why = collected.expect_err("nothing to collect on").to_string();
            let named = format!("cannot read {}: ", at.display());
            assert!(why.starts_with(&named), "{why}");
        };
        // A file where the directory is meant to be: a listing that fails for every uid.
        std::fs::write(&gcroots, b"").unwrap();
        refused_over(&gcroots);

        std::fs::remove_file(&gcroots).unwrap();
        let shut = gcroots.join("base/rev");
        std::fs::create_dir_all(&shut).unwrap();
        // SAFETY: `geteuid` always succeeds and dereferences no pointer.
        if unsafe { libc::geteuid() } == 0 {
            skip_incapable!("running as root, which reads a directory its mode refuses");
            return;
        }
        std::fs::set_permissions(&shut, std::fs::Permissions::from_mode(0o000)).unwrap();
        refused_over(&shut);
        std::fs::set_permissions(&shut, std::fs::Permissions::from_mode(0o700)).unwrap();
    }

    #[test]
    fn prune_shared_gcroots_drops_stale_revs_and_dead_projects_only() {
        let base = TmpDir::new();
        let gcroots = base.path().join("gcroots");
        let projects = base.path().join("projects");

        let mk = |dir: &Path| {
            std::fs::create_dir_all(dir).unwrap();
            std::os::unix::fs::symlink("/nix/store/x", dir.join("root")).unwrap();
        };
        // base + the gui/gpu/audio hole userspaces are all keyed by the base channel rev: "live"
        // current, "stale" rolled away. gpu/audio must be pruned exactly like base/gui — a rolled
        // channel strands the mesa/libpulse closures built for the old revision.
        for family in ["base", "gui", "gpu", "audio"] {
            mk(&gcroots.join(family).join("live"));
            mk(&gcroots.join(family).join("stale"));
        }
        // mise keyed by the engine rev
        mk(&gcroots.join("mise/eng"));
        mk(&gcroots.join("mise/oldeng"));
        // per-project roots: p1 still has a runtime tree, p2 was reaped
        mk(&gcroots.join("projects/p1/tool"));
        mk(&gcroots.join("projects/p2/tool"));
        std::fs::create_dir_all(projects.join("p1")).unwrap();

        let live_base = BTreeSet::from(["live".to_string()]);
        let live_mise = BTreeSet::from(["eng".to_string()]);

        // a dry run lists the stale set (base/gui/gpu/audio stale, mise/oldeng, projects/p2) and
        // removes nothing
        let listed = prune_shared_gcroots(&gcroots, &projects, &live_base, &live_mise, false);
        assert_eq!(listed.len(), 6, "stale set: {listed:?}");
        assert!(
            gcroots.join("base/stale").is_dir(),
            "a dry run removed a root"
        );

        // a prune removes exactly those, keeping every live revision and the live project
        let removed = prune_shared_gcroots(&gcroots, &projects, &live_base, &live_mise, true);
        assert_eq!(removed.len(), 6);
        for family in ["base", "gui", "gpu", "audio"] {
            assert!(
                !gcroots.join(family).join("stale").exists()
                    && gcroots.join(family).join("live").is_dir(),
                "{family}: stale rev must be dropped and live kept"
            );
        }
        assert!(!gcroots.join("mise/oldeng").exists() && gcroots.join("mise/eng").is_dir());
        assert!(!gcroots.join("projects/p2").exists() && gcroots.join("projects/p1").is_dir());
    }

    /// What a prune reports is what it removed, not what it looked at.
    ///
    /// A regular file where a revision directory belongs is the case that separates the two: the
    /// recursive removal fails on it (it reads a directory), the failure is not fatal, and reporting
    /// the path anyway makes `sbx gc` announce bytes still on the disk — every run, since the file
    /// that keeps failing is named as gone each time. A dry run is the other half: it is a plan
    /// rather than a report, so the same entry belongs in it.
    #[test]
    fn a_prune_reports_the_roots_it_removed_and_not_the_ones_it_could_not() {
        let base = TmpDir::new();
        let gcroots = base.path().join("gcroots");
        let projects = base.path().join("projects");
        std::fs::create_dir_all(gcroots.join("base")).unwrap();
        std::fs::create_dir_all(&projects).unwrap();

        // A stale revision that will go, and a stray regular file that cannot.
        let goes = gcroots.join("base/stale");
        std::fs::create_dir_all(&goes).unwrap();
        std::os::unix::fs::symlink("/nix/store/x", goes.join("root")).unwrap();
        let stays = gcroots.join("base/README");
        std::fs::write(&stays, b"not a revision").unwrap();

        // The same pair on the per-project side, which is a second loop applying the same rule.
        let dead = gcroots.join("projects/p-dead/tool");
        std::fs::create_dir_all(&dead).unwrap();
        std::os::unix::fs::symlink("/nix/store/x", dead.join("root")).unwrap();
        let stray = gcroots.join("projects/NOTES");
        std::fs::write(&stray, b"not a project").unwrap();

        let live = BTreeSet::from(["live".to_string()]);
        let listed = prune_shared_gcroots(&gcroots, &projects, &live, &BTreeSet::new(), false);
        assert_eq!(listed.len(), 4, "a dry run plans all four: {listed:?}");

        let removed = prune_shared_gcroots(&gcroots, &projects, &live, &BTreeSet::new(), true);
        assert_eq!(
            removed,
            vec![goes.clone(), gcroots.join("projects/p-dead")],
            "only the roots that actually went are reported"
        );
        assert!(!goes.exists());
        assert!(
            stays.exists(),
            "the file the prune could not remove is still there"
        );
        assert!(stray.exists(), "and the same on the per-project side");
    }

    /// Create an app home directory with one small file, so it is a non-empty tree with a size.
    fn mk_home(dir: &Path) {
        std::fs::create_dir_all(dir).unwrap();
        std::fs::write(dir.join("state"), b"x").unwrap();
    }

    /// A purge takes the app's channel guard last out of its global home, for a writer that opens
    /// it meanwhile to wait for the removal.
    #[test]
    fn a_purge_removes_the_channel_guard_last() {
        let data = TmpDir::new();
        let tree = data.path().join("apps").join("demo-app");
        for name in [
            "home/.profile",
            "etc/passwd",
            "nixpkgs.lock",
            "nixpkgs.lock.write-lock",
        ] {
            std::fs::create_dir_all(tree.join(name).parent().unwrap()).unwrap();
            std::fs::write(tree.join(name), b"").unwrap();
        }
        list_a_file_before(&tree, &["nixpkgs.lock.write-lock"]);
        let unlinked = unlinked_in_order(&tree, || {
            let report = purge_app_homes(data.path(), "demo-app", &|_| {}, &whole_locks());
            assert_eq!(report.removed.len(), 1, "the app's home was not removed");
        });
        assert!(!tree.exists(), "the app's home is still there");
        assert_eq!(
            unlinked.last().map(std::ffi::OsString::as_os_str),
            Some(std::ffi::OsStr::new("nixpkgs.lock.write-lock")),
            "the channel guard was unlinked before the rest of the home: {unlinked:?}"
        );
    }

    /// A global home that is a link is removed as the link alone, and its channel guard is not
    /// taken through it: taking it would create the guard's file in the directory the link names.
    #[test]
    fn a_purge_of_a_linked_home_takes_no_guard_through_the_link() {
        let data = TmpDir::new();
        let elsewhere = data.path().join("elsewhere");
        std::fs::create_dir_all(elsewhere.join("home")).unwrap();
        std::fs::create_dir_all(data.path().join("apps")).unwrap();
        let link = data.path().join("apps").join("demo-app");
        std::os::unix::fs::symlink(&elsewhere, &link).unwrap();
        let report = purge_app_homes(data.path(), "demo-app", &|_| {}, &whole_locks());
        assert!(
            report.failed.is_empty(),
            "the purge failed: {:?}",
            report.failed
        );
        assert!(
            std::fs::symlink_metadata(&link).is_err(),
            "the link is still there"
        );
        let left: Vec<_> = std::fs::read_dir(&elsewhere)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(
            left,
            ["home"],
            "the purge wrote into the directory the link names"
        );
    }

    /// A home another removal took while the purge waited for its channel guard is passed over:
    /// neither made again to take the guard in, nor reported removed by this purge.
    #[test]
    fn a_home_gone_while_the_purge_waited_for_its_guard_is_passed_over() {
        let data = TmpDir::new();
        let tree = data.path().join("apps").join("demo-app");
        std::fs::create_dir_all(tree.join("home")).unwrap();
        let layout = crate::store::Layout::under(data.path());
        let first = crate::store::hold_lock_for_write(&layout, &tree.join("nixpkgs.lock"), &|_| {})
            .unwrap();
        let mut report = None;
        let waited = crate::testutil::waits_for_the_lock_at(
            &tree.join("nixpkgs.lock.write-lock"),
            first,
            || std::fs::remove_dir_all(&tree).unwrap(),
            || {
                let purged = purge_app_homes(data.path(), "demo-app", &|_| {}, &whole_locks());
                report = Some(purged);
            },
        );
        assert!(waited, "the purge did not wait for the writer");
        let report = report.expect("the purge ended");
        assert!(
            !tree.exists(),
            "the purge made the home again to take its guard"
        );
        assert!(
            report.removed.is_empty() && report.failed.is_empty(),
            "a home another removal took was reported by this purge: {:?}",
            report.failed
        );
    }

    /// A writer of an app's channel lock holds the lock's writer guard while a purge removes the
    /// app's tree, which holds the guard's file: the next writer still waits for the first, rather
    /// than be granted a guard made anew at that name while the first holds the one removed.
    #[test]
    fn a_purge_leaves_the_channel_lock_writers_taking_turns() {
        let data = TmpDir::new();
        let tree = data.path().join("apps").join("demo-app");
        std::fs::create_dir_all(tree.join("home")).unwrap();
        let lock = tree.join("nixpkgs.lock");
        let layout = crate::store::Layout::under(data.path());
        let first = crate::store::hold_lock_for_write(&layout, &lock, &|_| {}).unwrap();
        let guard = tree.join("nixpkgs.lock.write-lock");
        let mut purged = None;
        let waited = crate::testutil::waits_for_the_lock_at(
            &guard,
            first,
            || {
                assert!(
                    tree.join("home").is_dir(),
                    "the purge removed the tree under the writer"
                );
                assert!(
                    super::super::projectstore::try_flock_at(&guard, true)
                        .unwrap()
                        .is_none(),
                    "a second writer was granted the guard while the first held it"
                );
            },
            || {
                let named = std::cell::RefCell::new(Vec::new());
                let naming = |held: &Path| named.borrow_mut().push(held.to_path_buf());
                let report = purge_app_homes(data.path(), "demo-app", &naming, &whole_locks());
                purged = Some((report, named.into_inner()));
            },
        );
        assert!(waited, "the purge did not wait for the writer");
        let (report, named) = purged.expect("the purge ended");
        assert_eq!(named, [guard], "the wait names the writer's guard");
        assert!(
            !tree.exists(),
            "the purge did not go on once the writer let go"
        );
        assert_eq!(
            report.removed.len(),
            1,
            "the app's tree was not reported removed"
        );
    }

    #[test]
    fn purge_app_homes_removes_the_global_and_per_project_homes_only() {
        let data = TmpDir::new();
        let d = data.path();
        // the target app: a global home and a per-project home
        mk_home(&d.join("apps/demo-app/home"));
        mk_home(&d.join("apps/demo-app/etc"));
        mk_home(&d.join("projects/p1/apps/demo-app/home"));
        // a different app, and unrelated project state, must all survive
        mk_home(&d.join("apps/demo-tool/home"));
        mk_home(&d.join("projects/p1/apps/other/home"));
        mk_home(&d.join("projects/p1/store/nix"));

        let report = purge_app_homes(d, "demo-app", &|_| {}, &whole_locks());

        // both of demo-app's homes removed, nothing failed
        assert_eq!(
            report.removed.len(),
            2,
            "removed: {:?}",
            report.removed.iter().map(|h| &h.path).collect::<Vec<_>>()
        );
        assert!(report.failed.is_empty());
        assert!(report.freed() > 0);
        assert!(!d.join("apps/demo-app").exists());
        assert!(!d.join("projects/p1/apps/demo-app").exists());
        // everything else is untouched
        assert!(d.join("apps/demo-tool/home").is_dir());
        assert!(d.join("projects/p1/apps/other/home").is_dir());
        assert!(d.join("projects/p1/store/nix").is_dir());
    }

    /// A global app (`home_scope = "global"`) keeps one app-global home *and*, in each project it has
    /// self-equipped in, a per-project mise pool at `projects/<id>/apps/<name>/mise` — a sibling of an
    /// absent per-project home, holding the `nix:`-via-mise installs kept `/nix`-aligned. The pool
    /// nests under the `apps/<name>/` dir a purge removes wholesale, so it must be reclaimed with the
    /// home. This pins it: moving the pool out from under `apps/<name>/` would leak it past a purge and
    /// fail here.
    #[test]
    fn purge_app_homes_reclaims_a_global_apps_per_project_mise_pool() {
        let data = TmpDir::new();
        let d = data.path();
        // the app-global home (shared across projects)
        mk_home(&d.join("apps/ag/home"));
        // two per-project pools — mise data only, no per-project home (the global-app layout)
        mk_home(&d.join("projects/p1/apps/ag/mise/installs/nix-jq/1.0"));
        mk_home(&d.join("projects/p2/apps/ag/mise/installs/nix-jq/1.0"));
        // unrelated state that must survive
        mk_home(&d.join("projects/p1/store/nix"));
        mk_home(&d.join("projects/p1/apps/other/home"));

        let report = purge_app_homes(d, "ag", &|_| {}, &whole_locks());

        // the app-global home plus both per-project pools were reclaimed
        assert_eq!(
            report.removed.len(),
            3,
            "removed: {:?}",
            report.removed.iter().map(|h| &h.path).collect::<Vec<_>>()
        );
        assert!(report.failed.is_empty());
        assert!(!d.join("apps/ag").exists());
        // teeth: each per-project pool went with its `apps/<name>/` dir
        assert!(!d.join("projects/p1/apps/ag/mise").exists());
        assert!(!d.join("projects/p2/apps/ag/mise").exists());
        // the shared store and a sibling app are untouched
        assert!(d.join("projects/p1/store/nix").is_dir());
        assert!(d.join("projects/p1/apps/other/home").is_dir());
    }

    #[test]
    fn purge_app_homes_reports_nothing_for_an_unknown_app() {
        let data = TmpDir::new();
        mk_home(&data.path().join("apps/demo-app/home"));
        let report = purge_app_homes(data.path(), "ghost", &|_| {}, &whole_locks());
        assert!(report.found_nothing());
        assert!(data.path().join("apps/demo-app").is_dir()); // the real app is untouched
    }

    /// A place a home of the app could be that cannot be read hides it: the purge still removes
    /// what it found elsewhere, and reports the place rather than reading as complete. A
    /// projects directory that does not exist yet hides nothing.
    #[test]
    fn purge_app_homes_reports_a_place_it_cannot_read() {
        use std::os::unix::fs::PermissionsExt as _;
        let data = TmpDir::new();
        mk_home(&data.path().join("apps/demo-app/home"));
        assert!(
            purge_app_homes(data.path(), "demo-app", &|_| {}, &whole_locks())
                .unlisted
                .is_empty()
        );

        for (hidden, found) in [
            ("projects", "apps/demo-app"),
            ("apps", "projects/p1/apps/demo-app"),
        ] {
            mk_home(&data.path().join("apps/demo-app/home"));
            mk_home(&data.path().join("projects/p1/apps/demo-app/home"));
            let dir = data.path().join(hidden);
            let mode = |m| std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(m));
            mode(0o000).unwrap();
            if std::fs::read_dir(&dir).is_ok() {
                mode(0o700).unwrap();
                skip_incapable!("running as root, which reads a directory its mode refuses");
                return;
            }
            let report = purge_app_homes(data.path(), "demo-app", &|_| {}, &whole_locks());
            mode(0o700).unwrap();
            assert!(
                report
                    .unlisted
                    .iter()
                    .any(|e| e.to_string().contains(&dir.display().to_string())),
                "{hidden}: {:?}",
                report.unlisted
            );
            assert_eq!(
                report.removed.len(),
                1,
                "{hidden}: what was found is purged"
            );
            assert!(!data.path().join(found).exists(), "{hidden}");
            let left = data.path().join(hidden);
            assert!(
                std::fs::read_dir(&left).unwrap().next().is_some(),
                "{hidden}"
            );
            let _ = force_remove_dir_all(&data.path().join("apps/demo-app"));
            let _ = force_remove_dir_all(&data.path().join("projects/p1/apps/demo-app"));
        }
    }

    /// A project tree that cannot be looked into is a place the purge could not read, as the
    /// directory holding the trees is: what it holds is left and named, while the trees found
    /// elsewhere go. A tree the app never ran in, and an entry beside the trees that is not one,
    /// hide nothing. A file where a tree's `apps` directory belongs is refused for every uid, where
    /// a stripped mode is not refused to root.
    #[test]
    fn purge_app_homes_reports_a_project_tree_it_cannot_read() {
        let data = TmpDir::new();
        let d = data.path();
        mk_home(&d.join("apps/demo-app/home"));
        mk_home(&d.join("projects/p1/apps/demo-app/home"));
        std::fs::create_dir_all(d.join("projects/p2")).unwrap();
        std::fs::write(d.join("projects/p2/apps"), b"").unwrap();
        mk_home(&d.join("projects/p3/apps/other-app/home"));
        std::fs::write(d.join("projects/stray"), b"").unwrap();

        let report = purge_app_homes(d, "demo-app", &|_| {}, &whole_locks());
        let unlisted: Vec<String> = report.unlisted.iter().map(|e| e.to_string()).collect();
        let refused = d.join("projects/p2/apps/demo-app").display().to_string();
        assert!(
            unlisted.len() == 1 && unlisted[0].contains(&refused),
            "{unlisted:?}"
        );
        assert_eq!(report.removed.len(), 2, "what was found is purged");
        assert!(
            !d.join("apps/demo-app").exists() && !d.join("projects/p1/apps/demo-app").exists(),
            "the global and the readable per-project trees"
        );
        assert!(d.join("projects/p3/apps/other-app/home/state").exists());
    }

    #[test]
    fn purge_app_homes_says_which_removed_trees_actually_held_a_home() {
        // An app can have a per-app tree and no home in it: the tree also holds the synthetic
        // `/etc` and the app's channel lock. The purge removes it either way — that lock is the
        // app's state — but reports which is which, so the caller does not announce mise tools and
        // login state that were never on disk.
        let data = TmpDir::new();
        let d = data.path();
        std::fs::create_dir_all(d.join("apps/pinned-only")).unwrap();
        std::fs::write(
            d.join("apps/pinned-only/nixpkgs.lock"),
            "nixos-unstable\nx\n",
        )
        .unwrap();
        mk_home(&d.join("projects/p1/apps/pinned-only/home"));

        let report = purge_app_homes(d, "pinned-only", &|_| {}, &whole_locks());
        assert!(!report.found_nothing());
        assert!(!d.join("apps/pinned-only").exists(), "the lock goes too");
        let (with_home, without): (Vec<_>, Vec<_>) =
            report.removed.iter().partition(|h| h.carried_home);
        assert_eq!(with_home.len(), 1, "the per-project tree carried a home");
        assert_eq!(without.len(), 1, "the global tree held only the lock");
    }

    #[test]
    fn purge_app_homes_refuses_a_traversing_name_at_the_sink() {
        let data = TmpDir::new();
        // a sibling of apps/ that a traversal would try to reach
        mk_home(&data.path().join("victim"));
        // names that are not a single ordinary component must be refused before any join
        for name in ["../victim", "a/b", "/etc", ".", ".."] {
            let report = purge_app_homes(data.path(), name, &|_| {}, &whole_locks());
            assert!(report.found_nothing(), "removed something for {name:?}");
        }
        assert!(data.path().join("victim").is_dir());
    }

    #[test]
    fn installed_app_homes_groups_global_and_per_project() {
        let data = TmpDir::new();
        let d = data.path();
        // demo-app: a global home + two per-project homes
        mk_home(&d.join("apps/demo-app/home"));
        mk_home(&d.join("projects/p1/apps/demo-app/home"));
        mk_home(&d.join("projects/p2/apps/demo-app/home"));
        // demo-tool: a global home only
        mk_home(&d.join("apps/demo-tool/home"));
        // scratch: a single per-project home, no global one
        mk_home(&d.join("projects/p1/apps/scratch/home"));

        let apps = installed_app_homes(d).expect("read the fixture's homes");
        let names: Vec<&str> = apps.iter().map(|a| a.name.as_str()).collect();
        assert_eq!(names, ["demo-app", "demo-tool", "scratch"]); // sorted

        let demo_app = &apps[0];
        assert!(demo_app.global_bytes.is_some());
        assert_eq!(demo_app.project_homes, 2);
        assert_eq!(demo_app.project_pools, 0);
        assert!(demo_app.total_bytes() > 0);

        let demo_tool = &apps[1];
        assert!(demo_tool.global_bytes.is_some());
        assert_eq!(demo_tool.project_homes, 0);

        let scratch = &apps[2];
        assert!(scratch.global_bytes.is_none());
        assert_eq!(scratch.project_homes, 1);
    }

    /// A `home_scope = "global"` app's per-project tree holds only its mise pool, no `home/` — the
    /// launch-time layout. A pool the agent self-equipped into is state on disk (sized, and purged
    /// with the app) but not a second isolated home, so it must be counted as a pool: counting it as
    /// a home told the user an app had a per-project home it never had.
    #[test]
    fn installed_app_homes_counts_a_bare_mise_pool_as_a_pool_not_a_home() {
        let data = TmpDir::new();
        let d = data.path();
        // the global-app layout: one global home, and a per-project tree carrying only `mise/`
        mk_home(&d.join("apps/demo-app/home"));
        mk_home(&d.join("projects/p1/apps/demo-app/mise/installs/demo-tool"));
        // a per-project tree that carries both is still a home (the home is what names it)
        mk_home(&d.join("projects/p2/apps/demo-app/home"));
        mk_home(&d.join("projects/p2/apps/demo-app/mise"));

        let apps = installed_app_homes(d).expect("read the fixture's homes");
        assert_eq!(apps.len(), 1);
        let demo_app = &apps[0];
        assert_eq!(demo_app.project_homes, 1);
        assert_eq!(demo_app.project_pools, 1);
        // both per-project trees are sized: a purge reclaims the pool too
        assert!(demo_app.project_bytes > 0);
    }

    #[test]
    fn installed_app_homes_does_not_list_an_app_that_only_has_a_channel_lock() {
        // `<data>/apps/<name>/` holds more than a home: the app's own `nixpkgs.lock`. A per-project app that never had a global home still gets that lock the
        // first time it launches, so counting any directory here would report isolated state the
        // app does not have — and offer its size as disk a purge would free.
        let data = TmpDir::new();
        let d = data.path();
        std::fs::create_dir_all(d.join("apps/pinned-only")).unwrap();
        std::fs::write(
            d.join("apps/pinned-only/nixpkgs.lock"),
            "nixos-unstable\nx\n",
        )
        .unwrap();
        // An app that does carry a home is listed, so this is not "the listing went blind".
        mk_home(&d.join("apps/demo-app/home"));

        let apps = installed_app_homes(d).expect("read the fixture's homes");
        assert_eq!(
            apps.iter().map(|a| a.name.as_str()).collect::<Vec<_>>(),
            vec!["demo-app"]
        );
    }

    /// Every launch creates the per-project pool dir (the writable bind needs an existing source),
    /// so an app that has merely *run* in a project carries an empty pool there. Counting it would
    /// report per-project state the app does not have — it holds no installed tool, only the plugin
    /// symlink and migration markers a launch writes.
    #[test]
    fn installed_app_homes_ignores_an_empty_mise_pool() {
        let data = TmpDir::new();
        let d = data.path();
        mk_home(&d.join("apps/demo-app/home"));
        // the launch-created layout: a pool with the plugin registration but no installed tool
        mk_home(&d.join("projects/p1/apps/demo-app/mise/plugins"));
        // and one where mise created `installs/` without ever populating it
        mk_home(&d.join("projects/p2/apps/demo-app/mise"));
        std::fs::create_dir_all(d.join("projects/p2/apps/demo-app/mise/installs")).unwrap();

        let apps = installed_app_homes(d).expect("read the fixture's homes");
        assert_eq!(apps.len(), 1);
        let demo_app = &apps[0];
        assert_eq!(demo_app.project_homes, 0);
        assert_eq!(demo_app.project_pools, 0);
        // still sized: `sbx app rm --purge` removes those dirs, so the total must not lie
        assert!(demo_app.project_bytes > 0);
    }

    /// A project tree whose `apps` cannot be listed, and a `home` that cannot be looked at, fail
    /// the listing by name rather than leave the homes there out of it. A tree with no `apps`, a
    /// tree where the app never ran, and an entry beside the trees that is not one, hide nothing.
    /// Both failures are staged so that they hold for every uid: a file where `apps` is listed, and
    /// a `home` that is a loop of links.
    #[test]
    fn installed_app_homes_is_an_error_over_a_tree_it_cannot_read() {
        let data = TmpDir::new();
        let d = data.path();
        mk_home(&d.join("apps/demo-app/home"));
        mk_home(&d.join("projects/p1/apps/other-app/home"));
        std::fs::create_dir_all(d.join("projects/p3")).unwrap();
        std::fs::write(d.join("projects/stray"), b"").unwrap();
        let names =
            |apps: Vec<InstalledApp>| -> Vec<String> { apps.into_iter().map(|a| a.name).collect() };
        assert_eq!(
            names(installed_app_homes(d).expect("every place is readable")),
            ["demo-app", "other-app"]
        );

        let p2 = d.join("projects/p2");
        std::fs::create_dir_all(&p2).unwrap();
        std::fs::write(p2.join("apps"), b"").unwrap();
        let err = installed_app_homes(d)
            .err()
            .expect("a tree's apps cannot be listed");
        assert!(
            err.to_string()
                .contains(&p2.join("apps").display().to_string()),
            "{err}"
        );
        std::fs::remove_dir_all(&p2).unwrap();

        let looped = d.join("projects/p1/apps/looped/home");
        std::fs::create_dir_all(looped.parent().unwrap()).unwrap();
        std::os::unix::fs::symlink("home", &looped).unwrap();
        let err = installed_app_homes(d)
            .err()
            .expect("a home cannot be looked at");
        assert!(
            err.to_string().contains(&looped.display().to_string()),
            "{err}"
        );
        std::fs::remove_file(&looped).unwrap();

        let global = d.join("apps/looped/home");
        std::fs::create_dir_all(global.parent().unwrap()).unwrap();
        std::os::unix::fs::symlink("home", &global).unwrap();
        let err = installed_app_homes(d)
            .err()
            .expect("a global home cannot be looked at");
        assert!(
            err.to_string().contains(&global.display().to_string()),
            "{err}"
        );
    }

    /// The locks of a listing of `projects/` that was whole, with none taken: a purge given them
    /// removes every tree it finds.
    fn whole_locks() -> AppProjectLocks {
        AppProjectLocks {
            _held: Vec::new(),
            locked: BTreeSet::new(),
            unlisted: Vec::new(),
        }
    }

    /// A `read_dir` that lists each directory as it is, except `failing`, in which an entry that
    /// cannot be read (EIO) stands after the first real entry, the rest listed after it. No
    /// filesystem a test can set up yields such an entry, and std's `ReadDir` lists nothing after
    /// one ([`listing_cut_in`]): this shape is the one a reader that skips an error gets right.
    fn listing_failing_in(
        failing: PathBuf,
    ) -> impl Fn(&Path) -> io::Result<std::vec::IntoIter<io::Result<std::fs::DirEntry>>> {
        move |dir: &Path| {
            let mut entries: Vec<_> = std::fs::read_dir(dir)?.collect();
            if dir == failing {
                let at = entries.len().min(1);
                entries.insert(at, Err(io::Error::from_raw_os_error(libc::EIO)));
            }
            Ok(entries.into_iter())
        }
    }

    /// An entry of `projects/` that cannot be read is reported with the listing's name and error,
    /// and the trees found around it are kept and purged: skipped, it would leave the trees after
    /// it neither found nor reported, and `sbx app rm --purge` would say "purged" over a home it
    /// has not seen.
    #[test]
    fn a_purge_names_the_projects_listing_it_could_not_read_whole() {
        let data = TmpDir::new();
        let d = data.path();
        for tree in [
            "apps/demo",
            "projects/p1/apps/demo",
            "projects/p2/apps/demo",
            "projects/p3/apps/other",
        ] {
            std::fs::create_dir_all(d.join(tree)).unwrap();
        }
        let projects = d.join("projects");
        let eio = io::Error::from_raw_os_error(libc::EIO).to_string();
        let found = |trees: &[PathBuf]| {
            let mut found: Vec<String> = trees
                .iter()
                .map(|t| t.strip_prefix(d).unwrap().display().to_string())
                .collect();
            found.sort();
            found
        };
        let all = [
            "apps/demo",
            "projects/p1/apps/demo",
            "projects/p2/apps/demo",
        ];
        let (trees, unlisted) =
            app_trees_found_read_by(d, "demo", listing_failing_in(d.join("nowhere")));
        assert_eq!(
            (found(&trees), unlisted.len()),
            (all.map(String::from).to_vec(), 0)
        );
        for cut in [false, true] {
            let (trees, unlisted) = if cut {
                app_trees_found_read_by(d, "demo", listing_cut_in(projects.clone(), usize::MAX))
            } else {
                app_trees_found_read_by(d, "demo", listing_failing_in(projects.clone()))
            };
            assert_eq!(found(&trees), all, "the trees found are kept (cut: {cut})");
            let said: Vec<String> = unlisted.iter().map(ToString::to_string).collect();
            assert!(
                said.len() == 1
                    && said[0].contains(&projects.display().to_string())
                    && said[0].contains(&eio),
                "the listing is named with its error (cut: {cut}): {said:?}"
            );
        }
        // A listing that cannot be started is named the same way, the global home still found.
        let unopened =
            |dir: &Path| -> io::Result<std::vec::IntoIter<io::Result<std::fs::DirEntry>>> {
                if dir == projects {
                    return Err(io::Error::from_raw_os_error(libc::EIO));
                }
                Ok(std::fs::read_dir(dir)?.collect::<Vec<_>>().into_iter())
            };
        let (trees, unlisted) = app_trees_found_read_by(d, "demo", unopened);
        assert_eq!(found(&trees), ["apps/demo"]);
        assert!(
            unlisted.len() == 1
                && unlisted[0]
                    .to_string()
                    .contains(&projects.display().to_string()),
            "{unlisted:?}"
        );
        // The purge removes what it found and reports the listing it could not read whole, which
        // is what keeps it from saying the app's state is gone.
        let report = purge_app_homes_read_by(
            d,
            "demo",
            &|_| {},
            &whole_locks(),
            listing_cut_in(projects.clone(), usize::MAX),
        );
        let removed: Vec<PathBuf> = report.removed.iter().map(|h| h.path.clone()).collect();
        assert_eq!(found(&removed), all);
        assert_eq!(report.unlisted.len(), 1, "{:?}", report.unlisted);
        assert!(d.join("projects/p3/apps/other").is_dir());
    }

    /// A purge removes a project's tree of the app only under that project's store lock once the
    /// locks could not all be taken. With a listing of `projects/` cut short for the locks and
    /// whole for the purge, as an error that clears between the two leaves it, the global home is
    /// purged and each project's tree is left and said; with the listing cut at the same point for
    /// both, as an error that stays leaves it, the trees before the cut are purged under their
    /// locks and the error is said once; with the listing whole, every tree found is purged, one
    /// made after the locks were taken among them, and a project with no tree of the app, a file
    /// or a link under `projects/` is no place that could not be read, while a tree that is a link
    /// has its project's lock taken.
    #[test]
    fn a_purge_removes_a_projects_tree_only_under_its_lock_once_the_locks_are_short() {
        let data = TmpDir::new();
        let d = data.path();
        let layout = crate::store::Layout::under(d);
        let projects = d.join("projects");
        let make = || {
            for tree in [
                "apps/demo",
                "projects/p1/apps/demo",
                "projects/p2/apps/demo",
            ] {
                std::fs::create_dir_all(d.join(tree)).unwrap();
            }
        };
        let rel = |paths: Vec<&PathBuf>| {
            let mut rel: Vec<String> = paths
                .into_iter()
                .map(|p| p.strip_prefix(d).unwrap().display().to_string())
                .collect();
            rel.sort();
            rel
        };
        let whole = |dir: &Path| std::fs::read_dir(dir);

        make();
        let locks = lock_app_projects_read_by(
            &layout,
            "demo",
            &|_| {},
            listing_cut_in(projects.clone(), 0),
        )
        .unwrap();
        assert!(locks.locked.is_empty() && locks.unlisted.len() == 1);
        let report = purge_app_homes_read_by(d, "demo", &|_| {}, &locks, whole);
        drop(locks);
        assert_eq!(
            rel(report.removed.iter().map(|h| &h.path).collect()),
            ["apps/demo"]
        );
        assert_eq!(
            rel(report.failed.iter().map(|(p, _)| p).collect()),
            ["projects/p1/apps/demo", "projects/p2/apps/demo"]
        );
        assert!(report.unlisted.is_empty(), "{:?}", report.unlisted);
        let shown = crate::diag::visible_path(&projects);
        assert!(
            report.failed.iter().all(|(_, e)| {
                let e = e.to_string();
                e.contains("store lock was not taken") && e.contains(&shown)
            }),
            "{:?}",
            report.failed
        );
        assert!(
            d.join("projects/p1/apps/demo").is_dir() && d.join("projects/p2/apps/demo").is_dir()
        );

        make();
        let locks = lock_app_projects_read_by(
            &layout,
            "demo",
            &|_| {},
            listing_cut_in(projects.clone(), 1),
        )
        .unwrap();
        let first = locks
            .locked
            .iter()
            .next()
            .cloned()
            .expect("the project before the cut");
        let report = purge_app_homes_read_by(
            d,
            "demo",
            &|_| {},
            &locks,
            listing_cut_in(projects.clone(), 1),
        );
        drop(locks);
        let before = format!("projects/{first}/apps/demo");
        assert_eq!(
            rel(report.removed.iter().map(|h| &h.path).collect()),
            ["apps/demo", before.as_str()]
        );
        assert!(report.failed.is_empty(), "{:?}", report.failed);
        assert_eq!(report.unlisted.len(), 1, "said once: {:?}", report.unlisted);

        make();
        let away = TmpDir::new();
        std::fs::create_dir_all(d.join("projects/p4")).unwrap();
        std::fs::write(d.join("projects/stray"), "").unwrap();
        std::os::unix::fs::symlink("loop", d.join("projects/loop")).unwrap();
        std::fs::create_dir_all(d.join("projects/p6/apps")).unwrap();
        std::os::unix::fs::symlink(away.path(), d.join("projects/p6/apps/demo")).unwrap();
        let locks = lock_app_projects_read_by(&layout, "demo", &|_| {}, whole).unwrap();
        assert!(locks.unlisted.is_empty(), "{:?}", locks.unlisted);
        let ids: Vec<&str> = locks.locked.iter().map(String::as_str).collect();
        assert_eq!(ids, ["p1", "p2", "p6"]);
        let locks = locks.whole().expect("every place was read");
        std::fs::create_dir_all(d.join("projects/p3/apps/demo")).unwrap();
        let report = purge_app_homes_read_by(d, "demo", &|_| {}, &locks, whole);
        assert_eq!(
            rel(report.removed.iter().map(|h| &h.path).collect()),
            [
                "apps/demo",
                "projects/p1/apps/demo",
                "projects/p2/apps/demo",
                "projects/p3/apps/demo",
                "projects/p6/apps/demo"
            ]
        );
        assert!(report.failed.is_empty() && report.unlisted.is_empty());
    }

    /// What the locks could not read is named: `projects/` that cannot be listed, and a project's
    /// tree of the app that cannot be looked at. A verb that needs every lock is refused on the
    /// first, and given the locks when there is none. A purge then says that tree once.
    #[test]
    fn the_locks_of_an_app_name_what_they_could_not_read() {
        use std::os::unix::fs::PermissionsExt as _;
        let data = TmpDir::new();
        let d = data.path();
        let layout = crate::store::Layout::under(d);
        let projects = d.join("projects");
        std::fs::create_dir_all(projects.join("p1/apps/demo")).unwrap();
        let unopened =
            |dir: &Path| -> io::Result<std::vec::IntoIter<io::Result<std::fs::DirEntry>>> {
                if dir == projects {
                    return Err(io::Error::from_raw_os_error(libc::EIO));
                }
                Ok(std::fs::read_dir(dir)?.collect::<Vec<_>>().into_iter())
            };
        let locks = lock_app_projects_read_by(&layout, "demo", &|_| {}, unopened).unwrap();
        assert!(locks.locked.is_empty());
        let said: Vec<String> = locks.unlisted.iter().map(ToString::to_string).collect();
        assert!(
            said.len() == 1 && said[0].contains(&projects.display().to_string()),
            "{said:?}"
        );
        let refused = locks.whole();
        assert!(refused.is_err_and(|e| e.to_string().contains(&projects.display().to_string())));

        std::fs::create_dir_all(d.join("apps/demo")).unwrap();
        let apps = projects.join("p1/apps");
        let set = |m| std::fs::set_permissions(&apps, std::fs::Permissions::from_mode(m));
        set(0o000).unwrap();
        if std::fs::symlink_metadata(apps.join("demo")).is_ok() {
            set(0o700).unwrap();
            skip_incapable!("running as root, which reads a directory its mode refuses");
            return;
        }
        let locks = lock_app_projects(&layout, "demo", &|_| {});
        let report = locks
            .as_ref()
            .map(|locks| purge_app_homes(d, "demo", &|_| {}, locks))
            .map_err(|_| ());
        set(0o700).unwrap();
        let locks = locks.unwrap();
        let report = report.unwrap();
        let tree = apps.join("demo").display().to_string();
        let left: Vec<String> = report.unlisted.iter().map(ToString::to_string).collect();
        assert!(
            report.removed.len() == 1
                && report.failed.is_empty()
                && left.len() == 1
                && left[0].contains(&tree),
            "said once, by the purge: {left:?} {:?}",
            report.failed
        );
        let said: Vec<String> = locks.unlisted.iter().map(ToString::to_string).collect();
        assert!(
            locks.locked.is_empty()
                && said.len() == 1
                && said[0].contains(&apps.join("demo").display().to_string()),
            "{said:?}"
        );

        let locks = lock_app_projects(&layout, "demo", &|_| {}).unwrap();
        assert_eq!(locks.locked.len(), 1);
        assert!(locks.whole().is_ok_and(|locks| locks.locked.len() == 1));
    }

    /// The locks of an app's projects are taken in id order, so that two purges never each hold
    /// one the other waits for.
    #[test]
    fn the_locks_of_an_apps_projects_are_taken_in_id_order() {
        use crate::sandbox::projectstore::{STORE_LOCK, flock_at};
        let data = TmpDir::new();
        let layout = crate::store::Layout::under(data.path());
        let ids = [
            "dddd", "aaaa", "cccc", "bbbb", "ffff", "eeee", "hhhh", "gggg",
        ];
        let mut launches = std::collections::BTreeMap::new();
        for id in ids {
            let tree = data.path().join("projects").join(id);
            std::fs::create_dir_all(tree.join("apps/demo")).unwrap();
            let lock = tree.join(STORE_LOCK);
            let held = flock_at(&lock, false, None).unwrap();
            launches.insert(lock, held);
        }
        let (said, waited) = std::sync::mpsc::channel();
        let purge = std::thread::spawn(move || {
            let waiting = |lock: &Path| said.send(lock.to_path_buf()).unwrap();
            lock_app_projects(&layout, "demo", &waiting).map(|locks| locks.locked.len())
        });
        let mut order = Vec::new();
        while !launches.is_empty() {
            let lock = waited
                .recv_timeout(Duration::from_secs(10))
                .expect("the purge waits for the next lock");
            let id = lock.parent().unwrap().file_name().unwrap();
            order.push(id.to_string_lossy().into_owned());
            launches.remove(&lock).expect("a lock this test holds");
        }
        assert_eq!(purge.join().unwrap().unwrap(), ids.len());
        let mut sorted = order.clone();
        sorted.sort();
        assert_eq!(order, sorted);
    }

    /// An entry of a listing whose type cannot be read is named by each reader of the app's homes
    /// and trees, and one gone since it was listed is passed over: what it hides may be a home, a
    /// project's tree, or one whose lock a launch holds.
    #[test]
    fn an_entry_whose_type_cannot_be_read_is_named_by_each_reader() {
        use super::listing_doubles::listing_untyped_at;
        let data = TmpDir::new();
        let d = data.path();
        let layout = crate::store::Layout::under(d);
        let make = || {
            for tree in [
                "apps/demo/home",
                "projects/p1/apps/demo/home",
                "projects/p2/apps/demo/home",
            ] {
                std::fs::create_dir_all(d.join(tree)).unwrap();
            }
            for file in ["apps/stray", "projects/stray", "projects/p2/apps/stray"] {
                std::fs::write(d.join(file), "").unwrap();
            }
        };
        make();
        let named = |e: &io::Error, at: &Path| {
            let place = format!("cannot read {}", crate::diag::visible_path(at));
            e.to_string().contains(&place)
        };
        let denied = io::ErrorKind::PermissionDenied;
        let gone = io::ErrorKind::NotFound;
        let p1 = d.join("projects/p1");

        for at in [d.join("apps/demo"), p1.clone(), p1.join("apps/demo")] {
            let read = installed_app_homes_read_by(d, listing_untyped_at(at.clone(), denied));
            assert!(
                read.as_ref().is_err_and(|e| named(e, &at)),
                "{at:?}: {:?}",
                read.err()
            );
            let read = installed_app_homes_read_by(d, listing_untyped_at(at.clone(), gone));
            assert!(read.is_ok(), "{at:?}: {:?}", read.err());
        }

        let locks = lock_app_projects_read_by(
            &layout,
            "demo",
            &|_| {},
            listing_untyped_at(p1.clone(), denied),
        )
        .unwrap();
        let ids: Vec<&str> = locks.locked.iter().map(String::as_str).collect();
        assert_eq!(ids, ["p2"]);
        assert!(
            locks.unlisted.len() == 1 && named(&locks.unlisted[0], &p1),
            "{:?}",
            locks.unlisted
        );
        drop(locks);
        let locks = lock_app_projects_read_by(
            &layout,
            "demo",
            &|_| {},
            listing_untyped_at(p1.clone(), gone),
        )
        .unwrap();
        let ids: Vec<&str> = locks.locked.iter().map(String::as_str).collect();
        assert!(
            ids == ["p2"] && locks.unlisted.is_empty(),
            "{ids:?} {:?}",
            locks.unlisted
        );
        drop(locks);

        let rel = |report: &AppPurgeReport| {
            let mut rel: Vec<String> = report
                .removed
                .iter()
                .map(|h| h.path.strip_prefix(d).unwrap().display().to_string())
                .collect();
            rel.sort();
            rel
        };
        let report = purge_app_homes_read_by(
            d,
            "demo",
            &|_| {},
            &whole_locks(),
            listing_untyped_at(p1.clone(), denied),
        );
        assert_eq!(rel(&report), ["apps/demo", "projects/p2/apps/demo"]);
        assert!(
            report.failed.is_empty()
                && report.unlisted.len() == 1
                && named(&report.unlisted[0], &p1),
            "{:?} {:?}",
            report.failed,
            report.unlisted
        );
        assert!(p1.join("apps/demo/home").is_dir());
        make();
        let report = purge_app_homes_read_by(
            d,
            "demo",
            &|_| {},
            &whole_locks(),
            listing_untyped_at(p1.clone(), gone),
        );
        assert_eq!(rel(&report), ["apps/demo", "projects/p2/apps/demo"]);
        assert!(report.failed.is_empty() && report.unlisted.is_empty());
    }

    /// An entry the listing of a directory of homes could not read fails the listing by that
    /// directory's name, in each of the three it walks, rather than leaving the homes behind it out
    /// of it. No filesystem a test can set up yields such an entry, so the error stands between two
    /// real ones in the listing of one directory at a time.
    #[test]
    fn installed_app_homes_is_an_error_over_an_entry_it_cannot_read() {
        let data = TmpDir::new();
        let d = data.path();
        for home in [
            "apps/demo-app/home",
            "apps/demo-tool/home",
            "projects/p1/apps/other-app/home",
            "projects/p1/apps/scratch/home",
            "projects/p2/apps/demo-app/home",
        ] {
            mk_home(&d.join(home));
        }
        let read = installed_app_homes_read_by(d, listing_failing_in(d.join("nowhere")))
            .expect("every entry was read");
        assert_eq!(
            read.iter().map(|a| a.name.as_str()).collect::<Vec<_>>(),
            ["demo-app", "demo-tool", "other-app", "scratch"]
        );
        let mut wrong = Vec::new();
        for dir in [
            d.join("apps"),
            d.join("projects"),
            d.join("projects/p1/apps"),
        ] {
            match installed_app_homes_read_by(d, listing_failing_in(dir.clone())) {
                Err(e)
                    if e.to_string().contains(&dir.display().to_string())
                        && e.to_string()
                            .contains(&io::Error::from_raw_os_error(libc::EIO).to_string()) => {}
                other => wrong.push(format!(
                    "{}: {:?}",
                    dir.display(),
                    other.map(|apps| apps.len())
                )),
            }
        }
        assert!(wrong.is_empty(), "{wrong:#?}");
    }

    #[test]
    fn installed_app_homes_is_empty_without_a_data_tree() {
        let data = TmpDir::new();
        assert!(
            installed_app_homes(data.path())
                .expect("read the fixture's homes")
                .is_empty()
        );
    }
    /// The key of a distribution tree whose digest repeats `digest`: that of the image it was taken
    /// from, or of one built by `[distro] run` when `digest` says so with a `derived:` ahead.
    fn distro_key(digest: &str) -> String {
        let (derived, digest) = match digest.strip_prefix("derived:") {
            Some(digest) => ("derived:", digest),
            None => ("", digest),
        };
        format!("{derived}sha256:{}", digest.repeat(64 / digest.len()))
    }

    /// The tree [`distro_key`] names, with a marker for each holder.
    fn distro_tree(data: &Path, digest: &str, holders: &[&str]) -> PathBuf {
        let dir = data
            .join("distro")
            .join(distro_key(digest).replace(':', "-"));
        std::fs::create_dir_all(dir.join("rootfs/bin")).unwrap();
        std::fs::write(dir.join("rootfs/bin/sh"), b"#!/bin/sh\n").unwrap();
        for holder in holders {
            std::fs::create_dir_all(dir.join("roots")).unwrap();
            std::fs::write(dir.join("roots").join(holder), b"").unwrap();
        }
        dir
    }

    fn distro_lock_at(path: &Path, locator: &str, digest: &str) {
        crate::store::write_lock(path, locator, &distro_key(digest)).unwrap();
    }

    #[test]
    fn a_distribution_tree_a_lock_names_is_never_freed() {
        let data = TmpDir::new();
        let kept = distro_tree(data.path(), "a", &[]);
        let by_project = distro_tree(data.path(), "b", &[]);
        let orphan = distro_tree(data.path(), "c", &[]);
        distro_lock_at(&data.path().join("distro.lock"), "oci:x.io/a/b:1", "a");
        distro_lock_at(
            &data.path().join("projects/deadbeef/distro.lock"),
            "oci:x.io/a/b:2",
            "b",
        );

        // One built by `[distro] run` is named by its lock as one taken as it is.
        let built = distro_tree(data.path(), "derived:d", &[]);
        let unbuilt = distro_tree(data.path(), "derived:e", &[]);
        distro_lock_at(
            &data.path().join("projects/beefdead/distro.lock"),
            "oci:x.io/a/b:3",
            "derived:d",
        );

        let freed = sweep_distro_trees(data.path(), &BTreeSet::new(), true);
        let mut names: Vec<_> = freed.iter().map(|(name, _)| name.clone()).collect();
        names.sort();
        let named = |tree: &Path| tree.file_name().unwrap().to_str().unwrap().to_string();
        assert_eq!(names, [named(&unbuilt), named(&orphan)]);
        assert!(kept.is_dir() && by_project.is_dir(), "a locked tree stays");
        assert!(built.is_dir(), "so does a built one");
        assert!(!orphan.exists() && !unbuilt.exists(), "the others go");
    }

    /// A tree is not removed while a launch gives one its missing mountpoints, or part of it would
    /// be left at its name for the next launch to run on.
    #[test]
    fn a_distribution_tree_is_not_removed_under_a_launch_that_adds_to_it() {
        let data = TmpDir::new();
        let orphan = distro_tree(data.path(), "c", &[]);
        let lock = data
            .path()
            .join("distro")
            .join(distro_store::MOUNTPOINTS_LOCK);
        let adding = crate::sandbox::projectstore::flock_at(&lock, true, None).unwrap();
        let mut freed = Vec::new();
        let waited = crate::testutil::waits_for_the_lock_while(
            adding,
            || assert!(orphan.is_dir(), "the tree went under the launch"),
            || freed = sweep_distro_trees(data.path(), &BTreeSet::new(), true),
        );
        assert!(waited, "the sweep did not wait for the launch");
        assert_eq!(freed.len(), 1, "{freed:?}");
        assert!(!orphan.exists());
    }

    /// A lock that cannot be read, or that is not the shape sbx writes, says nothing about which
    /// tree it keeps, so no published tree is freed while one is there. An entry beside the
    /// projects that is not a directory holds no lock, and stops nothing.
    #[test]
    fn no_distribution_tree_is_freed_while_a_lock_cannot_be_read() {
        let data = TmpDir::new();
        let kept = distro_tree(data.path(), "a", &[]);
        let orphan = distro_tree(data.path(), "c", &[]);
        std::fs::create_dir_all(data.path().join("projects")).unwrap();
        std::fs::write(data.path().join("projects/stray"), b"").unwrap();
        let lock = data.path().join("projects/deadbeef/distro.lock");
        std::fs::create_dir_all(lock.parent().unwrap()).unwrap();

        // Two lines and something after them: not a lock sbx wrote.
        std::fs::write(
            &lock,
            format!("oci:x.io/a/b:1\nsha256:{}\nappended\n", "a".repeat(64)),
        )
        .unwrap();
        assert!(sweep_distro_trees(data.path(), &BTreeSet::new(), true).is_empty());
        assert!(kept.is_dir() && orphan.is_dir());

        // A directory where the lock would be: a read that fails for every uid.
        std::fs::remove_file(&lock).unwrap();
        std::fs::create_dir(&lock).unwrap();
        assert!(sweep_distro_trees(data.path(), &BTreeSet::new(), true).is_empty());
        assert!(kept.is_dir() && orphan.is_dir());

        // Once the lock reads, what it names stays and the rest goes.
        std::fs::remove_dir(&lock).unwrap();
        distro_lock_at(&lock, "oci:x.io/a/b:1", "a");
        let freed = sweep_distro_trees(data.path(), &BTreeSet::new(), true);
        assert_eq!(freed.len(), 1, "{freed:?}");
        assert!(kept.is_dir() && !orphan.exists());
    }

    #[test]
    fn a_tree_a_live_session_holds_survives_a_roll_that_moved_the_lock() {
        // The case a lock-only keep set gets wrong, and the one that breaks a running cage: the
        // session started on one digest, `sbx upgrade distro` moved the lock to another, and the
        // first tree is now named by nothing but the marker its launch wrote.
        let data = TmpDir::new();
        let running = distro_tree(data.path(), "a", &["proj0001"]);
        distro_lock_at(&data.path().join("distro.lock"), "oci:x.io/a/b:latest", "d");

        let live: BTreeSet<String> = ["proj0001".to_string()].into_iter().collect();
        let freed = sweep_distro_trees(data.path(), &live, true);
        assert!(freed.is_empty(), "{freed:?}");
        assert!(running.join("rootfs/bin/sh").is_file());

        // Once that session is gone the marker holds nothing, and the tree goes with it.
        let freed = sweep_distro_trees(data.path(), &BTreeSet::new(), true);
        assert_eq!(freed.len(), 1, "{freed:?}");
        assert!(!running.exists());
    }

    /// A tree whose markers cannot be read is neither freed nor reported as one a prune would free:
    /// the marker it cannot see may be a live session's, on a tree no lock names any more.
    #[test]
    fn a_tree_whose_markers_cannot_be_read_is_not_freed() {
        use std::os::unix::fs::PermissionsExt as _;
        let data = TmpDir::new();
        let running = distro_tree(data.path(), "a", &["proj0001"]);
        distro_lock_at(&data.path().join("distro.lock"), "oci:x.io/a/b:latest", "d");
        let live: BTreeSet<String> = ["proj0001".to_string()].into_iter().collect();
        let roots = running.join("roots");
        let set = |m| std::fs::set_permissions(&roots, std::fs::Permissions::from_mode(m));
        set(0o000).unwrap();
        if std::fs::read_dir(&roots).is_ok() {
            set(0o700).unwrap();
            skip_incapable!("running as root, which reads a directory its mode refuses");
            return;
        }
        let previewed = sweep_distro_trees(data.path(), &live, false);
        let freed = sweep_distro_trees(data.path(), &live, true);
        set(0o700).unwrap();
        assert!(previewed.is_empty(), "{previewed:?}");
        assert!(freed.is_empty(), "{freed:?}");
        assert!(running.join("rootfs/bin/sh").is_file());
        assert!(roots.join("proj0001").exists());
    }

    /// [`sweep_distro_roots_with`] over `roots`, with no project tree to lock and no session
    /// recorded since `live`: whether the markers hold the tree.
    fn markers_hold<I>(
        roots: &Path,
        live: &BTreeSet<String>,
        prune: bool,
        read_dir: impl Fn(&Path) -> io::Result<I>,
    ) -> io::Result<bool>
    where
        I: Iterator<Item = io::Result<std::fs::DirEntry>>,
    {
        use crate::sandbox::projectstore::Attempt;
        let gone = |_: &std::ffi::OsStr| Ok(Attempt::<()>::Gone);
        sweep_distro_roots_with(roots, live, prune, read_dir, gone, || Ok(BTreeSet::new()))
            .map(|holders| holders.held)
    }

    /// The markers of a tree are read whole, or the tree is held: a listing cut short by an error,
    /// before any marker or after all of them, and one that cannot be started, are an error that
    /// names `roots/`. No `roots/` holds nothing.
    #[test]
    fn the_markers_of_a_tree_are_read_whole_or_it_is_held() {
        let data = TmpDir::new();
        let tree = distro_tree(data.path(), "a", &["dead0001", "live0001"]);
        let roots = tree.join("roots");
        let live: BTreeSet<String> = ["live0001".to_string()].into_iter().collect();
        let eio = io::Error::from_raw_os_error(libc::EIO).to_string();
        let names = |read: &io::Result<bool>, also: &str| {
            read.as_ref().is_err_and(|e| {
                e.to_string().contains(&roots.display().to_string()) && e.to_string().contains(also)
            })
        };
        for kept in [0, 2] {
            for prune in [false, true] {
                let read = markers_hold(&roots, &live, prune, listing_cut_in(roots.clone(), kept));
                assert!(
                    names(&read, &eio),
                    "cut after {kept} (prune: {prune}): {read:?}"
                );
                std::fs::write(roots.join("dead0001"), b"").unwrap();
            }
        }
        let unopened =
            |dir: &Path| -> io::Result<std::vec::IntoIter<io::Result<std::fs::DirEntry>>> {
                if dir == roots {
                    return Err(io::Error::from_raw_os_error(libc::EIO));
                }
                Ok(std::fs::read_dir(dir)?.collect::<Vec<_>>().into_iter())
            };
        let read = markers_hold(&roots, &live, true, unopened);
        assert!(names(&read, &eio), "{read:?}");

        // Read whole, the live marker holds the tree and the dead one goes on a prune. Its project
        // has a tree and no lock file, and trying its lock makes none.
        let dead = data.path().join("projects/dead0001");
        std::fs::create_dir_all(&dead).unwrap();
        let read =
            |roots: &Path| sweep_distro_roots(data.path(), roots, &live, true).map(|h| h.held);
        assert!(read(&roots).is_ok_and(|held| held));
        assert!(!roots.join("dead0001").exists() && roots.join("live0001").exists());
        assert!(!dead.join(crate::sandbox::projectstore::STORE_LOCK).exists());
        let bare = distro_tree(data.path(), "b", &[]);
        assert!(read(&bare.join("roots")).is_ok_and(|held| !held));
    }

    /// A marker whose project has no live session still holds its tree while a launch of that
    /// project holds its store lock: the launch wrote it as it prepared, before it recorded a
    /// session, and a sweep that removed it then would leave that session's tree held by nothing
    /// once a roll moves the image lock.
    #[test]
    fn a_marker_holds_its_tree_while_a_launch_of_its_project_holds_its_store() {
        use crate::sandbox::projectstore::{STORE_LOCK, flock_at};
        let data = TmpDir::new();
        let tree = distro_tree(data.path(), "a", &["proj0001"]);
        distro_lock_at(&data.path().join("distro.lock"), "oci:x.io/a/b:latest", "d");
        let lock = data.path().join("projects/proj0001").join(STORE_LOCK);
        let launch = flock_at(&lock, false, None).unwrap();
        for prune in [false, true] {
            let freed = sweep_distro_trees(data.path(), &BTreeSet::new(), prune);
            assert!(freed.is_empty(), "prune: {prune}: {freed:?}");
            assert!(tree.join("roots/proj0001").exists(), "prune: {prune}");
        }
        // The launch gone with no session recorded, its marker holds nothing. A child another test
        // forks keeps a copy of the lock until it execs, so the sweep is asked again until then.
        drop(launch);
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        let freed = loop {
            let freed = sweep_distro_trees(data.path(), &BTreeSet::new(), true);
            if !freed.is_empty() || std::time::Instant::now() > deadline {
                break freed;
            }
            std::thread::sleep(Duration::from_millis(20));
        };
        assert_eq!(freed.len(), 1, "{freed:?}");
        assert!(!tree.exists());
    }

    /// A marker whose project has no live session is judged under that project's store lock:
    /// held elsewhere, it holds the tree and stays; taken, it holds the tree only when the registry
    /// read again names its project, and the lock is handed back for the rest of the tree's turn.
    /// A lock that cannot be tried, or a registry that cannot be read again, is an error.
    #[test]
    fn a_marker_with_no_session_is_judged_under_its_projects_store_lock() {
        use crate::sandbox::projectstore::Attempt;
        let data = TmpDir::new();
        let tree = distro_tree(data.path(), "a", &["proj0001"]);
        let roots = tree.join("roots");
        let marker = roots.join("proj0001");
        let none = BTreeSet::new();
        let named: BTreeSet<String> = ["proj0001".to_string()].into_iter().collect();
        let read = |dir: &Path| std::fs::read_dir(dir);
        let taken = |_: &std::ffi::OsStr| Ok(Attempt::Held(7u8));
        let unread = || -> io::Result<BTreeSet<String>> { panic!("read again with no lock taken") };

        let busy = |_: &std::ffi::OsStr| Ok(Attempt::<u8>::Busy);
        let held = sweep_distro_roots_with(&roots, &none, true, read, busy, unread).unwrap();
        assert!(held.held && held.locks.is_empty() && marker.exists());

        let since = sweep_distro_roots_with(&roots, &none, true, read, taken, || Ok(named.clone()))
            .unwrap();
        assert!(since.held && since.locks == [7] && marker.exists());

        let dry = sweep_distro_roots_with(&roots, &none, false, read, taken, || Ok(none.clone()))
            .unwrap();
        assert!(!dry.held && dry.locks.is_empty() && marker.exists());
        let pruned =
            sweep_distro_roots_with(&roots, &none, true, read, taken, || Ok(none.clone())).unwrap();
        assert!(!pruned.held && !marker.exists());
        std::fs::write(&marker, b"").unwrap();

        let eio = || io::Error::from_raw_os_error(libc::EIO);
        let failing = |_: &std::ffi::OsStr| Err::<Attempt<u8>, _>(eio());
        let tried =
            sweep_distro_roots_with(&roots, &none, true, read, failing, || Ok(none.clone()));
        assert!(tried.is_err());
        let again = sweep_distro_roots_with(&roots, &none, true, read, taken, || Err(eio()));
        assert!(again.is_err() && marker.exists());

        // No lock a moment ago, and one held by the time the registry is read again: a first
        // launch made its project's tree and took the lock meanwhile.
        let tries = std::cell::Cell::new(0);
        let appearing = |_: &std::ffi::OsStr| {
            tries.set(tries.get() + 1);
            Ok(if tries.get() == 1 {
                Attempt::<u8>::Gone
            } else {
                Attempt::Busy
            })
        };
        let late =
            sweep_distro_roots_with(&roots, &none, true, read, appearing, || Ok(none.clone()))
                .unwrap();
        assert!(late.held && marker.exists() && tries.get() == 2);

        // The lock tried is the one of the project the marker names.
        let asked = std::cell::RefCell::new(Vec::new());
        let asking = |holder: &std::ffi::OsStr| {
            asked.borrow_mut().push(holder.to_owned());
            Ok(Attempt::<u8>::Gone)
        };
        sweep_distro_roots_with(&roots, &none, false, read, asking, || Ok(none.clone())).unwrap();
        let proj = std::ffi::OsString::from("proj0001");
        assert_eq!(*asked.borrow(), [proj.clone(), proj]);
    }

    #[test]
    fn a_marker_left_by_a_session_that_is_gone_is_swept_even_from_a_kept_tree() {
        // Nothing removes a marker at teardown, so a tree that keeps being launched would otherwise
        // accumulate one per project that ever ran on it.
        let data = TmpDir::new();
        let kept = distro_tree(data.path(), "a", &["dead0001", "live0001"]);
        distro_lock_at(&data.path().join("distro.lock"), "oci:x.io/a/b:1", "a");
        let live: BTreeSet<String> = ["live0001".to_string()].into_iter().collect();

        // A dry run removes nothing, marker included.
        sweep_distro_trees(data.path(), &live, false);
        assert!(kept.join("roots/dead0001").exists());

        sweep_distro_trees(data.path(), &live, true);
        assert!(
            !kept.join("roots/dead0001").exists(),
            "the stale marker is gone"
        );
        assert!(kept.join("roots/live0001").exists(), "the live one is not");
        assert!(kept.is_dir(), "and the tree its lock names stays");
    }

    /// A staging is reclaimed on the pid its name carries, and only then.
    ///
    /// The names come from [`distro_store::partial_staging_name`] rather than being spelled here: a
    /// spelling of the test's own could part from what the unpack writes, and the test would pass
    /// on it while the sweep took a real staging for a published tree, which has no owner and so no
    /// liveness check, and removed a live unpack's directory under it.
    #[test]
    fn an_interrupted_unpack_is_swept_by_the_pid_its_name_carries() {
        let data = TmpDir::new();
        let dir = data.path().join("distro");
        let staging = |digest: char, pid: u32, seq: u64| {
            dir.join(distro_store::partial_staging_name(
                &format!("sha256-{}", digest.to_string().repeat(64)),
                pid,
                seq,
            ))
        };
        let mine = staging('a', std::process::id(), 0);
        let dead = staging('b', 999_999_999, 3);
        // The spelling an sbx from before the sequence number wrote, deliberately by hand: a data
        // directory outlives the version that filled it, and one of these left behind must still be
        // reclaimed rather than kept for ever.
        let legacy = dir.join(format!("sha256-{}.partial.999999999", "c".repeat(64)));
        let building = |digest: char, pid: u32| {
            let tree = format!("derived-sha256-{}", digest.to_string().repeat(64));
            dir.join(distro_store::partial_staging_name(&tree, pid, 0))
        };
        let (built, unbuilt) = (
            building('d', std::process::id()),
            building('e', 999_999_999),
        );
        for d in [&mine, &dead, &legacy, &built, &unbuilt] {
            std::fs::create_dir_all(d.join("rootfs")).unwrap();
        }

        let freed = sweep_distro_trees(data.path(), &BTreeSet::new(), true);
        let names: Vec<&str> = freed.iter().map(|(n, _)| n.as_str()).collect();
        assert!(
            mine.is_dir(),
            "an unpack whose process is still running is left alone: {names:?}"
        );
        assert!(
            !dead.exists(),
            "one whose process is gone is swept: {names:?}"
        );
        assert!(
            !legacy.exists(),
            "the pre-sequence spelling is swept on the same rule: {names:?}"
        );
        assert!(
            built.is_dir() && !unbuilt.exists(),
            "and so is one a `[distro] run` was building: {names:?}"
        );
    }

    /// A staging whose name this version cannot read is kept while it is fresh, and reclaimed once
    /// it is old.
    ///
    /// Two halves of one rule. The sweep must not fall back on the published-tree rule for anything
    /// that is a staging, because that rule removes without asking whether a process is still
    /// filling it — a name carrying the infix but no pid this version can parse is the shape a
    /// *later* sbx leaves here. But skipping it for ever is a leak with no reader: that later sbx
    /// writes its own spelling and never comes back for this one, and nothing else reaps these. Age
    /// is what decides when the name cannot.
    #[test]
    fn a_staging_this_version_cannot_read_is_kept_until_it_is_old() {
        let data = TmpDir::new();
        let dir = data.path().join("distro");
        let staging = |c: char| {
            dir.join(format!(
                "sha256-{}{}later-form",
                c.to_string().repeat(64),
                distro_store::PARTIAL_INFIX
            ))
        };
        let fresh = staging('d');
        let old = staging('e');
        for d in [&fresh, &old] {
            std::fs::create_dir_all(d.join("rootfs")).unwrap();
        }
        // Older than the ceiling by a day, set on the staging root — the entry the predicate reads.
        let stale = std::time::SystemTime::now() - (UNREADABLE_STAGING_MAX_AGE + ONE_DAY);
        std::fs::File::open(&old)
            .unwrap()
            .set_times(std::fs::FileTimes::new().set_modified(stale))
            .unwrap();

        let freed = sweep_distro_trees(data.path(), &BTreeSet::new(), true);
        assert!(
            fresh.is_dir(),
            "a staging that could be filling is never reclaimed on the published-tree rule: {freed:?}"
        );
        assert!(
            !old.exists(),
            "one untouched past the ceiling is reclaimed on its age: {freed:?}"
        );
    }

    /// Every tree this sweep removes may be one a `[distro] run` wrote from a cage, so it goes
    /// through the removal that takes no stack frame per level, whichever rule reclaims it. The
    /// depth and the small stack are those of [`a_tree_deeper_than_its_stack_is_removed`].
    #[test]
    fn a_distribution_tree_deeper_than_its_stack_is_swept() {
        crate::testutil::hold_a_descriptor_a_level();
        let data = TmpDir::new();
        let dir = data.path().join("distro");
        let published = |c: char| format!("sha256-{}", c.to_string().repeat(64));
        let interrupted = dir.join(distro_store::partial_staging_name(
            &published('b'),
            999_999_999,
            3,
        ));
        let unreadable = dir.join(format!(
            "{}{}later-form",
            published('e'),
            distro_store::PARTIAL_INFIX
        ));
        let trees = [dir.join(published('a')), interrupted, unreadable.clone()];
        for tree in &trees {
            let mut deep = tree.join("rootfs");
            for _ in 0..1_800 {
                deep.push("a");
            }
            std::fs::create_dir_all(&deep).unwrap();
        }
        let stale = std::time::SystemTime::now() - (UNREADABLE_STAGING_MAX_AGE + ONE_DAY);
        std::fs::File::open(&unreadable)
            .unwrap()
            .set_times(std::fs::FileTimes::new().set_modified(stale))
            .unwrap();

        let root = data.path().to_path_buf();
        let freed = std::thread::Builder::new()
            .stack_size(256 * 1024)
            .spawn(move || sweep_distro_trees(&root, &BTreeSet::new(), true))
            .unwrap()
            .join()
            .unwrap();
        assert_eq!(freed.len(), 3, "{freed:?}");
        assert!(trees.iter().all(|tree| !tree.exists()), "{freed:?}");
    }

    #[test]
    fn a_read_only_tree_is_removed_without_a_chmod_pass_by_the_user() {
        // The unpacker adds the owner's write bit for exactly this reason. A tree from an image that
        // shipped a read-only directory — or from an sbx that did not add the bit — still has to be
        // reclaimable, so the sweep restores what it needs rather than assuming it.
        use std::os::unix::fs::PermissionsExt;
        let data = TmpDir::new();
        let tree = distro_tree(data.path(), "a", &[]);
        let locked_down = tree.join("rootfs/opt");
        std::fs::create_dir_all(locked_down.join("inner")).unwrap();
        std::fs::write(locked_down.join("inner/file"), b"x").unwrap();
        std::fs::set_permissions(&locked_down, std::fs::Permissions::from_mode(0o500)).unwrap();

        let freed = sweep_distro_trees(data.path(), &BTreeSet::new(), true);
        assert_eq!(freed.len(), 1, "{freed:?}");
        assert!(
            !tree.exists(),
            "a read-only directory did not block the reclaim"
        );
    }

    #[test]
    fn a_tree_whose_removal_failed_is_not_reported_as_freed() {
        // The bytes this sweep returns are the freed total `sbx gc` prints, and it is the largest
        // one it prints. A removal that fails — a full storage volume, a parent nothing may unlink
        // from — leaves the tree where it was, so counting it announces space that is still taken
        // and hides the entry that keeps failing behind a line naming it as gone.
        use std::os::unix::fs::PermissionsExt;
        let data = TmpDir::new();
        let parent = data.path().join("distro");
        std::fs::create_dir_all(&parent).unwrap();
        // An entry the sweep matches by name that no removal can ever take: the open of its root
        // answers `ENOTDIR` for it whatever the caller's privileges.
        let stray = parent.join(format!("sha256-{}", "e".repeat(64)));
        std::fs::write(&stray, b"not a tree").unwrap();

        let freed = sweep_distro_trees(data.path(), &BTreeSet::new(), true);
        assert!(freed.is_empty(), "{freed:?}");
        assert!(stray.is_file(), "the entry is still on the disk");

        // And the shape an operator meets: a tree whose removal is refused part-way — here by a
        // parent that may not be unlinked from, as a full volume refuses the unlink itself.
        // The removal widens the tree and below, never its parent. Root ignores the permission
        // bits, so this half only runs where they are enforced.
        if unsafe { libc::geteuid() } == 0 {
            skip_incapable!("running as root, which unlinks from a directory with no write bit");
            return;
        }
        let tree = distro_tree(data.path(), "a", &[]);
        // There already, as a launch leaves it: the refusal met is the rename's.
        std::fs::write(parent.join(distro_store::MOUNTPOINTS_LOCK), b"").unwrap();
        std::fs::set_permissions(&parent, std::fs::Permissions::from_mode(0o500)).unwrap();

        let freed = sweep_distro_trees(data.path(), &BTreeSet::new(), true);

        std::fs::set_permissions(&parent, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert!(freed.is_empty(), "{freed:?}");
        assert!(
            tree.join("rootfs/bin/sh").is_file(),
            "the tree is still whole at its name"
        );
    }

    /// A tree leaves its name before the first of its files goes, and the lock launches take to add
    /// to a tree is free by then. A removal that stops part-way so leaves nothing a launch would
    /// take for the tree, and what it leaves has the name of a staging of this process, which the
    /// sweep reclaims once the process is gone.
    #[test]
    fn a_distribution_tree_leaves_its_name_before_it_is_removed() {
        let data = TmpDir::new();
        let tree = distro_tree(data.path(), "a", &["dead0001"]);
        let lock = tree.with_file_name(distro_store::MOUNTPOINTS_LOCK);
        let stopped = std::cell::RefCell::new(Vec::new());
        let stops = |at: &Path| {
            assert!(!tree.exists(), "the tree is still at its name");
            let mut free = false;
            crate::testutil::once_forks_let_go(|| {
                let taken = crate::sandbox::projectstore::try_flock_at(&lock, true);
                free = taken.unwrap().is_some();
                free
            });
            assert!(free, "a launch would wait for the removal");
            std::fs::remove_file(at.join("rootfs/bin/sh"))?;
            stopped.borrow_mut().push(at.to_path_buf());
            Err(io::Error::from_raw_os_error(libc::EIO))
        };
        let freed = sweep_distro_trees_with(data.path(), &BTreeSet::new(), true, &stops);
        assert!(freed.is_empty(), "{freed:?}");
        let stopped = stopped.into_inner();
        let [left] = &stopped[..] else {
            panic!("one removal is tried: {stopped:?}");
        };
        assert!(!tree.exists() && left.join("rootfs/bin").is_dir());
        let name = left.file_name().unwrap().to_str().unwrap();
        assert_eq!(partial_unpack_pid(name), Some(std::process::id()));
        assert!(name.starts_with(tree.file_name().unwrap().to_str().unwrap()));

        // A dry run takes nothing from its name.
        let tree = distro_tree(data.path(), "b", &[]);
        let none = |_: &Path| panic!("a dry run removes");
        assert_eq!(
            sweep_distro_trees_with(data.path(), &BTreeSet::new(), false, &none).len(),
            1
        );
        assert!(tree.join("rootfs/bin/sh").is_file());
    }

    #[test]
    fn the_holder_a_launch_writes_is_the_id_the_sweep_looks_up() {
        // The join that keeps a live cage's tree: a launch records `project_runtime_id(cwd)`, and
        // the sweep is handed the ids `session_housekeeping` derived with `project_id` from the
        // path each session recorded. Both hash the canonical project root, and this fails if
        // either side ever stops canonicalising.
        let project = TmpDir::new();
        let canonical = project.path().canonicalize().unwrap();
        assert_eq!(
            crate::sandbox::binds::project_runtime_id(project.path()).unwrap(),
            crate::sandbox::binds::project_id(&canonical),
            "the id a launch writes and the id the sweep looks up must be the same string"
        );
    }

    /// A first launch's roots survive a prune that runs while it is still provisioning.
    ///
    /// The out-links a provisioner registers under `gcroots/projects/<id>/` exist from its first
    /// build, and this sweep reads a project as gone when `projects/<id>` is absent. The launch
    /// therefore writes the marker that creates that directory before it provisions. Written after
    /// the seed, it would leave the roots of a first launch looking exactly like a dead project's
    /// for the whole of its provisioning, and a concurrent `sbx gc --prune` would remove them —
    /// after which the shared-store collection has nothing holding those builds. This is the
    /// sweep's half of the pair, with the arm before the marker as its witness.
    #[test]
    fn a_project_that_has_only_written_its_marker_keeps_its_roots() {
        let tmp = crate::testutil::TmpDir::new();
        let layout = crate::store::Layout::under(tmp.path());
        let gcroots = tmp.path().join("gcroots");
        let projects = tmp.path().join("projects");
        std::fs::create_dir_all(gcroots.join("projects/newproj/tool")).unwrap();
        std::fs::create_dir_all(&projects).unwrap();

        // The witness: before the marker, the sweep reads the project as gone.
        let removed = prune_shared_gcroots(
            &gcroots,
            &projects,
            &BTreeSet::new(),
            &BTreeSet::new(),
            false,
        );
        assert_eq!(
            removed,
            vec![gcroots.join("projects/newproj")],
            "without a marker the roots are stale"
        );

        crate::sandbox::projectstore::write_marker(
            &layout,
            "newproj",
            std::path::Path::new("/home/u/proj"),
        )
        .expect("the marker is written");

        let removed = prune_shared_gcroots(
            &gcroots,
            &layout.data_dir().join("projects"),
            &BTreeSet::new(),
            &BTreeSet::new(),
            true,
        );
        assert!(
            removed.is_empty() && gcroots.join("projects/newproj/tool").is_dir(),
            "the marker is what keeps a first launch's roots: {removed:?}"
        );
    }

    /// What nix-store says when it fails is relayed on one line, as `flake::metadata_failed` relays
    /// nix's: a project's store database is written by its cage, and nix quotes what it holds, so a
    /// line break there would start a line of its own that reads as sbx's.
    #[test]
    fn a_failed_nix_store_is_relayed_on_one_line() {
        use crate::testutil::{result_past_etxtbsy, write_script};
        let tmp = TmpDir::new();
        let forged = "sbx: note: forged";
        let fake = tmp.path().join("nix-store");
        write_script(
            &fake,
            &format!("printf 'error: boom\\n{forged}\\n' >&2\nexit 1"),
        );
        let store_dir = tmp.path().join("store");
        std::fs::create_dir_all(&store_dir).unwrap();
        let store = StoreAt::Host {
            nix_store: &fake,
            store_dir: &store_dir,
        };
        let said = [
            (
                "nix-store --gc --print-dead failed",
                result_past_etxtbsy("the stand-in nix-store", || print_dead(&store))
                    .expect_err("a failed listing")
                    .to_string(),
            ),
            (
                "nix-store --optimise failed",
                result_past_etxtbsy("the stand-in nix-store", || optimise(&store))
                    .map(|_| ())
                    .expect_err("a failed optimise")
                    .to_string(),
            ),
            (
                "nix-store --query --size failed",
                result_past_etxtbsy("the stand-in nix-store", || {
                    total_size(&store, &["/nix/store/x".to_string()])
                })
                .expect_err("a failed sizing")
                .to_string(),
            ),
        ];
        let failed: Vec<&(&str, String)> = said
            .iter()
            .filter(|(phrase, text)| {
                !text.contains(phrase)
                    || !text.contains("boom")
                    || text.lines().any(|line| line.starts_with(forged))
            })
            .collect();
        assert!(failed.is_empty(), "{failed:#?}");
    }

    /// What a collection or an app listing cannot read is named written out: every path sits under
    /// the data directory `$XDG_DATA_HOME` or `$SBX_DATA_DIR` spells, and a project's gc roots and
    /// mise config are its cage's to write, so a line break in one would start a line of its own
    /// that reads as sbx's.
    #[test]
    fn a_path_a_collection_cannot_read_is_named_written_out() {
        use std::os::unix::fs::PermissionsExt as _;
        let forged = "sbx: note: forged";
        let tmp = TmpDir::new();
        let data = |n: &str| {
            let d = tmp.path().join(format!("{n}\n{forged}"));
            std::fs::create_dir_all(&d).unwrap();
            d
        };
        let none = BTreeSet::new();
        let roots = data("roots");
        std::fs::create_dir_all(roots.join("projects")).unwrap();
        std::fs::write(roots.join("projects/id1"), b"").unwrap();
        let apps = data("apps");
        std::fs::write(apps.join("apps"), b"").unwrap();
        let locks = data("locks");
        std::fs::write(
            locks.join(crate::sandbox::distro::store::DISTRO_LOCK),
            [0xff],
        )
        .unwrap();
        let listed = data("listed");
        std::fs::write(listed.join("projects"), b"").unwrap();
        let trees = data("trees");
        std::fs::create_dir_all(trees.join("projects/p1")).unwrap();
        std::fs::write(trees.join("projects/p1/apps"), b"").unwrap();
        let err = |r: io::Result<()>| r.err().map(|e| e.to_string()).unwrap_or_default();
        let mut said = vec![
            err(project_keep_roots(&roots, "id1", &none, &none).map(|_| ())),
            app_trees_found(&apps, "demo")
                .1
                .first()
                .map(|e| e.to_string())
                .unwrap_or_default(),
            err(installed_app_homes(&apps).map(|_| ())),
            err(installed_app_homes(&trees).map(|_| ())),
            app_trees_found(&trees, "demo")
                .1
                .first()
                .map(|e| e.to_string())
                .unwrap_or_default(),
            err(tool_specs_of(&roots.join("mise.toml"), &[0xff]).map(|_| ())),
            err(locked_distro_digests(&locks).map(|_| ())),
            err(locked_distro_digests(&listed).map(|_| ())),
        ];
        // An entry a listed directory does not let be read: refused for every uid but root's.
        //
        // SAFETY: `geteuid` always succeeds and dereferences no pointer.
        if unsafe { libc::geteuid() } == 0 {
            skip_incapable!("running as root, which reads a directory its mode refuses");
        } else {
            let shut = data("shut");
            let tree = shut.join("projects/id2");
            std::fs::create_dir_all(&tree).unwrap();
            std::os::unix::fs::symlink("/nix/store/x", tree.join("root")).unwrap();
            std::fs::set_permissions(&tree, std::fs::Permissions::from_mode(0o444)).unwrap();
            said.push(err(
                project_keep_roots(&shut, "id2", &none, &none).map(|_| ())
            ));
            std::fs::set_permissions(&tree, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let failed: Vec<&String> = said
            .iter()
            .filter(|text| text.is_empty() || text.lines().any(|line| line.starts_with(forged)))
            .collect();
        assert!(failed.is_empty(), "{failed:#?}");
    }

    /// A version is kept through the alias a file asks for, so an earlier step that takes the alias
    /// leaves the version to the stale sweep, in the preview as in the run that applies it.
    #[test]
    fn a_version_kept_by_an_alias_the_same_prune_drops_goes_with_it() {
        let swept_by = |apply: bool| {
            let tmp = TmpDir::new();
            let tool = tmp.path().join(".local/share/mise/installs/demo");
            std::fs::create_dir_all(tool.join("1.0.0")).unwrap();
            std::os::unix::fs::symlink("1.0.0", tool.join("latest")).unwrap();
            let mut wanted = ToolSpecs::default();
            wanted.ask("demo", Some(vec!["latest".to_string()]));
            let stale = |swept: &Swept| {
                let pool = Path::new(".local/share/mise/installs");
                let gone = prune_stale_versions(tmp.path(), pool, &wanted, apply, swept).gone;
                gone.into_iter().map(|v| v.version).collect::<Vec<_>>()
            };
            let mut swept = Swept::default();
            let kept = stale(&swept);
            let alias = ".local/share/mise/installs/demo/latest".to_string();
            let dropped = drop_home_entries(tmp.path(), &[alias], apply, &mut swept);
            (kept.len(), dropped.gone.len(), stale(&swept))
        };
        for apply in [false, true] {
            let version = vec!["1.0.0".to_string()];
            assert_eq!(swept_by(apply), (0, 1, version), "applying: {apply}");
        }
    }
}

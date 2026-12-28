//! The nixpkgs channel pin: which source a launch resolves against, which lock file records it,
//! and whether a pinned revision is one nixpkgs history actually contains.
//!
//! A source is a constant; the revision it resolves to is *state*, seeded on first use and
//! advanced only by an explicit upgrade — that seeded-not-baked rule is what keeps tool versions
//! fixed across sbx binary updates, and it is spelled out on the types that implement it. One lock
//! file per scope (global, engine, project, app) so rolling one never rolls another.
//!
//! This module never resolves a binary: every entry point that needs nix takes `nix: &Path` from
//! its caller, so the channel state machine can be read — and tested — without the engine
//! resolution beside it.

use super::layout::{Layout, ensure};
use std::collections::BTreeSet;
use std::io;
use std::path::{Path, PathBuf};

/// The default nixpkgs source sbx tracks — a rolling-release branch, like a
/// rolling-distro base. The *source* is a constant; the concrete *revision* it
/// resolves to is recorded as state (see [`resolve_ref`]) so it stays fixed across
/// sbx binary updates and only advances on an explicit upgrade.
const DEFAULT_SOURCE: &str = "nixos-unstable";

/// The flake-reference prefix every nixpkgs source expands under. A source is the
/// branch/channel or revision that follows it; constraining selection to this prefix
/// is a security floor (an untrusted-influenced value cannot point at a fork).
const NIXPKGS_FLAKE_PREFIX: &str = "github:NixOS/nixpkgs/";

/// The file (under the data directory, or a project's runtime tree) recording a
/// resolved nixpkgs source + revision — the "installed snapshot". Seeded on first
/// use, then reused; refreshing it (an explicit upgrade) is what rolls tool versions
/// forward, never an sbx binary update.
pub(super) const NIXPKGS_LOCK: &str = "nixpkgs.lock";

/// The file (under the data directory) recording the mise engine's resolved source +
/// revision — a dedicated lock so an explicit `sbx upgrade mise` advances the engine
/// independently of the base channel (`nixpkgs.lock`). The engine tracks the global
/// channel source, but pinning it here on its own means rolling the base never bumps the
/// engine, and rolling the engine never bumps the base.
const MISE_ENGINE_LOCK: &str = "mise-engine.lock";

/// The file name of the lock recording what a project's one-shot override resolved, beside the
/// project's own pin and never in its place.
const NIXPKGS_OVERRIDE_LOCK: &str = "nixpkgs-override.lock";

/// Where a `nixpkgs` source was chosen — carried so the same wording reaches the
/// user from `sbx config`, `sbx upgrade`, and `sbx doctor`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Origin {
    /// The default rolling channel (no override anywhere).
    Default,
    /// A global-config `nixpkgs` override.
    Global,
    /// A trusted project's `nixpkgs` pin.
    ProjectPin,
    /// A one-shot override, for this launch alone.
    Override,
}

impl Origin {
    /// A short label for display.
    pub(crate) fn label(self) -> &'static str {
        match self {
            Origin::Default => "default",
            Origin::Global => "global",
            Origin::ProjectPin => "project pin",
            Origin::Override => "override",
        }
    }
}

/// Which lock file a target pins its source in — the axis [`Origin`] does not answer.
///
/// `Origin` says where the *source* was chosen; this says who resolves it at launch. The two are
/// independent: an app's target carries the global source (`nixpkgs` under an app is a refused key)
/// in a lock of its own. A roll replaces a revision in exactly one lock, so this is also what says
/// whose store paths that roll moved — the global lock is what a cage naming no app resolves, and
/// is otherwise only the seed a first app or engine lock is written from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Scope {
    /// The shared data-dir lock.
    Global,
    /// A trusted project's pin, in its per-project lock — inherited by every app launched there.
    Project,
    /// One app's own lock, resolved by that app and by no other.
    App,
    /// The mise engine's dedicated lock, so rolling the engine never bumps the base.
    Engine,
    /// A project's one-shot override, in a lock no roll reaches: a roll follows the configuration.
    Override,
}

/// The single channel a launch resolves against: a concrete `source` and the lock
/// file that pins it, plus where the source came from (for display). One launch uses
/// exactly one of these for the **whole** sandbox — base userland and tools alike.
///
/// This is the one place the "which source, which lock" decision is represented, so
/// the launch (resolve), `sbx upgrade` (refresh), and `sbx config` (display) all act
/// on the same lock and can never drift. A per-project lock is reachable **only**
/// through [`LockTarget::project`], which the caller builds only for a current
/// trusted pin — so a dropped or now-untrusted pin can never resurface a stale
/// per-project lock.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LockTarget {
    source: String,
    lock_path: PathBuf,
    origin: Origin,
    /// Another lock to take this one's first revision from, when this lock does not exist yet and
    /// that one already records **this** source. Set on the targets that were carved out of the
    /// global channel after the fact (the mise engine, an app): every install that predates the
    /// carve-out has `nixpkgs.lock` and nothing else, so resolving fresh would hit the network and
    /// re-pin them to the day's revision — advancing an engine, or an app, on a mere binary update.
    /// That is what the seeded-not-baked model forbids, and it would also make the first launch
    /// need a network the base does not.
    ///
    /// So the seed is not a cache: it is what makes the carve-out invisible until something is
    /// rolled on purpose. `None` for the targets that were always their own source of truth,
    /// unless [`LockTarget::seeded_from_global`] points one at a data directory it must follow.
    seed_from: Option<PathBuf>,
    /// Which lock `lock_path` is, named rather than inferred from the path, so a caller asking
    /// whose revision a roll replaced reads the answer off the target it rolled.
    scope: Scope,
}

impl LockTarget {
    /// The global channel target: a global-config override or the default rolling
    /// channel, pinned in the shared data-dir lock.
    pub(crate) fn global(layout: &Layout, override_source: Option<&str>) -> Self {
        let (source, origin) = global_source(override_source);
        Self {
            source,
            lock_path: global_lock_path(layout),
            origin,
            seed_from: None,
            scope: Scope::Global,
        }
    }

    /// The mise engine target: it tracks the **global** channel source (a global override
    /// applies; a project pin never does — the engine runs in its own relocated-store view,
    /// free of the one-channel rule that binds the base to its pin), but pins it in a
    /// dedicated lock so `sbx upgrade mise` advances the engine independently of the base
    /// channel that `sbx upgrade nix` rolls.
    pub(crate) fn engine(
        layout: &Layout,
        engine_source: Option<&str>,
        global_override: Option<&str>,
    ) -> Self {
        // `[mise] engine` wins; with none, the engine tracks the global source exactly as it did
        // before the field existed. The lock has always been its own, so only the *source* is
        // being separated here — the revisions already rolled forward independently.
        let (source, origin) = match engine_source {
            Some(s) => (s.to_string(), Origin::Global),
            None => global_source(global_override),
        };
        Self {
            source,
            lock_path: engine_lock_path(layout),
            origin,
            seed_from: Some(global_lock_path(layout)),
            scope: Scope::Engine,
        }
    }

    /// A trusted project's pin, in its per-project lock — so the project's tools (and
    /// base) are reproducible independent of the rolling global channel.
    pub(crate) fn project(layout: &Layout, project_id: &str, source: &str) -> io::Result<Self> {
        Ok(Self {
            source: source.to_string(),
            lock_path: project_lock_path(layout, project_id)?,
            origin: Origin::ProjectPin,
            seed_from: None,
            scope: Scope::Project,
        })
    }

    /// A one-shot override of the channel, for a source nothing in the configuration names. It has a
    /// lock of its own in the project's tree: written to the project's, it would replace the
    /// revision the pin records, and the next launch without the override would resolve that pin
    /// again. It is recorded at all because [`live_base_revisions`] keeps what a lock names, and a
    /// cage runs on this one.
    ///
    /// A source the configuration does name is resolved in the lock that already follows it, which
    /// [`crate::sandbox::effective_lock_target`] decides.
    pub(crate) fn one_shot(layout: &Layout, project_id: &str, source: &str) -> io::Result<Self> {
        Ok(Self {
            source: source.to_string(),
            lock_path: project_lock_path(layout, project_id)?.with_file_name(NIXPKGS_OVERRIDE_LOCK),
            origin: Origin::Override,
            seed_from: None,
            scope: Scope::Override,
        })
    }

    /// This target, chosen by a one-shot override that names the source it already follows.
    pub(crate) fn chosen_by_override(mut self) -> Self {
        self.origin = Origin::Override;
        self
    }

    /// One app's own target: the **global** channel source, pinned in a lock beside that app's
    /// state, so `sbx upgrade nix --app <name>` advances one app and a global roll leaves it where
    /// it is. Same shape as [`Self::engine`] — the source is not the app's to choose (writing
    /// `nixpkgs` under an app is a refused key), only the resolution is frozen per app.
    ///
    /// Reachable **only** when no trusted project pin applies: an app launch inherits the
    /// baseline's packages, so under a pin those tools must build from the pinned revision or the
    /// pin's whole promise is void. [`crate::sandbox::effective_lock_target`] is where that
    /// precedence lives.
    ///
    /// Errors when the name is not a single safe path component — defence at the sink, since this
    /// joins onto sbx's data directory. Every name that reaches here has already passed
    /// [`crate::config::is_valid_app_name`].
    pub(crate) fn app(
        layout: &Layout,
        name: &str,
        override_source: Option<&str>,
    ) -> io::Result<Self> {
        let (source, origin) = global_source(override_source);
        Ok(Self {
            source,
            lock_path: app_lock_path(layout, name)?,
            origin,
            seed_from: Some(global_lock_path(layout)),
            scope: Scope::App,
        })
    }

    /// This target, taking its first revision from the global lock of `layout` when that lock
    /// records the same source. For a lock kept outside the data directory whose channel it has to
    /// follow: resolving it reads that directory's lock and never writes it.
    pub(crate) fn seeded_from_global(mut self, layout: &Layout) -> Self {
        self.seed_from = Some(global_lock_path(layout));
        self
    }

    /// The configured source (a branch/channel or a 40-hex revision).
    pub(crate) fn source(&self) -> &str {
        &self.source
    }

    /// Where this source was chosen.
    pub(crate) fn origin(&self) -> Origin {
        self.origin
    }

    /// Which lock pins this source, and therefore who resolves the revision it records.
    pub(crate) fn scope(&self) -> Scope {
        self.scope
    }

    /// The revision currently locked for **this** source — `None` when no lock exists
    /// or it records a different source (which a launch would re-resolve). So a stale
    /// lock never displays as current. Pure file read: no nix, no network.
    pub(crate) fn locked_revision(&self) -> Option<String> {
        shown_lock(&self.lock_path).and_then(|(s, r)| (s == self.source).then_some(r))
    }

    /// The revision recorded here before a roll, **whatever source recorded it**.
    ///
    /// Deliberately not [`Self::locked_revision`], which is scoped to the current source so that a
    /// stale lock never *displays* as current. This answers a different question: "was there a
    /// build here that this roll supersedes?" — and a lock recording another source answers yes.
    /// Switching a pin repoints the store exactly as rolling one forward does, so a caller asking
    /// what a roll invalidated must see both. Pure file read: no nix, no network.
    pub(crate) fn previously_locked(&self) -> Option<String> {
        shown_lock(&self.lock_path).map(|(_, rev)| rev)
    }

    /// Resolve to a pinned `github:NixOS/nixpkgs/<rev>`, reusing the lock when its
    /// source matches and resolving (and recording) otherwise.
    pub(crate) fn resolve(&self, nix: &Path, layout: &Layout) -> io::Result<String> {
        resolve_ref(
            nix,
            layout,
            &self.source,
            &self.lock_path,
            self.seed_from.as_deref(),
        )
    }

    /// Force a fresh resolution of this source and rewrite the lock — the explicit
    /// roll-forward `sbx upgrade` performs. Reports the previous revision (for this
    /// source) so the caller can show what changed.
    pub(crate) fn refresh(&self, nix: &Path, layout: &Layout) -> io::Result<Upgrade> {
        refresh_ref(nix, layout, &self.source, &self.lock_path)
    }

    /// Resolve this source exactly as [`Self::refresh`] does and report what it would lock, without
    /// writing the lock — what `sbx upgrade --dry-run` shows.
    pub(crate) fn peek(&self, nix: &Path, layout: &Layout) -> io::Result<Upgrade> {
        peek_ref(nix, layout, &self.source, &self.lock_path)
    }
}

/// The (source, origin) the global channel resolves to: a global-config override, else
/// the default rolling channel. Shared by the global channel and the mise engine — they
/// track the same source but pin it in separate locks.
fn global_source(override_source: Option<&str>) -> (String, Origin) {
    match override_source {
        Some(s) => (s.to_string(), Origin::Global),
        None => (DEFAULT_SOURCE.to_string(), Origin::Default),
    }
}

/// The shared data-dir lock pinning the global channel's revision.
fn global_lock_path(layout: &Layout) -> PathBuf {
    layout.data_dir().join(NIXPKGS_LOCK)
}

/// The dedicated data-dir lock pinning the mise engine's revision, independent of the
/// global channel lock so the two roll forward separately.
fn engine_lock_path(layout: &Layout) -> PathBuf {
    layout.data_dir().join(MISE_ENGINE_LOCK)
}

/// One app's own lock, beside that app's state under `<data>/apps/<name>/`. That directory is what
/// `sbx app rm --purge` removes, so an app's pin goes when the app does rather than outliving it as
/// an orphan nothing names.
///
/// Keyed by the app name alone, `home_scope` included. A `home_scope = "project"` app keeps a
/// separate home per project, but it is still one app and one app has one pin — which is what the
/// rest of the surface says too: a purge of that name takes the per-project trees along with the
/// global one, and a roll names an app rather than an app in a project. The price is worth
/// stating plainly: rolling such an app from one project moves it in every project that runs it,
/// and each rebuilds at the new revision. What buys it back is that they share that revision, so
/// the second project's launch is a store hit instead of a second base userland.
///
/// Re-keying this per project is therefore a change of unit, not a bug fix, and it may not be made
/// alone: [`live_base_revisions`] walks `<data>/projects/*` and `<data>/apps/*` one level deep, and
/// a lock it does not find is a revision the collector frees while an app is still running on it.
/// The guard that fails first is `every_lock_target_writes_where_the_keep_set_reads`, which derives
/// each path from the constructor that writes it.
///
/// Refuses a name that is not a single path component: this is the sink, and a name that traversed
/// would write a lock outside sbx's data directory.
fn app_lock_path(layout: &Layout, name: &str) -> io::Result<PathBuf> {
    if !crate::config::is_valid_app_name(name) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("`{name}` is not a usable app name, so it cannot key a channel lock"),
        ));
    }
    Ok(layout.data_dir().join("apps").join(name).join(NIXPKGS_LOCK))
}

/// A project's own lock, under its runtime tree, pinning a trusted pin's revision.
///
/// Refuses an id that is not a single path component, as [`app_lock_path`] refuses a name: the id
/// sbx derives is a hash, and this is the sink, where one that traversed would write a lock outside
/// sbx's data directory.
fn project_lock_path(layout: &Layout, project_id: &str) -> io::Result<PathBuf> {
    let mut parts = Path::new(project_id).components();
    let single = matches!(
        (parts.next(), parts.next()),
        (Some(std::path::Component::Normal(c)), None) if c == project_id
    );
    if !single {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("`{project_id}` is not a usable project id, so it cannot key a channel lock"),
        ));
    }
    Ok(layout
        .data_dir()
        .join("projects")
        .join(project_id)
        .join(NIXPKGS_LOCK))
}

/// The global channel's recorded `(source, revision)`, read straight from the shared
/// lock — what `sbx doctor` shows as the host-level channel state, independent of any
/// project. `None` when nothing has been resolved yet. Pure file read.
pub(crate) fn read_global_lock(layout: &Layout) -> Option<(String, String)> {
    shown_lock(&global_lock_path(layout))
}

/// The base-channel revisions a shared-store gc must keep: the global channel's, the pin of
/// every project whose lock is still on disk, what a one-shot override last resolved in each, and
/// the pin of every app that has one. The GUI font
/// set is keyed by the same channel revision as the base userland, so this set covers both
/// `gcroots/base/<rev>/` and `gcroots/gui/<rev>/` — any revision outside it is stale. Reads the
/// locks straight from disk, so a dead project reaped before the gc no longer contributes its pin
/// (and on a dry run, where dead projects still exist, their pins keep their revisions, making the
/// dry run a lower bound on what `--prune` frees). Pure file reads, no nix.
///
/// An app lock has to be read here for the same reason a project's is: an app that has been rolled
/// on its own sits on a revision no other lock records, and collecting it would leave that app's
/// home holding store paths that are gone — the failure a per-app lock exists to make *less*
/// frequent, recreated by the mechanism itself.
///
/// An error when a directory, an entry or a lock cannot be read, or a lock does not name a
/// revision ([`kept_revision`]): a set missing a revision some lock pins is one the collector would
/// free from under a running app, so the caller collects nothing rather than act on part of it.
pub(crate) fn live_base_revisions(layout: &Layout) -> io::Result<BTreeSet<String>> {
    let mut revs = BTreeSet::new();
    revs.extend(kept_revision(&global_lock_path(layout))?);
    for dir in ["projects", "apps"] {
        let dir = layout.data_dir().join(dir);
        let entries = match std::fs::read_dir(&dir) {
            Ok(entries) => entries,
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => return Err(lock_error(&dir, e)),
        };
        for entry in entries {
            let entry = entry.map_err(|e| lock_error(&dir, e))?;
            for lock in [NIXPKGS_LOCK, NIXPKGS_OVERRIDE_LOCK] {
                revs.extend(kept_revision(&entry.path().join(lock))?);
            }
        }
    }
    Ok(revs)
}

/// The mise engine revisions a shared-store gc must keep: the engine lock's, or — when the engine
/// lock has not been written yet (an install still running its engine seeded from the global
/// channel) — the global channel's. This mirrors [`resolve_engine_ref`]'s seed-from-global
/// fallback, so the engine a launch is actually running is never collected. Pure file reads.
///
/// Only an engine lock that does not exist falls back to the global one. One that cannot be read,
/// or does not name a revision, is an error ([`kept_revision`]): the engine a launch runs is the
/// one that lock pins, which the global channel's revision does not say.
pub(crate) fn live_mise_revisions(layout: &Layout) -> io::Result<BTreeSet<String>> {
    let rev = match kept_revision(&engine_lock_path(layout))? {
        Some(rev) => Some(rev),
        None => kept_revision(&global_lock_path(layout))?,
    };
    Ok(rev.into_iter().collect())
}

/// The revision a lock pins, for a set the collector keeps: `None` when there is no lock, an error
/// when one cannot be read or does not name a revision. [`read_lock`] reads a lock it cannot make
/// sense of as absent, so that a launch resolves again; a keep-set cannot, since it cannot tell
/// which revision that lock was keeping.
fn kept_revision(lock_path: &Path) -> io::Result<Option<String>> {
    if let Some((_, rev)) = read_lock(lock_path)? {
        return Ok(Some(rev));
    }
    match std::fs::symlink_metadata(lock_path) {
        // No lock, or an entry beside the trees that is not a directory and so holds none.
        Err(e)
            if matches!(
                e.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
            ) =>
        {
            Ok(None)
        }
        Err(e) => Err(lock_error(lock_path, e)),
        Ok(_) => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "{} does not name a revision, so which one it keeps is unknown",
                crate::diag::visible_path(lock_path)
            ),
        )),
    }
}

/// A lock, or the directory holding locks, that could not be read, named.
fn lock_error(path: &Path, e: io::Error) -> io::Error {
    io::Error::new(
        e.kind(),
        format!("cannot read {}: {e}", crate::diag::visible_path(path)),
    )
}

/// [`read_lock`] for a display: what a lock records, or `None` when it records nothing usable or
/// cannot be read. A report says what it can see; the launch that reads the same lock is what
/// fails on one it cannot read.
fn shown_lock(lock_path: &Path) -> Option<(String, String)> {
    read_lock(lock_path).ok().flatten()
}

/// Resolve the mise engine reference. The engine's lock is seeded from the global channel lock on
/// first use ([`LockTarget::seed_from`]), which is what makes two properties hold across this
/// feature's introduction:
///
/// - **A binary update never moves the engine.** Every install that predates the engine
///   lock has `nixpkgs.lock` but no `mise-engine.lock`; a plain resolve would hit the
///   network and re-pin `nixos-unstable` to its *current* revision, bumping the in-cage
///   mise on a mere binary update — exactly what the seeded-not-baked model forbids.
/// - **The first launch still works offline.** That fresh resolution would otherwise fail
///   with no network, where the base (resolved from its own lock) does not.
///
/// The launcher resolves the base before the engine, so even a fresh install has `nixpkgs.lock`
/// written by then and base == engine from the start; they diverge only on an explicit
/// `sbx upgrade mise`. Only when neither lock has the source (a pinned-only user who has never
/// resolved the global channel) does it resolve fresh, which then needs nix.
pub(crate) fn resolve_engine_ref(
    nix: &Path,
    layout: &Layout,
    engine_source: Option<&str>,
    global_override: Option<&str>,
) -> io::Result<String> {
    LockTarget::engine(layout, engine_source, global_override).resolve(nix, layout)
}

/// Whether a source is itself a fixed 40-hex revision (a frozen pin that an upgrade
/// can never roll), as opposed to a branch/channel that tracks new revisions.
pub(crate) fn is_pinned_revision(source: &str) -> bool {
    valid_revision(source).is_some() || whole_reference(source).is_some()
}

/// The revision a source carries when the source is a **whole flake reference** rather than a
/// nixpkgs channel or bare revision — `github:<owner>/<repo>/<rev>`, optionally `#<attr>`.
///
/// Only the `[mise] engine` field produces these, and only in its revision-pinned spellings, so
/// there is nothing to resolve: the reference is already the pin. Returning the revision lets the
/// rest of this module go on keying its locks and gcroots by one, without teaching any of them a
/// second shape. `None` for a channel or a bare revision, which take the nixpkgs path.
fn whole_reference(source: &str) -> Option<&str> {
    let reference = source.split_once('#').map_or(source, |(r, _)| r);
    let rev = reference.strip_prefix("github:")?.rsplit('/').next()?;
    valid_revision(rev).is_some().then_some(rev)
}

/// The revision a source has to be witnessed on, if any.
///
/// Both spellings of a pinned revision are written by hand into a config, and
/// [`witness_revision`]'s own contract names that as where the question is worth asking. A
/// `github:NixOS/nixpkgs/<rev>` reference attests nothing a bare revision does not: GitHub keeps
/// pull-request heads in the *upstream* repository's reference space, so a commit pushed to a fork
/// and never merged is served whole under the upstream name. The two spellings resolve to the same
/// revision, so which one was typed decided whether the warning could fire at all.
///
/// A whole reference to any other repository yields `None`: the witness asks whether nixpkgs'
/// `master` history contains the revision, and that question means nothing for another owner. A
/// branch or channel name yields `None` for the reason the witness states, that nix resolved it
/// against the repository itself and a branch head is in its own history by construction.
fn revision_to_witness(source: &str) -> Option<String> {
    match whole_reference(source) {
        Some(rev) => source
            .starts_with(NIXPKGS_FLAKE_PREFIX)
            .then(|| rev.to_string()),
        None => valid_revision(source),
    }
}

/// The flake reference a `(source, revision)` pair names.
///
/// A whole reference is handed back as written: it already carries its owner, its repository, its
/// revision and — where it differs from the default — its attribute, none of which a
/// `github:NixOS/nixpkgs/<rev>` rebuild could recover. Everything else is a nixpkgs source, whose
/// reference is that prefix and the revision the lock resolved.
fn flake_ref(source: &str, revision: &str) -> String {
    match whole_reference(source) {
        Some(_) => source.to_string(),
        None => format!("{NIXPKGS_FLAKE_PREFIX}{revision}"),
    }
}

/// The outcome of forcing a channel to re-resolve: the source asked for, the
/// revision it now points at, and the revision it pointed at before (for the same
/// source), so a caller can report first-pin / unchanged / rolled-forward.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Upgrade {
    /// The source that was refreshed.
    pub(crate) source: String,
    /// The revision previously locked for this source, if any. `None` on a first
    /// resolution or after a source switch (the prior lock pinned a different source).
    pub(crate) previous: Option<String>,
    /// The freshly resolved revision now recorded.
    pub(crate) revision: String,
}

/// The revision component of a pinned `github:NixOS/nixpkgs/<rev>` reference — its
/// last path segment. Used to key per-revision on-disk state (a channel's base
/// userland), so two launches on the same revision share it and a rolled channel
/// gets its own.
pub(crate) fn revision_of(flake_ref: &str) -> &str {
    // The attribute, where one is written, is not part of the revision: `#default` and `#mise` on
    // one revision are two builds of the same source, and a key carrying it would spell a path
    // segment out of a value the config chose.
    let reference = flake_ref.split_once('#').map_or(flake_ref, |(r, _)| r);
    reference.rsplit('/').next().unwrap_or(reference)
}

/// Resolve `source` (a branch/channel or a 40-hex revision under `NixOS/nixpkgs`) to
/// a pinned `github:NixOS/nixpkgs/<rev>`, using `lock_path` as a source-aware cache:
/// the locked revision is reused **only** when the lock records the same source, so
/// changing the source re-resolves while an unchanged one stays fixed (an sbx binary
/// update never moves it; an explicit upgrade rewrites the lock). Pinning a concrete
/// revision is also the security floor — names resolve against one fixed,
/// signed-cache-built catalogue.
///
/// `seed_from` is the lock this one takes its **first** revision from ([`LockTarget::seed_from`]):
/// consulted only when this lock does not already pin this source, and only when the seed pins the
/// same source. Seeding writes the revision here, so the seed is read once and everything after
/// reads this lock alone — a later roll of either lock moves only its own target.
///
/// A first revision, seeded or resolved, is recorded through [`pin_first`], which keeps a pin
/// another writer made since this lock was read.
fn resolve_ref(
    nix: &Path,
    layout: &Layout,
    source: &str,
    lock_path: &Path,
    seed_from: Option<&Path>,
) -> io::Result<String> {
    ensure(layout)?;
    if let Some((locked_source, locked_rev)) = read_lock(lock_path)?
        && locked_source == source
    {
        return Ok(flake_ref(source, &locked_rev));
    }
    if let Some(seed) = seed_from
        && let Some((seed_source, seed_rev)) = read_lock(seed)?
        && seed_source == source
    {
        return pin_first(layout, lock_path, source, &seed_rev);
    }
    let rev = resolve_source_rev(nix, layout, source, false)?;
    pin_first(layout, lock_path, source, &rev)
}

/// Record `rev` as the first pin of `source` in the lock at `lock_path`, unless the lock pins
/// `source` by now; the reference the lock then pins.
///
/// A launch that found no pin for its source takes one from the seed or from the network. An
/// `sbx upgrade` that rolled this lock in between has written the revision it resolved, and writing
/// here put the older one back without a word, so the roll it had announced was undone. The
/// comparison and the write are made under the lock's writer guard ([`hold_lock_for_write`]),
/// which [`refresh_ref`] takes for its own write, so a roll cannot land between the two. The
/// resolution stays outside the guard: it reaches the network, and every writer of this lock would
/// wait on it.
fn pin_first(layout: &Layout, lock_path: &Path, source: &str, rev: &str) -> io::Result<String> {
    let _writing = hold_lock_for_write(layout, lock_path, &waiting_for_writer("the channel lock"))?;
    if let Some((locked_source, locked_rev)) = read_lock(lock_path)?
        && locked_source == source
    {
        return Ok(flake_ref(source, &locked_rev));
    }
    write_lock(lock_path, source, rev)?;
    Ok(flake_ref(source, rev))
}

/// Force a fresh resolution of `source`, ignoring any matching lock, and rewrite
/// `lock_path` — the explicit roll-forward. Records the previous revision (only when
/// the lock already pinned this same source) so the caller can report the change. A branch is
/// asked of the network, and a resolution nix could only answer from its cache fails, leaving
/// the lock as it is ([`resolve_channel_rev`]). A
/// 40-hex source resolves to itself without a channel lookup, so refreshing a fixed pin rewrites
/// the lock with the revision it already carried. Not a no-op end to end: the pinned form is still
/// witnessed against the repository, which is a nix-driven HTTPS request that degrades silently
/// when it cannot run.
///
/// The write is made under the lock's writer guard, so it waits for a launch recording a first pin
/// ([`pin_first`]) rather than landing between that launch's reading and its writing.
fn refresh_ref(nix: &Path, layout: &Layout, source: &str, lock_path: &Path) -> io::Result<Upgrade> {
    let upgrade = peek_ref(nix, layout, source, lock_path)?;
    let _writing = hold_lock_for_write(layout, lock_path, &waiting_for_writer("the channel lock"))?;
    write_lock(lock_path, source, &upgrade.revision)?;
    Ok(upgrade)
}

/// The resolution half of [`refresh_ref`]: a fresh resolution of `source`, and the revision the lock
/// records for it now, with the lock left as it is.
fn peek_ref(nix: &Path, layout: &Layout, source: &str, lock_path: &Path) -> io::Result<Upgrade> {
    ensure(layout)?;
    let previous = read_lock(lock_path)?.and_then(|(s, r)| (s == source).then_some(r));
    let revision = resolve_source_rev(nix, layout, source, true)?;
    Ok(Upgrade {
        source: source.to_string(),
        previous,
        revision,
    })
}

/// Resolve a source to its revision: a 40-hex source already *is* the revision, so it needs no
/// channel resolution — though it is still witnessed against the repository below, which does spawn
/// nix; a branch/channel is resolved via `nix flake metadata`.
///
/// `fresh` is passed to the witness the pinned form goes through, so it asks with the same currency
/// as the caller: an upgrade re-asks, a launch may reuse a cached answer. Checking a fresh claim
/// against a stale answer, or the reverse, is what would produce a warning a re-run cannot clear.
fn resolve_source_rev(
    nix: &Path,
    layout: &Layout,
    source: &str,
    fresh: bool,
) -> io::Result<String> {
    // Witnessed before the pin is handed back, and on whichever spelling carries one: a pinned
    // revision is opaque, and the name it was written under does not say it belongs to nixpkgs.
    // The branch form needs no witness, and asking one of a release branch's head would report an
    // ordinary configuration.
    if let Some(rev) = revision_to_witness(source) {
        witness_revision(nix, layout, &rev, fresh);
    }
    // A whole reference is its own pin: there is no channel behind it to ask, and asking GitHub
    // what a revision resolves to would only echo it back.
    if let Some(rev) = whole_reference(source) {
        return Ok(rev.to_string());
    }
    if let Some(rev) = valid_revision(source) {
        return Ok(rev);
    }
    resolve_channel_rev(
        nix,
        layout,
        &format!("{NIXPKGS_FLAKE_PREFIX}{source}"),
        fresh,
    )
}

/// Read a source-aware lock as `(source, revision)`. The format is two lines —
/// `<source>\n<rev>` — but a legacy single-line lock holding only a 40-hex revision
/// is read as the default channel's pin, so an existing lock keeps working. `None`
/// when the file is absent or malformed, so resolution re-runs rather than trusting a
/// corrupt revision; an error when it is there and cannot be read ([`read_lock_lines`]).
fn read_lock(lock_path: &Path) -> io::Result<Option<(String, String)>> {
    Ok(match read_lock_lines(lock_path)? {
        None => None,
        Some((source, Some(rev))) => valid_revision(&rev).map(|rev| (source, rev)),
        // a legacy single-line lock is a bare revision on the default channel
        Some((only, None)) => valid_revision(&only).map(|rev| (DEFAULT_SOURCE.to_string(), rev)),
    })
}

/// The lines a lock file carries, trimmed and **unvalidated**: the first is the source, the second
/// is what that source resolved to, and a file with only one line yields `None` for the second.
///
/// Split out from [`read_lock`] because the format is shared and the validation is not. Every lock
/// sbx writes has this shape, but what a second line means differs — a 40-hex nixpkgs revision here,
/// a `sha256:` image digest for a distribution root filesystem — so the shape is defined once and
/// each caller holds its own second line to its own grammar. Reading a digest through
/// [`read_lock`] would reject every valid one.
///
/// `None` when there is no lock, and for one that is not this shape: an empty first line, or
/// anything after the second, which [`write_lock`] never writes. An error when the lock is there
/// and cannot be read, named: read as absent, it would be resolved again and overwritten, or left
/// out of what the collector keeps.
pub(crate) fn read_lock_lines(lock_path: &Path) -> io::Result<Option<(String, Option<String>)>> {
    let bytes = match std::fs::read(lock_path) {
        Ok(bytes) => bytes,
        // Nothing at the path, or a file where a directory on the way to it would be.
        Err(e)
            if matches!(
                e.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
            ) =>
        {
            return Ok(None);
        }
        Err(e) => return Err(lock_error(lock_path, e)),
    };
    let Ok(contents) = String::from_utf8(bytes) else {
        return Ok(None);
    };
    let mut lines = contents.lines();
    let Some(first) = lines.next().map(|l| l.trim().to_string()) else {
        return Ok(None);
    };
    let second = lines.next().map(|l| l.trim().to_string());
    let rest = lines.any(|l| !l.trim().is_empty());
    Ok((!first.is_empty() && !rest).then_some((first, second)))
}

/// Write a source-aware lock as `<source>\n<rev>`, creating the parent directory
/// owner-only first (a per-project lock lives under a project's runtime tree).
///
/// The write is atomic: a temp beside the target is written then renamed over it
/// (`rename` is atomic on a POSIX filesystem). So a concurrent reader — another
/// launch resolving, or a second `sbx upgrade` — sees either the old lock or the
/// new one, never a half-written file. Two upgrades racing settle on a
/// last-writer-wins of two valid revisions, which the next upgrade reconciles.
///
/// Through [`crate::sandbox::atomicfile::write_atomic`] rather than a temp-and-rename written out
/// here, which is what this was: that one names its temp with a sequence number as
/// well as the pid (two writers in one process cannot collide on it), opens it
/// `create_new` and `O_NOFOLLOW` (nothing is truncated and no symlink at the name
/// is followed), and syncs the bytes and the directory entry before returning. A
/// lock is exactly the file those three matter for — it is what a later launch
/// resolves against without asking the network, so a machine that loses power just
/// after the rename must not come back holding a present, right-sized file of
/// zeros.
pub(crate) fn write_lock(lock_path: &Path, source: &str, rev: &str) -> io::Result<()> {
    crate::sandbox::atomicfile::write_atomic(lock_path, format!("{source}\n{rev}\n").as_bytes())
}

/// The guard a writer of the lock file at `lock_path` holds while it reads what the lock says and
/// writes what follows from it, so another writer's write cannot land between the two.
///
/// The `flock` is taken on a file beside the lock, `<lock>.write-lock`, never on the lock itself:
/// [`write_lock`] replaces the lock by a rename, a new inode each time, so a lock held on the old
/// one would guard nothing. It is the project store lock's form ([`crate::sandbox::flock_at`]):
/// created owner-only, closed on exec, and when it is busy `waiting` is told the file before the
/// wait, since a cage that sees sbx's data directory read-only can hold it as well and keep this
/// writer waiting. Dropping the guard releases it.
///
/// A lock in a project's tree, `<data>/projects/<id>/`, is written under that tree's store lock as
/// well, taken shared before the guard ([`crate::sandbox::hold_store_of_lock`]). A removal of the
/// tree holds it exclusive, so it waits for a writer under way rather than take the guard's file
/// from under it, which left the next writer to make one anew and be granted it beside the first;
/// and a writer that comes later waits for the removal, then writes into the tree it sets up again.
pub(crate) fn hold_lock_for_write(
    layout: &Layout,
    lock_path: &Path,
    waiting: &dyn Fn(&Path),
) -> io::Result<LockWriter> {
    let tree = crate::sandbox::hold_store_of_lock(layout, lock_path)?;
    let guard = crate::sandbox::flock_at(&writer_guard_path(lock_path), true, Some(waiting))?;
    Ok(LockWriter { guard, tree })
}

/// The writer guard of the lock file at `lock_path`: `<lock>.write-lock` beside it
/// ([`hold_lock_for_write`]).
fn writer_guard_path(lock_path: &Path) -> PathBuf {
    let mut name = lock_path.file_name().unwrap_or_default().to_os_string();
    name.push(".write-lock");
    lock_path.with_file_name(name)
}

/// The writer guard of the channel lock an app's own tree `app_tree` holds: what a removal of the
/// tree takes, so that a writer of the lock already holding it finishes first.
pub(crate) fn app_channel_guard(app_tree: &Path) -> PathBuf {
    writer_guard_path(&app_tree.join(NIXPKGS_LOCK))
}

/// What a writer of the lock `lock` names (`the image lock`, `the tools lock`) says when its guard is
/// busy: another sbx writing that lock, or a cage that sees sbx's data directory and holds the guard.
pub(crate) fn waiting_for_writer(lock: &'static str) -> impl Fn(&Path) {
    move |guard: &Path| crate::diag::note(&writer_wait_note(guard, lock))
}

/// [`waiting_for_writer`]'s note: the guard sits beside a lock under the data directory, whose path
/// `$XDG_DATA_HOME` or `$SBX_DATA_DIR` spells, so a line break in it is written out.
fn writer_wait_note(guard: &Path, lock: &str) -> String {
    format!(
        "waiting for `{}`, which another sbx holds while it writes {lock}",
        crate::diag::visible_path(guard)
    )
}

/// Take out of `disk`, a lock as a roll reads it again under its writer guard, each entry of
/// `stale` that still holds what the roll's snapshot read; the keys of `stale` whose entry stays.
///
/// A roll reads its lock, resolves for as long as the network takes, then prunes what is no longer
/// declared. An entry another writer changed in between was written by a process whose reading of
/// the config is newer than the roll's, so its pin outranks the roll's "no longer declared": only
/// an entry still exactly as the snapshot found it is removed. The roll announced every stale key
/// as pruned from its snapshot, so the keys that stay are handed back for it to take the
/// announcement back; one another writer removed meanwhile is gone, as announced.
pub(crate) fn prune_unchanged<K: Ord, V: PartialEq>(
    disk: &mut std::collections::BTreeMap<K, V>,
    stale: impl IntoIterator<Item = (K, V)>,
) -> Vec<K> {
    let mut kept = Vec::new();
    for (key, read) in stale {
        match disk.get(&key) {
            Some(now) if *now == read => {
                disk.remove(&key);
            }
            Some(_) => kept.push(key),
            None => {}
        }
    }
    kept
}

/// What [`hold_lock_for_write`] hands back: the lock's writers take turns while it lives, and a
/// removal of the project tree the lock is in waits for it.
pub(crate) struct LockWriter {
    // Each held only for its `Drop`: closing the fd is what releases its `flock`. Never read.
    #[allow(dead_code)]
    guard: std::fs::File,
    #[allow(dead_code)]
    tree: Option<crate::sandbox::ProjectStoreLock>,
}

/// Resolve a channel reference to its current locked revision via
/// `nix flake metadata`, so provisioning can pin that exact revision. nix copies the channel's
/// source into the store it is given, the user-owned one, where the build of the base finds it.
fn resolve_channel_rev(
    nix: &Path,
    layout: &Layout,
    channel: &str,
    fresh: bool,
) -> io::Result<String> {
    let mut cmd = super::flake_ref_command(nix, layout);
    cmd.env("NO_COLOR", "1")
        .args(["--extra-experimental-features", "nix-command flakes"])
        .args(["flake", "metadata"]);
    // nix keeps the branch's revision for an hour and answers from that without asking, so an
    // upgrade asks it to look again. Where the network then fails it, nix still exits 0 on the
    // revision it had, and only its warning says so: an upgrade reads that as the failure it is,
    // where a launch takes the revision it had.
    if fresh {
        cmd.arg("--refresh");
    }
    cmd.arg(channel);
    let subject = format!("`nix flake metadata {channel}`");
    // Bounded for the reason the other `flake metadata` call is, and by the same window: it reaches
    // the network, and `output()` waits for as long as the far end keeps the connection open
    // without sending. Wide, because nix fetches the source to hash it (see
    // `crate::sandbox::flake::FLAKE_METADATA_DEADLINE`), not because a resolution should be slow.
    let out = crate::sandbox::resolver::output_within(
        &mut cmd,
        crate::sandbox::flake::FLAKE_METADATA_DEADLINE,
        &subject,
    )?;
    if !out.status.success() {
        return Err(crate::sandbox::flake::metadata_failed(channel, &out.stderr));
    }
    if fresh && let Some(warnings) = super::cached_answer(&out.stderr) {
        return Err(super::unchecked(&subject, &warnings));
    }
    revision_from_metadata(&String::from_utf8_lossy(&out.stdout)).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("no revision in `nix flake metadata {channel}` output"),
        )
    })
}

/// Extract the revision from `nix flake metadata` text output: the first 40-hex
/// token on its `Revision:` line. Scanning by token (not a prefix strip) tolerates
/// the bold ANSI codes nix wraps the label in. Pure, so it is testable without
/// invoking nix.
pub(super) fn revision_from_metadata(stdout: &str) -> Option<String> {
    stdout
        .lines()
        .filter(|l| l.contains("Revision:"))
        .flat_map(str::split_whitespace)
        .find_map(valid_revision)
}

/// Whether `s` is a git revision: exactly 40 lowercase hex characters, as git prints one. The
/// `[mise] engine` grammar of the config and nixhub's commit check read it too, so a revision the
/// field admits is one this module reads as a pin.
pub(crate) fn is_revision(s: &str) -> bool {
    s.len() == 40
        && s.bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

/// A git revision ([`is_revision`]), or nothing: a malformed lock or metadata line can never
/// become a flake reference.
fn valid_revision(s: &str) -> Option<String> {
    is_revision(s).then(|| s.to_string())
}

/// The branch a pinned revision must be reachable from for `github:NixOS/nixpkgs/<rev>` to mean
/// what its name says.
///
/// `master` rather than a channel, because every channel branch is cut from it: a revision
/// reachable from a channel is reachable from here too. The converse is what the choice costs. A
/// fix backported to a release branch *after* that branch was cut belongs to no `master` history,
/// and reads exactly like a revision that never belonged to nixpkgs at all. That is the reason the
/// witness warns and never refuses.
const NIXPKGS_WITNESS_BRANCH: &str = "master";

/// What could be established about a revision's place in nixpkgs history.
#[derive(Debug, PartialEq, Eq)]
enum Reachability {
    /// The branch's history contains the revision, so the pin is what its name says.
    InHistory,
    /// The repository answered, and its history does not contain the revision.
    Absent,
    /// Nothing to build on: offline, rate-limited, or a body that did not parse. Not evidence
    /// either way, so it is kept silent rather than turned into an accusation.
    Unknown,
}

/// The comparison the witness asks GitHub. `rev` is 40-hex by the time it reaches here, so it
/// carries nothing that could escape either the URL or the nix string literal the fetch
/// interpolates it into.
fn reachability_url(rev: &str) -> String {
    format!("https://api.github.com/repos/NixOS/nixpkgs/compare/{NIXPKGS_WITNESS_BRANCH}...{rev}")
}

/// How many commits the compared revision carries that the branch does not. Zero is the whole
/// question: it means the branch's history already contains the revision.
fn ahead_by(answer: &serde_json::Value) -> Option<u64> {
    answer.get("ahead_by")?.as_u64()
}

/// Ask the party that hosts nixpkgs whether `rev` is part of its history.
///
/// Fetching `github:NixOS/nixpkgs/<rev>` proves less than it reads. GitHub keeps pull-request heads
/// in the *upstream* repository's ref namespace, so a revision pushed to a fork and never merged is
/// served in full under the upstream name, and the reference alone says nothing about where the
/// revision came from. Whoever named it is the only thing standing behind it, which is fine for a
/// branch nix resolved itself and is not fine for an opaque 40-hex string.
///
/// The witness adds no trust root of its own: GitHub already serves the artefact, so asking GitHub
/// about reachability introduces nothing new to manage. What it closes is the *index*, not GitHub.
fn reachability(nix: &Path, layout: &Layout, rev: &str, fresh: bool) -> Reachability {
    let Some(rev) = valid_revision(rev) else {
        return Reachability::Unknown;
    };
    let compare = |fresh| {
        crate::sandbox::nixhub::fetch_url_json(nix, layout, &reachability_url(&rev), fresh)
            .ok()
            .map(|answer| ahead_by(&answer))
    };
    // Asked uncached whatever `fresh` says, because the two requests have to share the same
    // currency for the control to mean anything. Nothing above is a comparison that failed at the
    // endpoint just now — nix's `tarball-ttl` cache can only ever serve a body that succeeded — so
    // a control answered from a body fetched up to an hour ago would report the endpoint as
    // answering while the live request that matters did not, turning a rate limit into `Absent`.
    // nix serves that cached body to an uncached request too when the network fails it, exiting 0
    // on it, so an uncached fetch counts it as the failure it is ([`crate::store::cached_answer`]).
    let control = || {
        crate::sandbox::nixhub::fetch_url_json(
            nix,
            layout,
            &reachability_url(NIXPKGS_WITNESS_BRANCH),
            true,
        )
        .is_ok()
    };
    reachability_from(fresh, compare, control)
}

/// What [`reachability`] concludes, given its two requests: `compare` asks about the revision,
/// cached or not as its argument says, and `control` asks about a comparison whose answer is
/// already known. Taken as arguments so that which requests are made, in what order and how often,
/// is held without the network.
fn reachability_from(
    fresh: bool,
    mut compare: impl FnMut(bool) -> Option<Option<u64>>,
    control: impl FnOnce() -> bool,
) -> Reachability {
    let mut compared = compare(fresh);
    // Short-circuiting: the control question is asked only when the first one came back with
    // nothing, which is the only case where its answer changes anything.
    let endpoint_answers = compared.is_some() || control();
    // The one reading that accuses is a comparison that failed while the endpoint answered: it is
    // taken for the `404` of a revision the repository does not have. One failed request is not
    // that by itself, and nothing here sees why it failed, so the comparison is asked once more,
    // uncached and after the control, before it counts. A revision the repository does not have
    // fails both times, while a request that failed for a reason of its own seldom fails again
    // just after the endpoint answered. The cost is one request, on this path only.
    if compared.is_none() && endpoint_answers {
        compared = compare(true);
    }
    verdict(compared, endpoint_answers)
}

/// Read a verdict from what the comparison said, and — when it said nothing at all — from whether
/// the endpoint answers a question whose answer is already known.
///
/// Pure, and that is the point. A failed fetch has two reasons that do not mean the same thing: a
/// revision the repository does not have is answered `404`, the strongest signal there is, while a
/// rate limit or an unplugged cable is no answer at all. Telling them apart by a control request
/// rather than by matching text in an error message keeps the rule off a message that is part of no
/// contract; keeping the rule itself out of the request keeps it off a budget of sixty questions an
/// hour, shared with everything else on the host that asks GitHub anything.
fn verdict(compared: Option<Option<u64>>, endpoint_answers: bool) -> Reachability {
    match compared {
        // Zero commits the branch does not already have is the whole question.
        Some(Some(0)) => Reachability::InHistory,
        Some(Some(_)) => Reachability::Absent,
        // A body that carries no comparison to read: an error object, or a shape that moved.
        Some(None) => Reachability::Unknown,
        None if endpoint_answers => Reachability::Absent,
        None => Reachability::Unknown,
    }
}

/// Say so when a revision about to be pinned is not one nixpkgs history contains.
///
/// Called where a revision arrives as an opaque string, which is where the question has an answer
/// worth having: a package index's reply, and a revision written by hand into a config. A branch is
/// not witnessed, because nix resolved it against the repository itself and a branch head is in its
/// own history by construction.
pub(crate) fn witness_revision(nix: &Path, layout: &Layout, rev: &str, fresh: bool) {
    if reachability(nix, layout, rev, fresh) == Reachability::Absent {
        crate::diag::warn(&format!(
            "`{rev}` is being pinned under `NixOS/nixpkgs`, whose `{NIXPKGS_WITNESS_BRANCH}` \
             history does not contain it. A revision pushed to a fork or left on a pull request is \
             served under the upstream name exactly like one that belongs, so this is the shape a \
             corrupted or hostile package index produces. A fix backported to a release branch \
             after that branch was cut reads the same way, and is the benign case. Nothing was \
             refused: check where the revision came from before trusting what it builds."
        ));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::resolve_nix;
    use crate::testutil::TmpDir;

    /// The nixpkgs channel's revision, when `nix flake metadata` fails, is reported with all of
    /// nix's message on one line nothing in it can drive or reorder, spelled as a declared flake's.
    #[test]
    fn a_failed_channel_resolution_is_reported_as_one_line_that_drives_nothing() {
        use crate::testutil::{HOSTILE_STDERR, HOSTILE_STDERR_SHOWN, failing_with, write_script};
        let tmp = TmpDir::new();
        let nix = tmp.path().join("nix");
        write_script(&nix, &failing_with(HOSTILE_STDERR));
        let channel = "github:NixOS/nixpkgs/nixos-unstable";
        let layout = Layout::under(&tmp.join("sbx"));
        let err = crate::testutil::result_past_etxtbsy("nix", || {
            resolve_channel_rev(&nix, &layout, channel, true)
        })
        .expect_err("a nix that exits 1 fails the resolution");
        assert_eq!(
            err.to_string(),
            format!("`nix flake metadata {channel}` failed: {HOSTILE_STDERR_SHOWN}")
        );
    }

    /// An upgrade asks nix for the branch's current revision, and a revision nix could only give
    /// from its cache fails it, the lock left as it was. A launch takes the cached revision, and a
    /// retry that went through is no failure.
    #[test]
    fn an_upgrade_refuses_a_channel_revision_nix_answered_from_its_cache() {
        use crate::testutil::{
            CACHED_ANSWER_SHOWN, CACHED_ANSWER_STDERR, RETRIED_STDERR, answering,
            result_past_etxtbsy, write_script,
        };
        let tmp = TmpDir::new();
        let nix = tmp.path().join("nix");
        let channel = "github:NixOS/nixpkgs/nixos-unstable";
        let answer = format!("Revision:     {OTHER_REV}\n");
        let asked = || std::fs::read_to_string(tmp.path().join("argv")).unwrap();
        let layout = Layout::under(&tmp.join("sbx"));
        let resolved = |fresh| {
            result_past_etxtbsy("nix", || resolve_channel_rev(&nix, &layout, channel, fresh))
        };

        write_script(&nix, &answering(&answer, CACHED_ANSWER_STDERR));
        assert_eq!(
            resolved(true)
                .expect_err("a cached revision fails an upgrade")
                .to_string(),
            format!(
                "`nix flake metadata {channel}` could not be checked: nix could not reach the \
                 source and answered from its cache ({CACHED_ANSWER_SHOWN})"
            )
        );
        assert!(
            asked().ends_with(&format!("--refresh\n{channel}\n")),
            "{}",
            asked()
        );
        assert_eq!(resolved(false).expect("a launch takes it"), OTHER_REV);
        assert!(!asked().contains("--refresh"), "{}", asked());

        write_script(&nix, &answering(&answer, RETRIED_STDERR));
        assert_eq!(
            resolved(true).expect("a retry that went through"),
            OTHER_REV
        );

        write_script(&nix, &answering(&answer, CACHED_ANSWER_STDERR));
        std::fs::create_dir_all(layout.data_dir()).unwrap();
        let lock = global_lock_path(&layout);
        std::fs::write(&lock, format!("nixos-unstable\n{REV}\n")).unwrap();
        result_past_etxtbsy("nix", || {
            LockTarget::global(&layout, None).refresh(&nix, &layout)
        })
        .expect_err("the upgrade fails");
        assert_eq!(
            std::fs::read_to_string(&lock).unwrap(),
            format!("nixos-unstable\n{REV}\n")
        );
    }

    /// The channel's source is fetched into the user-owned store, as every other nix call's is. A
    /// call that names no store fills the host's own, where `sbx store` does not count the copy and
    /// `sbx gc` does not free it, and the build of the base then makes a second one in sbx's. It
    /// runs in `/`, for the reason [`flake_ref_command`](crate::store::flake_ref_command) gives.
    #[test]
    fn a_channel_is_resolved_in_the_user_owned_store() {
        let tmp = TmpDir::new();
        let nix = tmp.path().join("nix");
        crate::testutil::write_script(
            &nix,
            &format!(
                "at=$(dirname \"$0\")\nprintf '%s\\n' \"$@\" > \"$at/argv\"\n\
                 printf '%s|%s' \"${{NIX_REMOTE-unset}}\" \"$PWD\" > \"$at/ran\"\n\
                 printf 'Revision:     {REV}\\n'"
            ),
        );
        let layout = Layout::under(&tmp.join("sbx"));
        std::fs::create_dir_all(layout.data_dir()).unwrap();
        let resolved = crate::testutil::result_past_etxtbsy("nix", || {
            LockTarget::global(&layout, None).resolve(&nix, &layout)
        })
        .expect("the stand-in answers");
        assert_eq!(resolved, format!("{NIXPKGS_FLAKE_PREFIX}{REV}"));

        let argv = std::fs::read_to_string(tmp.join("argv")).unwrap();
        let store = format!("--store\n{}\n", layout.store_dir().display());
        assert!(argv.starts_with(&store), "{argv}");
        assert_eq!(
            std::fs::read_to_string(tmp.join("ran")).unwrap(),
            "|/",
            "the daemon is off, and nix runs in the root directory"
        );
    }

    /// Offline, nix answers the witness's control from its cache. That is not the endpoint
    /// answering, so a comparison that failed beside it accuses nothing.
    #[test]
    fn a_control_nix_answered_from_its_cache_accuses_nothing() {
        let tmp = TmpDir::new();
        let nix = tmp.path().join("nix");
        crate::testutil::write_script(
            &nix,
            &format!(
                "case \"$*\" in *compare/{NIXPKGS_WITNESS_BRANCH}...{NIXPKGS_WITNESS_BRANCH}*)\n\
                 printf '{{\"ahead_by\":0}}'\nprintf '%s' {} >&2\nexit 0;;\nesac\nexit 1",
                crate::sandbox::shell_quote(crate::testutil::CACHED_ANSWER_STDERR)
            ),
        );
        // Run once past the `ETXTBSY` a freshly written stand-in can meet, which the witness would
        // read as a request that failed.
        crate::testutil::result_past_etxtbsy("nix", || std::process::Command::new(&nix).output())
            .unwrap();
        let layout = Layout::under(&tmp.join("sbx"));
        assert_eq!(
            reachability(&nix, &layout, REV, false),
            Reachability::Unknown
        );
    }

    /// Both spellings of a pinned revision are written by hand, and only the bare one reached the
    /// witness. `github:NixOS/nixpkgs/<rev>` attests nothing the bare form does not: GitHub keeps
    /// pull-request heads in the upstream repository's reference space, so a commit pushed to a
    /// fork and never merged is served whole under the upstream name. The two forms resolve to the
    /// same revision, so the spelling alone decided whether the warning could fire.
    ///
    /// Asked of the pure decision rather than of `resolve_source_rev`, which spawns nix and reaches
    /// GitHub: what changed is which sources carry a revision worth witnessing.
    #[test]
    fn both_spellings_of_a_pinned_nixpkgs_revision_are_witnessed() {
        const PINNED: &str = "044bfe75bfe4c7bbe043dc17b5e42ea823b84a09";
        assert_eq!(revision_to_witness(PINNED).as_deref(), Some(PINNED));
        assert_eq!(
            revision_to_witness(&format!("{NIXPKGS_FLAKE_PREFIX}{PINNED}")).as_deref(),
            Some(PINNED),
            "the whole reference is written by hand too, and names nothing GitHub withholds"
        );
        // An attribute is not part of the revision, and does not change the answer.
        assert_eq!(
            revision_to_witness(&format!("{NIXPKGS_FLAKE_PREFIX}{PINNED}#mise")).as_deref(),
            Some(PINNED)
        );

        // Another repository is left alone: the witness asks nixpkgs' own history, which says
        // nothing about an owner it was never about.
        assert_eq!(
            revision_to_witness(&format!("github:other/repo/{PINNED}")),
            None
        );
        // A branch needs none: nix resolved it against the repository itself.
        assert_eq!(revision_to_witness("nixos-25.05"), None);
        assert_eq!(revision_to_witness("nixpkgs-unstable"), None);
    }

    #[test]
    fn the_witness_asks_about_the_revision_it_was_handed() {
        assert_eq!(
            reachability_url("044bfe75bfe4c7bbe043dc17b5e42ea823b84a09"),
            concat!(
                "https://api.github.com/repos/NixOS/nixpkgs/compare/",
                "master...044bfe75bfe4c7bbe043dc17b5e42ea823b84a09"
            )
        );
    }

    #[test]
    fn a_comparison_answers_the_one_question_the_witness_asks() {
        // Bodies in the shapes the endpoint returns: a revision the branch already contains, one
        // carrying commits the branch does not, and the error body for a revision the repository
        // does not have. Written out rather than fetched, so the test states its own expectation.
        let contained = serde_json::json!({"status": "behind", "ahead_by": 0, "behind_by": 5279});
        let carried = serde_json::json!({"status": "diverged", "ahead_by": 2, "behind_by": 15});
        let absent = serde_json::json!({"message": "Not Found", "status": "404"});
        assert_eq!(ahead_by(&contained), Some(0));
        assert_eq!(ahead_by(&carried), Some(2));
        assert_eq!(
            ahead_by(&absent),
            None,
            "an error body carries no comparison to read"
        );
    }

    #[test]
    fn a_verdict_reads_the_comparison_or_the_control() {
        // The comparison was read.
        assert_eq!(verdict(Some(Some(0)), true), Reachability::InHistory);
        assert_eq!(verdict(Some(Some(2)), true), Reachability::Absent);
        // Read, but carrying no comparison: an error object, or a shape that moved.
        assert_eq!(verdict(Some(None), true), Reachability::Unknown);
        // Nothing came back. The endpoint is answering us, so the failure was about the revision
        // itself, which is the `404` for one the repository does not have.
        assert_eq!(verdict(None, true), Reachability::Absent);
        // Nothing came back and the endpoint is not answering either: no evidence, and a rate
        // limit must never read as an accusation.
        assert_eq!(verdict(None, false), Reachability::Unknown);
    }

    /// A comparison that fails while the endpoint answers is read as a revision the repository does
    /// not have, and the warning that follows tells the user the index may be hostile. One failed
    /// request was enough for it, so an ancestor of `master` whose single comparison failed was
    /// reported as outside `master`'s history. The comparison is now asked again, uncached, and
    /// only a second failure accuses.
    ///
    /// The other arms hold what the retry must not change: an endpoint that does not answer is no
    /// evidence and costs no second comparison, and a comparison that answers costs no control.
    #[test]
    fn a_comparison_that_failed_once_is_asked_again_before_it_accuses() {
        let run = |answers: Vec<Option<Option<u64>>>, endpoint: bool| {
            let mut answers = answers.into_iter();
            let mut asked = Vec::new();
            let mut controls = 0;
            let verdict = reachability_from(
                false,
                |fresh| {
                    asked.push(fresh);
                    answers
                        .next()
                        .expect("a comparison the case did not script")
                },
                || {
                    controls += 1;
                    endpoint
                },
            );
            (verdict, asked, controls)
        };

        assert_eq!(
            run(vec![None, Some(Some(0))], true),
            (Reachability::InHistory, vec![false, true], 1),
            "a failure that does not repeat is read from the comparison that answered"
        );
        assert_eq!(
            run(vec![None, None], true),
            (Reachability::Absent, vec![false, true], 1),
            "a revision the repository does not have fails both times"
        );
        assert_eq!(
            run(vec![None], false),
            (Reachability::Unknown, vec![false], 1),
            "an endpoint that does not answer is no evidence, and is not asked twice"
        );
        assert_eq!(
            run(vec![Some(Some(0))], true),
            (Reachability::InHistory, vec![false], 0),
            "a comparison that answers needs no control"
        );
    }

    #[test]
    fn the_witness_separates_a_revision_nixpkgs_holds_from_ones_it_merely_serves() {
        let Some(nix) = resolve_nix(None) else {
            skip_incapable!("skipping the nixpkgs witness: no nix on PATH");
            return;
        };
        let data = TmpDir::new();
        let layout = Layout::under(data.path());

        // An ancestor of `master`: what an honest index answers with.
        let held = "044bfe75bfe4c7bbe043dc17b5e42ea823b84a09";
        // A commit backported onto `nixos-25.05` after that branch was cut. It is a real nixpkgs
        // commit and it is in no `master` history, so it exercises the answered-but-not-contained
        // branch, and it is the benign case the warning's own wording names.
        let off_branch = "6c62d013b36c589618eec5a8d450506e15b9cb31";
        // A revision the repository does not have at all: answered `404`, which is a *failed*
        // fetch, so this is also what exercises the control request that tells a `404` apart from
        // a rate limit.
        let never = "0".repeat(40);

        let verdicts = [
            reachability(&nix, &layout, held, false),
            reachability(&nix, &layout, off_branch, false),
            reachability(&nix, &layout, &never, false),
        ];
        // Any `Unknown` is a skip, and that is safe here because no mutation hides behind it: the
        // rule itself is held by `a_verdict_reads_the_comparison_or_the_control`, which needs no
        // endpoint. What this test adds is the part a pure function cannot state, that the live
        // endpoint really does separate the two revisions.
        if verdicts.contains(&Reachability::Unknown) {
            skip_unreachable!("skipping the nixpkgs witness: github answered nothing to build on");
            return;
        }
        assert_eq!(
            verdicts[0],
            Reachability::InHistory,
            "an ancestor of master"
        );
        assert_eq!(verdicts[1], Reachability::Absent, "a post-cut backport");
        assert_eq!(
            verdicts[2],
            Reachability::Absent,
            "a revision github does not have"
        );
    }

    #[test]
    fn revision_parsing_takes_the_metadata_revision_line() {
        let meta = "Resolved URL:  github:NixOS/nixpkgs/nixos-unstable\n\
                    Locked URL:    github:NixOS/nixpkgs/9ae611a455b90cf061d8f332b977e387bda8e1ca\n\
                    Revision:      9ae611a455b90cf061d8f332b977e387bda8e1ca\n\
                    Last modified: 2026-06-14\n";
        assert_eq!(
            revision_from_metadata(meta).as_deref(),
            Some("9ae611a455b90cf061d8f332b977e387bda8e1ca")
        );
        // the label may be wrapped in bold ANSI codes — still parse the revision
        let colored = "\u{1b}[1mRevision:\u{1b}[0m      9ae611a455b90cf061d8f332b977e387bda8e1ca\n";
        assert_eq!(
            revision_from_metadata(colored).as_deref(),
            Some("9ae611a455b90cf061d8f332b977e387bda8e1ca")
        );
        assert_eq!(revision_from_metadata("no revision here\n"), None);
    }

    #[test]
    fn valid_revision_requires_40_lowercase_hex() {
        let good = "9ae611a455b90cf061d8f332b977e387bda8e1ca";
        assert_eq!(valid_revision(good).as_deref(), Some(good));
        assert_eq!(valid_revision(""), None);
        assert_eq!(valid_revision("9ae611a4"), None); // too short
        assert_eq!(valid_revision(&"z".repeat(40)), None); // not hex
        assert_eq!(valid_revision(&good.to_uppercase()), None); // not lowercase
    }

    const REV: &str = "9ae611a455b90cf061d8f332b977e387bda8e1ca";
    const BOGUS_NIX: &str = "/nonexistent-nix";
    /// A second revision, for a lock that moves from [`REV`].
    const OTHER_REV: &str = "2222222222222222222222222222222222222222";

    #[test]
    fn a_seeded_lock_is_reused_without_invoking_nix() {
        // The headline guarantee: with the revision already recorded for the same
        // source, an sbx binary update (or any later run) reuses it and never
        // re-resolves. Proven with a bogus nix path — if the early return ever
        // regressed, resolution would invoke it and the call would fail. Uses a
        // legacy single-line lock, which also proves backward compatibility.
        let base = TmpDir::new();
        let layout = Layout::under(&base.join("sbx"));
        std::fs::create_dir_all(layout.data_dir()).unwrap();
        std::fs::write(layout.data_dir().join(NIXPKGS_LOCK), format!("{REV}\n")).unwrap();

        let got = LockTarget::global(&layout, None)
            .resolve(Path::new(BOGUS_NIX), &layout)
            .expect("lock reused");
        assert_eq!(got, format!("{NIXPKGS_FLAKE_PREFIX}{REV}"));
    }

    #[test]
    fn a_malformed_lock_self_heals_instead_of_being_trusted() {
        // A corrupt lock must fall through to resolution, never become a flake
        // reference; with a bogus nix that resolution fails, proving we did not
        // early-return on a garbage revision.
        let base = TmpDir::new();
        let layout = Layout::under(&base.join("sbx"));
        std::fs::create_dir_all(layout.data_dir()).unwrap();
        std::fs::write(layout.data_dir().join(NIXPKGS_LOCK), "garbage\n").unwrap();

        assert!(
            LockTarget::global(&layout, None)
                .resolve(Path::new(BOGUS_NIX), &layout)
                .is_err()
        );
    }

    #[test]
    fn live_base_revisions_collects_the_global_and_each_project_pin() {
        const REV_B: &str = "0123456789abcdef0123456789abcdef01234567";
        let base = TmpDir::new();
        let layout = Layout::under(&base.join("sbx"));
        std::fs::create_dir_all(layout.data_dir()).unwrap();
        // the global channel revision
        write_lock(&layout.data_dir().join(NIXPKGS_LOCK), "nixos-unstable", REV).unwrap();
        // a pinned project contributes its own revision
        let p1 = layout.data_dir().join("projects").join("p1");
        std::fs::create_dir_all(&p1).unwrap();
        write_lock(&p1.join(NIXPKGS_LOCK), "nixos-23.11", REV_B).unwrap();
        // a non-pinned project (no lock) contributes nothing — it rides the global rev
        std::fs::create_dir_all(layout.data_dir().join("projects").join("p2")).unwrap();

        let live = live_base_revisions(&layout).unwrap();
        assert!(live.contains(REV), "the global rev must be live");
        assert!(live.contains(REV_B), "a pinned project's rev must be live");
        assert_eq!(
            live.len(),
            2,
            "only the global and the one pin are live: {live:?}"
        );
    }

    #[test]
    fn live_mise_revisions_falls_back_to_the_global_lock_when_the_engine_lock_is_absent() {
        const ENGINE_REV: &str = "fedcba9876543210fedcba9876543210fedcba98";
        let base = TmpDir::new();
        let layout = Layout::under(&base.join("sbx"));
        std::fs::create_dir_all(layout.data_dir()).unwrap();
        write_lock(&layout.data_dir().join(NIXPKGS_LOCK), "nixos-unstable", REV).unwrap();

        // no engine lock yet → the engine runs on the global rev, which must be kept
        assert!(
            live_mise_revisions(&layout).unwrap().contains(REV),
            "an absent engine lock must fall back to the global rev"
        );

        // once the engine lock exists it is the sole authority
        write_lock(&engine_lock_path(&layout), "nixos-unstable", ENGINE_REV).unwrap();
        assert_eq!(
            live_mise_revisions(&layout).unwrap(),
            BTreeSet::from([ENGINE_REV.to_string()])
        );
    }

    /// What a lock read or a lock writer's wait names is written out: every lock sits under the
    /// data directory `$XDG_DATA_HOME` or `$SBX_DATA_DIR` spells, so a line break in it would start
    /// a line of its own that reads as sbx's.
    #[test]
    fn a_lock_a_refusal_or_a_wait_names_is_written_out() {
        let forged = "sbx: note: forged";
        let base = TmpDir::new();
        let layout = Layout::under(&base.path().join(format!("sbx\n{forged}")));
        let projects = layout.data_dir().join("projects");
        let lock = projects.join("pinned").join(NIXPKGS_LOCK);
        std::fs::create_dir_all(lock.parent().unwrap()).unwrap();
        std::fs::write(&lock, b"nixos-23.11\nnot-a-revision\n").unwrap();
        let err =
            |r: io::Result<BTreeSet<String>>| r.err().map(|e| e.to_string()).unwrap_or_default();
        let unnamed = err(live_base_revisions(&layout));
        std::fs::remove_file(&lock).unwrap();
        std::fs::create_dir(&lock).unwrap();
        let unread = err(live_base_revisions(&layout));
        let said = [
            unnamed,
            unread,
            writer_wait_note(&lock.with_extension("write-lock"), "the image lock"),
        ];
        let failed: Vec<&String> = said
            .iter()
            .filter(|text| text.is_empty() || text.lines().any(|line| line.starts_with(forged)))
            .collect();
        assert!(failed.is_empty(), "{failed:#?}");
    }

    /// A keep-set the collector acts on is whole or it is an error: a lock that cannot be read, or
    /// does not name a revision, stops it rather than leave out the revision that lock keeps. A
    /// project without a lock, and an entry beside the trees that is not a directory, keep nothing
    /// and stop nothing.
    #[test]
    fn a_live_set_is_an_error_when_a_lock_in_it_cannot_be_read() {
        let base = TmpDir::new();
        let layout = Layout::under(&base.join("sbx"));
        let projects = layout.data_dir().join("projects");
        std::fs::create_dir_all(projects.join("unpinned")).unwrap();
        std::fs::write(projects.join("stray"), b"not a tree\n").unwrap();
        write_lock(&layout.data_dir().join(NIXPKGS_LOCK), "nixos-unstable", REV).unwrap();
        assert_eq!(
            live_base_revisions(&layout).unwrap(),
            BTreeSet::from([REV.to_string()])
        );

        let pinned = projects.join("pinned");
        std::fs::create_dir_all(&pinned).unwrap();
        let lock = pinned.join(NIXPKGS_LOCK);
        std::fs::write(&lock, b"nixos-23.11\nnot-a-revision\n").unwrap();
        let err = live_base_revisions(&layout).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData, "{err}");
        assert!(
            err.to_string().contains(&lock.display().to_string()),
            "{err}"
        );

        // Unreadable states are staged as a directory where a file is read, or a file where a
        // directory is listed: both fail for every uid, where a stripped mode is ignored by root.
        std::fs::remove_file(&lock).unwrap();
        std::fs::create_dir(&lock).unwrap();
        let err = live_base_revisions(&layout).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::IsADirectory, "{err}");
        assert!(
            err.to_string().contains(&lock.display().to_string()),
            "{err}"
        );

        std::fs::rename(&projects, base.join("projects.aside")).unwrap();
        std::fs::write(&projects, b"").unwrap();
        let err = live_base_revisions(&layout).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::NotADirectory, "{err}");
        assert!(
            err.to_string().contains(&projects.display().to_string()),
            "{err}"
        );
    }

    /// Only an engine lock that is not there falls back to the global one: one that is there and
    /// names no revision pins an engine the global revision says nothing about.
    #[test]
    fn a_malformed_engine_lock_is_an_error_not_the_global_revision() {
        let base = TmpDir::new();
        let layout = Layout::under(&base.join("sbx"));
        std::fs::create_dir_all(layout.data_dir()).unwrap();
        write_lock(&layout.data_dir().join(NIXPKGS_LOCK), "nixos-unstable", REV).unwrap();
        std::fs::write(engine_lock_path(&layout), b"nixos-unstable\ntruncated\n").unwrap();
        let err = live_mise_revisions(&layout).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData, "{err}");
    }

    /// A lock is two lines. One that cannot be read is an error naming it, not an absent lock to
    /// resolve again and overwrite; one carrying more than two lines is not a lock sbx wrote.
    #[test]
    fn a_lock_that_cannot_be_read_is_an_error_and_one_with_more_lines_is_none() {
        use std::os::unix::fs::PermissionsExt;
        let base = TmpDir::new();
        let layout = Layout::under(&base.join("sbx"));
        std::fs::create_dir_all(layout.data_dir()).unwrap();
        let lock = layout.data_dir().join(NIXPKGS_LOCK);
        assert_eq!(read_lock_lines(&lock).unwrap(), None);

        std::fs::write(&lock, format!("nixos-unstable\n{REV}\nappended\n")).unwrap();
        assert_eq!(read_lock_lines(&lock).unwrap(), None);
        std::fs::write(&lock, format!("nixos-unstable\n{REV}\n\n")).unwrap();
        assert_eq!(
            read_lock_lines(&lock).unwrap(),
            Some(("nixos-unstable".to_string(), Some(REV.to_string())))
        );

        // A directory where the lock is read fails for every uid.
        let blocked = base.join("blocked.lock");
        std::fs::create_dir(&blocked).unwrap();
        let err = read_lock_lines(&blocked).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::IsADirectory, "{err}");
        assert!(
            err.to_string().contains(&blocked.display().to_string()),
            "{err}"
        );

        // A lock this process may not read, which a resolution would otherwise rename a new one
        // over. Root reads it regardless.
        if unsafe { libc::geteuid() } == 0 {
            return;
        }
        std::fs::set_permissions(&lock, std::fs::Permissions::from_mode(0o000)).unwrap();
        let resolved =
            LockTarget::global(&layout, Some(REV)).resolve(Path::new(BOGUS_NIX), &layout);
        std::fs::set_permissions(&lock, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(resolved.is_err(), "{resolved:?}");
        assert_eq!(
            std::fs::read_to_string(&lock).unwrap(),
            format!("nixos-unstable\n{REV}\n\n"),
            "the lock it could not read is left as it was"
        );
    }

    /// A project lock is keyed by one path component. The id sbx derives is a hash; anything that
    /// would name a path elsewhere is refused at the sink.
    #[test]
    fn a_project_lock_refuses_an_id_that_is_not_one_component() {
        let base = TmpDir::new();
        let layout = Layout::under(&base.join("sbx"));
        for id in ["", ".", "..", "../outside", "/abs", "a/b", "a/"] {
            let err = project_lock_path(&layout, id).unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidInput, "{id:?}");
        }
        assert_eq!(
            project_lock_path(&layout, "abcdef0123456789").unwrap(),
            layout
                .data_dir()
                .join("projects/abcdef0123456789")
                .join(NIXPKGS_LOCK)
        );
    }

    #[test]
    fn write_lock_is_atomic_and_leaves_no_temp_file() {
        // The atomic write renames a temp over the target, so after it returns only
        // the final lock remains — no stray temp beside it for a reader to trip on.
        let base = TmpDir::new();
        let dir = base.join("sbx");
        std::fs::create_dir_all(&dir).unwrap();
        let lock = dir.join(NIXPKGS_LOCK);
        write_lock(&lock, "nixos-unstable", REV).unwrap();

        assert_eq!(
            read_lock(&lock).unwrap(),
            Some(("nixos-unstable".to_string(), REV.to_string()))
        );
        let temps: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().contains("tmp"))
            .collect();
        assert!(temps.is_empty(), "a temp file was left behind: {temps:?}");
    }

    #[test]
    fn read_lock_parses_two_line_and_legacy_formats() {
        let base = TmpDir::new();
        let two_line = base.join("two.lock");
        std::fs::write(&two_line, format!("nixos-23.11\n{REV}\n")).unwrap();
        assert_eq!(
            read_lock(&two_line).unwrap(),
            Some(("nixos-23.11".to_string(), REV.to_string()))
        );
        // a legacy single-line lock is read as a bare revision on the default source
        let legacy = base.join("legacy.lock");
        std::fs::write(&legacy, format!("{REV}\n")).unwrap();
        assert_eq!(
            read_lock(&legacy).unwrap(),
            Some((DEFAULT_SOURCE.to_string(), REV.to_string()))
        );
        // a malformed revision is not trusted
        let bad = base.join("bad.lock");
        std::fs::write(&bad, "nixos-23.11\nnot-a-rev\n").unwrap();
        assert_eq!(read_lock(&bad).unwrap(), None);
        assert_eq!(read_lock(&base.join("absent.lock")).unwrap(), None);
    }

    #[test]
    fn changing_the_source_re_resolves_a_pinned_lock() {
        // A lock pinned to one source must not satisfy a request for a different
        // source: the catalogue moved, so it re-resolves (here, against a bogus nix,
        // so the attempt fails — proving the early return did not fire).
        let base = TmpDir::new();
        let layout = Layout::under(&base.join("sbx"));
        std::fs::create_dir_all(layout.data_dir()).unwrap();
        std::fs::write(
            layout.data_dir().join(NIXPKGS_LOCK),
            format!("nixos-unstable\n{REV}\n"),
        )
        .unwrap();

        assert!(
            LockTarget::global(&layout, Some("nixos-23.11"))
                .resolve(Path::new(BOGUS_NIX), &layout)
                .is_err()
        );
    }

    #[test]
    fn a_revision_source_is_used_without_invoking_nix_and_is_locked() {
        // A 40-hex source is already a revision: it pins directly, with no channel lookup,
        // and is recorded so later runs reuse it.
        let base = TmpDir::new();
        let layout = Layout::under(&base.join("sbx"));

        let got = LockTarget::global(&layout, Some(REV))
            .resolve(Path::new(BOGUS_NIX), &layout)
            .expect("rev pins directly");
        assert_eq!(got, format!("{NIXPKGS_FLAKE_PREFIX}{REV}"));
        assert_eq!(
            read_lock(&layout.data_dir().join(NIXPKGS_LOCK)).unwrap(),
            Some((REV.to_string(), REV.to_string()))
        );
    }

    #[test]
    fn lock_target_construction_sets_source_path_and_origin() {
        let layout = Layout::under(Path::new("/data/sbx"));

        let default = LockTarget::global(&layout, None);
        assert_eq!(default.source(), DEFAULT_SOURCE);
        assert_eq!(default.origin(), Origin::Default);
        assert_eq!(default.lock_path, PathBuf::from("/data/sbx/nixpkgs.lock"));

        let over = LockTarget::global(&layout, Some("nixos-23.11"));
        assert_eq!(over.source(), "nixos-23.11");
        assert_eq!(over.origin(), Origin::Global);
        assert_eq!(over.lock_path, PathBuf::from("/data/sbx/nixpkgs.lock"));

        let proj = LockTarget::project(&layout, "abc", "nixos-23.11").unwrap();
        assert_eq!(proj.source(), "nixos-23.11");
        assert_eq!(proj.origin(), Origin::ProjectPin);
        assert_eq!(
            proj.lock_path,
            PathBuf::from("/data/sbx/projects/abc/nixpkgs.lock")
        );

        // the engine tracks the same source as the global channel (default, or a global
        // override) but pins it in its OWN lock — never the shared nixpkgs.lock — so the
        // two roll forward independently.
        let engine = LockTarget::engine(&layout, None, None);
        assert_eq!(engine.source(), DEFAULT_SOURCE);
        assert_eq!(engine.origin(), Origin::Default);
        assert_eq!(
            engine.lock_path,
            PathBuf::from("/data/sbx/mise-engine.lock")
        );
        let engine_over = LockTarget::engine(&layout, None, Some("nixos-23.11"));
        assert_eq!(engine_over.source(), "nixos-23.11");
        assert_eq!(engine_over.origin(), Origin::Global);
        assert_eq!(
            engine_over.lock_path,
            PathBuf::from("/data/sbx/mise-engine.lock")
        );
    }

    #[test]
    fn a_project_target_pins_its_source_in_a_per_project_lock() {
        let base = TmpDir::new();
        let layout = Layout::under(&base.join("sbx"));

        // a revision source pins without nix, into the project's own lock
        let got = LockTarget::project(&layout, "abc", REV)
            .unwrap()
            .resolve(Path::new(BOGUS_NIX), &layout)
            .expect("pinned");
        assert_eq!(got, format!("{NIXPKGS_FLAKE_PREFIX}{REV}"));
        let lock = project_lock_path(&layout, "abc").unwrap();
        assert_eq!(
            read_lock(&lock).unwrap(),
            Some((REV.to_string(), REV.to_string()))
        );
    }

    #[test]
    fn locked_revision_honors_the_source() {
        let base = TmpDir::new();
        let layout = Layout::under(&base.join("sbx"));
        std::fs::create_dir_all(layout.data_dir()).unwrap();
        let lock = global_lock_path(&layout);

        // a lock recording this target's source reports its revision
        std::fs::write(&lock, format!("nixos-unstable\n{REV}\n")).unwrap();
        assert_eq!(
            LockTarget::global(&layout, None)
                .locked_revision()
                .as_deref(),
            Some(REV)
        );
        // a lock recording a *different* source reads as not-current (the launch
        // would re-resolve it), so it must not display as this source's revision
        std::fs::write(&lock, format!("nixos-23.11\n{REV}\n")).unwrap();
        assert_eq!(LockTarget::global(&layout, None).locked_revision(), None);
        // and read_global_lock still reports what is actually on disk
        assert_eq!(
            read_global_lock(&layout),
            Some(("nixos-23.11".to_string(), REV.to_string()))
        );
    }

    #[test]
    fn refresh_forces_resolution_even_when_the_lock_matches() {
        // Upgrade must re-resolve the channel, never reuse a matching lock — proven
        // with a bogus nix: a channel source must invoke it (and so fail), where a
        // plain resolve would have early-returned the locked revision.
        let base = TmpDir::new();
        let layout = Layout::under(&base.join("sbx"));
        std::fs::create_dir_all(layout.data_dir()).unwrap();
        std::fs::write(
            global_lock_path(&layout),
            format!("nixos-unstable\n{REV}\n"),
        )
        .unwrap();

        assert!(
            LockTarget::global(&layout, None)
                .refresh(Path::new(BOGUS_NIX), &layout)
                .is_err()
        );
        // a failed upgrade is non-destructive: the prior lock is left intact, never
        // truncated, so the next launch still resolves the known-good revision
        assert_eq!(
            read_lock(&global_lock_path(&layout)).unwrap(),
            Some(("nixos-unstable".to_string(), REV.to_string()))
        );
    }

    #[test]
    fn refresh_of_a_revision_pin_reports_itself_even_when_the_witness_cannot_run() {
        // A 40-hex source resolves to itself without a channel lookup, so refreshing a fixed pin
        // reports the same revision as previous and new. `BOGUS_NIX` is the point: the pinned form
        // is still witnessed against the repository, and that witness spawns nix — this pins that
        // a witness which cannot run degrades to the pin rather than failing the refresh. It is
        // not, as the name used to say, a path that never reaches nix at all.
        let base = TmpDir::new();
        let layout = Layout::under(&base.join("sbx"));
        std::fs::create_dir_all(layout.data_dir()).unwrap();
        std::fs::write(global_lock_path(&layout), format!("{REV}\n{REV}\n")).unwrap();

        let up = LockTarget::global(&layout, Some(REV))
            .refresh(Path::new(BOGUS_NIX), &layout)
            .expect("a revision pin refreshes even when the witness cannot run");
        assert_eq!(up.source, REV);
        assert_eq!(up.previous.as_deref(), Some(REV));
        assert_eq!(up.revision, REV);
        assert!(is_pinned_revision(&up.source), "the source is a fixed pin");
    }

    #[test]
    fn refresh_reports_no_previous_after_a_source_switch() {
        // When the lock records a *different* source than the one being refreshed, the
        // prior revision belongs to another channel, so it is not reported as this
        // source's previous (a switch reads as a first pin).
        let base = TmpDir::new();
        let layout = Layout::under(&base.join("sbx"));
        std::fs::create_dir_all(layout.data_dir()).unwrap();
        let old = "0".repeat(40);
        std::fs::write(global_lock_path(&layout), format!("nixos-23.11\n{old}\n")).unwrap();

        // refresh to a revision source (no nix needed), distinct from the locked source
        let up = LockTarget::global(&layout, Some(REV))
            .refresh(Path::new(BOGUS_NIX), &layout)
            .expect("revision refresh needs no nix");
        assert_eq!(
            up.previous, None,
            "a source switch has no comparable previous"
        );
        assert_eq!(up.revision, REV);
    }

    #[test]
    fn engine_seeds_from_the_global_lock_so_a_binary_update_never_moves_it() {
        // The migration path: an established install has nixpkgs.lock but no engine lock.
        // The engine must seed its revision FROM the global lock — no nix, no version
        // bump — so a mere binary update never advances the in-cage mise, and the first
        // launch still works offline. Proven with a bogus nix: if the engine resolved
        // fresh instead of seeding, it would invoke nix and the call would fail.
        let base = TmpDir::new();
        let layout = Layout::under(&base.join("sbx"));
        std::fs::create_dir_all(layout.data_dir()).unwrap();
        std::fs::write(
            layout.data_dir().join(NIXPKGS_LOCK),
            format!("nixos-unstable\n{REV}\n"),
        )
        .unwrap();
        // no mise-engine.lock yet
        assert!(!layout.data_dir().join(MISE_ENGINE_LOCK).exists());

        let got = resolve_engine_ref(Path::new(BOGUS_NIX), &layout, None, None)
            .expect("engine seeds from the global lock with no nix");
        assert_eq!(got, format!("{NIXPKGS_FLAKE_PREFIX}{REV}"));
        // it recorded the seed in the engine's own lock, so later launches reuse it
        assert_eq!(
            read_lock(&engine_lock_path(&layout)).unwrap(),
            Some(("nixos-unstable".to_string(), REV.to_string()))
        );
        // a second resolution now reuses the engine lock directly (still no nix)
        assert_eq!(
            resolve_engine_ref(Path::new(BOGUS_NIX), &layout, None, None).unwrap(),
            format!("{NIXPKGS_FLAKE_PREFIX}{REV}")
        );
    }

    #[test]
    fn engine_with_no_lock_anywhere_resolves_fresh_and_so_needs_nix() {
        // A pinned-only user who has never resolved the global channel has neither lock for
        // this source: the engine has nothing to seed from, so it resolves fresh — which
        // needs nix (here a bogus one, so it fails, proving no spurious seed happened).
        let base = TmpDir::new();
        let layout = Layout::under(&base.join("sbx"));
        std::fs::create_dir_all(layout.data_dir()).unwrap();
        assert!(resolve_engine_ref(Path::new(BOGUS_NIX), &layout, None, None).is_err());
    }

    #[test]
    fn an_app_seeds_from_the_global_lock_and_then_stops_following_it() {
        // The whole point of a per-app lock, in one run. An app that has never been resolved takes
        // its first revision from the global lock (no nix — proven by the bogus one), records it in
        // its own lock, and from then on a global roll leaves it where it is. Without the seed,
        // shipping this feature would re-pin every existing app to the day's revision on its next
        // launch; without the lock, the app would keep following the global channel and the verb
        // that rolls one app would have nothing to roll.
        let base = TmpDir::new();
        let layout = Layout::under(&base.join("sbx"));
        std::fs::create_dir_all(layout.data_dir()).unwrap();
        std::fs::write(
            layout.data_dir().join(NIXPKGS_LOCK),
            format!("nixos-unstable\n{REV}\n"),
        )
        .unwrap();

        let app = LockTarget::app(&layout, "demo-app", None).expect("a valid app name");
        assert_eq!(
            app.resolve(Path::new(BOGUS_NIX), &layout)
                .expect("the app seeds from the global lock with no nix"),
            format!("{NIXPKGS_FLAKE_PREFIX}{REV}")
        );
        // Recorded beside that app's state, which is what `sbx app rm --purge` removes.
        assert_eq!(
            read_lock(&layout.data_dir().join("apps/demo-app").join(NIXPKGS_LOCK)).unwrap(),
            Some(("nixos-unstable".to_string(), REV.to_string()))
        );

        // The global channel moves on (as `sbx upgrade nix` would move it). The app does not: its
        // own lock answers, and the seed is never consulted again.
        let rolled = "1111111111111111111111111111111111111111";
        std::fs::write(
            layout.data_dir().join(NIXPKGS_LOCK),
            format!("nixos-unstable\n{rolled}\n"),
        )
        .unwrap();
        assert_eq!(
            app.resolve(Path::new(BOGUS_NIX), &layout).unwrap(),
            format!("{NIXPKGS_FLAKE_PREFIX}{REV}"),
            "a global roll must not move an app that has its own lock"
        );
        assert_eq!(app.locked_revision().as_deref(), Some(REV));
    }

    /// A launch recording a first pin waits for the lock's writer guard, then leaves what a roll
    /// wrote meanwhile, rather than writing the seed's revision over it. The test holds the guard
    /// as the roll; each side opens the guard itself, as two processes would.
    #[test]
    fn a_first_pin_keeps_the_revision_a_roll_wrote_while_it_waited() {
        let base = TmpDir::new();
        let data = base.join("sbx");
        let layout = Layout::under(&data);
        std::fs::create_dir_all(layout.data_dir()).unwrap();
        write_lock(&layout.data_dir().join(NIXPKGS_LOCK), "nixos-unstable", REV).unwrap();
        let app_lock = layout.data_dir().join("apps/demo-app").join(NIXPKGS_LOCK);

        let roll = hold_lock_for_write(&layout, &app_lock, &|_| {}).unwrap();
        let (tell, told) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let layout = Layout::under(&data);
            let app = LockTarget::app(&layout, "demo-app", None).expect("a valid app name");
            let _ = tell.send(app.resolve(Path::new(BOGUS_NIX), &layout));
        });
        // Long enough for a launch with no guard to have pinned the seed already.
        std::thread::sleep(std::time::Duration::from_millis(300));
        assert_eq!(
            read_lock(&app_lock).unwrap(),
            None,
            "the launch waits for the guard"
        );
        let rolled = "1111111111111111111111111111111111111111";
        write_lock(&app_lock, "nixos-unstable", rolled).unwrap();
        drop(roll);

        let got = told
            .recv_timeout(std::time::Duration::from_secs(30))
            .expect("the launch ends once the guard is let go");
        assert_eq!(
            got.unwrap(),
            format!("{NIXPKGS_FLAKE_PREFIX}{rolled}"),
            "the launch runs on the roll's revision"
        );
        assert_eq!(
            read_lock(&app_lock).unwrap(),
            Some(("nixos-unstable".to_string(), rolled.to_string())),
            "the roll's revision stands"
        );
    }

    /// Each arm of [`prune_unchanged`]: an entry as the snapshot read it is removed, one changed
    /// since stays and is handed back, and one already gone is neither.
    #[test]
    fn a_stale_entry_is_pruned_only_while_unchanged_and_one_that_stays_is_named() {
        let mut disk = std::collections::BTreeMap::from([("same", 1), ("changed", 3)]);
        let kept = prune_unchanged(&mut disk, [("same", 1), ("changed", 2), ("gone", 4)]);
        assert_eq!(disk, std::collections::BTreeMap::from([("changed", 3)]));
        assert_eq!(kept, vec!["changed"]);
    }

    /// A first pin resolved with no seed is recorded the same way: a 40-hex source resolves to
    /// itself, so the launch reaches the write with no channel lookup, and waits for the guard.
    #[test]
    fn a_first_pin_resolved_without_a_seed_waits_for_the_writer_guard() {
        let base = TmpDir::new();
        let data = base.join("sbx");
        let layout = Layout::under(&data);
        let lock = global_lock_path(&layout);

        let roll = hold_lock_for_write(&layout, &lock, &|_| {}).unwrap();
        let (tell, told) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let layout = Layout::under(&data);
            let target = LockTarget::global(&layout, Some(REV));
            let _ = tell.send(target.resolve(Path::new(BOGUS_NIX), &layout));
        });
        // Long enough for a launch with no guard to have pinned already.
        std::thread::sleep(std::time::Duration::from_millis(300));
        assert_eq!(
            read_lock(&lock).unwrap(),
            None,
            "the launch waits for the guard"
        );
        drop(roll);

        let got = told
            .recv_timeout(std::time::Duration::from_secs(30))
            .expect("the launch ends once the guard is let go");
        assert_eq!(got.unwrap(), format!("{NIXPKGS_FLAKE_PREFIX}{REV}"));
        assert_eq!(
            read_lock(&lock).unwrap(),
            Some((REV.to_string(), REV.to_string()))
        );
    }

    /// A roll takes the same writer guard for its write, so a launch recording a first pin holds
    /// it back. A 40-hex source resolves to itself, so this needs no channel lookup.
    #[test]
    fn a_roll_of_the_channel_waits_for_the_writer_guard() {
        let base = TmpDir::new();
        let data = base.join("sbx");
        let layout = Layout::under(&data);
        std::fs::create_dir_all(layout.data_dir()).unwrap();
        let lock = global_lock_path(&layout);
        write_lock(&lock, "nixos-unstable", REV).unwrap();
        let before = std::fs::read(&lock).unwrap();

        let launch = hold_lock_for_write(&layout, &lock, &|_| {}).unwrap();
        let (tell, told) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let layout = Layout::under(&data);
            let target = LockTarget::global(&layout, Some(OTHER_REV));
            let _ = tell.send(target.refresh(Path::new(BOGUS_NIX), &layout));
        });
        // Long enough for a roll with no guard to have written already.
        std::thread::sleep(std::time::Duration::from_millis(300));
        assert_eq!(
            std::fs::read(&lock).unwrap(),
            before,
            "the roll waits for the guard"
        );
        drop(launch);

        told.recv_timeout(std::time::Duration::from_secs(30))
            .expect("the roll ends once the guard is let go")
            .expect("a revision pin rolls with no channel lookup");
        assert_eq!(
            read_lock(&lock).unwrap(),
            Some((OTHER_REV.to_string(), OTHER_REV.to_string()))
        );
    }

    #[test]
    fn an_app_with_no_lock_anywhere_resolves_fresh_and_so_needs_nix() {
        // Same floor as the engine's: nothing to seed from means a genuine first resolution, which
        // needs nix. Proves the seed branch is not silently inventing a revision.
        let base = TmpDir::new();
        let layout = Layout::under(&base.join("sbx"));
        std::fs::create_dir_all(layout.data_dir()).unwrap();
        let app = LockTarget::app(&layout, "demo-app", None).unwrap();
        assert!(app.resolve(Path::new(BOGUS_NIX), &layout).is_err());
    }

    #[test]
    fn an_app_lock_is_refused_for_a_name_that_is_not_one_path_component() {
        // Defence at the sink: this joins onto sbx's data directory, so a name that traversed would
        // write a lock outside it. The refusal names the offending value.
        let base = TmpDir::new();
        let layout = Layout::under(&base.join("sbx"));
        for bad in ["", ".", "..", "../etc", "a/b", "/abs"] {
            let err = LockTarget::app(&layout, bad, None)
                .expect_err("a name that is not a single component must be refused");
            assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        }
        assert!(LockTarget::app(&layout, "demo-app", None).is_ok());
    }

    /// Every lock a `LockTarget` can write is read back by the collector's keep-set.
    ///
    /// The neighbouring test writes its three locks at literal paths, so it holds whatever
    /// `live_base_revisions` walks and whatever the constructors choose, each independently of the
    /// other: move one without the other and it stays green. This one takes each path from the
    /// constructor that writes it, so re-keying a lock — an app lock nested under its project, say
    /// — fails here until the walk is taught the new shape. The failure being guarded is
    /// destructive: a revision the keep-set misses is collected out from under a home still using
    /// it.
    #[test]
    fn every_lock_target_writes_where_the_keep_set_reads() {
        let base = TmpDir::new();
        let layout = Layout::under(&base.join("sbx"));
        std::fs::create_dir_all(layout.data_dir()).unwrap();

        let cases = [
            (
                "the global channel",
                LockTarget::global(&layout, None),
                "1111111111111111111111111111111111111111",
            ),
            (
                "a project pin",
                LockTarget::project(&layout, "abcdef0123456789", "nixos-24.11").unwrap(),
                "2222222222222222222222222222222222222222",
            ),
            (
                "an app's own pin",
                LockTarget::app(&layout, "demo-app", None).expect("a valid app name"),
                "3333333333333333333333333333333333333333",
            ),
            (
                "a one-shot override",
                LockTarget::one_shot(&layout, "abcdef0123456789", "nixos-23.11").unwrap(),
                "5555555555555555555555555555555555555555",
            ),
        ];
        for (_, target, rev) in &cases {
            write_lock(&target.lock_path, target.source(), rev).unwrap();
        }
        let live = live_base_revisions(&layout).unwrap();
        for (what, _, rev) in &cases {
            assert!(
                live.contains(*rev),
                "{what} writes a lock the keep-set does not read"
            );
        }

        // The engine rides its own keep-set, for the same reason and with the same failure.
        let engine = LockTarget::engine(&layout, None, None);
        let engine_rev = "4444444444444444444444444444444444444444";
        write_lock(&engine.lock_path, engine.source(), engine_rev).unwrap();
        assert!(
            live_mise_revisions(&layout).unwrap().contains(engine_rev),
            "the engine writes a lock its own keep-set does not read"
        );
    }

    #[test]
    fn live_base_revisions_keeps_what_an_app_is_pinned_to() {
        // A gc that does not read the app locks collects the base an app is frozen on, leaving that
        // app's home pointing into a store path that is gone — the exact failure a per-app lock is
        // meant to make rarer, recreated by the lock itself.
        let base = TmpDir::new();
        let layout = Layout::under(&base.join("sbx"));
        let d = layout.data_dir();
        std::fs::create_dir_all(d).unwrap();
        let app_rev = "2222222222222222222222222222222222222222";
        let project_rev = "3333333333333333333333333333333333333333";
        std::fs::write(d.join(NIXPKGS_LOCK), format!("nixos-unstable\n{REV}\n")).unwrap();
        write_lock(
            &d.join("apps/demo-app").join(NIXPKGS_LOCK),
            "nixos-unstable",
            app_rev,
        )
        .unwrap();
        write_lock(
            &d.join("projects/abcdef0123456789").join(NIXPKGS_LOCK),
            "nixos-24.11",
            project_rev,
        )
        .unwrap();

        let live = live_base_revisions(&layout).unwrap();
        assert!(live.contains(REV), "the global channel's revision");
        assert!(live.contains(project_rev), "a project's pin");
        assert!(live.contains(app_rev), "an app's own pin");
        assert_eq!(live.len(), 3);
    }

    #[test]
    fn revision_of_takes_the_last_path_segment() {
        assert_eq!(revision_of(&format!("{NIXPKGS_FLAKE_PREFIX}{REV}")), REV);
        assert_eq!(revision_of("no-slashes"), "no-slashes");
    }

    #[test]
    fn is_pinned_revision_only_for_a_40_hex_source() {
        assert!(is_pinned_revision(REV));
        assert!(!is_pinned_revision("nixos-unstable"));
        assert!(!is_pinned_revision("nixos-23.11"));
    }

    #[test]
    fn a_whole_reference_is_its_own_pin_and_keeps_its_attribute() {
        // A nixpkgs source names no repository, so the reference is rebuilt around the revision
        // the lock resolved.
        assert_eq!(whole_reference("nixos-unstable"), None);
        assert_eq!(whole_reference(REV), None);
        assert_eq!(
            flake_ref("nixos-unstable", REV),
            format!("{NIXPKGS_FLAKE_PREFIX}{REV}")
        );

        // A whole reference carries owner, repository, revision and attribute, none of which that
        // rebuild could recover, so it is handed back exactly as written.
        let upstream = format!("github:jdx/mise/{REV}#default");
        assert_eq!(whole_reference(&upstream), Some(REV));
        assert_eq!(flake_ref(&upstream, REV), upstream);
        assert!(is_pinned_revision(&upstream));

        // The attribute is not part of the revision: two attributes of one revision are two
        // builds of the same source, and the key must not spell one out of the other.
        assert_eq!(revision_of(&upstream), REV);
        assert_eq!(revision_of(&format!("github:jdx/mise/{REV}")), REV);
        assert_eq!(revision_of(&format!("{NIXPKGS_FLAKE_PREFIX}{REV}")), REV);
    }

    #[test]
    fn the_engine_takes_its_own_source_and_falls_back_to_the_global_one() {
        let base = TmpDir::new();
        let layout = Layout::under(base.path());
        // With none of its own it tracks the global source, which is what happened before the
        // field existed; the lock it writes to is its own either way.
        assert_eq!(
            LockTarget::engine(&layout, None, Some("nixos-23.11")).source,
            "nixos-23.11"
        );
        assert_eq!(
            LockTarget::engine(&layout, None, None).source,
            DEFAULT_SOURCE
        );
        // Its own wins, and does not disturb the global channel's target.
        let own = format!("github:jdx/mise/{REV}#default");
        let engine = LockTarget::engine(&layout, Some(&own), Some("nixos-23.11"));
        assert_eq!(engine.source, own);
        assert_eq!(engine.lock_path, engine_lock_path(&layout));
        assert_ne!(engine.lock_path, global_lock_path(&layout));
    }
}

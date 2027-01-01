//! The `sbx projects` verb: the per-project runtime trees under `<data>/projects/`, listed, shown
//! and removed.
//!
//! Pure host-side filesystem work — no sandbox, no nix engine, no cage. A project's tree is the
//! durable state a launch leaves behind (its store roots, its mise installs, its gcroots), so this
//! module reads and reaps that tree without ever building one; the mechanics of *deciding* what is
//! safe to reap live in [`mod@super::gc`] and are called from here, and the read-only views come from
//! [`super::inspect`].
//!
//! Kept apart from [`super::launch`] for that reason: the launch pipeline turns a config into a
//! bwrap invocation and supervises it, and shares no state with this — no `Prepared`, no
//! `SandboxSpec`, no guard. The two only meet where this module calls into the launch side: for
//! the projects a live session holds ([`super::launch::session_housekeeping`]), and for the
//! shared-store collection `sbx projects rm --gc` chains ([`super::launch::shared_store_gc`]),
//! the one `sbx gc --all` runs. `sbx gc` removes no tree: that is this verb's.

use std::path::Path;
use std::process::ExitCode;

/// Reap — or, in a dry run, list — the runtime trees under `<data>/projects/` whose project
/// directory is gone, plus surface any markerless legacy trees. A tree is reclaimed only when it
/// carries a `project` marker, that path is absent while its parent directory still exists (a cheap
/// guard, not a reliable unmount check — the dry-run default is the backstop there), and no live
/// session holds it. Markerless trees (their project path unknown) are listed for a manual decision
/// by default; `markerless` opts into reaping them without a deadness proof (the `--markerless`
/// escape hatch). Pure host-side filesystem work — no sandbox, no nix. This drives the bulk
/// `sbx projects rm --dead` / `--markerless` sweeps.
///
/// The two selectors arrive as the caller's **intent** and `apply` decides whether it happens, so
/// the report can tell "you asked for this and it is a preview" from "you did not ask". Folding
/// each selector into its own already-applied flag at the call site lost that: a preview of
/// `--markerless` was indistinguishable from a plain listing, so it pointed the reader at a manual
/// removal instead of at the apply form, while the branch written for it could not be reached at
/// all — with the flag set, the trees are reaped and the list it reads is empty.
///
/// `current` is the project of the working directory ([`crate::current_project_identity`]), and
/// `None` under `--force`. Its tree is left by a `--markerless` sweep too: a marker says which
/// project a tree is of, and the id says it as well for this one. A working directory that cannot be
/// resolved rules out no tree, so the sweep leaves them all, as a removal by name refuses each.
///
/// Returns whether the sweep did what it set out to do: false when `<data>/projects/` cannot be
/// read, when a tree it was to remove is still there, or when whether a tree's project is gone
/// cannot be told ([`super::gc::Unjudged`]). Each is named on stderr and makes the verb fail, as a
/// named tree's failure does.
///
/// `live_ids` is `None` when a preview could not read the session registry: the trees are still
/// named, and none of them as free.
fn reap_dead_trees(
    layout: &crate::store::Layout,
    live_ids: Option<&std::collections::BTreeSet<String>>,
    dead: bool,
    markerless: bool,
    apply: bool,
    current: Option<&Result<String, String>>,
    pal: &crate::style::Palette,
) -> bool {
    use super::gc::{Markerless, Unjudged};
    // The empty set passed below in place of an unread registry is safe only because nothing is
    // removed: `projects_rm` refuses an applied sweep without the registry before it gets here.
    debug_assert!(
        live_ids.is_some() || !apply,
        "an applied sweep reached the reap without the session registry"
    );
    let prune = apply && dead;
    let mut whole = true;
    let own = match current {
        Some(Ok(id)) => Some(id.as_str()),
        Some(Err(why)) if markerless => {
            crate::diag::error(&format!(
                "sbx projects rm: cannot tell which tree is the current project's ({why}) — \
                 leaving the markerless ones without `--force`."
            ));
            whole = false;
            None
        }
        _ => None,
    };
    let unidentified_trees = if apply && markerless && whole {
        Markerless::Reap { except: own }
    } else {
        Markerless::Keep
    };
    let (h, n, ok, warn, dim, r) = (pal.head, pal.name, pal.ok, pal.warn, pal.dim, pal.reset);
    let projects_dir = layout.data_dir().join("projects");
    let reclaim = super::gc::Reclaim::for_layout(layout);
    let unread = std::collections::BTreeSet::new();
    let report = super::gc::reap_dead_projects(
        &projects_dir,
        live_ids.unwrap_or(&unread),
        prune,
        unidentified_trees,
        &|dir| reclaim.bytes(dir),
        &|dir| sweep_hold(layout, dir),
    );
    let report = match report {
        Ok(report) => report,
        Err(e) => {
            crate::diag::error(&format!(
                "sbx projects rm: cannot read {} ({e}), so the trees in it cannot be swept.",
                crate::diag::visible_path(&projects_dir)
            ));
            return false;
        }
    };
    if report.dead.is_empty()
        && report.unidentified.is_empty()
        && report.reaped_unidentified.is_empty()
        && report.failed.is_empty()
        && report.unreadable.is_empty()
        && report.busy.is_empty()
        && report.unlocked.is_empty()
        && report.stopped.is_none()
    {
        outln!("{h}sbx projects rm:{r} {dim}no dead project trees to reclaim.{r}");
        return whole;
    }

    let mut freed = 0u64;
    for tree in &report.dead {
        freed += tree.bytes;
        // Done (green) when actually reclaimed; a dry-run "reclaimable" is dim (nothing changed).
        let verb = if prune {
            format!("{ok}reclaimed{r}")
        } else if live_ids.is_some() {
            format!("{dim}reclaimable{r}")
        } else {
            format!("{warn}reclaimable unless a session holds it{r}")
        };
        // The project path is read from the tree's marker, and a directory name is any bytes:
        // written escaped, as `sbx config show` writes a value.
        outln!(
            "  {verb}: {n}{}{r} ({})",
            crate::diag::visible(&tree.path.to_string_lossy()),
            super::gc::human_bytes(tree.bytes)
        );
    }
    if !report.dead.is_empty() {
        if prune {
            outln!(
                "{h}sbx projects rm:{r} reclaimed {} dead project tree(s), freed up to {}.",
                report.dead.len(),
                super::gc::human_bytes(freed)
            );
        } else if live_ids.is_some() {
            outln!(
                "{}",
                crate::style::prose(
                    &format!(
                        "{h}sbx projects rm:{r} {} dead project tree(s) reclaimable (up to {}) — \
                         run `sbx projects rm --dead --yes` to reclaim.",
                        report.dead.len(),
                        super::gc::human_bytes(freed)
                    ),
                    pal
                )
            );
        } else {
            outln!(
                "{}",
                crate::style::prose(
                    &format!(
                        "{h}sbx projects rm:{r} {} dead project tree(s) reclaimable (up to {}), \
                         less any a session holds — `sbx projects rm --dead --yes` refuses until \
                         the session registry can be read.",
                        report.dead.len(),
                        super::gc::human_bytes(freed)
                    ),
                    pal
                )
            );
        }
    }

    // Markerless trees reaped under the `--markerless` opt-in. Their deadness was NOT verified
    // (the marker is absent, so the project path is unknown) — the caller accepted that risk. They
    // are gone now, so report them as reclaimed rather than as candidates.
    let mut ufreed = 0u64;
    for tree in &report.reaped_unidentified {
        ufreed += tree.bytes;
        outln!(
            "  {ok}reclaimed{r} {warn}(no marker, deadness unverified){r}: {n}{}{r} ({})",
            crate::diag::visible_path(&tree.dir),
            super::gc::human_bytes(tree.bytes)
        );
    }
    if !report.reaped_unidentified.is_empty() {
        outln!(
            "{h}sbx projects rm --markerless:{r} reclaimed {} markerless tree(s), freed up to {}.",
            report.reaped_unidentified.len(),
            super::gc::human_bytes(ufreed)
        );
    }

    // Markerless trees not reaped (no opt-in, or a dry run): surfaced for a manual decision. The
    // hint adapts to whether the user is using the `--markerless` hatch — a dry run of it points
    // at the apply form, the default still points at a by-hand removal (the fail-closed stance).
    for tree in &report.unidentified {
        let is_own = own.is_some_and(|id| tree.dir.file_name().is_some_and(|n| n == id));
        let hint = if markerless && is_own {
            "the current project's own, left without `--force`"
        } else if markerless && !whole {
            "left, since it may be the current project's own"
        } else if live_ids.is_none() {
            "no session was ruled out: the session registry could not be read"
        } else if markerless {
            "run `sbx projects rm --markerless --yes` to reclaim (no deadness proof)"
        } else {
            "remove by hand if unwanted"
        };
        outln!(
            "  {warn}unidentified{r} (no marker, project path unknown): {n}{}{r} ({}) — {hint}",
            crate::diag::visible_path(&tree.dir),
            super::gc::human_bytes(tree.bytes)
        );
    }

    // A tree in use when the sweep came to remove it. Kept without failing the verb, and named by
    // its lock file rather than by a guess at what holds it: the next sweep looks at it again.
    for lock in &report.busy {
        outln!(
            "  {warn}kept{r} (in use): {n}{}{r} is held, by a launch setting the project up, by \
             `sbx upgrade` writing one of its locks, or by a cage shown the file",
            crate::diag::visible_path(lock)
        );
    }

    // A tree the recursive delete could not get past. Named rather than folded into the reclaimed
    // count, and its bytes deliberately excluded from `freed`: a removal can fail part-way, so what
    // is left is neither the whole tree nor nothing, and a figure either way would be wrong. What
    // is left at its name there is whole all the same ([`super::gc::reap_one`]).
    for (dir, error) in &report.failed {
        crate::diag::error(&format!(
            "sbx projects rm: could not remove {}: {error}. {}",
            crate::diag::visible_path(dir),
            REMOVAL_CUT_SHORT
        ));
    }
    // Whether the project of such a tree is gone is unknown: every sweep leaves it alone, and the
    // line names the removal that asks nothing of it.
    for (dir, why) in &report.unreadable {
        let id = crate::diag::visible(&dir.file_name().unwrap_or_default().to_string_lossy());
        let dir = crate::diag::visible_path(dir);
        let unknown = match why {
            Unjudged::Marker(e) => format!(
                "cannot read the marker of {dir} ({e}), so which project it belongs to is unknown"
            ),
            Unjudged::Project(project, e) => format!(
                "cannot look at `{}` ({e}), so whether the project of {dir} is gone is unknown",
                crate::diag::visible_path(project)
            ),
        };
        crate::diag::error(&format!(
            "sbx projects rm: {unknown} and no sweep removes it — `sbx projects rm {id}` removes \
             it by name."
        ));
    }
    // A tree left as it was because its lock could not be taken, or because the registry could not
    // be read once it was: nothing was removed there, which the lines say rather than the one for a
    // removal that failed part-way.
    for (lock, error) in &report.unlocked {
        crate::diag::error(&format!(
            "sbx projects rm: cannot take the store lock {} ({error}), so its tree was left as it \
             was.",
            crate::diag::visible_path(lock)
        ));
    }
    if let Some((dir, error)) = &report.stopped {
        crate::diag::error(&format!(
            "sbx projects rm: cannot read the session registry ({error}) once {} was locked: the \
             sweep stopped there, and left it and the trees it had not come to as they were.",
            crate::diag::visible_path(dir)
        ));
    }
    whole
        && report.failed.is_empty()
        && report.unreadable.is_empty()
        && report.unlocked.is_empty()
        && report.stopped.is_none()
}

/// What `sbx projects rm` says of a tree it could not remove whole.
const REMOVAL_CUT_SHORT: &str = "What is still at its name there is whole, and a launch can use it. \
                                 Run this again once the cause is settled to remove the rest.";

/// How the sweep of `sbx projects rm` holds a tree it comes to remove
/// ([`super::gc::reap_dead_projects`]): its store lock, taken without waiting, and the sessions
/// live once it is held, read from the registry again, since a launch records its session before
/// it lets that lock go.
fn sweep_hold(
    layout: &crate::store::Layout,
    dir: &std::path::Path,
) -> Result<super::gc::TreeHold, super::gc::HoldError> {
    use super::projectstore::{Attempt, STORE_LOCK, try_lock_tree_store};
    let lock = try_lock_tree_store(dir)
        .map_err(|e| super::gc::HoldError::Lock(dir.join(STORE_LOCK), e))?;
    Ok(match lock {
        Attempt::Held(lock) => {
            let live = super::launch::session_housekeeping(layout)
                .map_err(super::gc::HoldError::Registry)?;
            Attempt::Held((lock, live))
        }
        Attempt::Busy => Attempt::Busy,
        Attempt::Gone => Attempt::Gone,
    })
}

/// One per-project runtime tree, classified and sized, for `sbx projects [list]`.
#[derive(serde::Serialize)]
struct ProjectTreeView {
    /// The tree's directory name under `<data>/projects/` — the id `sbx projects rm` takes.
    id: String,
    /// `live` (a running session holds it), `idle` (its project still exists), `dead` (the project
    /// directory is gone), `markerless` (a legacy tree pre-dating marker recording), `unknown`
    /// (the session registry could not be read, so no tree's liveness was established), or
    /// `unreadable` (its marker is there and cannot be read, or names no usable path, so its
    /// project is unknown).
    state: &'static str,
    /// On-disk size in bytes (an upper bound — reflinked content shared with another tree counts
    /// per file).
    bytes: u64,
    /// What a removal gives back ([`super::gc::Reclaim`]): `bytes` less the store paths seeded
    /// from the shared store where they were reflinked from it, `bytes` itself where they were
    /// copied. The figure the listing shows and the one `rm` announces.
    own_bytes: u64,
    /// The `own_bytes` figure rendered human-readably (the text listing shows this), as a minimum
    /// when `unreadable` counts any.
    size: String,
    /// The entries of the tree that could not be read, whose bytes the sizes lack.
    unreadable: u64,
    /// `YYYY-MM-DD` of the last launch (the marker's mtime), else the tree directory's mtime.
    last_used: String,
    /// The canonical project path the tree belongs to, when it carries a marker.
    project: Option<String>,
    /// Whether this tree is the current working directory's project (marked `*` in the listing).
    current: bool,
}

/// The live-project ids for a verb that **reports** rather than removes: the set when the registry
/// could be read, and `None`, with the reason on stderr, when it could not.
///
/// `None` is what renders a tree as `unknown` instead of `idle`. The distinction is the point:
/// `idle` is a finding — that no session holds this tree — and printing it off a registry nothing
/// could read states something nothing established. The verbs that delete do not come through here;
/// they refuse, because a column a reader can weigh is not a gate a removal can pass.
fn registry_or_note(
    listed: std::io::Result<std::collections::BTreeSet<String>>,
    verb: &str,
) -> Option<std::collections::BTreeSet<String>> {
    match listed {
        Ok(ids) => Some(ids),
        Err(e) => {
            crate::diag::error(&format!(
                "sbx {verb}: cannot read the session registry ({e}) — every tree's liveness is \
                 reported as unknown."
            ));
            None
        }
    }
}

/// Gather the per-project runtime trees under `<data>/projects/`, classified and sized, sorted by
/// id — the shared core of `sbx projects [list]` (text or JSON). Live ids come from the session
/// registry (the same self-healing housekeep `sbx session ls` runs), so a tree in use reads `live`. Pure
/// host-side filesystem work — no sandbox, no nix.
///
/// A data directory with no `projects/` yet holds no tree, and answers with none. One that cannot
/// be read or listed whole, or holds an entry whose type cannot be read, is an error naming the
/// place: a short listing would say there is less to reclaim
/// ([`super::inspect::project_trees_read_by`]).
fn collect_project_trees(layout: &crate::store::Layout) -> std::io::Result<Vec<ProjectTreeView>> {
    collect_project_trees_read_by(layout, |dir| std::fs::read_dir(dir))
}

/// [`collect_project_trees`], with `read_dir` listing `projects/`: where a test cuts the listing
/// short, as std's `ReadDir` does on an error, or makes the type of an entry fail to be read.
fn collect_project_trees_read_by<I, E>(
    layout: &crate::store::Layout,
    read_dir: impl Fn(&std::path::Path) -> std::io::Result<I>,
) -> std::io::Result<Vec<ProjectTreeView>>
where
    I: Iterator<Item = std::io::Result<E>>,
    E: super::gc::ListedEntry,
{
    // A listing answers rather than deletes, so an unreadable registry is reported and the rows are
    // still rendered — with the liveness column saying `unknown` instead of claiming `idle`, which
    // is what nothing checked. The error goes to stderr, where `sbx projects --json | jq` does not
    // read it.
    let live_ids = registry_or_note(super::launch::session_housekeeping(layout), "projects");
    let current = crate::current_project_id();
    // Read once for every tree: each one is sized against the same shared store and on the same
    // filesystem.
    let reclaim = super::gc::Reclaim::for_layout(layout);
    let mut rows: Vec<ProjectTreeView> =
        super::inspect::project_trees_read_by(layout.data_dir(), read_dir)?
            .into_iter()
            .map(|(id, dir)| {
                let class = super::gc::classify_tree(&dir, live_ids.as_ref());
                let (total, parts) =
                    super::gc::tree_usage_parts(&dir, &[super::gc::seeded_store(&dir)]);
                let bytes = total.bytes;
                let own_bytes = reclaim.given_usage(&dir, bytes, parts[0].bytes);
                ProjectTreeView {
                    current: current.as_deref() == Some(id.as_str()),
                    id,
                    state: class.state.label(),
                    bytes,
                    own_bytes,
                    size: super::gc::human_bytes_read(own_bytes, total.unreadable),
                    unreadable: total.unreadable,
                    last_used: crate::paths::civil_date(class.last_used),
                    project: class.project_path.map(|p| p.display().to_string()),
                }
            })
            .collect();
    rows.sort_by(|a, b| a.id.cmp(&b.id));
    Ok(rows)
}

/// Whether `dir` is a runtime tree: a directory in its own right. A link at a tree's name is not
/// one, as `sbx projects list` does not list it: `show` does not read what it points at, and `rm`
/// does not take a lock beside it. One that cannot be looked at is an error naming it, not a name
/// that names nothing.
fn is_runtime_tree(dir: &std::path::Path) -> std::io::Result<bool> {
    match std::fs::symlink_metadata(dir) {
        Ok(meta) => Ok(meta.is_dir()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(super::gc::unreadable(dir, e)),
    }
}

/// What stands in for a tree's project path when there is none to show. A marker that cannot be
/// read is not an absent one: the project exists, and only its path is unknown.
fn no_project_path(state: &str) -> &'static str {
    if state == super::gc::TreeState::Unreadable.label() {
        "marker unreadable"
    } else {
        "no marker"
    }
}

/// The realized nix store roots of a project tree, grouped by backend, for `sbx projects show`.
#[derive(serde::Serialize, Default)]
struct StoreRootsView {
    /// `nix:` packages and hole provisions — the gcroot names that are not a prebuilt build output.
    nix: Vec<String>,
    /// `deb:` build outputs (the `deb-` gcroots, prefix stripped).
    deb: Vec<String>,
    /// `appimage:` build outputs (the `appimage-` gcroots, prefix stripped).
    appimage: Vec<String>,
    /// `tarball:` build outputs (the `tarball-` gcroots, prefix stripped).
    tarball: Vec<String>,
    /// `binary:` build outputs (the `binary-` gcroots, prefix stripped).
    binary: Vec<String>,
}

/// A mise tool realized in the project's own home, for `sbx projects show`.
#[derive(serde::Serialize)]
struct ProjToolView {
    /// The on-disk (munged) tool directory name.
    name: String,
    versions: Vec<String>,
}

/// A declared item the project has not realized yet — `sbx projects show`'s "declared but not built"
/// section — distinguishing an untrusted `withheld` item (a launch would not provision it) from a
/// trusted one simply not built yet (an offline first launch equips it).
#[derive(serde::Serialize)]
struct UnbuiltView {
    /// `nix`/`deb`/`appimage`/`flake`/`mise` for a `[packages]` backend, or `nix tool`/`mise tool`
    /// for a mise `[tools]` entry.
    kind: String,
    locator: String,
    withheld: bool,
    /// Whether it is a `nix:` tool whose name or version names nothing to build: no launch builds it
    /// until the declaration is fixed.
    malformed: bool,
}

/// The nixpkgs channel/revision a project resolves against, for `sbx projects show`.
#[derive(serde::Serialize)]
struct NixpkgsView {
    source: String,
    rev: String,
    /// `true` when the tree carries its own pin, `false` when it tracks the global channel.
    per_project: bool,
}

/// The entries `sbx projects show` could not read, by the part of the tree they are in.
#[derive(Default)]
struct UnreadParts {
    store: u64,
    home: u64,
    apps: u64,
    other: u64,
}

/// The `sbx projects show` model — serialized directly for `--json`.
#[derive(serde::Serialize)]
struct ProjectShowView {
    id: String,
    state: &'static str,
    /// The canonical project path the tree belongs to, when it carries a marker.
    project: Option<String>,
    last_used: String,
    total_bytes: u64,
    /// The store paths seeded from the shared store ([`super::gc::seeded_store`]), the ones built
    /// here included; the store's own database and roots count under `other_bytes`.
    store_bytes: u64,
    home_bytes: u64,
    /// What the apps launched here keep in this tree: the mise pool of a global one, whose home is
    /// under `<data>/apps`, and the home of one scoped to the project.
    apps_bytes: u64,
    other_bytes: u64,
    /// What the tree's store holds that the shared store does not, so what the store really adds to
    /// this tree rather than reads from the seed.
    store_built_here_bytes: u64,
    /// Everything the tree holds except the seeded part of its store: what removing it would
    /// actually have to give back.
    own_bytes: u64,
    /// The entries of the tree that could not be read, whose bytes the figures lack.
    unreadable: u64,
    /// Which figures those entries are missing from, for the text page to give each as a minimum.
    #[serde(skip)]
    unread_parts: UnreadParts,
    nixpkgs: Option<NixpkgsView>,
    store_roots: StoreRootsView,
    mise_tools: Vec<ProjToolView>,
    unbuilt: Vec<UnbuiltView>,
    /// The files the project's declarations are read from that could not be read, each with why:
    /// what they declare is unknown, so `unbuilt` may not be all of it.
    unread: Vec<String>,
    /// What reading the project's configuration warned of, also written to stderr. A declaration
    /// that is refused is named there alone, so with any of them `unbuilt` may not be all of it.
    warnings: Vec<String>,
    /// Whether the project directory still exists, so its declared config could be read (a dead tree
    /// shows realized state only — there is nothing left to compare against).
    config_available: bool,
}

/// Show one project runtime tree's realized-on-disk detail — `sbx projects show <id>`. Reports the
/// tree's state and size (broken down store/home/other), the nixpkgs pin it resolves against, the
/// store roots realized in its (shared) store grouped by backend, the mise tools in its own home,
/// and — when the project directory still exists — the project's declared packages/tools that are
/// **not** built yet (an untrusted one flagged `withheld`). Read-only: no sandbox, no nix, no
/// network. The counterpart of `sbx app show` for a project rather than an app.
pub(crate) fn projects_show(id: &str, json: bool, pal: &crate::style::Palette) -> ExitCode {
    let layout = match crate::layout_or_fail() {
        Ok(l) => l,
        Err(code) => return code,
    };
    // The same guard `sbx projects rm` applies before its own `join`, and for the same reason a
    // read verb still needs it: `Path::join` replaces the base with an absolute argument and walks
    // out of it for a `../`, so `sbx projects show /etc` sized and read `/etc` and reported it as a
    // runtime tree. Nothing is written here, which is why this is a guard against answering about
    // the wrong directory rather than against destroying one — but the two verbs take the same
    // argument and should not disagree about what it may be.
    if !super::gc::is_safe_tree_id(id) {
        crate::diag::error(&format!(
            "sbx projects show: invalid project id `{}` — expected a single tree name \
             (an id `sbx projects` lists), not a path.",
            crate::diag::visible(id)
        ));
        return ExitCode::from(2);
    }
    let dir = layout.data_dir().join("projects").join(id);
    match is_runtime_tree(&dir) {
        Ok(true) => {}
        Ok(false) => {
            crate::diag::error(&format!(
                "sbx projects show: no runtime tree `{}` — run `sbx projects list` to see them.",
                crate::diag::visible(id)
            ));
            // A name that names nothing is a usage error, the exit every verb gives it.
            return ExitCode::from(2);
        }
        Err(e) => {
            crate::diag::error(&format!("sbx projects show: {e}."));
            return ExitCode::FAILURE;
        }
    }
    let view = match project_show(&layout, id, &dir) {
        Ok(view) => view,
        Err(code) => return code,
    };
    for w in &view.warnings {
        crate::diag::warn_config(w);
    }
    if json {
        if let Err(code) = crate::print_json("projects show", &view) {
            return code;
        }
        return ExitCode::SUCCESS;
    }
    crate::cli::print_document(&render_project_show(&view, pal));
    ExitCode::SUCCESS
}

/// What [`projects_show`] shows of tree `id`, whose directory is `dir`. An error is already said.
fn project_show(
    layout: &crate::store::Layout,
    id: &str,
    dir: &Path,
) -> Result<ProjectShowView, ExitCode> {
    use crate::config::Backend;

    let data = layout.data_dir();
    let live_ids = registry_or_note(super::launch::session_housekeeping(layout), "projects show");
    let class = super::gc::classify_tree(dir, live_ids.as_ref());

    // One walk for all three figures: the seeded store paths and `home` are inside the tree, so
    // sizing them separately visited every one of their inodes twice. The store part is its seeded
    // paths alone ([`super::gc::seeded_store`]); the store's own database and roots under `nix/var`
    // are the tree's, and land in `other`.
    let (total, parts) = super::gc::tree_usage_parts(
        dir,
        &[
            super::gc::seeded_store(dir),
            dir.join("home"),
            dir.join("apps"),
        ],
    );
    let (total_bytes, store_bytes, home_bytes, apps_bytes) =
        (total.bytes, parts[0].bytes, parts[1].bytes, parts[2].bytes);
    let other_bytes = total_bytes
        .saturating_sub(store_bytes)
        .saturating_sub(home_bytes)
        .saturating_sub(apps_bytes);
    let unread_parts = UnreadParts {
        store: parts[0].unreadable,
        home: parts[1].unreadable,
        apps: parts[2].unreadable,
        other: total
            .unreadable
            .saturating_sub(parts.iter().map(|part| part.unreadable).sum()),
    };
    // The store is seeded from the shared one path for path. Where it was reflinked, reporting it
    // as part of what the tree costs counts the seed against the tree, and what the tree adds is
    // what was built into it; where it was copied, every byte is the tree's.
    // One probe for both figures: the shared store's names are read once, and the built-here paths
    // walked once.
    let reclaim = super::gc::Reclaim::for_layout(layout);
    let store_built_here_bytes = reclaim.built_here(dir);
    let own_bytes = reclaim.given_figures(dir, total_bytes, store_bytes, store_built_here_bytes);

    // Realized signals, read once from the tree. One that is there and cannot be read is not one
    // with nothing in it: every declared package or tool would read as not built.
    let shown_id = crate::diag::visible(id);
    let unshown = |e: std::io::Error, what: &str| {
        crate::diag::error(&format!(
            "sbx projects show: {e}, so {what} cannot be shown"
        ));
        ExitCode::FAILURE
    };
    let not_built = |e| unshown(e, &format!("what tree `{shown_id}` has built"));
    let gcroots = super::inspect::gcroot_names(data, id).map_err(not_built)?;
    // What the project's own launch built answers for what the project declares; an app's launch
    // roots apart, under names it may give other programs, and is only listed.
    let gcroot_set: std::collections::BTreeSet<&str> =
        gcroots.project.iter().map(String::as_str).collect();
    let tools_locked = super::inspect::nix_tools_locked(dir).map_err(not_built)?;
    let home_tools = super::inspect::mise_installed(&dir.join("home"));
    let nixpkgs = super::inspect::nixpkgs_pin(dir, data)
        .map_err(|e| unshown(e, &format!("the nixpkgs pin of tree `{shown_id}`")))?
        .map(|(source, rev, per_project)| NixpkgsView {
            source,
            rev,
            per_project,
        });

    // Group the store roots: a prefixed gcroot is a prebuilt build output of that backend;
    // everything else is a `nix:` package (or a hole provision realized into the shared store).
    //
    // Every prefix the realized-signal match below looks for is listed here. Two of them were not,
    // so a `tarball:` or `binary:` package's gcroot fell through to the `nix` bucket and `sbx
    // projects show` reported it as a `nix:` package the project does not declare.
    let mut store_roots = StoreRootsView::default();
    for name in &gcroots.all {
        let prefixed = [
            ("deb-", &mut store_roots.deb),
            ("appimage-", &mut store_roots.appimage),
            ("tarball-", &mut store_roots.tarball),
            ("binary-", &mut store_roots.binary),
        ]
        .into_iter()
        .find_map(|(prefix, into)| name.strip_prefix(prefix).map(|rest| (rest, into)));
        match prefixed {
            Some((rest, into)) => into.push(rest.to_string()),
            None => store_roots.nix.push(name.clone()),
        }
    }

    let mise_tools: Vec<ProjToolView> = home_tools
        .iter()
        .map(|t| ProjToolView {
            name: t.label().to_string(),
            versions: super::inspect::concrete_versions(t),
        })
        .collect();

    // "Declared but not built": the project's own declared packages + mise tools that no realized
    // signal accounts for. Only computable when the project directory still exists (a dead tree has
    // no config to read). Untrusted declarations read `withheld` — a launch would not provision them.
    let project = class.project_path.as_ref().map(|p| p.display().to_string());
    let config_available = class
        .project_path
        .as_deref()
        .map(Path::is_dir)
        .unwrap_or(false);
    let mut unbuilt = Vec::new();
    let mut unread = Vec::new();
    let mut warnings = Vec::new();
    if let Some(ppath) = class.project_path.as_deref().filter(|p| p.is_dir()) {
        let resolved = crate::config::load(ppath);
        // Folded: the global config's reason keeps the parser's drawing, over several lines.
        unread.extend(resolved.unread_layers().map(crate::diag::one_line));
        for pkg in &resolved.packages {
            let realized = match &pkg.backend {
                Backend::Mise(token) => home_tools.iter().any(|t| t.is(token)),
                Backend::Nix(_) => gcroot_set.contains(pkg.name.as_str()),
                Backend::Deb(_) | Backend::DebResolve { .. } => {
                    gcroot_set.contains(format!("deb-{}", pkg.name).as_str())
                }
                Backend::AppImage(_) | Backend::AppImageResolve { .. } => {
                    gcroot_set.contains(format!("appimage-{}", pkg.name).as_str())
                }
                Backend::Tarball(_) | Backend::TarballResolve { .. } => {
                    gcroot_set.contains(format!("tarball-{}", pkg.name).as_str())
                }
                Backend::Binary(_) | Backend::BinaryResolve { .. } => {
                    gcroot_set.contains(format!("binary-{}", pkg.name).as_str())
                }
                // A remote `flake:` builds host-side under a bare-`<name>` data-dir gcroot, like
                // `nix:`; an inline `[flakes.<name>]` builds in-cage and lands a warm out-link in the
                // project home, so the home out-link is its realized signal.
                Backend::Flake(_) => gcroot_set.contains(pkg.name.as_str()),
                Backend::FlakeInline { .. } => {
                    super::inspect::flake_built(&dir.join("home"), &pkg.name).is_some()
                }
            };
            if !realized {
                unbuilt.push(UnbuiltView {
                    kind: pkg.backend.label().to_string(),
                    locator: format!("{} = {}", pkg.name, pkg.backend.locator()),
                    withheld: pkg.state != crate::trust::TrustState::Trusted,
                    malformed: false,
                });
            }
        }
        warnings = resolved.warnings;
        // Declared mise `[tools]`: a `nix:` tool is host-provisioned, recorded in tools.lock; any
        // other backend is auto-equipped in-cage into the project home. Both are trusted-only, and
        // a withheld tool is one the (untrusted) mise config would not have provisioned.
        if let Some(mise) = resolved.mise.as_ref() {
            let mise_trusted = mise.state == crate::trust::TrustState::Trusted;
            let declared = super::nixhub::parse_nix_tools(&mise.files);
            unread.extend(
                declared
                    .unparsed
                    .iter()
                    .map(|file| format!("{file}: cannot be read as a mise file")),
            );
            // No file travels when one the project's trust covers could not be read.
            if mise.files.is_empty() {
                unread.push(format!(
                    "{}: left unread, as the trust of the project cannot be verified",
                    mise.name
                ));
            }
            for tool in &declared.nix {
                if !tools_locked.contains_key(&tool.pkg) {
                    unbuilt.push(UnbuiltView {
                        kind: "nix tool".to_string(),
                        locator: format!("nix:{} = {}", tool.pkg, tool.version),
                        withheld: !mise_trusted,
                        malformed: false,
                    });
                }
            }
            for token in declared.malformed {
                unbuilt.push(UnbuiltView {
                    kind: "nix tool".to_string(),
                    locator: token,
                    withheld: false,
                    malformed: true,
                });
            }
            for tool in &declared.non_nix {
                if !home_tools.iter().any(|t| t.is(&tool.token)) {
                    unbuilt.push(UnbuiltView {
                        kind: "mise tool".to_string(),
                        locator: format!("{} = {}", tool.token, tool.version),
                        withheld: !mise_trusted,
                        malformed: false,
                    });
                }
            }
        }
    }

    Ok(ProjectShowView {
        id: id.to_string(),
        state: class.state.label(),
        project,
        last_used: crate::paths::civil_date(class.last_used),
        total_bytes,
        store_bytes,
        home_bytes,
        apps_bytes,
        other_bytes,
        store_built_here_bytes,
        own_bytes,
        unreadable: total.unreadable,
        unread_parts,
        nixpkgs,
        store_roots,
        mise_tools,
        unbuilt,
        unread,
        warnings,
        config_available,
    })
}

/// Render the `sbx projects show` model — a pure presenter (every color span is empty under a
/// non-terminal, so captured output is the plain text the tests pin).
fn render_project_show(v: &ProjectShowView, pal: &crate::style::Palette) -> String {
    use std::fmt::Write;
    let (h, n, ok, warn, dim, r) = (pal.head, pal.name, pal.ok, pal.warn, pal.dim, pal.reset);
    let mut s = String::new();
    // Written out: the id is a directory's name under the data directory, the nixpkgs pin is read
    // from a lock file in the tree, and a store root is a file's name under the gcroots.
    let _ = writeln!(
        s,
        "{h}project{r} {n}{}{r}  {}",
        crate::diag::visible(&v.id),
        v.state
    );
    match &v.project {
        // Read from the tree's marker: a directory name is any bytes, so it is written escaped, as
        // `sbx config show` writes a value. `--json` keeps the bytes.
        Some(p) => {
            let _ = writeln!(s, "  path:     {}", crate::diag::visible(p));
        }
        None => {
            let _ = writeln!(
                s,
                "  path:     {dim}({} — project path unknown){r}",
                no_project_path(v.state)
            );
        }
    }
    let _ = writeln!(s, "  last:     {dim}{}{r}", v.last_used);
    let _ = writeln!(
        s,
        "  disk:     {} own  {dim}(apps {} · home {} · other {}){r}",
        super::gc::human_bytes_read(v.own_bytes, v.unreadable),
        super::gc::human_bytes_read(v.apps_bytes, v.unread_parts.apps),
        super::gc::human_bytes_read(v.home_bytes, v.unread_parts.home),
        super::gc::human_bytes_read(v.other_bytes, v.unread_parts.other),
    );
    let _ = writeln!(
        s,
        "            {dim}store {}, seeded from the shared store ({} built here){r}",
        super::gc::human_bytes_read(v.store_bytes, v.unread_parts.store),
        super::gc::human_bytes_read(v.store_built_here_bytes, v.unread_parts.store),
    );
    if v.unreadable > 0 {
        let line = crate::cli::store::unread_line(v.unreadable, "these figures", pal);
        let _ = writeln!(s, "            {line}");
    }
    match &v.nixpkgs {
        Some(np) => {
            let scope = if np.per_project {
                "per-project pin"
            } else {
                "global channel"
            };
            let _ = writeln!(
                s,
                "  nixpkgs:  {} @ {}  {dim}({scope}){r}",
                crate::diag::visible(&np.source),
                crate::diag::visible(&np.rev)
            );
        }
        None => {
            let _ = writeln!(s, "  nixpkgs:  {dim}(no lock recorded){r}");
        }
    }
    // Store roots realized in the (shared) per-project store.
    let roots_empty = v.store_roots.nix.is_empty()
        && v.store_roots.deb.is_empty()
        && v.store_roots.appimage.is_empty()
        && v.store_roots.tarball.is_empty()
        && v.store_roots.binary.is_empty();
    if roots_empty {
        let _ = writeln!(s, "  store roots: {dim}none{r}");
    } else {
        let _ = writeln!(
            s,
            "  store roots {dim}(built in this project's store, shared by its apps):{r}"
        );
        let mut row = |label: &str, items: &[String]| {
            if !items.is_empty() {
                let _ = writeln!(
                    s,
                    "    {label:<9} {n}{}{r}",
                    crate::diag::visible(&items.join(", "))
                );
            }
        };
        row("nix", &v.store_roots.nix);
        row("deb", &v.store_roots.deb);
        row("appimage", &v.store_roots.appimage);
        row("tarball", &v.store_roots.tarball);
        row("binary", &v.store_roots.binary);
    }
    // mise tools in the project's own home.
    if !v.mise_tools.is_empty() {
        let _ = writeln!(s, "  mise tools {dim}(project home):{r}");
        for t in &v.mise_tools {
            let versions = t.versions.join(", ");
            let suffix = if versions.is_empty() {
                String::new()
            } else {
                format!("  {dim}{versions}{r}")
            };
            let _ = writeln!(s, "    {n}{}{r}{suffix}", t.name);
        }
    }
    // Declared-but-not-built (the useful direction of declared-vs-installed).
    if !v.config_available {
        // A recorded path that names nothing is a project that is gone; no recorded path is a
        // project that cannot be named, which says nothing about whether it still exists.
        let why = if v.project.is_some() {
            "project directory is gone"
        } else {
            "project path unknown"
        };
        let _ = writeln!(s, "  {dim}({why} — showing realized state only){r}");
    } else if v.unbuilt.is_empty() && v.unread.is_empty() {
        // A refused declaration is in what the load warned of and in no list here, so with any
        // warning the claim stops at what was read.
        let _ = match v.warnings.len() {
            0 => writeln!(
                s,
                "  declared: {ok}all declared packages/tools are built{r}"
            ),
            count => writeln!(
                s,
                "  declared: all packages/tools read are built ({warn}{count} warning{}{r} on \
                 stderr)",
                if count == 1 { "" } else { "s" }
            ),
        };
    } else {
        if !v.unbuilt.is_empty() {
            let _ = writeln!(s, "  declared but not built:");
        }
        for u in &v.unbuilt {
            let (tag, hue) = if u.malformed {
                ("ignored (malformed `nix:` name or version)", warn)
            } else if u.withheld {
                ("withheld (untrusted — run `sbx trust`)", warn)
            } else {
                ("not built yet", dim)
            };
            // The locator of a mise tool is the project's `[tools]` key and version, read whether
            // or not the project is trusted and held to no charset: written as `config show` writes
            // a value, escaped and not cut. `--json` keeps the bytes.
            let _ = writeln!(
                s,
                "    {n}{}{r} {}  {hue}{tag}{r}",
                u.kind,
                crate::diag::visible(&u.locator)
            );
        }
        if !v.unread.is_empty() {
            let _ = writeln!(s, "  not read, so what is declared there is unknown:");
        }
        for file in &v.unread {
            let _ = writeln!(s, "    {warn}{}{r}", crate::diag::visible(file));
        }
    }
    s
}

/// List the per-project runtime trees — `sbx projects` / `sbx projects list`. A read-only overview
/// (richer than `sbx path`'s projects section: it adds each tree's on-disk size), in aligned text
/// or `--json`.
pub(crate) fn projects_list(json: bool, pal: &crate::style::Palette) -> ExitCode {
    let layout = match crate::layout_or_fail() {
        Ok(l) => l,
        Err(code) => return code,
    };
    let rows = match collect_project_trees(&layout) {
        Ok(rows) => rows,
        Err(e) => {
            crate::diag::error(&format!(
                "sbx projects: {e}, so the trees in {} cannot be listed.",
                crate::diag::visible_path(&layout.data_dir().join("projects"))
            ));
            return ExitCode::FAILURE;
        }
    };

    if json {
        if let Err(code) = crate::print_json("projects", &rows) {
            return code;
        }
        return ExitCode::SUCCESS;
    }

    let (h, n, dim, r) = (pal.head, pal.name, pal.dim, pal.reset);
    if rows.is_empty() {
        outln!("{h}sbx projects{r} {dim}— no per-project runtime trees.{r}");
        return ExitCode::SUCCESS;
    }
    let total: u64 = rows.iter().map(|row| row.own_bytes).sum();
    let apparent: u64 = rows.iter().map(|row| row.bytes).sum();
    let unreadable: u64 = rows.iter().map(|row| row.unreadable).sum();
    outln!(
        "{h}sbx projects{r} {dim}({} tree(s), {} own, {} counting the seeded stores){r}",
        rows.len(),
        super::gc::human_bytes_read(total, unreadable),
        super::gc::human_bytes_read(apparent, unreadable)
    );
    let state_w = rows.iter().map(|row| row.state.len()).max().unwrap_or(0);
    let size_w = rows.iter().map(|row| row.size.len()).max().unwrap_or(0);
    for row in &rows {
        let state = format!("{:<state_w$}", row.state);
        let size = format!("{:>size_w$}", row.size);
        let mark = if row.current {
            format!("  {n}*{r}")
        } else {
            String::new()
        };
        // Read from the tree's marker: a directory name is any bytes, so it is written escaped, as
        // `sbx config show` writes a value. `--json` keeps the bytes.
        let path = row.project.as_deref().map_or_else(
            || format!("({})", no_project_path(row.state)),
            crate::diag::visible,
        );
        outln!(
            "  {n}{id}{r}  {state}  {size}  {dim}{last}{r}  {path}{mark}",
            // Written out: the id is a directory's name under the data directory.
            id = crate::diag::visible(&row.id),
            last = row.last_used,
        );
    }
    if unreadable > 0 {
        let line = crate::cli::store::unread_line(unreadable, "these figures", pal);
        outln!("{line}");
    }
    outln!(
        "{}",
        crate::style::dim_prose(
            &format!(
                "the size column is what a tree holds on its own: the blocks its seeded store \
                 shares with the shared one are left out of it, because removing the tree does \
                 not free them. Of what is left, {} remove one with \
                 `sbx projects rm <id>`; sweep dead trees with `sbx projects rm --dead --yes`.",
                super::SIZE_CAVEAT
            ),
            pal
        )
    );
    ExitCode::SUCCESS
}

/// Decide whether `sbx projects rm` applies the removal or only previews it. A *targeted* removal
/// (ids named, no bulk selector) applies immediately — naming the id is the intent, like `rm`; a
/// *bulk* selector (`--dead`/`--markerless`) previews by default and requires `--yes`. `--dry-run`
/// forces a preview, `--yes` forces apply; the two together are contradictory (`None`).
pub(crate) fn rm_apply(targeted: bool, bulk: bool, dry_run: bool, yes: bool) -> Option<bool> {
    if dry_run && yes {
        return None;
    }
    if dry_run {
        return Some(false);
    }
    if yes {
        return Some(true);
    }
    Some(targeted && !bulk)
}

/// Why `sbx projects rm <id>` refuses `id` as the tree of the current working directory — deleting
/// the store and home you are standing in — unless `--force` overrides it, or `None` when it does
/// not. `current` is [`crate::current_project_identity`]: a working directory that cannot be
/// resolved is a current project that cannot be ruled out, so it refuses too, naming why.
fn rm_refuses_current(id: &str, current: &Result<String, String>, force: bool) -> Option<String> {
    if force {
        return None;
    }
    match current {
        Ok(current) if current == id => Some(format!(
            "sbx projects rm: `{id}` is the current project — refusing without `--force`."
        )),
        Ok(_) => None,
        Err(why) => Some(format!(
            "sbx projects rm: cannot tell whether `{}` is the current project ({why}) — \
             refusing without `--force`.",
            crate::diag::visible(id)
        )),
    }
}

/// Remove named project trees and/or sweep the dead/markerless ones — `sbx projects rm`. Each named
/// id is reaped through the shared [`super::gc::reap_one`] (no deadness proof — naming the id is the
/// proof), the bulk selectors through [`reap_dead_trees`]; a live-held tree is always refused, and
/// the current project is refused without `--force`, and left by the bulk selectors. `apply` gates the actual deletion (a preview
/// otherwise). With `--gc`, the shared-store collection runs after a real removal to reclaim the
/// now-orphaned closures. Pure host-side filesystem work (bar the optional `--gc`) — no sandbox.
#[allow(clippy::too_many_arguments)]
pub(crate) fn projects_rm(
    ids: &[String],
    dead: bool,
    markerless: bool,
    apply: bool,
    do_gc: bool,
    force: bool,
    pal: &crate::style::Palette,
) -> ExitCode {
    let (h, n, ok, warn, dim, r) = (pal.head, pal.name, pal.ok, pal.warn, pal.dim, pal.reset);
    // Every id is read before anything else is: a path-shaped one is a usage error, the exit `show`
    // gives it, and it stops the batch before any tree goes, as `sbx app rm` stops on a name it
    // cannot take. Checked only when the loop below reached it, it would cost the trees named ahead
    // of it and read as a removal that failed. `Path::join` replaces the base with an absolute id
    // and walks out of it for a `../`, which is what the check stands between.
    let misnamed: Vec<&String> = ids
        .iter()
        .filter(|id| !super::gc::is_safe_tree_id(id))
        .collect();
    if !misnamed.is_empty() {
        for id in misnamed {
            crate::diag::error(&format!(
                "sbx projects rm: invalid project id `{}` — expected a single tree name \
                 (an id `sbx projects` lists), not a path.",
                crate::diag::visible(id)
            ));
        }
        return ExitCode::from(2);
    }
    let layout = match crate::layout_or_fail() {
        Ok(l) => l,
        Err(code) => return code,
    };
    // Read once for the whole batch, and fail closed for all of it — the rule `sbx app rm --purge`
    // and `sbx app prune` already apply. This verb's only action is to delete a project's own home
    // and store, and there is exactly one gate between an id and that removal: `reap_one` refuses an
    // id this set holds. A registry that could not be read leaves no gate at all, and the bulk
    // selectors below reach the same removal through the same set.
    //
    // Read for the applying form only. A preview deletes nothing, so it stays available on a host
    // whose registry cannot be read — which is where a user goes looking for what happened — and it
    // says outright that it could not tell a held tree from a free one: `None`, and no tree it
    // names is presented as free.
    let live_ids = match super::launch::session_housekeeping(&layout) {
        Ok(ids) => Some(ids),
        Err(e) if apply => {
            crate::diag::error(&format!(
                "sbx projects rm: cannot read the session registry ({e}) — refusing to remove, \
                 because a live session holding one of these trees cannot be ruled out."
            ));
            crate::diag::hint(
                "       re-run with `--dry-run` to see what would go, or fix the data directory's \
                 permissions",
            );
            return ExitCode::FAILURE;
        }
        Err(e) => {
            crate::diag::error(&format!(
                "sbx projects rm: cannot read the session registry ({e}) — this preview cannot tell \
                 a tree a session holds from a free one."
            ));
            None
        }
    };
    let unread = std::collections::BTreeSet::new();
    let current = crate::current_project_identity();
    let projects_dir = layout.data_dir().join("projects");
    // Probed once for every id named, before any removal: what each gives back is sized first.
    let reclaim = super::gc::Reclaim::for_layout(&layout);
    let mut had_error = false;
    let mut absent = false;
    let no_tree = |id: &str| {
        crate::diag::error(&format!(
            "sbx projects rm: no project tree for id `{}` under {}.",
            crate::diag::visible(id),
            crate::diag::visible_path(&projects_dir)
        ))
    };

    for id in ids {
        // Guard the tree you are standing in: an idle current project is not `Live`, so naming its
        // exact id would delete the store and home of this very directory. `--force` is the opt-in.
        if let Some(refusal) = rm_refuses_current(id, &current, force) {
            crate::diag::error(&refusal);
            had_error = true;
            continue;
        }
        // Applied, the removal holds the project's store lock exclusive, as `sbx gc` does, and reads
        // the registry only once it holds it: a launch still provisioning holds that lock shared
        // until its session is recorded, so a registry read before it cannot see that launch, and a
        // launch that comes later waits for the removal. Taken only on a tree that is a directory
        // in its own right, since taking it creates the lock file in it. A tree another removal
        // took while this waited is gone, and is reported so without being looked at unlocked: a
        // launch can have set it up again since.
        let mut held = None;
        let is_tree = match is_runtime_tree(&projects_dir.join(id)) {
            Ok(is_tree) => is_tree,
            Err(e) => {
                crate::diag::error(&format!("sbx projects rm: {e} — not removing it."));
                had_error = true;
                continue;
            }
        };
        if apply && is_tree {
            let locked = crate::sandbox::projectstore::lock_project_store(&layout, id, &|lock| {
                crate::diag::note(&format!(
                    "waiting for the project's store lock `{}`, which a launch of the project \
                     holds until its session is recorded, and `sbx upgrade` while it writes one \
                     of the project's locks",
                    crate::diag::visible_path(lock)
                ))
            });
            let locked = match locked {
                Ok(Some(lock)) => Ok(lock),
                Ok(None) => {
                    no_tree(id);
                    absent = true;
                    continue;
                }
                Err(e) => Err(format!("cannot lock its store: {e}")),
            };
            match locked.and_then(|lock| {
                super::launch::session_housekeeping(&layout)
                    .map(|ids| (lock, ids))
                    .map_err(|e| format!("cannot read the session registry: {e}"))
            }) {
                Ok(both) => held = Some(both),
                Err(e) => {
                    crate::diag::error(&format!(
                        "sbx projects rm: project tree `{}`: {e} — refusing to remove it.",
                        crate::diag::visible(id)
                    ));
                    had_error = true;
                    continue;
                }
            }
        }
        let live = held
            .as_ref()
            .map_or(live_ids.as_ref().unwrap_or(&unread), |(_, ids)| ids);
        match super::gc::reap_one(&projects_dir, id, live, apply, &|dir| reclaim.bytes(dir)) {
            super::gc::ReapOneOutcome::NotFound => {
                no_tree(id);
                absent = true;
            }
            super::gc::ReapOneOutcome::Live => {
                crate::diag::error(&format!(
                    "sbx projects rm: project tree `{id}` is held by a live session — \
                     stop it first with `sbx session stop` (`sbx session ls` names the pid), \
                     then `sbx projects rm {id}`."
                ));
                had_error = true;
            }
            super::gc::ReapOneOutcome::Tree { dir, bytes } => {
                let verb = if apply {
                    format!("{ok}removed{r}")
                } else if live_ids.is_some() {
                    format!("{dim}removable{r}")
                } else {
                    format!("{warn}removable unless a session holds it{r}")
                };
                // Written out: the id is a directory's name under the data directory, and the path
                // is that directory's.
                outln!(
                    "  {verb}: {n}{}{r} ({})",
                    crate::diag::visible_path(&dir),
                    super::gc::human_bytes(bytes)
                );
                if !apply {
                    let shown = crate::diag::visible(id);
                    let next = if live_ids.is_some() {
                        format!(
                            "{h}sbx projects rm:{r} {n}{shown}{r} removable ({}) — \
                             run `sbx projects rm {shown}` on its own to remove it.",
                            super::gc::human_bytes(bytes)
                        )
                    } else {
                        format!(
                            "{h}sbx projects rm:{r} {n}{shown}{r} removable ({}) unless a session \
                             holds it — `sbx projects rm {shown}` refuses until the session \
                             registry can be read.",
                            super::gc::human_bytes(bytes)
                        )
                    };
                    outln!("{}", crate::style::prose(&next, pal));
                }
            }
            // A recursive delete fails on a tree holding a mount point or a subdirectory another
            // uid owns, and it can fail part-way. Reporting it as removed would state a figure the
            // disk does not agree with, and would hide the one tree that keeps failing by naming
            // it reclaimed on every run.
            super::gc::ReapOneOutcome::Failed { dir, error } => {
                crate::diag::error(&format!(
                    "sbx projects rm: could not remove `{}`: {error}. {}",
                    crate::diag::visible_path(&dir),
                    REMOVAL_CUT_SHORT
                ));
                had_error = true;
            }
        }
    }

    if (dead || markerless)
        && !reap_dead_trees(
            &layout,
            live_ids.as_ref(),
            dead,
            markerless,
            apply,
            (!force).then_some(&current),
            pal,
        )
    {
        had_error = true;
    }

    if do_gc {
        if apply {
            super::launch::shared_store_gc(&layout, true, false, pal);
        } else {
            crate::diag::error_in(
                crate::diag::Hue::Dim,
                "sbx projects rm: --gc runs the shared-store collection only when the removal \
                 is applied (add --yes, or drop --dry-run).",
            );
        }
    }

    // An id with no tree under it is a usage error (2); a removal refused or failed is a run that
    // failed (1), and it is the one that says so when a batch holds both.
    if had_error {
        ExitCode::FAILURE
    } else if absent {
        ExitCode::from(2)
    } else {
        ExitCode::SUCCESS
    }
}

#[cfg(test)]
mod projects_rm_tests {
    use super::{rm_apply, rm_refuses_current};

    #[test]
    fn a_named_id_applies_immediately_but_a_bulk_selector_previews() {
        // Pure targeted: apply now.
        assert_eq!(rm_apply(true, false, false, false), Some(true));
        // Bulk selector present: preview by default (needs --yes).
        assert_eq!(rm_apply(false, true, false, false), Some(false));
        assert_eq!(rm_apply(true, true, false, false), Some(false));
    }

    #[test]
    fn dry_run_and_yes_override_the_default_and_conflict_together() {
        assert_eq!(rm_apply(true, false, true, false), Some(false)); // --dry-run wins over targeted
        assert_eq!(rm_apply(false, true, false, true), Some(true)); // --yes applies a bulk sweep
        assert_eq!(rm_apply(true, false, true, true), None); // contradictory
    }

    #[test]
    fn the_current_project_tree_is_refused_unless_forced() {
        let here = |id: &str| Ok::<String, String>(id.to_string());
        // The id matches the cwd's tree: refuse without --force, allow with it.
        assert!(rm_refuses_current("abc", &here("abc"), false).is_some());
        assert!(rm_refuses_current("abc", &here("abc"), true).is_none());
        // A different tree never guards.
        assert!(rm_refuses_current("abc", &here("def"), false).is_none());
        // An unresolvable cwd is a current project that cannot be ruled out: refused, naming why,
        // unless forced.
        let unknown = Err("`/gone` cannot be resolved: No such file or directory".to_string());
        let refusal = rm_refuses_current("abc", &unknown, false).expect("refused");
        assert!(
            refusal.contains("/gone") && refusal.contains("--force"),
            "{refusal}"
        );
        assert!(rm_refuses_current("abc", &unknown, true).is_none());
    }

    /// A removal of a project's tree waits for a writer of one of the tree's locks, which
    /// `sbx upgrade` writes under the lock's writer guard alone, rather than take the guard's file
    /// from under it and leave the next writer to be granted one made anew.
    #[test]
    fn a_removal_leaves_a_lock_writer_in_the_tree_to_finish() {
        use crate::testutil::{EnvVar, TmpDir, env_lock};
        let data = TmpDir::new();
        let _lock = env_lock();
        let _data = EnvVar::set("SBX_DATA_DIR", data.path());
        let layout = crate::store::Layout::from_env().expect("a layout under the fixture root");
        let id = "0123456789abcdef";
        let tree = layout.data_dir().join("projects").join(id);
        std::fs::create_dir_all(tree.join("home")).unwrap();
        let first =
            crate::store::hold_lock_for_write(&layout, &tree.join("tools.lock"), &|_| {}).unwrap();
        let removal = std::thread::spawn(move || {
            super::projects_rm(
                &[id.to_string()],
                false,
                false,
                true,
                false,
                true,
                &crate::style::Palette::plain(),
            )
        });
        std::thread::sleep(std::time::Duration::from_millis(500));
        let guard = tree.join("tools.lock.write-lock");
        let second = crate::sandbox::projectstore::try_flock_at(&guard, true).unwrap();
        drop(first);
        let _ = removal.join().unwrap();
        assert!(
            second.is_none(),
            "a second writer was granted the guard while the first held it"
        );
    }

    /// A removal waits for a launch of the project that still holds its store lock shared — one
    /// still provisioning, whose session the registry does not name yet — rather than deleting the
    /// tree under it, and goes ahead once that launch lets go.
    #[test]
    fn a_removal_waits_for_a_launch_still_provisioning_the_tree() {
        use crate::testutil::{EnvVar, TmpDir, env_lock};
        let data = TmpDir::new();
        let _lock = env_lock();
        let _data = EnvVar::set("SBX_DATA_DIR", data.path());
        let layout = crate::store::Layout::from_env().expect("a layout under the fixture root");
        let id = "0123456789abcdef";
        let tree = layout.data_dir().join("projects").join(id);
        std::fs::create_dir_all(tree.join("home")).unwrap();
        let launch =
            crate::sandbox::projectstore::hold_project_store(&layout, id, &|_| {}).unwrap();
        let removal = std::thread::spawn(move || {
            super::projects_rm(
                &[id.to_string()],
                false,
                false,
                true,
                false,
                true,
                &crate::style::Palette::plain(),
            )
        });
        std::thread::sleep(std::time::Duration::from_millis(500));
        assert!(
            tree.join("home").is_dir(),
            "the tree was removed under a launch still holding its store lock"
        );
        drop(launch);
        let _ = removal.join().unwrap();
        assert!(
            !tree.exists(),
            "the removal went ahead once the launch let go"
        );
    }

    /// A tree whose project a session runs in is listed as live, and stays for as long as it runs:
    /// the home and the store that session runs from are in it. `--force` is for the current
    /// project alone, which this one is as well.
    #[test]
    fn a_tree_a_session_runs_in_is_live_and_is_not_removed() {
        use crate::session::{Kind, Registry, Session, SessionRuntime};
        use crate::testutil::{EnvVar, TmpDir, env_lock};
        let data = TmpDir::new();
        let _lock = env_lock();
        let _data = EnvVar::set("SBX_DATA_DIR", data.path());
        let layout = crate::store::Layout::from_env().expect("a layout under the fixture root");
        let project = std::env::current_dir().unwrap().canonicalize().unwrap();
        let id = crate::current_project_id().expect("the current project");
        let projects = layout.data_dir().join("projects");
        for tree in [&*id, "0123456789abcdef"] {
            std::fs::create_dir_all(projects.join(tree).join("home")).unwrap();
        }
        let session = Session::current(project, Kind::Run, SessionRuntime::Project).unwrap();
        let record = Registry::at(layout.data_dir()).register(&session).unwrap();

        let rows = super::collect_project_trees(&layout).unwrap();
        let told = |tree: &str| {
            let row = rows.iter().find(|row| row.id == tree).expect("a row");
            (row.state, row.current)
        };
        assert_eq!(told(&id), ("live", true));
        assert_eq!(told("0123456789abcdef"), ("markerless", false));

        let removal = || {
            let pal = crate::style::Palette::plain();
            super::projects_rm(
                std::slice::from_ref(&id),
                false,
                false,
                true,
                false,
                true,
                &pal,
            )
        };
        assert_eq!(removal(), std::process::ExitCode::FAILURE);
        assert!(projects.join(&id).join("home").is_dir());
        std::fs::remove_file(record).unwrap();
        assert_eq!(removal(), std::process::ExitCode::SUCCESS);
        assert!(!projects.join(&id).exists());
    }

    /// The sweep's hold on a tree: in use while another holder has its store lock, gone with the
    /// tree, and once held, the sessions read from the registry then, a session recorded since the
    /// sweep's first look among them.
    #[test]
    fn the_sweep_holds_a_tree_by_its_lock_and_the_sessions_read_under_it() {
        use crate::sandbox::projectstore::{Attempt, hold_project_store};
        use crate::testutil::TmpDir;
        let data = TmpDir::new();
        let layout = crate::store::Layout::under(data.path());
        let project = data.path().join("project");
        let id = crate::sandbox::binds::project_id(&project);
        let tree = layout.data_dir().join("projects").join(&id);
        let launch = hold_project_store(&layout, &id, &|_| {}).unwrap();
        assert!(matches!(
            super::sweep_hold(&layout, &tree),
            Ok(Attempt::Busy)
        ));
        drop(launch);
        let session = crate::session::Session::current(
            project,
            crate::session::Kind::Run,
            crate::session::SessionRuntime::Project,
        )
        .unwrap();
        crate::session::Registry::at(layout.data_dir())
            .register(&session)
            .unwrap();
        // Asked again while the lock is busy: a copy a neighbouring test's fork took of it holds it
        // until that fork execs.
        let mut hold = super::sweep_hold(&layout, &tree);
        crate::testutil::once_forks_let_go(|| {
            if matches!(hold, Ok(Attempt::Busy)) {
                hold = super::sweep_hold(&layout, &tree);
            }
            !matches!(hold, Ok(Attempt::Busy))
        });
        match hold {
            Ok(Attempt::Held((_, live))) => assert!(
                live.contains(&id),
                "the session recorded before the lock was taken was not read: {live:?}"
            ),
            _ => panic!("the tree's lock, free, was not held"),
        }
        let elsewhere = layout.data_dir().join("projects").join("0123456789abcdef");
        assert!(matches!(
            super::sweep_hold(&layout, &elsewhere),
            Ok(Attempt::Gone)
        ));
        assert!(
            !elsewhere.exists(),
            "holding a tree that is not there made one"
        );
    }

    /// An applied markerless sweep keeps the tree a launch is setting up, without failing, and
    /// removes it once the launch has let its store lock go.
    #[test]
    fn the_markerless_sweep_keeps_a_tree_a_launch_is_setting_up_until_it_lets_go() {
        use crate::testutil::{EnvVar, TmpDir, env_lock};
        let data = TmpDir::new();
        let _lock = env_lock();
        let _data = EnvVar::set("SBX_DATA_DIR", data.path());
        let layout = crate::store::Layout::from_env().expect("a layout under the fixture root");
        let pal = crate::style::Palette::plain();
        let sweep = || super::projects_rm(&[], false, true, true, false, false, &pal);
        let id = "0123456789abcdef";
        let tree = layout.data_dir().join("projects").join(id);
        let launch =
            crate::sandbox::projectstore::hold_project_store(&layout, id, &|_| {}).unwrap();
        std::fs::create_dir_all(tree.join("home")).unwrap();
        assert_eq!(sweep(), std::process::ExitCode::SUCCESS);
        assert!(
            tree.join("home").is_dir(),
            "the sweep removed a tree a launch held"
        );
        drop(launch);
        // Swept again while the tree is there: a copy a neighbouring test's fork took of the lock
        // holds it until that fork execs, and the sweep passes over a tree in use.
        crate::testutil::once_forks_let_go(|| {
            assert_eq!(sweep(), std::process::ExitCode::SUCCESS);
            !tree.exists()
        });
        assert!(
            !tree.exists(),
            "the sweep kept the tree once the launch let go"
        );
    }

    /// A removal that waited for the store lock behind another removal of the project, while a
    /// launch set the tree up again in between, waits for that launch rather than deleting the tree
    /// under it: the lock the first removal held went with the tree it removed, and is not the one
    /// the launch holds.
    #[test]
    fn a_removal_queued_behind_another_waits_for_the_launch_that_came_between() {
        use crate::testutil::{EnvVar, TmpDir, env_lock};
        let data = TmpDir::new();
        let _lock = env_lock();
        let _data = EnvVar::set("SBX_DATA_DIR", data.path());
        let layout = crate::store::Layout::from_env().expect("a layout under the fixture root");
        let id = "0123456789abcdef";
        let tree = layout.data_dir().join("projects").join(id);
        std::fs::create_dir_all(tree.join("home")).unwrap();
        let first =
            crate::sandbox::projectstore::flock_at(&tree.join("store.lock"), true, None).unwrap();
        let removal = std::thread::spawn(move || {
            super::projects_rm(
                &[id.to_string()],
                false,
                false,
                true,
                false,
                true,
                &crate::style::Palette::plain(),
            )
        });
        // The second removal is then blocked on the lock file the first one holds.
        std::thread::sleep(std::time::Duration::from_millis(500));
        std::fs::remove_dir_all(&tree).unwrap();
        let launch =
            crate::sandbox::projectstore::hold_project_store(&layout, id, &|_| {}).unwrap();
        std::fs::create_dir_all(tree.join("home")).unwrap();
        drop(first);
        std::thread::sleep(std::time::Duration::from_millis(500));
        assert!(
            tree.join("home").is_dir(),
            "the tree a launch set up after the first removal was removed under that launch"
        );
        drop(launch);
        let _ = removal.join().unwrap();
        assert!(
            !tree.exists(),
            "the removal went ahead once the launch let go"
        );
    }

    /// A tree the `--dead` sweep sets out to remove and cannot fails the verb, as a named tree
    /// does: the sweep's report names it, and the exit status agrees with the report.
    #[test]
    fn a_dead_tree_the_sweep_cannot_remove_fails_the_verb() {
        use crate::testutil::{EnvVar, TmpDir, env_lock};
        use std::os::unix::ffi::OsStrExt as _;
        use std::os::unix::fs::PermissionsExt as _;
        let data = TmpDir::new();
        let _lock = env_lock();
        let _data = EnvVar::set("SBX_DATA_DIR", data.path());
        let layout = crate::store::Layout::from_env().expect("a layout under the fixture root");
        let projects = layout.data_dir().join("projects");
        let tree = projects.join("0123456789abcdef");
        std::fs::create_dir_all(&tree).unwrap();
        // Dead: the recorded project directory is gone and the directory that held it is not.
        let gone = data.path().join("gone");
        std::fs::write(
            tree.join(crate::sandbox::projectstore::PROJECT_MARKER),
            gone.as_os_str().as_bytes(),
        )
        .unwrap();
        // The tree's own entry cannot be unlinked from a directory its mode keeps read-only.
        let mode = |m| std::fs::set_permissions(&projects, std::fs::Permissions::from_mode(m));
        mode(0o555).unwrap();
        if std::fs::File::create(projects.join("probe")).is_ok() {
            mode(0o700).unwrap();
            skip_incapable!("running as root, which writes into a directory its mode refuses");
            return;
        }
        let code = super::projects_rm(
            &[],
            true,
            false,
            true,
            false,
            false,
            &crate::style::Palette::plain(),
        );
        mode(0o700).unwrap();
        assert!(tree.is_dir(), "the fixture's removal was expected to fail");
        assert_eq!(code, std::process::ExitCode::FAILURE);
    }

    /// The tree of the working directory's project, one that carries no marker, survives an applied
    /// `--markerless` sweep, and `--force` lifts that as it does for a removal by name.
    #[test]
    fn a_markerless_sweep_leaves_the_current_projects_tree() {
        use crate::testutil::{EnvVar, TmpDir, env_lock};
        let data = TmpDir::new();
        let _lock = env_lock();
        let _data = EnvVar::set("SBX_DATA_DIR", data.path());
        let layout = crate::store::Layout::from_env().expect("a layout under the fixture root");
        let pal = crate::style::Palette::plain();
        let own = crate::current_project_identity().expect("the tests run in a directory");
        let projects = layout.data_dir().join("projects");
        for id in [own.as_str(), "0123456789abcdef"] {
            std::fs::create_dir_all(projects.join(id).join("home")).unwrap();
        }
        let sweep = |force| super::projects_rm(&[], false, true, true, false, force, &pal);
        assert_eq!(sweep(false), std::process::ExitCode::SUCCESS);
        assert!(!projects.join("0123456789abcdef").exists());
        assert!(
            projects.join(&own).join("home").is_dir(),
            "the sweep took the home of the project it was run from"
        );
        assert_eq!(sweep(true), std::process::ExitCode::SUCCESS);
        assert!(!projects.join(&own).exists());
    }

    /// A tree under a `projects/` that cannot be read is not one that does not exist: `show` and a
    /// removal by name fail (1) rather than call the id a wrong one (2).
    #[test]
    fn a_tree_that_cannot_be_looked_at_is_not_a_wrong_id() {
        use crate::testutil::{EnvVar, TmpDir, env_lock};
        use std::os::unix::fs::PermissionsExt as _;
        let data = TmpDir::new();
        let _lock = env_lock();
        let _data = EnvVar::set("SBX_DATA_DIR", data.path());
        let layout = crate::store::Layout::from_env().expect("a layout under the fixture root");
        let pal = crate::style::Palette::plain();
        let id = "0123456789abcdef";
        let show = || super::projects_show(id, false, &pal);
        let rm =
            |apply| super::projects_rm(&[id.to_string()], false, false, apply, false, true, &pal);
        let projects = layout.data_dir().join("projects");
        std::fs::create_dir_all(&projects).unwrap();
        let absent = std::process::ExitCode::from(2);
        assert_eq!([show(), rm(false), rm(true)], [absent; 3]);
        std::fs::create_dir_all(projects.join(id)).unwrap();
        let mode = |m| std::fs::set_permissions(&projects, std::fs::Permissions::from_mode(m));
        mode(0o000).unwrap();
        if std::fs::read_dir(&projects).is_ok() {
            mode(0o700).unwrap();
            skip_incapable!("running as root, which reads a directory its mode refuses");
            return;
        }
        let answers = [show(), rm(false), rm(true)];
        mode(0o700).unwrap();
        assert_eq!(answers, [std::process::ExitCode::FAILURE; 3]);
        assert!(projects.join(id).is_dir());
    }

    /// A `projects/` directory the `--dead` sweep cannot read fails the verb, previewed or applied,
    /// rather than reading as one with nothing to reclaim; one that does not exist yet still sweeps
    /// nothing and succeeds.
    #[test]
    fn an_unreadable_projects_directory_fails_the_dead_sweep() {
        use crate::testutil::{EnvVar, TmpDir, env_lock};
        use std::os::unix::fs::PermissionsExt as _;
        let data = TmpDir::new();
        let _lock = env_lock();
        let _data = EnvVar::set("SBX_DATA_DIR", data.path());
        let layout = crate::store::Layout::from_env().expect("a layout under the fixture root");
        let pal = crate::style::Palette::plain();
        let sweep = |apply| super::projects_rm(&[], true, false, apply, false, false, &pal);
        let projects = layout.data_dir().join("projects");
        assert!(!projects.exists(), "the fixture starts with no projects/");
        assert_eq!(sweep(false), std::process::ExitCode::SUCCESS);
        std::fs::create_dir_all(projects.join("0123456789abcdef")).unwrap();
        let mode = |m| std::fs::set_permissions(&projects, std::fs::Permissions::from_mode(m));
        mode(0o000).unwrap();
        if std::fs::read_dir(&projects).is_ok() {
            mode(0o700).unwrap();
            skip_incapable!("running as root, which reads a directory its mode refuses");
            return;
        }
        let previewed = sweep(false);
        let applied = sweep(true);
        mode(0o700).unwrap();
        assert_eq!(
            previewed,
            std::process::ExitCode::FAILURE,
            "the preview read an unreadable projects/ as empty"
        );
        assert_eq!(
            applied,
            std::process::ExitCode::FAILURE,
            "the applied sweep read an unreadable projects/ as empty"
        );
    }
}

#[cfg(test)]
mod projects_list_tests {
    /// A listing of `projects/` cut short, as std's `ReadDir` ends at its first error, and an entry
    /// whose type cannot be read fail the listing by name, rather than leave the trees behind them
    /// out of it; an entry gone since it was listed is passed over.
    #[test]
    fn a_projects_listing_not_read_whole_fails_by_name() {
        use crate::sandbox::gc::listing_doubles::{listing_cut_in, listing_untyped_at};
        let data = crate::testutil::TmpDir::new();
        let layout = crate::store::Layout::under(data.path());
        let projects = data.path().join("projects");
        for id in ["p1", "p2"] {
            std::fs::create_dir_all(projects.join(id)).unwrap();
        }
        let named = |read: std::io::Result<Vec<super::ProjectTreeView>>, at: &std::path::Path| {
            let place = format!("cannot read {}", crate::diag::visible_path(at));
            match read {
                Ok(rows) => panic!("listed {} trees over {at:?}", rows.len()),
                Err(e) => assert!(e.to_string().contains(&place), "{e}"),
            }
        };
        let ids = |rows: Vec<super::ProjectTreeView>| -> Vec<String> {
            rows.into_iter().map(|row| row.id).collect()
        };
        named(
            super::collect_project_trees_read_by(&layout, listing_cut_in(projects.clone(), 1)),
            &projects,
        );
        let p1 = projects.join("p1");
        let denied = listing_untyped_at(p1.clone(), std::io::ErrorKind::PermissionDenied);
        named(super::collect_project_trees_read_by(&layout, denied), &p1);
        let gone = listing_untyped_at(p1, std::io::ErrorKind::NotFound);
        let rows = super::collect_project_trees_read_by(&layout, gone).unwrap();
        assert_eq!(ids(rows), ["p2"]);
        let rows = super::collect_project_trees(&layout).unwrap();
        assert_eq!(ids(rows), ["p1", "p2"]);
    }

    /// A `projects/` directory that cannot be read fails the listing, rather than reading as a data
    /// directory with no trees in it; one that does not exist yet still lists none.
    #[test]
    fn an_unreadable_projects_directory_fails_the_listing() {
        use crate::testutil::{EnvVar, TmpDir, env_lock};
        use std::os::unix::fs::PermissionsExt as _;
        let data = TmpDir::new();
        let _lock = env_lock();
        let _data = EnvVar::set("SBX_DATA_DIR", data.path());
        let layout = crate::store::Layout::from_env().expect("a layout under the fixture root");
        let pal = crate::style::Palette::plain();
        assert_eq!(
            super::projects_list(true, &pal),
            std::process::ExitCode::SUCCESS
        );
        let projects = layout.data_dir().join("projects");
        std::fs::create_dir_all(projects.join("0123456789abcdef")).unwrap();
        std::fs::set_permissions(&projects, std::fs::Permissions::from_mode(0o000)).unwrap();
        if std::fs::read_dir(&projects).is_ok() {
            std::fs::set_permissions(&projects, std::fs::Permissions::from_mode(0o700)).unwrap();
            skip_incapable!("running as root, which reads a directory its mode refuses");
            return;
        }
        let listed = super::projects_list(true, &pal);
        std::fs::set_permissions(&projects, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert_eq!(listed, std::process::ExitCode::FAILURE);
    }
}

#[cfg(test)]
mod projects_show_tests {
    use super::*;

    /// A view with nothing in it, for a test to fill the one field it is about.
    fn a_view() -> ProjectShowView {
        ProjectShowView {
            id: "p1".into(),
            state: "live",
            project: None,
            last_used: "2026-09-28".into(),
            total_bytes: 0,
            store_bytes: 0,
            home_bytes: 0,
            unreadable: 0,
            unread_parts: UnreadParts::default(),
            apps_bytes: 0,
            other_bytes: 0,
            store_built_here_bytes: 0,
            own_bytes: 0,
            nixpkgs: None,
            store_roots: StoreRootsView::default(),
            mise_tools: vec![],
            unbuilt: vec![],
            unread: vec![],
            warnings: vec![],
            config_available: true,
        }
    }

    /// A project's mise file names its non-`nix:` tools, and `sbx projects show` lists the ones not
    /// built yet, withheld or not. A `[tools]` key is a quoted TOML key, any string, so it reaches
    /// the view carrying whatever the project wrote; the listing writes it as text that drives
    /// nothing, as `sbx config show` writes a config's values.
    #[test]
    fn a_tool_the_project_names_is_listed_as_text_that_drives_nothing() {
        let view = ProjectShowView {
            unbuilt: vec![UnbuiltView {
                kind: "mise tool".into(),
                locator: "npm:P01\u{1b}[7m\nforged\u{202e}X = 1.0".into(),
                withheld: false,
                malformed: false,
            }],
            ..a_view()
        };
        let text = render_project_show(&view, &crate::style::Palette::plain());
        assert!(
            !text
                .chars()
                .any(|c| (c.is_control() && c != '\n') || crate::diag::reorders(c)),
            "{text:?}"
        );
        let line = text
            .lines()
            .find(|l| l.contains("P01"))
            .unwrap_or_else(|| panic!("the tool is still listed: {text:?}"));
        assert!(
            line.contains("forged") && line.contains("= 1.0"),
            "the whole value stays on its own line: {text:?}"
        );
    }

    /// The project path comes from the tree's marker, and the directory it names was called
    /// whatever its creator chose: `show` writes it as text that drives nothing.
    #[test]
    fn the_project_path_is_shown_as_text_that_drives_nothing() {
        let view = ProjectShowView {
            project: Some("/work/proj\u{1b}[2J\u{202e}x".into()),
            ..a_view()
        };
        let text = render_project_show(&view, &crate::style::Palette::plain());
        assert!(
            !text
                .chars()
                .any(|c| (c.is_control() && c != '\n') || crate::diag::reorders(c)),
            "{text:?}"
        );
        assert!(
            text.contains("path:     /work/proj\\x1b[2J\\u{202e}x"),
            "{text:?}"
        );
    }

    /// A tree with no project path to show says why: no marker, or one that cannot be read. Neither
    /// says the project is gone, which only a recorded path that names nothing shows.
    #[test]
    fn a_tree_without_a_project_path_says_why_and_not_that_it_is_gone() {
        for (state, why) in [
            ("markerless", "(no marker — project path unknown)"),
            ("unreadable", "(marker unreadable — project path unknown)"),
        ] {
            let view = ProjectShowView {
                state,
                config_available: false,
                ..a_view()
            };
            let text = render_project_show(&view, &crate::style::Palette::plain());
            assert!(text.contains(why), "{state}: {text}");
            assert!(
                text.contains("(project path unknown — showing realized state only)")
                    && !text.contains("project directory is gone"),
                "{state}: {text}"
            );
        }
    }

    /// A file the project's declarations are read from, and that could not be read, is named, and
    /// nothing is said to be all built: what it declares is unknown, not nothing. What the other
    /// files declare is still listed beside it. One row per file and per way of not reading it.
    #[test]
    fn a_declaration_file_that_cannot_be_read_is_not_taken_for_an_empty_one() {
        use crate::testutil::{EnvVar, TmpDir, env_lock};
        use std::os::unix::fs::PermissionsExt;
        let root = TmpDir::new();
        let _lock = env_lock();
        let _data = EnvVar::set("SBX_DATA_DIR", root.join("data"));
        let _config = EnvVar::set("XDG_CONFIG_HOME", root.join("config"));
        let _state = EnvVar::set("XDG_STATE_HOME", root.join("state"));
        let layout = crate::store::Layout::from_env().expect("a layout under the fixture root");
        let global = root.join("config/sbx/sbx.toml");
        std::fs::create_dir_all(global.parent().unwrap()).unwrap();
        let not_toml = "cannot be read as a mise file";
        let unsafe_file = "mise.toml: left unread, as the trust of the project cannot be verified";
        let no_project = "the project config exists but cannot be read: ";
        let no_global = "the global config exists but cannot be read: ";
        type Row<'a> = (&'a str, &'a [u8], &'a str, &'a [u8], u32, &'a [&'a str]);
        let rows: [Row; 6] = [
            ("", b"", "mise.toml", b"[tools]\n", 0o644, &[]),
            (
                "",
                b"",
                "mise.toml",
                b"[tools\n",
                0o644,
                &["mise.toml: ", not_toml],
            ),
            (
                "",
                b"",
                ".tool-versions",
                b"fd 1\n\xff 2\n",
                0o644,
                &[".tool-versions: ", not_toml],
            ),
            ("", b"", "mise.toml", b"[tools]\n", 0o666, &[unsafe_file]),
            ("", b"[packages\n", "", b"", 0o644, &[no_project]),
            ("[packages\n", b"", "", b"", 0o644, &[no_global]),
        ];
        let mut wrong = Vec::new();
        for (at, (in_global, config, mise, tools, mode, named)) in rows.into_iter().enumerate() {
            let (id, project) = (format!("{at:016x}"), root.join(&format!("project-{at}")));
            let tree = layout.data_dir().join("projects").join(&id);
            std::fs::create_dir_all(&project).unwrap();
            std::fs::create_dir_all(&tree).unwrap();
            let marker = tree.join(crate::sandbox::projectstore::PROJECT_MARKER);
            std::fs::write(marker, project.to_str().unwrap()).unwrap();
            std::fs::write(&global, in_global).unwrap();
            std::fs::write(project.join(".sbx.toml"), config).unwrap();
            if !mise.is_empty() {
                let file = project.join(mise);
                std::fs::write(&file, tools).unwrap();
                std::fs::set_permissions(&file, std::fs::Permissions::from_mode(mode)).unwrap();
            }
            let view = project_show(&layout, &id, &tree).expect("the tree is shown");
            let text = render_project_show(&view, &crate::style::Palette::plain());
            let unread = text
                .lines()
                .skip_while(|l| *l != "  not read, so what is declared there is unknown:")
                .nth(1)
                .unwrap_or_default();
            let whole = text.contains("all declared packages/tools are built");
            // Nothing here is declared and not built, and a reason is one line as it reads.
            if whole != named.is_empty()
                || text.contains("not read") == whole
                || !named.iter().all(|part| unread.contains(part))
                || text.contains("declared but not built")
                || text.contains("\\x0a")
            {
                wrong.push(format!("row {at}, {named:?}:\n{text}"));
            }
        }
        assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    }

    /// A tool of the project's mise file is listed as withheld, whichever backend it names, until
    /// the project is approved, and as not built yet once it is: a launch equips neither kind
    /// before.
    #[test]
    fn a_mise_tool_is_listed_as_withheld_until_the_project_is_approved() {
        use crate::testutil::{EnvVar, TmpDir, env_lock};
        let root = TmpDir::new();
        let _lock = env_lock();
        let _data = EnvVar::set("SBX_DATA_DIR", root.join("data"));
        let _config = EnvVar::set("XDG_CONFIG_HOME", root.join("config"));
        let _state = EnvVar::set("XDG_STATE_HOME", root.join("state"));
        let layout = crate::store::Layout::from_env().expect("a layout under the fixture root");
        let id = "0123456789abcdef";
        let (project, tree) = (
            root.join("project"),
            layout.data_dir().join("projects").join(id),
        );
        std::fs::create_dir_all(&project).unwrap();
        std::fs::create_dir_all(&tree).unwrap();
        let marker = tree.join(crate::sandbox::projectstore::PROJECT_MARKER);
        std::fs::write(marker, project.to_str().unwrap()).unwrap();
        let config = project.join(".sbx.toml");
        std::fs::write(&config, "").unwrap();
        std::fs::write(
            project.join("mise.toml"),
            "[tools]\n\"nix:jq\" = \"1.7\"\nnode = \"20\"\n",
        )
        .unwrap();
        let listed = || {
            let view = project_show(&layout, id, &tree).expect("the tree is shown");
            let tools: Vec<(String, bool)> = view
                .unbuilt
                .into_iter()
                .map(|tool| (tool.locator, tool.withheld))
                .collect();
            tools
        };
        let both = |withheld| {
            [
                ("nix:jq = 1.7".to_string(), withheld),
                ("node = 20".to_string(), withheld),
            ]
        };
        assert_eq!(listed(), both(true));
        let store = crate::trust::default_store_dir().expect("a trust store under the fixture");
        crate::trust::trust(&store, &config).expect("the project is approved");
        assert_eq!(listed(), both(false));
    }

    /// What the project declares and no launch will build is said: a `nix:` tool whose name names
    /// nothing is listed as not built, with why, and a package entry the load refused is in what it
    /// warned of, which the page counts rather than call everything declared built.
    #[test]
    fn a_declaration_that_can_never_be_built_is_said() {
        use crate::testutil::{EnvVar, TmpDir, env_lock};
        let root = TmpDir::new();
        let _lock = env_lock();
        let _data = EnvVar::set("SBX_DATA_DIR", root.join("data"));
        let _config = EnvVar::set("XDG_CONFIG_HOME", root.join("config"));
        let _state = EnvVar::set("XDG_STATE_HOME", root.join("state"));
        let layout = crate::store::Layout::from_env().expect("a layout under the fixture root");
        let id = "0123456789abcdef";
        let (project, tree) = (
            root.join("project"),
            layout.data_dir().join("projects").join(id),
        );
        std::fs::create_dir_all(&project).unwrap();
        std::fs::create_dir_all(&tree).unwrap();
        let marker = tree.join(crate::sandbox::projectstore::PROJECT_MARKER);
        std::fs::write(marker, project.to_str().unwrap()).unwrap();
        std::fs::write(project.join(".sbx.toml"), "[packages]\njq = \"nope:jq\"\n").unwrap();
        std::fs::write(project.join("mise.toml"), "[tools]\n\"nix:a b\" = \"1\"\n").unwrap();
        let show = || {
            let view = project_show(&layout, id, &tree).expect("the tree is shown");
            let text = render_project_show(&view, &crate::style::Palette::plain());
            (text, serde_json::to_value(&view).unwrap())
        };
        let (text, json) = show();
        let listed = "  declared but not built:\n    \
                      nix tool nix:a b  ignored (malformed `nix:` name or version)\n";
        assert!(text.ends_with(listed), "{text}");
        assert!(
            json["warnings"][0]
                .as_str()
                .is_some_and(|w| w.contains("`nope:jq`")),
            "{json}"
        );

        // With nothing else to list, the page does not say the refused entry is built.
        std::fs::remove_file(project.join("mise.toml")).unwrap();
        let (text, _) = show();
        let said = "  declared: all packages/tools read are built (1 warning on stderr)\n";
        assert!(text.ends_with(said), "{text}");
        let config = "[packages]\njq = \"nope:jq\"\nfd = \"nope:fd\"\n";
        std::fs::write(project.join(".sbx.toml"), config).unwrap();
        let (text, _) = show();
        assert!(text.ends_with("(2 warnings on stderr)\n"), "{text}");
    }

    /// What could be read is listed beside what could not, and alone when everything was read.
    #[test]
    fn what_is_not_built_is_listed_beside_what_was_not_read() {
        let mut view = ProjectShowView {
            unbuilt: vec![UnbuiltView {
                kind: "mise tool".into(),
                locator: "jq = 1.7".into(),
                withheld: false,
                malformed: false,
            }],
            unread: vec!["a\u{1b}[7m.toml: x".into(), "b.toml: y".into()],
            ..a_view()
        };
        let text = render_project_show(&view, &crate::style::Palette::plain());
        assert!(
            text.ends_with(
                "  declared but not built:\n    mise tool jq = 1.7  not built yet\n  \
                 not read, so what is declared there is unknown:\n    \
                 a\\x1b[7m.toml: x\n    b.toml: y\n"
            ),
            "{text}"
        );
        view.unread.clear();
        let text = render_project_show(&view, &crate::style::Palette::plain());
        assert!(text.ends_with("= 1.7  not built yet\n"), "{text}");
    }

    /// A link at a tree's name is not a runtime tree: `sbx projects list` does not list it, and
    /// `show` answers that no tree has that id rather than reading what the link points at.
    #[test]
    fn a_link_at_a_trees_name_is_not_shown_as_a_tree() {
        use crate::testutil::{EnvVar, TmpDir, env_lock};
        let data = TmpDir::new();
        let _lock = env_lock();
        let _data = EnvVar::set("SBX_DATA_DIR", data.path());
        let layout = crate::store::Layout::from_env().expect("a layout under the fixture root");
        let target = data.path().join("elsewhere");
        std::fs::create_dir_all(&target).unwrap();
        std::fs::write(
            target.join(crate::sandbox::projectstore::PROJECT_MARKER),
            "/a/project",
        )
        .unwrap();
        let projects = layout.data_dir().join("projects");
        std::fs::create_dir_all(&projects).unwrap();
        let link = projects.join("0123456789abcdef");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        // The witness, a tree in its own right.
        let tree = projects.join("fedcba9876543210");
        std::fs::create_dir(&tree).unwrap();
        let listed = super::collect_project_trees(&layout).unwrap();
        let listed: Vec<_> = listed.into_iter().map(|row| row.id).collect();
        assert_eq!(listed, ["fedcba9876543210"]);
        assert!(super::is_runtime_tree(&tree).unwrap());
        assert!(!super::is_runtime_tree(&link).unwrap());
        assert_eq!(
            projects_show("0123456789abcdef", true, &crate::style::Palette::plain()),
            ExitCode::from(2)
        );
    }
}

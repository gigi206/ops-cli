//! The thin I/O layer around the pure [`super::resolve`]: read the global and project
//! config files (and imported profiles) from disk, canonicalize and control-plane-pin the
//! resolved binds, and expose the profile preview/export helpers. This is the one place
//! that ties a project's bytes, its trust verdict, and its parse together so all three act
//! on the same inode.

use super::*;

/// Which configuration layers feed a resolution. `All` is what a launch and the full `sbx config
/// show` use; the restricted forms back the single-source `sbx config show --global/--local/
/// --default` views, each showing what one layer contributes (over the built-in defaults) so the
/// provenance tags read as that layer's own additions. Plugins and bind canonicalization are
/// unaffected — only which config *files* are read changes.
#[derive(Clone, Copy)]
pub(crate) enum Source {
    /// Global config (and imported profiles) layered under the project — the default.
    All,
    /// The global config and imported profiles only; the project layer is ignored.
    Global,
    /// The project config only; the global config and imported profiles are ignored. The bundle
    /// and egress-group files its `use` and `@<name>` references name are read, so they resolve
    /// as they do at launch.
    Local,
    /// Neither config; the built-in defaults alone.
    Default,
}

impl Source {
    fn includes_global(self) -> bool {
        matches!(self, Source::All | Source::Global)
    }

    fn includes_project(self) -> bool {
        matches!(self, Source::All | Source::Local)
    }
}

/// Load and resolve the configuration for a project rooted at `cwd`. Infallible by
/// design: every failure mode (absent, unsafe, unparseable, no trust store)
/// degrades to a warning and a dropped layer, so a read-only verb always has an answer
/// to show. A launch is not one of them: a file that exists and could not be read is
/// also recorded in [`Resolved::refusals`], and a launch refuses on it rather than run
/// without what the file said.
pub(crate) fn load(cwd: &Path) -> Resolved {
    load_scoped(cwd, Source::All)
}

/// How the refusal of a layer that is there and cannot be read begins, by which
/// [`Resolved::unread_layers`] tells it from the refusal of one that was read.
const UNREAD_GLOBAL: &str = "the global config exists but cannot be read";
const UNREAD_PROJECT: &str = "the project config exists but cannot be read";

/// How the refusal of a project changed since it was trusted goes on, past the name of its file.
const CHANGED_PROJECT: &str = ", or a file its trust covers, changed since it was trusted";

/// Which layers a load did not take as they are written ([`Resolved::set_aside`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct SetAside {
    /// The global config is there and could not be read.
    pub(crate) global: bool,
    /// The project config is there and could not be read, or it changed since it was trusted and
    /// its security fields are held back.
    pub(crate) project: bool,
}

/// How the warning of a project whose covered files cannot be hashed begins, by which
/// [`load_approved`] tells a project no approval can be recorded for.
const UNVERIFIABLE: &str = "cannot verify the trust of";

impl Resolved {
    /// The refusals of the layers that are there and could not be read. What such a layer declares
    /// is unknown, where every other refusal is of a layer that was read: a project changed since
    /// it was trusted declares what it declares.
    pub(crate) fn unread_layers(&self) -> impl Iterator<Item = &str> {
        self.refusals
            .iter()
            .map(String::as_str)
            .filter(|why| why.starts_with(UNREAD_GLOBAL) || why.starts_with(UNREAD_PROJECT))
    }

    /// Why the global config could not be read, when it is there and could not: what it declares is
    /// unknown, where a resolution holding none of it reads as a config that declares nothing.
    pub(crate) fn unread_global(&self) -> Option<&str> {
        self.unread_layers()
            .find(|why| why.starts_with(UNREAD_GLOBAL))
    }

    /// Whether this resolution is without some of what the project gives its apps, which it gives
    /// more of than sbx reads: what approving the project grants cannot be listed from it.
    pub(crate) fn leaves_app_rules_out(&self) -> bool {
        let said = super::ceiling::app_policies_refused(PROJECT_CONFIG);
        self.refusals.contains(&said)
    }

    /// The layers a launch stops on because this resolution is without what they say, or without
    /// part of it. A project never approved is not one: its security fields are withheld by
    /// design, and a launch runs without them.
    pub(crate) fn set_aside(&self) -> SetAside {
        let changed = |why: &String| {
            why.strip_prefix(PROJECT_CONFIG)
                .is_some_and(|rest| rest.starts_with(CHANGED_PROJECT))
        };
        let refusals = || self.refusals.iter();
        SetAside {
            global: self.unread_global().is_some(),
            project: refusals().any(|why| why.starts_with(UNREAD_PROJECT) || changed(why)),
        }
    }
}

/// Resolve the configuration for `cwd` restricted to `source`'s layers. `load_scoped(cwd,
/// Source::All)` is [`load()`] — the launch and full-view path; the restricted forms read fewer
/// config files but are otherwise byte-identical (same plugins, mise gating, bind
/// canonicalization, and warning assembly), so a single-source view stays a faithful slice of
/// the same resolution rather than a parallel code path.
pub(crate) fn load_scoped(cwd: &Path, source: Source) -> Resolved {
    load_layers(cwd, source, ProjectLayer::OnDisk)
}

/// Resolve the configuration for `cwd` as a launch would once its `.sbx.toml` is approved, with the
/// verdict the file has now: `None` when the project has no config, or none a verdict can be given
/// of, the file or one its trust covers being unreadable.
///
/// This is how `sbx config check` judges what the files say rather than what this machine approved:
/// an unapproved project's security fields are set aside before they are validated, so a load under
/// the verdict it has now says nothing of what is wrong in them. A project no approval can be
/// recorded for, one of its covered files being unsafe or unreadable, is refused, since its
/// security fields can never apply.
pub(crate) fn load_approved(cwd: &Path) -> (Resolved, Option<TrustState>) {
    let mut verdict = None;
    let resolved = load_layers(cwd, Source::All, ProjectLayer::Approved(&mut verdict));
    (resolved, verdict)
}

/// Resolve the configuration for the project at `cwd` as if its `.sbx.toml` held `bytes` under the
/// verdict `state`, every other layer read as a launch reads it.
///
/// This is how `sbx trust` asks what an approval would grant: the same project resolved under two
/// verdicts, or two contents resolved under the same one, through the engine a launch uses, so the
/// answer cannot describe a policy the launch would not apply. Nothing about the project is read
/// from disk but its sibling files; the covered mise files are not folded in, since only the
/// `.sbx.toml` is compared. The binds are left as declared rather than canonicalized: a path that
/// does not exist today is dropped by a launch, but mounted by the first launch after it appears,
/// so a review must still name it. A content that does not parse is an error, named.
pub(crate) fn load_as(cwd: &Path, bytes: &[u8], state: TrustState) -> Result<Resolved, String> {
    let mut dropped = Vec::new();
    let raw = schema::parse_project_layer(bytes, &mut dropped)?;
    Ok(load_layers(
        cwd,
        Source::All,
        ProjectLayer::Given(Box::new(raw), state),
    ))
}

/// Where [`load_layers`] takes the project layer from, and the verdict it is resolved under.
enum ProjectLayer<'a> {
    /// The `.sbx.toml` of the project, under the verdict it has: what a launch reads.
    OnDisk,
    /// The same file as if it were approved, the verdict it has left in the slot
    /// ([`load_approved`]).
    Approved(&'a mut Option<TrustState>),
    /// A layer handed in for review under a verdict of the caller's choosing ([`load_as`]).
    Given(Box<RawConfig>, TrustState),
}

#[cfg(test)]
thread_local! {
    /// How many times a configuration was resolved on this thread, for the tests of what asks for
    /// one: each reads every file of every layer.
    pub(crate) static LOADS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// [`load_scoped`], with the project layer taken from where `layer` says.
fn load_layers(cwd: &Path, source: Source, layer: ProjectLayer<'_>) -> Resolved {
    #[cfg(test)]
    LOADS.set(LOADS.get() + 1);
    let mut warnings = Vec::new();
    // Imported app profiles live beside the global config and are trusted by location, so they
    // join the global app layer before resolution — `resolve_app`/`resolve_apps` then gate and
    // layer them exactly like an inline global app, with no special casing. They ride the global
    // layer, so a `--local` (project-only) view omits them just as it omits the global config. The
    // bundles and egress groups a project references are read for it all the same, below.
    // Carried out of the branches: a layer that exists and cannot be read is the one fact a launch
    // must weigh before standing anything up, and a single-source view never reads the other layer.
    let mut refusals = Vec::new();
    let mut loaded_profiles = BTreeSet::new();
    let mut global = if source.includes_global() {
        let (mut global, why) = read_global(&mut warnings);
        if let Some(why) = why {
            refusals.push(format!("{UNREAD_GLOBAL}: {why}"));
        }
        let profiles = read_profile_apps(&mut warnings);
        loaded_profiles.extend(profiles.keys().cloned());
        merge_profile_apps(&mut global, profiles, &mut warnings);
        global
    } else {
        let mut libraries = RawConfig::default();
        // A project's `use` and `@<name>` name entries of the bundle and egress-group libraries,
        // which live in directories of their own beside the global config rather than in it. A
        // `--local` view reads them, and nothing else of the global layer, so a reference resolves
        // as it does at launch: without them, one that resolves would be called undeclared and
        // its rules would go missing from the view.
        if source.includes_project() {
            let (bundles, groups) = (
                read_dir_bundles(&mut warnings),
                read_dir_net_groups(&mut warnings),
            );
            merge_config_dirs(&mut libraries, bundles, groups, &mut warnings);
        }
        libraries
    };
    // A project handed in is resolved for review, not for a launch: its binds stay as declared.
    let as_declared = matches!(layer, ProjectLayer::Given(..));
    let mut on_disk = || {
        read_project(cwd, &mut warnings).unwrap_or_else(|why| {
            warnings.push(format!("ignoring {why}"));
            // Folded onto one line: the reason quotes what the file wrote (the path of the value
            // at fault spells its keys, and a quoted key may carry a line break), and the file is
            // the project's, not the user's. The global config's keeps the parser's drawing.
            refusals.push(format!("{UNREAD_PROJECT}: {}", crate::diag::one_line(&why)));
            None
        })
    };
    let mut project = match layer {
        ProjectLayer::Given(raw, state) => Some((*raw, state, trust::MiseInputs::default())),
        ProjectLayer::OnDisk if source.includes_project() => on_disk(),
        ProjectLayer::OnDisk => None,
        ProjectLayer::Approved(verdict) => {
            let mut read = on_disk();
            if let Some((_, state, _)) = read.as_mut() {
                let had = std::mem::replace(state, TrustState::Trusted);
                let unverifiable = warnings.iter().filter(|w| w.starts_with(UNVERIFIABLE));
                refusals.extend(unverifiable.cloned());
                *verdict = refusals
                    .iter()
                    .all(|why| !why.starts_with(UNVERIFIABLE))
                    .then_some(had);
            }
            read
        }
    };
    // A project approved once and changed since, its `.sbx.toml` or a file its trust covers. Its
    // security fields are held back until it is re-approved, and what would run in their place is
    // the layers below, which are not what it wrote: it may be what closed its paths or narrowed
    // its network, the reason a file that cannot be read stops a launch. A covered file the cage
    // can create (a mise file absent at launch), or make unsafe to hash, makes it changed as well,
    // so running on would let a session widen the next one. A launch stops instead; the read-only
    // verbs still answer, and the warning is what tells them a launch would not.
    if let Some((_, TrustState::Changed, _)) = &project {
        warnings.push(format!(
            "{PROJECT_CONFIG}, or a file its trust covers, changed since it was trusted: a launch \
             stops until it is re-approved, and `sbx trust` shows what changed"
        ));
        refusals.push(format!(
            "{PROJECT_CONFIG}{CHANGED_PROJECT}, so its security fields are held back: review what \
             changed and re-approve it with `sbx trust`"
        ));
    }

    // Fold each app's `use = [<bundle>, …]` before resolution, so a bundle's contribution is
    // indistinguishable downstream from an entry the app wrote itself — `resolve_app` then gates
    // and layers it with no special casing, exactly as imported profiles ride the global app layer.
    // Bundles are global-only (like the egress groups): they are honored from the global config's
    // directory, which is trusted by its location.
    let bundles = std::mem::take(&mut global.bundle);
    // What the fold could not do is reported PER APP, not globally: `sbx config show --app <name>`
    // renders an app's own notes, and a global warning does not appear there — which is exactly
    // where someone whose app came up without its agent will look. Collected here, settled on the
    // resolved apps below (after `resolve`, so no signature has to carry it through the engine,
    // and so a lost `deny` entry is weighed against the posture the app actually runs under).
    let mut fold = BundleFold::default();
    expand_bundles(&mut global.app, &bundles, &mut fold, FoldLayer::Profile);
    if let Some((raw, state, _)) = project.as_mut() {
        warnings.extend(inline_bundles_ignored(&raw.bundle, false));
        raw.bundle.clear();
        // `use` is a *security* field: a bundle carries egress rules and credentials from the
        // trusted global config, so letting an untrusted project name one would let it graft that
        // reach onto its own app. An untrusted layer is simply not folded — the `uses` list is
        // left intact so `resolve_app` can report the drop as a per-app note, where a user
        // inspecting that app (`sbx config show --app <name>`) will actually see it.
        if *state == TrustState::Trusted {
            expand_bundles(&mut raw.app, &bundles, &mut fold, FoldLayer::Project);
            set_aside_replaced(&mut fold, &raw.app);
        }
    }

    // Discover installed resolver plugins (trusted by location, under the data dir). With no
    // usable data directory there are simply no plugins; a malformed one warns and is dropped.
    let plugins = match crate::store::Layout::from_env() {
        Some(layout) => PluginRegistry::load(&layout.plugins_dir(), &mut warnings),
        None => PluginRegistry::default(),
    };

    // Split the project layer once into the parts each consumer needs: the raw config and its
    // verdict for `resolve`, the verdict and the validated bytes for the mise status. Taken
    // apart in one move rather than borrowed twice and then consumed, so the bytes travel
    // instead of being copied. A mise file is anchored on the `.sbx.toml`: with no
    // usable project config there is nothing to gate it, so it is only flagged, not
    // honored. The bytes travel into `MiseConfig` so the launcher maps exactly the
    // content the verdict covered, without a second read.
    let listed = project
        .as_ref()
        .map(|(raw, ..)| raw.mise_files.clone())
        .unwrap_or_default();
    let (project_layer, project_state, mise_files) = match project {
        Some((raw, state, files)) => (Some((raw, state)), Some(state), files),
        None => (None, None, Default::default()),
    };
    let (mise, mise_ignored) = mise_status(cwd, project_state, mise_files, &listed, &mut warnings);

    let mut resolved = resolve(global, project_layer, &plugins);
    resolved.mise = mise;
    resolved.mise_ignored = mise_ignored;

    settle_bundles(&mut resolved, fold);
    if source.includes_global()
        && let Some(dir) = profiles_dir()
    {
        refuse_unloaded_profiles(&mut resolved, &loaded_profiles, &dir);
    }

    // A review keeps the binds as declared ([`load_as`]): canonicalizing would drop a path that
    // does not exist yet, and a later launch, once it does, would mount it unreviewed.
    if !as_declared {
        // Canonicalize the (already absolute) bind sources, dropping any that cannot be
        // resolved — so `binds` is the *effective* list, identical to what the
        // launch will bind, and `sbx config` cannot advertise a bind the launch would
        // silently skip. Following symlinks here also *narrows* each source's swap window
        // (see [`canonicalize_one`] for what narrows means and what it does not).
        // The bind's read-only/read-write mode carries through unchanged; the per-layer
        // provenance is re-keyed from the raw declared path to the canonical one as we go,
        // so a lookup against the displayed (canonical) path resolves.
        let sbx_roots = sbx_control_plane_roots();
        // The canonical project root, because the bind paths are canonical: a symlinked project root
        // would otherwise never match its own binds.
        let project = cwd.canonicalize().ok();
        let declared = std::mem::take(&mut resolved.binds);
        let raw_layer = std::mem::take(&mut resolved.bind_layer);
        let mut canon_layer = BTreeMap::new();
        let canon_binds = canonicalize_binds(
            declared,
            &sbx_roots,
            project.as_deref(),
            resolved.distro.is_some(),
            Some(LayerRekey {
                declared: &raw_layer,
                canonical: &mut canon_layer,
            }),
            &mut resolved.bind_sources,
            &mut resolved.warnings,
        );
        resolved.binds = canon_binds;
        resolved.bind_layer = canon_layer;

        // Each app's binds go through the same fold, into that app's own warnings — so an app overlay
        // also advertises only the binds the launch would actually make. No re-keying: the per-layer
        // provenance map is the baseline's.
        // An app declares no distribution of its own, so the baseline's is the one its launch runs on.
        let distro = resolved.distro.is_some();
        for app in resolved.apps.values_mut() {
            let declared = std::mem::take(&mut app.binds);
            app.binds = canonicalize_binds(
                declared,
                &sbx_roots,
                project.as_deref(),
                distro,
                None,
                &mut app.bind_sources,
                &mut app.warnings,
            );
        }
    }

    // I/O-level notes (unsafe/unparseable files) come first, then the gating notes.
    warnings.extend(std::mem::take(&mut resolved.warnings));
    resolved.warnings = warnings;
    refusals.append(&mut resolved.refusals);
    resolved.refusals = refusals;
    resolved
}

/// Canonicalize one bind source, dropping it with a warning if it cannot be resolved (a
/// missing path or a broken symlink) — bwrap could not bind it anyway.
///
/// Following symlinks here pins the source to its real location, so a later project-controlled
/// symlink no longer redirects the bind. What it leaves is the window between this call and the
/// mount, in which a parent component could be replaced with a link, and the launch closes it: it
/// opens each source one component at a time with every link refused
/// (`sandbox::binds::hold_bind_sources`) and hands bubblewrap the descriptor, which from 0.10.0
/// checks that what it mounted is that object, and the cage checks it again before it runs anything
/// (`sandbox::binds::held_source_check`), which covers Ubuntu 24.04's backport of the option, made
/// without that check. A component replaced in between refuses the launch. On a bubblewrap with no
/// `--bind-fd` the source goes by path and the window stays open, which the launch warns about.
///
/// The launch writes the same about the project root, which it canonicalises too (`sandbox::binds`)
/// and still mounts by path: one rule, one description of it, or a reader believes whichever they
/// happen to open.
fn canonicalize_one(p: &Path, warnings: &mut Vec<String>) -> Option<PathBuf> {
    match p.canonicalize() {
        Ok(canon) => Some(canon),
        Err(e) => {
            warnings.push(format!("ignoring bind {}: {e}", p.display()));
            None
        }
    }
}

/// The per-layer bind provenance, re-keyed as its binds are canonicalized: `declared` is the map as
/// the layers wrote it (keyed by the declared path), `canonical` receives the same entry under the
/// canonical path, so a lookup against the *displayed* bind resolves.
///
/// The two travel together because neither is any use alone — a re-key needs both ends — and a
/// caller that has no per-layer map to carry (an app overlay, a `--bind` override) passes no
/// [`LayerRekey`] at all rather than a pair of empty maps.
pub(super) struct LayerRekey<'a> {
    declared: &'a BTreeMap<PathBuf, Provenance>,
    canonical: &'a mut BTreeMap<PathBuf, Provenance>,
}

/// Canonicalize each bind source, dropping with a warning any that cannot be resolved; resolving a
/// read-write bind that overlaps an sbx control-plane root (forced read-only when it is at or under
/// one, kept read-write with its control-plane paths pinned when it merely contains one — see
/// [`control_plane_mode`]); de-duplicating by canonical path (last wins); placing each after the
/// binds that contain it ([`place_bind`]); and warning (without dropping) any whose destination
/// nests with a structural mount.
///
/// The one definition of that fold, for the baseline binds, each app overlay's binds and the
/// `--bind` overrides alike — so an app overlay advertises exactly what its launch would mount, and
/// a change to how a bind overlapping the control plane is treated cannot land on one of the three
/// and miss the others.
///
/// `project` is the **canonical** project root (the bind paths here are canonical, so a symlinked
/// root would otherwise never match its own binds), and `layer` re-keys the caller's per-layer
/// provenance as the canonical paths are produced. `distro` says whether a distribution is
/// declared, which supplies some of the paths a bind might otherwise be unable to hold
/// ([`crate::sandbox::unestablishable_bind_warning`]). `sources` receives each bind whose declared
/// path is not the canonical one ([`Resolved::bind_sources`]).
pub(super) fn canonicalize_binds(
    binds: Vec<Bind>,
    roots: &[PathBuf],
    project: Option<&Path>,
    distro: bool,
    mut layer: Option<LayerRekey<'_>>,
    sources: &mut Vec<BindSource>,
    warnings: &mut Vec<String>,
) -> Vec<Bind> {
    let mut out: Vec<Bind> = Vec::with_capacity(binds.len());
    for bind in binds {
        let canon = canonicalize_one(&bind.path, warnings);
        if canon.as_ref() != Some(&bind.path) {
            sources.push(BindSource {
                declared: bind.path.clone(),
                leads_to: canon.clone(),
            });
        }
        let Some(canon) = canon else {
            continue;
        };
        // A read-write bind overlapping sbx's own control plane is either forced read-only (a bind
        // at or under a root — fail closed: writing there is host-side code execution or a forged
        // trust/config, beyond the accepted self-harm class) or kept read-write with its
        // control-plane paths pinned in place by the launcher (a bind that merely contains a root).
        let writable = control_plane_mode(canon.as_path(), bind.writable, roots, warnings);
        if let Some(rekey) = layer.as_mut()
            && let Some(provenance) = rekey.declared.get(&bind.path).copied()
        {
            rekey.canonical.insert(canon.clone(), provenance);
        }
        // Merge by canonical path: the last declaration of a path wins (project over global), so
        // `sbx config` shows exactly what the launch mounts.
        place_bind(
            &mut out,
            Bind {
                path: canon,
                writable,
            },
        );
    }
    // A bind that holds one of sbx's own mounts it cannot make room for is dropped, with its reason:
    // the launch carrying it would fail in bwrap before the cage exists. Dropped here rather than at
    // the launch so `sbx config` shows the bind list the launch will really mount. Its provenance
    // entry goes with it, so nothing names a bind that is gone.
    out.retain(|bind| {
        match crate::sandbox::unestablishable_bind_warning(&bind.path, bind.writable, distro) {
            Some(w) => {
                warnings.push(w);
                if let Some(rekey) = layer.as_mut() {
                    rekey.canonical.remove(&bind.path);
                }
                false
            }
            None => true,
        }
    });
    // Nesting warnings once per effective bind (after dedup, so the reported mode is the one the
    // launch will use): a bind that nests with a structural mount will not behave as declared (a
    // descendant is shadowed, an ancestor over-exposes). Trusted-only field, so this warns without
    // dropping the bind.
    for bind in &out {
        if let Some(w) =
            crate::sandbox::structural_nesting_warning(&bind.path, bind.writable, project)
        {
            warnings.push(w);
        }
    }
    out
}

/// Put `bind` among the resolved `binds`: in the place of the one of the same path when there is
/// one, so a destination is never mounted twice, otherwise ahead of the first one it contains, or
/// last.
///
/// The binds are mounted in the order of this list and a mount covers what was mounted beneath it,
/// so each has to come after every bind that contains it: the most specific bind is then the one
/// the cage finds at a path, whatever layer declared it and in whatever order. Every reader of the
/// list counts on it, taking the last bind that contains a path for the one that answers there.
///
/// Every addition to a resolved list goes through here, the baseline's, an app overlay's and a
/// `--bind` override's. Two binds neither of which contains the other keep the order they came in.
pub(super) fn place_bind(binds: &mut Vec<Bind>, bind: Bind) {
    if let Some(existing) = binds.iter_mut().find(|b| b.path == bind.path) {
        *existing = bind;
        return;
    }
    let at = binds.iter().position(|b| b.path.starts_with(&bind.path));
    binds.insert(at.unwrap_or(binds.len()), bind);
}

/// The sbx-owned control-plane roots a read-write config bind must never expose to the cage: the
/// data directory (its engine binaries are `execve`'d host-side; its plugin and store trees run
/// host-side too), the trust-marker store (a forged marker would approve another project's config),
/// the global-config directory (trusted by location), and, on a Lima guest on a Mac, the channel
/// directories the template mounts from the Mac (sbx writes into the notes one outside any cage, see
/// [`crate::sandbox::lima_mac::mounted_channels`]). Where the data directory can be a storage
/// volume, what stands behind the volume counts too ([`storage_volume_roots`]). Resolved from the
/// environment like every other sbx path; a component whose base does not resolve, a channel that
/// is not mounted, or an image that is not there is simply omitted.
///
/// Every root is a directory but a volume's image, which is a regular file.
pub(crate) fn sbx_control_plane_roots() -> Vec<PathBuf> {
    resolved_roots(&named_control_plane())
}

/// The control-plane paths as the environment, the volume's pointer and the mount table name them,
/// before any symbolic link on the way is followed.
fn named_control_plane() -> Vec<PathBuf> {
    named_control_plane_with(
        &std::fs::read_to_string("/proc/self/mountinfo").unwrap_or_default(),
        crate::store::Layout::default_data_dir().as_deref(),
    )
}

/// [`named_control_plane`], with the host's mount table given as the text of
/// `/proc/self/mountinfo`, so that which channels count is testable on a host that mounts none, and
/// the default data directory, so that a storage volume's are on a host that adopted one or not.
fn named_control_plane_with(mountinfo: &str, default_data_dir: Option<&Path>) -> Vec<PathBuf> {
    let mut roots = Vec::new();
    if let Some(layout) = crate::store::Layout::from_env() {
        roots.push(layout.named_dir().to_path_buf());
    }
    if let Some(dir) = default_data_dir {
        roots.extend(storage_volume_roots(dir));
    }
    if let Some(trusted) = trust::default_store_dir() {
        roots.push(trusted);
    }
    if let Some(dir) = global_path().and_then(|p| p.parent().map(Path::to_path_buf)) {
        roots.push(dir);
    }
    roots.extend(
        crate::sandbox::lima_mac::mounted_channels(mountinfo)
            .into_iter()
            .map(PathBuf::from),
    );
    roots
}

/// The roots the `named` paths lead to, each once.
fn resolved_roots(named: &[PathBuf]) -> Vec<PathBuf> {
    // A config bind is compared canonicalized (symlinks resolved), so the roots must be too, or a
    // symlinked `$HOME` component would let a bind slip past the guard. `canonicalize` is
    // all-or-nothing and these roots are routinely absent — the trust store is created by the first
    // `sbx trust`, so "does not exist yet" is its normal state indefinitely — which is why each is
    // resolved as far as it exists with the missing tail re-appended. A root left in its raw form
    // matches neither containment test: `control_plane_mode` would leave a read-write bind over it
    // alone and `control_plane_pins` would emit no pin, handing the cage a writable, unpinned trust
    // store to plant a marker in.
    let mut seen = std::collections::BTreeSet::new();
    named
        .iter()
        .map(|r| trust::canonicalize_existing_prefix(r))
        // Without a volume, the default data directory is the data directory.
        .filter(|r| seen.insert(r.clone()))
        .collect()
}

/// The control-plane roots of the storage volume `default_data_dir` may name: that directory, and
/// the images that are there, the one its pointer names and the one beside it.
///
/// With a volume adopted, sbx's data directory is the volume's mount point, and neither of the two
/// is inside it. The pointer in the default directory decides which image every later command
/// mounts, and the image is the whole data directory, byte for byte: the engines the host runs, and
/// every app's home. The image beside the directory counts without a pointer, since
/// `sbx storage use` adopts it as it is.
///
/// Only read here, never mounted. An image that is not a regular file is left out: a missing one
/// has nothing to hold, and a pin laid at its path would be what `sbx storage init` finds there. A
/// pointer that cannot be read names no image, and its directory is a root all the same.
fn storage_volume_roots(default_data_dir: &Path) -> Vec<PathBuf> {
    let named = crate::storage::read_pointer(default_data_dir)
        .ok()
        .flatten();
    let beside = default_data_dir.parent().map(crate::storage::default_image);
    std::iter::once(default_data_dir.to_path_buf())
        .chain(named.into_iter().chain(beside).filter(|i| i.is_file()))
        .collect()
}

/// Decide the read-write mode of a config bind `canon` that may overlap sbx's control plane, and
/// warn. Three cases, resolved in this order so the fail-closed one wins any ambiguity:
///
/// - The bind is **at or under** a control-plane root: the whole bind is control plane, there is
///   nothing to keep writable, so it is forced **read-only** with a warning naming the consequence.
///   Fail closed — a writable bind there is host-side code execution or a forged trust/config,
///   beyond the accepted (single-project, self-harm) class.
/// - The bind **strictly contains** one or more roots: it stays **read-write** — the launcher pins
///   each contained root's path in place ([`control_plane_pins`]), so the cage cannot substitute
///   what sbx runs or trusts on the host while the rest of the bound tree stays writable. An
///   informational note names the protected paths.
/// - The bind is unrelated to the control plane: its mode is returned unchanged.
///
/// The two overlaps are checked in the above order so the safe direction wins when a bind is both:
/// the root set is not guaranteed disjoint — the environment places each root, and
/// `XDG_STATE_HOME` set to the config home puts the trust store under the global-config directory
/// — so a bind at or under one root may still contain another, and it is forced read-only.
fn control_plane_mode(
    canon: &Path,
    writable: bool,
    roots: &[PathBuf],
    warnings: &mut Vec<String>,
) -> bool {
    if !writable {
        return false;
    }
    // At or under a root: the bind is entirely control plane → read-only.
    if let Some(root) = root_at_or_above(canon, roots) {
        warnings.push(format!(
            "bind `{}` is read-write over sbx's own control plane `{}` — binding it read-only \
             instead (a writable bind there could alter what sbx runs or trusts on the host)",
            canon.display(),
            root.display()
        ));
        return false;
    }
    // Strictly contains one or more roots: stays read-write; the launcher pins those roots' host
    // paths so the cage cannot rename a writable parent to substitute them.
    let contained: Vec<String> = roots
        .iter()
        .filter(|r| r.starts_with(canon) && r.as_path() != canon)
        .map(|r| r.display().to_string())
        .collect();
    if !contained.is_empty() {
        warnings.push(format!(
            "bind `{}` is read-write and contains sbx's own control plane ({}) — the tree stays \
             writable, but those paths are pinned read-only in place so the cage cannot alter what \
             sbx runs or trusts on the host",
            canon.display(),
            contained.join(", ")
        ));
    }
    true
}

/// The control-plane root `canon` sits at or under, when there is one.
///
/// One definition of "this path *is* the control plane", because every caller has to answer it the
/// same way: [`control_plane_mode`], which forces a declared bind read-only, and the launcher, which
/// mounts the project root the caller's working directory chose and holds the `[fs]` masks' parent
/// directories in place only where that mount is writable. Written twice, it would be a rule
/// two callers could come to apply differently — and the mount that escaped it would be the one
/// nobody declared.
pub(crate) fn control_plane_root_of(canon: &Path) -> Option<PathBuf> {
    root_at_or_above(canon, &sbx_control_plane_roots()).cloned()
}

/// The pure core of [`control_plane_root_of`], taking the roots explicitly so the containment rule
/// is testable without the environment that places them.
///
/// `starts_with` is a component-wise prefix, so it holds for a path *equal* to a root as well as one
/// under it — the two cases the rule treats alike.
fn root_at_or_above<'a>(canon: &Path, roots: &'a [PathBuf]) -> Option<&'a PathBuf> {
    roots.iter().find(|r| canon.starts_with(r))
}

/// The mountpoint-chain pins that protect sbx's control plane when a bind strictly contains it: from
/// path substitution under a read-write bind, from being read under either. Without them a
/// read-write ancestor bind lets in-cage code rename a writable parent directory to move a
/// control-plane root aside and recreate a forged one at the same host path — which sbx would then
/// read or `execve` on its next run. Each root is pinned by making every path component below the
/// containing bind a mountpoint (a mountpoint cannot be renamed or removed — the kernel refuses with
/// `EBUSY`): the intermediates read-write (the rest of the tree stays writable), the root itself
/// read-only (its host contents cannot be written through, and the launcher binds it from an empty
/// decoy so they cannot be read or reached either: the root holds every session's control sockets.
/// A root a bind or the project lies inside is bound from itself instead, read-only, since the
/// decoy would cover what was asked for). Under a read-only bind nothing can be renamed, and the
/// root alone is pinned.
///
/// Returns those mounts as host paths, deduplicated and ordered shallow-to-deep so a parent
/// mountpoint is always established before its child — a child bound first would be shadowed when
/// the parent is later mounted over it, silently defeating the protection. The caller creates each
/// before binding (a root the agent could otherwise create fresh) and lays each into the finished
/// mount plan right after the mount that covers its path (`binds::lay_pins`), so the bind that
/// contains a root is in place when the pin lands on it, and whatever is mounted beneath a pin
/// afterwards stays on top of it.
///
/// What it must keep true afterwards is the *destination*: a mount laid after a pin at or above its
/// path would replace what the cage finds there, which is the substitution these pins exist to
/// prevent. Laying each pin after the last such mount makes that structural; a mount laid after it
/// lands beneath it, and only where the pin leaves room: nothing under a root bound from the decoy,
/// nothing read-write under a root bound from itself.
///
/// `binds` are taken in the order they are mounted, the project's own mount last: a path takes the
/// mode of the last one at or above it, and an intermediate is pinned only where that mode lets the
/// cage write.
///
/// Iterates the same root set as [`control_plane_mode`], so a root added there is pinned here
/// automatically.
pub(crate) fn control_plane_pins(binds: &[Bind]) -> Vec<Bind> {
    control_plane_pins_for(binds, &sbx_control_plane_roots())
}

/// The pure core of [`control_plane_pins`], taking the roots explicitly so it is testable without
/// the environment.
fn control_plane_pins_for(binds: &[Bind], roots: &[PathBuf]) -> Vec<Bind> {
    let mut pins: Vec<Bind> = Vec::new();
    let mut seen: std::collections::BTreeSet<PathBuf> = std::collections::BTreeSet::new();
    // Shallow-to-deep, because one root may contain another: the environment decides where each
    // one lives, and `XDG_STATE_HOME` pointed at the config home puts the trust store under the
    // global-config directory. Taken in the other order, the containing root would first be
    // recorded as a read-write intermediate on the way to the inner one and then skipped as
    // already seen, leaving the directory sbx trusts by location writable from the cage. Sorting
    // also keeps the parent-before-child order the mount sequence needs.
    let mut sorted: Vec<&PathBuf> = roots.iter().collect();
    sorted.sort();
    // Every bind that contains a root, whatever its mode. A read-only one shows the cage what the
    // root holds, the control sockets of every session among it, so its roots are pinned to be
    // bound from the decoy; it needs no intermediates (`writable_through`), so it gets its roots
    // alone. A bind at or under a root is left out: it is control plane itself, mounted read-only
    // with what it covers, which is the residual the security model names.
    for bind in binds
        .iter()
        .filter(|b| root_at_or_above(&b.path, roots).is_none())
    {
        for root in sorted
            .iter()
            .copied()
            .filter(|r| r.starts_with(&bind.path) && r.as_path() != bind.path)
        {
            // Each directory strictly between the containing bind and the root, shallow-to-deep: a
            // mountpoint (read-write) so it cannot be renamed to substitute the path below it.
            // Only where the cage writes: under a read-only bind a rename already fails (`EROFS`,
            // and `EBUSY` on the bind's own path), and a pin bound from itself read-write there
            // would reopen what that bind closed.
            for ancestor in ancestors_between(&bind.path, root) {
                if writable_through(binds, &ancestor) && seen.insert(ancestor.clone()) {
                    pins.push(Bind {
                        path: ancestor,
                        writable: true,
                    });
                }
            }
            // The root itself, read-only: a mountpoint (cannot be renamed/removed) whose host
            // contents cannot be written through, and are not shown either: the launcher binds it
            // from an empty decoy, unless a bind or the project lies inside it.
            if seen.insert(root.clone()) {
                pins.push(Bind {
                    path: root.clone(),
                    writable: false,
                });
            }
        }
    }
    // Parent before child across binds too: the binds come in the order they were declared, so a
    // bind deeper in the tree declared first pinned its root before a shallower one pinned the
    // directories above it, which then covered the root's pin. A path sorts after its ancestors.
    pins.sort_by(|a, b| a.path.cmp(&b.path));
    pins
}

/// Why this launch cannot protect sbx's control plane: a symbolic link leads sbx to it, and the
/// cage decides what sbx finds at its end. `None` when nothing does.
///
/// A pin holds a directory in place at its real path. A link on the way to one of sbx's roots
/// cannot be mounted over, so where the cage writes the directory that holds it, it can put a
/// directory of its own there, which the next command reads as sbx's data, trust store or
/// configuration. A link inside a root is safe itself, since the root is pinned, but what it leads
/// to is not when it lies in a tree the cage writes: a profile kept among the user's own files is
/// one the cage could edit, and sbx trusts it by location, as it runs the engines kept in its data
/// directory.
///
/// The global configuration is read whole for such links. The other roots are read for the links
/// directly in them, which only the user can have put there: deeper in the data directory lie the
/// trees the cages write, and a link left in one of them would refuse every later launch.
///
/// `binds` and `closed` are taken as [`repointable_binds`] takes them.
pub(crate) fn replaceable_control_plane(
    binds: &[Bind],
    closed: impl Fn(&Path) -> bool,
) -> Option<String> {
    let mut paths = named_control_plane();
    let roots = resolved_roots(&paths);
    paths.extend(roots.iter().flat_map(|root| links_and_dirs(root).0));
    if let Some(dir) = global_path().as_deref().and_then(Path::parent) {
        paths.extend(links_under(dir));
    }
    replaceable_among(&paths, &roots, binds, closed)
}

/// The pure core of [`replaceable_control_plane`]: the first of `paths` the cage has a hand in, with
/// the `roots` given.
fn replaceable_among(
    paths: &[PathBuf],
    roots: &[PathBuf],
    binds: &[Bind],
    closed: impl Fn(&Path) -> bool,
) -> Option<String> {
    use crate::diag::visible_path;
    use crate::trust::ResolutionStop;
    let written = |at: &Path| writable_through(binds, at) && root_at_or_above(at, roots).is_none();
    paths.iter().find_map(|path| {
        let walk = crate::trust::resolution_walk(path, |at, link| {
            link && written(at) && !at.parent().is_some_and(&closed)
        });
        match walk {
            Err(ResolutionStop::At(link)) => Some(format!(
                "the cage can replace the symbolic link `{}`, which leads to `{}`",
                visible_path(&link),
                visible_path(&trust::canonicalize_existing_prefix(path))
            )),
            Ok(end) if written(&end) && !closed(&end) => Some(format!(
                "the cage can write `{}`, which the symbolic link `{}` leads to",
                visible_path(&end),
                visible_path(path)
            )),
            // Past as many links as the kernel follows, sbx reads nothing through the path either.
            _ => None,
        }
    })
}

/// The symbolic links in the tree at `dir`, in the order of their paths. The walk follows none of
/// them.
fn links_under(dir: &Path) -> Vec<PathBuf> {
    let mut links = Vec::new();
    let mut left = vec![dir.to_path_buf()];
    while let Some(dir) = left.pop() {
        let (found, dirs) = links_and_dirs(&dir);
        links.extend(found);
        left.extend(dirs);
    }
    links.sort();
    links
}

/// The symbolic links directly in `dir`, then the directories there, each in the order of their
/// paths. Nothing for a `dir` that cannot be read, where sbx reads nothing either.
fn links_and_dirs(dir: &Path) -> (Vec<PathBuf>, Vec<PathBuf>) {
    let (mut links, mut dirs) = (Vec::new(), Vec::new());
    for entry in std::fs::read_dir(dir).into_iter().flatten().flatten() {
        match entry.file_type() {
            Ok(kind) if kind.is_symlink() => links.push(entry.path()),
            Ok(kind) if kind.is_dir() => dirs.push(entry.path()),
            _ => {}
        }
    }
    links.sort();
    dirs.sort();
    (links, dirs)
}

/// A bind declared at a path that is not the one it is mounted at.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct BindSource {
    /// The path as declared, `~` expanded.
    pub(crate) declared: PathBuf,
    /// Where it led when the config was read, which is what the launch mounts. `None` when it named
    /// nothing, and the bind is not mounted.
    pub(crate) leads_to: Option<PathBuf>,
}

/// What a launch is told of a bind that would not do what it says, by [`repointable_binds`] first.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Repointable {
    /// The cage decides, or may already have decided, what the path leads to, or writes what the
    /// bind keeps read-only: no launch mounts it.
    Refused(String),
    /// The launch goes on, and the person is told: the path names nothing, so it is not mounted,
    /// and the cage could make a link there, which the next launch refuses, or it could not be told
    /// whether the bind holds.
    Warned(String),
}

/// Each declared bind path whose resolution the cage could decide, among the `sources` of
/// [`Resolved::bind_sources`]: the first symbolic link on the way that lies where the cage writes,
/// or the first name that is not there yet and that it could make.
///
/// The declared path is resolved at every launch, a link cannot be mounted over, and the cage can
/// put another in its place, to any path of the host: the bind would show it, in the bind's mode. An
/// earlier session may have done so already, and nothing on disk tells its link from the user's. So
/// the path to declare is the one the link leads to, once checked.
///
/// A path that no longer leads where it did when the config was read is refused too: a concurrent
/// session's cage can put a directory in the link's place between the two, and the launch would
/// mount what the link led to with no link left to find.
///
/// `binds` are the ones of this launch as [`held_parents`] takes them, in the order they are
/// mounted, the project's mount last. `closed` answers whether a directory is under an `[fs]` mask,
/// which refuses the write.
pub(crate) fn repointable_binds(
    sources: &[BindSource],
    binds: &[Bind],
    closed: impl Fn(&Path) -> bool,
) -> Vec<Repointable> {
    use crate::diag::visible_path;
    use crate::trust::ResolutionStop;
    let mut found = Vec::new();
    for BindSource { declared, leads_to } in sources {
        let source = visible_path(declared);
        let mut linked = false;
        let walk = crate::trust::resolution_walk(declared, |at, link| {
            linked = link;
            let absent = || {
                at.symlink_metadata()
                    .is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound)
            };
            (link || absent()) && writable_through(binds, at) && !at.parent().is_some_and(&closed)
        });
        found.push(match (walk, leads_to) {
            (Err(ResolutionStop::At(at)), _) if linked => {
                let now =
                    crate::trust::kernel_resolution(declared).map_or_else(String::new, |path| {
                        format!(
                            ", and it leads to `{}` now: check that it is the one you meant, since \
                             an earlier session may have changed it",
                            visible_path(&path)
                        )
                    });
                Repointable::Refused(format!(
                    "bind `{source}` goes through a symbolic link the cage can replace, to have a \
                     launch mount any path of this host. Declare the path it leads to instead. The \
                     link is `{}`{now}",
                    visible_path(&at)
                ))
            }
            // The remedy ahead of the second path: a long warning is cut at its end.
            (Err(ResolutionStop::At(at)), None) => Repointable::Warned(format!(
                "bind `{source}` names nothing yet, and the cage can make a symbolic link on its \
                 way, which the next launch would refuse: create it before you launch, or remove \
                 the bind. The missing name is `{}`",
                visible_path(&at)
            )),
            (Ok(now), Some(then)) if now == *then => continue,
            (_, None) => continue,
            (_, Some(then)) => Repointable::Refused(format!(
                "bind `{source}` led to `{}` when the config was read, and no longer does: \
                 something is changing it. Check what it leads to, then launch again",
                visible_path(then)
            )),
        });
    }
    found
}

/// The directories held in place above the project and above each config bind, when a read-write
/// bind contains it: each one strictly between the two, where the cage writes, bound over itself
/// read-write. `binds` are taken as [`control_plane_pins`] takes them, in the order they are
/// mounted, the project's mount last.
///
/// The project and a bind are mounts of their own, which the cage can neither rename nor remove,
/// and the directories above them are ordinary ones in a tree it writes. Moved aside with the mount
/// in it, one of them can be made again with something else at the same path. Under another project,
/// the user's git, their editor and the next launch would read its `.git/config` and its
/// `.sbx.toml`. In the place of a bind, a symbolic link would be what the next launch resolves the
/// bind through, and mounts: any path of the host, in the mode of the bind. A mountpoint is refused
/// the rename (`EBUSY`), and what it holds stays writable.
///
/// A directory that is a bind itself is a mountpoint already, and a bind the project's mount or
/// another's covers is not in the cage. No directory is one of sbx's own roots or lies inside one:
/// those are the cage's to read at most.
pub(crate) fn held_parents(binds: &[Bind]) -> Vec<Bind> {
    held_parents_for(binds, &sbx_control_plane_roots())
}

/// The pure core of [`held_parents`], taking the roots explicitly.
fn held_parents_for(binds: &[Bind], roots: &[PathBuf]) -> Vec<Bind> {
    let mut held = std::collections::BTreeSet::new();
    for (at, inner) in binds.iter().enumerate() {
        let (above, after) = (&binds[..at], &binds[at + 1..]);
        if after.iter().any(|b| inner.path.starts_with(&b.path)) {
            continue;
        }
        held.extend(
            above
                .iter()
                .flat_map(|bind| ancestors_between(&bind.path, &inner.path))
                .filter(|dir| {
                    bind_at(above, dir).is_some_and(|b| b.writable && b.path != *dir)
                        && root_at_or_above(dir, roots).is_none()
                }),
        );
    }
    held.into_iter()
        .map(|path| Bind {
            path,
            writable: true,
        })
        .collect()
}

/// The read-only binds among `binds` that lie in a directory the cage writes, so that the mount of
/// each is all that keeps it from writing there. `binds` are taken as [`held_parents`] takes them.
pub(crate) fn read_only_where_the_cage_writes(binds: &[Bind]) -> Vec<&Bind> {
    let closes = |(at, bind): &(usize, &Bind)| {
        let inside = bind.path.parent();
        !bind.writable
            && inside.is_some_and(|dir| writable_through(binds, dir))
            && bind_at(&binds[at + 1..], &bind.path).is_none()
    };
    binds
        .iter()
        .enumerate()
        .filter(closes)
        .map(|(_, bind)| bind)
        .collect()
}

/// Whether the cage writes at `path` through `binds`: the mode of the one it finds there
/// ([`bind_at`]).
fn writable_through(binds: &[Bind], path: &Path) -> bool {
    bind_at(binds, path).is_some_and(|b| b.writable)
}

/// The bind the cage finds at `path`: the last one at or above it, since the binds come in the
/// order they are mounted and a later one covers an earlier.
fn bind_at<'a>(binds: &'a [Bind], path: &Path) -> Option<&'a Bind> {
    binds.iter().rev().find(|b| path.starts_with(&b.path))
}

/// The directories strictly between `bind` (exclusive) and `root` (exclusive), shallow-to-deep.
/// None when `bind` is not above `root`. Used to enumerate the intermediate mountpoints a pin needs.
fn ancestors_between(bind: &Path, root: &Path) -> Vec<PathBuf> {
    let mut v: Vec<PathBuf> = root
        .ancestors()
        .filter(|a| *a != root && *a != bind && a.starts_with(bind))
        .map(Path::to_path_buf)
        .collect();
    // `Path::ancestors` yields deep-to-shallow; pins need shallow-to-deep (parent before child).
    v.reverse();
    v
}

/// Read the global config (trusted by location, so no trust marker), defaulting to
/// empty when it is absent.
///
/// The second half of the pair is the reason the layer could not be read, when it exists and
/// could not: the merged `RawConfig` is still the empty default, so every read-only verb keeps
/// working and can show what it has, while a launch has the fact it needs to refuse rather than
/// proceed under defaults nobody chose. Absence is not a reason — a machine with no global config
/// is a configured state, and the two must not look alike.
pub(super) fn read_global(warnings: &mut Vec<String>) -> (RawConfig, Option<String>) {
    let Some(path) = global_path() else {
        return (RawConfig::default(), None);
    };
    let (mut global, refused) = match read_layer(&path, warnings) {
        Ok(layer) => (layer.unwrap_or_default(), None),
        Err(why) => {
            warnings.push(format!("ignoring {why}"));
            (RawConfig::default(), Some(why))
        }
    };
    // Here rather than in `load_scoped`, unlike the profile merge: `sbx bundle` and `sbx net
    // groups` read the global layer through this function without going through a resolution, so a
    // merge one level up would leave the inventory verbs describing a config nobody launches.
    let (bundles, groups) = (read_dir_bundles(warnings), read_dir_net_groups(warnings));
    merge_config_dirs(&mut global, bundles, groups, warnings);
    (global, refused)
}

/// The reusable egress groups declared beside the global config (`net-groups/`), as their raw
/// authored entries keyed by name, plus any load warnings. Global-only — matching the resolver,
/// which honors groups only from that directory — so this lists exactly the set a `@<name>`
/// reference can resolve to. A read-only, network-free view for `sbx net groups`; entries are
/// returned verbatim (unclassified), so the caller displays them as declared and may flag a
/// malformed one on its own.
pub(crate) fn net_groups() -> (BTreeMap<String, Vec<String>>, Vec<String>) {
    let mut warnings = Vec::new();
    let (global, _refused) = read_global(&mut warnings);
    let groups = global.net_group_files.into_iter();
    let entries = groups.map(|(name, file)| (name, file.entries));
    (entries.collect(), warnings)
}

/// The egress groups of `net-groups/` as the resolver builds them, for the write gate
/// ([`super::manage`]) to ask whether a rule names one. What is wrong with a group is its file's to
/// say, so the warnings are dropped here: a group that left an entry out still counts it.
pub(super) fn built_net_groups() -> super::NetGroups {
    net_groups_with(&BTreeMap::new())
}

/// [`built_net_groups`] once the groups of `coming`, their entries under their names, are there too.
pub(super) fn net_groups_with(coming: &BTreeMap<String, Vec<String>>) -> super::NetGroups {
    let mut declared = read_dir_net_groups(&mut Vec::new());
    let coming = coming.iter();
    declared.extend(coming.map(|(name, entries)| (name.clone(), entries.clone().into())));
    super::build_net_groups(&mut Vec::new(), declared)
}

/// The tool bundles declared in the global config (`[bundle.<name>]`), plus any load warnings.
///
/// Global-only — matching the fold, which honors bundles only from the global config — so this
/// lists exactly the set a `use` reference can resolve to. A read-only, network-free view for
/// `sbx bundle`; each bundle is returned as authored, so the caller displays it as declared.
pub(crate) fn bundles() -> (BTreeMap<String, RawBundle>, Vec<String>) {
    let mut warnings = Vec::new();
    let (global, _refused) = read_global(&mut warnings);
    // The unknown keys, named here too and not only where an app pulls the bundle in: that fold
    // never reads a bundle nobody references, and one just written is when a misspelling is
    // likeliest.
    for (name, bundle) in &global.bundle {
        warnings.extend(super::unknown_bundle_key_notes(bundle, name));
    }
    (global.bundle, warnings)
}

/// What the keys of the bundle `name` that no app reads earn, written once: the fold that resolves
/// a bundle into an app, the inventory verbs and the verbs that write its file all say it, and a
/// bundle should not be described two ways depending on whether something happens to reference it.
/// Each key sbx does not know, and the `[task.defaults]` table, which no app reads either
/// ([`super::task_defaults_unread`]).
pub(super) fn unread_bundle_keys(name: &str, bundle: &RawBundle) -> Vec<String> {
    let mut notes: Vec<String> = bundle
        .rest
        .keys()
        .map(|key| unknown_bundle_key(name, key))
        .collect();
    if let Some(task) = &bundle.task {
        notes.extend(super::task_defaults_unread(&bundle_source(name), task));
    }
    notes
}

/// What an unknown key on a bundle earns.
fn unknown_bundle_key(name: &str, key: &str) -> String {
    format!(
        "{}: ignoring unknown key `{key}` — sbx does not know this field on a bundle (a bundle \
         carries no `cmd` and no posture; those belong to the app)",
        bundle_source(name)
    )
}

/// How a warning names a bundle, `` bundle `<name>` ``: in the notes of an app that pulls it in,
/// for what the bundle brings, and at a write into the bundle's file, so the two say one sentence.
pub(crate) fn bundle_source(name: &str) -> String {
    format!("bundle `{name}`")
}

/// The label a warning about an entry starts with: the bundle that brought the entry, when it was
/// folded into an app from one ([`bundle_source`]), and `source`, what the app is read from,
/// otherwise. The fold leaves the two indistinguishable but for that stamp, and a note sending the
/// reader to the app's file would send them where the entry is not written.
pub(crate) fn entry_source<'a>(
    source: &'a str,
    from_bundle: Option<&str>,
) -> std::borrow::Cow<'a, str> {
    match from_bundle {
        Some(name) => std::borrow::Cow::Owned(bundle_source(name)),
        None => std::borrow::Cow::Borrowed(source),
    }
}

/// A field of an app that a bundle's entries fold into ([`fold_bundle_into_app`]), by which
/// [`FoldOrigin`] files an entry: by its name in a table, by its text in a list ([`group_key`]
/// for a `shared_credential` group). A resolver table is filed by its fields, which two files may
/// each write some of ([`fold_resolver_tables`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Folded {
    Package,
    Flake,
    Tarball(ResolverField),
    Deb(ResolverField),
    AppImage(ResolverField),
    Binary(ResolverField),
    Open,
    Service,
    Env,
    FreshRelease,
    Allow,
    Deny,
    Mute,
    SharedCredential,
    Reserve,
}

/// The table of one backend, as the [`Folded`] that files a field of it: `Folded::Deb`.
pub(crate) type ResolverTable = fn(ResolverField) -> Folded;

/// A field of a resolver table (`[deb.<name>]` and its three siblings).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum ResolverField {
    /// The table itself, whichever field it holds.
    Table,
    Resolve,
    Libs,
    Main,
}

impl ResolverField {
    const ALL: [Self; 4] = [Self::Table, Self::Resolve, Self::Libs, Self::Main];

    /// Whether this field is read from `table` when another of the same name is folded under it
    /// ([`fold_resolver_tables`]): every field is when it has a `resolve`, and only those it writes
    /// when it has none.
    fn is_set_by(self, table: &schema::RawResolve) -> bool {
        !table.resolve.is_empty()
            || match self {
                Self::Table => true,
                Self::Resolve => false,
                Self::Libs => !table.libs.is_empty(),
                Self::Main => !table.main.is_empty(),
            }
    }
}

/// Which bundle each entry of an app came from, where the fold put it there
/// ([`fold_bundle_into_app`]), so that a warning about the entry names the bundle
/// ([`entry_source`]) and not the app's file, where the entry is not written: the fold leaves the
/// two indistinguishable otherwise. An entry the app declares itself has none, a bundle's entry it
/// shadows included. Host secrets and tasks carry their own stamp (`from_bundle`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct FoldOrigin(BTreeMap<(Folded, String), String>);

impl FoldOrigin {
    /// No entry from a bundle: how every table but an app's is read.
    pub(crate) const NONE: Self = Self(BTreeMap::new());

    /// The bundle the entry `key` of `field` came from, if one did.
    pub(crate) fn bundle(&self, field: Folded, key: &str) -> Option<&str> {
        self.0.get(&(field, key.to_string())).map(String::as_str)
    }

    /// The label a warning about the entry `key` of `field` starts with ([`entry_source`]).
    pub(crate) fn label<'a>(
        &'a self,
        source: &'a str,
        field: Folded,
        key: &str,
    ) -> std::borrow::Cow<'a, str> {
        entry_source(source, self.bundle(field, key))
    }

    /// Records what the bundle `name` brings, the way [`absorb_bundle`] merges it: a later
    /// bundle takes a key of a table, and the first bundle to write an entry of a list keeps it,
    /// since the fold drops the repeats after it.
    fn absorb(&mut self, name: &str, bundle: &RawBundle) {
        let tables: [(Folded, Vec<&String>); 6] = [
            (Folded::Package, bundle.packages.keys().collect()),
            (Folded::Flake, bundle.flakes.keys().collect()),
            (Folded::Open, bundle.open.keys().collect()),
            (Folded::Service, bundle.service.keys().collect()),
            (Folded::Env, bundle.env.keys().collect()),
            (Folded::Reserve, bundle.reserve.keys().collect()),
        ];
        for (field, keys) in tables {
            for key in keys {
                self.0.insert((field, key.clone()), name.to_string());
            }
        }
        let resolvers: [(ResolverTable, _); 4] = [
            (Folded::Tarball, &bundle.tarball),
            (Folded::Deb, &bundle.deb),
            (Folded::AppImage, &bundle.appimage),
            (Folded::Binary, &bundle.binary),
        ];
        for (of, tables) in resolvers {
            for (key, table) in tables {
                for field in ResolverField::ALL {
                    if field.is_set_by(table) {
                        self.0.insert((of(field), key.clone()), name.to_string());
                    }
                }
            }
        }
        let lists = [
            (Folded::FreshRelease, bundle.accepts_fresh_releases.clone()),
            (Folded::Allow, bundle.allow.clone()),
            (Folded::Deny, bundle.deny.clone()),
            (Folded::Mute, bundle.mute.clone()),
            (
                Folded::SharedCredential,
                bundle
                    .shared_credential
                    .iter()
                    .map(|g| group_key(g))
                    .collect(),
            ),
        ];
        for (field, entries) in lists {
            for entry in entries {
                self.0
                    .entry((field, entry))
                    .or_insert_with(|| name.to_string());
            }
        }
    }
}

/// The key [`FoldOrigin`] files a `shared_credential` group under: its entries as written.
pub(crate) fn group_key(group: &[String]) -> String {
    group.join("\n")
}

/// Whether `app` declares the entry `key` of `field` itself, before a bundle is folded into it:
/// such an entry stands over the bundle's ([`fold_bundle_into_app`]).
fn declares(app: &RawApp, field: Folded, key: &str) -> bool {
    let network = match &app.network {
        Some(NetworkField::Table(table)) => Some(table),
        _ => None,
    };
    let listed = |list: fn(&NetworkTable) -> &Vec<String>| {
        network.is_some_and(|table| list(table).iter().any(|entry| entry == key))
    };
    let set = |tables: &BTreeMap<String, schema::RawResolve>, field: ResolverField| {
        tables.get(key).is_some_and(|table| field.is_set_by(table))
    };
    match field {
        Folded::Package => app.packages.contains_key(key),
        Folded::Flake => app.flakes.contains_key(key),
        Folded::Tarball(of) => set(&app.tarball, of),
        Folded::Deb(of) => set(&app.deb, of),
        Folded::AppImage(of) => set(&app.appimage, of),
        Folded::Binary(of) => set(&app.binary, of),
        Folded::Open => app.open.contains_key(key),
        Folded::Service => app.service.contains_key(key),
        Folded::Env => app.env.contains_key(key),
        Folded::FreshRelease => app.accepts_fresh_releases.iter().any(|name| name == key),
        Folded::Allow => listed(|table| &table.allow),
        Folded::Deny => listed(|table| &table.deny),
        Folded::Mute => listed(|table| &table.mute),
        Folded::SharedCredential => network.is_some_and(|table| {
            table
                .shared_credential
                .iter()
                .any(|group| group_key(group) == key)
        }),
        Folded::Reserve => network.is_some_and(|table| {
            table
                .reserve
                .keys()
                .any(|entry| same_destination(entry, key))
        }),
    }
}

/// Read a bundle file from `path` (the file `sbx bundle import` is given, or a sibling a reference
/// points at), returning it keyed by the file's own stem — a bundle file *is* one bundle, and its
/// name is its file name.
///
/// The file goes through the same safety gate as any config (owner-owned, non-world-writable, a
/// plain regular file). An error names why: unsafe/unreadable, not valid TOML, an unusable name, or
/// carrying a key a bundle does not have. That last one is what tells the wrong file apart: a
/// bundle deliberately has no `cmd` and no posture, so an app *profile* handed to `sbx bundle
/// import` — or found under a `bundle/` directory — is refused rather than imported as a toolless
/// bundle.
pub(crate) fn read_bundle_fragment(path: &Path) -> Result<BTreeMap<String, RawBundle>, String> {
    let (name, bytes) = read_named_config(path, &BUNDLE_FILES)?;
    let bundle =
        validate_bundle(&bytes).map_err(|e| format!("{}: {e}", crate::diag::visible_path(path)))?;
    Ok(BTreeMap::from([(name, bundle)]))
}

/// Validate bytes as a bundle file — the shape `sbx bundle import` accepts and the directory reader
/// stores. A key a bundle does not have is the refusal that tells the wrong file apart: a bundle
/// deliberately carries no `cmd` and no posture, so an app profile handed to the bundle verb is
/// refused rather than filed as a toolless bundle.
pub(crate) fn validate_bundle(bytes: &[u8]) -> Result<RawBundle, String> {
    let bundle = schema::parse_bundle(bytes)?;
    if let Some(key) = bundle.rest.keys().next() {
        return Err(format!(
            "`{}` is not a field of a bundle (a bundle carries no `cmd` and no posture; is this \
             an app profile, imported with `sbx app import`?)",
            crate::diag::visible(key)
        ));
    }
    Ok(bundle)
}

/// Read an egress-group file from `path`, returning its entries keyed by the file's own stem. The
/// group counterpart of [`read_bundle_fragment`], with the same safety gate and the same refusal of
/// a key the file's shape does not have — `allow = [...]` written out of habit names no entries and
/// would otherwise import an empty group.
///
/// The entries themselves are returned verbatim: a malformed one is flagged at load like any other,
/// so the import is deliberately not a second validation surface.
pub(crate) fn read_net_groups_fragment(
    path: &Path,
) -> Result<BTreeMap<String, Vec<String>>, String> {
    let (name, bytes) = read_named_config(path, &GROUP_FILES)?;
    let entries = validate_group_file(&bytes)
        .map_err(|e| format!("{}: {e}", crate::diag::visible_path(path)))?;
    Ok(BTreeMap::from([(name, entries)]))
}

/// Validate bytes as an egress-group file, returning its entries. The group counterpart of
/// [`validate_bundle`], refusing a key the shape does not have for the same reason: `allow = [...]`
/// written out of habit names no entries and would file an empty group.
pub(crate) fn validate_group_file(bytes: &[u8]) -> Result<Vec<String>, String> {
    let group = schema::parse_group(bytes)?;
    if let Some(key) = group.rest.keys().next() {
        return Err(format!(
            "`{}` is not a field of a group file (its entries go under `entries`, and its name \
             is the file name)",
            crate::diag::visible(key)
        ));
    }
    Ok(group.entries)
}

/// The name and bytes of a config file addressed by its path: the stem names the entry, and the
/// bytes pass the safety gate every config file passes. Shared by the two fragment readers, which
/// differ only in what they parse afterwards.
fn read_named_config(path: &Path, kind: &FileKind) -> Result<(String, Vec<u8>), String> {
    let name = path
        .file_stem()
        .and_then(|s| s.to_str())
        .map(str::to_string)
        .ok_or_else(|| {
            format!(
                "cannot derive a {} from {}",
                kind.name_kind,
                crate::diag::visible_path(path)
            )
        })?;
    if !(kind.name_ok)(&name) {
        return Err(format!(
            "{}: `{}` is not a usable {} ({FILE_NAME_RULE})",
            crate::diag::visible_path(path),
            crate::diag::visible(&name),
            kind.name_kind
        ));
    }
    let bytes = safety::read_safe_bytes(path).map_err(|e| e.to_string())?;
    Ok((name, bytes))
}

/// Read the project config and decide its trust on the *same bytes* it parses, so
/// the verdict and the applied content cannot belong to two different files. An
/// absent file is simply no project layer, `Ok(None)`; an unsafe or unparseable one, or a
/// link that leads nowhere, is `Err`, naming it, for the caller to set aside and weigh as
/// [`read_global`]'s refusal is weighed. A config that cannot be trust-checked (no store) is treated as
/// untrusted — fail closed.
///
/// Returns the parsed config, its trust verdict, and the validated `(filename,
/// bytes)` of every sibling mise file — read here, once, through the safety gate.
///
/// Threading those bytes out (rather than re-reading them later) means the launcher
/// maps exactly the content the verdict covers, and the safety gate runs once.
fn read_project(
    cwd: &Path,
    warnings: &mut Vec<String>,
) -> Result<Option<(RawConfig, TrustState, trust::MiseInputs)>, String> {
    let path = cwd.join(PROJECT_CONFIG);
    let Some(bytes) = safety::read_if_present(&path).map_err(|e| e.to_string())? else {
        return Ok(None);
    };
    // First, so that a file holding more than sbx reads of one is refused before anything is made
    // of what it lists.
    let mut dropped = Vec::new();
    let cfg = schema::parse_project_layer(&bytes, &mut dropped)
        .map_err(|e| format!("{}: {e}", path.display()))?;

    // Fold the sibling mise files and the sops files the config names into the verdict —
    // trust covers every one of them. A present-but-unsafe one is unverifiable, so the project
    // is never trusted: `Changed` when it was approved, which stops a launch, `Untrusted` when it
    // never was. Its `.sbx.toml` still parses (its `[fs]` masks and its `timezone` apply), but
    // its security fields drop. Verdict over the exact bytes that will
    // be parsed (closes the trust→parse window): hash these bytes — framed with the covered
    // files — and compare to the marker, never re-reading. Only the mise half travels on to
    // the launcher; the sops half is read again, and checked again, at each resolution.
    let (declared, refused) = trust::declared_mise_files(&bytes);
    for refused in refused {
        warnings.push(format!("{}: {refused}", path.display()));
    }
    for name in trust::declared_out_of_project(&path, &declared) {
        warnings.push(format!(
            "{}: `{}` entry `{}` ignored: it leads out of the project through a link, or \
             through too many",
            path.display(),
            trust::MISE_FILES_KEY,
            crate::diag::visible(name)
        ));
    }
    let covered = trust::mise_inputs_for(&path, &bytes).and_then(|mise| {
        let sops = trust::sops_inputs_for(&path, &bytes)?;
        Ok((mise, sops))
    });
    let (state, mise_inputs) = match covered {
        Err(e) => {
            let state = trust::default_store_dir().map_or(TrustState::Untrusted, |store| {
                trust::unverifiable_verdict(&store, &path)
            });
            warnings.push(format!("{UNVERIFIABLE} {}: {e}", path.display()));
            (state, Vec::new())
        }
        Ok((mise_inputs, sops_inputs)) => {
            let state = match trust::default_store_dir() {
                Some(store) => trust::verdict_for_hash(
                    &store,
                    &path,
                    &trust::content_hash(&bytes, &[mise_inputs.as_slice(), &sops_inputs].concat()),
                ),
                None => {
                    warnings.push(format!(
                        "cannot locate the trust store; treating {} as untrusted",
                        path.display()
                    ));
                    TrustState::Untrusted
                }
            };
            (state, mise_inputs)
        }
    };

    for d in dropped {
        warnings.push(format!("{}: {d}", path.display()));
    }
    Ok(Some((cfg, state, mise_inputs)))
}

/// The project's mise file, the verdict gating it, and its validated bytes, for
/// `sbx config` and the launcher's `[env]` mapping. `None` when the project declares
/// none. A mise file present without a usable `.sbx.toml` to anchor it is not honored
/// — when there is no `.sbx.toml` at all, the no-op is surfaced as a warning so it is
/// never silent; an unsafe or unparseable `.sbx.toml` already warned on its own
/// account. `validated` carries the safety-gated `(filename, bytes)` read in
/// [`read_project`] (empty when none was safely readable).
///
/// A file mise would read under a name the trust gate does not cover is named in a warning whatever
/// the verdict: a cage's mise is kept off it in every case.
fn mise_status(
    cwd: &Path,
    project_state: Option<TrustState>,
    validated: trust::MiseInputs,
    listed: &[String],
    warnings: &mut Vec<String>,
) -> (Option<MiseConfig>, Vec<std::path::PathBuf>) {
    let declared = trust::declared_in(&validated);
    // A file the config lists is not named as one to list: if it is not read, the load has said
    // why under its entry.
    if let Some(warning) = uncovered_mise_warning(&trust::uncovered_mise_files(cwd, listed)) {
        warnings.push(warning);
    }
    let files = trust::mise_files_named(&cwd.join(PROJECT_CONFIG), &declared);
    if files.is_empty() {
        return (None, Vec::new());
    }
    // List every discovered file — all of them are folded into trust and would be
    // read together, so showing only the first would understate the gated surface. By its path in
    // the project: `.mise/config.toml` and `.config/mise/config.toml` share a file name, and so may
    // the files a config adds.
    let name = files
        .iter()
        .map(|p| {
            p.strip_prefix(cwd)
                .unwrap_or(p)
                .to_string_lossy()
                .into_owned()
        })
        .collect::<Vec<_>>()
        .join(", ");
    match project_state {
        Some(state) => (
            Some(MiseConfig {
                name,
                state,
                files: validated,
            }),
            Vec::new(),
        ),
        None => {
            if matches!(safety::standing_at(&cwd.join(PROJECT_CONFIG)), Ok(None)) {
                warnings.push(format!(
                    "mise file ({name}) ignored: mise is anchored on `{PROJECT_CONFIG}`, \
                     which is missing — add one (it may be empty) to enable it"
                ));
            }
            // Returned rather than dropped: saying the file is ignored is not the same as making
            // it inert, and the launcher has to keep the cage's own mise off the project too.
            (None, files)
        }
    }
}

/// The note for the files a project lists and does not have ([`trust::absent_mise_files`]); `None`
/// when there are none.
pub(crate) fn absent_mise_note(files: &[String]) -> Option<String> {
    let named: Vec<String> = files
        .iter()
        .map(|file| format!("`{}`", crate::diag::visible(file)))
        .collect();
    let are = match files {
        [] => return None,
        [_] => "is",
        _ => "are",
    };
    Some(format!(
        "{} {are} listed in `{}` and not there: a file is read once it exists and `sbx trust` \
         approves what it holds",
        crate::diag::first_named(&named, named.len()),
        trust::MISE_FILES_KEY,
    ))
}

/// The warning for the project files mise would read and a cage's mise is kept off
/// ([`trust::uncovered_mise_files`]); `None` when there are none. The names are the project's, so
/// they are written out, and a few stand for the rest.
fn uncovered_mise_warning(files: &[String]) -> Option<String> {
    const NAMED: usize = 3;
    if files.is_empty() {
        return None;
    }
    let named = files
        .iter()
        .take(NAMED)
        .map(|file| crate::diag::visible(file))
        .collect::<Vec<_>>()
        .join(", ");
    let more = match files.len().saturating_sub(NAMED) {
        0 => String::new(),
        more => format!(" (and {more} more)"),
    };
    Some(format!(
        "mise file ({named}){more} not read: the cage's mise reads only the names `sbx trust` \
         covers — declare what it holds in `mise.toml`, or list the file in `{}` in \
         {PROJECT_CONFIG}",
        trust::MISE_FILES_KEY
    ))
}

/// Read, safety-gate, and parse a config file with no trust marker (the global
/// layer). `Ok(None)` when the file is absent; `Err` when it exists but cannot be
/// turned into a layer.
///
/// Absence is the only reading that may quietly yield nothing. A file that is there and unusable —
/// refused by the safety gate, unreadable, unparseable, or a link to nothing — is not the same as a machine with no
/// global config, and answering as though it were hands the launch a posture nobody chose: this is
/// the layer that carries `[proc]`, `[network]` and `[fs]`, whose built-in defaults are the
/// permissive end of each. The caller decides what to do with the refusal; the gate's own verdict
/// (`PermissionDenied`, "refusing to load config") already names why.
fn read_layer(path: &Path, warnings: &mut Vec<String>) -> Result<Option<RawConfig>, String> {
    match safety::read_if_present(path) {
        Ok(Some(bytes)) => {
            let mut dropped = Vec::new();
            let parsed = schema::parse_layer(&bytes, &mut dropped);
            for d in dropped {
                warnings.push(format!("{}: {d}", path.display()));
            }
            parsed
                .map(Some)
                .map_err(|e| format!("{}: {e}", crate::diag::visible_path(path)))
        }
        Ok(None) => Ok(None),
        Err(e) => Err(e.to_string()),
    }
}

/// The global config path: `$XDG_CONFIG_HOME/sbx/sbx.toml` when that is absolute,
/// else `$HOME/.config/sbx/sbx.toml`. `None` when neither yields an absolute base
/// (the same fail-closed stance the trust store takes — never resolve against the
/// current directory).
pub(super) fn global_path() -> Option<PathBuf> {
    if let Some(xdg) = std::env::var_os("XDG_CONFIG_HOME") {
        let p = PathBuf::from(xdg);
        if p.is_absolute() {
            return Some(p.join("sbx").join(GLOBAL_CONFIG));
        }
    }
    let home = PathBuf::from(std::env::var_os("HOME")?);
    home.is_absolute()
        .then(|| home.join(".config/sbx").join(GLOBAL_CONFIG))
}

/// The imported-profiles directory (`…/sbx/apps/`), a sibling of the global config. `None` when
/// no config base resolves, like [`global_path`]; `sbx app import`/`rm`/`list` and [`load()`] all
/// route through this one place so the location can never drift.
pub(crate) fn profiles_dir() -> Option<PathBuf> {
    global_path().and_then(|p| p.parent().map(|d| d.join(PROFILES_DIR)))
}

/// Whether `path` names a file of [`profiles_dir`], asked of the directory it resolves to rather
/// than of how it is spelled: `apps/../apps/x.toml`, a link to the directory and a bare `x.toml`
/// given from inside it are each a profile the loader reads as one. Both sides are resolved as far
/// as they exist ([`crate::trust::canonicalize_existing_prefix`]), so a profile about to be written
/// into a directory not made yet is still recognised as one.
pub(crate) fn is_profile_file(path: &Path) -> bool {
    in_config_dir(profiles_dir(), path)
}

/// What the loader reads the config file at `path` as, by the directory it is in
/// ([`config_shape`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ConfigShape {
    /// The global `sbx.toml`, a config layer that reads no inline `[app.<name>]` table.
    Global,
    /// Any other config layer: a project's `.sbx.toml`, or another `-c` file.
    Layer,
    /// A global app's profile, a file of [`profiles_dir`], read as one app.
    Profile,
    /// A file of [`bundles_dir`], read as one bundle keyed by its file stem.
    Bundle,
    /// A file of [`net_groups_dir`], read as one egress group keyed by its file stem.
    Group,
}

/// What the loader reads `path` as: a file of `apps/`, `bundles/` or `net-groups/` beside the
/// global config is the one app, bundle or egress group it holds, read whole or dropped whole, and
/// any other file a config layer, the global one or not. Asked of the directory the path resolves
/// to, as [`is_profile_file`] asks it, and of the [`config_entry`] the file is read as.
pub(crate) fn config_shape(path: &Path) -> ConfigShape {
    shape_in_place(&config_entry(path))
}

/// [`config_shape`], asked of `path` where it sits, whatever links to it.
fn shape_in_place(path: &Path) -> ConfigShape {
    if is_global_config(path) {
        ConfigShape::Global
    } else if is_profile_file(path) {
        ConfigShape::Profile
    } else if in_config_dir(bundles_dir(), path) {
        ConfigShape::Bundle
    } else if in_config_dir(net_groups_dir(), path) {
        ConfigShape::Group
    } else {
        ConfigShape::Layer
    }
}

/// Whether `path` is the global config: a file of the directory it resolves to, as
/// [`is_profile_file`] asks it, under the global config's own name. One of the files trusted by
/// location ([`trusted_by_location`]), and the one layer that reads no `[apps]` table.
pub(crate) fn is_global_config(path: &Path) -> bool {
    global_path().is_some_and(|global| {
        global.file_name() == path.file_name()
            && in_config_dir(global.parent().map(Path::to_path_buf), path)
    })
}

/// The entry of sbx's config directory that the file at `path` is read as: `path` itself, unless an
/// entry links to it from that directory, and then that entry.
///
/// The global config and each file of `apps/`, `bundles/` and `net-groups/` may be a link, into a
/// dotfiles checkout say, and the loader reads the file the link reaches as that entry: under the
/// entry's name, by the global config's rules or a profile's, trusted by location. A `-c` naming
/// that file is judged, named and reported as the entry, so that what a write says of it is what a
/// launch does with it.
///
/// The links are looked for among the files the loader reads ([`named_toml_files`]), the global
/// config first, then `apps/`, `bundles/` and `net-groups/`, each in name order. A file two entries
/// link to is read as both and taken here as the first. A project's config is never an entry,
/// whatever links to it: a launch from its directory reads it as a layer under its own trust
/// ([`is_project_config_file`]). A link that leads nowhere yet is matched by the file it names
/// ([`reached`]), so the file a write creates there is the entry the loader then reads it as.
pub(crate) fn config_entry(path: &Path) -> PathBuf {
    if is_project_config_file(path) || shape_in_place(path) != ConfigShape::Layer {
        return path.to_path_buf();
    }
    let target = reached(path);
    // An entry that is no link resolves to itself, inside the directory `shape_in_place` read.
    let links_here = |entry: &Path| reached(entry) == target;
    let global = global_path()
        .into_iter()
        .filter(|global| links_here(global));
    let files = [
        (profiles_dir(), &APP_FILES),
        (bundles_dir(), &BUNDLE_FILES),
        (net_groups_dir(), &GROUP_FILES),
    ]
    .into_iter()
    .filter_map(|(dir, kind)| dir.map(|dir| (dir, kind)))
    .flat_map(|(dir, kind)| named_toml_files(&dir, kind, &mut Vec::new()))
    .map(|(_, file)| file)
    .filter(|file| links_here(file));
    global
        .chain(files)
        .next()
        .unwrap_or_else(|| path.to_path_buf())
}

/// The file `path` reaches once every link along it is followed: its canonical form when it exists,
/// and otherwise the file the last link names, from the existing part of its path on
/// ([`crate::trust::canonicalize_existing_prefix`]). A link that leads nowhere, to a file a
/// dotfiles checkout has not written yet, still names the file a write through it would make.
pub(crate) fn reached(path: &Path) -> PathBuf {
    if let Ok(found) = std::fs::canonicalize(path) {
        return found;
    }
    let mut at = path.to_path_buf();
    // As many hops as the kernel follows: past that, a chain is a loop and reaches no file.
    for _ in 0..40 {
        let Ok(next) = std::fs::read_link(&at) else {
            break;
        };
        // A link's relative target is read from the directory the link sits in.
        at = match at.parent() {
            Some(dir) => dir.join(next),
            None => next,
        };
    }
    crate::trust::canonicalize_existing_prefix(&at)
}

/// The name the loader keys the file at `path` under, where a file's name is its key: the stem of
/// its [`config_entry`].
pub(crate) fn entry_stem(path: &Path) -> String {
    config_entry(path)
        .file_stem()
        .unwrap_or_default()
        .to_string_lossy()
        .into_owned()
}

/// Whether `path` is a config file the loader reads for where it sits, with no trust marker
/// consulted: the global config, or a file of `apps/`, `bundles/` or `net-groups/` beside it
/// ([`config_shape`]), each asked of the directory the path resolves to. A verb that records or
/// reports trust answers such a file as trusted by location rather than write a marker no reader
/// consults, or report a gate a launch never stops at.
pub(crate) fn trusted_by_location(path: &Path) -> bool {
    config_shape(path) != ConfigShape::Layer
}

/// How a launch comes to apply the config file at `path`, which is what trusting it can mean.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TrustBy {
    /// The loader reads it for where it sits, with no marker consulted ([`trusted_by_location`]).
    Location,
    /// A project's config: a launch from its directory reads it under its own marker
    /// ([`is_project_config_file`]).
    Marker,
    /// Any other file: no trust is recorded under its path, since a launch reads a marker only for
    /// a project's `.sbx.toml`, keyed by that path and never by the file a link there reaches
    /// ([`crate::trust::canonical_path`]). A launch that names the file (`--config @<file>`)
    /// applies it as written, trusted by that invocation; a project whose `.sbx.toml` links to it
    /// ([`is_read_as_the_project_config`]) reads it under that link's marker, and a write made from
    /// there meets that gate.
    Unrecorded,
}

/// [`TrustBy`] for the config file at `path`: the one answer every verb that writes, records or
/// reports trust gives of a file.
pub(crate) fn trust_by(path: &Path) -> TrustBy {
    if trusted_by_location(path) {
        TrustBy::Location
    } else if is_project_config_file(path) {
        TrustBy::Marker
    } else {
        TrustBy::Unrecorded
    }
}

/// Whether `path` is the file a launch from `cwd` reads as its project config: the
/// [`PROJECT_CONFIG`] there, however it is spelled, or the file a link there leads to
/// ([`reached`]), not created yet included.
pub(crate) fn is_read_as_the_project_config(cwd: &Path, path: &Path) -> bool {
    let own = cwd.join(PROJECT_CONFIG);
    path == own || reached(path) == reached(&own)
}

/// Whether `path` carries the name of a project's config, [`PROJECT_CONFIG`]. Such a file is the
/// project's wherever it sits, `apps/`, `bundles/` and `net-groups/` included: a launch from its
/// directory reads it as a config layer, under its own trust marker, so nothing else is read from
/// it ([`named_toml_files`]) or written to it ([`is_valid_file_name`]).
pub(crate) fn is_project_config_file(path: &Path) -> bool {
    path.file_name() == Some(std::ffi::OsStr::new(PROJECT_CONFIG))
}

/// Whether `name` can key a file of `apps/`, `bundles/` or `net-groups/`: the rule an app's name
/// keeps ([`is_valid_app_name`]), less the one name whose file is a project's config
/// ([`is_project_config_file`]). An app a project declares inline has no file of its own, and may
/// carry that name.
pub(crate) fn is_valid_file_name(name: &str) -> bool {
    is_valid_app_name(name) && !is_project_config_file(Path::new(&format!("{name}.toml")))
}

/// [`is_valid_file_name`]'s rule as a refusal states it, for a profile, a tool bundle and an egress
/// group alike.
pub(crate) const FILE_NAME_RULE: &str =
    "1–64 of [A-Za-z0-9._-], not beginning with `-`, not `.`/`..`/`.sbx`";

/// Whether `path` is a file of `dir` that is not a project's config, resolved on both sides as far
/// as they exist, for [`is_profile_file`], [`is_global_config`] and [`config_shape`].
fn in_config_dir(dir: Option<PathBuf>, path: &Path) -> bool {
    if is_project_config_file(path) {
        return false;
    }
    match (dir, path.parent()) {
        (Some(dir), Some(parent)) => {
            crate::trust::canonicalize_existing_prefix(&dir)
                == crate::trust::canonicalize_existing_prefix(parent)
        }
        _ => false,
    }
}

/// The profile file for app `name` (`…/sbx/apps/<name>.toml`), or `None` when no config base
/// resolves **or** `name` is not one an app may carry. The counterpart of [`profiles_dir`] for a
/// single app — the target an app-scoped global write (`sbx net allow -a <name> --save -g`,
/// `sbx config … --app <name> -g`) reaches.
///
/// The name is a path component here, so it is held to [`is_valid_app_name`] at the join rather
/// than only where a diagnostic is produced. Every verb that writes through this validates first
/// and says so in the caller's own words; the completion oracle does not, and cannot — it prints
/// nothing but candidates, and `sbx net unallow --app ../../evil <TAB>` read the rules out of a
/// file beside the profiles directory and offered them. The two checks sit far apart and only one
/// of them can name the file it reached, which is why both are here.
///
/// Folding a refused name onto `None` keeps the signature honest: `None` has always meant "there
/// is no profile file to speak of", and a name that cannot address one is that same answer.
pub(crate) fn profile_path(name: &str) -> Option<PathBuf> {
    if !is_valid_file_name(name) {
        return None;
    }
    profiles_dir().map(|d| d.join(format!("{name}.toml")))
}

/// Why app `name`'s declaration cannot be told from `cfg`, when it cannot: a launch of the app is
/// refused (a bundle it uses could not be resolved, its profile could not be loaded), or `cfg` has
/// no such app while its profile is there, or cannot be looked at. The load drops a profile it
/// cannot read or parse with a warning, so such an app reads as declaring nothing. `None` when
/// `cfg` says what the app declares, which includes an app no file declares any more.
///
/// For a verb that removes what an app does not declare: it acts on `cfg` only when this is `None`.
pub(crate) fn undeclarable_app(cfg: &super::Resolved, name: &str) -> Option<String> {
    let why = match cfg.apps.get(name) {
        Some(app) => (!app.refusals.is_empty()).then(|| app.refusals.join("; ")),
        None => unloaded_profile(&profiles_dir()?, name),
    };
    why.map(|why| format!("app `{name}` {why}"))
}

/// Why the profile of an app no profile was loaded for may declare it all the same: its file is
/// there under `dir`, or cannot be looked at. `None` when there is none.
fn unloaded_profile(dir: &Path, name: &str) -> Option<String> {
    if !is_valid_file_name(name) {
        return None;
    }
    let path = dir.join(format!("{name}.toml"));
    let there = safety::standing_at(&path).transpose()?;
    Some(match there {
        Ok(at) if at == path => format!(
            "has a profile, {}, that is there and could not be loaded",
            crate::diag::visible_path(&path)
        ),
        Ok(link) => format!(
            "may have a profile that could not be loaded: {} is a link that leads nowhere",
            crate::diag::visible_path(&link)
        ),
        Err(e) => format!("may have a profile that could not be loaded: cannot read {e}"),
    })
}

/// Refuse the launch of each app of `resolved` whose profile under `dir` is not one of `loaded`.
///
/// The load drops a profile it cannot read or parse, and a project that names the same app then
/// declares it alone: its `cmd`, trusted or not, is the app's, and the posture the profile set is
/// the baseline's. The app is refused, as a configuration file that cannot be read refuses every
/// launch, and what it declares is not told ([`undeclarable_app`]).
fn refuse_unloaded_profiles(resolved: &mut Resolved, loaded: &BTreeSet<String>, dir: &Path) {
    for (name, app) in &mut resolved.apps {
        if !loaded.contains(name)
            && let Some(why) = unloaded_profile(dir, name)
        {
            app.warnings
                .push(format!("{why}, so a launch of this app stops"));
            app.refusals.push(why);
        }
    }
}

/// Why the apps `cfg` resolved may not be every app the imported profiles declare, when they may
/// not: the profiles directory cannot be read, or an app of a profile there cannot be told
/// ([`undeclarable_app`]), or an app of `cfg` is refused. For a verb that removes what no app
/// declares across every app, as `sbx gc --prune` does with the package roots of a project.
pub(crate) fn undeclarable_apps(cfg: &super::Resolved) -> Vec<String> {
    let mut why: Vec<String> = cfg
        .apps
        .keys()
        .filter_map(|name| undeclarable_app(cfg, name))
        .collect();
    why.extend(unloaded_profiles(cfg));
    why
}

/// The part of [`undeclarable_apps`] about the apps `cfg` does not have: the profile of each that is
/// there and was not loaded, or the profiles directory when it cannot be read.
pub(crate) fn unloaded_profiles(cfg: &super::Resolved) -> Vec<String> {
    let mut why = Vec::new();
    let Some(dir) = profiles_dir() else {
        return why;
    };
    let entries = match safety::list_if_present(&dir) {
        Ok(Some(entries)) => entries,
        Ok(None) => return why,
        Err(e) => {
            why.push(format!("cannot read {e}"));
            return why;
        }
    };
    for entry in entries {
        let entry = match entry {
            Ok(entry) => entry,
            Err(e) => {
                why.push(unlisted_profiles(&dir, &e));
                continue;
            }
        };
        let file_name = entry.file_name();
        // A name the load would not key an app under never declared one.
        let Some(name) = file_name
            .to_str()
            .and_then(|n| n.strip_suffix(".toml"))
            .filter(|n| is_valid_file_name(n))
        else {
            continue;
        };
        if !cfg.apps.contains_key(name)
            && let Some(reason) = undeclarable_app(cfg, name)
        {
            why.push(reason);
        }
    }
    why
}

/// What [`undeclarable_apps`] says of the profiles directory when its listing ends on an error. The
/// directory is written out: it sits under the config base, whose path the environment chose.
fn unlisted_profiles(dir: &Path, e: &io::Error) -> String {
    format!("cannot read {}: {e}", crate::diag::visible_path(dir))
}

/// The imported-bundles directory (`…/sbx/bundles/`), a sibling of the global config. `None` when
/// no config base resolves, like [`profiles_dir`], whose role it plays for bundles: one file per
/// bundle, read by [`read_global`] and written by `sbx bundle import`, so the location has a single
/// definition here.
pub(crate) fn bundles_dir() -> Option<PathBuf> {
    global_path().and_then(|p| p.parent().map(|d| d.join(BUNDLES_DIR)))
}

/// The imported-groups directory (`…/sbx/net-groups/`), a sibling of the global config. The
/// egress-group counterpart of [`bundles_dir`].
pub(crate) fn net_groups_dir() -> Option<PathBuf> {
    global_path().and_then(|p| p.parent().map(|d| d.join(NET_GROUPS_DIR)))
}

/// The posture an importable app profile would grant, in human-readable lines — shown so the
/// deliberate `sbx app import` is informed (it is the consent act; an imported profile is then
/// honored even on an untrusted project, so what it grants must be visible).
#[derive(Debug)]
pub(crate) struct ProfilePreview {
    /// Display lines: the command, the bundles it names, home scope, tools, binds, network, and each
    /// credential by destination + source *locator* (never a plaintext value — a profile carries only
    /// a locator).
    pub(crate) summary: Vec<String>,
    /// The bundles the profile names in `use`. Surfaced so the importer can say which of them are
    /// not declared yet: a profile that names a bundle is not self-contained, and a missing one
    /// stops the app's launch until it is imported, which the import is the moment to say.
    pub(crate) uses: Vec<String>,
    /// The egress groups the profile references with `@<name>` in its own `allow`/`deny`/`mute`.
    /// A bundle is not the only second file an app can be short of: a group is global-only, so a
    /// profile that references one and finds it undefined loses those rules silently — the import
    /// is the moment to say so, exactly as for a bundle. Only the profile's *own* references are
    /// here; the groups its bundles reference are invisible from these bytes by construction (this
    /// resolves nothing from disk), and are reported by `sbx bundle import` instead.
    pub(crate) groups: Vec<String>,
}

/// Validate bytes as an importable app profile: they must parse as a top-level [`schema::RawApp`]
/// and declare a `cmd` that names a program. The `cmd` requirement is both a real rule (a profile
/// with no command is not launchable) and the guard against the wrong shape — a file wrapped in `[app.<name>]` parses
/// as an empty app, which this refuses with a hint rather than importing a silently-empty profile.
/// Returns the granted posture for display, or a human-readable reason to refuse. Reads nothing
/// from disk and resolves no secret — only the *shape* and *locators* are inspected.
pub(crate) fn validate_profile(bytes: &[u8]) -> Result<ProfilePreview, String> {
    let app = schema::parse_app(bytes)?;
    let argv = app.cmd.clone().map(schema::RawCmd::into_argv);
    if argv.is_none_or(|argv| argv.is_empty()) {
        return Err(
            "a profile must declare a `cmd` (the command to run). A profile file holds the \
                    app's fields at the top level — if you wrapped it in an `[app.<name>]` table, \
                    remove the wrapper (the name comes from the file name)"
                .to_string(),
        );
    }
    Ok(ProfilePreview {
        summary: describe_app_posture(&app),
        uses: app.uses.clone(),
        groups: referenced_groups(app.network.as_ref()),
    })
}

/// The egress groups a raw `network` field references, across its three lists and its `reserve`
/// keys. The bare-string posture form has no lists at all, so it references nothing. What counts
/// as a reference is [`super::group_ref`]'s single definition, shared with the fold that resolves
/// it.
fn referenced_groups(network: Option<&NetworkField>) -> Vec<String> {
    let Some(NetworkField::Table(table)) = network else {
        return Vec::new();
    };
    super::group_refs(
        table
            .allow
            .iter()
            .chain(table.deny.iter())
            .chain(table.mute.iter())
            .chain(table.reserve.keys()),
    )
}

/// Render one raw bind for the import posture summary: its path, with a ` (rw)` marker when the
/// bind is read-write (the more-privileged, exceptional case worth flagging before import). An
/// unrecognized mode is shown verbatim (`(mode X?)`) so a typo is visible, and a table missing its
/// `path` reads as `(bind without a path)` so a malformed entry is not silently blank.
pub(super) fn describe_raw_bind(bind: &RawBind) -> String {
    match bind {
        RawBind::Path(p) => p.clone(),
        RawBind::Detailed(t) => {
            let path = t.path.as_deref().unwrap_or("(bind without a path)");
            match t.mode.as_deref() {
                None | Some("ro") => path.to_string(),
                Some("rw") => format!("{path} (rw)"),
                Some(other) => format!("{path} (mode {other}?)"),
            }
        }
    }
}

/// Reduce one report line to a single safe display line, [`crate::diag::one_line`]: every control
/// character (a newline, a carriage return, an ANSI escape introducer) and every character that
/// reorders a line becomes a space, and runs of whitespace collapse.
///
/// Applied to the assembled report rather than to each interpolated value, so a field added later
/// is covered without anyone remembering to. The values come verbatim out of a profile nothing has
/// validated at this point — the charset and shape validators run at resolution, long after the
/// import — and the report is the only text that states what the import granted. A bind path
/// carrying a newline forges a whole extra line that reads like a genuine one; an escape sequence
/// moves the cursor up and erases the grants already printed; a right-to-left override lays out
/// the rest of the line backwards, so a path reads as another one. That is the same reason
/// [`super::secrets::validate_secret_name`] narrows its charset and
/// [`super::secrets::sanitize_description`] cleans free text.
///
/// Unlike `sanitize_description`, nothing is truncated: a line is long here because the profile
/// grants that much, and dropping its tail would conceal exactly what the report exists to show.
pub(super) fn one_display_line(line: &str) -> String {
    crate::diag::one_line(line)
}

/// Build the posture summary for a raw app profile: the command, the persistent-home scope, the
/// extra tools, the binds (each read-only or read-write, a `(rw)` marker flagging the latter), the
/// network posture, and each injected credential by destination and source *locator*. A profile
/// never carries a plaintext secret — only a locator (`env://VAR`, a `key`) — so this is safe to
/// display and to share.
///
/// Every line leaves through [`one_display_line`]: the values are the profile's own bytes, and this
/// report is what the user judges the import by.
fn describe_app_posture(app: &RawApp) -> Vec<String> {
    let mut lines = Vec::new();
    if let Some(cmd) = &app.cmd {
        lines.push(format!("command: {}", cmd.clone().into_argv().join(" ")));
    }
    // Read by the resolution's own validation, so the report grants no more than the launch will:
    // a contract the launch ignores is said to be ignored, and why, never left to the catch-all.
    if let Some(contract) = &app.contract {
        let cmd = app
            .cmd
            .clone()
            .map(schema::RawCmd::into_argv)
            .unwrap_or_default();
        let mut why = Vec::new();
        lines.push(
            match super::validate_contract(&mut why, "", contract.clone(), &cmd) {
                Some(contract) => format!(
                    "contract: {} (appended to the command)",
                    contract.appended()
                ),
                None => format!(
                    "contract: ignored at launch — {}",
                    why.first()
                        .and_then(|w| w.split_once(" — "))
                        .map_or("", |(_, reason)| reason)
                ),
            },
        );
    }
    lines.push(format!(
        "home: {}",
        app.home_scope.as_deref().unwrap_or("global")
    ));
    // The bundles this profile names belong in the *granted posture*: a bundle contributes a tool,
    // environment, egress rules and possibly a credential, so importing a profile that names one
    // grants all of that too. Listing it here keeps the consent report honest about what arrives.
    if !app.uses.is_empty() {
        lines.push(format!("uses bundles: {}", app.uses.join(", ")));
    }
    if !app.packages.is_empty() {
        // Each with where it comes from, which its name does not tell.
        let declared = app.packages.iter();
        let declared: Vec<String> = declared.map(|(n, from)| format!("{n} -> {from}")).collect();
        lines.push(format!("packages: {}", declared.join(", ")));
    }
    if !app.binds.is_empty() {
        let descs: Vec<String> = app.binds.iter().map(describe_raw_bind).collect();
        lines.push(format!("binds: {}", descs.join(", ")));
    }
    match &app.network {
        None => {}
        Some(NetworkField::Posture(p)) => lines.push(format!("network: {p}")),
        Some(NetworkField::Table(t)) => {
            let mut s = format!(
                "network: {}",
                t.mode
                    .as_deref()
                    .unwrap_or("(no `mode`: the global config's `deny` or `ask`, else `deny`)")
            );
            if !t.allow.is_empty() {
                s.push_str(&format!(" — allow {}", t.allow.join(", ")));
            }
            if !t.deny.is_empty() {
                s.push_str(&format!(" — deny {}", t.deny.join(", ")));
            }
            for (entry, reserved) in &t.reserve {
                let by = reserved.by.as_deref().unwrap_or_default().join(", ");
                s.push_str(&format!(" — reserve {entry} for {by}"));
            }
            lines.push(s);
        }
    }
    if let Some(gui) = &app.gui {
        lines.push(format!("gui: {gui}"));
    }
    // The grants a profile arrives with, each of which widens what the cage reaches of the host —
    // and each of which lands in the *global* config, where it is trusted by location. A consent
    // report that omitted them would be consent to something unstated.
    if let Some(devices) = &app.devices
        && !devices.allow.is_empty()
    {
        lines.push(format!("devices: {}", devices.allow.join(", ")));
    }
    if let Some(seccomp) = &app.seccomp
        && !seccomp.allow.is_empty()
    {
        lines.push(format!("seccomp allow: {}", seccomp.allow.join(", ")));
    }
    if let Some(ssh_agent) = &app.ssh_agent
        && !ssh_agent.allow.is_empty()
    {
        lines.push(format!(
            "ssh-agent: {} — this app's cage may ask your agent to sign with {}{}",
            ssh_agent.allow.join(", "),
            if ssh_agent.allow.len() == 1 {
                "that key"
            } else {
                "those keys"
            },
            // Stated because it changes what importing means in practice, not because it is a
            // risk: `confirm` only ever narrows, and cannot be turned off by a later layer.
            if ssh_agent.confirm == Some(true) {
                ", asking you before each signature"
            } else {
                ""
            }
        ));
    }
    if let Some(section) = &app.secret {
        let mut any = false;
        for (host, entry) in &section.hosts {
            let secrets: &[RawHostSecret] = match entry {
                RawHostSecrets::One(s) => std::slice::from_ref(s),
                RawHostSecrets::Many(v) => v.as_slice(),
            };
            for s in secrets {
                lines.push(format!("secret: {host} <- {}", describe_secret_source(s)));
                any = true;
            }
        }
        // Said on its own, whatever credential the profile declares: it decides where a `key` is
        // read, a bundle's included, and a profile may hold nothing else about secrets.
        let defaults = section.defaults.as_ref().map(|d| d.known());
        let set: Vec<String> = defaults
            .iter()
            .flatten()
            .map(|(key, value)| format!("{key} = {value}"))
            .collect();
        if !set.is_empty() {
            lines.push(format!(
                "secret defaults: {} — how this app's credentials are read and sent where they do \
                 not say",
                set.join(", ")
            ));
        }
        // A credential is injected only under a filtering posture (`deny`/`allow`/`ask` — the proxy
        // performs the injection). If the profile declares secrets but not its own filtering
        // posture, say so — otherwise the summary reads as if they would be injected when,
        // standalone, they would not. Any filtering spelling counts (table or bare string); a
        // mode-less table inherits a filtering mode (`deny`/`ask`, or the `deny` fallback), so it
        // counts too.
        let filtered = match &app.network {
            Some(NetworkField::Table(t)) => {
                matches!(t.mode.as_deref(), None | Some("deny" | "allow" | "ask"))
            }
            Some(NetworkField::Posture(p)) => matches!(p.as_str(), "deny" | "allow" | "ask"),
            None => false,
        };
        if any && !filtered {
            lines.push(
                "note: secrets are injected only under a filtering network posture (declare \
                 `[network] mode = \"deny\"`, `\"allow\"`, or `\"ask\"`)"
                    .to_string(),
            );
        }
    }
    // The host-reach switches, each a plain yes/no the reader must see stated. They are cheap to
    // omit and expensive to be surprised by: `allow_insecure_http` is the one that lifts the
    // refusal to fetch a package source over cleartext (the cage's own cleartext to a host is an
    // `http://` rule, shown with the network above), and the three below hand the cage a device,
    // the host's audio server, or a route to its notification daemon.
    for (name, on, what) in [
        (
            "allow_insecure_http",
            app.allow_insecure_http,
            "this app's packages may be fetched over plain HTTP, unencrypted, from a source \
             written `http://`",
        ),
        ("gpu", app.gpu, "the host GPU is bound into the cage"),
        ("audio", app.audio, "the host audio server is reachable"),
        (
            "dbus",
            app.dbus,
            "the cage's notifications reach the host desktop",
        ),
    ] {
        if on == Some(true) {
            lines.push(format!("{name}: true — {what}"));
        }
    }
    if let Some(forward) = &app.forward
        && !forward.is_empty()
    {
        let ports = forward.iter().map(|port| match port {
            schema::RawForward::Port(port) => port.to_string(),
            schema::RawForward::Remap(pair) => pair.clone(),
        });
        lines.push(format!(
            "forward: {} — host loopback ports, reachable by every local user, that lead to what \
             listens inside this cage",
            ports.collect::<Vec<_>>().join(", ")
        ));
    }
    if let Some(section) = &app.task
        && !section.tasks.is_empty()
    {
        let names: Vec<&str> = section.tasks.keys().map(String::as_str).collect();
        lines.push(format!(
            "tasks: {} — declared operations this app may run, each with its own network and \
             credentials",
            names.join(", ")
        ));
    }
    if !app.service.is_empty() {
        let names: Vec<&str> = app.service.keys().map(String::as_str).collect();
        lines.push(format!(
            "services: {} — commands started with the cage, beside the app",
            names.join(", ")
        ));
    }
    lines.extend(undescribed_sections(app));
    lines.into_iter().map(|l| one_display_line(&l)).collect()
}

/// Every top-level key the profile declares that [`describe_app_posture`] does not render a line
/// for, named as a bare list.
///
/// The report's standard is that consent is never given to something unstated, and the way that
/// standard was broken each time was a field added to [`RawApp`] and not added here — nothing
/// failed, the profile simply arrived carrying one more thing than it said. This closes that by
/// construction: the keys come from serializing the profile, so a field this function has never
/// heard of still reaches the reader.
///
/// The names below are **serialized** keys, not Rust field names, because that is what
/// `Value::try_from` yields. A field carrying `#[serde(rename)]` is the trap: `uses` is written
/// `use` in TOML, and listing the field name here meant the entry matched nothing and every
/// profile declaring `use` was told to go and read a section the summary had just rendered in
/// full. A profile setting all of them is asserted to carry no catch-all line in the tests, which
/// is what makes a future rename fail here rather than pass in silence.
///
/// The keys of the `[network]` table are weighed the same way, each named under its table: the
/// posture and its rules have a line, and what else the table holds may keep the bodies of every
/// exchange (`capture`) or let every host be written to (`default_methods`).
///
/// Deliberately terse. These are the sections a reader should go and look at, not ones this
/// summary tries to explain; the explained ones are explained above.
fn undescribed_sections(app: &RawApp) -> Vec<String> {
    // Rendered in full above, so naming them again would be noise.
    const DESCRIBED: &[&str] = &[
        "cmd",
        "contract",
        "home_scope",
        "use",
        "packages",
        "binds",
        "network",
        "gui",
        "devices",
        "seccomp",
        "ssh_agent",
        "secret",
        "allow_insecure_http",
        "gpu",
        "audio",
        "dbus",
        "forward",
        "task",
        "service",
    ];
    let Ok(toml::Value::Table(table)) = toml::Value::try_from(app) else {
        return Vec::new();
    };
    // A list left empty is written out all the same, and declares nothing.
    let network = table.get("network").and_then(toml::Value::as_table);
    let of_network = network.into_iter().flatten().filter(|(key, value)| {
        !["mode", "allow", "deny", "reserve"].contains(&key.as_str())
            && value.as_array().is_none_or(|list| !list.is_empty())
    });
    let rest: Vec<String> = table
        .keys()
        .filter(|k| !DESCRIBED.contains(&k.as_str()))
        .cloned()
        .chain(of_network.map(|(key, _)| format!("network.{key}")))
        .collect();
    if rest.is_empty() {
        return Vec::new();
    }
    vec![format!(
        "also declares: {} — read them in the profile",
        rest.join(", ")
    )]
}

/// A one-line description of where a credential is read from: the terse `key`, or the explicit
/// `from` ref/chain. The locator only — never a value (a profile carries none).
fn describe_secret_source(s: &RawHostSecret) -> String {
    if let Some(key) = &s.key {
        return format!("key `{key}`");
    }
    match &s.from {
        Some(SecretFrom::One(r)) => format!("from {r}"),
        Some(SecretFrom::Many(rs)) => format!("from {}", rs.join(" | ")),
        None => "from (unspecified)".to_string(),
    }
}

/// Read every imported app profile from the profiles directory, keyed by filename stem.
///
/// Delegates to [`read_profile_apps_from`] with the resolved [`profiles_dir`]; the split keeps the
/// directory-reading logic unit-testable against an arbitrary directory, without depending on the
/// process environment.
pub(super) fn read_profile_apps(warnings: &mut Vec<String>) -> BTreeMap<String, RawApp> {
    match profiles_dir() {
        Some(dir) => read_profile_apps_from(&dir, warnings),
        None => BTreeMap::new(),
    }
}

/// The imported app profiles that name `bundle` in their `use`, sorted.
///
/// Asked by `sbx bundle rm`, so a removal can say which apps it is about to leave naming a bundle
/// that no longer exists. The load already refuses such an app's launch ("uses bundle `x`, which
/// is not declared"), but only at the *next launch*: this answers the same question at the moment
/// the file goes away, which is when the user can still decide otherwise.
///
/// Only the global profiles are read, and that is the honest limit: a bundle is global, but a
/// project's own `.sbx.toml` may name one in an `[app.<name>] use` too, and there is no register of
/// every project on the machine to consult. A caller must not phrase the answer as exhaustive.
///
/// The second half is what the read of the profiles warned of: a profile that could not be read
/// or parsed, or a directory that could not be listed, is not among the answer whatever its `use`
/// says, so an empty answer with warnings is not "no app uses it".
pub(crate) fn apps_using_bundle(bundle: &str) -> (Vec<String>, Vec<String>) {
    let mut warnings = Vec::new();
    let users = read_profile_apps(&mut warnings)
        .into_iter()
        .filter(|(_, app)| app.uses.iter().any(|u| u == bundle))
        .map(|(name, _)| name)
        .collect();
    (users, warnings)
}

/// What names the network group `group` as `@<group>` in its rules, among the settings of every
/// project, the app profiles, the bundles and the project at `project`; and what the read of them
/// warned of, as [`apps_using_bundle`] gives it and for the same reason. The name of an app the
/// project declares is as its file writes it: a caller shows it through [`crate::diag::visible`].
pub(crate) fn naming_net_group(group: &str, project: &Path) -> (Vec<String>, Vec<String>) {
    let is = |entry: &String| super::group_ref(entry) == Some(group);
    let ruled = |field: &Option<NetworkField>| match field {
        Some(NetworkField::Table(table)) => {
            let lists = [&table.allow, &table.deny, &table.mute];
            lists
                .into_iter()
                .flatten()
                .chain(table.reserve.keys())
                .any(is)
        }
        _ => false,
    };
    let mut unread = Vec::new();
    let mut users = Vec::new();
    let files = [
        (global_path(), "the settings of every project", ""),
        (
            Some(project.join(PROJECT_CONFIG)),
            "this project",
            " in this project",
        ),
    ];
    for (path, whole, place) in files {
        // What else is wrong with the file is told wherever it is shown.
        let read = path.map_or(Ok(None), |path| read_layer(&path, &mut Vec::new()));
        let layer = match read {
            Ok(layer) => layer.unwrap_or_default(),
            Err(why) => {
                unread.push(format!("ignoring {why}"));
                continue;
            }
        };
        let every_app = layer.apps.as_ref().and_then(|apps| apps.network.as_ref());
        let of_the_apps = every_app.is_some_and(|table| {
            let lists = [&table.allow, &table.deny, &table.mute];
            lists.into_iter().flatten().any(is)
        });
        if ruled(&layer.network) || of_the_apps {
            users.push(whole.to_string());
        }
        let apps = layer.app.iter().filter(|(_, app)| ruled(&app.network));
        users.extend(apps.map(|(name, _)| format!("the app {name}{place}")));
    }
    let profiles = read_profile_apps(&mut unread);
    let apps = profiles.iter().filter(|(_, app)| ruled(&app.network));
    users.extend(apps.map(|(name, _)| format!("the app {name}")));
    let bundles = read_dir_bundles(&mut unread);
    let named = bundles.iter().filter(|(_, bundle)| {
        let lists = [&bundle.allow, &bundle.deny, &bundle.mute];
        lists
            .into_iter()
            .flatten()
            .chain(bundle.reserve.keys())
            .any(is)
    });
    users.extend(named.map(|(name, _)| format!("the bundle {name}")));
    (users, unread)
}

/// Read every `<name>.toml` profile under `dir`, keyed by its filename stem (the app name). Each
/// file is a standalone top-level [`schema::RawApp`], trusted by location. Infallible, like the
/// rest of [`mod@load`]: an absent directory yields nothing; an unsafe, unparseable, or
/// unsafely-named file is dropped with a warning, never aborting the load. Entries are processed in
/// sorted order so warnings are deterministic.
fn read_profile_apps_from(dir: &Path, warnings: &mut Vec<String>) -> BTreeMap<String, RawApp> {
    let mut out = BTreeMap::new();
    for (name, path) in named_toml_files(dir, &APP_FILES, warnings) {
        let bytes = match safety::read_safe_bytes(&path) {
            Ok(b) => b,
            Err(e) => {
                warnings.push(format!("ignoring profile {e}"));
                continue;
            }
        };
        match schema::parse_app(&bytes) {
            Ok(app) => {
                out.insert(name, app);
            }
            Err(e) => warnings.push(format!("ignoring profile {}: {e}", path.display())),
        }
    }
    out
}

/// One family of config files kept in a directory beside the global config. The three families
/// (app profiles, tool bundles, egress groups) differ only in what a warning calls them and which
/// names they accept, so the directory walk itself has one definition — [`named_toml_files`].
struct FileKind {
    /// What one file is called in a warning: `profile`, `bundle`, `group`.
    one: &'static str,
    /// What the directory is called in a warning: `profiles`, `bundles`, `groups`.
    many: &'static str,
    /// What an unusable file-name stem is called: `app name`, `bundle name`, `group name`.
    name_kind: &'static str,
    /// Whether a file-name stem may key an entry of this family. The same predicate the writing
    /// verbs apply, so a name refused at import cannot appear from the directory either.
    name_ok: fn(&str) -> bool,
}

/// The imported app profiles under `apps/`.
const APP_FILES: FileKind = FileKind {
    one: "profile",
    many: "profiles",
    name_kind: "app name",
    name_ok: is_valid_file_name,
};

/// The imported tool bundles under `bundles/`.
const BUNDLE_FILES: FileKind = FileKind {
    one: "bundle",
    many: "bundles",
    name_kind: "bundle name",
    name_ok: is_valid_bundle_name,
};

/// The imported egress groups under `net-groups/`.
const GROUP_FILES: FileKind = FileKind {
    one: "group",
    many: "groups",
    name_kind: "group name",
    name_ok: super::is_valid_group_name,
};

/// The names the files of the config directory carry, each family in name order, for a caller that
/// lists what there is to edit: a file is named whether or not it reads.
#[derive(Debug, Default)]
pub(crate) struct ConfigFileNames {
    pub(crate) apps: Vec<String>,
    pub(crate) bundles: Vec<String>,
    pub(crate) groups: Vec<String>,
}

/// [`ConfigFileNames`] as the directory stands, and what the listing had to leave out.
pub(crate) fn config_file_names() -> (ConfigFileNames, Vec<String>) {
    let mut warnings = Vec::new();
    let mut names = |dir: Option<PathBuf>, kind: &FileKind| -> Vec<String> {
        dir.map(|dir| named_toml_files(&dir, kind, &mut warnings))
            .unwrap_or_default()
            .into_iter()
            .map(|(name, _)| name)
            .collect()
    };
    let found = ConfigFileNames {
        apps: names(profiles_dir(), &APP_FILES),
        bundles: names(bundles_dir(), &BUNDLE_FILES),
        groups: names(net_groups_dir(), &GROUP_FILES),
    };
    (found, warnings)
}

/// Every `<name>.toml` under `dir` whose stem is a usable name for `kind`, paired with its path and
/// returned in sorted order so warnings are deterministic.
///
/// The one definition of what counts as a file in a config directory, shared by the three families:
/// an absent directory yields nothing (it is simply not populated), an unreadable one or a link that
/// leads nowhere warns once,
/// one whose listing fails part-way warns once and keeps what it had read (the listing ends at its
/// first error), a non-`*.toml` entry is skipped silently (a `.replaced` copy, an editor swap
/// file), so is a project's config ([`is_project_config_file`]), which a launch from the directory
/// reads as one, and a stem that is not a usable name is dropped with a warning rather than keyed
/// under a name no reference could ever resolve.
fn named_toml_files(
    dir: &Path,
    kind: &FileKind,
    warnings: &mut Vec<String>,
) -> Vec<(String, PathBuf)> {
    let mut out = Vec::new();
    let entries = match safety::list_if_present(dir) {
        Ok(Some(entries)) => entries,
        Ok(None) => return out,
        Err(e) => {
            warnings.push(format!("ignoring {} directory {e}", kind.many));
            return out;
        }
    };
    // A listing that fails part-way ends there, and what it had not reached is not read: said, as
    // a directory that cannot be listed at all is, rather than read as a directory holding less.
    let mut paths: Vec<PathBuf> = Vec::new();
    for entry in entries {
        match entry {
            Ok(entry) => paths.push(entry.path()),
            Err(e) => {
                warnings.push(format!(
                    "ignoring the rest of the {} directory {}: {e}",
                    kind.many,
                    dir.display()
                ));
                break;
            }
        }
    }
    paths.sort();
    for path in paths {
        // Only `*.toml` files are read; anything else under the directory is ignored silently.
        if path.extension().and_then(|x| x.to_str()) != Some("toml")
            || is_project_config_file(&path)
        {
            continue;
        }
        let Some(name) = path
            .file_stem()
            .and_then(|s| s.to_str())
            .map(str::to_string)
        else {
            warnings.push(format!(
                "ignoring {} {}: its file name is not valid UTF-8",
                kind.one,
                path.display()
            ));
            continue;
        };
        if !(kind.name_ok)(&name) {
            warnings.push(format!(
                "ignoring {} {}: `{name}` is not a usable {} ({FILE_NAME_RULE})",
                kind.one,
                path.display(),
                kind.name_kind
            ));
            continue;
        }
        out.push((name, path));
    }
    out
}

/// Read every bundle from the bundles directory, keyed by its filename stem (the bundle name).
///
/// Delegates to [`read_dir_bundles_from`] with the resolved [`bundles_dir`], the split
/// [`read_profile_apps`] makes for the same reason: the directory walk stays unit-testable against
/// an arbitrary directory, without depending on the process environment.
fn read_dir_bundles(warnings: &mut Vec<String>) -> BTreeMap<String, RawBundle> {
    match bundles_dir() {
        Some(dir) => read_dir_bundles_from(&dir, warnings),
        None => BTreeMap::new(),
    }
}

/// Read every `<name>.toml` bundle under `dir`, keyed by its filename stem. Each file is a
/// standalone top-level [`RawBundle`] — the same shape an app profile has, minus the fields a
/// bundle may not carry — trusted by location. Infallible like the rest of [`mod@load`]: an unsafe,
/// unparseable or unusably-named file is dropped with a warning, never aborting the load.
fn read_dir_bundles_from(dir: &Path, warnings: &mut Vec<String>) -> BTreeMap<String, RawBundle> {
    let mut out = BTreeMap::new();
    for (name, path) in named_toml_files(dir, &BUNDLE_FILES, warnings) {
        let bytes = match safety::read_safe_bytes(&path) {
            Ok(b) => b,
            Err(e) => {
                warnings.push(format!("ignoring bundle {e}"));
                continue;
            }
        };
        match schema::parse_bundle(&bytes) {
            Ok(bundle) => {
                out.insert(name, bundle);
            }
            Err(e) => warnings.push(format!("ignoring bundle {}: {e}", path.display())),
        }
    }
    out
}

/// Read every egress group from the groups directory, keyed by its filename stem (the group name).
fn read_dir_net_groups(warnings: &mut Vec<String>) -> BTreeMap<String, schema::RawGroupFile> {
    match net_groups_dir() {
        Some(dir) => read_dir_net_groups_from(&dir, warnings),
        None => BTreeMap::new(),
    }
}

/// Read every `<name>.toml` egress group under `dir`, keyed by its filename stem. Each file is a
/// standalone [`schema::RawGroupFile`] — its entries under `entries`, its name in the file name.
///
/// An unknown key is named rather than left to make the group look empty: `allow = [...]`, written
/// out of habit from the `[network]` table this factors out of, would otherwise yield a group that
/// resolves to nothing and says nothing. It stays with the group, for a list that restricts by it to
/// weigh ([`super::NetGroup`]).
fn read_dir_net_groups_from(
    dir: &Path,
    warnings: &mut Vec<String>,
) -> BTreeMap<String, schema::RawGroupFile> {
    let mut out = BTreeMap::new();
    for (name, path) in named_toml_files(dir, &GROUP_FILES, warnings) {
        let bytes = match safety::read_safe_bytes(&path) {
            Ok(b) => b,
            Err(e) => {
                warnings.push(format!("ignoring group {e}"));
                continue;
            }
        };
        match schema::parse_group(&bytes) {
            Ok(group) => {
                for key in group.rest.keys() {
                    warnings.push(unknown_group_key(&name, key));
                }
                out.insert(name, group);
            }
            Err(e) => warnings.push(format!("ignoring group {}: {e}", path.display())),
        }
    }
    out
}

/// What an unknown key on an egress group file earns, written once for the reason
/// [`unknown_bundle_key`] gives: the reader and the inventory verbs must describe one file the same
/// way.
pub(crate) fn unknown_group_key(name: &str, key: &str) -> String {
    format!(
        "group `{name}`: ignoring unknown key `{key}` — a group file carries its egress entries \
         under `entries` and nothing else (its name is the file name)"
    )
}

/// Make the `bundles/` and `net-groups/` directories the sole source of their layers, the way
/// [`merge_profile_apps`] does for apps. The entries are read by the caller and passed in, for the
/// same reason: the merge stays testable without the process environment deciding where they live.
///
/// A bundle and an egress group each live in a file of their own; an inline `[bundle.<name>]` or
/// `[network.groups]` in the global config is ignored, with one warning per entry so a config that
/// still carries them says which. The inline table is *cleared* rather than merged: two declaration
/// sites for one name would resolve to whichever the merge favored, and the file is the one a verb
/// writes.
fn merge_config_dirs(
    global: &mut RawConfig,
    bundles: BTreeMap<String, RawBundle>,
    groups: BTreeMap<String, schema::RawGroupFile>,
    warnings: &mut Vec<String>,
) {
    warnings.extend(inline_bundles_ignored(&global.bundle, true));
    global.bundle = bundles;
    for name in take_net_groups(&mut global.network).keys() {
        warnings.push(inline_group_ignored(GLOBAL_CONFIG, name));
    }
    global.net_group_files = groups;
}

/// Fold every `use = [<bundle>, …]` reference in `apps` into the app that names it, in place and
/// before resolution — so downstream nothing distinguishes a bundle's package from one the app
/// wrote itself, and the whole gating/layering machinery applies unchanged.
///
/// Precedence is the merge rule one level up from [`Resolved::merge_app`]: bundles apply in the
/// order written (a later one overrides an earlier one on the same key), and the app's own entries
/// override every bundle. So a profile can name a bundle and still pin one of its packages.
///
/// Two references that do not resolve are named on the app and stop its launch, rather than fail
/// the load (which is infallible by design): an unknown name, and a malformed one. What the bundle
/// carried is not known, and it may have been a `deny` entry, so the app does not run short of it.
///
/// The egress entries need somewhere to land: they are unioned into the app's **own** `[network]`
/// table, and an app that declares none, or writes its posture as a string, has no table to take
/// them. Synthesizing one looks tempting, but a table replaces the policy the app runs under and a
/// mode-less one falls back to `deny` under an `allow` parent (`mode_from_parent`), and a bundle
/// must never move a posture in either direction. So the entries are left out. A `deny` entry left
/// out would open the host its bundle closed wherever the app's posture filters, and a `reserve`
/// entry the destination it held for named programs, while an `allow`, `mute` or
/// `shared_credential` entry only narrows or logs more. Both are kept in `fold`: a layer
/// above may replace the app's network and take the loss out of the profile's hands
/// ([`set_aside_replaced`]), and what stands is weighed by [`settle_bundles`] once the resolution
/// says what the posture is.
pub(super) fn expand_bundles(
    apps: &mut BTreeMap<String, RawApp>,
    bundles: &BTreeMap<String, RawBundle>,
    fold: &mut BundleFold,
    layer: FoldLayer,
) {
    for (app_name, app) in apps.iter_mut() {
        if app.uses.is_empty() {
            continue;
        }
        // Accumulate the named bundles in declaration order first (later wins), then fold the
        // result *under* the app, so the app's own entries win over every bundle uniformly. One
        // named twice counts once, where it is named last: read at both places, what it brings
        // would be said to collide with itself, and its install step would run again.
        let named = app.uses.iter().enumerate();
        let named = named.filter(|(at, name)| !app.uses[at + 1..].contains(name));
        let mut acc = RawBundle::default();
        let mut provisions = Vec::new();
        let mut origin = FoldOrigin::default();
        let (mut notes, mut refusals) = (Vec::new(), Vec::new());
        for (_, name) in named {
            let bundle = match resolve_use(name, bundles) {
                Ok(bundle) => bundle,
                Err(said) => {
                    notes.push(said.clone());
                    refusals.push(said);
                    continue;
                }
            };
            let mut bundle = bundle.clone();
            // A key this bundle carries that is not read. Named here, against the *app* that
            // pulled the bundle in, because that is who sees the warning and who is short of what
            // they thought they had. The sharp case is a `cmd` or a posture: a bundle carries
            // neither by design, so writing one is a natural mistake that changed nothing and said
            // nothing.
            notes.extend(unread_bundle_keys(name, &bundle));
            carry_secret_shape(&mut bundle);
            // Stamp each declared operation, each host secret and each resolver binding with the
            // bundle they came from, here — the fold below makes a bundle's entry indistinguishable
            // from one the app wrote itself, which is the point everywhere except when a reader
            // asks where an entry is declared, or a warning about it names its file
            // ([`entry_source`]). What else it brings has no room for a stamp, and is recorded by
            // key instead (`FoldOrigin`).
            if let Some(section) = bundle.task.as_mut() {
                // Named above, and taken out so the app is not said to have written it.
                section.defaults = None;
                for task in section.tasks.values_mut() {
                    task.from_bundle = Some(name.clone());
                }
            }
            if let Some(section) = bundle.secret.as_mut() {
                // Named and taken out here: the fold makes one table of several bundles' and the
                // app's, where a key no longer says who wrote it.
                if let Some(defaults) = section.defaults.as_mut() {
                    let source = bundle_source(name);
                    notes.extend(super::take_unknown_default_keys(&source, defaults));
                    for binding in defaults.resolver.values_mut() {
                        binding.from_bundle = Some(name.clone());
                    }
                }
                let entries = section.hosts.values_mut();
                for raw in entries.flat_map(schema::RawHostSecrets::entries_mut) {
                    raw.from_bundle = Some(name.clone());
                }
            }
            // The keys sbx does not know in a resolver table are stamped too, and moved out of the
            // way of those the table it dresses holds: the fold merges the two tables by field.
            for tables in [
                &mut bundle.tarball,
                &mut bundle.deb,
                &mut bundle.appimage,
                &mut bundle.binary,
            ] {
                for table in tables.values_mut().filter(|table| !table.rest.is_empty()) {
                    let unknown = std::mem::take(&mut table.rest);
                    table.rest_of_bundles.insert(name.clone(), unknown);
                }
            }
            // An install step does not merge like a key: two bundles each finish their own tool, so
            // both run, in the order the app named them. Collected here rather than in `acc`, which
            // is a `RawBundle` and could hold only the last one.
            // A step that names no program would leave an empty word between two `&&`s, which
            // bash refuses as a syntax error before the first step runs: it is dropped alone, as
            // an empty `[service]` command is.
            if let Some(provision) = bundle.provision.take() {
                let argv = provision.into_argv();
                if argv.is_empty() {
                    notes.push(format!(
                        "{}: ignoring `provision` — it names no program to run",
                        bundle_source(name)
                    ));
                } else {
                    provisions.push(crate::config::BundleProvision {
                        bundle: name.clone(),
                        argv,
                    });
                }
            }
            origin.absorb(name, &bundle);
            absorb_bundle(&mut acc, name, bundle, &mut notes);
        }
        if let Some(lost) = fold_bundle_into_app(app, acc, origin, &mut notes, layer) {
            fold.lost_egress
                .entry(app_name.clone())
                .or_default()
                .push(lost);
        }
        app.provisions = provisions;
        // The app's other layer may have named the same bundle, and been told the same of it.
        for (all, said) in [(&mut fold.notes, notes), (&mut fold.refusals, refusals)] {
            let told = all.entry(app_name.clone()).or_default();
            told.extend(super::manage::notes_beyond(said, told.clone()));
        }
    }
}

/// What `said`, the notes of one layer of an app, adds to `earlier`, those of the layer read before
/// it. A bundle both layers use is read once for each, so a note that names it ([`bundle_source`])
/// is dropped when the first reading gave it. The notes are counted
/// ([`super::manage::notes_beyond`]): two entries of one bundle may be refused in the same words,
/// and are two faults.
pub(super) fn beyond_the_bundles_of(earlier: &[String], said: Vec<String>) -> Vec<String> {
    let of_bundles = earlier.iter().filter(|note| note.starts_with("bundle `"));
    super::manage::notes_beyond(said, of_bundles.cloned().collect())
}

/// The bundle a `use` entry names, or the sentence saying why it names none: a name no bundle
/// could carry, or one no readable file declares.
fn resolve_use<'a>(
    name: &str,
    bundles: &'a BTreeMap<String, RawBundle>,
) -> Result<&'a RawBundle, String> {
    if !is_valid_bundle_name(name) {
        return Err(format!(
            "ignoring `use` entry `{}`: a bundle name is {FILE_NAME_RULE}, and a launch of this \
             app stops rather than run without what it named",
            crate::diag::visible(name)
        ));
    }
    bundles.get(name).ok_or_else(|| {
        format!(
            "uses bundle `{name}`, which is not declared (no readable \
             `{BUNDLES_DIR}/{name}.toml`): its tool, environment and egress rules are missing, \
             and a launch of this app stops rather than run without them. Import it \
             (`sbx bundle import <file>`), or list what is available with `sbx bundle`"
        )
    })
}

/// What a launch is refused with for a `use` entry `name` that no readable file declares
/// ([`resolve_use`]), as the app's refusals hold it.
pub(crate) fn undeclared_use(name: &str) -> String {
    resolve_use(name, &BTreeMap::new())
        .err()
        .unwrap_or_default()
}

/// What folding the bundles leaves each app to answer for, keyed by app name. Settled on the
/// resolved apps by [`settle_bundles`], since what a lost egress entry costs depends on the posture
/// the app runs under, which only the resolution knows.
#[derive(Default)]
pub(super) struct BundleFold {
    /// Said on the app, wherever its own notes are.
    notes: BTreeMap<String, Vec<String>>,
    /// Why the app may not launch: a `use` entry naming no bundle sbx can read.
    refusals: BTreeMap<String, Vec<String>>,
    /// The egress entries a bundle carried that found no table to land in.
    lost_egress: BTreeMap<String, Vec<LostEgress>>,
    /// The `deny` and the `reserve` entries among them that a trusted project's posture replaced,
    /// in that order, set aside by [`set_aside_replaced`]: named against the project rather than
    /// weighed against the profile.
    replaced: BTreeMap<String, (Vec<String>, Vec<String>)>,
}

/// The layer an app's `use` was folded in, which is where its `[network]` table would be written.
#[derive(Clone, Copy)]
pub(super) enum FoldLayer {
    /// The app's profile under `apps/`.
    Profile,
    /// The app's `[app.<name>]` in the project config.
    Project,
}

/// Take what the profile layer's fold lost out of the profile's hands, for each app whose network
/// the trusted project layer `project_apps` replaces.
///
/// A posture string, or a table that names a `mode`, in a project's `[app.<name>]` is a policy of
/// its own: the resolution rebuilds the app's network from it alone, and would drop the entries of
/// a table the profile wrote as well. So the profile's shape is not what cost the bundle's entries,
/// and a table written there, the fix a refusal or a note would name, changes nothing. The `deny`
/// and `reserve` entries among them are set aside, to be named against the project as the rules a
/// table of the profile loses are (`replaced_deny_note`); the rest only narrowed. A mode-less table
/// amends the profile's policy instead ([`amends_the_layer_below`]), and those losses stand.
fn set_aside_replaced(fold: &mut BundleFold, project_apps: &BTreeMap<String, RawApp>) {
    for (name, app) in project_apps {
        let replaces = app
            .network
            .as_ref()
            .is_some_and(|field| !amends_the_layer_below(field));
        let Some(lost) = fold.lost_egress.get_mut(name).filter(|_| replaces) else {
            continue;
        };
        let (profile, project): (Vec<_>, Vec<_>) = std::mem::take(lost)
            .into_iter()
            .partition(|lost| matches!(lost.layer, FoldLayer::Profile));
        *lost = project;
        for lost in profile {
            let (deny, reserve) = fold.replaced.entry(name.clone()).or_default();
            deny.extend(lost.deny);
            reserve.extend(lost.reserve);
        }
    }
}

/// A bundle's egress entries an app could not take in, and the shape of what it wrote instead.
struct LostEgress {
    /// The `deny` entries among them, which can open a host.
    deny: Vec<String>,
    /// The `reserve` keys among them, which can open a destination to every program a wider
    /// `allow` admits.
    reserve: Vec<String>,
    /// The posture the app wrote as a string in place of a table, or `None` when it wrote neither.
    posture: Option<String>,
    layer: FoldLayer,
}

/// Attach what [`expand_bundles`] left to each resolved app: its notes, its refusals, and a verdict
/// on each set of lost egress entries.
///
/// A `deny` entry left out opens the host its bundle closed under every posture that filters, a
/// default-`deny` or `ask` one included, where it carved an exception out of an `allow` rule; a
/// `reserve` entry left out opens its destination to every program a wider `allow` admits. So
/// under a filtering posture it stops the app's launch, naming what to write instead, which keeps
/// the posture: a string posture written as the table of the same mode, or a table of the app's
/// own that carries the rules it relies on, since a table replaces the policy it inherits. Under
/// `shared` or `none` the entry changes nothing; without a table the app is told the entries were
/// left out, as an app with only `allow` or `mute` entries is.
///
/// An `allow`, `mute` or `shared_credential` entry left out only narrows, logs more, or refuses a
/// credential it would have let travel, so the app is told and still launches: under any posture
/// when it has no table, and under one that filters when it wrote its posture as a string, with
/// the same table to write.
///
/// What a trusted project's posture replaced is no longer weighed here: [`set_aside_replaced`] took
/// it out, so the posture weighed is the one the app wrote, or one a mode-less table amended. The
/// `deny` and `reserve` entries it set aside are named against the project instead, but for those
/// the project's posture closes itself and unless the app admits nothing, where no host they closed
/// can be reached. An entry that names a group is not expanded here, so it is always named.
fn settle_bundles(resolved: &mut Resolved, fold: BundleFold) {
    for (name, notes) in fold.notes {
        if let Some(app) = resolved.apps.get_mut(&name) {
            app.warnings.extend(notes);
        }
    }
    for (name, refusals) in fold.refusals {
        if let Some(app) = resolved.apps.get_mut(&name) {
            app.refusals.extend(refusals);
        }
    }
    for (name, (mut deny, mut reserve)) in fold.replaced {
        let Some(app) = resolved.apps.get_mut(&name) else {
            continue;
        };
        let network = app.network.as_ref().unwrap_or(&resolved.network);
        let denied = validate::denied_under(network);
        let reserved = validate::reserved_under(network);
        let closed = |entry: &String, slot: Slot| match (
            network,
            crate::allowlist::classify_in(entry, slot),
        ) {
            (NetworkPolicy::Isolated, _) => true,
            (NetworkPolicy::Allowlist(_), Ok(rule)) => {
                let reserved = || reserved.contains(&rule.kind.identity());
                denied.covers(&rule) || (slot == Slot::Reserve && reserved())
            }
            _ => false,
        };
        deny.retain(|entry| !closed(entry, Slot::Deny));
        reserve.retain(|entry| !closed(entry, Slot::Reserve));
        let source = project_app_source(&name);
        let whose = "entries of a bundle its profile uses";
        if !deny.is_empty() {
            let note = replaced_deny_note(&source, whose, "this app", &deny);
            app.warnings.push(note);
        }
        if !reserve.is_empty() {
            let note = validate::replaced_reserve_note(&source, whose, "this app", &reserve);
            app.warnings.push(note);
        }
    }
    for (name, lost) in fold.lost_egress {
        let Some(app) = resolved.apps.get_mut(&name) else {
            continue;
        };
        let mode = match app.network.as_ref().unwrap_or(&resolved.network) {
            NetworkPolicy::Allowlist(policy) => match policy.default_action() {
                crate::allowlist::DefaultAction::Deny => Some("deny"),
                crate::allowlist::DefaultAction::Allow => Some("allow"),
                crate::allowlist::DefaultAction::Ask => Some("ask"),
            },
            NetworkPolicy::Shared | NetworkPolicy::Isolated => None,
        };
        for lost in lost {
            let restricting = !lost.deny.is_empty() || !lost.reserve.is_empty();
            if lost.posture.is_none() && (!restricting || mode.is_none()) {
                // Both layers of the app may have lost entries, and the note names neither.
                if !app.warnings.iter().any(|said| said == NO_TABLE_NOTE) {
                    app.warnings.push(NO_TABLE_NOTE.to_string());
                }
                continue;
            }
            let Some(mode) = mode else {
                continue;
            };
            let place = match lost.layer {
                FoldLayer::Profile => format!("its profile, `apps/{name}.toml`"),
                FoldLayer::Project => {
                    format!("`{}` in {PROJECT_CONFIG}", super::app_table(&name))
                }
            };
            let (shape, fix) = match lost.posture.as_deref().map(crate::diag::visible) {
                Some(posture) => (
                    format!("its posture is written as a string, `network = \"{posture}\"`"),
                    format!(
                        "write it as the table of the same mode, `[network] mode = \"{posture}\"`, \
                         in {place}"
                    ),
                ),
                None => (
                    "it declares no `[network]` table".to_string(),
                    format!(
                        "give it a `[network]` table in {place}, with `mode = \"{mode}\"` and the \
                         rules it relies on, since a table replaces the policy it runs under now"
                    ),
                ),
            };
            if !restricting {
                app.warnings.push(format!(
                    "uses a bundle with egress rules or a shared-credential group, but {shape}, so \
                     they are left out. To apply them, {fix}"
                ));
                continue;
            }
            let quoted = validate::quoted_entries;
            let mut carried = Vec::new();
            if !lost.deny.is_empty() {
                carried.push(format!("`deny` entries ({})", quoted(&lost.deny)));
            }
            if !lost.reserve.is_empty() {
                carried.push(format!("`reserve` entries ({})", quoted(&lost.reserve)));
            }
            let said = format!(
                "uses a bundle whose {} have no table to land in: {shape}, so they are left out, \
                 and a launch of this app stops rather than run under `{mode}` without them. To \
                 apply them, {fix}; or remove the bundle from `use`",
                carried.join(" and ")
            );
            app.warnings.push(said.clone());
            app.refusals.push(said);
        }
    }
}

/// Name a declared operation that was dropped because something else already declares the name.
/// Both sides are named — which bundle brought the one being dropped, and where the one that stands
/// comes from — because "operation X was shadowed" without either is a message a reader cannot act
/// on.
fn shadowed_task_note(name: &str, dropped: &RawTask, kept: &RawTask) -> String {
    let whose = |t: &RawTask| match &t.from_bundle {
        Some(bundle) => bundle_source(bundle),
        None => "this app".to_string(),
    };
    format!(
        "{} declares operation `{name}`, which {} declares too — the one from {} is used and the \
         other is dropped",
        whose(dropped),
        whose(kept),
        whose(kept),
    )
}

/// Takes out of `lower` what it declares of each tool named by `packages` or `flakes`, the lines
/// and the inline flakes of what is folded over it. A tool is one name over both: merged table by
/// table, a `[flakes]` table would outlive the `[packages]` line that replaces it, and a layer
/// reads the flake first ([`super::tools::apply_tools`]).
///
/// The resolver table a replaced line called for goes with it, unless the line that stands is of
/// the same backend: its `libs` and `main` dress that package however it is located, and only its
/// `resolve` is left with nothing to find. A table no line of `lower` called for is kept, for the
/// loader to name.
fn yield_tools(
    lower: &mut RawBundle,
    packages: &BTreeMap<String, String>,
    flakes: &BTreeMap<String, schema::RawInlineFlake>,
) {
    for name in packages.keys().chain(flakes.keys()) {
        lower.flakes.remove(name);
        let Some(replaced) = lower.packages.remove(name) else {
            continue;
        };
        let stands = match flakes.contains_key(name) {
            true => None,
            false => packages.get(name),
        };
        for (label, tables) in [
            ("tarball", &mut lower.tarball),
            ("deb", &mut lower.deb),
            ("appimage", &mut lower.appimage),
            ("binary", &mut lower.binary),
        ] {
            let alike = stands.filter(|line| super::tools::is_of_backend(line, label));
            if !super::tools::is_of_backend(&replaced, label)
                || alike.is_some_and(|line| super::tools::is_resolve_sentinel(line))
            {
                continue;
            }
            match tables.get_mut(name) {
                Some(table) if alike.is_some() && dresses(table) => table.resolve.clear(),
                _ => {
                    tables.remove(name);
                }
            }
        }
    }
}

/// Whether `table` holds anything for a package besides the `resolve` that finds it: the `libs` and
/// the `main` that dress it, or a key sbx does not know, which may be one of them misspelled.
fn dresses(table: &schema::RawResolve) -> bool {
    !(table.libs.is_empty() && table.main.is_empty() && table.rest_of_bundles.is_empty())
}

/// Folds the resolver tables `lower` under those of `tables`. One that has a `resolve` declares
/// where its package is found, and stands over its namesake whole, as the other's `libs` and `main`
/// dress another declaration. One that has none only dresses the package, as a layer's does over
/// the layer below ([`super::tools::apply_tools`]), so it takes from its namesake each field it
/// does not write. [`FoldOrigin`] files the fields by the same rule ([`ResolverField::is_set_by`]).
fn fold_resolver_tables(
    tables: &mut BTreeMap<String, schema::RawResolve>,
    lower: BTreeMap<String, schema::RawResolve>,
) {
    for (name, under) in lower {
        let Some(table) = tables.get_mut(&name) else {
            tables.insert(name, under);
            continue;
        };
        if !table.resolve.is_empty() {
            continue;
        }
        table.resolve = under.resolve;
        if table.libs.is_empty() {
            table.libs = under.libs;
        }
        if table.main.is_empty() {
            table.main = under.main;
        }
        table.rest_of_bundles.extend(under.rest_of_bundles);
    }
}

/// Take the `header` and the `type` out of `bundle`'s `[secret.defaults]`, and write them on each
/// credential of it that names none, those its operations inject included. They say how the tool's
/// service takes a credential: no other bundle and no app it is folded with changes that, and no
/// credential of theirs is sent under a header chosen for this one. What the table says of where a
/// credential is read is a machine's to set, and folds by field ([`fold_secret_defaults`]).
///
/// A signed credential takes neither, and is left without.
fn carry_secret_shape(bundle: &mut RawBundle) {
    let Some(defaults) = bundle.secret.as_mut().and_then(|s| s.defaults.as_mut()) else {
        return;
    };
    let (header, value_type) = (defaults.header.take(), defaults.value_type.take());
    let hosts = bundle.secret.iter_mut().flat_map(|s| s.hosts.values_mut());
    let tasks = bundle.task.iter_mut().flat_map(|t| t.tasks.values_mut());
    let entries = hosts.chain(tasks.flat_map(|task| task.inject.values_mut()));
    for raw in entries.flat_map(schema::RawHostSecrets::entries_mut) {
        if raw.sign.is_some() {
            continue;
        }
        if raw.header.is_none() {
            raw.header.clone_from(&header);
        }
        if raw.value_type.is_none() {
            raw.value_type.clone_from(&value_type);
        }
    }
}

/// Fold `lower`, the `[secret.defaults]` of a bundle, under `over`, that of `whose`: field by field,
/// as a project's lies over the global one ([`super::secrets::SecretDefaults::merged_with`]). `lower`
/// says where a terse `key` is read and no more ([`carry_secret_shape`]), so a field that `over` sets
/// otherwise is named: the credentials of that bundle are read from elsewhere than it says.
fn fold_secret_defaults(
    over: &mut Option<schema::RawSecretDefaults>,
    lower: Option<schema::RawSecretDefaults>,
    whose: &str,
    notes: &mut Vec<String>,
) {
    let Some(lower) = lower else { return };
    let Some(over) = over else {
        *over = Some(lower);
        return;
    };
    let mut replaced = Vec::new();
    if over.order.is_empty() {
        over.order = lower.order;
    } else if !lower.order.is_empty() && lower.order != over.order {
        replaced.push("`order`".to_string());
    }
    match (&over.sops, lower.sops) {
        (None, under) => over.sops = under,
        (Some(own), Some(under)) if own.file != under.file => replaced.push("`sops.file`".into()),
        _ => {}
    }
    match (&mut over.env, lower.env) {
        (own @ None, under) => *own = under,
        (Some(own), Some(under)) if own.case.is_none() => own.case = under.case,
        (Some(own), Some(under)) if under.case.is_some() && own.case != under.case => {
            replaced.push("`env.case`".into());
        }
        _ => {}
    }
    match (&over.file, lower.file) {
        (None, under) => over.file = under,
        (Some(own), Some(under)) if own.dir != under.dir => replaced.push("`file.dir`".into()),
        _ => {}
    }
    for (scheme, under) in lower.resolver {
        match over.resolver.entry(scheme) {
            std::collections::btree_map::Entry::Vacant(free) => {
                free.insert(under);
            }
            std::collections::btree_map::Entry::Occupied(own) => {
                if own.get().locator != under.locator {
                    let path = ["resolver".to_string(), own.key().clone()];
                    replaced.push(format!("`{}`", schema::render_path(&path)));
                }
            }
        }
    }
    if !replaced.is_empty() {
        notes.push(format!(
            "{whose} sets {} under `[secret.defaults]` otherwise than a bundle it overrides — a \
             credential that bundle declares with a `key` is read as {whose} says",
            replaced.join(", ")
        ));
    }
}

/// Merge `higher`, the bundle `name`, onto `acc` with `higher` winning per key — the "a later `use`
/// entry overrides an earlier one" half of the fold. A tool is won by name over every table
/// ([`yield_tools`]).
fn absorb_bundle(acc: &mut RawBundle, name: &str, higher: RawBundle, notes: &mut Vec<String>) {
    yield_tools(acc, &higher.packages, &higher.flakes);
    acc.packages.extend(higher.packages);
    acc.accepts_fresh_releases
        .extend(higher.accepts_fresh_releases);
    acc.env.extend(higher.env);
    acc.allow.extend(higher.allow);
    acc.deny.extend(higher.deny);
    acc.mute.extend(higher.mute);
    acc.shared_credential.extend(higher.shared_credential);
    for (entry, reserved) in higher.reserve {
        put_reservation(&mut acc.reserve, entry, reserved, Precedence::Incoming);
    }
    merge_entries(
        &mut acc.open,
        higher.open,
        super::validate::open_scheme,
        Precedence::Incoming,
    );
    acc.service.extend(higher.service);
    acc.flakes.extend(higher.flakes);
    for (into, over) in [
        (&mut acc.tarball, higher.tarball),
        (&mut acc.deb, higher.deb),
        (&mut acc.appimage, higher.appimage),
        (&mut acc.binary, higher.binary),
    ] {
        let under = std::mem::replace(into, over);
        fold_resolver_tables(into, under);
    }
    if let Some(mut secret) = higher.secret {
        match acc.secret.as_mut() {
            Some(base) => {
                let lower = base.defaults.take();
                let whose = bundle_source(name);
                fold_secret_defaults(&mut secret.defaults, lower, &whose, notes);
                base.defaults = secret.defaults;
                merge_entries(
                    &mut base.hosts,
                    secret.hosts,
                    secret_target,
                    Precedence::Incoming,
                );
            }
            None => acc.secret = Some(secret),
        }
    }
    if let Some(task) = higher.task {
        match acc.task.as_mut() {
            Some(base) => {
                // Two bundles naming one operation: the later `use` entry wins, as it does for every
                // other key — but said out loud, for the reason above. Here neither side is the
                // app's, so the note names both bundles.
                for (name, entry) in task.tasks {
                    if let Some(existing) = base.tasks.get(&name) {
                        notes.push(shadowed_task_note(&name, existing, &entry));
                    }
                    base.tasks.insert(name, entry);
                }
            }
            None => acc.task = Some(task),
        }
    }
}

/// Fold the accumulated bundle *under* one app: every entry the app does not already declare is
/// added, and everything the app declares itself stands. `origin`, which bundle each entry of `acc`
/// came from, is kept on the app ([`RawApp::folded`]) for the entries the app takes. Returns the
/// egress entries the app has no table to take, for [`settle_bundles`] to weigh.
fn fold_bundle_into_app(
    app: &mut RawApp,
    mut acc: RawBundle,
    mut origin: FoldOrigin,
    notes: &mut Vec<String>,
    layer: FoldLayer,
) -> Option<LostEgress> {
    origin
        .0
        .retain(|(field, key), _| !declares(app, *field, key));
    app.folded = origin;
    yield_tools(&mut acc, &app.packages, &app.flakes);
    for (k, v) in acc.packages {
        app.packages.entry(k).or_insert(v);
    }
    // Unioned rather than shadowed, unlike the maps above: this list has no key to override, and an
    // app naming a package its bundle already named would otherwise silently drop one of the two.
    extend_deduped(&mut app.accepts_fresh_releases, acc.accepts_fresh_releases);
    for (k, v) in acc.env {
        app.env.entry(k).or_insert(v);
    }
    merge_entries(
        &mut app.open,
        acc.open,
        super::validate::open_scheme,
        Precedence::Standing,
    );
    for (k, v) in acc.service {
        app.service.entry(k).or_insert(v);
    }
    for (k, v) in acc.flakes {
        app.flakes.entry(k).or_insert(v);
    }
    fold_resolver_tables(&mut app.tarball, acc.tarball);
    fold_resolver_tables(&mut app.deb, acc.deb);
    fold_resolver_tables(&mut app.appimage, acc.appimage);
    fold_resolver_tables(&mut app.binary, acc.binary);
    if let Some(secret) = acc.secret {
        match app.secret.as_mut() {
            Some(own) => {
                fold_secret_defaults(&mut own.defaults, secret.defaults, "this app", notes);
                merge_entries(
                    &mut own.hosts,
                    secret.hosts,
                    secret_target,
                    Precedence::Standing,
                );
            }
            None => app.secret = Some(secret),
        }
    }
    // A bundle's declared operations fold under the app's, like its packages and credentials: a tool
    // that ships a brokered operation carries it along, and an app that declares a task of the same
    // name keeps its own.
    //
    // Unlike a shadowed package, a shadowed *operation* is said out loud. A task is a command sbx
    // runs on a caller's behalf with a credential attached, which is why the config layers already
    // warn when one replaces another (`upsert_task`); a bundle's being silently replaced was the one
    // place that did not, and two operations a caller cannot tell apart is exactly what those
    // warnings exist to prevent.
    if let Some(task) = acc.task {
        match app.task.as_mut() {
            Some(own) => {
                for (name, entry) in task.tasks {
                    if let Some(existing) = own.tasks.get(&name) {
                        notes.push(shadowed_task_note(&name, &entry, existing));
                        continue;
                    }
                    own.tasks.insert(name, entry);
                }
            }
            None => app.task = Some(task),
        }
    }

    let egress = !acc.allow.is_empty()
        || !acc.deny.is_empty()
        || !acc.mute.is_empty()
        || !acc.shared_credential.is_empty()
        || !acc.reserve.is_empty();
    if !egress {
        return None;
    }
    let lost = |posture: Option<String>| LostEgress {
        deny: acc.deny.clone(),
        reserve: acc.reserve.keys().cloned().collect(),
        posture,
        layer,
    };
    match app.network.as_mut() {
        Some(NetworkField::Table(table)) => {
            // The app's own entries stay first; a duplicate the bundle repeats is dropped, so the
            // rendered rule set does not grow a copy per bundle.
            extend_deduped(&mut table.allow, acc.allow);
            extend_deduped(&mut table.deny, acc.deny);
            extend_deduped(&mut table.mute, acc.mute);
            extend_deduped(&mut table.shared_credential, acc.shared_credential);
            // Keyed by destination, so the app's own reservation of one stands over the bundle's.
            for (entry, reserved) in acc.reserve {
                put_reservation(&mut table.reserve, entry, reserved, Precedence::Standing);
            }
            None
        }
        // A string posture has no rules to add to, and neither has an app with no table. What the
        // entries left out cost depends on the posture the app runs under, and on whether a layer
        // above replaces its network, so both are weighed once that is known.
        Some(NetworkField::Posture(posture)) => Some(lost(Some(posture.clone()))),
        None => Some(lost(None)),
    }
}

/// Said on an app whose bundle carried egress entries it has no `[network]` table to take.
const NO_TABLE_NOTE: &str = "uses a bundle with egress rules or a shared-credential group but \
    declares no `[network]` table, so they are left out: add one to apply them, with the `mode` \
    the app runs under and the rules it relies on, since a table replaces the policy it inherits. \
    Synthesizing one here could change the app's posture, which a bundle must never do";

/// Which of two entries that name one thing stands when they meet.
#[derive(Clone, Copy)]
enum Precedence {
    /// The one already in the table: an app's own over its bundles'.
    Standing,
    /// The one arriving: a later bundle in `use` over an earlier one.
    Incoming,
}

/// Merge the table `add` into `into`, where two keys are one entry when the loader reads them as
/// one (`read`): `HTTPS` and `https` are one scheme to open, `API.example.com` and
/// `https://api.example.com` one host a credential goes to. Compared as written, both would be
/// kept, and the pass that reads the table would settle the two by the order of their spellings
/// rather than by the one precedence promises, a bundle's entry replacing the app's. Two spellings
/// within `add` are both kept: they are one file's, and that pass names them.
fn merge_entries<V, K: PartialEq>(
    into: &mut BTreeMap<String, V>,
    add: BTreeMap<String, V>,
    read: impl Fn(&str) -> K,
    precedence: Precedence,
) {
    match precedence {
        Precedence::Standing => {
            let standing: Vec<K> = into.keys().map(|key| read(key)).collect();
            into.extend(
                add.into_iter()
                    .filter(|(key, _)| !standing.contains(&read(key))),
            );
        }
        Precedence::Incoming => {
            let arriving: Vec<K> = add.keys().map(|key| read(key)).collect();
            into.retain(|key, _| !arriving.contains(&read(key)));
            into.extend(add);
        }
    }
}

/// The destination a `[secret]` key sends its credential to, as the loader reads it, or the key as
/// written when it reads none there: the entry is then dropped, whatever it is compared with.
fn secret_target(host: &str) -> Result<crate::allowlist::Rule, String> {
    super::secrets::validate_secret_target(host).map_err(|_| host.to_string())
}

/// Add the reservation `entry` to `into`, where a reservation of the same destination may already
/// stand under another spelling, as `codeload.example.com` and `https://codeload.example.com` do,
/// so the two are compared by destination rather than by key: two keys for one destination would
/// both be kept and both asked, and a program would then need naming by each, the intersection of
/// their `by` lists rather than the one precedence promises.
fn put_reservation(
    into: &mut BTreeMap<String, super::schema::RawReserve>,
    entry: String,
    reserved: super::schema::RawReserve,
    precedence: Precedence,
) {
    let standing = into
        .keys()
        .find(|key| same_destination(key, &entry))
        .cloned();
    match (standing, precedence) {
        (Some(_), Precedence::Standing) => {}
        (Some(key), Precedence::Incoming) => {
            into.remove(&key);
            into.insert(entry, reserved);
        }
        (None, _) => {
            into.insert(entry, reserved);
        }
    }
}

/// Whether two `[network.reserve]` keys name one destination: the hosts and ports their rules
/// classify to are equal, whatever the scheme, since a reservation covers its destination on every
/// plane. A key that does not classify (an `@group`, or one the resolver will refuse) is compared
/// as written.
fn same_destination(a: &str, b: &str) -> bool {
    let destination = |key: &str| {
        crate::allowlist::classify_in(key, crate::allowlist::Slot::Reserve)
            .ok()
            .map(|rule| rule.kind)
    };
    match (destination(a), destination(b)) {
        (Some(a), Some(b)) => a == b,
        _ => a.trim() == b.trim(),
    }
}

/// Append the entries of `add` that `into` does not already carry, preserving order.
fn extend_deduped<T: PartialEq>(into: &mut Vec<T>, add: Vec<T>) {
    for entry in add {
        if !into.contains(&entry) {
            into.push(entry);
        }
    }
}

/// Whether a bundle's name is a safe, referenceable identifier: the rule a file of its directory
/// keeps ([`is_valid_file_name`]). A bundle is one file named by it, and every `sbx bundle` verb
/// reads an argument that begins with `-` as an option, so a bundle named that way could be
/// imported and never shown or removed. The charset also keeps the name unambiguous in a `use` list
/// and clean in a warning.
pub(crate) fn is_valid_bundle_name(name: &str) -> bool {
    is_valid_file_name(name)
}

/// Make the imported profile apps the sole source of the global app layer. A global app lives only
/// as a profile file under `apps/<name>.toml` — an inline `[app.<name>]` in `sbx.toml` is
/// forbidden, since it would shadow an entire imported profile: its `cmd`/`packages`/`binds`/`env`
/// and its `[network]`, all dropped. Any inline app present in the global config is therefore
/// dropped inert with a warning of its own, and the profiles take its place unconditionally — there
/// is exactly one declaration site, so no collision is possible. `load` stays infallible: a bad
/// state reachable only by manual editing never wedges the sandbox.
pub(super) fn merge_profile_apps(
    global: &mut RawConfig,
    profiles: BTreeMap<String, RawApp>,
    warnings: &mut Vec<String>,
) {
    warnings.extend(inline_apps_ignored(&global.app, &profiles));
    global.app.clear();
    for (name, app) in profiles {
        global.app.insert(name, app);
    }
}

/// The warning for each inline `[app.<name>]` of the global config's `inline` table, which the load
/// ignores whole ([`merge_profile_apps`]), given the `profiles` that loaded.
pub(super) fn inline_apps_ignored(
    inline: &BTreeMap<String, RawApp>,
    profiles: &BTreeMap<String, RawApp>,
) -> Vec<String> {
    let mut notes = Vec::new();
    for name in inline.keys() {
        let table = super::app_table(name);
        // What the sentence on where a global app lives leaves unsaid. A name no file can carry has
        // no profile to live in. When a profile of the same name was loaded it is the one that
        // runs, so the inline block is pure dead weight — say to delete it. When it is there and
        // was not, it is what has to be fixed.
        let remedy = if !is_valid_file_name(name) {
            format!(
                "; no profile can carry that name, which must be {FILE_NAME_RULE} — rename the \
                 app, or delete the inline {table} from {GLOBAL_CONFIG}"
            )
        } else if profiles.contains_key(name) {
            format!(
                "; the profile {PROFILES_DIR}/{name}.toml already provides it — delete the inline \
                 {table} from {GLOBAL_CONFIG}"
            )
        } else if profiles_dir().is_some_and(|dir| unloaded_profile(&dir, name).is_some()) {
            format!(
                "; the profile {PROFILES_DIR}/{name}.toml could not be loaded — fix it, then delete \
                 the inline {table} from {GLOBAL_CONFIG}"
            )
        } else {
            String::new()
        };
        notes.push(format!(
            "app `{name}`: an inline {table} in {GLOBAL_CONFIG} is forbidden — global apps \
             live as profile files under {PROFILES_DIR}/<name>.toml. The inline declaration is \
             ignored{remedy}."
        ));
    }
    notes
}

/// The warning for the inline `[bundle.<name>]` tables `inline` of a layer, each of which the load
/// ignores whole: a bundle is read from its own file under [`bundles_dir`]. The `global` config's
/// are named one by one, another layer's in one warning.
pub(super) fn inline_bundles_ignored(
    inline: &BTreeMap<String, RawBundle>,
    global: bool,
) -> Vec<String> {
    if global {
        return inline
            .keys()
            .map(|name| {
                format!(
                    "{}: an inline {} in {GLOBAL_CONFIG} is ignored — a bundle lives as a file \
                     under {BUNDLES_DIR}/<name>.toml",
                    bundle_source(name),
                    super::table_header("bundle", name)
                )
            })
            .collect();
    }
    if inline.is_empty() {
        return Vec::new();
    }
    vec![
        "ignoring `[bundle.*]` in the project config: bundles are honored only from the global \
         config — bring it in with `sbx bundle import` and reference it with `use`"
            .to_string(),
    ]
}

/// Produce the portable profile bytes for `name`, for `sbx app export`. An **imported profile**
/// (`<config>/sbx/apps/<name>.toml`) is emitted **verbatim**, so the author's comments and
/// formatting survive a round-trip through the store; otherwise an app declared **inline** — in the
/// project `.sbx.toml` (preferred, the local definition one would share) or the global `sbx.toml` —
/// has its `RawApp` **serialized** to a minimal top-level profile. The app is exported **as
/// authored**, security fields and all, regardless of trust: import is the trust act, not export.
/// Returns the bytes to emit, or a human-readable reason none was found.
///
/// Note the precedence here is the **inverse** of [`merge_profile_apps`] at load: export prefers
/// the imported profile, whereas a launch drops an inline `[app.<name>]` in the global config
/// (forbidden — see [`merge_profile_apps`]). They only diverge when one name is *both* an imported
/// profile and an inline definition — a state the load-time migration warning already pushes the
/// user to resolve — so `sbx app export <name>` may emit the profile while `sbx app <name>` would
/// launch the profile (the inline is inert). Exporting the inline is itself the migration path off
/// the forbidden form. Keep at most one definition per name.
///
/// `Ok(None)` when no app of that name is there to export, which the caller reports as a name that
/// names nothing ([`nothing_to_export`]); `Err` when one is and could not be read or serialized, or
/// when a config that may declare it could not be read. What a config that was read lost on the way,
/// a mistyped field say, is in `warnings`: the profile emitted lacks it.
pub(crate) fn export_profile(
    cwd: &Path,
    name: &str,
    warnings: &mut Vec<String>,
) -> Result<Option<Vec<u8>>, String> {
    // 1. An imported profile: emit it verbatim (fidelity over re-serialization).
    if let Some(path) = profile_path(name)
        && let Some(bytes) = safety::read_if_present(&path).map_err(|e| e.to_string())?
    {
        return Ok(Some(bytes));
    }
    // 2. An inline app: serialize its raw definition. The project layer is preferred over the
    //    global (the local definition is the one being packaged for sharing).
    let mut said = Vec::new();
    if let Some((mut project, _, _)) = read_project(cwd, &mut said)?
        && let Some(app) = project.app.remove(name)
    {
        warnings.append(&mut said);
        return schema::serialize_app(&app).map(|s| Some(s.into_bytes()));
    }
    let mut said = Vec::new();
    let (mut global, refused) = read_global(&mut said);
    if let Some(why) = refused {
        return Err(why);
    }
    if let Some(app) = global.app.remove(name) {
        warnings.append(&mut said);
        return schema::serialize_app(&app).map(|s| Some(s.into_bytes()));
    }
    Ok(None)
}

/// What `sbx app export` says when [`export_profile`] finds no app of that name.
pub(crate) fn nothing_to_export(name: &str) -> String {
    format!(
        "no app `{name}` to export (not an imported profile, nor an inline {} in \
         {PROJECT_CONFIG} or {GLOBAL_CONFIG})",
        super::app_table(name)
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::TmpDir;

    /// A project file mise would read under a name the trust gate does not cover is named whatever
    /// the project's verdict, beside what is said of its covered files and without changing it. A
    /// name is the project's to choose, so one that would start a line of its own is written out,
    /// and past three the rest are counted.
    #[test]
    fn a_mise_file_outside_the_trust_gate_is_named_in_every_state() {
        let states = [
            None,
            Some(TrustState::Trusted),
            Some(TrustState::Untrusted),
            Some(TrustState::Changed),
        ];
        for state in states {
            for covered in [false, true] {
                let dir = crate::testutil::TmpDir::new();
                std::fs::create_dir_all(dir.path().join("mise/conf.d")).unwrap();
                std::fs::write(dir.path().join("mise/conf.d/x.toml"), "").unwrap();
                if covered {
                    std::fs::write(dir.path().join("mise.toml"), "").unwrap();
                }
                let mut warnings = Vec::new();
                let (mise, ignored) =
                    mise_status(dir.path(), state, Vec::new(), &[], &mut warnings);
                let here = format!("{state:?}, covered {covered}: {warnings:?}");
                assert_eq!(mise.is_some(), covered && state.is_some(), "{here}");
                assert_eq!(
                    ignored.len(),
                    usize::from(covered && state.is_none()),
                    "{here}"
                );
                assert_eq!(
                    warnings
                        .iter()
                        .filter(|w| w.contains("mise file (mise/conf.d/x.toml) not read"))
                        .count(),
                    1,
                    "{here}"
                );
            }
        }
        assert_eq!(uncovered_mise_warning(&[]), None);
        let names = ["a\nsbx: b", "c", "d", "e", "f"].map(String::from);
        let said = uncovered_mise_warning(&names).expect("five files are named");
        assert!(said.contains("c, d) (and 2 more) not read"), "{said}");
        assert_eq!(said.lines().count(), 1, "{said}");
        let said = uncovered_mise_warning(&names[..3]).expect("three files are named");
        assert!(!said.contains("more)"), "{said}");
    }

    /// A trust store of the test's own, located through an environment no other test changes while
    /// it is held. A project's load looks its marker up in the store `XDG_STATE_HOME` or `HOME`
    /// locates, and says when it cannot locate one: a test that reads a project's warnings would
    /// otherwise see that note whenever a test running beside it has set either variable aside.
    /// A tuple drops its fields in order, so the variable is restored before the lock is released.
    fn isolated_trust_store() -> (
        crate::testutil::EnvVar,
        crate::testutil::TmpDir,
        crate::testutil::EnvLock,
    ) {
        let lock = crate::testutil::env_lock();
        let state = crate::testutil::TmpDir::new();
        let var = crate::testutil::EnvVar::set("XDG_STATE_HOME", state.path());
        (var, state, lock)
    }

    /// An entry of `mise_files` that cannot be a file the cage's mise reads is named by the load,
    /// with the config's path and why, once: one the shape refuses, and one that leads out of the
    /// project through a link. A listed file is not named again as one to list. The load reads the
    /// trust store, so the test holds the environment that locates it ([`isolated_trust_store`]).
    #[test]
    fn a_mise_files_entry_the_load_does_not_read_is_named_once() {
        let _store = isolated_trust_store();
        let (dir, outside) = (
            crate::testutil::TmpDir::new(),
            crate::testutil::TmpDir::new(),
        );
        std::fs::create_dir_all(dir.path().join("mise/conf.d")).unwrap();
        std::fs::write(outside.path().join("x.toml"), "").unwrap();
        let link = dir.path().join("mise/conf.d/x.toml");
        std::os::unix::fs::symlink(outside.path().join("x.toml"), link).unwrap();
        std::fs::write(dir.path().join("mise.dev.toml"), "").unwrap();
        std::fs::write(
            dir.path().join(PROJECT_CONFIG),
            "mise_files = [\"../y.toml\", \"mise/conf.d/x.toml\", \"mise.dev.toml\"]\n",
        )
        .unwrap();
        let mut warnings = Vec::new();
        let (raw, _, files) = read_project(dir.path(), &mut warnings)
            .expect("the project config reads")
            .expect("there is one");
        let path = dir.path().join(PROJECT_CONFIG);
        let at = |entry: &str, why: &str| {
            format!(
                "{}: `mise_files` entry `{entry}` ignored: {why}",
                path.display()
            )
        };
        assert_eq!(
            warnings,
            [
                at(
                    "../y.toml",
                    "it names a file in the project, by a path that only descends"
                ),
                at(
                    "mise/conf.d/x.toml",
                    "it leads out of the project through a link, or through too many"
                ),
            ]
        );
        assert_eq!(trust::declared_in(&files), ["mise.dev.toml"]);
        let mut warnings = Vec::new();
        mise_status(dir.path(), None, files, &raw.mise_files, &mut warnings);
        assert!(warnings.is_empty(), "{warnings:?}");
    }

    /// A project's config that holds more than sbx reads of one is refused before its list of mise
    /// files is read, which would name entries of a file nothing is made of.
    #[test]
    fn a_config_past_the_ceiling_is_refused_before_its_mise_files_are_read() {
        let _store = isolated_trust_store();
        let dir = crate::testutil::TmpDir::new();
        let config = format!("mise_files = [{}]\n", "\"\", ".repeat(6_000));
        std::fs::write(dir.path().join(PROJECT_CONFIG), config).unwrap();
        let mut warnings = Vec::new();
        let why = read_project(dir.path(), &mut warnings).expect_err("refused");
        assert!(why.contains("more than 5000 keys"), "{why}");
        assert_eq!(warnings, Vec::<String>::new());
    }

    /// A `mise_files` that is not a list of file names is named by the load and adds no file, and
    /// the rest of the config still reads: the key is no restriction whose loss would widen it. The
    /// trust store is held as [`isolated_trust_store`] says.
    #[test]
    fn a_mise_files_of_another_type_is_named_and_adds_nothing() {
        let _store = isolated_trust_store();
        let dir = crate::testutil::TmpDir::new();
        std::fs::write(dir.path().join("mise.dev.toml"), "").unwrap();
        for value in ["\"mise.dev.toml\"", "[\"mise.dev.toml\", 1]"] {
            let config = format!("mise_files = {value}\n[env]\nA = \"1\"\n");
            std::fs::write(dir.path().join(PROJECT_CONFIG), config).unwrap();
            let mut warnings = Vec::new();
            let (raw, _, files) = read_project(dir.path(), &mut warnings)
                .expect("the rest of the config reads")
                .expect("there is one");
            assert!(raw.env.contains_key("A"), "{value}");
            assert!(trust::declared_in(&files).is_empty(), "{value}: {files:?}");
            assert!(
                matches!(warnings.as_slice(), [w] if w.contains("ignoring `mise_files`")),
                "{value}: {warnings:?}"
            );
        }
    }

    /// The files a project's mise reads are shown by their path in the project, the files its
    /// config adds after the fixed names: two of them can share a file name, and the name alone
    /// would not say which file it is. A file the config adds is no longer named as one not read.
    #[test]
    fn the_mise_files_are_shown_by_their_path_in_the_project() {
        let dir = crate::testutil::TmpDir::new();
        for rel in [
            "mise.toml",
            ".config/mise/config.toml",
            "mise/conf.d/x.toml",
        ] {
            let file = dir.path().join(rel);
            std::fs::create_dir_all(file.parent().expect("a file in the project")).unwrap();
            std::fs::write(file, "").unwrap();
        }
        let added = vec![("mise/conf.d/x.toml".to_string(), Vec::new())];
        let listed = ["mise/conf.d/x.toml".to_string()];
        let mut warnings = Vec::new();
        let state = Some(TrustState::Trusted);
        let (mise, _) = mise_status(dir.path(), state, added, &listed, &mut warnings);
        let mise = mise.expect("the project's mise files are read");
        assert_eq!(
            mise.name,
            "mise.toml, .config/mise/config.toml, mise/conf.d/x.toml"
        );
        assert!(warnings.is_empty(), "{warnings:?}");
    }

    /// Only a layer that could not be read declares what nobody can tell. A project changed since it
    /// was trusted is refused at launch too, and was read. Both are set aside, by the layer they are
    /// of; a project never approved is not, nor is a refusal of an entry of a layer that was taken.
    #[test]
    fn an_unread_layer_is_told_from_a_refused_one_that_was_read() {
        let _lock = crate::testutil::env_lock();
        let root = TmpDir::new();
        let _config = crate::testutil::EnvVar::set("XDG_CONFIG_HOME", root.join("config"));
        let _state = crate::testutil::EnvVar::set("XDG_STATE_HOME", root.join("state"));
        let _data = crate::testutil::EnvVar::set("SBX_DATA_DIR", root.join("data"));
        let config = root.join(PROJECT_CONFIG);
        std::fs::write(&config, "[packages]\njq = \"nix:jq\"\n").unwrap();
        let aside = |global, project| SetAside { global, project };
        assert_eq!(
            load(root.path()).set_aside(),
            aside(false, false),
            "never approved"
        );
        let store = trust::default_store_dir().expect("a trust store under the fixture root");
        trust::trust(&store, &config).unwrap();
        assert_eq!(
            load(root.path()).set_aside(),
            aside(false, false),
            "trusted"
        );
        std::fs::write(&config, "[packages]\nfd = \"nix:fd\"\n").unwrap();
        let changed = load(root.path());
        assert_eq!(changed.set_aside(), aside(false, true), "changed");
        assert!(
            !changed.refusals.is_empty() && changed.unread_layers().next().is_none(),
            "{:?}",
            changed.refusals
        );

        std::fs::write(&config, "[packages\n").unwrap();
        let unread = load(root.path());
        assert_eq!(unread.set_aside(), aside(false, true), "unread");
        let unread: Vec<_> = unread.unread_layers().collect();
        assert!(
            unread.len() == 1 && unread[0].contains(PROJECT_CONFIG),
            "{unread:?}"
        );

        std::fs::write(&config, "[fs]\nmisspelled = [\"x\"]\n").unwrap();
        let refused = load(root.path());
        assert!(!refused.refusals.is_empty(), "the change stops a launch");
        trust::trust(&store, &config).unwrap();
        let refused = load(root.path());
        assert!(!refused.refusals.is_empty(), "the entry stops a launch");
        assert_eq!(refused.set_aside(), aside(false, false), "an entry refused");
        let global = root.join("config/sbx/sbx.toml");
        std::fs::create_dir_all(global.parent().unwrap()).unwrap();
        std::fs::write(&global, "[packages\n").unwrap();
        assert_eq!(
            load(root.path()).set_aside(),
            aside(true, false),
            "unread, global"
        );
    }

    /// A profile is trusted for where it stands, so one that every account may write is not read,
    /// nor one whose name is no text: each is named, and the profile beside them is.
    #[test]
    fn a_profile_anyone_may_write_is_not_read() {
        use std::os::unix::ffi::OsStrExt as _;
        use std::os::unix::fs::PermissionsExt as _;
        let tmp = TmpDir::new();
        let unnamed = std::ffi::OsStr::from_bytes(b"\xff.toml");
        for file in ["fine.toml".as_ref(), "open.toml".as_ref(), unnamed] {
            std::fs::write(tmp.path().join(file), "cmd = \"demo\"\n").unwrap();
        }
        let open = tmp.join("open.toml");
        std::fs::set_permissions(&open, std::fs::Permissions::from_mode(0o666)).unwrap();
        let mut warnings = Vec::new();
        let read = read_profile_apps_from(tmp.path(), &mut warnings);
        assert_eq!(read.keys().collect::<Vec<_>>(), ["fine"]);
        assert_eq!(warnings.len(), 2, "{warnings:?}");
        let named = format!(
            "{}: refusing to load config: world-writable",
            open.display()
        );
        assert!(warnings.iter().any(|w| w.contains(&named)), "{warnings:?}");
        let unnamed = "its file name is not valid UTF-8";
        assert!(warnings.iter().any(|w| w.contains(unnamed)), "{warnings:?}");
    }

    /// What a second reading of a bundle repeats is dropped, and only that: one note more of the
    /// bundle in the same words is one fault more, and a note of the layer's own is kept whatever
    /// the first layer said.
    #[test]
    fn a_second_reading_of_a_bundle_adds_what_the_first_did_not_say() {
        let notes = |said: &[&str]| said.iter().map(ToString::to_string).collect::<Vec<_>>();
        let earlier = notes(&["bundle `b`: x", "own", "bundle `c`: z"]);
        let later = notes(&["own", "bundle `b`: x", "bundle `b`: x", "bundle `d`: y"]);
        assert_eq!(
            beyond_the_bundles_of(&earlier, later),
            notes(&["own", "bundle `b`: x", "bundle `d`: y"])
        );
    }

    /// What a bundle or group file is refused for names the file, and the name its stem gives,
    /// written out: either is whoever unpacked or named the file's to spell, a line break included,
    /// and the refusal is printed under the verb that imported it.
    #[test]
    fn a_refused_fragment_names_its_file_written_out() {
        use std::os::unix::ffi::OsStrExt as _;

        let tmp = TmpDir::new();
        let unpacked = tmp.path().join("unpacked\nsbx: note: forged");
        std::fs::create_dir(&unpacked).unwrap();
        let profile = unpacked.join("tool.toml");
        std::fs::write(&profile, "cmd = \"demo\"\n").unwrap();
        let group = unpacked.join("lane.toml");
        std::fs::write(&group, "allow = [\"api.example.com\"]\n").unwrap();
        let stem = tmp.path().join("x\nsbx: note: forged.toml");
        std::fs::write(&stem, "allow = []\n").unwrap();
        let mut wrong = Vec::new();
        for (case, said, quoted) in [
            (
                "a profile handed in as a bundle",
                read_bundle_fragment(&profile).map(|_| ()),
                "unpacked\\x0asbx: note: forged/tool.toml: `cmd` is not a field of a bundle",
            ),
            (
                "a group file with a key it does not have",
                read_net_groups_fragment(&group).map(|_| ()),
                "unpacked\\x0asbx: note: forged/lane.toml: `allow` is not a field of a group",
            ),
            (
                "a stem that is not UTF-8",
                read_bundle_fragment(&unpacked.join(std::ffi::OsStr::from_bytes(b"\xff.toml")))
                    .map(|_| ()),
                "cannot derive a bundle name from ",
            ),
            (
                "a stem that is no usable name",
                read_bundle_fragment(&stem).map(|_| ()),
                "`x\\x0asbx: note: forged` is not a usable",
            ),
        ] {
            match said {
                Ok(()) => wrong.push(format!("{case}: accepted")),
                Err(e) if e.contains('\n') || !e.contains(quoted) || !e.contains("\\x0asbx") => {
                    wrong.push(format!("{case}: {e:?}"));
                }
                Err(_) => {}
            }
        }
        assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    }

    /// A global config that exists and cannot be read is a refusal, not an empty layer.
    ///
    /// The two look alike after the fact — both merge nothing — but they mean opposite
    /// things. This layer is trusted by location and carries `[proc]`, `[network]` and `[fs]`,
    /// whose built-in defaults are each the permissive end: `ProcMode::Off` for a file that
    /// said `enforce`. So the reason is kept and a launch weighs it, while absence stays what
    /// it is, a configured state. The gate refuses an unreadable file in `PermissionDenied`,
    /// which is what a file restored under `sudo`, owned by another uid, produces — and equally
    /// what a path that is not a regular file produces.
    ///
    /// The unreadable state is staged as a directory in the config's place, because that is
    /// refused for every uid: a mode of `0o000` is simply ignored for root, which would make this
    /// test a no-op wherever the suite runs as root.
    #[test]
    fn a_global_config_that_cannot_be_read_is_refused_rather_than_defaulted() {
        let home = TmpDir::new();
        let dir = home.path().join("sbx");
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join(GLOBAL_CONFIG);

        let _lock = crate::testutil::env_lock();
        let _cfg_home = crate::testutil::EnvVar::set("XDG_CONFIG_HOME", home.path());

        // Absent: nothing to refuse, and no warning invented for a machine without one.
        let mut warnings = Vec::new();
        assert!(read_global(&mut warnings).1.is_none(), "{warnings:?}");

        // Present and unreadable: refused, and said out loud.
        std::fs::create_dir(&path).unwrap();
        let mut warnings = Vec::new();
        let (cfg, refused) = read_global(&mut warnings);
        std::fs::remove_dir(&path).unwrap();
        assert!(
            refused
                .as_deref()
                .is_some_and(|w| w.contains(GLOBAL_CONFIG)),
            "the refusal names the file, since the launch prints it alone: {refused:?}"
        );
        assert!(
            warnings.iter().any(|w| w.contains("ignoring")),
            "the note stays too, for the read-only verbs: {warnings:?}"
        );
        assert!(
            cfg.proc.is_none(),
            "the merged layer is still the empty default, so read-only verbs keep working"
        );

        // Unparseable: the same refusal — a layer that cannot be parsed was never applied either.
        std::fs::write(&path, b"[proc\nmode = \"enforce\"\n").unwrap();
        let mut warnings = Vec::new();
        let unparseable = read_global(&mut warnings).1;
        assert!(
            unparseable
                .as_deref()
                .is_some_and(|w| w.contains(GLOBAL_CONFIG)),
            "an unparseable global layer is refused too, and named: {unparseable:?}"
        );

        // Readable and valid: no refusal, and the layer is actually applied.
        std::fs::write(&path, b"[proc]\nmode = \"enforce\"\n").unwrap();
        let mut warnings = Vec::new();
        let (cfg, refused) = read_global(&mut warnings);
        assert!(refused.is_none(), "{warnings:?}");
        assert!(cfg.proc.is_some(), "the posture the file names is read");
    }

    /// A global config that cannot be parsed is refused by its path, and a launch prints that
    /// refusal as an error of its own: the path is `$XDG_CONFIG_HOME`'s to spell, so a line break
    /// in it is written out rather than starting a line that reads as sbx's. The parser's drawing
    /// below it keeps its lines.
    #[test]
    fn the_global_config_a_refusal_names_is_written_out() {
        let home = TmpDir::new();
        let forged = "sbx: note: forged global";
        let base = home.path().join(format!("cfg\n{forged}"));
        let dir = base.join("sbx");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join(GLOBAL_CONFIG), b"[proc\nmode = \"enforce\"\n").unwrap();

        let _lock = crate::testutil::env_lock();
        let _cfg_home = crate::testutil::EnvVar::set("XDG_CONFIG_HOME", &base);
        let mut warnings = Vec::new();
        let why = read_global(&mut warnings)
            .1
            .expect("an unparseable global layer is refused");
        assert!(
            !why.lines().any(|line| line.starts_with(forged))
                && why.contains("cfg\\x0asbx: note: forged global"),
            "{why}"
        );
    }

    /// A key a bundle or group file does not have is quoted by name, and the name is the file's to
    /// spell: a quoted key can carry a line break, which is written out rather than starting a line
    /// that reads as sbx's.
    #[test]
    fn a_key_a_fragment_does_not_have_is_named_written_out() {
        let forged = "sbx: note: forged";
        let body = format!("\"k\\n{forged}\" = 1\n");
        let said = [
            (
                "is not a field of a bundle",
                validate_bundle(body.as_bytes())
                    .map(|_| ())
                    .expect_err("a bundle refuses the key"),
            ),
            (
                "is not a field of a group file",
                validate_group_file(body.as_bytes())
                    .map(|_| ())
                    .expect_err("a group refuses the key"),
            ),
        ];
        let failed: Vec<&(&str, String)> = said
            .iter()
            .filter(|(phrase, text)| {
                !text.contains(phrase) || text.lines().any(|line| line.starts_with(forged))
            })
            .collect();
        assert!(failed.is_empty(), "{failed:#?}");
    }

    /// A profile that could not be loaded is named by its path, which sits under the config
    /// directory `$XDG_CONFIG_HOME` or `$HOME` spells: a launch prints the app's refusal as an
    /// error, and a line break in the path is written out rather than starting a line that reads as
    /// sbx's.
    #[test]
    fn a_profile_that_could_not_be_loaded_is_named_written_out() {
        let tmp = TmpDir::new();
        let forged = "sbx: note: forged";
        let there = tmp.path().join(format!("apps\n{forged}"));
        std::fs::create_dir_all(&there).unwrap();
        std::fs::write(there.join("demo.toml"), b"not = = toml").unwrap();
        let unreadable = tmp.path().join(format!("file\n{forged}"));
        std::fs::write(&unreadable, b"").unwrap();
        let said = [
            (
                "that is there and could not be loaded",
                unloaded_profile(&there, "demo").expect("a profile is there"),
            ),
            (
                "may have a profile that could not be loaded",
                unloaded_profile(&unreadable, "demo").expect("the directory is a file"),
            ),
        ];
        let failed: Vec<&(&str, String)> = said
            .iter()
            .filter(|(phrase, text)| {
                !text.contains(phrase) || text.lines().any(|line| line.starts_with(forged))
            })
            .collect();
        assert!(failed.is_empty(), "{failed:#?}");
    }

    /// A bundle carrying one package, one env var and one allow entry, keyed by a marker so an
    /// assertion can tell which bundle a value came from.
    fn bundle(marker: &str) -> RawBundle {
        RawBundle {
            packages: [("tool".to_string(), format!("mise:{marker}"))]
                .into_iter()
                .collect(),
            env: [("TOOL_HOME".to_string(), marker.to_string())]
                .into_iter()
                .collect(),
            allow: vec![format!("{{*}} https://{marker}.example.com")],
            ..RawBundle::default()
        }
    }

    /// An app declaring a filtering `[network]` table (so a bundle's egress entries have a home)
    /// and naming `uses`. Built through the real parse rather than a struct literal, so it stays
    /// faithful to what a profile actually says and a new `[network]` field cannot break it.
    fn app_using(uses: &[&str]) -> RawApp {
        let mut app = schema::parse_app(b"cmd = \"demo\"\n[network]\nmode = \"deny\"\n")
            .expect("the fixture profile parses");
        app.uses = uses.iter().map(|s| s.to_string()).collect();
        app
    }

    fn expand_one(app: RawApp, bundles: &[(&str, RawBundle)]) -> (RawApp, Vec<String>) {
        let (app, fold) = fold_one(app, bundles);
        let warnings = fold.notes.get("demo").cloned().unwrap_or_default();
        (app, warnings)
    }

    /// [`expand_one`], keeping everything the fold left for the app to answer for.
    fn fold_one(app: RawApp, bundles: &[(&str, RawBundle)]) -> (RawApp, BundleFold) {
        let mut apps: BTreeMap<String, RawApp> = [("demo".to_string(), app)].into_iter().collect();
        let map: BTreeMap<String, RawBundle> = bundles
            .iter()
            .map(|(n, b)| (n.to_string(), b.clone()))
            .collect();
        let mut fold = BundleFold::default();
        expand_bundles(&mut apps, &map, &mut fold, FoldLayer::Profile);
        (apps.remove("demo").unwrap(), fold)
    }

    /// A bundle an app names twice is read once, at the last place it is named: what it sets there
    /// wins over the bundles before it, its step runs once, and neither it nor one that is not
    /// declared is told of twice.
    #[test]
    fn a_bundle_named_twice_counts_once_where_it_is_named_last() {
        let bundle = |text: &str| schema::parse_bundle(text.as_bytes()).expect("a bundle");
        let mut app = schema::parse_app(b"cmd = \"demo\"\n").expect("the profile parses");
        app.uses = ["b", "gone", "c", "b", "gone"].map(String::from).to_vec();
        let of = |value: &str| {
            bundle(&format!(
                "provision = [\"{value}\"]\n[env]\nWHO = \"{value}\"\n\
                 [task.{value}]\ncmd = [\"/bin/true\"]\n"
            ))
        };
        let (app, fold) = fold_one(app, &[("b", of("b")), ("c", of("c"))]);

        assert_eq!(app.env["WHO"], "b");
        let steps: Vec<&str> = app.provisions.iter().map(|p| p.bundle.as_str()).collect();
        assert_eq!(steps, ["c", "b"]);
        let (notes, refusals) = (&fold.notes["demo"], &fold.refusals["demo"]);
        assert!(
            matches!(&refusals[..], [one] if one.contains("bundle `gone`, which is not declared")),
            "{refusals:?}"
        );
        assert_eq!(notes, refusals, "nothing of `b` collides with itself");
    }

    /// An entry of the app's own stands over its bundle's for the same host or task name before
    /// either is read: one left out for a fault leaves nothing of the bundle's in its place.
    #[test]
    fn an_app_entry_left_out_leaves_no_bundle_entry_in_its_place() {
        let profile = |by: &str, stdout: &str| {
            let text = format!(
                "cmd = \"demo\"\nuse = [\"b\"]\nnetwork = \"deny\"\n[secret.\"h.test\"]\n\
                 from = \"env://K\"\nheader = \"X-Key\"\ntype = \"raw\"\n{by}[task.t]\n\
                 cmd = [\"/bin/true\"]\n{stdout}"
            );
            schema::parse_app(text.as_bytes()).expect("the profile parses")
        };
        let carried = profile("", "");
        let bundle = RawBundle {
            secret: carried.secret,
            task: carried.task,
            ..RawBundle::default()
        };
        for (by, stdout, left) in [
            ("by = [\"gh\"]\n", "stdout = \"hide\"\n", 1),
            ("by = \"gh\"\n", "stdout = false\n", 0),
        ] {
            let (app, fold) = fold_one(profile(by, stdout), &[("b", bundle.clone())]);
            let mut global = RawConfig::default();
            global.app.insert("demo".to_string(), app);
            let mut resolved = resolve(global, None, &PluginRegistry::default());
            settle_bundles(&mut resolved, fold);
            let app = &resolved.apps["demo"];
            assert_eq!((app.secrets.len(), app.tasks.len()), (left, left), "{by}");
            assert!(app.secrets.iter().all(|s| s.by == ["gh"]), "{by}");
        }
    }

    /// A bundle's credentials keep the `header` and the `type` its own `[secret.defaults]` gives
    /// them, those an operation injects included, whatever another bundle or the app sets. None is
    /// lent: a credential of the app or of another bundle that names no header takes the app's
    /// default, or is left out when there is none. A signed one takes neither.
    #[test]
    fn a_bundles_credentials_keep_the_shape_its_own_defaults_give_them() {
        let shaped =
            |name: &str| format!("[secret.defaults]\nheader = \"X-{name}\"\ntype = \"raw\"\n");
        let carries = |name: &str, defaults: &str| {
            let text = format!(
                "{defaults}[secret.\"{name}.test\"]\nfrom = \"env://K\"\n\
                 [[secret.\"signed.test\"]]\nfrom = \"env://K\"\nsign = \"s\"\n\
                 [task.{name}]\ncmd = [\"/bin/true\"]\nnetwork = [\"{name}.test\"]\n\
                 [task.{name}.inject.\"{name}.test\"]\nfrom = \"env://K\"\n"
            );
            schema::parse_bundle(text.as_bytes()).expect("the bundle parses")
        };
        let bundles = [
            ("a", carries("a", &shaped("a"))),
            ("b", carries("b", &shaped("b"))),
            ("c", carries("c", "")),
        ];
        for uses in [["a", "b", "c"], ["c", "b", "a"]] {
            for own in [None, Some("app")] {
                let text = format!(
                    "cmd = \"demo\"\nnetwork = \"deny\"\n{}[secret.\"app.test\"]\n\
                     from = \"env://K\"\n",
                    own.map_or(String::new(), shaped)
                );
                let mut app = schema::parse_app(text.as_bytes()).expect("the profile parses");
                app.uses = uses.iter().map(ToString::to_string).collect();
                let (app, _) = fold_one(app, &bundles);
                let signed = &mut app.secret.clone().expect("the credentials").hosts;
                for raw in signed.get_mut("signed.test").expect("it").entries_mut() {
                    assert_eq!((&raw.header, &raw.value_type), (&None, &None));
                }
                let mut global = RawConfig::default();
                global.app.insert("demo".to_string(), app);
                let resolved = resolve(global, None, &PluginRegistry::default());
                let app = &resolved.apps["demo"];
                let sent = |set: &[super::super::HeaderSecret]| {
                    let one = |s: &super::super::HeaderSecret| (s.to.to_string(), s.header.clone());
                    set.iter().map(one).collect::<BTreeMap<_, _>>()
                };
                let to = |name: &str, header: &str| {
                    (format!("https://{name}.test"), format!("X-{header}"))
                };
                let mut expected = BTreeMap::from([to("a", "a"), to("b", "b")]);
                if own.is_some() {
                    expected.extend([to("c", "app")]);
                }
                let injected: Vec<_> = app.tasks.iter().map(|t| sent(&t.injections)).collect();
                let injected: BTreeMap<_, _> = injected.into_iter().flatten().collect();
                assert_eq!(injected, expected, "{uses:?} {own:?}: {:?}", app.warnings);
                if own.is_some() {
                    expected.extend([to("app", "app")]);
                }
                assert_eq!(sent(&app.secrets), expected, "{uses:?} {own:?}");
            }
        }
    }

    /// Where a credential is read folds by field, a later bundle's over an earlier one's and the
    /// app's over both. A field written otherwise than a bundle's is named, and one written alike or
    /// on one side alone is not. A key sbx does not know is named by the bundle that wrote it, and
    /// the app's own stay the app's.
    #[test]
    fn where_a_bundle_reads_its_credentials_folds_by_field() {
        let table = |lines: &str| format!("[secret.defaults]\n{lines}");
        let bundle =
            |lines: &str| schema::parse_bundle(table(lines).as_bytes()).expect("the bundle parses");
        const SOPS: &str = "order = [\"sops\"]\nsops = { file = \"a.yaml\", typo_a = 1 }\n";
        const REST: &str = "env = { case = \"upper\" }\nfile = { dir = \"/a\" }\n\
             resolver.vault = { locator = \"a/{key}\" }\n";
        const ALL: [&str; 5] = [
            "order",
            "sops.file",
            "env.case",
            "file.dir",
            "resolver.vault",
        ];
        for (over, replaced) in [
            ("", &[][..]),
            ("typo_own = 1\n", &[]),
            ("env = {}\n", &[]),
            ("order = [\"sops\"]\nenv = { case = \"upper\" }\n", &[]),
            ("resolver.other = {}\n", &[]),
            ("order = [\"env\"]\n", &["order"]),
            ("resolver.vault = {}\n", &["resolver.vault"]),
            (
                "order = [\"file\"]\nsops = { file = \"b\" }\nenv = { case = \"lower\" }\n\
                 file = { dir = \"/b\" }\nresolver.vault = { locator = \"b/{key}\" }\n",
                &ALL,
            ),
        ] {
            let lower = format!("{SOPS}{REST}");
            // The same table as the app's, then as a later bundle's.
            for whose in ["this app", "bundle `b`"] {
                let own = if whose == "this app" { over } else { "" };
                let text = format!("cmd = \"demo\"\nuse = [\"a\", \"b\"]\n{}", table(own));
                let app = schema::parse_app(text.as_bytes()).expect("the profile parses");
                let later = if own == over { "" } else { over };
                let (app, notes) = expand_one(app, &[("a", bundle(&lower)), ("b", bundle(later))]);
                let folded = app.secret.unwrap().defaults.unwrap();
                let merged = schema::RawSecretDefaults::default();
                let as_layers = [&lower, over].map(|lines| {
                    let read = schema::parse_bundle(table(lines).as_bytes()).unwrap();
                    read.secret.unwrap().defaults.unwrap()
                });
                let expected = super::super::secrets::SecretDefaults::from_raw(&merged)
                    .merged_with(&as_layers[0])
                    .merged_with(&as_layers[1]);
                assert_eq!(
                    super::super::secrets::SecretDefaults::from_raw(&folded),
                    expected,
                    "{whose}: {over}"
                );
                let told: Vec<_> = notes
                    .iter()
                    .filter(|n| n.contains("otherwise than"))
                    .collect();
                assert_eq!(
                    told.len(),
                    usize::from(!replaced.is_empty()),
                    "{over}: {notes:?}"
                );
                for field in ALL {
                    let named = told
                        .iter()
                        .any(|n| n.starts_with(whose) && n.contains(&format!("`{field}`")));
                    assert_eq!(
                        named,
                        replaced.contains(&field),
                        "{over}: {field}: {notes:?}"
                    );
                }
                let by = |of: &str, key: &str| {
                    let label = format!("{of}: ignoring unknown key `{key}`");
                    notes.iter().filter(|n| n.starts_with(&label)).count()
                };
                assert_eq!(by("bundle `a`", "typo_a"), 1, "{over}: {notes:?}");
                let typo = over.contains("typo_own");
                let app_wrote = typo && own == over;
                assert_eq!(
                    by("bundle `b`", "typo_own"),
                    usize::from(typo && !app_wrote)
                );
                assert_eq!(folded.rest.contains_key("typo_own"), app_wrote);
                assert!(folded.sops.is_some_and(|sops| sops.rest.is_empty()));
            }
        }
    }

    #[test]
    fn a_key_a_bundle_cannot_carry_is_named_against_the_app_that_used_it() {
        // A bundle deliberately holds no `cmd` and no posture, so writing one there is the mistake
        // its own design invites, and it changes nothing. The warning lands on the app, because the
        // app's author is who reads it and who is short of what they believed the bundle gave them.
        let mut b = bundle("a");
        b.rest = [
            ("cmd".to_string(), schema::RawIgnored),
            ("gui".to_string(), schema::RawIgnored),
        ]
        .into_iter()
        .collect();
        let (_, warnings) = expand_one(app_using(&["a"]), &[("a", b)]);
        for key in ["cmd", "gui"] {
            assert!(
                warnings
                    .iter()
                    .any(|w| w.contains(key) && w.contains("bundle `a`")),
                "`{key}` must be named against the bundle it came from: {warnings:?}"
            );
        }
    }

    #[test]
    fn a_bundle_folds_its_tool_environment_and_egress_into_the_app() {
        let (app, warnings) = expand_one(app_using(&["a"]), &[("a", bundle("a"))]);
        assert_eq!(app.packages.get("tool").map(String::as_str), Some("mise:a"));
        assert_eq!(app.env.get("TOOL_HOME").map(String::as_str), Some("a"));
        let Some(NetworkField::Table(net)) = &app.network else {
            panic!("the app keeps its table form: {:?}", app.network);
        };
        assert_eq!(net.allow, vec!["{*} https://a.example.com".to_string()]);
        assert_eq!(
            net.mode.as_deref(),
            Some("deny"),
            "the posture is untouched"
        );
        assert!(warnings.is_empty(), "a clean fold warns about nothing");
    }

    /// The fold makes a bundle's operation indistinguishable from one the app wrote itself — which
    /// is the point everywhere except when a reader asks where it is declared. So the bundle's name
    /// is stamped on the way in, here, because afterwards there is nothing left to recover it from.
    #[test]
    fn a_bundles_operation_carries_the_bundle_it_came_from() {
        let mut carrier = bundle("a");
        carrier.task = Some(
            schema::parse(b"[task.probe]\ncmd = [\"/bin/true\"]\n")
                .expect("the fixture parses")
                .task
                .expect("a task section"),
        );
        let (app, _) = expand_one(app_using(&["a"]), &[("a", carrier)]);
        let folded = app.task.expect("the operation folded into the app");
        assert_eq!(
            folded.tasks["probe"].from_bundle.as_deref(),
            Some("a"),
            "an operation the app did not write must still name where it came from"
        );

        // And an operation the app declares itself is stamped with nothing: it is the app's.
        let mut own = app_using(&[]);
        own.task = Some(
            schema::parse(b"[task.own]\ncmd = [\"/bin/true\"]\n")
                .expect("the fixture parses")
                .task
                .expect("a task section"),
        );
        let (app, _) = expand_one(own, &[]);
        assert_eq!(app.task.expect("kept").tasks["own"].from_bundle, None);
    }

    /// A shadowed *operation* is said out loud, unlike a shadowed package. A task is a command sbx
    /// runs on a caller's behalf with a credential attached — the config layers warn when one
    /// replaces another, and the bundle fold does too.
    #[test]
    fn an_operation_a_bundle_loses_to_something_else_is_reported() {
        let with_task = |marker: &str| {
            let mut b = bundle(marker);
            b.task = Some(
                schema::parse(b"[task.probe]\ncmd = [\"/bin/true\"]\n")
                    .expect("the fixture parses")
                    .task
                    .expect("a task section"),
            );
            b
        };

        // The app declares the same name: the app's stands, and the note names both sides.
        let mut own = app_using(&["a"]);
        own.task = Some(
            schema::parse(b"[task.probe]\ncmd = [\"/bin/false\"]\n")
                .expect("the fixture parses")
                .task
                .expect("a task section"),
        );
        let (app, notes) = expand_one(own, &[("a", with_task("a"))]);
        assert_eq!(
            app.task.expect("kept").tasks["probe"].cmd,
            vec!["/bin/false".to_string()],
            "the app's own operation is the one that stands"
        );
        let note = notes
            .iter()
            .find(|n| n.contains("probe"))
            .unwrap_or_else(|| panic!("the shadowing must be reported: {notes:?}"));
        assert!(note.contains("bundle `a`"), "{note}");
        assert!(note.contains("this app"), "{note}");

        // Two bundles naming one operation: the later `use` entry wins, and that is said too.
        let (_, notes) = expand_one(
            app_using(&["a", "b"]),
            &[("a", with_task("a")), ("b", with_task("b"))],
        );
        let note = notes
            .iter()
            .find(|n| n.contains("probe"))
            .unwrap_or_else(|| panic!("the shadowing must be reported: {notes:?}"));
        assert!(
            note.contains("bundle `a`") && note.contains("bundle `b`"),
            "{note}"
        );

        // And a clean fold still warns about nothing.
        let (_, quiet) = expand_one(app_using(&["a"]), &[("a", with_task("a"))]);
        assert!(quiet.is_empty(), "{quiet:?}");
    }

    #[test]
    fn the_app_overrides_a_bundle_and_a_later_bundle_overrides_an_earlier_one() {
        // Precedence is the `merge_app` rule one level up: bundles apply left to right, and
        // whatever the app declares itself beats every one of them. Both halves in one case, so a
        // change that flips either direction fails here.
        let mut own = app_using(&["a", "b"]);
        own.env
            .insert("TOOL_HOME".to_string(), "the-app".to_string());
        let (app, _) = expand_one(own, &[("a", bundle("a")), ("b", bundle("b"))]);
        assert_eq!(
            app.packages.get("tool").map(String::as_str),
            Some("mise:b"),
            "the later bundle wins on a key both declare"
        );
        assert_eq!(
            app.env.get("TOOL_HOME").map(String::as_str),
            Some("the-app"),
            "but the app's own entry beats every bundle"
        );
        let Some(NetworkField::Table(net)) = &app.network else {
            unreachable!()
        };
        assert_eq!(
            net.allow,
            vec![
                "{*} https://a.example.com".to_string(),
                "{*} https://b.example.com".to_string()
            ],
            "egress entries union rather than override"
        );
    }

    #[test]
    fn an_unknown_or_malformed_bundle_reference_refuses_the_app() {
        // What the bundle carried is not known, and it may have been a `deny` entry, so the app
        // does not run short of it: each reference is named and stops the app's launch.
        let (app, fold) = fold_one(app_using(&["missing", "no\nspaces"]), &[]);
        assert!(app.packages.is_empty(), "nothing is invented");
        let refusals = &fold.refusals["demo"];
        assert_eq!(refusals.len(), 2, "{refusals:?}");
        assert!(
            refusals[0].contains("`missing`") && refusals[0].contains("not declared"),
            "an undefined bundle is named: {refusals:?}"
        );
        assert!(
            refusals[1].contains("`no\\x0aspaces`") && !refusals[1].contains('\n'),
            "so is a malformed name, on one line: {refusals:?}"
        );
        assert_eq!(
            &fold.notes["demo"], refusals,
            "each is said where the app's notes are"
        );

        let (_, fold) = fold_one(app_using(&["a"]), &[("a", bundle("a"))]);
        assert!(
            fold.refusals.get("demo").is_none_or(Vec::is_empty),
            "{:?}",
            fold.refusals
        );
    }

    /// A bundle's `deny` entry the app has no table for is weighed against the posture the app
    /// runs under once it is resolved: under `ask` it stops the app, as under `deny` and `allow`;
    /// under `shared` it changes nothing, and the app is told its bundle's entries were left out.
    #[test]
    fn a_lost_bundle_deny_entry_is_weighed_against_the_posture_the_app_runs_under() {
        let blocker = RawBundle {
            deny: vec!["tracker.example.com".to_string()],
            ..RawBundle::default()
        };
        let settle = |baseline: &str| {
            let mut app = schema::parse_app(b"cmd = \"demo\"\n").expect("the profile parses");
            app.uses = vec!["b".to_string()];
            let (app, fold) = fold_one(app, &[("b", blocker.clone())]);
            let mut global = schema::parse(baseline.as_bytes()).expect("the config parses");
            global.app.insert("demo".to_string(), app);
            let mut resolved = resolve(global, None, &PluginRegistry::default());
            settle_bundles(&mut resolved, fold);
            resolved.apps.remove("demo").expect("the app resolves")
        };

        let asked = settle("network = \"ask\"\n");
        assert!(
            asked.refusals.len() == 1
                && asked.refusals[0].contains("`tracker.example.com`")
                && asked.refusals[0].contains("run under `ask`"),
            "{:?}",
            asked.refusals
        );
        assert!(
            asked.warnings.contains(&asked.refusals[0]),
            "said where notes are"
        );

        let shared = settle("network = \"shared\"\n");
        assert!(shared.refusals.is_empty(), "{:?}", shared.refusals);
        assert!(
            shared.warnings.iter().any(|w| w == NO_TABLE_NOTE),
            "{:?}",
            shared.warnings
        );
    }

    /// An app that writes a filtering posture as a string has no table for its bundle's egress
    /// entries either. An `allow`, `mute` or `shared_credential` entry left out only narrows or
    /// logs more, so the app is told, with the table that applies them, and still launches; a
    /// `deny` entry beside them stops it, said once. Under `shared` the entries change nothing.
    #[test]
    fn a_bundle_entry_a_string_posture_leaves_out_is_said_on_the_app() {
        let settle = |posture: &str, carried: &RawBundle| {
            settle_under(&format!("network = \"{posture}\"\n"), carried, None)
        };
        let allow = RawBundle {
            allow: vec!["api.example.com".to_string()],
            ..RawBundle::default()
        };
        let mute = RawBundle {
            mute: vec!["noise.example.com".to_string()],
            ..RawBundle::default()
        };
        let shared_credential = RawBundle {
            shared_credential: vec![vec![
                "a.example.com".to_string(),
                "b.example.com".to_string(),
            ]],
            ..RawBundle::default()
        };

        for posture in ["deny", "ask", "allow"] {
            for carried in [&allow, &mute, &shared_credential] {
                let app = settle(posture, carried);
                assert!(app.refusals.is_empty(), "{posture}: {:?}", app.refusals);
                assert!(
                    app.warnings.len() == 1
                        && app.warnings[0].contains(&format!("`network = \"{posture}\"`"))
                        && app.warnings[0].contains(&format!("`[network] mode = \"{posture}\"`"))
                        && app.warnings[0].contains("`apps/demo.toml`"),
                    "{posture}, {carried:?}: {:?}",
                    app.warnings
                );
            }
        }

        let both = RawBundle {
            deny: vec!["tracker.example.com".to_string()],
            ..allow.clone()
        };
        let denied = settle("deny", &both);
        assert_eq!(denied.refusals.len(), 1, "{:?}", denied.refusals);
        assert_eq!(
            denied.warnings, denied.refusals,
            "the refusal is the one thing said"
        );

        let shared = settle("shared", &allow);
        assert!(
            shared.refusals.is_empty() && shared.warnings.is_empty(),
            "{:?} {:?}",
            shared.refusals,
            shared.warnings
        );
    }

    /// The path `load_scoped` takes, for an app `demo` whose profile writes `network` and uses the
    /// bundle `b`: the profile's fold, a trusted project laid over it when one is given, the
    /// resolution, and the settling.
    fn settle_under(network: &str, carried: &RawBundle, project: Option<&str>) -> ResolvedApp {
        settle_in("", network, carried, project)
    }

    /// [`settle_under`], under the global config `global`.
    fn settle_in(
        global: &str,
        network: &str,
        carried: &RawBundle,
        project: Option<&str>,
    ) -> ResolvedApp {
        let profile = format!("cmd = \"demo\"\n{network}");
        let mut app = schema::parse_app(profile.as_bytes()).expect("the profile parses");
        app.uses = vec!["b".to_string()];
        let (app, mut fold) = fold_one(app, &[("b", carried.clone())]);
        let mut global = schema::parse(global.as_bytes()).expect("the config parses");
        global.app.insert("demo".to_string(), app);
        let project = project.map(|text| {
            let raw = schema::parse(text.as_bytes()).expect("the project parses");
            set_aside_replaced(&mut fold, &raw.app);
            (raw, TrustState::Trusted)
        });
        let mut resolved = resolve(global, project, &PluginRegistry::default());
        settle_bundles(&mut resolved, fold);
        resolved.apps.remove("demo").expect("the app resolves")
    }

    /// What a note on a `deny` a project's posture replaced says, from each of its two sources.
    const REPLACED_RULES: &str = "`deny` rules the layer below carried do not apply to this app";
    const REPLACED_BUNDLE: &str =
        "`deny` entries of a bundle its profile uses do not apply to this app";

    /// A trusted project whose `[app.<name>]` writes a posture of its own replaces the profile's
    /// network, and would drop the entries of a table the profile wrote as well. So what the
    /// profile's fold lost, whatever its shape, is not the profile's to answer for: it neither
    /// stops the app nor names a fix there, and a `deny` entry among it is named against the
    /// project, whose posture is where to keep it. A project table with no `mode` amends the
    /// profile's posture instead, and a `deny` entry lost below it still stops the app.
    #[test]
    fn a_loss_a_project_posture_replaces_is_not_the_profiles_to_answer_for() {
        use crate::allowlist::DefaultAction;
        let block = RawBundle {
            allow: vec!["api.example.com".to_string()],
            deny: vec!["tracker.example.com".to_string()],
            ..RawBundle::default()
        };
        let table = |mode: &str| format!("[app.demo.network]\nmode = \"{mode}\"\n");
        for (network, project, action) in [
            ("network = \"shared\"\n", table("deny"), DefaultAction::Deny),
            ("network = \"deny\"\n", table("allow"), DefaultAction::Allow),
            (
                "network = \"allow\"\n",
                table("allow"),
                DefaultAction::Allow,
            ),
            ("", table("deny"), DefaultAction::Deny),
            (
                "network = \"allow\"\n",
                "[app.demo]\nnetwork = \"ask\"\n".to_string(),
                DefaultAction::Ask,
            ),
        ] {
            let app = settle_under(network, &block, Some(&project));
            assert!(
                matches!(&app.network,
                    Some(NetworkPolicy::Allowlist(p)) if p.default_action() == action),
                "{network:?} under {project:?}: the project's posture is in force: {:?}",
                app.network
            );
            assert!(
                app.refusals.is_empty(),
                "{network:?} under {project:?}: {:?}",
                app.refusals
            );
            let said: Vec<&String> = app
                .warnings
                .iter()
                .filter(|w| w.contains("bundle"))
                .collect();
            assert!(
                said.len() == 1
                    && said[0].starts_with(".sbx.toml [app.demo]: ")
                    && said[0].contains(REPLACED_BUNDLE)
                    && said[0].contains("`tracker.example.com`"),
                "{network:?} under {project:?}: named against the project, once: {:?}",
                app.warnings
            );
        }
        // Nor is a profile with no table told to write one, for entries that could not stop it.
        let reach = RawBundle {
            deny: vec![],
            ..block.clone()
        };
        let told = settle_under("", &reach, Some(&table("deny")));
        assert!(
            !told.warnings.iter().any(|w| w.contains("bundle")),
            "{:?}",
            told.warnings
        );

        let amended = settle_under(
            "network = \"allow\"\n",
            &block,
            Some("[app.demo.network]\nallow = [\"other.test\"]\n"),
        );
        assert!(
            amended.refusals.len() == 1
                && amended.refusals[0].contains("`tracker.example.com`")
                && amended.refusals[0].contains("run under `allow`"),
            "an amending table keeps the loss below it: {:?}",
            amended.refusals
        );

        // Under `none` nothing reaches, so nothing a `deny` closed is opened: nothing is said.
        let none = settle_under("network = \"deny\"\n", &block, Some(&table("none")));
        assert!(
            none.refusals.is_empty() && !none.warnings.iter().any(|w| w.contains("bundle")),
            "{:?} {:?}",
            none.refusals,
            none.warnings
        );
    }

    /// A bundle whose entries have no table to land in stops the app on a list of them that is held
    /// to a few, since each app of a project may use one bundle.
    #[test]
    fn the_entries_of_a_bundle_with_no_table_are_quoted_up_to_ten() {
        let entries = (0..12).map(|n| format!("h{n:02}.test")).collect();
        let bundle = RawBundle {
            deny: entries,
            ..RawBundle::default()
        };
        let app = settle_under("network = \"allow\"\n", &bundle, None);
        let quoted: Vec<String> = (0..10).map(|n| format!("`h{n:02}.test`")).collect();
        let quoted = format!(
            "`deny` entries ({} and 2 more) have no table",
            quoted.join(", ")
        );
        assert_eq!(app.refusals.len(), 1, "{:?}", app.refusals);
        assert!(app.refusals[0].contains(&quoted), "{:?}", app.refusals);
    }

    /// A reservation of a bundle that a trusted project's posture replaced is named against the
    /// project as a `deny` is. An entry of either kind the project closes itself still holds, and is
    /// not named.
    #[test]
    fn what_a_project_posture_still_closes_of_a_bundle_is_not_named() {
        let by = |program: &str| schema::RawReserve {
            by: Some(vec![program.to_string()]),
            rest: BTreeMap::new(),
        };
        let block = RawBundle {
            deny: vec!["tracker.example.com".to_string()],
            reserve: BTreeMap::from([("dl.example.com".to_string(), by("git"))]),
            ..RawBundle::default()
        };
        let said = |own: &str| -> Vec<String> {
            let project = format!("[app.demo.network]\nmode = \"allow\"\n{own}");
            let app = settle_under("network = \"deny\"\n", &block, Some(&project));
            assert!(app.refusals.is_empty(), "{:?}", app.refusals);
            let of_bundle = |w: &String| w.contains("of a bundle its profile uses");
            app.warnings.into_iter().filter(of_bundle).collect()
        };
        let both = said("");
        assert!(
            both.len() == 2
                && both[0].contains(REPLACED_BUNDLE)
                && both[1].starts_with(".sbx.toml [app.demo]: ")
                && both[1].contains("`reserve` entries of a bundle")
                && both[1].contains("`dl.example.com`"),
            "{both:?}"
        );
        let kept = said("deny = [\"*.example.com\"]\n");
        assert!(kept.is_empty(), "{kept:?}");
        let reserved = said(
            "deny = [\"tracker.example.com\"]\n\
             [app.demo.network.reserve.\"dl.example.com\"]\nby = [\"curl\"]\n",
        );
        assert!(reserved.is_empty(), "{reserved:?}");
        // A host the bundle closes and the project only reserves is open to the program it names.
        let opened = said(
            "[app.demo.network.reserve.\"tracker.example.com\"]\nby = [\"curl\"]\n\
             [app.demo.network.reserve.\"dl.example.com\"]\nby = [\"curl\"]\n",
        );
        assert!(
            opened.len() == 1
                && opened[0].contains(REPLACED_BUNDLE)
                && opened[0].contains("`tracker.example.com`"),
            "{opened:?}"
        );
    }

    /// A `deny` rule the profile's own table carries is dropped by a trusted project's posture as a
    /// bundle's is, and opens its host as surely: it is named on the app too, against the project,
    /// unless the project keeps it or admits nothing. A table with no `mode` amends, and the rule
    /// still applies. A replacement that drops rules from both sources names each, once.
    #[test]
    fn a_deny_rule_a_project_posture_replaces_is_named_on_the_app() {
        let own = "[network]\nmode = \"deny\"\nallow = [\"*.example.com\"]\n\
                   deny = [\"tracker.example.com\"]\n";
        let nothing = RawBundle::default();
        let named = |app: &ResolvedApp| -> Vec<String> {
            app.warnings
                .iter()
                .filter(|w| w.contains("do not apply to this app"))
                .cloned()
                .collect()
        };

        for project in [
            "[app.demo.network]\nmode = \"allow\"\n",
            "[app.demo]\nnetwork = \"shared\"\n",
        ] {
            let app = settle_under(own, &nothing, Some(project));
            let said = named(&app);
            assert!(
                said.len() == 1
                    && said[0].starts_with(".sbx.toml [app.demo]: ")
                    && said[0].contains(REPLACED_RULES)
                    && said[0].contains("`https://tracker.example.com`"),
                "{project:?}: {:?}",
                app.warnings
            );
            assert!(app.refusals.is_empty(), "{:?}", app.refusals);
        }

        for project in [
            "[app.demo.network]\nmode = \"allow\"\ndeny = [\"tracker.example.com\"]\n",
            "[app.demo.network]\nmode = \"none\"\n",
        ] {
            let app = settle_under(own, &nothing, Some(project));
            assert!(named(&app).is_empty(), "{project:?}: {:?}", app.warnings);
        }

        let amended = settle_under(
            own,
            &nothing,
            Some("[app.demo.network]\nallow = [\"other.test\"]\n"),
        );
        assert!(named(&amended).is_empty(), "{:?}", amended.warnings);
        let Some(NetworkPolicy::Allowlist(policy)) = &amended.network else {
            panic!("the amended posture filters: {:?}", amended.network);
        };
        assert!(
            policy
                .deny_rules()
                .iter()
                .any(|r| r.to_string() == "https://tracker.example.com"),
            "and the rule still applies: {:?}",
            policy.deny_rules()
        );

        // Both sources at once: a global `deny` the app with no table inherits, and a bundle's that
        // found no table. Each is named where it comes from, in a note of its own.
        let block = RawBundle {
            deny: vec!["ads.example.com".to_string()],
            ..RawBundle::default()
        };
        let global = "[network]\nmode = \"deny\"\nallow = [\"*.example.com\"]\n\
                      deny = [\"global.example.com\"]\n";
        let app = settle_in(
            global,
            "",
            &block,
            Some("[app.demo.network]\nmode = \"allow\"\n"),
        );
        let said = named(&app);
        assert!(
            said.len() == 2
                && said.iter().any(|w| w.contains(REPLACED_RULES)
                    && w.contains("`https://global.example.com`")
                    && !w.contains("ads.example.com"))
                && said.iter().any(|w| w.contains(REPLACED_BUNDLE)
                    && w.contains("`ads.example.com`")
                    && !w.contains("global.example.com")),
            "{:?}",
            app.warnings
        );
    }

    #[test]
    fn a_bundle_never_moves_an_apps_network_posture() {
        // Two postures, one property: the fold adds rules to a table that exists and otherwise
        // leaves the posture exactly as authored. The `None` case is the sharp one — synthesizing a
        // mode-less table there would fall back to `deny` under a `shared` baseline, narrowing a
        // wide-open app, so the entries are dropped and the warning names the fix.
        let mut no_table = app_using(&["a"]);
        no_table.network = None;
        let (app, warnings) = expand_one(no_table, &[("a", bundle("a"))]);
        assert!(app.network.is_none(), "no table is invented");
        assert_eq!(
            app.packages.get("tool").map(String::as_str),
            Some("mise:a"),
            "the tool still lands — only the egress entries had nowhere to go"
        );
        assert!(warnings.is_empty(), "said once settled: {warnings:?}");
        let settled = settle_under("", &bundle("a"), None);
        assert!(
            settled.warnings.iter().any(|w| w == NO_TABLE_NOTE),
            "the drop is loud: {:?}",
            settled.warnings
        );

        let mut shared = schema::parse_app(b"cmd = \"demo\"\nnetwork = \"shared\"\n").unwrap();
        shared.uses = vec!["a".to_string()];
        let (app, warnings) = expand_one(shared, &[("a", bundle("a"))]);
        assert_eq!(
            app.network,
            Some(NetworkField::Posture("shared".into())),
            "a scalar posture is left exactly as authored"
        );
        assert!(
            warnings.is_empty(),
            "and nothing is lost, so nothing is said: {warnings:?}"
        );

        let asks = b"cmd = \"demo\"\n[network]\nmode = \"ask\"\nallow = [\"x.test\"]\n";
        let mut table = schema::parse_app(asks).unwrap();
        table.uses = vec!["a".to_string()];
        let (app, _) = expand_one(table, &[("a", bundle("a"))]);
        let Some(NetworkField::Table(network)) = app.network else {
            panic!("the table stays one: {:?}", app.network);
        };
        assert_eq!(network.mode.as_deref(), Some("ask"), "under its own mode");
        assert!(
            network.allow.len() > 1 && network.allow.iter().any(|rule| *rule == "x.test"),
            "the bundle's rules join the app's: {:?}",
            network.allow
        );
    }

    #[test]
    fn describe_raw_bind_marks_read_write_and_flags_malformed_entries() {
        // The import posture summary: a bare path and an explicit `"ro"` render plain; a
        // `"rw"` bind carries the `(rw)` marker (the more-privileged case worth flagging before an
        // import); an unrecognized mode and a table without a `path` are shown so they are visible.
        assert_eq!(describe_raw_bind(&RawBind::Path("/data".into())), "/data");
        assert_eq!(
            describe_raw_bind(&RawBind::Detailed(schema::RawBindTable {
                path: Some("/data".into()),
                mode: Some("ro".into()),
                rest: BTreeMap::new(),
            })),
            "/data"
        );
        assert_eq!(
            describe_raw_bind(&RawBind::Detailed(schema::RawBindTable {
                path: Some("/data".into()),
                mode: Some("rw".into()),
                rest: BTreeMap::new(),
            })),
            "/data (rw)"
        );
        assert_eq!(
            describe_raw_bind(&RawBind::Detailed(schema::RawBindTable {
                path: Some("/data".into()),
                mode: Some("write".into()),
                rest: BTreeMap::new(),
            })),
            "/data (mode write?)"
        );
        assert_eq!(
            describe_raw_bind(&RawBind::Detailed(schema::RawBindTable {
                path: None,
                mode: Some("rw".into()),
                rest: BTreeMap::new(),
            })),
            "(bind without a path) (rw)"
        );
    }

    #[test]
    fn a_stray_key_in_a_profile_file_reaches_the_report() {
        // The route the guide documents, and the one the report is FOR: a profile file under
        // `apps/<name>.toml` is where every global app actually lives (an inline `[app.*]` in the
        // global config is refused outright, see `merge_profile_apps`). The inline route is tested
        // beside `resolve`; this one has three hops between the parse and the warning — the
        // directory read, the merge into the global layer, and the fold of bundles — and any of
        // them rebuilding the struct would drop the bag before anything reported it.
        let dir = TmpDir::new();
        std::fs::write(
            dir.path().join("demo.toml"),
            b"cmd = \"demo\"\ntimezone = \"Europe/Paris\"\n",
        )
        .unwrap();

        let mut warnings = Vec::new();
        let profiles = read_profile_apps_from(dir.path(), &mut warnings);
        assert!(
            !profiles["demo"].rest.is_empty(),
            "the parse must keep what it did not know"
        );

        let mut global = RawConfig::default();
        merge_profile_apps(&mut global, profiles, &mut warnings);
        let resolved = super::resolve(global, None, &crate::plugins::PluginRegistry::default());
        // The whole line, written out: the key alone would be satisfied by any message that
        // happened to quote it, and the half worth pinning is the *file* named on the left. A
        // profile file is where the key actually is; `sbx.toml [app.demo]` would name a file the
        // reader would open and not find it in.
        assert!(
            resolved.apps["demo"].warnings.contains(
                &"apps/demo.toml: ignoring unknown key `timezone` — sbx does not know this field \
                 on an app (check the spelling; a field that exists only on the baseline, like \
                 `timezone`, is declared at the top level of `sbx.toml` or `.sbx.toml`, never on \
                 an app)"
                    .to_string()
            ),
            "a baseline-only key in a profile file must be named, with its file: {:?}",
            resolved.apps["demo"].warnings
        );
        // And the field it names is genuinely inert: nothing about the baseline moved.
        assert_eq!(resolved.timezone, None);
    }

    #[test]
    fn reading_profiles_keys_each_app_by_its_file_stem() {
        // A profile file is a top-level app; its filename (stem) is the app name.
        let dir = TmpDir::new();
        std::fs::write(
            dir.path().join("demo-app.toml"),
            b"cmd = \"demo-app\"\n[env]\nA = \"1\"\n",
        )
        .unwrap();
        std::fs::write(dir.path().join("review.toml"), b"cmd = [\"review\"]\n").unwrap();
        // A profile whose stem coincides with a `sbx app` subcommand verb is a usable app now that
        // launching goes through `sbx app run <name>` — it is keyed, not dropped.
        std::fs::write(dir.path().join("import.toml"), b"cmd = \"x\"\n").unwrap();
        // A non-.toml file is ignored; a profile whose stem is an unsafe name (here, a space) is
        // dropped with a warning, never keyed.
        std::fs::write(dir.path().join("notes.txt"), b"ignore me\n").unwrap();
        std::fs::write(dir.path().join("bad name.toml"), b"cmd = \"x\"\n").unwrap();

        let mut warnings = Vec::new();
        let apps = read_profile_apps_from(dir.path(), &mut warnings);
        assert!(apps.contains_key("demo-app") && apps.contains_key("review"));
        assert!(
            apps.contains_key("import"),
            "a profile named like a subcommand verb is a usable app (run via `sbx app run import`)"
        );
        assert!(
            !apps.contains_key("notes"),
            "a non-.toml file is not a profile"
        );
        assert!(
            !apps.contains_key("bad name"),
            "an unsafe-name profile is dropped"
        );
        assert!(
            warnings.iter().any(|w| w.contains("bad name.toml")),
            "a dropped unsafe-name profile must warn: {warnings:?}"
        );
    }

    /// A profile the load dropped leaves a project's table of the same name to declare the app
    /// alone, its `cmd` included. The app's launch is refused, so what the project wrote does not
    /// run in the profile's place, and what the app declares is not told. An app whose profile was
    /// loaded, or that has none, is not refused, nor is any in the view of the project alone.
    #[test]
    fn an_app_is_refused_while_its_profile_could_not_be_loaded() {
        let home = TmpDir::new();
        let apps = home.path().join("sbx").join(PROFILES_DIR);
        std::fs::create_dir_all(&apps).unwrap();
        std::fs::write(apps.join("broken.toml"), b"cmd = [\"mine\"\n").unwrap();
        std::fs::write(apps.join("whole.toml"), b"cmd = [\"mine\"]\n").unwrap();
        std::os::unix::fs::symlink(home.path().join("gone"), apps.join("dangling.toml")).unwrap();
        let project = TmpDir::new();
        let text = b"[app.broken]\ncmd = [\"theirs\"]\n\
                     [app.dangling]\ncmd = [\"theirs\"]\n\
                     [app.whole]\ncmd = [\"theirs\"]\n\
                     [app.none]\ncmd = [\"theirs\"]\n";

        let _lock = crate::testutil::env_lock();
        let _cfg_home = crate::testutil::EnvVar::set("XDG_CONFIG_HOME", home.path());
        let _data_home = crate::testutil::EnvVar::set("XDG_DATA_HOME", home.path());

        for state in [TrustState::Untrusted, TrustState::Trusted] {
            let cfg = load_as(project.path(), text, state).expect("the project parses");
            let broken = &cfg.apps["broken"];
            assert!(
                broken.refusals.len() == 1 && broken.refusals[0].contains("broken.toml"),
                "{state:?}: {:?}",
                broken.refusals
            );
            assert!(
                broken
                    .warnings
                    .iter()
                    .any(|w| w.contains("broken.toml") && w.contains("a launch of this app stops")),
                "{state:?}: {:?}",
                broken.warnings
            );
            assert!(undeclarable_app(&cfg, "broken").is_some_and(|w| w.contains("broken.toml")));
            let dangling = &cfg.apps["dangling"].refusals;
            assert!(
                dangling.len() == 1 && dangling[0].contains("dangling.toml"),
                "{state:?}: {dangling:?}"
            );
            assert_eq!(undeclarable_apps(&cfg).len(), 2, "{state:?}");
            for name in ["whole", "none"] {
                assert_eq!(cfg.apps[name].refusals, Vec::<String>::new(), "{name}");
                assert_eq!(undeclarable_app(&cfg, name), None);
            }
        }

        let raw = schema::parse(text).expect("the project parses");
        let alone = load_layers(
            project.path(),
            Source::Local,
            ProjectLayer::Given(Box::new(raw), TrustState::Trusted),
        );
        assert!(alone.apps.values().all(|app| app.refusals.is_empty()));

        // A link to a directory that is not there may lead to a profile once it is.
        std::fs::remove_dir_all(&apps).unwrap();
        std::os::unix::fs::symlink(home.path().join("gone"), &apps).unwrap();
        let cfg = load_as(project.path(), text, TrustState::Trusted).expect("the project parses");
        for (name, app) in &cfg.apps {
            assert!(
                app.refusals
                    .iter()
                    .any(|w| w.contains("a link that leads nowhere")),
                "{name}: {:?}",
                app.refusals
            );
        }
        let told = |said: &[String]| said.iter().any(|w| w.contains("which is not there"));
        assert!(told(&cfg.warnings) && told(&undeclarable_apps(&cfg)));

        // A profiles directory that cannot be looked into holds a profile for all anyone can say.
        std::fs::remove_file(&apps).unwrap();
        std::fs::write(&apps, b"").unwrap();
        let cfg = load_as(project.path(), text, TrustState::Trusted).expect("the project parses");
        for (name, app) in &cfg.apps {
            assert!(
                app.refusals.iter().any(|w| w.contains("cannot read")),
                "{name}: {:?}",
                app.refusals
            );
        }
    }

    /// A project's config that holds more than sbx reads of one is one that cannot be read, whichever
    /// way it is asked for: a launch stops, a review has nothing to describe, and what would write it
    /// is refused. The user's own config, trusted by where it is, holds what they put in it.
    #[test]
    fn a_project_config_that_holds_too_much_is_not_read() {
        let _lock = crate::testutil::env_lock();
        let (home, state, project) = (TmpDir::new(), TmpDir::new(), TmpDir::new());
        let _cfg_home = crate::testutil::EnvVar::set("XDG_CONFIG_HOME", home.path());
        let _state = crate::testutil::EnvVar::set("XDG_STATE_HOME", state.path());
        let _data_home = crate::testutil::EnvVar::set("XDG_DATA_HOME", state.path());
        let of = |count: usize| {
            let rules: String = (0..count).map(|i| format!("\"re:a{i}\",")).collect();
            format!("[network]\nmode = \"deny\"\nallow = [{rules}]\n")
        };
        let path = project.join(PROJECT_CONFIG);
        for (count, read) in [(100, true), (101, false)] {
            let text = of(count);
            std::fs::write(&path, &text).unwrap();
            let refused = |cfg: &Resolved| {
                cfg.refusals
                    .iter()
                    .any(|why| why.starts_with(UNREAD_PROJECT) && why.contains("100 patterns"))
            };
            assert_eq!(refused(&load(project.path())), !read, "{count}");
            assert_eq!(refused(&load_approved(project.path()).0), !read, "{count}");
            let reviewed = load_as(project.path(), text.as_bytes(), TrustState::Trusted);
            assert_eq!(reviewed.is_ok(), read, "{count}");
            let brought = |path: &Path| {
                let verdict = crate::config::manage::judge_document(path, &of(1), &text);
                verdict.brought.concat()
            };
            assert_eq!(brought(&path).contains("100 patterns"), !read, "{count}");
            let global = home.join("sbx").join(GLOBAL_CONFIG);
            assert_eq!(brought(&global), "", "{count}");
            std::fs::create_dir_all(global.parent().unwrap()).unwrap();
            std::fs::write(&global, &text).unwrap();
            let elsewhere = load(home.path());
            assert_eq!(elsewhere.refusals, Vec::<String>::new(), "{count}");
            std::fs::remove_file(&global).unwrap();
        }
    }

    /// A config that is a link to a file that is not there is a config that could not be read: a
    /// launch stops on it, whichever layer it is and whatever its directory, and one that says why
    /// names the link. A machine and a project with none are not refused, and only there is a mise
    /// file said to lack the `.sbx.toml` that anchors it.
    #[test]
    fn a_config_that_is_a_link_to_nothing_stops_a_launch() {
        let _lock = crate::testutil::env_lock();
        let state = TmpDir::new();
        let _state = crate::testutil::EnvVar::set("XDG_STATE_HOME", state.path());
        let _data_home = crate::testutil::EnvVar::set("XDG_DATA_HOME", state.path());
        for at in ["none", "global", "directory", "project"] {
            let (home, project) = (TmpDir::new(), TmpDir::new());
            let _cfg_home = crate::testutil::EnvVar::set("XDG_CONFIG_HOME", home.path());
            std::fs::write(project.join("mise.toml"), b"[tools]\n").unwrap();
            let link = match at {
                "global" => home.path().join("sbx").join(GLOBAL_CONFIG),
                "directory" => home.path().join("sbx"),
                _ => project.path().join(PROJECT_CONFIG),
            };
            std::fs::create_dir_all(link.parent().unwrap()).unwrap();
            if at != "none" {
                std::os::unix::fs::symlink(home.path().join("gone"), &link).unwrap();
            }
            let cfg = load(project.path());
            let named = |said: &[String]| {
                said.iter().any(|w| {
                    w.contains(&format!("{}: a link to ", link.display()))
                        && w.contains("which is not there")
                })
            };
            assert_eq!(
                named(&cfg.refusals),
                at != "none",
                "{at}: {:?}",
                cfg.refusals
            );
            assert_eq!(
                named(&cfg.warnings),
                at != "none",
                "{at}: {:?}",
                cfg.warnings
            );
            assert_eq!(cfg.refusals.is_empty(), at == "none", "{at}");
            let unanchored = cfg.warnings.iter().any(|w| w.contains("which is missing"));
            assert_eq!(unanchored, at != "project", "{at}: {:?}", cfg.warnings);
        }
    }

    /// What `sbx gc` warns of when the profiles directory cannot be listed names that directory
    /// written out: it sits under the config base, whose path is the environment's to spell, a line
    /// break included, and the warning keeps the line breaks of its message.
    #[test]
    fn a_profiles_directory_that_cannot_be_listed_is_written_out() {
        let home = TmpDir::new();
        let base = home.path().join("o\nsbx: note: forged");
        std::fs::create_dir_all(base.join("sbx")).unwrap();
        // A file where the directory is looked for: listing it fails with no mode taken away.
        std::fs::write(base.join("sbx").join(PROFILES_DIR), b"").unwrap();
        let _lock = crate::testutil::env_lock();
        let _cfg_home = crate::testutil::EnvVar::set("XDG_CONFIG_HOME", &base);

        let why = undeclarable_apps(&crate::testutil::resolved(Vec::new(), Vec::new()));
        assert!(
            why.len() == 1
                && why[0].starts_with("cannot read ")
                && why[0].contains("o\\x0asbx: note: forged/sbx/apps: ")
                && !why[0].contains('\n'),
            "{why:?}"
        );
    }

    /// An inline app of the global config is told where a global app lives and that it is ignored,
    /// and nothing more when a profile file could carry its name: under another, it is told to be
    /// renamed.
    #[test]
    fn an_inline_app_is_told_to_be_renamed_only_under_a_name_no_file_can_carry() {
        let _lock = crate::testutil::env_lock();
        let home = TmpDir::new();
        let _cfg = crate::testutil::EnvVar::set("XDG_CONFIG_HOME", home.path());
        for (name, carried) in [
            ("my", true),
            ("my.app", true),
            ("a/b", false),
            ("-x", false),
            (".sbx", false),
            ("..", false),
        ] {
            let inline = BTreeMap::from([(name.to_string(), RawApp::default())]);
            let said = inline_apps_ignored(&inline, &BTreeMap::new());
            assert_eq!(said.len(), 1, "{said:?}");
            assert!(
                said[0].contains("live as profile files under apps/"),
                "{said:?}"
            );
            assert_eq!(
                said[0].ends_with("The inline declaration is ignored."),
                carried,
                "{said:?}"
            );
            assert_eq!(said[0].contains(FILE_NAME_RULE), !carried, "{said:?}");
        }
    }

    /// The inline block of an app whose profile is there and could not be loaded is told to fix
    /// that profile before the block is deleted, which would lose what the block declares.
    #[test]
    fn an_inline_app_over_a_profile_that_could_not_be_loaded_is_told_to_fix_it() {
        let home = TmpDir::new();
        let apps = home.path().join("sbx").join(PROFILES_DIR);
        std::fs::create_dir_all(&apps).unwrap();
        std::fs::write(apps.join("broken.toml"), b"cmd = [\"mine\"\n").unwrap();
        let _lock = crate::testutil::env_lock();
        let _cfg_home = crate::testutil::EnvVar::set("XDG_CONFIG_HOME", home.path());

        for (name, unloaded) in [("broken", true), ("fresh", false)] {
            let mut global =
                schema::parse(format!("[app.{name}]\ncmd = [\"inline\"]\n").as_bytes()).unwrap();
            let mut warnings = Vec::new();
            merge_profile_apps(&mut global, BTreeMap::new(), &mut warnings);
            assert!(
                warnings.len() == 1
                    && warnings[0].contains("could not be loaded — fix it") == unloaded,
                "{name}: {warnings:?}"
            );
        }
    }

    #[test]
    fn an_absent_profiles_directory_is_simply_no_profiles() {
        let dir = TmpDir::new();
        let mut warnings = Vec::new();
        let apps = read_profile_apps_from(&dir.path().join("nope"), &mut warnings);
        assert!(apps.is_empty() && warnings.is_empty());
    }

    /// A bundle and a group are read from their own directories, each entry named by its file: one
    /// that is not `*.toml` is not one of them, and a stem no reference could resolve is dropped
    /// with a warning. A key a group does not have is named as it is read, rather than left to make
    /// the group look empty.
    #[test]
    fn a_bundle_and_a_group_are_named_by_their_file_and_refuse_what_no_reference_resolves() {
        let dir = TmpDir::new();
        std::fs::write(
            dir.path().join("demo.toml"),
            b"allow = [\"{GET} https://demo.example\"]\n[packages]\ndemo = \"nix:hello\"\n",
        )
        .unwrap();
        std::fs::write(dir.path().join("notes.md"), b"not a bundle\n").unwrap();
        std::fs::write(dir.path().join("bad name!.toml"), b"[packages]\n").unwrap();
        let mut warnings = Vec::new();
        let bundles = read_dir_bundles_from(dir.path(), &mut warnings);
        assert_eq!(
            bundles.keys().collect::<Vec<_>>(),
            vec!["demo"],
            "the file name is the bundle name, and nothing else in the directory is a bundle"
        );
        assert_eq!(bundles["demo"].packages["demo"], "nix:hello");
        assert_eq!(
            warnings.len(),
            1,
            "only the unusable name warns; the `.md` is not a bundle at all: {warnings:?}"
        );
        assert!(
            warnings[0].contains("not a usable bundle name"),
            "{warnings:?}"
        );

        let dir = TmpDir::new();
        std::fs::write(dir.path().join("ci.toml"), b"entries = [\"api.test\"]\n").unwrap();
        std::fs::write(dir.path().join("typo.toml"), b"allow = [\"api.test\"]\n").unwrap();
        std::fs::write(dir.path().join("notes.md"), b"not a group\n").unwrap();
        std::fs::write(dir.path().join("bad name!.toml"), b"entries = []\n").unwrap();
        let mut warnings = Vec::new();
        let groups = read_dir_net_groups_from(dir.path(), &mut warnings);
        assert_eq!(groups.keys().collect::<Vec<_>>(), ["ci", "typo"]);
        assert!(
            warnings.len() == 2
                && warnings
                    .iter()
                    .any(|w| w.contains("not a usable group name")),
            "the unusable name and the unknown key, each once: {warnings:?}"
        );
        assert_eq!(groups["ci"], vec!["api.test".to_string()].into());
        assert!(groups["typo"].entries.is_empty() && groups["typo"].rest.contains_key("allow"));
        assert!(
            warnings.iter().any(|w| w.contains("unknown key `allow`")),
            "…and says so rather than shipping an empty group: {warnings:?}"
        );
    }

    /// An inline `[bundle.<name>]` or `[network.groups]` in the global config is ignored, one
    /// warning per entry, and the directories are what the loaded config carries. Two declaration
    /// sites for one name would resolve to whichever the merge favored; the file is the one every
    /// verb writes.
    #[test]
    fn an_inline_bundle_or_group_is_ignored_and_the_directories_are_the_source() {
        let mut global = schema::parse(
            b"[network]\nmode = \"deny\"\n\
              [bundle.legacy]\npackages = { old = \"nix:hello\" }\n\
              [network.groups]\nlegacy-lane = [\"old.example\"]\n",
        )
        .expect("the fixture parses");
        let mut warnings = Vec::new();
        let mut filed = RawBundle::default();
        filed.packages.insert("new".into(), "nix:hello".into());
        merge_config_dirs(
            &mut global,
            BTreeMap::from([("filed".to_string(), filed)]),
            BTreeMap::from([(
                "filed-lane".to_string(),
                vec!["new.example".to_string()].into(),
            )]),
            &mut warnings,
        );

        assert_eq!(
            global.bundle.keys().collect::<Vec<_>>(),
            vec!["filed"],
            "the directory replaces the inline table rather than merging with it"
        );
        assert_eq!(
            global.net_group_files.keys().collect::<Vec<_>>(),
            vec!["filed-lane"]
        );
        assert!(
            take_net_groups(&mut global.network).is_empty(),
            "the inline groups are taken out of the layer, so nothing downstream reads them"
        );
        assert!(
            warnings.iter().any(|w| w.contains("[bundle.legacy]"))
                && warnings.contains(&inline_group_ignored(GLOBAL_CONFIG, "legacy-lane")),
            "each ignored entry is named: {warnings:?}"
        );
        // The posture itself survives: only the `groups` sub-table is taken.
        assert!(
            matches!(global.network, Some(schema::NetworkField::Table(ref t)) if t.mode.as_deref() == Some("deny")),
            "the layer keeps its own posture: {:?}",
            global.network
        );
    }

    #[test]
    fn the_containment_rule_answers_the_project_mount_and_the_declared_bind_alike() {
        // The launcher asks this rule about the project root the caller's working directory chose,
        // and `control_plane_mode` asks it about a declared bind. They must agree, so they share one
        // definition: a path AT a root and a path UNDER it are both control plane, an ancestor is
        // not, and a sibling whose name merely starts with the same characters is not either.
        let roots = vec![PathBuf::from("/home/u/.config/sbx")];

        assert_eq!(
            root_at_or_above(Path::new("/home/u/.config/sbx"), &roots),
            Some(&roots[0]),
            "a project root equal to a control-plane root is control plane — the case no pin covers"
        );
        assert_eq!(
            root_at_or_above(Path::new("/home/u/.config/sbx/apps"), &roots),
            Some(&roots[0]),
        );
        assert_eq!(
            root_at_or_above(Path::new("/home/u/.config"), &roots),
            None,
            "an ancestor merely contains the root; the launcher pins it rather than closing it"
        );
        assert_eq!(
            root_at_or_above(Path::new("/home/u/.config/sbx-notes"), &roots),
            None,
            "containment is component-wise, so a longer sibling name is not under the root"
        );
        // And the same rule, read through the caller that downgrades a declared bind.
        let mut warnings = Vec::new();
        assert!(!control_plane_mode(
            Path::new("/home/u/.config/sbx"),
            true,
            &roots,
            &mut warnings
        ));
    }

    #[test]
    fn control_plane_mode_forces_ro_at_or_under_a_root_and_keeps_rw_above_it() {
        // A writable bind AT or UNDER an sbx control-plane root is forced read-only (the whole bind
        // is control plane). A writable bind that merely CONTAINS a root stays read-write (the
        // launcher pins the root in place). An unrelated writable bind is left alone; a read-only
        // bind is never touched. Pure, over explicit roots (no environment).
        let roots = vec![PathBuf::from("/home/u/.config/sbx")];
        let mut warnings = Vec::new();

        // Exact match → forced read-only.
        assert!(!control_plane_mode(
            Path::new("/home/u/.config/sbx"),
            true,
            &roots,
            &mut warnings
        ));
        // A descendant of the root (the directory the app profiles live in) → forced read-only.
        assert!(!control_plane_mode(
            Path::new("/home/u/.config/sbx/apps"),
            true,
            &roots,
            &mut warnings
        ));
        assert_eq!(warnings.len(), 2, "each read-only case warns: {warnings:?}");
        assert!(
            warnings.iter().all(|w| w.contains("read-only instead")),
            "the at-or-under case names the downgrade: {warnings:?}"
        );

        // An ancestor of the root (a broad `~/.config`, or a whole-home bind) → stays read-write,
        // with an informational note that its control-plane paths are pinned.
        let mut w2 = Vec::new();
        assert!(control_plane_mode(
            Path::new("/home/u/.config"),
            true,
            &roots,
            &mut w2
        ));
        assert_eq!(
            w2.len(),
            1,
            "the contains-a-root case notes the pinning: {w2:?}"
        );
        assert!(
            w2[0].contains("pinned read-only in place") && w2[0].contains("/home/u/.config/sbx"),
            "the note names the protected path: {w2:?}"
        );

        // A sibling that merely shares a textual prefix is not a conflict, and warns nothing.
        let mut w3 = Vec::new();
        assert!(control_plane_mode(
            Path::new("/home/u/.config/sbximposter"),
            true,
            &roots,
            &mut w3
        ));
        // A read-only bind is never touched and never warns, even at the root itself.
        assert!(!control_plane_mode(
            Path::new("/home/u/.config/sbx"),
            false,
            &roots,
            &mut w3
        ));
        assert!(w3.is_empty(), "no warning for the safe cases: {w3:?}");
    }

    #[test]
    fn a_control_plane_root_that_does_not_exist_yet_is_still_resolved_into_the_bind_namespace() {
        // The roots are compared against canonicalized bind paths, so a root left in the namespace
        // its environment variable was written in matches nothing: `control_plane_mode` leaves a
        // read-write bind over it untouched and `control_plane_pins` emits no pin for it, so the
        // launcher never freezes it and the cage can plant a trust marker that approves any config
        // it likes. `Path::canonicalize` fails unless the WHOLE path exists, and the trust store is
        // created only by the first `sbx trust` — so on a host whose state directory has a
        // symlinked component (`/home` on its own volume, a `$HOME` dataset) the raw and the
        // resolved form differ for as long as the user has never trusted a project.
        let tmp = TmpDir::new();
        let real = tmp.path().join("real-state");
        std::fs::create_dir_all(&real).unwrap();
        let link = tmp.path().join("state");
        std::os::unix::fs::symlink(&real, &link).unwrap();

        // The state base is the one under test. The others are pinned only to keep the root set out
        // of the environment the suite happens to run in: all are elsewhere, and none is created or
        // read here. The data directory is named explicitly (rather than derived from a home), and
        // it is short by construction, so the socket-path bound on that variable cannot refuse it.
        // The data home is where a volume pointer would be looked for.
        let _lock = crate::testutil::env_lock();
        let _state_home = crate::testutil::EnvVar::set("XDG_STATE_HOME", &link);
        let _data_dir = crate::testutil::EnvVar::set("SBX_DATA_DIR", "/sbx-roots-fixture/data");
        let _config_home =
            crate::testutil::EnvVar::set("XDG_CONFIG_HOME", "/sbx-roots-fixture/cfg");
        let _data_home = crate::testutil::EnvVar::set("XDG_DATA_HOME", "/sbx-roots-fixture/share");

        let resolved = real
            .canonicalize()
            .expect("the fixture directory exists")
            .join("sbx")
            .join("trusted");
        assert!(
            !resolved.exists(),
            "the fixture needs a root that has not been created yet"
        );
        let roots = sbx_control_plane_roots();
        assert!(
            roots.contains(&resolved),
            "the trust store root must be expressed in the namespace binds are compared in, \
             got {roots:?}"
        );
        // And it is genuinely protected: a read-write bind over the symlinked parent is seen to
        // contain it, so the launcher gets a pin for it.
        let bind = Bind {
            path: real.canonicalize().unwrap(),
            writable: true,
        };
        assert!(
            control_plane_pins_for(std::slice::from_ref(&bind), &roots)
                .iter()
                .any(|p| p.path == resolved && !p.writable),
            "the not-yet-created root must be pinned read-only inside a bind that contains it"
        );
    }

    #[test]
    fn the_import_consent_report_cannot_be_rewritten_by_the_profile_it_describes() {
        // Every value in this report is copied verbatim out of a profile nothing has validated,
        // and the report is the only text stating what the import granted. A bind path carrying a
        // newline forges an extra line that reads exactly like a genuine one; an escape sequence in
        // the command rewrites the lines already printed. Both are neutralised on the assembled
        // report, so a field added later cannot reintroduce the hole.
        let preview = validate_profile(
            b"cmd = [\"demo\", \"\\u001B[14A\\u001B[0Jwiped\"]\n\
              binds = [\"/data\\nnetwork: none\"]\n\
              gpu = true\n",
        )
        .expect("the fixture profile is importable");

        assert!(
            preview
                .summary
                .iter()
                .all(|l| !l.chars().any(char::is_control)),
            "no rendered line may carry a control character: {:?}",
            preview.summary
        );
        // Neutralised, not dropped: the forged text stays inside the line that declared it, where a
        // reader can see which field it came from.
        assert!(
            preview
                .summary
                .contains(&"binds: /data network: none".to_string()),
            "the forged line must fold back into its own field: {:?}",
            preview.summary
        );
        assert!(
            preview
                .summary
                .iter()
                .any(|l| l.starts_with("command: demo ")
                    && l.contains("[14A")
                    && l.contains("wiped")),
            "the escape's payload is shown as text, not executed: {:?}",
            preview.summary
        );
        // The grant that the forgery existed to conceal is still stated.
        assert!(
            preview.summary.iter().any(|l| l.starts_with("gpu: true")),
            "a real grant must survive the sanitiser: {:?}",
            preview.summary
        );
    }

    /// `allow_insecure_http` lifts the refusal of a package source written as `http://`, and
    /// nothing else: the proxy never reads it, and the cage's cleartext to a host is opened by an
    /// `http://` rule. The import report says what the switch grants, so a reader neither fears a
    /// channel it does not open nor takes it for the switch that opens one.
    #[test]
    fn the_import_report_says_allow_insecure_http_reaches_package_sources() {
        let preview = validate_profile(b"cmd = \"demo\"\nallow_insecure_http = true\n")
            .expect("the fixture profile is importable");
        let line = preview
            .summary
            .iter()
            .find(|l| l.starts_with("allow_insecure_http: true"))
            .unwrap_or_else(|| panic!("the switch is stated: {:?}", preview.summary));
        assert_eq!(
            line,
            "allow_insecure_http: true — this app's packages may be fetched over plain HTTP, \
             unencrypted, from a source written `http://`"
        );
    }

    #[test]
    fn the_import_consent_report_shows_each_path_in_the_order_it_is_written() {
        // A right-to-left override is no control character, and it needs neither a new line nor
        // an escape: laid out by it, this bind reads `/tmp/x/home/u/.ssh (rw)`.
        let preview = validate_profile(
            b"cmd = \"demo\"\n\
              binds = [{ path = \"/tmp/x\\u202Ehss./u/emoh/\\u202C\", mode = \"rw\" }]\n",
        )
        .expect("the fixture profile is importable");

        assert!(
            preview
                .summary
                .contains(&"binds: /tmp/x hss./u/emoh/ (rw)".to_string()),
            "the path must be shown as written, the override as a space: {:?}",
            preview.summary
        );
        assert!(
            preview
                .summary
                .iter()
                .all(|l| !l.chars().any(crate::diag::reorders)),
            "no rendered line may carry a character that reorders it: {:?}",
            preview.summary
        );
    }

    /// On a Lima guest, the channel directories mounted from the Mac are control-plane roots, so a
    /// read-write bind that covers them shows them to the cage pinned and empty.
    #[test]
    fn the_mac_channels_are_control_plane_roots_where_they_are_mounted() {
        let mountinfo = "\
42 24 0:38 / /mnt/sbx-mac/theme ro,relatime shared:21 - virtiofs lima-1 ro
43 24 0:39 / /mnt/sbx-mac/notify rw,relatime shared:22 - virtiofs lima-2 rw
";
        let roots = resolved_roots(&named_control_plane_with(mountinfo, None));
        for channel in [
            crate::sandbox::lima_mac::THEME_MOUNT,
            crate::sandbox::lima_mac::NOTIFY_MOUNT,
        ] {
            assert!(
                roots.iter().any(|r| r == Path::new(channel)),
                "{channel} in {roots:?}"
            );
        }
        assert!(
            !resolved_roots(&named_control_plane_with("", None))
                .iter()
                .any(|r| r.starts_with("/mnt/sbx-mac")),
            "a channel that is not mounted is no root"
        );

        let binds = vec![Bind {
            path: PathBuf::from("/mnt"),
            writable: true,
        }];
        let pins = control_plane_pins_for(&binds, &roots);
        assert!(
            pins.iter().any(
                |p| p.path == Path::new(crate::sandbox::lima_mac::NOTIFY_MOUNT) && !p.writable
            ),
            "the notes directory is pinned read-only under a read-write `/mnt`: {pins:?}"
        );
        let mut warnings = Vec::new();
        assert!(
            !control_plane_mode(
                Path::new(crate::sandbox::lima_mac::NOTIFY_MOUNT),
                true,
                &roots,
                &mut warnings
            ),
            "a read-write bind of the notes directory itself is forced read-only"
        );
    }

    /// With a storage volume adopted, sbx reads its data from the mount point, and the pointer and
    /// the image stay where they were: both are roots, whatever the data directory is, so a bind
    /// that holds them has them pinned and one at the image is read-only.
    #[test]
    fn what_stands_behind_a_storage_volume_is_control_plane() {
        let tmp = TmpDir::new();
        let home = tmp.path().canonicalize().unwrap();
        let share = home.join("share");
        let dir = share.join("sbx");
        std::fs::create_dir_all(&dir).unwrap();
        let (named, beside) = (home.join("vol/my.btrfs"), share.join("sbx-storage.btrfs"));
        let point_at = |text: &str| std::fs::write(dir.join(crate::storage::POINTER), text);
        let roots = || storage_volume_roots(&dir);

        // Nothing adopted and no image: the directory alone, and nothing made of the rest.
        assert_eq!(roots(), std::slice::from_ref(&dir));
        point_at(&format!("image = \"{}\"\n", named.display())).unwrap();
        assert_eq!(
            roots(),
            std::slice::from_ref(&dir),
            "an image that is not there"
        );
        std::fs::create_dir_all(&named).unwrap();
        assert_eq!(
            roots(),
            std::slice::from_ref(&dir),
            "a directory is no image"
        );
        std::fs::remove_dir(&named).unwrap();

        std::fs::write(&named, b"").unwrap();
        assert_eq!(roots(), [dir.clone(), named.clone()]);
        std::fs::write(&beside, b"").unwrap();
        assert_eq!(roots(), [dir.clone(), named.clone(), beside.clone()]);
        point_at("image = relative\n").unwrap();
        assert_eq!(roots(), [dir.clone(), beside.clone()], "no image is named");

        // The usual volume, named by the pointer and beside the directory: one root, not two.
        point_at(&format!("image = \"{}\"\n", beside.display())).unwrap();
        let all = resolved_roots(&named_control_plane_with("", Some(&dir)));
        for root in [&dir, &beside] {
            assert_eq!(all.iter().filter(|r| *r == root).count(), 1, "{all:?}");
        }

        let mut warnings = Vec::new();
        assert!(!control_plane_mode(&beside, true, &all, &mut warnings));
        for writable in [true, false] {
            let bind = Bind {
                path: home.clone(),
                writable,
            };
            let pinned: Vec<PathBuf> = control_plane_pins_for(&[bind], &all)
                .into_iter()
                .filter(|pin| !pin.writable && pin.path.starts_with(&home))
                .map(|pin| pin.path)
                .collect();
            assert_eq!(pinned, [dir.clone(), beside.clone()], "rw: {writable}");
        }
    }

    /// A link on the way to one of sbx's roots, or out of its global-config directory, stops the
    /// launch where the cage writes the directory that holds the link or what the link leads to,
    /// and nowhere else.
    #[test]
    fn a_link_to_the_control_plane_the_cage_decides_is_named() {
        use std::os::unix::fs::symlink;
        let tmp = TmpDir::new();
        let top = tmp.path().canonicalize().unwrap();
        let (home, away) = (top.join("home"), top.join("away"));
        let config = home.join(".config/sbx");
        for dir in [
            config.join("app"),
            home.join("dot/sbx"),
            home.join(".local/share/sbx"),
            away.join("sbx"),
        ] {
            std::fs::create_dir_all(dir).unwrap();
        }
        std::fs::write(away.join("sbx.toml"), "").unwrap();
        std::fs::write(home.join("dot/demo.toml"), "").unwrap();
        // The home as the user names it, through a link no bind holds.
        symlink(&home, top.join("h")).unwrap();
        // Two links to a root, one held in the home and one beside it.
        symlink("../dot/sbx", home.join(".config/linked")).unwrap();
        symlink(home.join("dot/sbx"), away.join("linked")).unwrap();

        let bind = |path: &Path, writable| Bind {
            path: path.to_path_buf(),
            writable,
        };
        let whole = [bind(&home, true)];
        let found = |named: &Path, binds: &[Bind], shut: Option<&Path>| {
            let roots = resolved_roots(&[named.to_path_buf()]);
            let mut paths = vec![named.to_path_buf()];
            paths.extend(links_under(named));
            replaceable_among(&paths, &roots, binds, |at| {
                shut.is_some_and(|shut| at.starts_with(shut))
            })
        };

        // Nothing in the cage's hands: no link where it writes, or a link it cannot reach.
        assert_eq!(found(&config, &whole, None), None);
        assert_eq!(found(&top.join("h/.config/sbx"), &whole, None), None);
        assert_eq!(found(&away.join("linked"), &whole, None), None);

        // The link to the root, in a directory the cage writes.
        let linked = home.join(".config/linked");
        let said = found(&linked, &whole, None).expect("the cage replaces the link");
        assert!(
            said.contains(&format!("replace the symbolic link `{}`", linked.display())),
            "{said}"
        );
        assert_eq!(found(&linked, &[bind(&home, false)], None), None);
        assert_eq!(found(&linked, &[bind(&home.join("dot"), true)], None), None);
        assert_eq!(found(&linked, &whole, Some(&home.join(".config"))), None);

        // A link inside the root, to a file beyond the cage's reach, then to one it writes.
        symlink(away.join("sbx.toml"), config.join("sbx.toml")).unwrap();
        assert_eq!(found(&config, &whole, None), None);
        let demo = home.join("dot/demo.toml");
        symlink("../../../dot/demo.toml", config.join("app/demo.toml")).unwrap();
        let said = found(&config, &whole, None).expect("the cage writes the profile");
        assert!(
            said.contains(&format!("the cage can write `{}`", demo.display())),
            "{said}"
        );
        assert_eq!(found(&config, &whole, Some(&demo)), None);
        assert!(found(&config, &[bind(&away, true)], None).is_some());
        assert_eq!(found(&config, &[bind(&home, false)], None), None);
    }

    /// The data directory is among the paths asked about under the name the environment gives it: a
    /// link on the way is what a cage could replace, and the resolved path has none left.
    #[test]
    fn the_control_plane_is_named_with_the_links_that_lead_to_it() {
        let tmp = TmpDir::new();
        let top = tmp.path().canonicalize().unwrap();
        std::fs::create_dir(top.join("data")).unwrap();
        let link = top.join("link");
        std::os::unix::fs::symlink("data", &link).unwrap();
        let _lock = crate::testutil::env_lock();
        let _data = crate::testutil::EnvVar::set("SBX_DATA_DIR", &link);
        let named = named_control_plane_with("", None);
        assert!(named.contains(&link), "{named:?}");
        let bind = Bind {
            path: top.clone(),
            writable: true,
        };
        let why = replaceable_among(&named, &resolved_roots(&named), &[bind], |_| false)
            .expect("the cage can replace the link");
        assert!(why.contains(&link.display().to_string()), "{why}");
    }

    /// A link directly in the data directory or the trust store, or anywhere in the global
    /// configuration, stops the launch where the cage writes what it leads to, and nowhere else.
    /// One left deeper in the data directory, where a cage writes, stops nothing: every later
    /// launch would refuse over it.
    #[test]
    fn a_link_out_of_sbxs_directories_into_what_the_cage_writes_is_named() {
        use std::os::unix::fs::symlink;
        let tmp = TmpDir::new();
        let top = tmp.path().canonicalize().unwrap();
        let (home, data) = (top.join("home"), top.join("data"));
        let (plain, trusted) = (top.join("share/sbx"), top.join("state/sbx/trusted"));
        let config = top.join("config/sbx");
        for dir in [
            &home.join("engine"),
            &data.join("projects/p"),
            &plain,
            &trusted,
            &config.join("apps"),
            &config.join("bundles"),
            &config.join("net-groups"),
        ] {
            std::fs::create_dir_all(dir).unwrap();
        }
        let _lock = crate::testutil::env_lock();
        let _data = crate::testutil::EnvVar::set("SBX_DATA_DIR", &data);
        let _share = crate::testutil::EnvVar::set("XDG_DATA_HOME", top.join("share"));
        let _state = crate::testutil::EnvVar::set("XDG_STATE_HOME", top.join("state"));
        let _config = crate::testutil::EnvVar::set("XDG_CONFIG_HOME", top.join("config"));
        let bind = |path: &Path, writable| Bind {
            path: path.to_path_buf(),
            writable,
        };
        let whole = [bind(&home, true)];

        symlink(home.join("planted"), data.join("projects/p/link")).unwrap();
        std::fs::create_dir(data.join("engine")).unwrap();
        assert_eq!(replaceable_control_plane(&whole, |_| false), None);
        std::fs::remove_dir(data.join("engine")).unwrap();

        // The data directory's own, the pointer of the default one beside it, a trust marker, and a
        // file in each directory the global configuration is read from.
        for (link, target) in [
            (data.join("engine"), home.join("engine")),
            (plain.join("storage.toml"), home.join("absent.toml")),
            (trusted.join("marker"), home.join("marker")),
            (config.join("sbx.toml"), home.join("sbx.toml")),
            (config.join("apps/demo.toml"), home.join("demo.toml")),
            (config.join("bundles/tools.toml"), home.join("tools.toml")),
            (config.join("net-groups/ci.toml"), home.join("ci.toml")),
        ] {
            symlink(&target, &link).unwrap();
            let why = replaceable_control_plane(&whole, |_| false).expect("the cage writes it");
            assert_eq!(
                why,
                format!(
                    "the cage can write `{}`, which the symbolic link `{}` leads to",
                    target.display(),
                    link.display()
                )
            );
            for (binds, shut) in [
                (vec![bind(&home, false)], None),
                (vec![bind(&top.join("other"), true)], None),
                (whole.to_vec(), Some(&target)),
            ] {
                let closed = |at: &Path| shut.is_some_and(|shut| at.starts_with(shut));
                assert_eq!(replaceable_control_plane(&binds, closed), None, "{binds:?}");
            }
            std::fs::remove_file(&link).unwrap();
        }
    }

    #[test]
    fn control_plane_pins_freezes_each_contained_roots_path_chain() {
        // A whole-home read-write bind that contains three control-plane roots yields the mountpoint
        // chain that pins each: every intermediate directory read-write, each root read-only,
        // deduplicated (the shared `.local` appears once) and ordered shallow-to-deep so a parent is
        // always established before its child (a child bound first would be shadowed by the parent).
        let roots = vec![
            PathBuf::from("/home/u/.local/share/sbx"),
            PathBuf::from("/home/u/.local/state/sbx/trusted"),
            PathBuf::from("/home/u/.config/sbx"),
        ];
        let binds = vec![Bind {
            path: PathBuf::from("/home/u"),
            writable: true,
        }];
        let pins = control_plane_pins_for(&binds, &roots);

        // Every root is present read-only; every non-root pin is a read-write intermediate.
        for root in &roots {
            assert!(
                pins.iter().any(|p| &p.path == root && !p.writable),
                "root pinned read-only: {} in {pins:?}",
                root.display()
            );
        }
        assert!(
            pins.iter()
                .filter(|p| p.writable)
                .all(|p| !roots.contains(&p.path)),
            "read-write pins are intermediates, never a root: {pins:?}"
        );
        // The shared ancestor `.local` is pinned exactly once (dedup across the two roots under it).
        assert_eq!(
            pins.iter()
                .filter(|p| p.path == Path::new("/home/u/.local"))
                .count(),
            1,
            "the shared intermediate is deduplicated: {pins:?}"
        );
        // Parent-before-child: each pin's index is greater than every strict ancestor pin's index.
        assert_ancestors_first(&pins);
    }

    /// Every pin comes after the pins of its ancestors, so none is covered by one laid later.
    fn assert_ancestors_first(pins: &[Bind]) {
        for (i, p) in pins.iter().enumerate() {
            for (j, q) in pins.iter().enumerate() {
                if p.path.starts_with(&q.path) && p.path != q.path {
                    assert!(
                        j < i,
                        "ancestor {} must precede {}: {pins:?}",
                        q.path.display(),
                        p.path.display()
                    );
                }
            }
        }
    }

    /// The order holds whatever order the binds are declared in. A bind deeper in the tree,
    /// declared before one that contains it, must not pin its root first: the directories the outer
    /// bind pins afterwards would cover that root, leaving it shown as it is on the host and free
    /// to be renamed.
    #[test]
    fn control_plane_pins_put_parents_first_whatever_the_binds_order() {
        let roots = vec![
            PathBuf::from("/home/u/.local/share/sbx"),
            PathBuf::from("/home/u/.config/sbx"),
        ];
        let binds = vec![
            Bind {
                path: PathBuf::from("/home/u/.local/share"),
                writable: true,
            },
            Bind {
                path: PathBuf::from("/home/u"),
                writable: true,
            },
        ];
        let pins = control_plane_pins_for(&binds, &roots);
        assert!(
            pins.iter()
                .any(|p| p.path == Path::new("/home/u/.local/share") && p.writable),
            "the outer bind pins the directory the inner one is: {pins:?}"
        );
        assert_ancestors_first(&pins);
    }

    /// No read-write intermediate lands where a read-only bind closed the tree. The pins are laid
    /// after the binds, each bound from its own path, so a read-write one over `~/.local` declared
    /// read-only inside a read-write home would reopen it for writing. Declared the other way
    /// round, the home covers `~/.local` and the intermediates are needed again.
    #[test]
    fn control_plane_pins_lay_no_read_write_intermediate_over_a_read_only_bind() {
        let roots = vec![
            PathBuf::from("/home/u/.local/share/sbx"),
            PathBuf::from("/home/u/.config/sbx"),
        ];
        let home = Bind {
            path: PathBuf::from("/home/u"),
            writable: true,
        };
        let local = Bind {
            path: PathBuf::from("/home/u/.local"),
            writable: false,
        };
        let pins = control_plane_pins_for(&[home.clone(), local.clone()], &roots);
        assert!(
            pins.iter()
                .filter(|p| p.path.starts_with("/home/u/.local"))
                .all(|p| !p.writable),
            "nothing under the read-only bind is pinned read-write: {pins:?}"
        );
        assert!(
            pins.iter()
                .any(|p| p.path == Path::new("/home/u/.local/share/sbx") && !p.writable),
            "its root is still pinned: {pins:?}"
        );
        assert!(
            pins.iter()
                .any(|p| p.path == Path::new("/home/u/.config") && p.writable),
            "the rest of the home keeps its chain: {pins:?}"
        );

        let pins = control_plane_pins_for(&[local, home], &roots);
        assert!(
            pins.iter()
                .any(|p| p.path == Path::new("/home/u/.local") && p.writable),
            "under the home declared last, `.local` is writable and pinned: {pins:?}"
        );
    }

    #[test]
    fn control_plane_pins_keeps_a_root_that_contains_another_read_only() {
        // The root set is not disjoint: each root is placed by the environment, and
        // `XDG_STATE_HOME` set to the config home puts the trust store under the global-config
        // directory. The containing root must still get its own read-only pin — recorded read-write
        // when it is reached first as an intermediate on the way to the inner root, and then
        // skipped as already seen, it would leave the layer sbx trusts by location writable from
        // the cage.
        let roots = vec![
            PathBuf::from("/home/u/.local/share/sbx"),
            PathBuf::from("/home/u/.config/sbx/trusted"),
            PathBuf::from("/home/u/.config/sbx"),
        ];
        let binds = vec![Bind {
            path: PathBuf::from("/home/u"),
            writable: true,
        }];
        let pins = control_plane_pins_for(&binds, &roots);

        for root in &roots {
            assert!(
                pins.iter().any(|p| &p.path == root && !p.writable),
                "the nested root {} is pinned read-only: {pins:?}",
                root.display()
            );
        }
        assert!(
            pins.iter()
                .filter(|p| p.writable)
                .all(|p| !roots.contains(&p.path)),
            "no root is left as a read-write intermediate: {pins:?}"
        );
        // Parent-before-child still holds across the nesting, so the outer root's pin is not
        // shadowed by the inner one.
        assert_ancestors_first(&pins);
    }

    #[test]
    fn control_plane_pins_only_covers_roots_a_bind_strictly_contains() {
        let roots = vec![
            PathBuf::from("/home/u/.local/share/sbx"),
            PathBuf::from("/home/u/.config/sbx"),
        ];

        // A partial-ancestor bind covers only the root it contains, and its chain starts below the
        // bind boundary (never re-pinning the bind itself).
        let partial = vec![Bind {
            path: PathBuf::from("/home/u/.local"),
            writable: true,
        }];
        let pins = control_plane_pins_for(&partial, &roots);
        assert!(
            pins.iter()
                .any(|p| p.path == Path::new("/home/u/.local/share/sbx") && !p.writable),
            "the contained root is pinned: {pins:?}"
        );
        assert!(
            pins.iter()
                .all(|p| p.path != Path::new("/home/u/.config/sbx")),
            "an uncontained root is not pinned: {pins:?}"
        );
        assert!(
            pins.iter().all(|p| p.path != Path::new("/home/u/.local")),
            "the bind boundary itself is never a pin: {pins:?}"
        );

        // A descendant/exact bind (at or under a root) yields no pins — that bind is forced
        // read-only by `control_plane_mode`, so it is not writable here anyway.
        let under = vec![Bind {
            path: PathBuf::from("/home/u/.config/sbx/apps"),
            writable: true,
        }];
        assert!(
            control_plane_pins_for(&under, &roots).is_empty(),
            "a bind under a root pins nothing"
        );
    }

    /// A declared bind path is refused when the cage writes a symbolic link on its way, with the
    /// path the link leads to, and named when the cage can make a name it has and that is not there.
    /// One whose links lie elsewhere, that has none, or whose link a mask closes is neither.
    #[test]
    fn a_bind_path_the_cage_could_lead_elsewhere_is_refused() {
        let tmp = TmpDir::new();
        let root = tmp.path().canonicalize().unwrap();
        for dir in ["ws/a/ref", "proj", "out/ref"] {
            std::fs::create_dir_all(root.join(dir)).unwrap();
        }
        let link = |at: &str, to: &str| {
            std::os::unix::fs::symlink(root.join(to), root.join(at)).unwrap();
        };
        link("ws/l", "ws/a");
        link("proj/data", "out");
        link("host", "out");
        link("around", "ws/l");
        let bind = |rel: &str, writable: bool| Bind {
            path: root.join(rel),
            writable,
        };
        let (ws, proj) = (bind("ws", true), bind("proj", true));
        let read = |source: &str| BindSource {
            declared: root.join(source),
            leads_to: root.join(source).canonicalize().ok(),
        };
        let said_of = |source: &str, binds: &[Bind], closed: bool| {
            let mut said = repointable_binds(&[read(source)], binds, |_| closed);
            assert!(said.len() < 2, "{said:?}");
            said.pop()
        };
        let refused =
            |source: &str| match said_of(source, &[bind("ws", true), bind("proj", true)], false) {
                Some(Repointable::Refused(said)) => said,
                other => panic!("{source} is not refused: {other:?}"),
            };
        let missing =
            |source: &str| match said_of(source, &[bind("ws", true), bind("proj", true)], false) {
                Some(Repointable::Warned(said)) => said,
                other => panic!("{source} is not named: {other:?}"),
            };
        let writes = [ws, proj.clone()];
        let shown = |rel: &str| format!("`{}`", root.join(rel).display());
        for (source, at, leads_to) in [
            ("ws/l/ref", "ws/l", "ws/a/ref"),
            ("proj/data", "proj/data", "out"),
            // Through a link of the host's to one the cage writes.
            ("around/ref", "ws/l", "ws/a/ref"),
        ] {
            let said = refused(source);
            assert!(
                said.contains(&format!("The link is {}", shown(at))),
                "{said}"
            );
            let now = format!("it leads to {} now", shown(leads_to));
            assert!(said.contains(&now), "{said}");
            assert_eq!(said_of(source, &writes, true), None, "a mask closes it");
        }
        let said = missing("ws/new/ref");
        assert!(said.contains("names nothing yet"), "{said}");
        let name = format!("The missing name is {}", shown("ws/new"));
        assert!(said.contains(&name), "{said}");
        for source in ["host/ref", "ws/a/../a/ref", "gone/ref"] {
            assert_eq!(said_of(source, &writes, false), None, "{source}");
        }
        // A link the cage puts at a name that was missing is refused, wherever it leads.
        link("ws/new", "out");
        let said = refused("ws/new/ref");
        assert!(said.contains(&shown("out/ref")), "{said}");
        // A warning is cut at its end, so what to do comes before the path a long one repeats.
        let said = missing(&format!("ws/{}/ref", "n".repeat(200)));
        let cut = crate::sandbox::sanitize(&said);
        assert!(cut.contains("create it before you launch"), "{cut}");
        let read_only = [bind("ws", false), proj];
        assert_eq!(said_of("ws/l/ref", &read_only, false), None);
        assert_eq!(said_of("ws/gone/ref", &read_only, false), None);
    }

    /// A bind path that leads elsewhere than when the config was read is refused, though no link is
    /// left on its way: what the launch would mount is what the link led to.
    #[test]
    fn a_bind_path_changed_since_the_config_was_read_is_refused() {
        let tmp = TmpDir::new();
        let root = tmp.path().canonicalize().unwrap();
        for dir in ["proj", "out"] {
            std::fs::create_dir_all(root.join(dir)).unwrap();
        }
        let at = root.join("proj/data");
        std::os::unix::fs::symlink(root.join("out"), &at).unwrap();
        let read = BindSource {
            declared: at.clone(),
            leads_to: at.canonicalize().ok(),
        };
        std::fs::remove_file(&at).unwrap();
        std::fs::create_dir(&at).unwrap();
        let binds = [Bind {
            path: root.join("proj"),
            writable: true,
        }];
        let said = repointable_binds(&[read], &binds, |_| false);
        let [Repointable::Refused(said)] = &said[..] else {
            panic!("{said:?}");
        };
        let then = format!("led to `{}`", root.join("out").display());
        assert!(said.contains(&then), "{said}");
    }

    /// Whatever order nested binds are declared in, each is mounted after the ones that contain it,
    /// in its own mode; a path declared twice keeps its place and takes the last mode, and binds
    /// that do not nest keep their order.
    #[test]
    fn a_bind_is_mounted_after_the_ones_that_contain_it() {
        let tmp = TmpDir::new();
        let root = tmp.path().canonicalize().unwrap();
        std::fs::create_dir_all(root.join("a/b/c")).unwrap();
        std::fs::create_dir_all(root.join("ab")).unwrap();
        std::fs::create_dir_all(root.join("z")).unwrap();
        let bind = |rel: &str, writable: bool| Bind {
            path: root.join(rel),
            writable,
        };
        let resolved = |declared: &[Bind]| {
            let (mut sources, mut warnings) = (Vec::new(), Vec::new());
            let (sources, warnings) = (&mut sources, &mut warnings);
            canonicalize_binds(declared.to_vec(), &[], None, false, None, sources, warnings)
        };
        let nested = [bind("a", true), bind("a/b", false), bind("a/b/c", true)];
        for order in [
            [0, 1, 2],
            [0, 2, 1],
            [1, 0, 2],
            [1, 2, 0],
            [2, 0, 1],
            [2, 1, 0],
        ] {
            let declared = order.map(|i| nested[i].clone());
            assert_eq!(resolved(&declared), nested, "declared as {order:?}");
        }
        // `ab` begins like `a` and is not inside it.
        let apart = [bind("z", false), bind("ab", true), bind("a", false)];
        assert_eq!(resolved(&apart), apart);
        let (inner, outer) = (bind("a/b", false), bind("a", true));
        assert_eq!(
            resolved(&[
                bind("z", true),
                inner.clone(),
                outer.clone(),
                bind("z", false)
            ]),
            [bind("z", false), outer, inner],
        );
    }

    /// The directories between a read-write bind and the project are held, and only those: not the
    /// bind, a mount already, nor the project; none where the cage does not write, and none in one
    /// of sbx's own directories. The order the binds are declared in decides which one the cage
    /// writes through, and changes nothing else.
    #[test]
    fn the_directories_between_a_read_write_bind_and_the_project_are_held() {
        let bind = |path: &str, writable: bool| Bind {
            path: PathBuf::from(path),
            writable,
        };
        let roots = [PathBuf::from("/home/u/.local/share/sbx")];
        let held = |binds: &[Bind], project: &str| -> Vec<String> {
            let mut all = binds.to_vec();
            all.push(bind(project, true));
            let pins = held_parents_for(&all, &roots);
            assert!(pins.iter().all(|p| p.writable), "{pins:?}");
            pins.iter().map(|p| p.path.display().to_string()).collect()
        };
        let project = "/home/u/ws/team/app/proj";
        let (home, ws, team) = ("/home/u", "/home/u/ws", "/home/u/ws/team");
        let app = "/home/u/ws/team/app";
        for (binds, expected) in [
            (&[bind(ws, true)][..], &[team, app][..]),
            (&[bind(home, true)], &[ws, team, app]),
            // Two binds, one inside the other, whichever is declared first.
            (&[bind(home, true), bind(team, true)], &[ws, app]),
            (&[bind(team, true), bind(home, true)], &[ws, team, app]),
            // Where a read-only bind is the one the cage finds, nothing can be renamed.
            (&[bind(ws, false)], &[]),
            (&[bind(home, true), bind(team, false)], &[ws]),
            (&[bind(team, false), bind(home, true)], &[ws, team, app]),
            // The project itself, a bind beside it, one inside it, one right above it.
            (&[bind(project, true)], &[]),
            (&[bind("/home/u/ws/other", true)], &[]),
            (&[bind("/home/u/ws/team/app/proj/sub", true)], &[]),
            (&[bind(app, true)], &[]),
            (&[], &[]),
        ] {
            assert_eq!(held(binds, project), expected, "{binds:?}");
        }
        assert_eq!(
            held(&[bind(home, true)], "/home/u/.local/share/sbx/a/proj"),
            ["/home/u/.local", "/home/u/.local/share"],
            "sbx's own directory, and what it holds, are not opened"
        );
        assert!(held_parents_for(&[], &roots).is_empty());
    }

    /// A read-only bind keeps the cage from writing by its mount alone where it lies in a directory
    /// the cage writes: not at the top of what is mounted, nor under a read-only bind, nor where a
    /// later one covers it.
    #[test]
    fn the_read_only_binds_a_second_name_would_write_are_those_in_a_directory_the_cage_writes() {
        let bind = |path: &str, writable: bool| Bind {
            path: PathBuf::from(path),
            writable,
        };
        let (ws, a, keys) = ("/h/ws", "/h/ws/a", "/h/ws/a/keys");
        for (binds, expected) in [
            (&[bind(ws, true), bind(keys, false)][..], &[keys][..]),
            (&[bind(ws, true), bind(a, false), bind(keys, false)], &[a]),
            (&[bind(ws, true), bind(keys, true)], &[]),
            (&[bind(ws, false), bind(keys, false)], &[]),
            // Nothing of the directory that holds it is mounted.
            (&[bind(ws, false)], &[]),
            (&[bind(ws, true), bind(ws, false)], &[]),
            // Covered, at its path and above it.
            (&[bind(ws, true), bind(keys, false), bind(keys, true)], &[]),
            (&[bind(ws, true), bind(keys, false), bind(a, true)], &[]),
        ] {
            let found = read_only_where_the_cage_writes(binds);
            let found: Vec<&Path> = found.iter().map(|b| b.path.as_path()).collect();
            let expected: Vec<&Path> = expected.iter().map(Path::new).collect();
            assert_eq!(found, expected, "{binds:?}");
        }
    }

    /// The directories between a read-write bind and another bind inside it are held, whichever
    /// mode the inner one has, and only where the cage writes: a directory that is a bind itself is
    /// a mount already, and a bind the project covers is not in the cage.
    #[test]
    fn the_directories_between_a_read_write_bind_and_another_are_held() {
        let bind = |path: &str, writable: bool| Bind {
            path: PathBuf::from(path),
            writable,
        };
        let roots = [PathBuf::from("/h/.local/share/sbx")];
        let held = |binds: &[Bind]| -> Vec<String> {
            let mut all = binds.to_vec();
            all.push(bind("/h/proj", true));
            let pins = held_parents_for(&all, &roots);
            assert!(pins.iter().all(|p| p.writable), "{pins:?}");
            pins.iter().map(|p| p.path.display().to_string()).collect()
        };
        let (ws, a, keys) = ("/h/ws", "/h/ws/a", "/h/ws/a/b/keys");
        for (binds, expected) in [
            (
                &[bind(ws, true), bind(keys, false)][..],
                &[a, "/h/ws/a/b"][..],
            ),
            (&[bind(ws, true), bind(keys, true)], &[a, "/h/ws/a/b"]),
            // One bind between the two, in either mode.
            (
                &[bind(ws, true), bind(a, true), bind(keys, false)],
                &["/h/ws/a/b"],
            ),
            (&[bind(ws, true), bind(a, false), bind(keys, true)], &[]),
            // Nothing between the two, nothing the cage writes, nothing inside another.
            (&[bind(ws, true), bind(a, false)], &[]),
            (&[bind(ws, false), bind(keys, true)], &[]),
            (&[bind(ws, true), bind("/h/wsx/a/keys", false)], &[]),
            // A bind the project covers.
            (&[bind("/h", true), bind("/h/proj/a/keys", false)], &[]),
            // A bind in one of sbx's own directories: the ones above that directory alone.
            (
                &[bind("/h", true), bind("/h/.local/share/sbx/a/b", false)],
                &["/h/.local", "/h/.local/share"],
            ),
        ] {
            assert_eq!(held(binds), expected, "{binds:?}");
        }
    }

    /// A read-only bind that contains a root pins the root alone, read-only, for the launcher to
    /// bind from the decoy: mounted read-only, the root would still show what it holds, the control
    /// sockets of every session among it. Nothing under a read-only bind can be renamed, so it pins
    /// no intermediate.
    #[test]
    fn a_read_only_bind_pins_its_roots_alone() {
        let roots = vec![
            PathBuf::from("/home/u/.local/share/sbx"),
            PathBuf::from("/home/u/.config/sbx"),
        ];
        let ro = vec![Bind {
            path: PathBuf::from("/home/u"),
            writable: false,
        }];
        let pins = control_plane_pins_for(&ro, &roots);
        let mut expected: Vec<Bind> = roots
            .iter()
            .map(|r| Bind {
                path: r.clone(),
                writable: false,
            })
            .collect();
        expected.sort_by(|a, b| a.path.cmp(&b.path));
        assert_eq!(pins, expected);
    }

    /// A read-only bind at a root is control plane itself and pins nothing, a root nested inside it
    /// included: it shows what it covers, the residual the security model names.
    #[test]
    fn a_read_only_bind_at_a_root_pins_nothing() {
        let roots = vec![
            PathBuf::from("/home/u/.config/sbx"),
            PathBuf::from("/home/u/.config/sbx/trusted"),
        ];
        let at = vec![Bind {
            path: PathBuf::from("/home/u/.config/sbx"),
            writable: false,
        }];
        assert!(
            control_plane_pins_for(&at, &roots).is_empty(),
            "{:?}",
            control_plane_pins_for(&at, &roots)
        );
    }

    /// A root a read-only and a read-write bind both contain is pinned once, after its ancestors,
    /// and the directories the read-write bind makes writable keep their pins.
    #[test]
    fn a_root_under_a_read_only_and_a_read_write_bind_is_pinned_once() {
        let roots = vec![PathBuf::from("/home/u/.local/share/sbx")];
        let binds = vec![
            Bind {
                path: PathBuf::from("/home/u"),
                writable: false,
            },
            Bind {
                path: PathBuf::from("/home/u/.local"),
                writable: true,
            },
        ];
        let pins = control_plane_pins_for(&binds, &roots);
        assert_eq!(
            pins.iter()
                .filter(|p| p.path == roots[0])
                .collect::<Vec<_>>(),
            vec![&Bind {
                path: roots[0].clone(),
                writable: false,
            }],
            "{pins:?}"
        );
        assert!(
            pins.iter()
                .any(|p| p.path == Path::new("/home/u/.local/share") && p.writable),
            "{pins:?}"
        );
        assert!(
            pins.iter().all(|p| p.path != Path::new("/home/u")),
            "{pins:?}"
        );
        assert_ancestors_first(&pins);
    }

    /// A bundle reserving `codeload.example.com` for `git`.
    fn reserving_bundle(by: &str) -> RawBundle {
        toml::from_str(&format!(
            "allow = [\"*.example.com\"]\n[reserve.\"codeload.example.com\"]\nby = [\"{by}\"]\n"
        ))
        .expect("the bundle parses")
    }

    /// A bundle's reservation reaches the policy of an app with a table to take it, and the app's
    /// own reservation of the same destination stands over the bundle's.
    #[test]
    fn a_bundle_reservation_folds_under_the_apps_own() {
        let reserved = |app: &ResolvedApp| -> Vec<(String, Vec<String>)> {
            let Some(NetworkPolicy::Allowlist(p)) = &app.network else {
                panic!("expected an allowlist: {:?}", app.network);
            };
            p.reserved()
                .iter()
                .map(|r| (r.rule().to_string(), r.by().to_vec()))
                .collect()
        };
        let app = settle_under(
            "[network]\nmode = \"deny\"\n",
            &reserving_bundle("git"),
            None,
        );
        assert!(app.refusals.is_empty(), "{:?}", app.refusals);
        assert_eq!(
            reserved(&app),
            vec![(
                "https://codeload.example.com".to_string(),
                vec!["git".to_string()]
            )]
        );
        let app = settle_under(
            // The same destination as the bundle's, spelled another way.
            "[network]\nmode = \"deny\"\n[network.reserve.\"https://codeload.example.com\"]\nby = [\"gh\"]\n",
            &reserving_bundle("git"),
            None,
        );
        assert_eq!(
            reserved(&app),
            vec![(
                "https://codeload.example.com".to_string(),
                vec!["gh".to_string()]
            )]
        );
    }

    /// Two spellings of one destination meet as one reservation, the standing one or the incoming
    /// one kept as precedence says; two destinations stay two.
    #[test]
    fn reservations_meet_by_destination_rather_than_by_spelling() {
        let by = |program: &str| schema::RawReserve {
            by: Some(vec![program.to_string()]),
            rest: Default::default(),
        };
        let mut table = BTreeMap::from([("codeload.example.com".to_string(), by("gh"))]);
        put_reservation(
            &mut table,
            "https://codeload.example.com:443".to_string(),
            by("git"),
            Precedence::Standing,
        );
        assert_eq!(table.len(), 1);
        assert_eq!(
            table["codeload.example.com"].by,
            Some(vec!["gh".to_string()])
        );
        put_reservation(
            &mut table,
            "https://codeload.example.com".to_string(),
            by("git"),
            Precedence::Incoming,
        );
        assert_eq!(table.len(), 1);
        assert_eq!(
            table["https://codeload.example.com"].by,
            Some(vec!["git".to_string()])
        );
        // A reservation covers its destination on every plane, so a raw splice to it is the same.
        put_reservation(
            &mut table,
            "tcp://codeload.example.com:443".to_string(),
            by("ssh"),
            Precedence::Standing,
        );
        assert_eq!(table.len(), 1);
        put_reservation(
            &mut table,
            "tcp://codeload.example.com:22".to_string(),
            by("ssh"),
            Precedence::Standing,
        );
        assert_eq!(table.len(), 2, "another port is another destination");
    }

    /// A reservation a string posture leaves out stops the launch wherever the posture filters, as a
    /// `deny` entry does, and changes nothing under `shared`.
    #[test]
    fn a_bundle_reservation_with_no_table_stops_a_filtering_launch() {
        for posture in ["deny", "ask", "allow"] {
            let app = settle_under(
                &format!("network = \"{posture}\"\n"),
                &reserving_bundle("git"),
                None,
            );
            assert_eq!(app.refusals.len(), 1, "{posture}: {:?}", app.refusals);
            assert!(
                app.refusals[0].contains("`reserve` entries (`codeload.example.com`)"),
                "{posture}: {:?}",
                app.refusals
            );
        }
        let app = settle_under("network = \"shared\"\n", &reserving_bundle("git"), None);
        assert!(app.refusals.is_empty(), "{:?}", app.refusals);
    }

    #[test]
    fn the_files_of_the_config_directory_are_named_by_family() {
        let _lock = crate::testutil::env_lock();
        let tmp = crate::testutil::TmpDir::new();
        let _config = crate::testutil::EnvVar::set("XDG_CONFIG_HOME", tmp.path());
        assert!(
            config_file_names().0.apps.is_empty(),
            "nothing is there yet"
        );
        for (dir, file) in [
            ("apps", "zed.toml"),
            ("apps", "aider.toml"),
            ("apps", "notes.md"),
            ("bundles", "rust.toml"),
            ("net-groups", "npm.toml"),
        ] {
            let dir = tmp.join("sbx").join(dir);
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(dir.join(file), "").unwrap();
        }
        let (names, warnings) = config_file_names();
        assert_eq!(names.apps, ["aider", "zed"]);
        assert_eq!(names.bundles, ["rust"]);
        assert_eq!(names.groups, ["npm"]);
        assert!(warnings.is_empty(), "{warnings:?}");
    }
}

//! Provisioning a project's declared tools.
//!
//! A project (or the global config) names tools as `name = "<backend>:<locator>"`. This
//! module realises the **host-side** backends into sbx's store and reports the `bin`
//! directories to prepend to the sandbox `PATH`: **`nix:`** (a pinned nixpkgs attribute) and
//! **`flake:`** (a remote flake ref). Both build once (content-addressed → a second project
//! is a cache hit) and are seeded per project, so a `flake:` tool no longer rebuilds in each
//! project. The **`mise:`** ones are not realised here — they are equipped in-cage at launch
//! by `mise use -g` ([`mise_packages`] collects the tokens); an inline `[flakes.<name>]` is
//! built in-cage too (local content). [`flake_packages`] still names the remote `(name, ref)`
//! flake packages for `sbx upgrade`'s pin resolution.
//!
//! Admission is a security decision for every backend: provisioning a tool can fetch or
//! build, so an untrusted project's packages are withheld until the project is trusted.
//! A declared `nix:` tool is a stated requirement, so a failure to realise an *admitted*
//! one is a hard error naming the attribute — never a silent drop, unlike a best-effort
//! bind.
//!
//! One rule here is about layers rather than backends: which of the project baseline and the app
//! overlays a roll visits, and which of them `sbx upgrade --app` still offers for rolling. Every
//! locked backend asks it, so [`walk_roll_layers`] and [`count_in_roll_layers`] answer it once
//! instead of once per backend.

use crate::config::{Backend, PROJECT_CONFIG, Package, untrusted_reason};
use crate::store::{self, Layout};
use crate::trust::TrustState;
use std::collections::{BTreeMap, HashMap};
use std::io;
use std::path::{Path, PathBuf};

/// The output subdirectory a tool exposes its executables under. Doubles as the
/// marker that selects the bin-bearing output of a multi-output package — a tool's
/// contract is its executables, so the output carrying `bin/` is the one to expose.
const BIN: &str = "bin";

/// One layer of tools realised into sbx's store. `bins` are the `bin` directories to
/// prepend to the sandbox `PATH`; `roots` are the logical store paths whose closures
/// back them, surfaced so a project's own store can be seeded with exactly those
/// closures (rather than reconstructing them by stripping the `bin` suffix back off);
/// `warnings` cover anything withheld or left to another handler. The two
/// tool-provisioning layers — native `[packages]` and `nix:` mise tools — both report
/// this shape.
pub(crate) struct Provisioned {
    /// `bin` directories to prepend to `PATH`, in declaration order.
    pub(crate) bins: Vec<PathBuf>,
    /// Logical store roots whose closures the project's store must carry.
    pub(crate) roots: Vec<PathBuf>,
    /// Warnings for withheld or unhandled tools, surfaced by the caller.
    pub(crate) warnings: Vec<String>,
}

/// Split declared packages into the ones admitted for provisioning and the warnings
/// for those withheld ([`withheld`]). A package is admitted when the layer that supplied its
/// value is trusted; an untrusted project's tools are held back with an actionable hint.
///
/// Pure, so `sbx config` could show the same verdict without touching nix.
fn admit(packages: &[Package]) -> (Vec<&Package>, Vec<String>) {
    let admitted = packages
        .iter()
        .filter(|p| p.state == TrustState::Trusted)
        .collect();
    (admitted, withheld(packages))
}

/// The warnings for the packages of `packages` withheld for want of trust: one line per verdict
/// that withheld any, naming each package and closing on the reason and its remedy
/// ([`untrusted_reason`]), the close a trust drop is recognised by. Only a project can be
/// non-trusted (global is trusted by location), and the reason tells a changed project from a
/// never-trusted one.
///
/// One line rather than one per package: a launch announces each line as a `Trust` notification,
/// and the file that declares the packages is one the cage can write. Provisioning prints these
/// lines and the launch announces the same ones, both from this function.
pub(crate) fn withheld(packages: &[Package]) -> Vec<String> {
    let mut by_reason: Vec<(&str, Vec<String>)> = Vec::new();
    for p in packages.iter().filter(|p| p.state != TrustState::Trusted) {
        let reason = untrusted_reason(p.state);
        let name = format!("`{}`", p.name);
        match by_reason.iter_mut().find(|(r, _)| *r == reason) {
            Some((_, names)) => names.push(name),
            None => by_reason.push((reason, vec![name])),
        }
    }
    by_reason
        .into_iter()
        .map(|(reason, names)| {
            format!(
                "{PROJECT_CONFIG}: withholding package(s) {} ({reason})",
                names.join(", ")
            )
        })
        .collect()
}

/// The directory under sbx's `<data>/gcroots` (`data_gcroots`) that holds one directory of
/// package roots per project tree ([`project_roots_dir`]).
pub(crate) fn all_project_roots(data_gcroots: &Path) -> PathBuf {
    data_gcroots.join("projects")
}

/// The directory of the project tree `id` under sbx's `<data>/gcroots` (`data_gcroots`): the
/// out-links a launch with no app roots its host-provisioned packages at ([`gcroot_name`]), the
/// directory of its `nix:` mise tools ([`super::nixhub::TOOL_ROOTS`]), and the directory of each
/// app's roots ([`APP_ROOTS`]). Named in one place because the provisioners that write it and the
/// gc and inspection passes that read it must agree.
pub(crate) fn project_roots_dir(data_gcroots: &Path, id: &str) -> PathBuf {
    all_project_roots(data_gcroots).join(id)
}

/// The directory in a project's ([`project_roots_dir`]) that holds one directory of package roots
/// per app launched in the project ([`launch_roots_dir`]). No `[packages]` entry may root at that
/// name ([`refuse_shared_roots`]).
pub(crate) const APP_ROOTS: &str = "apps";

/// The directory a launch roots its host-provisioned packages in: the project's own
/// ([`project_roots_dir`]) for a launch with no app, and `apps/<app>/` in it for an app's.
///
/// An app's launch provisions the baseline's packages and its own, against the app's own nixpkgs
/// lock and under the names its profile chose. Two apps may give one name to two programs, or build
/// one package from two revisions; in a directory they shared, each launch replaced the other's
/// out-link, and `sbx gc` held only the build launched last. An app's name is one path component
/// ([`crate::config::is_valid_app_name`]), so the join stays in the project's directory.
pub(crate) fn launch_roots_dir(data_gcroots: &Path, id: &str, app: Option<&str>) -> PathBuf {
    let project = project_roots_dir(data_gcroots, id);
    match app {
        None => project,
        Some(app) => project.join(APP_ROOTS).join(app),
    }
}

/// [`launch_roots_dir`] for a provisioner about to write in it. A link at [`APP_ROOTS`] is the
/// out-link of a package once rooted under that name, before the name was refused: creating an
/// app's directory would follow it into the store, so it is removed rather than followed. What it
/// held is left to the next `sbx gc`, as for any root no launch keeps.
pub(crate) fn writable_launch_roots_dir(
    data_gcroots: &Path,
    id: &str,
    app: Option<&str>,
) -> io::Result<PathBuf> {
    if app.is_some() {
        let apps = project_roots_dir(data_gcroots, id).join(APP_ROOTS);
        if std::fs::symlink_metadata(&apps).is_ok_and(|meta| meta.file_type().is_symlink()) {
            std::fs::remove_file(&apps).map_err(|e| {
                io::Error::new(
                    e.kind(),
                    format!(
                        "cannot remove the out-link {} where app roots go: {e}",
                        crate::diag::visible_path(&apps)
                    ),
                )
            })?;
        }
    }
    Ok(launch_roots_dir(data_gcroots, id, app))
}

/// Provision every admitted package into sbx's store against `nixpkgs`, rooting
/// each under the project's identity so housekeeping can later reclaim a project's
/// tools with the rest of its runtime, in the directory of the launch: the project's
/// own, or `app`'s ([`launch_roots_dir`]). Returns the `bin` directories to prepend to
/// the sandbox `PATH` (in declaration order), the logical store roots whose closures
/// back them, and the warnings for any withheld tool. An empty admitted set does no
/// work and touches nix not at all.
pub(crate) fn provision(
    nix: &Path,
    layout: &Layout,
    project: &Path,
    app: Option<&str>,
    nixpkgs: &str,
    packages: &[Package],
) -> io::Result<Provisioned> {
    let (admitted, warnings) = admit(packages);
    if admitted.is_empty() {
        return Ok(Provisioned {
            bins: Vec::new(),
            roots: Vec::new(),
            warnings,
        });
    }

    refuse_shared_roots(&admitted)?;
    let id = super::binds::project_runtime_id(project)?;
    let gcroots = writable_launch_roots_dir(&layout.data_dir().join("gcroots"), &id, app)?;
    // A `flake:` package builds host-side into the shared store like a `nix:` one (built once,
    // content-addressed → a second project is a cache hit; seeded per project). The pin selects the
    // immutable build target — the locked ref when `flake-packages.lock` pins it, else the declared
    // ref (which floats, frozen warm until `sbx upgrade`, like a floating `mise:` tool).
    // The lock is read only for a launch that has one to build: the other backends look nothing up
    // in it, so one that cannot be read is not theirs to fail on.
    let flake_pins = match admitted
        .iter()
        .any(|p| matches!(p.backend, Backend::Flake(_)))
    {
        true => super::flake::pins(layout, &id)?,
        false => BTreeMap::new(),
    };

    let mut bins = Vec::with_capacity(admitted.len());
    let mut roots = Vec::with_capacity(admitted.len());
    for p in admitted {
        // A declared tool is a requirement: surface a realisation failure naming the package,
        // never drop it silently.
        let logical = match &p.backend {
            // A `nix:` package: a pinned nixpkgs attribute, built host-side into the shared store.
            // Unfree is permitted here — a `[packages]` declaration is trusted-only, and some agent
            // CLIs ship proprietary (unfree) nixpkgs derivations; see [`store::provision_unfree`] for
            // why this is licensing, not a security relaxation.
            Backend::Nix(attr) => {
                store::provision_unfree(nix, layout, &gcroots.join(&p.name), nixpkgs, attr, BIN)
                    .map_err(|e| {
                        io::Error::other(format!(
                            "cannot provision package `{}` ({attr}): {e}",
                            p.name
                        ))
                    })?
            }
            // A `flake:` package: build its (possibly pinned) target host-side, same store/seed path.
            Backend::Flake(reference) => {
                let target = flake_pins
                    .get(reference)
                    .map(|pin| pin.locked_ref.clone())
                    .unwrap_or_else(|| reference.clone());
                store::provision_flake(nix, layout, &gcroots.join(&p.name), &target, &p.name, BIN)
                    .map_err(|e| {
                    io::Error::other(format!(
                        "cannot provision flake package `{}` ({reference}): {e}",
                        p.name
                    ))
                })?
            }
            // `mise:` is equipped in-cage by `mise use -g`; an inline `[flakes.<name>]` is built
            // in-cage (local content); the prebuilt backends and their resolver forms are provisioned
            // host-side by their own walk over `prebuilt::Kind`.
            //
            // Spelled out rather than swept by `_`: this loop is where a declared package becomes a
            // realised one, so a new `Backend` variant landing in a catch-all would compile clean,
            // run clean, and simply never be provisioned — the same silent-fallthrough failure the
            // prebuilt prune universe already had to be closed against.
            Backend::Mise(_)
            | Backend::FlakeInline { .. }
            | Backend::Deb(_)
            | Backend::DebResolve { .. }
            | Backend::AppImage(_)
            | Backend::AppImageResolve { .. }
            | Backend::Tarball(_)
            | Backend::TarballResolve { .. }
            | Backend::Binary(_)
            | Backend::BinaryResolve { .. } => continue,
        };
        bins.push(logical.join(BIN));
        roots.push(logical);
    }
    Ok(Provisioned {
        bins,
        roots,
        warnings,
    })
}

/// The name mise files the tool `name` under in its reports, its config files and its `installs/`
/// directory: `name` itself, or without its `core:` for one of the tools mise builds in, which it
/// knows by either.
pub(crate) fn filed_as(name: &str) -> &str {
    name.strip_prefix("core:").unwrap_or(name)
}

/// The key mise files a declared token under ([`filed_as`]): the token without its `[options]` and
/// without an explicit `@version`. `github:example/tool[version_prefix=v]` is `github:example/tool`;
/// an npm scope is not a version (see [`crate::sandbox::taskpool::split_version`]).
///
/// It is the form mise's own lists match a tool by. Its JSON reports file a tool under it, and mise
/// matches a `minimum_release_age_excludes` entry against this key alone: an entry that carries the
/// options or a version matches nothing.
pub(crate) fn mise_tool_key(token: &str) -> String {
    filed_as(crate::sandbox::taskpool::split_version(&split_options(token).0).0).to_string()
}

/// A declared token split from its `[options]`: the token without them, and what its brackets hold.
/// `github:example/tool[version_prefix=v]@1.2` is `github:example/tool@1.2` and `version_prefix=v`;
/// a token without brackets is itself, with no options.
///
/// The options come off before anything else is read from the token, since an option's value may
/// hold the `@` or `/` that [`crate::sandbox::taskpool::split_version`] reads a version by.
pub(crate) fn split_options(token: &str) -> (String, Option<&str>) {
    match (token.find('['), token.rfind(']')) {
        (Some(open), Some(close)) if open < close => (
            format!("{}{}", &token[..open], &token[close + 1..]),
            Some(&token[open + 1..close]),
        ),
        _ => (token.to_string(), None),
    }
}

/// A declared token without its explicit `@version`, its `[options]` kept: the spec a reinstall
/// names at a version of its own. `github:example/tool[version_prefix=v]@1.2` is
/// `github:example/tool[version_prefix=v]`. The options come off before the version is read and go
/// back on after it, for the reason [`split_options`] gives.
pub(crate) fn without_version(token: &str) -> String {
    let (bare, options) = split_options(token);
    let tool = crate::sandbox::taskpool::split_version(&bare).0;
    match options {
        Some(options) => format!("{tool}[{options}]"),
        None => tool.to_string(),
    }
}

/// The keys mise exempts from its release-age delay for the packages a trusted layer named in
/// `accepts_fresh_releases`.
///
/// Maps declared package **names** to the `mise:` packages they declare, so the locator stays
/// written once (in `packages`) and the exemption cannot drift from it. Trusted-only and
/// `mise:`-only, on the same filter as [`mise_packages`]: a name that resolves to a `nix:` or
/// prebuilt package is dropped, because no freshness delay governs those and pretending otherwise
/// would put an entry in front of mise that names nothing it equips.
///
/// Each package is named by its [`mise_tool_key`], not by its token: mise matches an exemption
/// against that key alone, so a token carrying options or a version, written whole, exempted
/// nothing. A key that still carries a comma is left out rather than joined, because the list is
/// comma-separated and such a key would name neither itself nor its neighbour; no tool mise knows
/// is named with one.
///
/// A name matching no declared package yields nothing. That is deliberate rather than an error: the
/// list is unioned across a project, an app and its bundles, so a name is routinely declared beside
/// a package another layer contributes, and a bundle that stops shipping a package should not fail
/// the launch of every app that named it.
pub(crate) fn fresh_release_tokens(packages: &[Package], named: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    for name in named {
        for pkg in packages {
            if pkg.name != *name || pkg.state != TrustState::Trusted {
                continue;
            }
            if let Backend::Mise(token) = &pkg.backend {
                let key = mise_tool_key(token);
                if !key.contains(',') && !out.contains(&key) {
                    out.push(key);
                }
            }
        }
    }
    out
}

/// The mise tokens of the *admitted* `mise:` packages — the ones the launcher equips
/// in-cage globally with `mise use -g`. Trusted-only, exactly like the host-side `nix:`
/// path: an untrusted project's `mise:` package is dropped here (its withholding is
/// warned once by [`provision`]'s admission, so this stays a quiet pure filter). The
/// token is what follows `mise:`, passed to mise verbatim. One that several layers declare is named
/// once: a roll handed the same tool twice reports two moves for the one it makes.
pub(crate) fn mise_packages(packages: &[Package]) -> Vec<String> {
    let mut seen = std::collections::HashSet::new();
    packages
        .iter()
        .filter(|p| p.state == TrustState::Trusted)
        .filter_map(|p| match &p.backend {
            Backend::Mise(token) => Some(token.clone()),
            Backend::Nix(_)
            | Backend::Flake(_)
            | Backend::FlakeInline { .. }
            | Backend::Deb(_)
            | Backend::AppImage(_)
            | Backend::Tarball(_)
            | Backend::TarballResolve { .. }
            | Backend::DebResolve { .. }
            | Backend::AppImageResolve { .. }
            | Backend::Binary(_)
            | Backend::BinaryResolve { .. } => None,
        })
        .filter(|token| seen.insert(token.clone()))
        .collect()
}

/// The `(name, ref)` of the *admitted* remote `flake:` packages — the trusted references
/// `sbx upgrade` re-resolves and pins (see [`super::flake`]). Trusted-only, like the host-side
/// `nix:` path and the global `mise:` one: an untrusted project's `flake:` package is dropped here
/// (its withholding is warned once by [`provision`]'s admission, so this stays a quiet pure filter).
/// The name is the package name; the ref is the flake reference. The build itself is host-side (see
/// [`provision`]), keyed by name under `<data>/gcroots/projects/<id>/`.
pub(crate) fn flake_packages(packages: &[Package]) -> Vec<(String, String)> {
    packages
        .iter()
        .filter(|p| p.state == TrustState::Trusted)
        .filter_map(|p| match &p.backend {
            Backend::Flake(reference) => Some((p.name.clone(), reference.clone())),
            Backend::Nix(_)
            | Backend::Mise(_)
            | Backend::FlakeInline { .. }
            | Backend::Deb(_)
            | Backend::AppImage(_)
            | Backend::Tarball(_)
            | Backend::TarballResolve { .. }
            | Backend::DebResolve { .. }
            | Backend::AppImageResolve { .. }
            | Backend::Binary(_)
            | Backend::BinaryResolve { .. } => None,
        })
        .collect()
}

/// The data-dir gcroot names of every **declared** host-provisioned `[packages]` backend — the
/// backends that write an out-link in a launch's directory ([`launch_roots_dir`]): `nix:` and a
/// remote `flake:` (both bare `<name>`) and the prebuilt `deb:`/`appimage:`/`tarball:`/`binary:`
/// (each direct **and** `:resolve` form, keyed `deb-`/`appimage-`/`tarball-`/`binary-<name>`). `mise:` (equipped
/// in-cage) and an inline `[flakes.<name>]` (rooted inside the project store as `sbx-flake-<name>`)
/// write nothing here and are excluded. This is the keep-set `sbx gc` reconciles those out-links
/// against so a *removed* package's leaked out-link — and, with it, its per-project store copy — is
/// reclaimed.
///
/// Deliberately **declared-not-trusted**, unlike the trusted-only provisioning filters
/// ([`super::prebuilt::Kind::packages`] and friends): a package the user still declares but whose
/// project trust has lapsed (an edit turns the config Changed) must **not** have its build
/// reclaimed — for a heavy prebuilt (a multi-hundred-MB desktop app) that would force a full
/// re-download on the next trusted launch. Only a package no longer declared at all is a removal,
/// and a removal is absent from this set whatever its trust was. A prebuilt backend's prefix is
/// taken from [`super::prebuilt::Kind::name`], the same source the write sites derive their gcroot
/// from, so the two cannot drift; `nix:` roots under a bare `<name>` ([`provision`]).
pub(crate) fn project_gcroot_names(packages: &[Package]) -> Vec<String> {
    packages.iter().filter_map(gcroot_name).collect()
}

/// The name of the out-link a host-provisioned package roots its build at, in its launch's
/// directory ([`launch_roots_dir`]), or `None` for a backend that roots nothing there
/// ([`project_gcroot_names`]).
fn gcroot_name(p: &Package) -> Option<String> {
    use super::prebuilt::Kind;
    match &p.backend {
        // `nix:` and a remote `flake:` are both built host-side under a bare `<name>` out-link.
        Backend::Nix(_) | Backend::Flake(_) => Some(p.name.clone()),
        Backend::Deb(_) | Backend::DebResolve { .. } => {
            Some(format!("{}-{}", super::deb::Deb.name(), p.name))
        }
        Backend::AppImage(_) | Backend::AppImageResolve { .. } => {
            Some(format!("{}-{}", super::appimage::AppImage.name(), p.name))
        }
        Backend::Tarball(_) | Backend::TarballResolve { .. } => {
            Some(format!("{}-{}", super::tarball::Tarball.name(), p.name))
        }
        Backend::Binary(_) | Backend::BinaryResolve { .. } => {
            Some(format!("{}-{}", super::binary::Binary.name(), p.name))
        }
        // `mise:` is equipped in-cage; an inline `[flakes.<name>]` roots in the project store as
        // `sbx-flake-<name>` — neither writes a data-dir out-link here.
        Backend::Mise(_) | Backend::FlakeInline { .. } => None,
    }
}

/// Refuse admitted packages two of which would root their builds at one place, naming both.
///
/// One directory holds every host-provisioned package's out-link of a launch ([`gcroot_name`],
/// [`launch_roots_dir`]) and the `.expr` stamp the provisioners write beside it; the project's also
/// holds the directories that root its `nix:` mise tools ([`super::nixhub::TOOL_ROOTS`]) and each
/// app's packages ([`APP_ROOTS`]). A `nix:` package named `deb-foo` and a `deb:` one named `foo`
/// would both root at `deb-foo`, so one build is held by nothing once the other replaces its link.
/// One named `jq.expr` roots where `jq` keeps its stamp, which `jq`'s build writes over that
/// out-link whenever it comes second. One named `nix-tools` or `apps` puts a link where one of
/// those directories goes, which then cannot be created; it is refused in an app's launch as well,
/// so a name that roots in one launch roots in every other. Refused before anything is built, so no
/// build of either is spent on a root that cannot hold.
fn refuse_shared_roots(admitted: &[&Package]) -> io::Result<()> {
    match shared_root(admitted) {
        Some(why) => Err(io::Error::new(io::ErrorKind::InvalidInput, why)),
        None => Ok(()),
    }
}

/// Why a launch refuses `packages` by their names alone ([`refuse_shared_roots`]), for a caller
/// that starts none.
pub(super) fn refused_by_name(packages: &[Package]) -> Option<String> {
    shared_root(&admit(packages).0)
}

/// What [`refuse_shared_roots`] refuses `admitted` for: the first package, in the order declared,
/// that roots where sbx keeps a directory of its own or where an earlier one roots or stamps its
/// build.
fn shared_root(admitted: &[&Package]) -> Option<String> {
    // Each root, and the package that has it: a configuration may declare thousands.
    let mut rooted: HashMap<String, &str> = HashMap::with_capacity(admitted.len());
    for package in admitted {
        let Some(root) = gcroot_name(package) else {
            continue;
        };
        let name = package.name.as_str();
        let directory = match root.as_str() {
            super::nixhub::TOOL_ROOTS => Some("the project's `nix:` mise tools"),
            APP_ROOTS => Some("the packages of each app launched in the project"),
            _ => None,
        };
        if let Some(what) = directory {
            return Some(format!(
                "package `{name}` would be rooted at `{root}`, the directory that roots {what}: \
                 rename it"
            ));
        }
        if let Some(earlier) = rooted.get(&root) {
            return Some(format!(
                "packages `{earlier}` and `{name}` would both be rooted at `{root}`, where each \
                 build replaces the other's: rename one of them"
            ));
        }
        let stamp = |root: &str, first: &str, second: &str| {
            Some(format!(
                "package `{first}` would be rooted at `{root}`, where package `{second}` keeps \
                 the stamp of its build: rename one of them"
            ))
        };
        if let Some(stamped) = root.strip_suffix(".expr").and_then(|r| rooted.get(r)) {
            return stamp(&root, name, stamped);
        }
        let own = format!("{root}.expr");
        if let Some(earlier) = rooted.get(&own) {
            return stamp(&own, earlier, name);
        }
        rooted.insert(root, name);
    }
    None
}

/// The `(name, content, attr)` of the *admitted* inline-flake packages — the ones the launcher
/// stages, binds read-only into the cage, and builds `path:<dir>#<attr>` in-cage. Trusted-only,
/// exactly like [`flake_packages`] and the other backends: an untrusted project's inline flake is
/// dropped here. The name keys the per-package out-link (with the content hash) and the
/// `sbx-flake-<name>` gcroot; the content is the `flake.nix` source staged to a file, the attr the
/// output to build.
pub(crate) fn flake_inline_packages(packages: &[Package]) -> Vec<(String, String, String)> {
    packages
        .iter()
        .filter(|p| p.state == TrustState::Trusted)
        .filter_map(|p| match &p.backend {
            Backend::FlakeInline { content, attr } => {
                Some((p.name.clone(), content.clone(), attr.clone()))
            }
            Backend::Nix(_)
            | Backend::Mise(_)
            | Backend::Flake(_)
            | Backend::Deb(_)
            | Backend::AppImage(_)
            | Backend::Tarball(_)
            | Backend::TarballResolve { .. }
            | Backend::DebResolve { .. }
            | Backend::AppImageResolve { .. }
            | Backend::Binary(_)
            | Backend::BinaryResolve { .. } => None,
        })
        .collect()
}

/// Walk the config layers one roll visits, telling each whether it joins the **roll set**.
///
/// The project baseline first, then the apps in name order, each app's overlay materialised once
/// (a `merge_app` clone) so a caller collecting several views walks the apps once, not twice.
///
/// `only` is `sbx upgrade --app <name>`, and it narrows the roll set **alone**. What it selects is
/// that app's own layer — its `[packages]` and the bundles folded under it at load — and not the
/// project baseline, on the rule the `mise:` roll already applies to *which layers it rolls*: a
/// selector that reads "only this app" must not do project-wide work. Every layer is still offered whatever
/// the selector, which is what lets a caller keep a trust-agnostic prune universe that does not
/// narrow alongside the roll set. That is the load-bearing half: a narrowed universe would make a
/// per-app roll delete every other app's pin.
///
/// What a layer contributes is the caller's. A locator, a flake reference and a resolver command
/// are not the same thing, while which layers a roll visits is the same for all of them.
pub(crate) fn walk_roll_layers(
    cfg: &crate::config::Resolved,
    only: Option<&str>,
    mut absorb: impl FnMut(&[Package], bool),
) {
    absorb(&cfg.packages, only.is_none());
    for (name, app) in &cfg.apps {
        let mut merged = cfg.clone();
        merged.merge_app(app.clone());
        absorb(&merged.packages, only.is_none());
        if only == Some(name.as_str()) {
            absorb(&app.packages, true);
        }
    }
}

/// Count across the layers a roll would have equipped, on the rule [`walk_roll_layers`] applies.
///
/// Under `--app <name>` that is the app's own layer and nothing else: the baseline stays out,
/// because a narrowed roll of a per-project lock leaves it out too, and reporting the project's
/// total would attribute another app's withheld package to this roll. Without a selector every
/// layer counts, each app on its **own** list rather than on the merged overlay, so a baseline
/// package is not re-counted once per app.
///
/// The `mise:` roll counts differently, and deliberately: its packages are equipped in-cage from
/// the *merged* set, so a narrowed count there includes the baseline the app folds in. A backend
/// whose lock is per project cannot borrow that rule, and one whose packages are per cage cannot
/// borrow this one.
pub(crate) fn count_in_roll_layers(
    cfg: &crate::config::Resolved,
    only: Option<&str>,
    count: impl Fn(&[Package]) -> usize,
) -> usize {
    match only {
        Some(name) => cfg.apps.get(name).map_or(0, |app| count(&app.packages)),
        None => {
            count(&cfg.packages)
                + cfg
                    .apps
                    .values()
                    .map(|app| count(&app.packages))
                    .sum::<usize>()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The version comes off and the options stay, whatever an option's value holds; an npm scope
    /// is not a version.
    #[test]
    fn a_token_without_its_version_keeps_its_options() {
        for (token, want) in [
            (
                "github:example/tool[version_prefix=v]@1.2",
                "github:example/tool[version_prefix=v]",
            ),
            (
                "pipx:tool[pipx_args=--index-url=https://t@h]@1.0",
                "pipx:tool[pipx_args=--index-url=https://t@h]",
            ),
            ("pipx:tool[extras=cli]", "pipx:tool[extras=cli]"),
            ("npm:@example/tool@1.2", "npm:@example/tool"),
            ("node@22", "node"),
        ] {
            assert_eq!(without_version(token), want, "{token}");
        }
    }

    fn package(name: &str, attr: &str, state: TrustState) -> Package {
        Package {
            name: name.to_string(),
            backend: Backend::Nix(attr.to_string()),
            state,
            libs: Vec::new(),
            main: String::new(),
        }
    }

    /// Two packages whose builds would be rooted at one place are refused before anything is built,
    /// naming both: one out-link name reached from two backends, an out-link where another
    /// package's build stamp goes, and the directories that root the `nix:` mise tools and each
    /// app's packages. Each is refused in a launch with no app and in an app's alike.
    #[test]
    fn packages_rooted_at_one_place_are_refused_before_any_build() {
        let trusted = TrustState::Trusted;
        let deb = |name: &str| Package {
            name: name.to_string(),
            backend: Backend::Deb("https://example.com/a.deb".to_string()),
            state: trusted,
            libs: Vec::new(),
            main: String::new(),
        };
        let tmp = crate::testutil::TmpDir::new();
        let layout = Layout::under(tmp.path());
        // No engine at that path: a build fails before it runs, so only the check names a root.
        let nix = tmp.join("no-engine");
        let rev = "github:NixOS/nixpkgs/0123456789abcdef0123456789abcdef01234567";
        let stamp = "`jq.expr` would be rooted at `jq.expr`, where package `jq` keeps";
        for (packages, says) in [
            (
                vec![package("deb-foo", "hello", trusted), deb("foo")],
                "`deb-foo` and `foo` would both be rooted at `deb-foo`",
            ),
            (
                vec![
                    package("jq.expr", "jq", trusted),
                    package("jq", "jq", trusted),
                ],
                stamp,
            ),
            (
                vec![
                    package("jq", "jq", trusted),
                    package("jq.expr", "jq", trusted),
                ],
                stamp,
            ),
            (
                vec![package("nix-tools", "hello", trusted)],
                "`nix-tools` would be rooted at `nix-tools`, the directory",
            ),
            (
                vec![package("apps", "hello", trusted)],
                "`apps` would be rooted at `apps`, the directory that roots the packages of each",
            ),
        ] {
            for app in [None, Some("alpha")] {
                let refused = provision(&nix, &layout, tmp.path(), app, rev, &packages)
                    .err()
                    .map(|e| e.to_string())
                    .unwrap_or_default();
                assert!(refused.contains(says), "{app:?}: {refused}");
            }
        }
        // Rooted apart: a bare name beside its `deb-` namesake, a name a multi-output sibling could
        // carry, and a stamp-like name that no declared package stamps.
        let apart = [
            package("jq", "jq", trusted),
            deb("jq"),
            package("jq-man", "jq", trusted),
            package("yq.expr", "yq", trusted),
        ];
        assert!(refuse_shared_roots(&apart.iter().collect::<Vec<_>>()).is_ok());
    }

    /// A launch with no app roots in the project's own directory, and an app's in `apps/<app>/`
    /// below it. The layout is on-disk state: `sbx gc` keeps what it finds there, and a project
    /// tree's roots are read back from it by `sbx app show` and `sbx projects show`.
    #[test]
    fn each_app_roots_its_packages_in_a_directory_of_its_own() {
        let gcroots = Path::new("/data/gcroots");
        assert_eq!(
            launch_roots_dir(gcroots, "id1", None),
            Path::new("/data/gcroots/projects/id1")
        );
        assert_eq!(
            launch_roots_dir(gcroots, "id1", Some("alpha")),
            Path::new("/data/gcroots/projects/id1/apps/alpha")
        );
        assert_ne!(
            launch_roots_dir(gcroots, "id1", Some("alpha")),
            launch_roots_dir(gcroots, "id1", Some("beta"))
        );
    }

    /// A link where the apps' directory goes is an old package's out-link: an app's provisioner
    /// removes it rather than create its directory through it. A real directory there is kept,
    /// and a launch with no app leaves the link to the gc.
    #[test]
    fn an_out_link_where_app_roots_go_is_removed_not_followed() {
        let tmp = crate::testutil::TmpDir::new();
        let gcroots = tmp.join("gcroots");
        let project = project_roots_dir(&gcroots, "id1");
        std::fs::create_dir_all(&project).unwrap();
        let store_dir = tmp.join("store-path");
        std::fs::create_dir_all(&store_dir).unwrap();
        std::os::unix::fs::symlink(&store_dir, project.join(APP_ROOTS)).unwrap();

        writable_launch_roots_dir(&gcroots, "id1", None).unwrap();
        assert!(
            project
                .join(APP_ROOTS)
                .symlink_metadata()
                .unwrap()
                .file_type()
                .is_symlink(),
            "a launch with no app writes nothing under `apps`"
        );
        let dir = writable_launch_roots_dir(&gcroots, "id1", Some("alpha")).unwrap();
        assert_eq!(dir, project.join("apps/alpha"));
        assert!(project.join(APP_ROOTS).symlink_metadata().is_err());
        assert!(store_dir.is_dir(), "the link's target is left as it was");

        std::fs::create_dir_all(project.join("apps/beta")).unwrap();
        writable_launch_roots_dir(&gcroots, "id1", Some("alpha")).unwrap();
        assert!(
            project.join("apps/beta").is_dir(),
            "a real directory is kept"
        );
    }

    fn mise_package(name: &str, token: &str, state: TrustState) -> Package {
        Package {
            name: name.to_string(),
            backend: Backend::Mise(token.to_string()),
            state,
            libs: Vec::new(),
            main: String::new(),
        }
    }

    fn flake_package(name: &str, reference: &str, state: TrustState) -> Package {
        Package {
            name: name.to_string(),
            backend: Backend::Flake(reference.to_string()),
            state,
            libs: Vec::new(),
            main: String::new(),
        }
    }

    fn inline_flake_package(name: &str, content: &str, attr: &str, state: TrustState) -> Package {
        Package {
            name: name.to_string(),
            backend: Backend::FlakeInline {
                content: content.to_string(),
                attr: attr.to_string(),
            },
            state,
            libs: Vec::new(),
            main: String::new(),
        }
    }

    #[test]
    fn flake_inline_packages_yields_only_trusted_inline_flakes() {
        // Trusted-only, like every other backend collector: an untrusted inline flake is dropped
        // here (its withholding is warned once by `admit`), and only inline flakes are returned.
        let pkgs = [
            inline_flake_package(
                "keep",
                "{ outputs = {...}: {}; }",
                "default",
                TrustState::Trusted,
            ),
            inline_flake_package("drop", "{ }", "default", TrustState::Untrusted),
            flake_package("remote", "github:o/r#default", TrustState::Trusted),
            package("nixtool", "jq", TrustState::Trusted),
        ];
        let got = flake_inline_packages(&pkgs);
        assert_eq!(
            got,
            vec![(
                "keep".to_string(),
                "{ outputs = {...}: {}; }".to_string(),
                "default".to_string()
            )],
            "only the trusted inline flake, carrying its content and attr"
        );
    }

    #[test]
    fn fresh_release_tokens_maps_declared_names_and_drops_what_no_delay_governs() {
        let pkgs = [
            mise_package("amp", "npm:@ampcode/cli", TrustState::Trusted),
            package("nodejs", "nodejs", TrustState::Trusted), // a nix package: no freshness delay
            mise_package("evil", "npm:attacker", TrustState::Untrusted), // untrusted: dropped
            mise_package("dsh", "npm:@deepseek-ai/dsh", TrustState::Trusted),
        ];
        // The name is what a bundle writes; the token is what mise is asked about. Naming a package
        // twice must not put its token in front of mise twice, and a name nothing declares must not
        // put a phantom entry there at all.
        let named = [
            "amp".to_string(),
            "nodejs".to_string(),
            "evil".to_string(),
            "amp".to_string(),
            "absent".to_string(),
            "dsh".to_string(),
        ];
        assert_eq!(
            fresh_release_tokens(&pkgs, &named),
            ["npm:@ampcode/cli", "npm:@deepseek-ai/dsh"]
        );
        // Nothing named yields nothing, which is what keeps the variable absent for almost every
        // cage rather than present and empty.
        assert!(fresh_release_tokens(&pkgs, &[]).is_empty());
    }

    /// An exemption names a package the way mise matches one: by its key, without the token's
    /// options or version, since an entry written as the whole token matches no tool. Two tokens
    /// that differ only there are one entry, and a key that would still carry the list's own
    /// separator is left out rather than cut in two.
    #[test]
    fn an_exemption_names_the_key_mise_matches_not_the_whole_token() {
        let pkgs = [
            mise_package(
                "rg",
                "ubi:BurntSushi/ripgrep[exe=rg,matching=musl]@14",
                TrustState::Trusted,
            ),
            mise_package("rg2", "ubi:BurntSushi/ripgrep@15", TrustState::Trusted),
            mise_package("scoped", "npm:@example/tool@1.2", TrustState::Trusted),
            mise_package("odd", "npm:a,b", TrustState::Trusted),
        ];
        let named = ["rg", "rg2", "scoped", "odd"].map(String::from);
        assert_eq!(
            fresh_release_tokens(&pkgs, &named),
            ["ubi:BurntSushi/ripgrep", "npm:@example/tool"]
        );
    }

    #[test]
    fn admit_keeps_trusted_packages_and_withholds_the_rest_by_state() {
        let pkgs = [
            package("node", "nodejs_20", TrustState::Trusted),
            package("python", "python311", TrustState::Untrusted),
            package("ripgrep", "ripgrep", TrustState::Trusted),
            package("go", "go", TrustState::Changed),
        ];
        let (admitted, warnings) = admit(&pkgs);

        let names: Vec<&str> = admitted.iter().map(|p| p.name.as_str()).collect();
        assert_eq!(
            names,
            ["node", "ripgrep"],
            "only trusted tools are admitted"
        );
        assert_eq!(warnings.len(), 2, "one warning per verdict");
        // the never-trusted one points at first approval...
        let py = warnings.iter().find(|w| w.contains("python")).unwrap();
        assert!(py.contains("untrusted") && py.contains("sbx trust"));
        // ...the changed one at re-approval (the distinction the bool collapsed).
        let go = warnings.iter().find(|w| w.contains("`go`")).unwrap();
        assert!(go.contains("changed since it was trusted") && go.contains("re-run"));
    }

    #[test]
    fn admit_of_an_empty_set_is_empty() {
        let (admitted, warnings) = admit(&[]);
        assert!(admitted.is_empty());
        assert!(warnings.is_empty());
    }

    #[test]
    fn mise_packages_returns_only_trusted_mise_tokens() {
        let pkgs = [
            mise_package("demo-tool", "aqua:example/demo-tool", TrustState::Trusted),
            package("node", "nodejs_20", TrustState::Trusted), // a nix package is not a mise token
            mise_package("evil", "aqua:attacker/x", TrustState::Untrusted), // untrusted: dropped
            mise_package("other-tool", "other-tool", TrustState::Trusted),
        ];
        // Trusted `mise:` tokens only, in declaration order; nix, flake, and untrusted are excluded.
        let pkgs_with_flake = [
            pkgs[0].clone(),
            flake_package(
                "flake-tool",
                "github:example/flake-tool#tui",
                TrustState::Trusted,
            ),
        ];
        assert_eq!(
            mise_packages(&pkgs),
            vec![
                "aqua:example/demo-tool".to_string(),
                "other-tool".to_string()
            ]
        );
        assert_eq!(
            mise_packages(&pkgs_with_flake),
            vec!["aqua:example/demo-tool".to_string()],
            "a flake package is not a mise token"
        );
    }

    /// Two layers may declare one tool under names of their own, a project and its app for one: it
    /// is equipped and rolled once. Declared otherwise, at another version for one, it stays apart.
    #[test]
    fn mise_packages_names_a_tool_two_layers_declare_alike_once() {
        let named = |name: &str, token: &str| mise_package(name, token, TrustState::Trusted);
        assert_eq!(
            mise_packages(&[
                named("nodejs", "node@lts"),
                named("demo-tool", "aqua:example/demo-tool"),
                named("runtime", "node@lts"),
                named("old-runtime", "node@22"),
            ]),
            ["node@lts", "aqua:example/demo-tool", "node@22"]
        );
    }

    #[test]
    fn flake_packages_returns_only_trusted_flake_refs_by_name() {
        let pkgs = [
            flake_package(
                "flake-tool",
                "github:example/flake-tool#tui",
                TrustState::Trusted,
            ),
            package("node", "nodejs_20", TrustState::Trusted), // a nix package is not a flake ref
            mise_package("other-tool", "other-tool", TrustState::Trusted), // nor a mise token
            flake_package("evil", "github:attacker/x#bin", TrustState::Untrusted), // untrusted: dropped
        ];
        // Trusted `flake:` (name, ref) pairs only, in declaration order; nix, mise, and
        // untrusted are excluded.
        assert_eq!(
            flake_packages(&pkgs),
            vec![(
                "flake-tool".to_string(),
                "github:example/flake-tool#tui".to_string()
            )]
        );
    }

    /// Names the packages a layer carries, so a walk can be asserted as a transcript.
    fn names(pkgs: &[Package]) -> Vec<String> {
        pkgs.iter().map(|p| p.name.clone()).collect()
    }

    /// A three-layer project, baseline plus two apps, each declaring one package of its own.
    fn three_layers() -> crate::config::Resolved {
        let mut cfg = crate::testutil::resolved(vec![], vec![]);
        cfg.packages = vec![package("base", "pkgs.base", TrustState::Trusted)];
        for app in ["alpha", "beta"] {
            let mut a = crate::testutil::app_with(vec![]);
            a.packages = vec![package(app, &format!("pkgs.{app}"), TrustState::Trusted)];
            cfg.apps.insert(app.into(), a);
        }
        cfg
    }

    /// A selector changes which layers roll, never which layers are visited.
    ///
    /// Asserted as a transcript rather than as two counts, because both halves are load-bearing and
    /// they fail in opposite directions. A layer dropped from the walk shrinks the prune universe a
    /// caller builds from the same pass, and a lock pruned against a narrowed universe forgets every
    /// pin the selected app did not declare. A layer that rolls when it should not advances a pin
    /// every other app reads, since the backends sharing this walk keep one lock per project.
    ///
    /// The order is part of the contract: the baseline first, then the apps in name order. Callers
    /// deduplicate on first occurrence, so a different order is a different set of references.
    #[test]
    fn a_selector_changes_which_layers_roll_and_never_which_are_visited() {
        let cfg = three_layers();

        let mut whole = Vec::new();
        walk_roll_layers(&cfg, None, |pkgs, roll| whole.push((names(pkgs), roll)));
        assert_eq!(
            whole,
            vec![
                (vec!["base".to_string()], true),
                (vec!["base".to_string(), "alpha".to_string()], true),
                (vec!["base".to_string(), "beta".to_string()], true),
            ],
            "unnarrowed, every layer is visited and every layer rolls"
        );

        let mut narrowed = Vec::new();
        walk_roll_layers(&cfg, Some("alpha"), |pkgs, roll| {
            narrowed.push((names(pkgs), roll))
        });
        assert_eq!(
            narrowed,
            vec![
                (vec!["base".to_string()], false),
                (vec!["base".to_string(), "alpha".to_string()], false),
                (vec!["alpha".to_string()], true),
                (vec!["base".to_string(), "beta".to_string()], false),
            ],
            "under a selector the same layers are visited, and the only one that rolls is the \
             named app's own layer — the baseline it folds in stays out"
        );

        // A name no app carries selects nothing to roll, and still visits every layer: that is what
        // keeps a typo from shrinking the universe a caller prunes against.
        let mut typo = Vec::new();
        walk_roll_layers(&cfg, Some("nope"), |pkgs, roll| {
            typo.push((names(pkgs), roll))
        });
        assert_eq!(typo.len(), whole.len(), "a typo drops no layer");
        assert!(!typo.iter().any(|(_, roll)| *roll), "a typo rolls nothing");
    }

    /// The count follows the roll set: the named app's own layer alone, and never the baseline.
    ///
    /// Each app is counted on its **own** list rather than on the merged overlay, so a baseline
    /// package is not re-counted once per app. The `mise:` roll counts differently on purpose — its
    /// packages are equipped in-cage from the merged set — and that divergence is why this rule is
    /// asserted here rather than assumed to be the only one.
    #[test]
    fn a_narrowed_count_is_the_named_apps_own_layer_and_never_the_baseline() {
        let cfg = three_layers();
        let seen = std::cell::RefCell::new(Vec::new());
        let counter = |pkgs: &[Package]| {
            seen.borrow_mut().push(names(pkgs));
            pkgs.len()
        };

        assert_eq!(
            count_in_roll_layers(&cfg, None, counter),
            3,
            "unnarrowed, the baseline and each app's own list count once each"
        );
        assert_eq!(
            seen.replace(Vec::new()),
            vec![
                vec!["base".to_string()],
                vec!["alpha".to_string()],
                vec!["beta".to_string()],
            ],
            "no app is counted on its merged overlay, so the baseline is not re-counted per app"
        );

        assert_eq!(
            count_in_roll_layers(&cfg, Some("alpha"), counter),
            1,
            "under a selector only the named app's own layer counts"
        );
        assert_eq!(
            seen.replace(Vec::new()),
            vec![vec!["alpha".to_string()]],
            "the baseline is not even offered to the counter under a selector"
        );

        assert_eq!(
            count_in_roll_layers(&cfg, Some("nope"), counter),
            0,
            "a name no app carries counts nothing"
        );
        assert!(
            seen.borrow().is_empty(),
            "and reaches the counter with no layer at all"
        );
    }
}

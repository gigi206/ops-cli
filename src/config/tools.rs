//! The declared-tool pipeline: turn `[packages]`, `[flakes]`, `[tarball]`, `[deb]`, `[appimage]`
//! and `[binary]` into the resolved package set, and decide what a package value may contain.
//!
//! The fold and the locator grammar stay in one module deliberately. Every validator here exists
//! for a caller in the fold above it — the character set one backend admits is only legible beside
//! the command line the value ends up in — and the two halves cross-reference each other in a dozen
//! places, so separating them would leave each half arguing about the other from a distance.
//!
//! The grammar is the whole barrier on the fetching backends: a locator is interpolated into a
//! generated derivation or into a fetch, so a value admitted here is one sbx will act on. Each
//! validator therefore refuses by default and admits a named character set, and every URL derived
//! from a locator is re-validated through the same predicate rather than trusted for its source.

use super::*;

/// Warn about any `mise:nix:<pkg>` package. Routing `nix:` content through the mise backend pins the
/// install record app-global (Lane-1 `mise use -g`, so a global app's declared `mise:` tool installs
/// once and is shared) while the built store path is per-project — so the record and content misalign
/// across projects, the same failure the per-project mise split fixes for `nix:`-via-mise self-equips.
/// The fix is a plain `nix:<pkg>`, which is host-provisioned and seeded into each project's store,
/// per-project-aligned by construction — so this warns rather than rerouting. Trusted-only: a withheld
/// package never equips, so it stays silent. `source` prefixes the message (e.g. `` `app <name> ` ``).
pub(super) fn warn_mise_nix_packages(
    source: &str,
    packages: &[Package],
    warnings: &mut Vec<String>,
) {
    for pkg in packages {
        if pkg.state != TrustState::Trusted {
            continue;
        }
        if let Backend::Mise(token) = &pkg.backend
            && let Some(attr) = token.strip_prefix("nix:")
        {
            warnings.push(format!(
                    "{source}package `{}` uses `mise:nix:{attr}`: for a global app its install record \
                     is pinned app-global while its `/nix` store path is per-project, so it misaligns \
                     across projects — declare it as `nix:{attr}` (host-provisioned, \
                     per-project-aligned) instead",
                    pkg.name
                ));
        }
    }
}

/// The packages of the layers below, each found by its name, for the layer being folded onto them.
///
/// Found by an index and not by a search: every command folds the packages a project declares,
/// approved or not, and a file of a megabyte holds tens of thousands. The index is built at the first
/// name asked for, so a layer that declares no package costs nothing here.
pub(super) struct Folding<'a> {
    packages: &'a mut Vec<Package>,
    at: Option<std::collections::HashMap<String, usize>>,
}

impl<'a> Folding<'a> {
    pub(super) fn onto(packages: &'a mut Vec<Package>) -> Self {
        Self { packages, at: None }
    }

    /// Where each package stands, by its name.
    fn index(&mut self) -> &mut std::collections::HashMap<String, usize> {
        let packages = &self.packages;
        self.at.get_or_insert_with(|| {
            let at = packages.iter().enumerate();
            at.map(|(at, p)| (p.name.clone(), at)).collect()
        })
    }

    /// The package named `name`, of this layer or of one below.
    fn named(&mut self, name: &str) -> Option<&mut Package> {
        let at = *self.index().get(name)?;
        self.packages.get_mut(at)
    }

    /// Whether a layer in `state` declaring `name` would take the place of a package a trusted layer
    /// supplied: the integrity-of-intent guard `cmd` has, applied to a tool.
    ///
    /// The launch withholds an untrusted package, so an override would never run the project's own
    /// attribute; it would leave the cage without the tool. An untrusted layer may still add a name
    /// no trusted layer uses, and a trusted one overrides whatever is below it.
    pub(super) fn overrides_trusted(&mut self, name: &str, state: TrustState) -> bool {
        state != TrustState::Trusted
            && self
                .named(name)
                .is_some_and(|p| p.state == TrustState::Trusted)
    }

    /// Set the package named `name` to `backend` with the supplying layer's trust, overriding an
    /// existing entry so a later layer wins while preserving declaration order.
    pub(super) fn upsert(
        &mut self,
        name: String,
        backend: Backend,
        state: TrustState,
        decor: Decoration,
    ) {
        match self.named(&name) {
            Some(slot) => {
                slot.backend = backend;
                slot.state = state;
                // A layer that re-declares a package re-declares its decoration too — what it is
                // patched against, and which file inside it is the program: both belong to the
                // declaration, so neither outlives it. The layering paths therefore hand over an
                // empty one and `apply_prebuilt_decor` fills it from this layer's own table right
                // after; merging a resolved app package hands over that package's own, which is
                // already resolved and must survive the merge.
                slot.libs = decor.libs;
                slot.main = decor.main;
            }
            None => {
                let last = self.packages.len();
                self.index().insert(name.clone(), last);
                self.packages.push(Package {
                    name,
                    backend,
                    state,
                    libs: decor.libs,
                    main: decor.main,
                });
            }
        }
    }
}

/// Fold a layer's packages into `out`, validating the label and parsing the value's
/// mandatory backend prefix, stamping each with whether its source layer is trusted. A
/// later layer overrides an earlier one at the same name, so a project can pin a tool
/// the global set named, unless the project is untrusted and the tool is trusted
/// ([`Folding::overrides_trusted`]). Nothing else is dropped for trust here — that belongs to the
/// launcher. A malformed label, or a value with no `nix:`/`mise:`
/// prefix, *is* dropped (with a warning): it could never realise, and a label names an
/// on-disk path — fail-closed, never a silent mis-route.
#[allow(clippy::too_many_arguments)]
pub(super) fn apply_packages(
    out: &mut Vec<Package>,
    warnings: &mut Vec<String>,
    source: &str,
    folded: &load::FoldOrigin,
    packages: BTreeMap<String, String>,
    state: TrustState,
    allow_insecure_http: bool,
) {
    let mut out = Folding::onto(out);
    for (name, value) in packages {
        let origin = folded.label(source, load::Folded::Package, &name);
        let source: &str = &origin;
        if !is_valid_package_name(&name) {
            warnings.push(format!("{source}: {}", unusable_name("package", &name)));
            continue;
        }
        if out.overrides_trusted(&name, state) {
            refuse_untrusted(
                warnings,
                source,
                &format!("package `{name}` override of a trusted package"),
                state,
            );
            continue;
        }
        let backend = match parse_backend(&value, allow_insecure_http) {
            Ok(b) => b,
            Err(reason) => {
                warnings.push(format!("{source}: ignoring package `{name}`: {reason}"));
                continue;
            }
        };
        out.upsert(name, backend, state, Decoration::default());
    }
}

/// The warnings of the load for the `[packages]` entries it drops whatever is written beside them,
/// through [`apply_packages`] itself: what a write is refused for. Two values another key settles
/// are left to the load: a `<backend>:resolve`, whose command is in a table of its own, and a
/// plaintext source, which `allow_insecure_http` admits from any layer.
pub(super) fn packages_dropped(packages: &BTreeMap<String, String>) -> Vec<String> {
    let judged = packages
        .iter()
        .filter(|(name, value)| !is_valid_package_name(name) || !is_resolve_sentinel(value))
        .map(|(name, value)| (name.clone(), value.clone()))
        .collect();
    let mut dropped = Vec::new();
    apply_packages(
        &mut Vec::new(),
        &mut dropped,
        "",
        &load::FoldOrigin::NONE,
        judged,
        TrustState::Trusted,
        true,
    );
    dropped
}

/// Absorb one layer's `accepts_fresh_releases` into the accumulating list, trusted-only.
///
/// Separate from [`apply_tools`] rather than a thirteenth parameter on it: that function turns declared
/// locators into [`Package`]s, and this list names packages instead of declaring them. Gated the way
/// every security field is, because lifting a freshness delay is a supply-chain decision and an
/// untrusted layer may not make it for the layers above.
///
/// Deduplicated on the way in, so an app and the bundle it consumes may name the same package
/// without the value reaching mise twice.
///
/// A name no declared package carries is kept in silence, since the package may be another layer's.
/// One that no package can carry ([`is_valid_package_name`]) exempts nothing wherever it is
/// written, so it is dropped with a warning: the delay its author meant to lift still holds, and
/// the roll it leaves without a version says nothing of why.
pub(super) fn apply_fresh_releases(
    into: &mut Vec<String>,
    warnings: &mut Vec<String>,
    source: &str,
    folded: &load::FoldOrigin,
    names: Vec<String>,
    state: TrustState,
) {
    if names.is_empty() {
        return;
    }
    if state != TrustState::Trusted {
        refuse_untrusted(warnings, source, "`accepts_fresh_releases`", state);
        return;
    }
    let mut valid = Vec::with_capacity(names.len());
    for name in names {
        if !is_valid_package_name(&name) {
            let source = folded.label(source, load::Folded::FreshRelease, &name);
            warnings.push(format!(
                "{source}: ignoring `accepts_fresh_releases` entry `{name}` — it names a package \
                 as `[packages]` does, in letters, digits, `_`, `-` and `.`"
            ));
            continue;
        }
        valid.push(name);
    }
    fspolicy::union_entries(into, valid);
}

/// Fold a layer's `[packages]` and `[flakes]` into `out` as one tool set, upserting by name.
///
/// Packages are applied first, then inline flakes, so a name declared in both — a config mistake —
/// resolves to the `[flakes]` inline source, and the collision is warned rather than silently
/// last-winning. A `<name> = "<backend>:resolve"` entry is a `[packages]` declaration for both
/// halves of that rule: it is read for the collision before the sentinels are taken out, and a
/// colliding name is then skipped by the resolver pass, which runs after the flakes.
///
/// `state` gates both exactly like [`apply_packages`], so an
/// untrusted project's inline flake is stamped untrusted (withheld at launch) and cannot override
/// a trusted app's tool. The collision check is per-layer, so a *legitimate* cross-layer override
/// (a project flake replacing a global package of the same name) does not trip it — the two sit in
/// different `apply_tools` calls.
#[allow(clippy::too_many_arguments)]
pub(super) fn apply_tools(
    out: &mut Vec<Package>,
    warnings: &mut Vec<String>,
    source: &str,
    folded: &load::FoldOrigin,
    mut packages: BTreeMap<String, String>,
    flakes: BTreeMap<String, RawInlineFlake>,
    tarball: BTreeMap<String, RawResolve>,
    deb: BTreeMap<String, RawResolve>,
    appimage: BTreeMap<String, RawResolve>,
    binary: BTreeMap<String, RawResolve>,
    state: TrustState,
    allow_insecure_http: bool,
) {
    // A `<name> = "tarball:resolve"` / `"deb:resolve"` / `"appimage:resolve"` entry is a sentinel, not
    // a real backend locator: pull each out of the ordinary packages before `apply_packages` (which
    // would reject the bare prefix) and hand the names to `apply_resolvers`, which binds each to its
    // `[tarball.<name>]` / `[deb.<name>]` / `[appimage.<name>]` table.
    let prebuilt = PREBUILT.iter().zip([tarball, deb, appimage, binary]);
    let backends: Vec<(&Prebuilt, BTreeMap<String, RawResolve>)> = prebuilt.collect();
    let declared: BTreeSet<String> = packages.keys().chain(flakes.keys()).cloned().collect();
    let mut resolve_names: Vec<BTreeSet<String>> = backends
        .iter()
        .map(|(backend, _)| backend.resolved(&packages))
        .collect();
    packages.retain(|_, value| !is_resolve_sentinel(value));

    // The collision is read from every name the layer declared under `[packages]`, the sentinel
    // entries the `retain` above just pulled out included: a `<name> = "<backend>:resolve"` is a
    // `[packages]` declaration like any other, and one colliding with a `[flakes]` table went
    // unreported because this loop ran over what was left.
    for name in packages.keys().chain(resolve_names.iter().flatten()) {
        if flakes.contains_key(name) {
            let source = folded.label(source, load::Folded::Package, name);
            warnings.push(displaced_by_flake(&source, name));
        }
    }
    // And the name is withheld from the resolver pass, which runs after `apply_flakes` and would
    // otherwise upsert over the inline flake the warning just said is used. Which names were
    // withheld is kept, because the `[<label>.<name>]` table has to go with its name: the pass
    // reads the tables, and one whose name it no longer knows is reported as a `[packages]` entry
    // the author never wrote — beside the collision warning that just quoted that same entry.
    let withheld: Vec<BTreeSet<String>> = resolve_names
        .iter_mut()
        .map(|names| {
            let colliding: BTreeSet<String> = names
                .iter()
                .filter(|name| flakes.contains_key(*name))
                .cloned()
                .collect();
            names.retain(|name| !colliding.contains(name));
            colliding
        })
        .collect();
    apply_packages(
        out,
        warnings,
        source,
        folded,
        packages,
        state,
        allow_insecure_http,
    );
    apply_flakes(out, warnings, source, folded, flakes, state);
    // Each table is cloned rather than moved: `apply_resolvers` consumes it, and the `libs` pass
    // below reads the same table after every package is in `out`.
    for (((backend, tables), names), colliding) in
        backends.iter().zip(&resolve_names).zip(&withheld)
    {
        let mut tables = tables.clone();
        tables.retain(|name, _| !colliding.contains(name));
        apply_resolvers(out, warnings, source, folded, tables, names, state, backend);
    }
    // A second pass, after the packages exist, since the table's fields decorate a package rather
    // than declaring one: the table they come from may pair with either declaration form, so both
    // must already be in `out`.
    //
    // A name withheld from the resolver pass is **not** withheld here, and the two are not the same
    // case. The resolver pass no longer knows the name, so it reports the sentinel as a `[packages]`
    // entry the author never wrote — a claim the collision warning above it contradicts. This pass
    // still finds the name: the inline flake holds it. What it says about a table left beside that
    // flake is true, that `libs`/`main` decorate a prebuilt package and this one is a flake, and
    // withholding it drops the only word the author gets that their field was ignored. It also
    // reads alike for both declaration forms, where withholding covered the sentinel alone.
    let mut out = Folding::onto(out);
    for (backend, tables) in &backends {
        apply_prebuilt_decor(
            &mut out, warnings, source, folded, tables, &declared, backend, state,
        );
    }
}

/// What the load reads one prebuilt backend by. One row each ([`PREBUILT`]), rather than each step
/// fanned out four times: a fifth backend is a row there, and what it needs cannot be added to one
/// step and forgotten in another.
pub(super) struct Prebuilt {
    /// The `[packages]` value that says the command that finds it is in a table of its own.
    sentinel: &'static str,
    /// What its table is written under, `[<label>.<name>]`, and its locators start with.
    label: &'static str,
    /// Its table among what a bundle folds into an app.
    field: load::ResolverTable,
    /// The backend a `resolve` command builds.
    from_command: fn(Vec<String>) -> Backend,
}

impl Prebuilt {
    /// The names `packages` declares by the sentinel.
    fn resolved(&self, packages: &BTreeMap<String, String>) -> BTreeSet<String> {
        let resolved = packages.iter().filter(|(_, value)| *value == self.sentinel);
        resolved.map(|(name, _)| name.clone()).collect()
    }
}

/// The prebuilt backends, in the order their tables are given to [`apply_tools`].
pub(super) const PREBUILT: [Prebuilt; 4] = [
    Prebuilt {
        sentinel: TARBALL_RESOLVE_SENTINEL,
        label: "tarball",
        field: load::Folded::Tarball,
        from_command: |command| Backend::TarballResolve { command },
    },
    Prebuilt {
        sentinel: DEB_RESOLVE_SENTINEL,
        label: "deb",
        field: load::Folded::Deb,
        from_command: |command| Backend::DebResolve { command },
    },
    Prebuilt {
        sentinel: APPIMAGE_RESOLVE_SENTINEL,
        label: "appimage",
        field: load::Folded::AppImage,
        from_command: |command| Backend::AppImageResolve { command },
    },
    Prebuilt {
        sentinel: BINARY_RESOLVE_SENTINEL,
        label: "binary",
        field: load::Folded::Binary,
        from_command: |command| Backend::BinaryResolve { command },
    },
];

/// The tables of the prebuilt backends, by the label each is written under, in the order of
/// [`PREBUILT`].
pub(super) type PrebuiltTables<'a> = [(&'static str, &'a BTreeMap<String, RawResolve>); 4];

/// The [`PrebuiltTables`] of `$raw`, a layer, an app or a bundle: each spells them alike.
macro_rules! prebuilt_tables {
    ($raw:expr) => {
        [
            ("tarball", &$raw.tarball),
            ("deb", &$raw.deb),
            ("appimage", &$raw.appimage),
            ("binary", &$raw.binary),
        ]
    };
}
pub(super) use prebuilt_tables;

/// The warning for a `[packages]` entry a `[flakes]` table of its name takes the place of.
fn displaced_by_flake(source: &str, name: &str) -> String {
    format!(
        "{source}: `{name}` is declared as both a [packages] entry and a [flakes] table; the \
         [flakes] inline source is used"
    )
}

/// The warnings of the load for the `[flakes]` tables it drops, through [`apply_flakes`] itself:
/// what a write is refused for.
pub(super) fn flakes_dropped(flakes: &BTreeMap<String, RawInlineFlake>) -> Vec<String> {
    let mut dropped = Vec::new();
    let none = &load::FoldOrigin::NONE;
    let (flakes, trusted) = (flakes.clone(), TrustState::Trusted);
    apply_flakes(&mut Vec::new(), &mut dropped, "", none, flakes, trusted);
    dropped
}

/// The warnings of the load for what it ignores of the `[<label>.<name>]` tables of a prebuilt
/// backend whatever package they stand beside, through [`apply_tools`] itself: what a write is
/// refused for. Each is read beside the `<label>:resolve` of its name, and beside a command when it
/// has none yet: which of the two is missing is a note's to say ([`tools_left_out`]), and whether a
/// package of another layer is the one a `libs` or a `main` speaks of is the load's.
pub(super) fn prebuilt_dropped(label: &str, tables: &BTreeMap<String, RawResolve>) -> Vec<String> {
    let mut whole = tables.clone();
    for table in whole.values_mut().filter(|t| t.resolve.is_empty()) {
        table.resolve.push("program".to_string());
    }
    let named = |name: &String| (name.clone(), format!("{label}:resolve"));
    let packages = whole.keys().map(named).collect();
    let mut of = |backend: &Prebuilt| match backend.label == label {
        true => std::mem::take(&mut whole),
        false => BTreeMap::new(),
    };
    let [tarball, deb, appimage, binary] = PREBUILT.each_ref().map(&mut of);
    let mut dropped = Vec::new();
    apply_tools(
        &mut Vec::new(),
        &mut dropped,
        "",
        &load::FoldOrigin::NONE,
        packages,
        BTreeMap::new(),
        tarball,
        deb,
        appimage,
        binary,
        TrustState::Trusted,
        true,
    );
    dropped
}

/// The warnings of the load for the tools of `source` it leaves out over what stands beside them
/// in the layer: a `<backend>:resolve` with no command, a command with no such package, and a
/// package a flake takes the place of. What a write that leaves the layer so is told, since each is
/// written one key at a time. A table that only decorates is not among them: the package can be
/// another layer's.
pub(super) fn tools_left_out(
    source: &str,
    packages: &BTreeMap<String, String>,
    flakes: &BTreeMap<String, RawInlineFlake>,
    prebuilt: &PrebuiltTables<'_>,
) -> Vec<String> {
    let displaced = packages.keys().filter(|name| flakes.contains_key(*name));
    let mut left_out: Vec<String> = displaced
        .map(|name| displaced_by_flake(source, name))
        .collect();
    for (backend, (_, tables)) in PREBUILT.iter().zip(prebuilt) {
        let mut names = backend.resolved(packages);
        names.retain(|name| !flakes.contains_key(name));
        let mut tables = (*tables).clone();
        tables.retain(|name, _| !(packages.contains_key(name) && flakes.contains_key(name)));
        apply_resolvers(
            &mut Vec::new(),
            &mut left_out,
            source,
            &load::FoldOrigin::NONE,
            tables,
            &names,
            TrustState::Trusted,
            backend,
        );
    }
    left_out
}

/// Attach a `[<label>.<name>]` table's decoration to the package it names: `libs`, the extra nixpkgs
/// attributes that package's ELFs are autoPatchelf'd against on top of the built-in
/// Electron/Chromium set, and `main`, which file inside the artefact is the program.
///
/// Separate from [`apply_resolvers`] because both fields decorate a package instead of declaring
/// one: they apply to both declaration forms (a fixed URL, a `github:` locator, or the `resolve`
/// sentinel), so this runs once every package of this layer is in `out`. Both are interpolated into
/// the generated derivation, so each passes a barrier of its own — a library name the same charset
/// barrier as a `nix:` attribute, `main` a path barrier — and an invalid value is dropped on its own
/// rather than voiding the rest. A field the table does not write leaves the package what the layer
/// below decorated it with. A table naming a package no layer declared, or one whose backend is not
/// this prebuilt backend, is warned about — both are config mistakes whose silent form would be a
/// package built against the wrong library set, or wrapped around the wrong program. One whose
/// package is among the `declared` of this layer, and was left out, is not: the warning about the
/// declaration says what to mend.
#[allow(clippy::too_many_arguments)]
fn apply_prebuilt_decor(
    out: &mut Folding<'_>,
    warnings: &mut Vec<String>,
    source: &str,
    folded: &load::FoldOrigin,
    tables: &BTreeMap<String, RawResolve>,
    declared: &BTreeSet<String>,
    backend: &Prebuilt,
    state: TrustState,
) {
    let (label, field) = (backend.label, backend.field);
    for (name, raw) in tables {
        if raw.libs.is_empty() && raw.main.is_empty() {
            continue;
        }
        let wrote = |part: load::ResolverField| folded.label(source, field(part), name);
        let (of_libs, of_main) = (
            wrote(load::ResolverField::Libs),
            wrote(load::ResolverField::Main),
        );
        let origin = wrote(load::ResolverField::Table);
        let source: &str = &origin;
        // One word for both fields in every message below, so a table carrying the two is not
        // reported twice under two names for the same mistake.
        let what = match (raw.libs.is_empty(), raw.main.is_empty()) {
            (false, true) => "`libs`",
            (true, false) => "`main`",
            _ => "`libs`/`main`",
        };
        let table = super::table_header(label, name);
        let Some(slot) = out.named(name) else {
            if !declared.contains(name) {
                warnings.push(format!(
                    "{source}: ignoring {what} in {table} — no `{name}` in [packages]"
                ));
            }
            continue;
        };
        if slot.backend.label() != label {
            warnings.push(format!(
                "{source}: ignoring {what} in {table} — `{name}` is a `{}` package, and \
                 they only apply to a prebuilt one",
                slot.backend.label()
            ));
            continue;
        }
        // An untrusted layer may not re-patch a trusted tool against a library set of its choosing,
        // exactly as it may not replace the tool itself. It is refused here because it is stamped
        // nowhere: every other contribution an untrusted layer makes carries its `state`, and
        // `Kind::packages`/`Kind::resolve_packages` withhold what is not `Trusted`. `libs` declares
        // nothing, so it would mutate `slot.libs` in place and leave `slot.state` alone, and the
        // package would be provisioned with the layer's list as the `buildInputs` its ELFs are
        // autoPatchelf'd against.
        if state != TrustState::Trusted && slot.state == TrustState::Trusted {
            refuse_untrusted(
                warnings,
                source,
                &format!("{what} in {table} — it decorates a trusted package"),
                state,
            );
            continue;
        }
        // Two reasons to drop one, and they do not read alike to whoever wrote the field: a
        // character that has no business in an attribute at all, and one that is legal in an
        // attribute but not where this list is written.
        let mut valid = Vec::with_capacity(raw.libs.len());
        for attr in raw.libs.iter().cloned() {
            if !is_attr_path(&attr) {
                warnings.push(format!(
                    "{of_libs}: ignoring invalid library attribute `{attr}` in {table}"
                ));
            } else if !is_written_nix_attr(&attr) {
                warnings.push(format!(
                    "{of_libs}: ignoring library attribute `{attr}` in {table} — this list \
                     is written into the generated derivation, where nix reads its `+` as the \
                     addition operator rather than as part of a name"
                ));
            } else {
                valid.push(attr);
            }
        }
        // A list none of whose entries can be used says nothing of what the package needs, so it
        // takes nothing from the one it would replace, as a `main` that cannot be used does not.
        if !valid.is_empty() {
            slot.libs = valid;
        } else if !raw.libs.is_empty() && !slot.libs.is_empty() {
            warnings.push(format!(
                "{of_libs}: no entry of `libs` in {table} can be used, so the package keeps the \
                 list already declared for it"
            ));
        }

        if raw.main.is_empty() {
            continue;
        }
        // `binary:` downloads the program itself and installs it under the `[packages]` key, so it
        // runs no launcher search and has nothing for `main` to answer. Named rather than accepted
        // and ignored: a field that silently does nothing reads as a setting that did not work.
        if label == "binary" {
            warnings.push(format!(
                "{of_main}: ignoring `main` in {table} — a `binary:` download is the \
                 program, so there is no archive to name a file in"
            ));
            continue;
        }
        if !is_safe_archive_path(&raw.main) {
            warnings.push(format!(
                "{of_main}: ignoring `main` in {table} — `{}` is not a plain relative path \
                 inside the archive (no leading `/`, no `..`, and only letters, digits and \
                 `. _ - + /`), and it is written into the generated derivation's shell",
                raw.main
            ));
            continue;
        }
        slot.main = raw.main.clone();
    }
}

/// Whether `path` may be spliced into the install phase's shell as a location inside the unpacked
/// archive: a plain relative path, and nothing that could leave it or end the word it sits in.
///
/// Three separate refusals, and each is load-bearing for a different reason. An **absolute** path
/// would name a location outside the archive, which is not a thing the archive's own author gets to
/// pick. A `..` segment is the same escape spelled relatively, and an empty segment (`a//b`, or a
/// trailing slash) is how one hides. The **charset** is the third: this value lands inside a
/// double-quoted word in a shell snippet that itself sits inside a nix string, so a quote, a `$`, a
/// backtick or a newline would not merely name the wrong file, it would end the word and run
/// something. Admitting a named set rather than refusing a blacklist is what keeps that true when
/// either language grows a new metacharacter.
fn is_safe_archive_path(path: &str) -> bool {
    if path.is_empty() || path.starts_with('/') {
        return false;
    }
    if path
        .split('/')
        .any(|seg| seg.is_empty() || seg == "." || seg == "..")
    {
        return false;
    }
    path.chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '+' | '/'))
}

/// Bind each `<name> = "<label>:resolve"` sentinel to its `[<label>.<name>]` table, folding it into
/// `out` as what `backend` builds from the command. Shared by the four forms, which differ only in
/// what a [`Prebuilt`] says. Modelled on [`apply_flakes`]: a malformed name, an empty `resolve`
/// command, or an untrusted override of a trusted tool is dropped with a warning (fail-closed).
/// Both mismatch directions are warned loudly so a half-declared package never silently vanishes: a
/// `[<label>.<name>]` table with no matching sentinel is ignored (the sentinel is the opt-in that
/// keeps `[packages]` the canonical tool list), and a sentinel with no table cannot resolve. Trust
/// is *recorded*, not enforced here — the launcher withholds an untrusted resolver package and
/// **never runs its command**.
#[allow(clippy::too_many_arguments)]
pub(super) fn apply_resolvers(
    out: &mut Vec<Package>,
    warnings: &mut Vec<String>,
    source: &str,
    folded: &load::FoldOrigin,
    tables: BTreeMap<String, RawResolve>,
    resolve_names: &BTreeSet<String>,
    state: TrustState,
    backend: &Prebuilt,
) {
    let (label, sentinel, field) = (backend.label, backend.sentinel, backend.field);
    // Which sentinels actually have a `[<label>.<name>]` table (valid or not) — so the no-table
    // warning below fires only for a truly-orphan sentinel, never a second time for one whose table
    // was present but rejected above.
    let table_names: BTreeSet<String> = tables.keys().cloned().collect();
    let mut out = Folding::onto(out);
    for (name, raw) in tables {
        // What is wrong with a `resolve` is the file's that wrote it, and its absence the table's.
        let part = match raw.resolve.is_empty() {
            true => load::ResolverField::Table,
            false => load::ResolverField::Resolve,
        };
        let origin = folded.label(source, field(part), &name);
        let source: &str = &origin;
        let table = super::table_header(label, &name);
        if !resolve_names.contains(&name) {
            // A table carrying only a decoration is not a resolver declaration at all: it decorates
            // a package declared with a fixed URL or a `github:` locator, and `apply_prebuilt_decor`
            // is what reads it. Only a table that meant to resolve is a mistake here, and one that
            // sets nothing, which a sentinel would not mend.
            let decorates = !raw.libs.is_empty() || !raw.main.is_empty();
            if raw.resolve.is_empty() && !decorates {
                warnings.push(format!(
                    "{source}: ignoring {table} — it sets nothing: its `resolve`, `libs` and \
                     `main` are each empty or left out"
                ));
            } else if !raw.resolve.is_empty() {
                // A table that carries a decoration beside `resolve` keeps it: `libs` and `main`
                // are `apply_prebuilt_decor`'s to read, and it says itself what becomes of them.
                // So the warning names the one field ignored here, rather than the whole table
                // while its `libs` decorate a package declared with a fixed URL.
                let what = if decorates {
                    format!("`resolve` in {table}")
                } else {
                    table
                };
                warnings.push(format!(
                    "{source}: ignoring {what} — no matching `{} = \"{sentinel}\"` in [packages]",
                    super::shown_key(&name)
                ));
            }
            continue;
        }
        if !is_valid_package_name(&name) {
            warnings.push(format!("{source}: {}", unusable_name(label, &name)));
            continue;
        }
        if out.overrides_trusted(&name, state) {
            refuse_untrusted(
                warnings,
                source,
                &format!("{label} resolver `{name}` override of a trusted package"),
                state,
            );
            continue;
        }
        if raw.resolve.iter().all(|a| a.trim().is_empty()) {
            warnings.push(format!(
                "{source}: ignoring {table}: the `resolve` command is empty"
            ));
            continue;
        }
        out.upsert(
            name,
            (backend.from_command)(raw.resolve),
            state,
            Decoration::default(),
        );
    }
    // A sentinel with no `[<label>.<name>]` table at all can never resolve — warn rather than
    // silently drop the package (a sentinel whose table was present but invalid was already warned).
    for name in resolve_names {
        let origin = folded.label(source, load::Folded::Package, name);
        let source: &str = &origin;
        if !table_names.contains(name) {
            warnings.push(format!(
                "{source}: ignoring package `{name}`: `{sentinel}` needs a `{}` table declaring a \
                 `resolve` command",
                super::table_header(label, name)
            ));
        }
    }
}

/// Fold a layer's inline flakes (`[flakes.<name>]`) into `out` as [`Backend::FlakeInline`] tools,
/// stamping each with whether its source layer is trusted. Modelled on [`apply_packages`]: a
/// malformed name, an empty `flake` body, or an invalid output attribute is dropped with a warning
/// (fail-closed — a name keys an on-disk path and an empty flake could never build), and the
/// [`Folding::overrides_trusted`] guard refuses an untrusted override of a trusted tool. The default
/// output attribute is `default`. Trust is *recorded*, not enforced here — the launcher withholds
/// an untrusted inline flake, exactly as for `flake:`.
pub(super) fn apply_flakes(
    out: &mut Vec<Package>,
    warnings: &mut Vec<String>,
    source: &str,
    folded: &load::FoldOrigin,
    flakes: BTreeMap<String, RawInlineFlake>,
    state: TrustState,
) {
    let mut out = Folding::onto(out);
    for (name, raw) in flakes {
        let origin = folded.label(source, load::Folded::Flake, &name);
        let source: &str = &origin;
        if !is_valid_package_name(&name) {
            warnings.push(format!("{source}: {}", unusable_name("flake", &name)));
            continue;
        }
        if out.overrides_trusted(&name, state) {
            refuse_untrusted(
                warnings,
                source,
                &format!("inline flake `{name}` override of a trusted package"),
                state,
            );
            continue;
        }
        let content = raw.flake;
        if content.trim().is_empty() {
            warnings.push(format!(
                "{source}: ignoring inline flake `{name}`: the `flake` field is empty"
            ));
            continue;
        }
        let attr = raw.attr.unwrap_or_else(|| "default".to_string());
        if !is_valid_attr(&attr) {
            warnings.push(format!(
                "{source}: ignoring inline flake `{name}`: invalid output attribute `{attr}`"
            ));
            continue;
        }
        out.upsert(
            name,
            Backend::FlakeInline { content, attr },
            state,
            Decoration::default(),
        );
    }
}

/// Parse a `[packages]` value into its [`Backend`] from the mandatory prefix. `nix:<attr>`
/// routes to host-side nixpkgs provisioning, `mise:<token>` to the in-cage mise equip,
/// `flake:<ref>` to a host-side `nix build` of an arbitrary flake; a value with no recognized
/// prefix is rejected (there is no bare form, so the backend is always explicit). The part
/// after `mise:` is the full mise token — including a `nix:`-prefixed nixhub token
/// (`mise:nix:<pkg>`), which is mise's concern, not a third nix code path here. `flake:` is
/// matched before `nix:` only by being a distinct prefix; the two never overlap.
pub(super) fn parse_backend(value: &str, allow_insecure_http: bool) -> Result<Backend, String> {
    match classify_backend(value, allow_insecure_http) {
        Ok(backend) => Ok(backend),
        // The refusal names its remedy, but only when that remedy would actually have worked.
        // Each backend's message covers several causes at once (a wrong suffix, a character outside
        // the injection-free set, a plaintext scheme), so appending the hint unconditionally would
        // point a mistyped `.zip` at a switch that does not fix it. Re-asking with the opt-in on
        // answers exactly the question worth answering: was the transport the *only* thing wrong?
        Err(reason) if !allow_insecure_http && classify_backend(value, true).is_ok() => {
            let reference = value.strip_prefix("flake:");
            let transport = reference.and_then(plaintext_transport).unwrap_or("http");
            Err(format!(
                "{reason}. This source is plaintext `{transport}://`, which sbx refuses by \
                 default; set `allow_insecure_http = true` to admit it"
            ))
        }
        Err(reason) => Err(reason),
    }
}

/// [`parse_backend`] without the plaintext hint: the prefix match and per-backend validation.
///
/// Split out so the hint can be decided by asking this function the same question twice.
fn classify_backend(value: &str, allow_insecure_http: bool) -> Result<Backend, String> {
    if let Some(attr) = value.strip_prefix("nix:") {
        if !is_attr_path(attr) {
            return Err(format!("invalid nix attribute `{attr}`"));
        }
        Ok(Backend::Nix(attr.to_string()))
    } else if let Some(token) = value.strip_prefix("mise:") {
        if !is_valid_mise_token(token) {
            return Err(format!("invalid mise token `{token}`"));
        }
        Ok(Backend::Mise(token.to_string()))
    } else if let Some(reference) = value.strip_prefix("flake:") {
        if !is_valid_flake_ref(reference, allow_insecure_http) {
            return Err(format!("invalid flake reference `{reference}`"));
        }
        Ok(Backend::Flake(reference.to_string()))
    } else if value == DEB_RESOLVE_SENTINEL {
        // Checked before the `deb:` strip below, or `deb:resolve` would parse as a `deb:` URL and be
        // rejected as invalid. Bound to its `[deb.<name>]` table by `apply_tools`; reaching here means
        // the table is missing or a context without one (e.g. a one-shot `--config` blob).
        Err(format!(
            "`{DEB_RESOLVE_SENTINEL}` needs a matching `[deb.<name>]` table declaring a \
             `resolve` command"
        ))
    } else if let Some(rest) = value.strip_prefix("deb:") {
        if !is_valid_deb_url(rest, allow_insecure_http)
            && !is_valid_deb_github_locator(rest)
            && !is_valid_deb_apt_locator(rest, allow_insecure_http)
        {
            return Err(format!(
                "invalid deb reference `{rest}` — use an `https://` URL ending in `.deb`, \
                 `github:<owner>/<repo>` to track the latest release's `.deb`, \
                 or `apt:<https-Packages-index-url>` to track an apt repo's latest `.deb`"
            ));
        }
        Ok(Backend::Deb(rest.to_string()))
    } else if value == APPIMAGE_RESOLVE_SENTINEL {
        // Checked before the `appimage:` strip below, or `appimage:resolve` would parse as an
        // `appimage:` URL and be rejected as invalid. Bound to its `[appimage.<name>]` table by
        // `apply_tools`; reaching here means the table is missing or a context without one (e.g. a
        // one-shot `--config` blob).
        Err(format!(
            "`{APPIMAGE_RESOLVE_SENTINEL}` needs a matching `[appimage.<name>]` table declaring a \
             `resolve` command"
        ))
    } else if let Some(rest) = value.strip_prefix("appimage:") {
        if !is_valid_appimage_url(rest, allow_insecure_http) && !is_valid_deb_github_locator(rest) {
            return Err(format!(
                "invalid appimage reference `{rest}` — use an `https://` URL ending in `.AppImage`, \
                 or `github:<owner>/<repo>` to track the latest release's `.AppImage`"
            ));
        }
        Ok(Backend::AppImage(rest.to_string()))
    } else if value == TARBALL_RESOLVE_SENTINEL {
        // The auto-upgrade sentinel is bound to its `[tarball.<name>]` table by `apply_tools`
        // (which strips it before this point), so reaching here means the table is missing or the
        // sentinel was used in a context without one (e.g. a one-shot `--config` blob) — fail closed.
        Err(format!(
            "`{TARBALL_RESOLVE_SENTINEL}` needs a matching `[tarball.<name>]` table declaring a \
             `resolve` command"
        ))
    } else if let Some(rest) = value.strip_prefix("tarball:") {
        if !is_valid_tarball_url(rest, allow_insecure_http) {
            return Err(format!(
                "invalid tarball reference `{rest}` — use an `https://` URL ending in `.tar.gz` \
                 or `.tgz`, or `tarball:resolve` with a `[tarball.<name>]` table"
            ));
        }
        Ok(Backend::Tarball(rest.to_string()))
    } else if value == BINARY_RESOLVE_SENTINEL {
        Err(format!(
            "`{BINARY_RESOLVE_SENTINEL}` needs a matching `[binary.<name>]` table declaring a \
             `resolve` command"
        ))
    } else if let Some(rest) = value.strip_prefix("binary:") {
        if !is_valid_binary_url(rest, allow_insecure_http) {
            return Err(format!(
                "invalid binary reference `{rest}` — use an `https://` URL to the program itself, \
                 or `binary:resolve` with a `[binary.<name>]` table"
            ));
        }
        Ok(Backend::Binary(rest.to_string()))
    } else {
        Err(format!(
            "`{value}` needs a backend prefix — use `nix:<attribute>`, `mise:<token>`, \
             `flake:<ref>`, `deb:<url>` / `deb:github:<owner>/<repo>` / `deb:resolve`, \
             `appimage:<url>` / `appimage:github:<owner>/<repo>` / `appimage:resolve`, \
             `tarball:<url>` / `tarball:resolve`, or `binary:<url>` / `binary:resolve`"
        ))
    }
}

/// The `[packages]` value that opts a package into the auto-upgrade resolver form: it declares the
/// package in `[packages]` (keeping that the canonical tool list) while its `resolve` command lives
/// in a paired `[tarball.<name>]` table. Not a real backend locator — [`apply_tools`] strips it
/// before [`apply_packages`] runs and binds it to the table by name.
pub(super) const TARBALL_RESOLVE_SENTINEL: &str = "tarball:resolve";

/// The `[packages]` value that opts a package into the `deb:` auto-upgrade resolver form — the exact
/// `deb:` analogue of [`TARBALL_RESOLVE_SENTINEL`]. Its `resolve` command lives in a paired
/// `[deb.<name>]` table; [`apply_tools`] strips it before [`apply_packages`] and binds it by name.
pub(super) const DEB_RESOLVE_SENTINEL: &str = "deb:resolve";

/// The `[packages]` value that opts a package into the `appimage:` auto-upgrade resolver form — the
/// exact `appimage:` analogue of [`TARBALL_RESOLVE_SENTINEL`]. Its `resolve` command lives in a
/// paired `[appimage.<name>]` table; [`apply_tools`] strips it before [`apply_packages`] and binds it
/// by name.
pub(super) const APPIMAGE_RESOLVE_SENTINEL: &str = "appimage:resolve";

/// The `[packages]` value that opts a package into the `binary:` auto-upgrade resolver form — the
/// exact `binary:` analogue of [`TARBALL_RESOLVE_SENTINEL`]. Its `resolve` command lives in a paired
/// `[binary.<name>]` table; [`apply_tools`] strips it before [`apply_packages`] and binds it by name.
/// It carries more weight for this backend than for the others: a bare program's URL is
/// version-stamped by construction, so the direct form cannot roll on its own.
const BINARY_RESOLVE_SENTINEL: &str = "binary:resolve";

/// Whether a `[packages]` value says that the table of its name holds the command that finds it,
/// rather than naming a source itself.
pub(super) fn is_resolve_sentinel(value: &str) -> bool {
    PREBUILT.iter().any(|backend| backend.sentinel == value)
}

/// Whether a `[packages]` value names a source of the backend `label`, its `<label>:resolve` form
/// included: the packages a `[<label>.<name>]` table has something to say of.
pub(super) fn is_of_backend(value: &str, label: &str) -> bool {
    value
        .split_once(':')
        .is_some_and(|(prefix, _)| prefix == label)
}

/// The injection-free URL charset every fetched source is held to: the unreserved set plus the
/// sub-delims a real release URL uses, `%` included so a percent-encoded path segment (a vendor's
/// `My%20App.tar.gz`) is accepted. Nothing here can end or escape a shell word or a nix expression,
/// which is what the value is interpolated into: a generated derivation and a
/// `nix store prefetch-file` argument.
///
/// **One definition, five validators**, for the reason [`is_valid_attr`] states about its own
/// charset: two byte-identical copies are how a charset drifts on one path and not the other. It was
/// written out five times before, once per prebuilt backend, so widening it for one of them would
/// have been a change no reader of the other four could see.
///
/// `+` and `=` are in the set for the same reason `%` is: they appear in real release URLs and
/// neither ends a shell word nor a nix string. A semver build metadata suffix is spelled with a
/// `+` (`app_1.2.3+build.1_amd64.deb`), so a project whose upstream publishes one had no way to
/// name the artifact at all — not in a declared URL and not through the asset a `github:` release
/// selects — and `=` joined it on the same grounds. The store name a `prefetch` derives replaces
/// whatever is not a store-name character, and `+` is one.
///
/// A query string stays outside, on purpose: `?` is a glob character to a shell, `&` ends a shell
/// command and `#` opens a comment, and widening the set is a decision taken one character at a
/// time rather than a whole URL grammar at once.
fn is_injection_free_url(url: &str) -> bool {
    url.chars().all(|c| {
        c.is_ascii_alphanumeric()
            || matches!(c, ':' | '/' | '.' | '-' | '_' | '~' | '%' | '+' | '=')
    })
}

/// The transport a fetched package source may carry, returning the URL past its scheme so a caller
/// keeps checking the rest. `https://` is always admissible; `http://` only when the resolved
/// config opted in with [`Resolved::allow_insecure_http`]. A URL that names no host after it is
/// refused, as nothing can be fetched from it.
///
/// One definition for every validator that takes a plain URL, so the opt-in means the same thing
/// wherever it is honored. A `flake:` reference spells its transport inside a scheme of its own and
/// is judged by [`plaintext_transport`].
fn strip_fetch_scheme(url: &str, allow_insecure_http: bool) -> Option<&str> {
    let rest = url.strip_prefix("https://").or_else(|| {
        allow_insecure_http
            .then(|| url.strip_prefix("http://"))
            .flatten()
    })?;
    (!rest.starts_with(['/', ':']) && !rest.is_empty()).then_some(rest)
}

/// Whether `rest`, a URL past its scheme, names a file on its host: a path, and neither the root
/// nor a directory. An archive's suffix does not tell, as a host may end in it
/// (`https://vendor.deb`).
fn names_a_file(rest: &str) -> bool {
    rest.contains('/') && !rest.ends_with('/')
}

/// A `deb:` URL: an `https://` URL to a prebuilt `.deb`. Required to be HTTPS (the fetch is not
/// authenticated beyond TLS, and a `.deb` is executed after autoPatchelf, so a plaintext source is
/// refused — unless [`Resolved::allow_insecure_http`] opted in, see [`strip_fetch_scheme`]) and to
/// end in `.deb` (case-insensitively, as [`is_valid_appimage_url`] matches its own suffix, so a
/// mistyped value is caught and a `.DEB` spelling is not; the character set is the unreserved URL
/// set plus the sub-delims a release URL uses, so the value carries no shell/nix metacharacter —
/// it is interpolated into a generated nix expression and a `nix store prefetch-file` argument,
/// both of which must stay injection-free).
///
/// The case rule is not a preference. `sandbox::prebuilt::select_release_asset` lowercases an
/// asset's name before matching the extension it was asked for, so a release publishing
/// `app_amd64.DEB` is *selected* by the github and resolve forms and would then be refused here —
/// a whole release rejected for the spelling of three characters. (Named rather than linked: that
/// module is private to `sandbox`, so the path does not resolve from this one.)
pub(crate) fn is_valid_deb_url(url: &str, allow_insecure_http: bool) -> bool {
    strip_fetch_scheme(url, allow_insecure_http).is_some_and(|rest| {
        names_a_file(rest)
            && url.to_ascii_lowercase().ends_with(".deb")
            && is_injection_free_url(url)
    })
}

/// An `appimage:` URL: an `https://` URL to a prebuilt `.AppImage`. The sibling of [`is_valid_deb_url`]
/// — required to be HTTPS (the fetch is unauthenticated beyond TLS and the bundle is executed after
/// autoPatchelf, so a plaintext source is refused) and to end in `.AppImage` (case-insensitively, so
/// a `.appimage` spelling is accepted; a mistyped value is caught, not silently built). The character
/// set is the same injection-free URL set, so the value carries no shell/nix metacharacter — it is
/// interpolated into a generated nix expression and a `nix store prefetch-file` argument.
pub(crate) fn is_valid_appimage_url(url: &str, allow_insecure_http: bool) -> bool {
    strip_fetch_scheme(url, allow_insecure_http).is_some_and(|rest| {
        names_a_file(rest)
            && url.to_ascii_lowercase().ends_with(".appimage")
            && is_injection_free_url(url)
    })
}

/// A `binary:` URL: an `https://` URL to the program itself, with no archive around it.
///
/// The sibling of [`is_valid_tarball_url`], minus the extension requirement, and the difference is
/// the point rather than an oversight: a bare executable has no extension to check. What the three
/// archive backends get from their suffix is a typo catch, not a content guarantee — a `.tar.gz`
/// ending proves nothing about the bytes behind it. What actually binds a pin to one artefact is the
/// content hash, which this backend takes exactly like the others.
///
/// So the barrier here is what it always really was: HTTPS (the fetch is unauthenticated beyond TLS
/// and the file is executed after autoPatchelf, so a plaintext source is refused) and the same
/// injection-free character set (including `%`, for a percent-encoded path segment), because the
/// value is interpolated into a generated nix expression and a `nix store prefetch-file` argument.
/// A URL that is only a host is refused: the program is a path on it, never the root.
pub(crate) fn is_valid_binary_url(url: &str, allow_insecure_http: bool) -> bool {
    strip_fetch_scheme(url, allow_insecure_http)
        .is_some_and(|rest| names_a_file(rest) && is_injection_free_url(url))
}

/// A `tarball:` URL: an `https://` URL to a prebuilt application `.tar.gz`/`.tgz`. The sibling of
/// [`is_valid_deb_url`] — required to be HTTPS (the fetch is unauthenticated beyond TLS and the
/// bundle is executed after autoPatchelf, so a plaintext source is refused) and to end in `.tar.gz`
/// or `.tgz` (case-insensitively; a mistyped value is caught, not silently built). The character set
/// is the same injection-free URL set (including `%`, so a percent-encoded space like a vendor's
/// `My%20App.tar.gz` is accepted), so the value carries no shell/nix metacharacter — it is
/// interpolated into a generated nix expression and a `nix store prefetch-file` argument.
pub(crate) fn is_valid_tarball_url(url: &str, allow_insecure_http: bool) -> bool {
    strip_fetch_scheme(url, allow_insecure_http).is_some_and(|rest| {
        let lower = url.to_ascii_lowercase();
        names_a_file(rest)
            && (lower.ends_with(".tar.gz") || lower.ends_with(".tgz"))
            && is_injection_free_url(url)
    })
}

/// A `deb:github:<owner>/<repo>` locator: track the newest GitHub release's linux `.deb` asset,
/// instead of pinning one versioned URL by hand. `owner` and `repo` are restricted to GitHub's
/// identifier set (`[A-Za-z0-9._-]`, exactly two segments, no empty or bare-dot segment), so the
/// value carries no shell/nix metacharacter — it is interpolated into a
/// `https://api.github.com/repos/<owner>/<repo>/releases/latest` request that must stay
/// injection-free, and the asset URL that request returns is re-validated by [`is_valid_deb_url`]
/// before it is fetched or built.
pub(crate) fn is_valid_deb_github_locator(s: &str) -> bool {
    let Some(path) = s.strip_prefix("github:") else {
        return false;
    };
    let mut parts = path.split('/');
    let (Some(owner), Some(repo), None) = (parts.next(), parts.next(), parts.next()) else {
        return false;
    };
    [owner, repo].iter().all(|seg| {
        !seg.is_empty()
            && *seg != "."
            && *seg != ".."
            && seg
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
    })
}

/// A `deb:apt:<packages-url>` locator: track the newest `.deb` in an apt repository's uncompressed
/// `Packages` index, for a vendor apt pool that publishes versioned filenames with no `latest` alias
/// (so a hand-pinned URL goes stale). The `<packages-url>` is an `https://` URL restricted to the
/// same injection-free character set as [`is_valid_deb_url`] (it is interpolated into a
/// `builtins.fetchurl`), but it points at the index, not a `.deb`, so the `.deb` suffix is **not**
/// required. sbx fetches the index, selects the highest version's `.deb`, and **re-validates that
/// derived URL through [`is_valid_deb_url`]** before it is fetched or built — so the remote index
/// cannot inject a bad URL. The index is then checked against the repository's signed `Release`,
/// whose signing key a launch or a roll pins the first time it verifies one, so a later index must
/// be attested by that same key or the resolve is refused. Scope (documented, not a gap): the index
/// must be the **uncompressed** `Packages` (no `.gz`/`.xz` decompression) and sbx expects a
/// **single-application** repo, not a general Debian mirror; a repository that publishes no
/// signed `Release` keeps the TLS-plus-unpack trust level of a direct `deb:` URL, and says so.
pub(crate) fn is_valid_deb_apt_locator(s: &str, allow_insecure_http: bool) -> bool {
    let Some(url) = s.strip_prefix("apt:") else {
        return false;
    };
    strip_fetch_scheme(url, allow_insecure_http).is_some() && is_injection_free_url(url)
}

/// What [`Folding::upsert`] installs on the package beside its declaration: the two fields a
/// `[deb.<name>]` / `[appimage.<name>]` / `[tarball.<name>]` table decorates it with.
///
/// One value rather than two parameters, so the rule that a re-declaration replaces the whole
/// decoration cannot be half-applied by a caller that remembers one field and forgets the other —
/// which is the shape a second decoration would otherwise invite. [`Default`] is the layering
/// paths' answer, and it reads as what it means there: this declaration carries none yet.
#[derive(Default)]
pub(super) struct Decoration {
    /// Extra nixpkgs attributes to autoPatchelf against — the table's `libs`.
    pub(super) libs: Vec<String>,
    /// The program inside the artefact — the table's `main`.
    pub(super) main: String,
}

/// The longest package name accepted, which is the longest nix can build. A store path's name holds
/// at most 211 characters, and the longest one made of a package's is the derivation of an
/// AppImage's unpacked tree, `<name>-0-extracted.drv`.
const PACKAGE_NAME_MAX: usize = 211 - "-0-extracted.drv".len();

/// A package label usable as a single path component (it names a garbage-collection
/// root) and a stable merge key: non-empty, no longer than [`PACKAGE_NAME_MAX`], neither
/// `.` nor `..`, and built only from portable filename characters — so it can never carry
/// a path separator, escape its directory, or collide with a traversal element.
pub(super) fn is_valid_package_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= PACKAGE_NAME_MAX
        && name != "."
        && name != ".."
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
}

/// The load's words for the name of a `what` that [`is_valid_package_name`] refuses.
fn unusable_name(what: &str, name: &str) -> String {
    if name.chars().count() > PACKAGE_NAME_MAX {
        return format!(
            "ignoring {what} name `{name}` — it is longer than {PACKAGE_NAME_MAX} characters"
        );
    }
    format!("ignoring malformed {what} name `{name}`")
}

/// A nixpkgs attribute path: a dotted chain of attribute names (e.g.
/// `python3Packages.requests`). Restricted to the characters a real attribute uses
/// so a declared value can never widen into a different flake reference or smuggle
/// shell- or flake-significant characters, even though it is passed to nix as a
/// single argument.
///
/// **This charset is the whole barrier on one path.** `[packages]` and `[plugin.<name>] programs`
/// both feed it, and the unfree provisioning branch composes its `--expr` by interpolating the
/// attribute into a nix expression ([`crate::store::provision_unfree`]); the free branch passes
/// `{flake_ref}#{attr}` positionally and does not. So the characters that would end or escape that
/// interpolation — `{`, `}`, `\`, a newline, a quote — are refused here and pinned by
/// `package_name_and_attribute_validators`, which is where a widening of this set has to argue with
/// a test rather than pass unnoticed.
///
/// One definition, shared with the nixhub path, which validates the attribute it reads from a third
/// party before it becomes a flake reference. Two byte-identical copies is how a charset drifts on
/// one path and not the other.
pub(crate) fn is_valid_attr(attr: &str) -> bool {
    !attr.is_empty()
        && attr
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | '+'))
}

/// [`is_valid_attr`], with a name between each of its dots: what an attribute has to be to be
/// written into a nix expression. As an argument, `<flakeref>#.<attr>` is a form of nix's own,
/// which selects from the outputs themselves.
pub(crate) fn is_attr_path(attr: &str) -> bool {
    is_valid_attr(attr) && attr.split('.').all(|name| !name.is_empty())
}

/// An attribute sbx writes **into a nix expression** ([`nix_attr_path`]), as opposed to one handed
/// to nix positionally as `<flakeref>#<attr>`.
///
/// [`is_valid_attr`] admits `+`, and that is right for the callers that pass an attribute as an
/// argument: a flake output name carrying one reaches nix as argv and never meets its grammar. In
/// an expression `+` is the addition operator, and a name that carries one is refused by the field
/// that holds it rather than looked up.
///
/// Nothing reachable is refused by the distinction. No attribute of the pinned nixpkgs carries a
/// `+`, at the top level or in the sets a library entry names in practice, so the character can be
/// rejected without taking away a package anyone can install.
pub(crate) fn is_written_nix_attr(attr: &str) -> bool {
    is_attr_path(attr) && !attr.contains('+')
}

/// `attr` as a nix expression selects it, after a dot: each of its names as it stands, or quoted
/// where nix would read something else than a name.
///
/// nixpkgs has such names (`haskellPackages.4Blocks`, `perlPackages.if`). Most are a syntax error,
/// raised from inside a build that names neither the attribute nor the field, but in a list
/// `a.4Blocks` is three elements and `a or` one. A name that stands bare is left so: the text of an
/// expression is what a build is known by, and quoting it would build again what is there.
///
/// The charset of [`is_valid_attr`] holds nothing to escape in a quoted name.
pub(crate) fn nix_attr_path(attr: &str) -> String {
    const KEYWORDS: [&str; 10] = [
        "if", "then", "else", "assert", "with", "let", "in", "rec", "inherit", "or",
    ];
    let written = |name: &str| {
        let bare = name.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_');
        match bare && !KEYWORDS.contains(&name) {
            true => name.to_string(),
            false => format!("\"{name}\""),
        }
    };
    attr.split('.').map(written).collect::<Vec<_>>().join(".")
}

/// A mise backend token (the part after `mise:`), e.g. `aqua:example/demo-tool`, `bare-tool`,
/// `npm:@example/demo-tool`, or `aqua:example/demo-tool@0.141.0`. It rides the equip
/// wrapper positionally, so it cannot inject shell whatever it contains; the charset is
/// still restricted to what a real token uses (no whitespace or control characters) so a
/// malformed value is refused rather than handed to mise. The `[`, `]`, `,` and `=` are
/// admitted for PEP 508 extras (`pipx:demo-agent[web]`, `pipx:demo-agent[web,messaging]`) — a
/// Python install selects optional dependency groups that way — and for mise's tool options
/// (`github:owner/repo[version_prefix=v]`), which are how a repository publishing two release
/// lines is told which one it is being asked for. Without `=` the bracket pair was admitted
/// while the assignment it delimits was not, so an option could be spelled but never given a
/// value. None of the four are shell or nix metacharacters in any backend (the token is
/// positional argv to mise, and the equip never interpolates it into a nix expression or a
/// shell string), so admitting them adds no injection surface; a backend that does not
/// understand them simply rejects the token.
///
/// Positional is not the same as a tool, though: a word that starts with `-` reads as an option to
/// the `mise` it reaches (`mise use -g --pin --help` prints the help and installs nothing), and no
/// tool is named that way. So a leading `-` is refused here, and the scripts that hand tokens to
/// mise end its options with `--` before them as well.
pub(super) fn is_valid_mise_token(token: &str) -> bool {
    !token.is_empty()
        && !token.starts_with('-')
        && token.chars().all(|c| {
            c.is_ascii_alphanumeric()
                || matches!(
                    c,
                    ':' | '/' | '@' | '.' | '_' | '-' | '+' | '[' | ']' | ',' | '='
                )
        })
}

/// Whether a flake reference names a local source: an explicit local scheme (`path:`, and any
/// `file:` or `+file:` one) or a bare path nix reads as one (a leading `/`, `.` or `~`). Part of
/// [`names_a_remote_flake`], which every reference reaching a host-side build passes.
pub(crate) fn names_a_local_flake_source(reference: &str) -> bool {
    reference.starts_with("path:")
        || reference.starts_with("file:")
        || reference.contains("+file:")
        || reference.starts_with('/')
        || reference.starts_with('.')
        || reference.starts_with('~')
}

/// Whether `reference` can only name a remote flake: no registry indirection (`flake:<id>`, which
/// a user's registry can point at a local path), no local source ([`names_a_local_flake_source`]),
/// both read without regard to case, its scheme leading its flake part, and no `.` or `..`
/// segment there. nix reads a reference it cannot take as a remote one as a path under the
/// directory it runs in, and this shape is what bounds that path (see
/// [`crate::store::flake_ref_command`]).
///
/// One predicate for every place a reference reaches a host-side build: the declaration, the locked
/// url `nix flake metadata` answers before it is pinned, and the lock line read back. It holds the
/// shape alone, never the declaration's charset: a locked url carries a `%`-encoded `narHash` that
/// no declaration spells. A plaintext transport ([`plaintext_transport`]) is not part of it either:
/// the declaration refuses it unless `allow_insecure_http` admits it, a setting the lock reader
/// does not have.
pub(crate) fn names_a_remote_flake(reference: &str) -> bool {
    let flake = reference
        .split_once('#')
        .map_or(reference, |(flake, _)| flake);
    let lower = reference.to_ascii_lowercase();
    !lower.starts_with("flake:")
        && !names_a_local_flake_source(&lower)
        && leads_with_a_scheme(flake)
        && !flake
            .split(['/', '?', '&', '='])
            .any(|s| s == "." || s == "..")
}

/// The transport `reference` is fetched over when it is one that neither encrypts nor
/// authenticates: `http`, or `git`, the protocol of a `git://` address.
///
/// Read from the scheme, whose last part names the transport (`git+http:`, `tarball+http:`), and
/// not from what follows it: nix fetches `http:/host/x.tar.gz`, with one slash, as it does the
/// ordinary spelling.
fn plaintext_transport(reference: &str) -> Option<&'static str> {
    let (scheme, _) = reference.split_once(':')?;
    let transport = scheme.rsplit('+').next()?;
    ["http", "git"]
        .into_iter()
        .find(|plain| transport.eq_ignore_ascii_case(plain))
}

/// Whether `flake` begins with a URI scheme and its `:`, before any `/`: a letter, then letters,
/// digits, `+`, `-` or `.` (RFC 3986 §3.1). `sub/x:y` carries a `:` and no scheme.
fn leads_with_a_scheme(flake: &str) -> bool {
    flake.split_once(':').is_some_and(|(scheme, _)| {
        scheme.starts_with(|c: char| c.is_ascii_alphabetic())
            && scheme
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
    })
}

/// A flake reference (the part after `flake:`), e.g. `github:owner/repo#attr`,
/// `github:owner/repo/rev#attr`, or `git+https://host/repo?ref=main#attr`. It rides the
/// in-cage build wrapper positionally, so it cannot inject shell whatever it contains; the
/// charset is still restricted to what a real flake ref uses — the URL-significant
/// characters (`:` `/` `#` `?` `=` `&` `~`) plus the identifier set — so a malformed or
/// shell/space-bearing value is refused rather than handed to nix. **Local sources are
/// rejected** so a package declaration can never point the host-side build at a filesystem
/// path: not only the explicit local schemes (`path:`, and any `file:` or `+file:` scheme —
/// `file://`, `git+file:`, `tarball+file:`, …) but also a **bare path-flakeref** — nix treats a
/// ref starting with `/`, `.`, or `~` as a local path — and an ambiguous registry-indirect ref
/// (`nixpkgs`), by *requiring an explicit scheme* leading the reference. A real remote ref always
/// carries one (`github:`, `git+https:`, `gitlab:`, …).
///
/// The scheme must lead, and no segment may be `.` or `..`, because nix reads a reference it
/// cannot take as a remote one as a path under the directory it runs in, and builds the flake it
/// finds there: `sub/x:y` carries a `:` and no scheme, `github:o/r/x.lock` names a ref git
/// refuses, and nix built both from its working directory. With the scheme leading, such a
/// fallback can only name `<scheme>:…` under that directory, which these builds run in `/` for
/// ([`crate::store::flake_ref_command`]); a `..` would carry it out again.
///
/// The scheme is the flake's own, so the `:` is looked for before the `#`: one in the attribute
/// names nothing, and `nixpkgs#a:b` is still the bare `nixpkgs`. The explicit indirect form,
/// `flake:<id>`, goes through the same registry, which a user's own can point at a local path, so
/// it is refused with the bare one. And a reference starting with `-` is refused: what is left of
/// it before the `#` reads as an option to nix (`--impure#x:y` leaves `--impure`).
///
/// The schemes refused below are compared without regard to case, which is how a scheme is read
/// (RFC 3986 §3.1) while the charset admits capitals. The nix and git this is run with refuse the
/// capitalised spellings on their own, an unsupported input or a git remote helper that does not
/// exist, and the refusal does not lean on that staying true.
fn is_valid_flake_ref(reference: &str, allow_insecure_http: bool) -> bool {
    if reference.is_empty() || reference.starts_with('-') || !names_a_remote_flake(reference) {
        return false;
    }
    // nix takes these forms and fetches them, so this refusal is what stands between an approved
    // config and a source anyone on the path can rewrite.
    if !allow_insecure_http && plaintext_transport(reference).is_some() {
        return false;
    }
    reference.chars().all(|c| {
        c.is_ascii_alphanumeric()
            || matches!(
                c,
                ':' | '/' | '#' | '?' | '=' | '&' | '~' | '@' | '.' | '_' | '-' | '+'
            )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A `<name> = "<backend>:resolve"` colliding with a `[flakes.<name>]` table is withheld from
    /// the resolver pass, and its `[<label>.<name>]` table is withheld with it. The pass reads the
    /// tables against the names it was handed, so a table left behind is reported as a sentinel
    /// the author never wrote — a second warning contradicting the collision warning above it and
    /// pointing at a line already in the file.
    ///
    /// The decoration pass is the other half of the same question and answers it the other way, so
    /// it is pinned here beside it: that pass finds the name, because the inline flake holds it,
    /// and what it says about the leftover table is true. The author is told their `libs` was
    /// ignored and why, which is a notice rather than a contradiction.
    #[test]
    fn a_resolver_name_withheld_for_a_flake_collision_takes_its_table_with_it() {
        let mut out = Vec::new();
        let mut warnings = Vec::new();
        apply_tools(
            &mut out,
            &mut warnings,
            "t",
            &load::FoldOrigin::NONE,
            BTreeMap::from([("dup".to_string(), TARBALL_RESOLVE_SENTINEL.to_string())]),
            BTreeMap::from([(
                "dup".to_string(),
                RawInlineFlake {
                    flake: "{ outputs = _: { }; }".to_string(),
                    attr: None,
                    rest: BTreeMap::new(),
                },
            )]),
            BTreeMap::from([(
                "dup".to_string(),
                RawResolve {
                    resolve: vec!["sh".into(), "-c".into(), "echo https://a.test/x.tgz".into()],
                    // Carried so the decoration pass reads the table too: a table holding neither
                    // field is returned early there and would leave that half of the withholding
                    // unexercised.
                    libs: vec!["zlib".to_string()],
                    ..RawResolve::default()
                },
            )]),
            BTreeMap::new(),
            BTreeMap::new(),
            BTreeMap::new(),
            TrustState::Trusted,
            false,
        );
        assert!(
            matches!(
                out.as_slice(),
                [Package {
                    backend: Backend::FlakeInline { .. },
                    ..
                }]
            ),
            "the inline flake holds the name: {out:?}"
        );
        assert_eq!(warnings.len(), 2, "{warnings:?}");
        assert!(
            warnings[0].contains("dup") && warnings[0].contains("both"),
            "the collision is reported first: {warnings:?}"
        );
        assert!(
            warnings[1].contains("`libs` in [tarball.dup]") && warnings[1].contains("`flake`"),
            "then the leftover table is answered for what it is: {warnings:?}"
        );
        assert!(
            !warnings.iter().any(|w| w.contains("no matching")),
            "and nothing claims the [packages] entry the author wrote is missing: {warnings:?}"
        );
    }
}

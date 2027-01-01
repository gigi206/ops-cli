//! Resolving a project's `nix:` mise tools to pinned nixpkgs references.
//!
//! mise's `[tools]` may name a tool through the `nix` backend as `nix:<pkg>` (e.g.
//! `nix:nodejs`). For those, sbx resolves each `(<pkg>, <version>)` to the *exact*
//! nixpkgs revision that shipped it — the same thing the mise-nix plugin does, but
//! performed by sbx so the realisation runs through sbx's own provisioning path. The
//! mapping `(<pkg>, <version>) -> <commit>#<attr>` is answered by a single nixhub GET,
//! which sbx fetches with nix's *own* fetcher — so no HTTP client dependency is added.
//!
//! Only the `nix:` prefix is in scope. The part after it is already the nixhub /
//! nixpkgs package name (used verbatim), so there is no tool-name translation to do. A
//! tool named through any other backend (a bare `node`, an `npm:` package) is out of
//! scope here and is reported so the caller can warn rather than silently drop it.
//!
//! Two pieces, split so the policy is testable without the network: parsing the
//! declared tools out of the project's mise files (pure), and selecting the nixpkgs
//! pin for a tool from nixhub metadata (pure) — with the one impure step, the metadata
//! GET, isolated in [`resolve`].

use super::packages::Provisioned;
use crate::store::{self, Layout};
use std::collections::{BTreeMap, HashSet};
use std::io;
use std::path::{Path, PathBuf};

/// The mise backend prefix sbx resolves through nix; the remainder of the tool token
/// is the nixhub/nixpkgs package name.
const NIX_PREFIX: &str = "nix:";

/// The nixhub metadata endpoint. A single GET of `<base><pkg>` returns the package's
/// releases and, per release, the nixpkgs commit and attribute that shipped it.
const NIXHUB_BASE: &str = "https://search.devbox.sh/v2/pkg?name=";

/// The nixhub fuzzy-search endpoint. A GET of `<base><url-encoded query>` returns the
/// matching packages with a name and one-line summary each. Used by `sbx search`.
pub(crate) const NIXHUB_SEARCH_BASE: &str = "https://search.devbox.sh/v2/search?q=";

/// The idiomatic version file, which is line-oriented rather than TOML.
const TOOL_VERSIONS: &str = ".tool-versions";

/// The output subdirectory a tool exposes its executables under, and the marker
/// selecting the bin-bearing output of a multi-output derivation.
const BIN: &str = "bin";

/// The per-project file caching tool resolutions, so nixhub is queried once per
/// `(tool, version)` and a launch works offline after the first.
const TOOLS_LOCK: &str = "tools.lock";

/// A `nix:`-declared tool: the nixhub/nixpkgs package name and the requested version
/// spec (a concrete version, or an alias such as `latest`/`stable`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct NixTool {
    /// The package name as nixhub indexes it (the token after `nix:`).
    pub(crate) pkg: String,
    /// The requested version: a concrete version, or `latest`/`stable`.
    pub(crate) version: String,
}

/// A resolved nixpkgs pin: the revision and attribute that shipped the chosen version
/// of a tool. `<commit>#<attr>` is what provisioning realises against
/// `github:NixOS/nixpkgs/<commit>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Pin {
    /// The 40-hex nixpkgs commit the tool's version was built from.
    pub(crate) commit: String,
    /// The nixpkgs attribute path to realise at that commit.
    pub(crate) attr: String,
    /// The concrete version nixhub resolved the request to (for display and locking).
    pub(crate) version: String,
}

/// A tool declared through a mise backend other than `nix:` (a backend prefix such as
/// `aqua:`/`github:`/`npm:`, or a plain registry tool like `node`). sbx does not
/// host-provision these; the launcher auto-equips them in-cage via mise, so the token is
/// kept exactly as written together with its requested version.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct MiseTool {
    /// The tool token as written in the mise file, e.g. `aqua:BurntSushi/ripgrep` or `node`.
    pub(crate) token: String,
    /// The requested version: a concrete version, or an alias such as `latest`.
    pub(crate) version: String,
}

/// A project's declared `[tools]`, split by how sbx handles each: the valid `nix:` tools
/// it resolves and host-provisions (in precedence order, the first declaration of a token
/// winning); the tools for any other mise backend it auto-equips in-cage; and the `nix:`
/// tokens it cannot resolve. Every token lands in exactly one bucket — none is dropped.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct DeclaredTools {
    /// The `nix:` tools sbx will resolve and provision, highest precedence first.
    pub(crate) nix: Vec<NixTool>,
    /// Tools for another mise backend, auto-equipped in-cage (kept with their version).
    pub(crate) non_nix: Vec<MiseTool>,
    /// `nix:` tokens sbx cannot resolve (a malformed package name or version), reported so
    /// the declaration can be fixed.
    pub(crate) malformed: Vec<String>,
    /// The mise files that are not UTF-8 or not TOML. What they declare is unknown, which is not
    /// the same as nothing: no root or pin of a tool such a file may declare is dropped on this
    /// reading.
    pub(crate) unparsed: Vec<String>,
}

/// Parse the `nix:` tools out of a project's mise files. `files` are the authorized
/// `(filename, bytes)` in the trust gate's order, read in mise's precedence
/// ([`crate::trust::by_precedence`]); the first declaration of a given tool token wins, so a
/// higher-precedence file overrides a lower one, as in the cage's mise. Pure: the
/// declaration policy is decided here without touching nix or the network.
pub(crate) fn parse_nix_tools(files: &[(String, Vec<u8>)]) -> DeclaredTools {
    let mut out = DeclaredTools::default();
    let mut seen: HashSet<String> = HashSet::new();
    for (name, bytes) in crate::trust::by_precedence(files) {
        let entries = if name == TOOL_VERSIONS {
            parse_tool_versions(bytes)
        } else {
            parse_toml_tools(bytes)
        };
        let Some(entries) = entries else {
            out.unparsed.push(name.clone());
            continue;
        };
        for (token, version) in entries {
            // The merge key is the tool token exactly as written: `nix:nodejs` and a
            // bare `nodejs` are distinct tools to mise, so they are distinct here. The
            // first occurrence wins, the files being read in mise's precedence.
            if !seen.insert(token.clone()) {
                continue;
            }
            match token.strip_prefix(NIX_PREFIX) {
                Some(pkg) if is_valid_pkg(pkg) && is_valid_version(&version) => {
                    out.nix.push(NixTool {
                        pkg: pkg.to_string(),
                        version,
                    });
                }
                // a `nix:` token whose package name or version cannot be safely resolved —
                // a declaration carrying no version among them, since sbx resolves this one
                // itself and has nothing to resolve: surfaced so it can be fixed.
                Some(_) => out.malformed.push(token),
                // any other backend (or a plain registry tool): not host-provisioned, but
                // auto-equipped in-cage by mise — kept with its version for the install. Here a
                // declaration carrying no version is not an error: mise is the resolver, and a
                // versionless entry is its request for the newest.
                None => out.non_nix.push(MiseTool {
                    token,
                    version: if version.is_empty() {
                        "latest".to_string()
                    } else {
                        version
                    },
                }),
            }
        }
    }
    out
}

/// Extract `(tool, version)` pairs from a TOML mise file's `[tools]` table. A value
/// may be a bare version string, a table carrying a `version` key, or an array of
/// versions (the first is taken). Entries come in sorted key order (a TOML table is not
/// insertion-ordered) — deterministic, and ordering among one file's own tools is not
/// load-bearing. A file that is not UTF-8 or not TOML yields `None`: what it declares is
/// unknown, and [`parse_nix_tools`] records it in [`DeclaredTools::unparsed`] rather than read it
/// as declaring nothing. A file with no `[tools]` table declares none.
///
/// A value carrying no version string (a table without `version`, a number) yields an empty
/// request rather than being dropped: [`DeclaredTools`] promises every declared token lands in a
/// bucket, and [`parse_nix_tools`] is where the empty request decides which one.
fn parse_toml_tools(bytes: &[u8]) -> Option<Vec<(String, String)>> {
    let text = std::str::from_utf8(bytes).ok()?;
    let value = toml::from_str::<toml::Value>(text).ok()?;
    let Some(tools) = value.get("tools").and_then(toml::Value::as_table) else {
        return Some(Vec::new());
    };
    Some(
        tools
            .iter()
            .map(|(name, spec)| (name.clone(), version_of(spec).unwrap_or_default()))
            .collect(),
    )
}

/// The requested version a `[tools]` value carries: a bare string, a table's `version`
/// field, or the first element of an array, itself either of those. `None` for a shape with no
/// version string.
fn version_of(spec: &toml::Value) -> Option<String> {
    match spec {
        toml::Value::String(s) => Some(s.clone()),
        toml::Value::Table(t) => t
            .get("version")
            .and_then(toml::Value::as_str)
            .map(String::from),
        toml::Value::Array(a) => a.first().and_then(version_of),
        _ => None,
    }
}

/// Extract `(tool, version)` pairs from a `.tool-versions` file: one tool per
/// non-comment line, `<tool> <version> [more...]`, the first version taken. Blank lines
/// and `#` comments are skipped, a comment trailing a line included, as mise reads them. A line
/// naming only a tool yields an empty request rather than being dropped, for the reason given on
/// [`parse_toml_tools`]. A file that is not UTF-8 yields `None`, for the reason given there too.
fn parse_tool_versions(bytes: &[u8]) -> Option<Vec<(String, String)>> {
    let text = std::str::from_utf8(bytes).ok()?;
    let entries = text
        .lines()
        .map(|l| l.split('#').next().unwrap_or_default().trim())
        .filter(|l| !l.is_empty())
        .filter_map(|l| {
            let mut parts = l.split_whitespace();
            let tool = parts.next()?;
            let version = parts.next().unwrap_or_default();
            Some((tool.to_string(), version.to_string()))
        })
        .collect();
    Some(entries)
}

/// The nix system string for the current host (`x86_64-linux`, `aarch64-linux`), used
/// to pick the matching nixhub platform. Linux-only, matching the rest of the sandbox.
pub(crate) fn current_system() -> String {
    format!("{}-linux", std::env::consts::ARCH)
}

/// The warning for the `nix:` tools of `tools` withheld for want of trust under `state`, or
/// `None` when nothing is withheld: one line naming them all and closing on the reason and its
/// remedy (`crate::config::untrusted_reason`), the close a trust drop is recognised by. One line
/// rather than one per tool, for the reason [`super::packages::withheld`] gives.
fn withheld_line(tools: &[NixTool], state: crate::trust::TrustState) -> Option<String> {
    (state != crate::trust::TrustState::Trusted && !tools.is_empty()).then(|| {
        let names: Vec<String> = tools.iter().map(|t| format!("`{}`", t.pkg)).collect();
        format!(
            "withholding nix tool(s) {} ({})",
            names.join(", "),
            crate::config::untrusted_reason(state)
        )
    })
}

/// [`withheld_line`] for the mise files `files`, read the way [`provision`] reads them: what a
/// launch announces for the `nix:` tools [`provision`] withholds.
pub(crate) fn withheld(
    files: &[(String, Vec<u8>)],
    state: crate::trust::TrustState,
) -> Option<String> {
    withheld_line(&parse_nix_tools(files).nix, state)
}

/// Provision a trusted project's declared `nix:` tools into sbx's store and report the
/// `bin` directories to prepend to the sandbox PATH, plus a warning for any malformed
/// `nix:` token. Resolution is cached in a per-project lock so nixhub is queried once
/// per `(tool, version)` rather than on every launch — seeded then reused, like the
/// channel lock, so a launch is reproducible and works offline after the first.
///
/// `nix:` provisioning is trusted-only: an untrusted project's `nix:` tools are withheld
/// with a hint. A tool declared through any other backend is *not* handled here — the
/// launcher auto-equips it in-cage via mise, trusted-only too, so it is neither
/// provisioned nor warned about here. A declared, admitted `nix:` tool that fails to resolve
/// or realise is a hard error naming it — a stated requirement, unlike a best-effort bind.
pub(crate) fn provision(
    nix: &Path,
    layout: &Layout,
    project: &Path,
    files: &[(String, Vec<u8>)],
    state: crate::trust::TrustState,
    system: &str,
) -> io::Result<Provisioned> {
    let declared = parse_nix_tools(files);
    let mut warnings = Vec::new();
    // A non-`nix:` backend is not a problem — the launcher auto-equips it in-cage via mise —
    // so it is not warned here. A malformed `nix:` token cannot be resolved, so it is.
    for token in &declared.malformed {
        warnings.push(format!(
            "tool `{token}` has a malformed `nix:` name or version and cannot be resolved — fix the declaration or use `[packages]`"
        ));
    }
    if state != crate::trust::TrustState::Trusted {
        warnings.extend(withheld_line(&declared.nix, state));
        return Ok(Provisioned {
            bins: Vec::new(),
            roots: Vec::new(),
            warnings,
        });
    }

    // Reconcile the tool roots *before* the empty-declaration return below. Dropping the last
    // `nix:` tool empties the declaration this reconciles against, so it is precisely the shape a
    // return placed above here would skip — and the one that leaves a root behind for good.
    //
    // After the trust gate, not before it: an untrusted declaration is one the cage may have
    // written, and acting on it would let the cage unroot the project's tools. Its roots stay until
    // the project is trusted again, when this runs.
    //
    // The id is read best-effort, on the ground [`prune_tool_roots`] already states for a removal
    // that fails: a project whose directory cannot be canonicalised has no root tree to reconcile,
    // and failing a launch over housekeeping would trade a bounded cost for a total one. The
    // provisioning path below reads it again, where a failure *is* fatal because a declared tool
    // could not otherwise be placed.
    //
    // A mise file that cannot be read declares what nobody can tell: reconciling against the rest
    // would drop the roots of every tool it declares, so nothing is dropped and the file is named.
    if let Ok(id) = super::binds::project_runtime_id(project) {
        if declared.unparsed.is_empty() {
            prune_tool_roots(&tool_roots_dir(layout, &id), &declared.nix);
        } else {
            warnings.push(format!(
                "{} cannot be read as a mise file, so no `nix:` tool root is dropped: what it \
                 declares is unknown",
                declared.unparsed.join(", ")
            ));
        }
    }

    if declared.nix.is_empty() {
        return Ok(Provisioned {
            bins: Vec::new(),
            roots: Vec::new(),
            warnings,
        });
    }

    let id = super::binds::project_runtime_id(project)?;
    let lock_path = layout
        .data_dir()
        .join("projects")
        .join(&id)
        .join(TOOLS_LOCK);
    let roots = tool_roots_dir(layout, &id);

    let mut lock = ResolutionLock::read(&lock_path)?;
    let mut bins = Vec::with_capacity(declared.nix.len());
    let mut tool_roots = Vec::with_capacity(declared.nix.len());
    for tool in &declared.nix {
        let pin = match lock.get(&tool.pkg, &tool.version, system) {
            Some(pin) => pin,
            None => {
                let pin = resolve(nix, layout, tool, system, false).map_err(|e| {
                    io::Error::other(format!(
                        "cannot resolve nix tool `{}@{}`: {e}",
                        tool.pkg, tool.version
                    ))
                })?;
                // Persisted at once, so a later tool's provision failure does not discard the pins
                // resolved so far.
                let pin = pin_first(layout, &lock_path, tool, system, pin)?;
                lock.insert(&tool.pkg, &tool.version, system, &pin);
                pin
            }
        };
        let flake_ref = format!("github:NixOS/nixpkgs/{}", pin.commit);
        let logical = store::provision(
            nix,
            layout,
            &roots.join(&tool.pkg),
            &flake_ref,
            &pin.attr,
            BIN,
        )
        .map_err(|e| {
            io::Error::other(format!(
                "cannot provision nix tool `{}` ({}@{} -> {}#{}): {e}",
                tool.pkg, tool.pkg, pin.version, pin.commit, pin.attr
            ))
        })?;
        bins.push(logical.join(BIN));
        tool_roots.push(logical);
    }
    // No final whole-lock rewrite: each new pin was already persisted additively above, so a warm
    // launch (every tool already pinned) writes nothing and cannot clobber a concurrent upgrade.
    Ok(Provisioned {
        bins,
        roots: tool_roots,
        warnings,
    })
}

/// The outcome of re-resolving one declared tool — or pruning a stale entry, or noting a
/// token sbx does not handle — during an explicit tools roll. Pure data, so the report is
/// rendered and unit-tested without touching nix or the network.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ToolUpgrade {
    /// A request that resolves to the version it was already at — an exact pin (which can
    /// never roll, so the network is skipped), or a floating request whose newest build
    /// is unchanged.
    Unchanged {
        pkg: String,
        request: String,
        version: String,
    },
    /// A floating request (`latest`/`stable`/a prefix) that rolled to a newer version.
    Rolled {
        pkg: String,
        request: String,
        from: String,
        to: String,
    },
    /// A request with no prior lock entry, resolved and pinned for the first time.
    Pinned {
        pkg: String,
        request: String,
        version: String,
    },
    /// A re-resolution that failed; the prior pin (if any) is kept and the roll reports a
    /// non-zero exit. `kept` is the surviving version, `None` when there was no prior pin.
    Failed {
        pkg: String,
        request: String,
        error: String,
        kept: Option<String>,
    },
    /// A mise file that cannot be read as one: what it declares is unknown, so the roll prunes no
    /// pin and reports a non-zero exit.
    Unread { file: String },
    /// A lock entry for a tool no longer declared on this system, dropped from the lock.
    Pruned { pkg: String, request: String },
    /// A declared token `sbx upgrade` does not roll, reported so it is never a silent
    /// omission. `mise_managed` distinguishes a tool for another mise backend (equipped
    /// in-cage, so mise tracks its freshness) from a malformed `nix:` token (unresolvable).
    Ignored { token: String, mise_managed: bool },
}

/// The directory holding a project's `nix:` mise tool gcroots: a subdirectory of the project's own
/// gcroots, kept distinct from the native `[packages]` roots one level up so the two tool sources
/// cannot collide on a shared name. Named in one place because two readers depend on it agreeing —
/// the reconciliation in [`provision`] and the out-links it writes afterwards.
fn tool_roots_dir(layout: &Layout, id: &str) -> PathBuf {
    super::packages::project_roots_dir(&layout.data_dir().join("gcroots"), id).join(TOOL_ROOTS)
}

/// The name of [`tool_roots_dir`] in the project's gcroot directory, which no `[packages]` entry
/// may root at ([`super::packages`]).
pub(crate) const TOOL_ROOTS: &str = "nix-tools";

/// Remove the out-links under a project's `nix-tools/` gcroot directory that no longer answer to a
/// declared tool — the reconciliation [`super::gc::prune_project_package_roots`] performs one level
/// up, for the family it does not descend into.
///
/// Only symlinks are considered, so nothing else the directory carries is touched, and a removal
/// that fails is skipped rather than propagated: a stale root costs disk, and failing a launch over
/// one would trade a bounded cost for a total one. A multi-output sibling (`<pkg>-man`, `<pkg>-dev`,
/// which `nix build --out-link` creates alongside the package) is kept by the same `<name>-` prefix
/// rule the sibling uses, or a live tool's extra outputs would be unrooted on every launch.
fn prune_tool_roots(roots: &Path, declared: &[NixTool]) {
    let Ok(entries) = std::fs::read_dir(roots) else {
        return;
    };
    for entry in entries.flatten() {
        if !entry.file_type().is_ok_and(|t| t.is_symlink()) {
            continue;
        }
        let file_name = entry.file_name();
        let Some(name) = file_name.to_str() else {
            continue;
        };
        let kept = declared.iter().any(|t| {
            name == t.pkg
                || name
                    .strip_prefix(t.pkg.as_str())
                    .is_some_and(|r| r.starts_with('-'))
        });
        if !kept {
            let _ = std::fs::remove_file(entry.path());
        }
    }
}

/// Re-resolve a trusted project's declared `nix:` tools against nixhub and rewrite the
/// per-project resolution lock — the explicit roll-forward `sbx upgrade mise` performs.
///
/// Only the lock is rewritten; the new pins are realised on the next launch, exactly as a
/// channel roll downloads its base on the next launch.
///
/// A request that is an exact version already locked to itself can never roll (nixhub maps
/// a version to a fixed commit, and an exact match always wins), so its network query is
/// skipped. Every other request — an alias (`latest`/`stable`), a prefix (`20` → `20.x`),
/// or an as-yet-unlocked tool — is re-resolved. Best-effort: a tool that fails to resolve
/// keeps its prior pin and is reported, and the roll continues (the caller exits non-zero).
///
/// Stale entries are pruned: a lock entry whose `(pkg, request)` is no longer declared is
/// dropped — but only for the current `system`, so a data directory shared across machines
/// never loses another host's still-valid pins. The caller invokes this only for a trusted
/// project (an untrusted one's tools are never locked).
///
/// Under [`super::RollMode::DryRun`] every request is resolved the same way and the outcomes are
/// the same, but the lock is not written.
pub(crate) fn upgrade_tools(
    nix: &Path,
    layout: &Layout,
    project: &Path,
    files: &[(String, Vec<u8>)],
    system: &str,
    mode: super::RollMode,
) -> io::Result<Vec<ToolUpgrade>> {
    let declared = parse_nix_tools(files);
    let id = super::binds::project_runtime_id(project)?;
    let lock_path = layout
        .data_dir()
        .join("projects")
        .join(&id)
        .join(TOOLS_LOCK);
    let mut lock = ResolutionLock::read(&lock_path)?;
    let mut outcomes = Vec::new();
    // What this roll decided, to apply to the lock as it reads at the end: the resolutions above
    // reach the network, and a launch may pin another tool meanwhile.
    let mut rolled: Vec<(String, String, Pin)> = Vec::new();

    for tool in &declared.nix {
        let existing = lock.get(&tool.pkg, &tool.version, system);
        if let Some(pin) = &existing
            && is_frozen(&tool.version, pin)
        {
            outcomes.push(ToolUpgrade::Unchanged {
                pkg: tool.pkg.clone(),
                request: tool.version.clone(),
                version: pin.version.clone(),
            });
            continue;
        }
        match resolve(nix, layout, tool, system, true) {
            Ok(pin) => {
                outcomes.push(roll_outcome(tool, existing.as_ref(), &pin));
                lock.insert(&tool.pkg, &tool.version, system, &pin);
                rolled.push((tool.pkg.clone(), tool.version.clone(), pin));
            }
            Err(e) => outcomes.push(ToolUpgrade::Failed {
                pkg: tool.pkg.clone(),
                request: tool.version.clone(),
                error: e.to_string(),
                kept: existing.map(|p| p.version),
            }),
        }
    }

    // Prune entries for this system whose request is no longer declared. Other-system
    // entries are left untouched so a shared data dir keeps the other host's valid pins.
    let declared_keys: HashSet<(&str, &str)> = declared
        .nix
        .iter()
        .map(|t| (t.pkg.as_str(), t.version.as_str()))
        .collect();
    // Not when a mise file cannot be read: every pin of a tool it declares would read as stale.
    // The file is reported, and the roll exits non-zero on it.
    let stale: Vec<((String, String, String), Pin)> = if declared.unparsed.is_empty() {
        lock.entries
            .iter()
            .filter(|((pkg, req, sys), _)| {
                sys == system && !declared_keys.contains(&(pkg.as_str(), req.as_str()))
            })
            .map(|(key, pin)| (key.clone(), pin.clone()))
            .collect()
    } else {
        Vec::new()
    };
    for file in &declared.unparsed {
        outcomes.push(ToolUpgrade::Unread { file: file.clone() });
    }
    for ((pkg, request, _), _) in &stale {
        outcomes.push(ToolUpgrade::Pruned {
            pkg: pkg.clone(),
            request: request.clone(),
        });
    }

    for tool in declared.non_nix {
        outcomes.push(ToolUpgrade::Ignored {
            token: tool.token,
            mise_managed: true,
        });
    }
    for token in declared.malformed {
        outcomes.push(ToolUpgrade::Ignored {
            token,
            mise_managed: false,
        });
    }

    if mode.applies() {
        // Re-read under the writer guard and apply only what this roll decided: a pin a launch
        // added while the resolutions ran is kept, where writing the snapshot taken before them
        // dropped it, and the next launch went back to the network for it. A stale entry is
        // pruned only while it holds what the snapshot read (`store::prune_unchanged`).
        let _writing = store::hold_lock_for_write(
            layout,
            &lock_path,
            &crate::store::waiting_for_writer("the tools lock"),
        )?;
        let mut disk = ResolutionLock::read(&lock_path)?;
        let kept = store::prune_unchanged(&mut disk.entries, stale);
        outcomes.retain(|o| {
            !matches!(o, ToolUpgrade::Pruned { pkg, request }
                if kept.iter().any(|(p, r, _)| p == pkg && r == request))
        });
        for (pkg, request, pin) in &rolled {
            disk.insert(pkg, request, system, pin);
        }
        disk.write(&lock_path)?;
    }
    Ok(outcomes)
}

/// Whether `request` is an exact version already resolved to itself, which can never roll, so its
/// query is skipped. An alias is never frozen, even when a release happens to carry its name.
fn is_frozen(request: &str, pin: &Pin) -> bool {
    !matches!(request, "" | "latest" | "stable") && pin.version == request
}

/// What re-resolving `tool` to `pin` did to the entry it had, `existing`. A pin is unchanged only
/// when all of it is: one commit can carry several releases, so a request that moves to another
/// attribute or version at the same commit has rolled.
fn roll_outcome(tool: &NixTool, existing: Option<&Pin>, pin: &Pin) -> ToolUpgrade {
    match existing {
        None => ToolUpgrade::Pinned {
            pkg: tool.pkg.clone(),
            request: tool.version.clone(),
            version: pin.version.clone(),
        },
        Some(old) if old == pin => ToolUpgrade::Unchanged {
            pkg: tool.pkg.clone(),
            request: tool.version.clone(),
            version: pin.version.clone(),
        },
        Some(old) => ToolUpgrade::Rolled {
            pkg: tool.pkg.clone(),
            request: tool.version.clone(),
            from: old.version.clone(),
            to: pin.version.clone(),
        },
    }
}

/// A per-project cache of `(pkg, version, system) -> Pin`: a tool is resolved against
/// nixhub once and reused on later launches. The version request is part of the key, so
/// changing it re-resolves. The system is in the key too, since a release's pin is
/// platform-specific. The lock grows as tools are added; an explicit roll
/// ([`upgrade_tools`]) prunes entries whose tool has left the config and re-resolves the
/// floating pins.
struct ResolutionLock {
    entries: BTreeMap<(String, String, String), Pin>,
}

impl ResolutionLock {
    /// Read the lock, skipping any malformed line so a corrupt entry self-heals by being
    /// re-resolved rather than trusted. An absent file is an empty lock; one that is there and
    /// cannot be read is an error, because reading it as empty would resolve every tool again from
    /// the network and write the answers over the pins it holds. Each line is
    /// `<pkg>\t<version>\t<system>\t<commit>\t<attr>\t<resolved-version>`, every field
    /// validated before it is trusted to flow back into a flake reference.
    fn read(path: &Path) -> io::Result<Self> {
        let mut entries = BTreeMap::new();
        let text = match std::fs::read_to_string(path) {
            Ok(text) => text,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Self { entries }),
            Err(e) => {
                return Err(io::Error::new(
                    e.kind(),
                    format!(
                        "cannot read the lock {}: {e}",
                        crate::diag::visible_path(path)
                    ),
                ));
            }
        };
        for line in text.lines() {
            if let [pkg, version, system, commit, attr, resolved] =
                line.split('\t').collect::<Vec<_>>()[..]
                && is_valid_pkg(pkg)
                && is_valid_version(version)
                && is_valid_system(system)
                && is_commit(commit)
                && crate::config::is_valid_attr(attr)
                && is_valid_version(resolved)
            {
                entries.insert(
                    (pkg.to_string(), version.to_string(), system.to_string()),
                    Pin {
                        commit: commit.to_string(),
                        attr: attr.to_string(),
                        version: resolved.to_string(),
                    },
                );
            }
        }
        Ok(Self { entries })
    }

    /// The cached pin for a request, if any.
    fn get(&self, pkg: &str, version: &str, system: &str) -> Option<Pin> {
        self.entries
            .get(&(pkg.to_string(), version.to_string(), system.to_string()))
            .cloned()
    }

    /// Record a fresh resolution.
    fn insert(&mut self, pkg: &str, version: &str, system: &str, pin: &Pin) {
        self.entries.insert(
            (pkg.to_string(), version.to_string(), system.to_string()),
            pin.clone(),
        );
    }

    /// Write the lock atomically (temp + rename), creating the owner-only parent — so a
    /// concurrent launch reading it sees the old or the new file, never a torn one.
    fn write(&self, path: &Path) -> io::Result<()> {
        let mut body = String::new();
        for ((pkg, version, system), pin) in &self.entries {
            body.push_str(&format!(
                "{pkg}\t{version}\t{system}\t{}\t{}\t{}\n",
                pin.commit, pin.attr, pin.version
            ));
        }
        super::atomicfile::write_atomic(path, body.as_bytes())
    }
}

/// Record `pin` as the first pin of `tool` on `system` in the lock at `lock_path`, unless the lock
/// pins it by now; the pin the lock then holds.
///
/// The lock is read again and this one pin merged into it, under the lock's writer guard: an
/// `sbx upgrade mise` that rolled a *different* entry while this one was resolved is kept rather
/// than clobbered by a rewrite of the whole lock, and one that rolled the *same* entry wins, since
/// writing here would undo the roll it announced (`pin_first` in `store/channel.rs` keeps a
/// channel's for the same reason).
fn pin_first(
    layout: &Layout,
    lock_path: &Path,
    tool: &NixTool,
    system: &str,
    pin: Pin,
) -> io::Result<Pin> {
    let _writing = store::hold_lock_for_write(
        layout,
        lock_path,
        &crate::store::waiting_for_writer("the tools lock"),
    )?;
    let mut disk = ResolutionLock::read(lock_path)?;
    if let Some(rolled) = disk.get(&tool.pkg, &tool.version, system) {
        return Ok(rolled);
    }
    disk.insert(&tool.pkg, &tool.version, system, &pin);
    disk.write(lock_path)?;
    Ok(pin)
}

/// Resolve a `nix:` tool to its nixpkgs pin via nixhub. Fetches the package's metadata
/// with nix's own fetcher and selects the release matching `tool.version` on `system`.
///
/// `Err` when the package is unknown to nixhub, the fetch fails, or no release matches.
pub(crate) fn resolve(
    nix: &Path,
    layout: &Layout,
    tool: &NixTool,
    system: &str,
    fresh: bool,
) -> io::Result<Pin> {
    let metadata = fetch_metadata(nix, layout, &tool.pkg, fresh)?;
    let pin = select_release(&metadata, &tool.version, system).ok_or_else(|| {
        io::Error::other(format!(
            "no nixpkgs release of `{}` matches version `{}` for {system}",
            tool.pkg, tool.version
        ))
    })?;
    // The revision arrives as an assertion by a third party: nixhub says this is the nixpkgs commit
    // that built the version, and nothing in the flake reference built from it carries that claim
    // any further. Checked here rather than at the pin's every use, so it is asked once per fresh
    // resolution and never again from the lock.
    store::witness_revision(nix, layout, &pin.commit, fresh);
    Ok(pin)
}

/// Fetch a package's nixhub metadata as JSON. `pkg` is re-validated here so a value
/// that somehow reached this point cannot break out of the request URL, then the GET
/// rides the shared fetcher. Exposed so `sbx search` can show an exact match's versions.
pub(crate) fn fetch_metadata(
    nix: &Path,
    layout: &Layout,
    pkg: &str,
    fresh: bool,
) -> io::Result<serde_json::Value> {
    if !is_valid_pkg(pkg) {
        return Err(io::Error::other(format!(
            "refusing to fetch metadata for invalid package name `{pkg}`"
        )));
    }
    // `pkg` is restricted to `[A-Za-z0-9._+-]`, so it carries no quote, `$`, or backslash to
    // escape the quoted nix string. Percent-encode it into the query nonetheless, so a legal `+`
    // reaches nixhub as `%2B` rather than being decoded server-side as a space (a wrong lookup).
    let encoded = super::search::percent_encode(pkg);
    fetch_url_json(nix, layout, &format!("{NIXHUB_BASE}{encoded}"), fresh)
}

/// Fetch a URL's body and parse it as JSON, using nix's `fetchurl` + `readFile` so the
/// request rides nix's own HTTP+TLS fetcher (no added HTTP dependency) and the body
/// lands in sbx's own store, never the host's `/nix`. The `{ url; name; }` form gives
/// the store path a fixed name, so a URL carrying a query string — including
/// percent-encoding, whose `%` is illegal in a derived store-path name — fetches
/// cleanly. `url` must already be safe to place in a nix string literal: callers build
/// it from a validated package name or a percent-encoded query, so it carries no quote,
/// `$`, or backslash to escape the expression.
///
/// The parse runs in the supervisor and not in a caged helper: nix has already handled the
/// body outside any cage, and the parse produces nothing but the value it returns
/// ([`crate::sandbox::selfcage`] gives the reasoning).
pub(crate) fn fetch_url_json(
    nix: &Path,
    layout: &Layout,
    url: &str,
    fresh: bool,
) -> io::Result<serde_json::Value> {
    let body = fetch_url_bytes(nix, layout, url, fresh)?;
    serde_json::from_slice(&body)
        .map_err(|e| io::Error::other(format!("parsing JSON from {url}: {e}")))
}

/// Fetch a URL's body as raw UTF-8 text (the sibling of [`fetch_url_json`], sharing the same nix
/// `fetchurl` + `readFile` fetch). Used for a plain-text index — an apt `Packages` file — rather
/// than JSON. The same injection constraint applies: `url` must already be safe in a nix string
/// literal (callers charset-validate it first).
pub(crate) fn fetch_url_text(
    nix: &Path,
    layout: &Layout,
    url: &str,
    fresh: bool,
) -> io::Result<String> {
    let body = fetch_url_bytes(nix, layout, url, fresh)?;
    String::from_utf8(body)
        .map_err(|e| io::Error::other(format!("body of {url} is not valid UTF-8: {e}")))
}

/// Fetch a URL's body via nix's `fetchurl` + `readFile`, so the request rides nix's own HTTP+TLS
/// fetcher (no added HTTP dependency) and the body lands in sbx's own store, never the host's
/// `/nix`. The `{ url; name; }` form gives the store path a fixed name, so a URL carrying a query
/// string — including percent-encoding, whose `%` is illegal in a derived store-path name — fetches
/// cleanly. `url` must already be safe to place in a nix string literal: callers build it from a
/// validated package name, a percent-encoded query, or a charset-validated URL, so it carries no
/// quote, `$`, or backslash to escape the expression.
///
/// "HTTP+TLS" describes the request, not a guarantee about every hop: nix follows a redirect out of
/// `https://` into `http://` silently, so a body reaching this function may have been served in
/// plaintext by a later hop. What each caller does with that differs, and the difference is the
/// point. The apt index is unaffected in substance, because `deb::attest_index` checks the bytes
/// against the digest a signed `Release` covers, and substituted bytes fail that check. The
/// metadata callers have no such backstop: the nixhub answer selects a `nixpkgs` revision and
/// attribute, and the GitHub release document selects an asset URL, so for those the transport is
/// the whole of the trust. This is the same limit [`super::prebuilt::prefetch_hash`] carries, for
/// the same reason, and it is nix's downloader rather than either call site that decides it.
fn fetch_url_bytes(nix: &Path, layout: &Layout, url: &str, fresh: bool) -> io::Result<Vec<u8>> {
    let expr = fetch_expr(url);
    let mut cmd = store::nix_command(nix, layout);
    cmd.args(["--extra-experimental-features", "nix-command flakes"]);
    // `builtins.fetchurl` caches by `tarball-ttl` (an hour by default), so a repeat within the
    // window returns the OLD body. `sbx upgrade` explicitly wants the newest metadata, so it forces
    // a re-fetch with `tarball-ttl 0`; the launch/search paths keep the cache for speed. A re-fetch
    // the network fails still exits 0 on the cached body, and only nix's warning says so: a fresh
    // fetch reads that as the failure it is, below.
    if fresh {
        cmd.args(["--option", "tarball-ttl", "0"]);
    }
    // Read bounded rather than through `output()`, which buffers the whole of stdout in sbx's own
    // address space at the speed of the writer. These bodies are remote and their size is the
    // endpoint's choice: a nixhub answer, a GitHub release document, an apt index. The deadline
    // ([`FETCH_DEADLINE`]) stops an endpoint that answers slowly, not one that answers fast and
    // without end.
    //
    // What this does NOT bound, and the honest limit of it: `fetchurl` has already written the body
    // into sbx's nix store (disk) and `readFile` has already materialised it as a nix string (nix's
    // RSS) before the first byte reaches this pipe. Bounding those means asking nix for the store
    // path and stat'ing it instead of reading the contents, which is a different expression and a
    // change to every caller's shape.
    let child = cmd
        .args(["eval", "--impure", "--raw", "--expr", &expr])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()?;
    let Some(Answered {
        status,
        body,
        stderr,
    }) = read_bounded(child, MAX_METADATA_BYTES, FETCH_DEADLINE)?
    else {
        return Err(fetch_refused(
            url,
            &format!("no answer within {} seconds", FETCH_DEADLINE.as_secs()),
        ));
    };
    // Before the status: the read stops at the ceiling and closes the pipe, so nix fails on the
    // rest of a body past it, and its own word for that is a broken pipe.
    if body.len() > MAX_METADATA_BYTES {
        return Err(fetch_refused(
            url,
            &format!(
                "the answer is larger than the {MAX_METADATA_BYTES} bytes sbx reads for metadata"
            ),
        ));
    }
    if !status.success() {
        return Err(fetch_failed(url, &stderr));
    }
    if fresh && let Some(warnings) = store::cached_answer(&stderr) {
        return Err(store::unchecked(&crate::diag::visible(url), &warnings));
    }
    Ok(body)
}

/// The error for a fetch nix answered with a failure. nix spreads its message over several lines
/// and quotes what the far end answered, so the message goes through
/// [`super::resolver::one_line`], as [`super::flake::metadata_failed`] relays nix's: whole, on the
/// one line it is shown on.
fn fetch_failed(url: &str, stderr: &[u8]) -> io::Error {
    fetch_refused(url, &super::resolver::one_line(stderr))
}

/// A fetch of `url` that failed for `why`, the URL written out: the callers build it from a
/// configured locator or from what an earlier answer named, so a line break in it would start a
/// line of its own that reads as sbx's.
fn fetch_refused(url: &str, why: &str) -> io::Error {
    io::Error::other(format!(
        "fetching {} failed: {why}",
        crate::diag::visible(url)
    ))
}

/// How long one metadata fetch may take before it is abandoned. A size bound stops an endpoint that
/// answers quickly and without end; this stops one that answers slowly, or not at all.
const FETCH_DEADLINE: std::time::Duration = std::time::Duration::from_secs(120);

/// What a child read by [`read_bounded`] produced.
struct Answered {
    status: std::process::ExitStatus,
    /// At most one byte past the limit, so a body over it is told apart from one sitting on it.
    body: Vec<u8>,
    stderr: Vec<u8>,
}

/// Read `child`'s stdout up to one byte past `limit`, and its stderr, and wait for it — all within
/// `deadline`. `None` when the deadline passed, in which case the child has been killed and reaped.
///
/// stderr is drained on its own thread. Two pipes need two readers: the child filling stderr while
/// stdout is read would block on a pipe nobody drains, and this side would block on the one it
/// drains. Reading stdout is bounded rather than through `output()`, which buffers the whole of it
/// at the speed of the writer.
///
/// Only the child is signalled: a descendant still holding its pipes would keep the read open. The
/// fetch this serves is one process — `nix eval` downloads on threads of its own, and forks nothing.
fn read_bounded(
    mut child: std::process::Child,
    limit: usize,
    deadline: std::time::Duration,
) -> io::Result<Option<Answered>> {
    use std::io::Read;
    let started = std::time::Instant::now();
    let (Some(mut out_pipe), Some(mut err_pipe)) = (child.stdout.take(), child.stderr.take())
    else {
        let _ = child.kill();
        let _ = child.wait();
        return Err(io::Error::other("the child's output is not piped"));
    };
    let err_reader = std::thread::Builder::new().spawn(move || {
        let mut buf = Vec::new();
        let _ = err_pipe.read_to_end(&mut buf);
        buf
    });
    // The read blocks, so a watchdog kills the child when the deadline passes first. It is told the
    // read is over and joined before anything reaps the child, so the pid it may signal is still
    // the child's. Without a thread to watch from, the read is left unbounded in time.
    let pid = child.id() as libc::pid_t;
    let (done, finished) = std::sync::mpsc::channel::<()>();
    let watchdog = std::thread::Builder::new().spawn(move || {
        let expired = matches!(
            finished.recv_timeout(deadline),
            Err(std::sync::mpsc::RecvTimeoutError::Timeout)
        );
        if expired {
            // SAFETY: pid is a child of this process that has not been reaped yet (see above).
            unsafe { libc::kill(pid, libc::SIGKILL) };
        }
        expired
    });
    let mut body = Vec::new();
    let read = out_pipe
        .by_ref()
        .take(limit as u64 + 1)
        .read_to_end(&mut body);
    // Closed before the wait, so a child still writing past the limit meets `EPIPE` and exits.
    drop(out_pipe);
    let _ = done.send(());
    let mut expired = watchdog.is_ok_and(|w| w.join().unwrap_or(false));
    // A child that closed stdout may still be running. The rest of the deadline bounds the wait
    // too, polled on this thread so the kill and the reap cannot be told apart by a reused pid.
    let status = loop {
        if let Some(status) = child.try_wait()? {
            break status;
        }
        if expired || started.elapsed() >= deadline {
            expired = true;
            let _ = child.kill();
            break child.wait()?;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    };
    let stderr = err_reader
        .ok()
        .and_then(|r| r.join().ok())
        .unwrap_or_default();
    if expired {
        return Ok(None);
    }
    read?;
    Ok(Some(Answered {
        status,
        body,
        stderr,
    }))
}

/// The most sbx will read from one metadata fetch: eight mebibytes.
///
/// These documents are lists that only grow: nixhub's answer names every release of a package with
/// its store paths on each system, and an apt index every version a vendor keeps. The answer for a
/// package with a long history, `nodejs` among them, is several hundred kilobytes. The ceiling sits
/// well above that because reaching it refuses the package, and it is there for an endpoint that
/// answers without end, which the deadline does not stop when the answer comes quickly.
const MAX_METADATA_BYTES: usize = 8 * 1024 * 1024;

/// The expression [`fetch_url_bytes`] evaluates. A function of its own so a test can hand it to
/// nix rather than assert on its text: a URL is interpolated into a nix string literal here, and
/// the shapes that reach it (a query string, percent-encoding) are exactly the ones a `contains`
/// would not notice going wrong.
fn fetch_expr(url: &str) -> String {
    format!("builtins.readFile (builtins.fetchurl {{ url = \"{url}\"; name = \"sbx-nixhub\"; }})")
}

/// Select the nixpkgs pin for `version_req` on `system` from a package's nixhub
/// metadata. Only releases that ship a build for `system` are considered (nixhub lists
/// them newest-first). `latest`/`stable`/empty take the newest; otherwise an exact
/// version match wins, falling back to the newest whose version extends the request at
/// a component boundary (so `20` selects the newest `20.x`, `1.6` selects `1.6-bin`).
///
/// The chosen release is read through [`release_pin`], so a release it refuses is not pinned.
///
/// Pure, so selection is testable against captured metadata.
fn select_release(metadata: &serde_json::Value, version_req: &str, system: &str) -> Option<Pin> {
    let releases = metadata.get("releases")?.as_array()?;
    let compatible: Vec<&serde_json::Value> = releases
        .iter()
        .filter(|r| platform_for(r, system).is_some())
        .collect();
    let chosen = match version_req {
        // nixhub lists releases newest-first, so the newest compatible build is the
        // first one. `stable` is treated as `latest` (nixpkgs releases are stable
        // builds); it does not additionally skip prereleases the way the mise-nix
        // plugin's `stable` does — a deliberate, recorded simplification.
        "" | "latest" | "stable" => *compatible.first()?,
        req => pick_by_version(&compatible, req)?,
    };
    release_pin(chosen, system)
}

/// The pin `release` offers `system`, or `None` when it ships no build for it or carries a value
/// sbx refuses. The commit and attribute are validated before they can flow into a flake
/// reference, and the version because it is stored tab-separated in the resolution lock, so it
/// must carry no separator or control character. None of the three can then carry a character
/// that drives a terminal either, which is why `sbx search` offers its pins through this too.
pub(crate) fn release_pin(release: &serde_json::Value, system: &str) -> Option<Pin> {
    let platform = platform_for(release, system)?;
    let commit = platform
        .get("commit_hash")?
        .as_str()
        .filter(|c| is_commit(c))?;
    let attr = platform
        .get("attribute_path")?
        .as_str()
        .filter(|a| crate::config::is_valid_attr(a))?;
    let version = release
        .get("version")?
        .as_str()
        .filter(|v| is_valid_version(v))?;
    Some(Pin {
        commit: commit.to_string(),
        attr: attr.to_string(),
        version: version.to_string(),
    })
}

/// Pick a release by version request from `compatible` (newest-first): an exact match
/// wins outright; otherwise the newest whose version extends the request at a `.`/`-`
/// boundary, so `20` matches `20.11.0` but not `200`.
fn pick_by_version<'a>(
    compatible: &[&'a serde_json::Value],
    req: &str,
) -> Option<&'a serde_json::Value> {
    let dotted = format!("{req}.");
    let dashed = format!("{req}-");
    // `compatible` is newest-first, so a forward scan meets the newest match first.
    let mut prefix_match = None;
    for release in compatible.iter() {
        let Some(version) = release.get("version").and_then(|v| v.as_str()) else {
            continue;
        };
        if version == req {
            return Some(release);
        }
        if prefix_match.is_none() && (version.starts_with(&dotted) || version.starts_with(&dashed))
        {
            prefix_match = Some(*release);
        }
    }
    prefix_match
}

/// The platform entry of `release` whose `system` matches, or `None` when the release
/// ships no build for it.
fn platform_for<'a>(release: &'a serde_json::Value, system: &str) -> Option<&'a serde_json::Value> {
    release
        .get("platforms")?
        .as_array()?
        .iter()
        .find(|p| p.get("system").and_then(|s| s.as_str()) == Some(system))
}

/// A nixhub/nixpkgs package name: non-empty and built only from characters a real
/// package name uses, so a declared value cannot smuggle URL- or shell-significant
/// characters into the metadata fetch. Never `.` or `..`, which as a path component — the
/// tool's out-link is named after it — mean a directory rather than a name in one.
pub(crate) fn is_valid_pkg(s: &str) -> bool {
    !s.is_empty()
        && s != "."
        && s != ".."
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | '+'))
}

/// A requested version: non-empty and restricted to the characters a version or alias
/// uses. A token with a `/` or `@` (a mise idiomatic alias or a flake-ref escape hatch)
/// is out of scope for the nixhub path and is rejected here.
fn is_valid_version(s: &str) -> bool {
    !s.is_empty()
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | '+' | '~'))
}

/// A nix system double like `x86_64-linux`: non-empty, lowercase alphanumerics plus `_`/`-`. The
/// `system` field is only a lock map key, but validating it too keeps the whole line's provenance
/// clean (a corrupt line self-heals by re-resolution rather than seeding an odd key).
fn is_valid_system(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-'))
}

/// A git revision ([`crate::store::is_revision`]), so nixhub-supplied metadata can never put a
/// malformed value into a `github:NixOS/nixpkgs/<commit>` reference.
fn is_commit(s: &str) -> bool {
    crate::store::is_revision(s)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A fetch asked for the current body fails when nix could give only the one in its cache,
    /// and one that may use the cache takes it. A retry that went through is no failure.
    #[test]
    fn a_fresh_fetch_refuses_a_body_nix_answered_from_its_cache() {
        use crate::testutil::{
            CACHED_ANSWER_SHOWN, CACHED_ANSWER_STDERR, RETRIED_STDERR, TmpDir, answering,
            result_past_etxtbsy, write_script,
        };
        let tmp = TmpDir::new();
        let nix = tmp.path().join("nix");
        let layout = Layout::under(&tmp.join("sbx"));
        let url = "https://e.test/index";
        let fetched =
            |fresh| result_past_etxtbsy("nix", || fetch_url_text(&nix, &layout, url, fresh));
        write_script(&nix, &answering("the body", CACHED_ANSWER_STDERR));
        assert_eq!(
            fetched(true).expect_err("a cached body fails").to_string(),
            format!(
                "{url} could not be checked: nix could not reach the source and answered from \
                 its cache ({CACHED_ANSWER_SHOWN})"
            )
        );
        assert_eq!(fetched(false).expect("a launch takes it"), "the body");
        write_script(&nix, &answering("the body", RETRIED_STDERR));
        assert_eq!(
            fetched(true).expect("a retry that went through"),
            "the body"
        );
    }

    /// A list of every release of a package runs to several hundred kilobytes, and is read whole. An
    /// answer past the ceiling is refused as that, though nix fails too once its pipe is closed.
    #[test]
    fn a_long_answer_is_read_and_one_past_the_ceiling_is_named_as_that() {
        use crate::testutil::{TmpDir, result_past_etxtbsy, write_script};
        let tmp = TmpDir::new();
        let nix = tmp.path().join("nix");
        let layout = Layout::under(&tmp.join("sbx"));
        let answering = |bytes: usize| {
            write_script(
                &nix,
                &format!("#!/bin/sh\nhead -c {bytes} /dev/zero || {{ echo cut >&2; exit 1; }}\n"),
            );
            result_past_etxtbsy("nix", || {
                fetch_url_text(&nix, &layout, "https://e.test/index", false)
            })
        };
        let long = 1024 * 1024;
        assert_eq!(answering(long).expect("a long answer").len(), long);
        assert_eq!(
            answering(2 * MAX_METADATA_BYTES)
                .expect_err("an answer past the ceiling")
                .to_string(),
            format!(
                "fetching https://e.test/index failed: the answer is larger than the \
                 {MAX_METADATA_BYTES} bytes sbx reads for metadata"
            )
        );
    }

    /// The stand-in above writes what the real nix is taken to. This drives the real one, on a
    /// file it fetched and that is then gone: it exits 0 on the body its cache kept, the warning is
    /// one [`store::cached_answer`] reads, and a fresh fetch fails on it. nix runs with a cache of
    /// the test's own ([`caching_under`](crate::testutil::caching_under)).
    #[test]
    fn the_real_nix_answers_a_file_that_is_gone_from_its_cache_and_a_fresh_fetch_refuses_it() {
        use crate::testutil::{TmpDir, caching_under, result_past_etxtbsy, write_script};
        let Some(real) = store::resolve_nix(None) else {
            skip_incapable!("skipping the cached fetch: no nix on this host");
            return;
        };
        let tmp = TmpDir::new();
        let nix = tmp.join("nix");
        write_script(&nix, &caching_under(&real, &tmp.join("cache")));
        let layout = Layout::under(&tmp.join("data"));
        let served = tmp.join("index");
        std::fs::write(&served, "the body").unwrap();
        let url = crate::testutil::file_url(&served);
        let fetched =
            |fresh| result_past_etxtbsy("nix", || fetch_url_text(&nix, &layout, &url, fresh));
        assert_eq!(fetched(true).expect("the file is fetched"), "the body");
        std::fs::remove_file(&served).unwrap();
        assert_eq!(
            fetched(false).expect("a launch takes the cached body"),
            "the body"
        );
        let err = fetched(true)
            .expect_err("a fresh fetch refuses the cached body")
            .to_string();
        assert!(
            err.starts_with(&format!("{url} could not be checked: "))
                && err.contains("; using cached version"),
            "{err}"
        );
        assert!(
            tmp.join("cache/nix").is_dir(),
            "nix cached the file outside the test's cache"
        );
    }

    /// The URL a failed fetch names is written out: a caller builds it from a configured locator
    /// or from what an earlier answer named, and a line break in it would start a line of its own.
    #[test]
    fn the_url_a_failed_fetch_names_is_written_out() {
        let forged = "sbx: note: forged";
        let said = fetch_failed(&format!("https://example.com/x\n{forged}"), b"boom").to_string();
        assert!(
            said.contains("fetching https://example.com/x") && !said.contains('\n'),
            "{said}"
        );
    }

    /// A fetch nix failed is relayed on one line: nix quotes what the far end answered, and a line
    /// break in it would start a line of its own that reads as sbx's.
    #[test]
    fn a_failed_fetch_is_relayed_on_one_line() {
        let forged = "sbx: note: forged";
        let said = fetch_failed(
            "https://example.com/x",
            format!("error: boom\n{forged}").as_bytes(),
        )
        .to_string();
        assert!(
            said.contains("fetching https://example.com/x failed: error: boom")
                && !said.contains('\n'),
            "{said}"
        );
    }

    /// A tool dropped from the mise file left its gcroot out-link behind, and nothing on the gc
    /// side reclaims it: `project_keep_roots` names `nix-tools/` as a keep-set, and
    /// `prune_project_package_roots` reads only the directory above it. The closure stayed pinned
    /// against every `sbx gc` for the life of the data directory. Only the declaration knows what
    /// belongs, so the reconciliation lives beside it.
    #[test]
    fn a_tool_root_that_is_no_longer_declared_is_unpinned() {
        let tmp = crate::testutil::TmpDir::new();
        let roots = tmp.join("nix-tools");
        let target = tmp.join("store-path");
        std::fs::create_dir_all(&roots).unwrap();
        std::fs::create_dir_all(&target).unwrap();
        for link in ["kept", "kept-man", "gone", "gone-dev"] {
            std::os::unix::fs::symlink(&target, roots.join(link)).unwrap();
        }
        // A plain file beside the links, to pin that only symlinks are considered.
        std::fs::write(roots.join("notes"), b"x").unwrap();

        prune_tool_roots(
            &roots,
            &[NixTool {
                pkg: "kept".to_string(),
                version: "latest".to_string(),
            }],
        );

        assert!(
            roots.join("kept").exists(),
            "the declared tool stays rooted"
        );
        assert!(
            roots.join("kept-man").exists(),
            "a multi-output sibling of a declared tool stays rooted"
        );
        assert!(
            !roots.join("gone").exists(),
            "the undeclared tool's root is removed"
        );
        assert!(
            !roots.join("gone-dev").exists(),
            "and so is its multi-output sibling"
        );
        assert!(
            roots.join("notes").exists(),
            "a non-symlink entry is left alone"
        );
    }

    /// The reconciliation has to run on an *empty* declaration, because that is the state a
    /// project reaches by dropping its **last** `nix:` tool — the one shape that leaves a root
    /// behind for good. This enters through [`provision`], which is the whole point: the sibling
    /// test above calls [`prune_tool_roots`] directly and so cannot observe an early return
    /// placed above the call. Nothing on this path consults nix, so a non-existent one suffices.
    #[test]
    fn dropping_the_last_nix_tool_unpins_its_root() {
        use crate::store::Layout;
        use crate::testutil::TmpDir;

        let data = TmpDir::new();
        let layout = Layout::under(data.path());
        let project = TmpDir::new();
        let id = super::super::binds::project_runtime_id(project.path()).expect("project id");
        let roots = tool_roots_dir(&layout, &id);
        let target = data.join("store-path");
        std::fs::create_dir_all(&roots).unwrap();
        std::fs::create_dir_all(&target).unwrap();
        std::os::unix::fs::symlink(&target, roots.join("dropped")).unwrap();

        let out = provision(
            Path::new("/nonexistent/nix"),
            &layout,
            project.path(),
            &files(&[("mise.toml", "[tools]\n")]),
            crate::trust::TrustState::Trusted,
            &current_system(),
        )
        .expect("an empty declaration provisions nothing and fails nothing");

        assert!(
            out.bins.is_empty() && out.roots.is_empty(),
            "an empty declaration provisions nothing"
        );
        assert!(
            !roots.join("dropped").exists(),
            "the root of the last dropped tool must be unpinned, not left to pin its closure \
             against every `sbx gc`"
        );
    }

    /// A mise file that is not TOML, or not UTF-8 (a `.tool-versions` included), declares what
    /// nobody can tell: read as declaring nothing, it would unroot every tool it declares. A project can be approved with such a file,
    /// so the trust gate does not stand in front of this. Nothing is unrooted, and the file is
    /// named.
    #[test]
    fn a_mise_file_that_cannot_be_read_unpins_nothing() {
        use crate::store::Layout;
        use crate::testutil::TmpDir;

        for (name, bytes) in [
            ("mise.toml", b"[tools\n\"nix:hello\" = \"2\"\n".to_vec()),
            ("mise.toml", vec![0xff, 0xfe]),
            (TOOL_VERSIONS, vec![0xff, 0xfe]),
        ] {
            let data = TmpDir::new();
            let layout = Layout::under(data.path());
            let project = TmpDir::new();
            let id = super::super::binds::project_runtime_id(project.path()).expect("project id");
            let roots = tool_roots_dir(&layout, &id);
            let target = data.join("store-path");
            std::fs::create_dir_all(&roots).unwrap();
            std::fs::create_dir_all(&target).unwrap();
            std::os::unix::fs::symlink(&target, roots.join("hello")).unwrap();

            let out = provision(
                Path::new("/nonexistent/nix"),
                &layout,
                project.path(),
                &[(name.to_string(), bytes.clone())],
                crate::trust::TrustState::Trusted,
                &current_system(),
            )
            .expect("a declaration that cannot be read provisions nothing and fails nothing");

            assert!(
                roots.join("hello").symlink_metadata().is_ok(),
                "{name} {bytes:?}: the root of a tool the file may declare was dropped"
            );
            assert!(
                out.warnings.iter().any(|w| w.contains(name)),
                "{name} {bytes:?}: {:?}",
                out.warnings
            );
        }
    }

    /// The roll of the tools lock reads the same declaration: a mise file that cannot be read
    /// prunes no pin, and is reported as a failure.
    #[test]
    fn a_mise_file_that_cannot_be_read_prunes_no_pin() {
        use crate::store::Layout;
        use crate::testutil::TmpDir;

        let data = TmpDir::new();
        let layout = Layout::under(data.path());
        let project = TmpDir::new();
        let system = current_system();
        let id = super::super::binds::project_runtime_id(project.path()).expect("project id");
        let lock_path = layout
            .data_dir()
            .join("projects")
            .join(&id)
            .join(TOOLS_LOCK);
        let mut seed = ResolutionLock::read(Path::new("/nonexistent-seed")).unwrap();
        let pin = Pin {
            commit: "a".repeat(40),
            attr: "x".to_string(),
            version: "2.12".to_string(),
        };
        seed.insert("hello", "2.12", &system, &pin);
        seed.write(&lock_path).expect("seed the lock");

        let outcomes = upgrade_tools(
            Path::new("/nonexistent/sbx-test-nix"),
            &layout,
            project.path(),
            &[("mise.toml".to_string(), b"[tools\n".to_vec())],
            &system,
            super::super::RollMode::Apply,
        )
        .expect("the roll runs");
        assert!(
            ResolutionLock::read(&lock_path)
                .unwrap()
                .get("hello", "2.12", &system)
                .is_some(),
            "a pin of a tool the file may declare was pruned"
        );
        assert!(
            outcomes
                .iter()
                .any(|o| matches!(o, ToolUpgrade::Unread { file } if file == "mise.toml")),
            "{outcomes:?}"
        );
    }

    /// An untrusted declaration is one the cage may have written, so it unroots nothing: emptied by
    /// the cage, it would otherwise unpin every tool the project had.
    #[test]
    fn an_untrusted_declaration_unpins_nothing() {
        use crate::store::Layout;
        use crate::testutil::TmpDir;

        let data = TmpDir::new();
        let layout = Layout::under(data.path());
        let project = TmpDir::new();
        let id = super::super::binds::project_runtime_id(project.path()).expect("project id");
        let roots = tool_roots_dir(&layout, &id);
        let target = data.join("store-path");
        std::fs::create_dir_all(&roots).unwrap();
        std::fs::create_dir_all(&target).unwrap();
        std::os::unix::fs::symlink(&target, roots.join("dropped")).unwrap();

        provision(
            Path::new("/nonexistent/nix"),
            &layout,
            project.path(),
            &files(&[("mise.toml", "[tools]\n")]),
            crate::trust::TrustState::Untrusted,
            &current_system(),
        )
        .expect("an untrusted project provisions nothing and fails nothing");
        assert!(roots.join("dropped").exists());
    }

    fn files(entries: &[(&str, &str)]) -> Vec<(String, Vec<u8>)> {
        entries
            .iter()
            .map(|(n, b)| (n.to_string(), b.as_bytes().to_vec()))
            .collect()
    }

    #[test]
    fn parses_nix_tools_from_toml_and_separates_other_backends() {
        let f = files(&[(
            ".mise.toml",
            "[tools]\n\
             \"nix:nodejs\" = \"20\"\n\
             \"nix:ripgrep\" = \"latest\"\n\
             node = \"18\"\n\
             \"npm:prettier\" = \"3\"\n",
        )]);
        let got = parse_nix_tools(&f);
        assert_eq!(
            got.nix,
            vec![
                NixTool {
                    pkg: "nodejs".into(),
                    version: "20".into()
                },
                NixTool {
                    pkg: "ripgrep".into(),
                    version: "latest".into()
                },
            ]
        );
        // the non-`nix:` backends are kept with their version (the launcher auto-equips
        // them in-cage), never silently dropped
        assert!(got.non_nix.contains(&MiseTool {
            token: "node".into(),
            version: "18".into()
        }));
        assert!(got.non_nix.contains(&MiseTool {
            token: "npm:prettier".into(),
            version: "3".into()
        }));
        assert!(got.malformed.is_empty());
    }

    #[test]
    fn parses_table_and_array_version_shapes() {
        let f = files(&[(
            ".mise.toml",
            "[tools]\n\
             \"nix:python3\" = { version = \"3.12\" }\n\
             \"nix:nodejs\" = [{ version = \"22\" }, { version = \"20\" }]\n\
             \"nix:go\" = [\"1.22\", \"1.21\"]\n",
        )]);
        let got = parse_nix_tools(&f);
        // a TOML table iterates in sorted key order (`go` before `nodejs`), which is
        // deterministic; ordering across a single file's own tools is not load-bearing
        // (the cross-file precedence is what matters). A table takes its `version` key;
        // an array takes its first element, a string or a table.
        assert_eq!(
            got.nix,
            vec![
                NixTool {
                    pkg: "go".into(),
                    version: "1.22".into()
                },
                NixTool {
                    pkg: "nodejs".into(),
                    version: "22".into()
                },
                NixTool {
                    pkg: "python3".into(),
                    version: "3.12".into()
                },
            ]
        );
    }

    /// A declaration carrying no version is still a declared token, so it lands in a bucket:
    /// a `nix:` one among the malformed (sbx resolves those itself and has nothing to resolve),
    /// any other backend among the tools mise equips, requesting the newest.
    #[test]
    fn a_declaration_without_a_version_is_bucketed_not_dropped() {
        let f = files(&[
            (
                ".mise.toml",
                "[tools]\n\"nix:go\" = { postinstall = \"true\" }\n\"nix:jq\" = 3\npnpm = {}\n",
            ),
            (TOOL_VERSIONS, "nodejs\n"),
        ]);
        let got = parse_nix_tools(&f);
        assert!(got.nix.is_empty());
        assert_eq!(
            got.malformed,
            vec!["nix:go".to_string(), "nix:jq".to_string()]
        );
        assert!(got.non_nix.contains(&MiseTool {
            token: "pnpm".into(),
            version: "latest".into()
        }));
        assert!(got.non_nix.contains(&MiseTool {
            token: "nodejs".into(),
            version: "latest".into()
        }));
    }

    #[test]
    fn parses_tool_versions_lines() {
        let f = files(&[(
            ".tool-versions",
            "# a comment\n\
             nix:nodejs 20.11.0\n\
             \n\
             python 3.12\n",
        )]);
        let got = parse_nix_tools(&f);
        assert_eq!(
            got.nix,
            vec![NixTool {
                pkg: "nodejs".into(),
                version: "20.11.0".into()
            }]
        );
        assert_eq!(
            got.non_nix,
            vec![MiseTool {
                token: "python".into(),
                version: "3.12".into()
            }]
        );
    }

    #[test]
    fn a_trailing_comment_is_not_read_as_a_version() {
        // mise cuts a `.tool-versions` line at `#`, with or without a space before it.
        assert_eq!(
            parse_tool_versions(b"nodejs # pinned for ci\nlua 5.4.6#x\n  # indented\n"),
            Some(vec![
                ("nodejs".to_string(), String::new()),
                ("lua".to_string(), "5.4.6".to_string())
            ])
        );
    }

    #[test]
    fn a_release_named_like_an_alias_does_not_freeze_it() {
        let pin = |version: &str| Pin {
            commit: "a".repeat(40),
            attr: "nodejs".into(),
            version: version.into(),
        };
        assert!(
            is_frozen("20.11.0", &pin("20.11.0")),
            "an exact pin never rolls"
        );
        assert!(!is_frozen("20", &pin("20.11.0")), "a prefix rolls");
        for alias in ["latest", "stable", ""] {
            assert!(!is_frozen(alias, &pin(alias)), "`{alias}` keeps rolling");
        }
    }

    #[test]
    fn a_move_at_the_same_commit_is_a_roll() {
        // One nixpkgs commit carries several releases, so the commit alone does not say the pin
        // stayed put.
        let tool = NixTool {
            pkg: "python3".into(),
            version: "3".into(),
        };
        let old = Pin {
            commit: "a".repeat(40),
            attr: "python311".into(),
            version: "3.11.9".into(),
        };
        let new = Pin {
            attr: "python312".into(),
            version: "3.12.4".into(),
            ..old.clone()
        };
        assert!(matches!(
            roll_outcome(&tool, Some(&old), &new),
            ToolUpgrade::Rolled { .. }
        ));
        assert!(matches!(
            roll_outcome(&tool, Some(&old), &old),
            ToolUpgrade::Unchanged { .. }
        ));
        assert!(matches!(
            roll_outcome(&tool, None, &old),
            ToolUpgrade::Pinned { .. }
        ));
    }

    #[test]
    fn a_fetch_that_does_not_answer_in_time_is_abandoned() {
        let spawn = |script: &str| {
            std::process::Command::new("/bin/sh")
                .args(["-c", script])
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::piped())
                .spawn()
                .expect("spawn /bin/sh")
        };
        // `exec`, so the child is one process like the `nix eval` this serves: a descendant holding
        // the pipe would outlive the signal.
        let started = std::time::Instant::now();
        let late = read_bounded(
            spawn("exec sleep 30"),
            16,
            std::time::Duration::from_millis(200),
        )
        .expect("the read itself does not fail");
        assert!(late.is_none(), "a child past the deadline answers nothing");
        assert!(
            started.elapsed() < std::time::Duration::from_secs(10),
            "and is not waited for: {:?}",
            started.elapsed()
        );

        // A child that closes its output and keeps running is bounded by the same deadline.
        let started = std::time::Instant::now();
        let lingering = read_bounded(
            spawn("exec >&- 2>&-; exec sleep 30"),
            16,
            std::time::Duration::from_millis(200),
        )
        .expect("the read itself does not fail");
        assert!(
            lingering.is_none(),
            "a child still running past the deadline answers nothing"
        );
        assert!(
            started.elapsed() < std::time::Duration::from_secs(10),
            "and is not waited for: {:?}",
            started.elapsed()
        );

        let answered = read_bounded(
            spawn("printf hello; printf oops >&2"),
            16,
            std::time::Duration::from_secs(30),
        )
        .expect("read")
        .expect("answered in time");
        assert!(answered.status.success());
        assert_eq!(
            (&answered.body[..], &answered.stderr[..]),
            (&b"hello"[..], &b"oops"[..])
        );

        let endless = read_bounded(spawn("yes"), 16, std::time::Duration::from_secs(30))
            .expect("read")
            .expect("ends once the reader stops");
        assert_eq!(
            endless.body.len(),
            17,
            "one byte past the limit, and no more"
        );
    }

    #[test]
    fn highest_precedence_file_wins_for_a_repeated_token() {
        // files are highest-precedence first; the first declaration of a token wins
        let f = files(&[
            ("mise.local.toml", "[tools]\n\"nix:nodejs\" = \"22\"\n"),
            (".mise.toml", "[tools]\n\"nix:nodejs\" = \"20\"\n"),
        ]);
        let got = parse_nix_tools(&f);
        assert_eq!(
            got.nix,
            vec![NixTool {
                pkg: "nodejs".into(),
                version: "22".into()
            }]
        );
    }

    /// The files a config adds rank as the cage's mise ranks them, whatever their place in the
    /// list the trust gate reads them in, which puts them after the fixed names: one outside a
    /// `conf.d` directory above every fixed name, the later in the config's list the higher; one in
    /// a `conf.d` directory below them, and above `.tool-versions`. A tool declared in several
    /// takes the version mise runs.
    #[test]
    fn a_file_the_config_adds_ranks_as_the_cage_s_mise_ranks_it() {
        let tool = |name: &str, version: &str| match name {
            TOOL_VERSIONS => format!("nix:nodejs {version}\n"),
            _ => format!("[tools]\n\"nix:nodejs\" = \"{version}\"\n"),
        };
        let version = |names: &[&str]| {
            let declared: Vec<(&str, String)> = names
                .iter()
                .enumerate()
                .map(|(i, name)| (*name, tool(name, &i.to_string())))
                .collect();
            let declared: Vec<(&str, &str)> = declared
                .iter()
                .map(|(name, body)| (*name, body.as_str()))
                .collect();
            let got = parse_nix_tools(&files(&declared));
            let names: Vec<&str> = got.nix.iter().map(|t| t.version.as_str()).collect();
            names.concat()
        };
        // In the trust gate's order: the fixed names, then the added ones as the config lists them.
        assert_eq!(version(&["mise.toml", "mise.dev.toml"]), "1");
        assert_eq!(version(&["mise.toml", "a.toml", "b.toml"]), "2");
        assert_eq!(version(&["mise.toml", "mise/conf.d/x.toml"]), "0");
        assert_eq!(version(&["mise/conf.d/x.toml", "mise/conf.d/y.toml"]), "1");
        assert_eq!(version(&["mise.toml", "mise/conf.d/x.toml", "a.toml"]), "2");
        // `.tool-versions` ranks below every configuration file, a `conf.d` one included.
        assert_eq!(version(&["mise.toml", TOOL_VERSIONS]), "0");
        assert_eq!(version(&[TOOL_VERSIONS, "mise/conf.d/x.toml"]), "1");
    }

    #[test]
    fn a_malformed_nix_token_is_reported_not_resolved() {
        // a package name carrying a URL-significant character cannot reach the fetch
        let f = files(&[(".mise.toml", "[tools]\n\"nix:bad name\" = \"1\"\n")]);
        let got = parse_nix_tools(&f);
        assert!(got.nix.is_empty());
        // a malformed `nix:` token is reported as such — distinct from a non-`nix:` backend
        assert_eq!(got.malformed, vec!["nix:bad name".to_string()]);
        assert!(got.non_nix.is_empty());
    }

    /// Captured nixhub metadata shape (trimmed), in nixhub's real order — **newest
    /// first**: the newest release (1.7.1) is Darwin-only, then a Linux-only 1.7, then
    /// the oldest 1.6 with both a Linux and a Darwin build. The descending order is what
    /// makes "latest = the newest *compatible* build" a non-trivial assertion.
    fn metadata() -> serde_json::Value {
        serde_json::json!({
            "releases": [
                { "version": "1.7.1", "platforms": [
                    { "system": "aarch64-darwin", "commit_hash": "d".repeat(40), "attribute_path": "jq" }
                ]},
                { "version": "1.7", "platforms": [
                    { "system": "x86_64-linux", "commit_hash": "c".repeat(40), "attribute_path": "jq" }
                ]},
                { "version": "1.6", "platforms": [
                    { "system": "x86_64-linux", "commit_hash": "a".repeat(40), "attribute_path": "jq" },
                    { "system": "aarch64-darwin", "commit_hash": "b".repeat(40), "attribute_path": "jq" }
                ]}
            ]
        })
    }

    #[test]
    fn selects_latest_compatible_release_for_the_system() {
        // 1.7.1 is Darwin-only, so the newest x86_64-linux release is 1.7
        let pin = select_release(&metadata(), "latest", "x86_64-linux").unwrap();
        assert_eq!(pin.version, "1.7");
        assert_eq!(pin.commit, "c".repeat(40));
        assert_eq!(pin.attr, "jq");
    }

    #[test]
    fn selects_an_exact_version_and_its_per_system_commit() {
        let pin = select_release(&metadata(), "1.6", "x86_64-linux").unwrap();
        assert_eq!(pin.version, "1.6");
        assert_eq!(pin.commit, "a".repeat(40));
        // the Darwin commit of the same release is never chosen on Linux
        assert_ne!(pin.commit, "b".repeat(40));
    }

    #[test]
    fn a_bare_major_prefix_matches_the_newest_in_that_series() {
        // `1` extends to the newest compatible `1.x`, here 1.7 (1.7.1 is Darwin-only)
        let pin = select_release(&metadata(), "1", "x86_64-linux").unwrap();
        assert_eq!(pin.version, "1.7");
    }

    #[test]
    fn no_match_or_no_compatible_platform_yields_none() {
        // an unknown version
        assert!(select_release(&metadata(), "9.9", "x86_64-linux").is_none());
        // a system nixhub has no build for
        assert!(select_release(&metadata(), "latest", "riscv64-linux").is_none());
    }

    /// The validators below keep a hostile URL out of the fetch expression; this asks nix whether
    /// the URLs they *admit* still compose into an expression. See
    /// [`crate::testutil::assert_nix_parses`].
    #[test]
    fn the_fetch_expr_is_one_nix_accepts() {
        let Some(instantiate) = crate::testutil::nix_instantiate() else {
            skip_incapable!("skipping fetch expr parse: no nix-instantiate on this host");
            return;
        };
        // The three shapes callers really pass: a plain metadata URL, one carrying a query string
        // with percent-encoding (the case the `{ url; name; }` form exists for), and an apt index.
        for url in [
            "https://www.nixhub.io/packages/nodejs?_data=routes%2F_nixhub.packages.%24pkg._index",
            "https://search.example.org/q?name=gcc-unwrapped&v=1.7-bin",
            "https://deb.example.org/debian/dists/stable/main/binary-amd64/Packages",
        ] {
            crate::testutil::assert_nix_parses(
                &instantiate,
                "nixhub::fetch_expr",
                &fetch_expr(url),
            );
        }
    }

    #[test]
    fn validators_reject_injection_and_malformed_values() {
        assert!(is_valid_pkg("nodejs") && is_valid_pkg("python3") && is_valid_pkg("gcc-unwrapped"));
        for bad in ["", "a b", "a\"b", "a$b", "a/b", "a;b", ".", ".."] {
            assert!(!is_valid_pkg(bad), "{bad} should be rejected");
        }
        assert!(
            is_valid_version("20") && is_valid_version("1.7-bin") && is_valid_version("latest")
        );
        for bad in ["", "lts/iron", "a@b", "a b"] {
            assert!(!is_valid_version(bad), "{bad} should be rejected");
        }
        assert!(is_commit(&"a".repeat(40)));
        assert!(!is_commit(&"A".repeat(40)) && !is_commit("abc") && !is_commit(&"a".repeat(39)));
    }

    #[test]
    fn resolution_lock_roundtrips_and_skips_corrupt_entries() {
        use crate::testutil::TmpDir;
        let dir = TmpDir::new();
        let path = dir.join("tools.lock");

        // A lock that is there and cannot be read is not an empty one: its pins would be resolved
        // again, and written over.
        std::fs::write(&path, b"jq\tlatest\tx86_64-linux\t\xff\n").unwrap();
        let refused = ResolutionLock::read(&path)
            .err()
            .expect("a lock that is no text was read as an empty one")
            .to_string();
        assert!(refused.contains("tools.lock"), "{refused}");
        std::fs::remove_file(&path).unwrap();

        // an absent lock is empty
        assert!(
            ResolutionLock::read(&path)
                .unwrap()
                .get("jq", "latest", "x86_64-linux")
                .is_none()
        );

        // a recorded pin round-trips through write + read
        let pin = Pin {
            commit: "a".repeat(40),
            attr: "jq".into(),
            version: "1.7".into(),
        };
        let mut lock = ResolutionLock::read(&path).unwrap();
        lock.insert("jq", "latest", "x86_64-linux", &pin);
        lock.write(&path).unwrap();
        assert_eq!(
            ResolutionLock::read(&path)
                .unwrap()
                .get("jq", "latest", "x86_64-linux"),
            Some(pin)
        );
        // the version request is part of the key, so a different one is a miss
        assert!(
            ResolutionLock::read(&path)
                .unwrap()
                .get("jq", "1.6", "x86_64-linux")
                .is_none()
        );

        // a corrupt line (non-hex commit) is skipped, so the entry re-resolves
        std::fs::write(&path, "jq\tlatest\tx86_64-linux\tNOTHEX\tjq\t1.7\n").unwrap();
        assert!(
            ResolutionLock::read(&path)
                .unwrap()
                .get("jq", "latest", "x86_64-linux")
                .is_none()
        );
    }
}

/// Resolving against the real nixhub needs the network and a real nix, so this is an
/// integration check: it skips where nix is absent, and otherwise proves the GET +
/// selection yields a well-formed pin for a known package.
#[cfg(test)]
mod resolve_tests {
    use super::*;
    use crate::testutil::TmpDir;

    /// The host of [`NIXHUB_BASE`].
    fn nixhub() -> &'static str {
        NIXHUB_BASE.split('/').nth(2).expect("a URL with a host")
    }

    #[test]
    fn resolves_a_known_package_to_a_pinned_commit_and_attribute() {
        let Some(nix) = store::resolve_nix(None) else {
            skip_incapable!("skipping nixhub resolution: no nix on PATH");
            return;
        };
        let data = TmpDir::new();
        let layout = Layout::under(data.path());

        let tool = NixTool {
            pkg: "jq".into(),
            version: "latest".into(),
        };
        let resolved = crate::testutil::provisioned_from("nixhub resolution", &[nixhub()], || {
            resolve(&nix, &layout, &tool, &current_system(), false)
        });
        let Some(pin) = resolved else {
            return;
        };
        assert!(
            is_commit(&pin.commit),
            "not a 40-hex commit: {}",
            pin.commit
        );
        assert_eq!(pin.attr, "jq", "jq resolves to the jq attribute");
        assert!(!pin.version.is_empty());
    }

    #[test]
    fn provisions_a_trusted_nix_tool_and_withholds_an_untrusted_one() {
        let Some(nix) = store::resolve_nix(None) else {
            skip_incapable!("skipping nix-tool provisioning: no nix on PATH");
            return;
        };
        let data = TmpDir::new();
        let layout = Layout::under(data.path());
        let proj = TmpDir::new();
        // a `nix:` tool sbx provisions, beside a non-`nix:` tool the launcher auto-equips
        // in-cage (so `provision` neither realises nor warns about it) and a malformed `nix:`
        // token it does warn about
        let files = vec![(
            ".mise.toml".to_string(),
            b"[tools]\n\"nix:jq\" = \"latest\"\nnode = \"20\"\n\"nix:bad name\" = \"1\"\n".to_vec(),
        )];

        // untrusted: nothing is realised — the nix tool is withheld, the malformed one warned
        let out = provision(
            &nix,
            &layout,
            proj.path(),
            &files,
            crate::trust::TrustState::Untrusted,
            &current_system(),
        )
        .expect("untrusted provisioning withholds rather than failing");
        assert!(
            out.bins.is_empty(),
            "an untrusted project provisions no tools"
        );
        assert!(out.roots.is_empty(), "an untrusted project seeds no roots");
        assert!(
            out.warnings
                .iter()
                .any(|w| w.contains("withholding") && w.contains("jq"))
        );
        // the malformed `nix:` token is reported; the non-`nix:` `node` is NOT (it is
        // auto-equipped by the launcher, not provisioned here)
        assert!(
            out.warnings
                .iter()
                .any(|w| w.contains("malformed") && w.contains("bad name"))
        );
        assert!(
            !out.warnings.iter().any(|w| w.contains("node")),
            "a non-nix: tool is auto-equipped in-cage, so `provision` must not warn about it"
        );

        // trusted: jq is resolved via nixhub and realised onto a bin dir (needs the net)
        let servers = [nixhub(), "github.com", "cache.nixos.org"];
        let provisioned =
            crate::testutil::provisioned_from("nix-tool provisioning", &servers, || {
                provision(
                    &nix,
                    &layout,
                    proj.path(),
                    &files,
                    crate::trust::TrustState::Trusted,
                    &current_system(),
                )
            });
        let Some(out) = provisioned else {
            return;
        };
        assert_eq!(out.bins.len(), 1, "only the `nix:` tool is provisioned");
        assert_eq!(out.roots.len(), 1, "the provisioned tool surfaces one root");
        assert!(
            store::physical_path(&layout, &out.bins[0])
                .join("jq")
                .exists(),
            "jq missing from the provisioned bin dir"
        );
        // the surfaced root is the logical store path the bin dir sits under
        assert_eq!(out.bins[0], out.roots[0].join("bin"));
        // the resolution was locked, so a later launch need not query nixhub again
        let projects = layout.data_dir().join("projects");
        let locked = std::fs::read_dir(&projects)
            .map(|dir| dir.flatten().any(|e| e.path().join("tools.lock").is_file()))
            .unwrap_or(false);
        assert!(locked, "the tool resolution was not written to a lock");
    }

    #[test]
    fn an_untrusted_projects_nix_tools_are_withheld_without_invoking_nix() {
        // The trust-boundary property — an untrusted project's `nix:` tools are withheld — is
        // decided BEFORE any nix is invoked, so it is verifiable in the pipeline (no `resolve_nix`
        // skip) with a bogus nix path. A regression that dropped the gate would now fail in CI.
        let data = TmpDir::new();
        let layout = Layout::under(data.path());
        let proj = TmpDir::new();
        let files = vec![(
            ".mise.toml".to_string(),
            b"[tools]\n\"nix:jq\" = \"latest\"\nnode = \"20\"\n\"nix:bad name\" = \"1\"\n".to_vec(),
        )];
        let out = provision(
            Path::new("/nonexistent/sbx-test-nix"),
            &layout,
            proj.path(),
            &files,
            crate::trust::TrustState::Untrusted,
            &current_system(),
        )
        .expect("untrusted provisioning withholds rather than failing, touching no nix");
        assert!(
            out.bins.is_empty(),
            "an untrusted project provisions no tools"
        );
        assert!(out.roots.is_empty(), "an untrusted project seeds no roots");
        assert!(
            out.warnings
                .iter()
                .any(|w| w.contains("withholding") && w.contains("jq"))
        );
        assert!(
            out.warnings
                .iter()
                .any(|w| w.contains("malformed") && w.contains("bad name"))
        );
    }

    #[test]
    fn upgrade_tools_classifies_prunes_and_is_best_effort() {
        use crate::store::Layout;
        use crate::testutil::TmpDir;

        let data = TmpDir::new();
        let layout = Layout::under(data.path());
        let project = TmpDir::new();
        let system = current_system();

        // Seed the per-project lock the same way the launcher would, then drive an
        // upgrade. A non-existent nix makes every re-resolution fail, so each branch is
        // exercised offline: the exact-locked tool skips the query, the floating ones take
        // the best-effort path keeping their prior pin, and the stale entry is pruned.
        let id = super::super::binds::project_runtime_id(project.path()).expect("project id");
        let lock_path = layout
            .data_dir()
            .join("projects")
            .join(&id)
            .join(TOOLS_LOCK);
        let commit = "a".repeat(40);
        let pin = |v: &str| Pin {
            commit: commit.clone(),
            attr: "x".to_string(),
            version: v.to_string(),
        };
        let mut seed = ResolutionLock::read(Path::new("/nonexistent-seed")).unwrap();
        seed.insert("jq", "1.7.1", &system, &pin("1.7.1")); // exact-locked → Unchanged, no query
        seed.insert("ripgrep", "latest", &system, &pin("14.1.0")); // floating-locked → Failed, kept
        seed.insert("oldtool", "1.0", &system, &pin("1.0")); // not declared → Pruned
        seed.insert("jq", "1.7.1", "x999-other", &pin("1.7.1")); // other system → kept silently
        seed.write(&lock_path).expect("seed the lock");

        let mise_files = vec![(
            ".mise.toml".to_string(),
            "[tools]\n\
             \"nix:jq\" = \"1.7.1\"\n\
             \"nix:ripgrep\" = \"latest\"\n\
             \"nix:newtool\" = \"latest\"\n\
             node = \"18\"\n"
                .as_bytes()
                .to_vec(),
        )];

        let bogus_nix = Path::new("/nonexistent/sbx-test-nix");
        // A dry run first: the same outcomes, and the lock exactly as it was seeded.
        let seeded = std::fs::read(&lock_path).expect("the seeded lock");
        let dry = upgrade_tools(
            bogus_nix,
            &layout,
            project.path(),
            &mise_files,
            &system,
            crate::sandbox::RollMode::DryRun,
        )
        .expect("a dry run reports");
        assert_eq!(
            std::fs::read(&lock_path).expect("the lock"),
            seeded,
            "a dry run writes nothing"
        );
        let outcomes = upgrade_tools(
            bogus_nix,
            &layout,
            project.path(),
            &mise_files,
            &system,
            crate::sandbox::RollMode::Apply,
        )
        .expect("upgrade_tools rewrites the lock");
        assert_eq!(
            format!("{dry:?}"),
            format!("{outcomes:?}"),
            "a dry run reports what the roll then does"
        );

        assert!(
            outcomes
                .iter()
                .any(|o| matches!(o, ToolUpgrade::Unchanged { pkg, .. } if pkg == "jq")),
            "an exact-locked tool is unchanged without a query: {outcomes:?}"
        );
        assert!(
            outcomes.iter().any(|o| matches!(
                o,
                ToolUpgrade::Failed { pkg, kept: Some(v), .. } if pkg == "ripgrep" && v == "14.1.0"
            )),
            "a floating-locked tool that fails to re-resolve keeps its pin: {outcomes:?}"
        );
        assert!(
            outcomes.iter().any(|o| matches!(
                o,
                ToolUpgrade::Failed { pkg, kept: None, .. } if pkg == "newtool"
            )),
            "an unlocked tool that fails to re-resolve is reported with no pin: {outcomes:?}"
        );
        assert!(
            outcomes
                .iter()
                .any(|o| matches!(o, ToolUpgrade::Pruned { pkg, .. } if pkg == "oldtool")),
            "an undeclared entry on this system is pruned: {outcomes:?}"
        );
        assert!(
            outcomes
                .iter()
                .any(|o| matches!(o, ToolUpgrade::Ignored { token, mise_managed: true } if token == "node")),
            "a non-nix: backend is reported as mise-managed, never silently dropped: {outcomes:?}"
        );
        assert!(
            !outcomes
                .iter()
                .any(|o| matches!(o, ToolUpgrade::Pruned { pkg, .. } if pkg == "jq")),
            "the other-system entry must not be pruned: {outcomes:?}"
        );

        // The persisted lock reflects the same decisions.
        let after = ResolutionLock::read(&lock_path).unwrap();
        assert!(
            after.get("jq", "1.7.1", &system).is_some(),
            "the declared current-system tool stays"
        );
        assert!(
            after.get("jq", "1.7.1", "x999-other").is_some(),
            "another host's still-valid pin is preserved"
        );
        assert!(
            after.get("ripgrep", "latest", &system).is_some(),
            "a failed re-resolution keeps the prior pin (best effort)"
        );
        assert!(
            after.get("oldtool", "1.0", &system).is_none(),
            "the stale entry was pruned from the lock"
        );
        assert!(
            after.get("newtool", "latest", &system).is_none(),
            "a tool that never resolved is not written to the lock"
        );
    }

    /// A first pin is merged into the lock as it reads by then: a pin of another tool stays, and so
    /// does one an upgrade wrote for this very tool, which is the one the launch goes on with.
    #[test]
    fn a_first_pin_replaces_none_that_was_written_meanwhile() {
        use crate::testutil::TmpDir;
        let data = TmpDir::new();
        let layout = Layout::under(data.path());
        let lock_path = data.path().join(TOOLS_LOCK);
        let pin = |v: &str| Pin {
            commit: "a".repeat(40),
            attr: "x".to_string(),
            version: v.to_string(),
        };
        let tool = |pkg: &str| NixTool {
            pkg: pkg.to_string(),
            version: "latest".to_string(),
        };
        let first = |pkg: &str, v: &str| {
            let kept = pin_first(&layout, &lock_path, &tool(pkg), "x86_64-linux", pin(v));
            kept.unwrap().version
        };
        assert_eq!(first("jq", "2.0"), "2.0");
        assert_eq!(first("ripgrep", "14.1.0"), "14.1.0");
        assert_eq!(first("jq", "1.0"), "2.0");
        let after = ResolutionLock::read(&lock_path).unwrap();
        let held = |pkg: &str| after.get(pkg, "latest", "x86_64-linux").unwrap().version;
        assert_eq!(
            (held("jq"), held("ripgrep")),
            ("2.0".into(), "14.1.0".into())
        );
    }

    /// What a launch builds is the pin its lock ends up with, not the one it resolved: the stand-in
    /// for `nix` writes the lock an upgrade would before it answers, and builds nothing.
    #[test]
    fn a_first_launch_builds_the_pin_an_upgrade_wrote_meanwhile() {
        use crate::testutil::{TmpDir, wait_out_writers, write_script};
        let data = TmpDir::new();
        let layout = Layout::under(data.path());
        let project = TmpDir::new();
        let system = current_system();
        let id = super::super::binds::project_runtime_id(project.path()).expect("project id");
        let lock_path = layout.data_dir().join("projects").join(&id);
        let lock_path = lock_path.join(TOOLS_LOCK);
        let (rolled, resolved) = ("a".repeat(40), "b".repeat(40));
        let newer = data.join("newer.lock");
        let mut disk = ResolutionLock::read(&newer).unwrap();
        let pin = Pin {
            commit: rolled.clone(),
            attr: "jq".to_string(),
            version: "2.0".to_string(),
        };
        disk.insert("jq", "latest", &system, &pin);
        disk.write(&newer).expect("the upgrade's lock");
        let answer = serde_json::json!({"releases": [{"version": "1.0", "platforms": [
            {"system": system, "commit_hash": resolved, "attribute_path": "jq"}
        ]}]});
        let nix = data.join("nix");
        let quoted = |path: &Path| crate::sandbox::shell_quote(&path.to_string_lossy());
        let lock = quoted(&lock_path);
        write_script(
            &nix,
            &format!(
                "[ ! -e {lock} ] || exit 1\nmkdir -p \"$(dirname {lock})\"\ncp {} {lock}\n\
                 printf '%s' '{answer}'",
                quoted(&newer)
            ),
        );
        wait_out_writers(&nix);
        let files = [(
            ".mise.toml".to_string(),
            b"[tools]\n\"nix:jq\" = \"latest\"\n".to_vec(),
        )];
        let trusted = crate::trust::TrustState::Trusted;
        let failed = provision(&nix, &layout, project.path(), &files, trusted, &system)
            .map(|_| ())
            .expect_err("nothing is built")
            .to_string();
        assert!(
            failed.contains(&format!("jq@2.0 -> {rolled}#jq")),
            "{failed}"
        );
    }

    /// Roll the tools `files` declare in `project`, running `meanwhile` while the roll resolves:
    /// its `nix` is a stand-in that says it has started, waits until `meanwhile` is done, and
    /// fails.
    fn roll_resolving_while(
        layout: &Layout,
        project: &Path,
        files: &[(String, Vec<u8>)],
        system: &str,
        meanwhile: impl FnOnce(),
    ) -> Vec<ToolUpgrade> {
        use crate::testutil::{TmpDir, sh_word, write_script};
        use std::time::{Duration, Instant};
        let dir = TmpDir::new();
        let (started, done) = (dir.join("started"), dir.join("done"));
        let nix = dir.join("nix");
        write_script(
            &nix,
            &format!(
                ": > {}\nn=0\n\
                 while [ ! -e {} ] && [ $n -lt 600 ]; do sleep 0.1; n=$((n+1)); done\n\
                 exit 1",
                sh_word(&started),
                sh_word(&done)
            ),
        );
        std::thread::scope(|threads| {
            let roll = threads.spawn(|| {
                let apply = crate::sandbox::RollMode::Apply;
                upgrade_tools(&nix, layout, project, files, system, apply)
            });
            let deadline = Instant::now() + Duration::from_secs(60);
            while !started.exists() && !roll.is_finished() && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(10));
            }
            let resolving = started.exists() && !roll.is_finished();
            meanwhile();
            std::fs::write(&done, b"").expect("let the stand-in go");
            let outcomes = roll.join().unwrap().expect("the roll");
            assert!(resolving, "the roll resolved nothing: {outcomes:?}");
            outcomes
        })
    }

    /// A roll writes what it decided onto the lock as it reads at the end, under the writer guard: a
    /// pin a launch wrote while the roll resolved survives, and the roll's pruning still lands.
    #[test]
    fn a_roll_keeps_a_pin_a_launch_wrote_while_it_resolved() {
        use crate::testutil::TmpDir;
        let data = TmpDir::new();
        let layout = Layout::under(data.path());
        let project = TmpDir::new();
        let system = current_system();
        let id = super::super::binds::project_runtime_id(project.path()).expect("project id");
        let lock_path = layout
            .data_dir()
            .join("projects")
            .join(&id)
            .join(TOOLS_LOCK);
        let pin = |v: &str| Pin {
            commit: "a".repeat(40),
            attr: "x".to_string(),
            version: v.to_string(),
        };
        let mut seed = ResolutionLock::read(Path::new("/nonexistent-seed")).unwrap();
        seed.insert("ripgrep", "latest", &system, &pin("14.1.0"));
        seed.insert("oldtool", "1.0", &system, &pin("1.0"));
        seed.write(&lock_path).expect("seed the lock");
        let mise_files = vec![(
            ".mise.toml".to_string(),
            b"[tools]\n\"nix:ripgrep\" = \"latest\"\n".to_vec(),
        )];

        // While the roll resolves, a launch pins a tool of its own, the way `provision` does.
        roll_resolving_while(&layout, project.path(), &mise_files, &system, || {
            let _writing =
                store::hold_lock_for_write(&layout, &lock_path, &|_| {}).expect("the guard");
            let mut theirs = ResolutionLock::read(&lock_path).unwrap();
            theirs.insert("jq", "1.7.1", &system, &pin("1.7.1"));
            theirs.write(&lock_path).expect("the launch's write");
        });

        let after = ResolutionLock::read(&lock_path).unwrap();
        assert!(
            after.get("jq", "1.7.1", &system).is_some(),
            "the launch's pin survives the roll"
        );
        assert!(
            after.get("oldtool", "1.0", &system).is_none(),
            "the roll's pruning still lands"
        );
    }

    /// A roll prunes an entry no longer declared only while it holds what the roll's snapshot read:
    /// one a launch rewrote while the roll resolved comes from a newer reading of the config, and
    /// stays.
    #[test]
    fn a_roll_keeps_a_stale_entry_a_launch_rewrote_while_it_resolved() {
        use crate::testutil::TmpDir;
        let data = TmpDir::new();
        let layout = Layout::under(data.path());
        let project = TmpDir::new();
        let system = current_system();
        let id = super::super::binds::project_runtime_id(project.path()).expect("project id");
        let lock_path = layout
            .data_dir()
            .join("projects")
            .join(&id)
            .join(TOOLS_LOCK);
        let pin = |commit: char| Pin {
            commit: commit.to_string().repeat(40),
            attr: "x".to_string(),
            version: "1.0".to_string(),
        };
        let mut seed = ResolutionLock::read(Path::new("/nonexistent-seed")).unwrap();
        seed.insert("ripgrep", "latest", &system, &pin('a'));
        seed.insert("oldtool", "1.0", &system, &pin('a'));
        seed.write(&lock_path).expect("seed the lock");
        let mise_files = vec![(
            ".mise.toml".to_string(),
            b"[tools]\n\"nix:ripgrep\" = \"latest\"\n".to_vec(),
        )];

        // While the roll resolves, a launch whose config declares `oldtool` again pins it anew.
        let outcomes = roll_resolving_while(&layout, project.path(), &mise_files, &system, || {
            let _writing =
                store::hold_lock_for_write(&layout, &lock_path, &|_| {}).expect("the guard");
            let mut theirs = ResolutionLock::read(&lock_path).unwrap();
            theirs.insert("oldtool", "1.0", &system, &pin('b'));
            theirs.write(&lock_path).expect("the launch's write");
        });

        assert_eq!(
            ResolutionLock::read(&lock_path)
                .unwrap()
                .get("oldtool", "1.0", &system),
            Some(pin('b')),
            "the launch's newer pin survives the roll that read the tool as stale"
        );
        assert!(
            !outcomes
                .iter()
                .any(|o| matches!(o, ToolUpgrade::Pruned { pkg, .. } if pkg == "oldtool")),
            "the roll does not report as pruned the entry it kept: {outcomes:?}"
        );
    }
}

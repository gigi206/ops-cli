//! Remote plugin stores: fetch, verify, and cache.
//!
//! A remote plugin store is a git repository whose root carries a signed `catalogue.toml`
//! (and a detached `catalogue.toml.sig`) plus the plugin directories the catalogue pins.
//! This module is the impure shell around [`crate::plugins::catalogue`]'s pure trust core: it
//! drives `git` to fetch a store, verifies the catalogue's Ed25519 signature against the
//! store's configured public key, and — only on success — caches the result under
//! `<data>/stores/<name>/`, where it is trusted by location (owner-only, a project cannot
//! write there).
//!
//! The fetch is **clone-always into a private staging tree, then an atomic swap**: a store
//! is cloned fresh, verified, and the whole staged directory is `rename`d into place in one
//! step. There is no in-place `git pull`, so there is no merge, dirty-tree, or partial-write
//! state to reason about — a failed or unverifiable fetch leaves any prior cache untouched
//! and places nothing. Authenticity rests entirely on the signature: git moves bytes and
//! checks their integrity, never their origin, so the transport is not a trust boundary.

use super::catalogue::Unverified;
use super::{ensure_owner_only, write_owner_only};
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair};
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::process::Command;

/// The file names a store repository must carry at its root.
const CATALOGUE: &str = "catalogue.toml";
const CATALOGUE_SIG: &str = "catalogue.toml.sig";

/// The bookkeeping a configured store's cache directory holds alongside its `checkout/`:
/// the origin and pinned trust anchor, and the highest catalogue revision yet accepted.
const STORE_TOML: &str = "store.toml";
const CATALOGUE_LOCK: &str = "catalogue.lock";
const CHECKOUT: &str = "checkout";

/// The staging-tree name prefixes, one per fetching verb. They differ on purpose: a tree left
/// behind under the data directory names the verb that leaked it, so an aborted fetch and an
/// aborted probe are told apart rather than pooled under one name.
pub(super) const STAGE_PREFIX: &str = ".store-stage";
pub(super) const PROBE_PREFIX: &str = ".store-probe";

/// The public-key file a store repository carries at its root.
///
/// The trust anchor is never this file: it is the key recorded in `store.toml`. What this file is
/// depends on who reads it, and there are four readers, which is why they are listed rather than
/// summarised — an enumeration that is wrong is worse than none, and this one said `update` never
/// reads it while `update` does:
///
/// - a trust-on-first-use add (`--trust`) learns the key it then pins, the one read that *becomes*
///   an anchor. A pinned add (`--key`) ignores the file entirely;
/// - `rekey --trust` does the same, for a store that rotated its signing key;
/// - [`shipped_pubkey`] reads it from a throwaway clone so `sbx plugins store` can show a user the
///   key a URL ships before they decide to pin it. Nothing is trusted by that read, and it says so;
/// - `update` reads it **after** a verification failure, and only to name the likeliest cause: the
///   store now ships a different key than the one pinned. It never becomes the anchor there.
///
/// [`publish`] writes it, which is the fifth site and the reason the four are worth naming: a
/// reader looking for "who consults this" finds a writer too.
///
/// `every_repo_pubkey_reader_is_named_in_its_doc` counts the call sites against this list.
const REPO_PUBKEY: &str = "pubkey";

/// The git attribute file a publish writes at the store root, disabling end-of-line conversion for
/// every file so the signed catalogue bytes survive a clone unchanged.
const GITATTRIBUTES: &str = ".gitattributes";

/// What [`GITATTRIBUTES`] holds: git converts the line ends of no file.
const KEEP_BYTES: &[u8] = b"* -text\n";

/// The four files a publish writes at the store root.
const ROOT_FILES: [&str; 4] = [CATALOGUE, CATALOGUE_SIG, REPO_PUBKEY, GITATTRIBUTES];

/// What a successful add cached: the store's name, the verified catalogue it now holds, the
/// public key that was pinned, and whether that key was accepted on first use — enough for the
/// command surface to report what was configured (and to warn on a TOFU pin) without re-reading
/// the cache.
#[derive(Debug)]
pub(crate) struct Added {
    pub(crate) name: String,
    /// Where it was fetched from, as recorded ([`recorded_url`]).
    pub(crate) url: String,
    pub(crate) catalogue: crate::plugins::catalogue::Catalogue,
    pub(crate) pubkey: [u8; 32],
    pub(crate) tofu: bool,
}

/// How an add — or a rotation — learns the key it pins: a key the user supplied out of band (the
/// strong form), or trust on first use, accepting the key the store ships and pinning it, verifying
/// the catalogue against that very key. TOFU has no first-fetch authenticity (a malicious author
/// controls both the key and the catalogue); its value is establishing the pin that every later
/// `update` then enforces.
pub(crate) enum TrustChoice {
    Pinned([u8; 32]),
    Tofu,
}

/// Configure a new remote plugin store and fetch it for the first time with a **pinned** key the
/// user supplied out of band. The repository is cloned, its catalogue verified against `pubkey`,
/// and the verified result cached under `<data>/stores/<name>/`.
pub(crate) fn add(
    layout: &crate::store::Layout,
    name: &str,
    url: &str,
    pubkey: [u8; 32],
    git: &Path,
) -> Result<Added, String> {
    add_inner(layout, name, url, &TrustChoice::Pinned(pubkey), git)
}

/// Configure a new remote plugin store on **trust on first use**: clone it, read the public key it
/// ships, pin that key, and verify the catalogue against it. The pinned key is what every later
/// `update` enforces, so a subsequent re-key by the remote is refused — rotating a pinned key is
/// [`rekey`], which alerts, confirms and carries the rollback floor over. Weaker first-fetch trust
/// than a pinned `add`; the caller is expected to surface the pinned key for out-of-band
/// verification.
pub(crate) fn add_tofu(
    layout: &crate::store::Layout,
    name: &str,
    url: &str,
    git: &Path,
) -> Result<Added, String> {
    add_inner(layout, name, url, &TrustChoice::Tofu, git)
}

/// The shared body of [`add`] and [`add_tofu`]. Fail-closed and all-or-nothing — a bad name, an
/// already-configured store, an unreachable or malformed repository, a missing key (TOFU) or a
/// missing or invalid signature each refuse before anything is placed, and a failure removes the
/// staging tree so no partial store is ever left behind.
fn add_inner(
    layout: &crate::store::Layout,
    name: &str,
    url: &str,
    trust: &TrustChoice,
    git: &Path,
) -> Result<Added, String> {
    // The name becomes a directory under the data dir, so it is held to the same safe
    // single-component rule as an installed plugin's name.
    crate::plugins::validate_store_name(name)?;
    let url = &recorded_url(url)?;

    let dest = layout.store_path(name);
    if dest.exists() {
        return Err(format!(
            "a store named `{name}` is already configured — remove it first with \
             `sbx plugins store rm {name}`"
        ));
    }

    // Stage the whole store directory (its checkout, config, and lock) in a private sibling
    // of the final location, so a crash or a concurrent add never leaves a half-built store
    // at the real name.
    let (stage, checkout) = staged_clone(layout, STAGE_PREFIX, url, git)?;

    // The key to verify against: the one the user pinned, or — on trust on first use — the one the
    // store ships, learned only now. Either way the catalogue must verify against it, so a TOFU pin
    // is still self-consistent (the catalogue is signed by the very key being pinned).
    let (pubkey, tofu) = match trust {
        TrustChoice::Pinned(k) => (*k, false),
        TrustChoice::Tofu => (read_repo_pubkey(&checkout)?, true),
    };

    // Verify before trusting: check the signature against the key and parse the *same* bytes.
    // Only a verified catalogue is ever cached, so a later read of the cache can trust it by
    // location.
    let (catalogue_bytes, signature) = catalogue_and_signature(&checkout)?;
    let catalogue =
        crate::plugins::catalogue::verified_catalogue(&catalogue_bytes, &signature, &pubkey)
            .map_err(|why| why.to_string())?;

    seal_stage(&stage, url, &pubkey, tofu, catalogue.rev)?;

    ensure_owner_only(&layout.stores_dir())?;
    let _held = super::hold(layout, super::Tree::Stores)?;
    match std::fs::rename(&stage.0, &dest) {
        Ok(()) => {
            crate::sandbox::atomicfile::sync_dir(&layout.stores_dir());
            Ok(Added {
                name: name.to_string(),
                url: url.clone(),
                catalogue,
                pubkey,
                tofu,
            })
        }
        Err(e) => {
            // A non-empty destination means a store of that name appeared between the check
            // and the rename — refuse rather than overwrite. The stage guard cleans up.
            if dest.exists() {
                Err(format!(
                    "a store named `{name}` appeared concurrently — remove it first with \
                     `sbx plugins store rm {name}`"
                ))
            } else {
                Err(format!("could not place the store cache: {e}"))
            }
        }
    }
}

/// Read the public key a store repository ships at its root (`pubkey`, hex-encoded) — the key a
/// trust-on-first-use add pins. A store that ships none cannot be trusted on first use: refuse and
/// point at the pinned `--key` alternative.
///
/// Through [`read_store_file`], like the catalogue and the signature. This is a root file of a
/// freshly cloned, entirely untrusted repository, and it is read **earlier than either of them** —
/// before any signature exists to check — so it is the read that most needs the guard, not the one
/// that can do without it. A plain `read_to_string` would follow the leaf symlink with no ceiling:
/// a `pubkey -> /dev/zero` in a store repository would be read until the host ran out of memory,
/// and a `pubkey -> /dev/urandom` would never return at all.
fn read_repo_pubkey(checkout: &Path) -> Result<[u8; 32], String> {
    let bytes = read_store_file(
        &checkout.join(REPO_PUBKEY),
        REPO_PUBKEY,
        &format!(
            "this store ships no `{REPO_PUBKEY}` file, so there is no key to trust on first use — \
             supply `--key <hex|@file>` to pin a key you obtained out of band"
        ),
    )?;
    let hex = String::from_utf8(bytes)
        .map_err(|_| format!("the store's `{REPO_PUBKEY}` is not valid text"))?;
    decode_key(&hex)
}

/// What [`verify_key`] found. The supplied key matched in both cases — a mismatch is an error, not
/// a variant — and they differ only in whether that clears a standing caution: a key accepted on
/// first use is now confirmed and its record says so, or it had been supplied out of band all
/// along and there was nothing left to record.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Verified {
    /// The supplied key matched the pinned one, which is no longer marked as merely accepted.
    Confirmed,
    /// The supplied key matched, and the store was already configured from a key the user supplied
    /// — there was no standing caution to clear, so nothing was written. An idempotent no-op, not a
    /// skipped comparison: a key that does not match is refused whichever way the store was pinned.
    AlreadyPinned,
}

/// Confirm a store's pinned key against one the user obtained elsewhere, closing the open end of
/// trust-on-first-use: the key was accepted from the store itself, and only a second source can say
/// it is the author's.
///
/// This changes **no** enforcement — the pinned key is unchanged, and a fetch already verifies the
/// catalogue against it either way. It records that the key has been confirmed, so the standing
/// caution stops being shown. That matters because a caution with no way out is one a user learns
/// to ignore.
///
/// A mismatch is refused loudly and changes nothing: the store is not the one the supplied key
/// belongs to. No fetch and no network — only the owner-only cache is read and rewritten.
///
/// The comparison comes **before** the idempotence check, and the order is the whole command. A
/// key supplied out of band at `add` time is not thereby the right key: the usual way to end up
/// pinned to an attacker's key is to have pasted it from a page the attacker controls, and this is
/// the one command that exists to catch that. Returning early on a pinned store would answer
/// `verified`, with exit 0, to a key nothing had looked at — so `AlreadyPinned` means "it matched,
/// and there was no standing caution left to clear", never "I did not look".
pub(crate) fn verify_key(
    layout: &crate::store::Layout,
    name: &str,
    supplied: [u8; 32],
) -> Result<Verified, String> {
    // Asked before the lock as well as under it, so a name no store has creates no lock file.
    read_configured(layout, name)?;
    let _held = super::hold(layout, super::Tree::Stores)?;
    let cfg = read_configured(layout, name)?;
    if cfg.pubkey != supplied {
        return Err(format!(
            "the key pinned for store `{name}` is not the one you supplied — this store is not \
             the one that key belongs to, and nothing was changed\n  pinned:   {}\n  \
             supplied: {}",
            crate::plugins::catalogue::to_hex(&cfg.pubkey),
            crate::plugins::catalogue::to_hex(&supplied)
        ));
    }
    if !cfg.tofu {
        return Ok(Verified::AlreadyPinned);
    }

    record_confirmation(&layout.store_path(name), &cfg.url, &cfg.pubkey)?;
    Ok(Verified::Confirmed)
}

/// Rewrite the `store.toml` in the store directory `dir` to record its key, `pubkey`, as confirmed.
///
/// The file carries the trust anchor: a partial write would leave the store unreadable (a missing
/// or malformed one is a hard failure, deliberately). So it is staged owner-only beside the record,
/// made durable and renamed over it, and a reader sees the old record or the new one and never a
/// torn file. A name already taken beside it is stepped over, not removed. The directory must still
/// be there: a store removed since its configuration was read is not brought back holding this one
/// file.
fn record_confirmation(dir: &Path, url: &str, pubkey: &[u8; 32]) -> Result<(), String> {
    let text = store_toml(url, pubkey, false)?;
    crate::sandbox::atomicfile::write_atomic_into_existing_dir(
        &dir.join(STORE_TOML),
        text.as_bytes(),
        Some(0o600),
    )
    .map_err(|e| format!("cannot record the confirmation: {e}"))
}

/// The public key a store repository ships, fetched and then thrown away — what `store add`
/// reports when no trust anchor was supplied, so the user can see the key *before* deciding what
/// to do with it rather than after pinning it.
///
/// No store is configured and the fetch does not persist: the clone lands in a private staging
/// directory the guard removes on every exit path, and no `store.toml` is written. The data
/// directory itself is created if missing, as it is by any verb that stages under it. Reading a key
/// this way proves nothing about the store — whoever controls the URL controls the key it ships —
/// so this is a display aid for a decision the user still has to make, never a trust decision.
pub(crate) fn shipped_pubkey(
    layout: &crate::store::Layout,
    url: &str,
    git: &Path,
) -> Result<[u8; 32], String> {
    let url = &recorded_url(url)?;
    let (_stage, checkout) = staged_clone(layout, PROBE_PREFIX, url, git)?;
    read_repo_pubkey(&checkout)
}

/// What a successful publish produced: the public key the catalogue is now signed with (to be
/// distributed and pinned by consumers), the revision stamped, and the plugins listed.
#[derive(Debug)]
pub(crate) struct Published {
    pub(crate) pubkey: [u8; 32],
    pub(crate) rev: u64,
    pub(crate) plugins: Vec<(String, String)>,
}

/// What a [`publish`] would stamp a tree with and sign it with, told before it is done.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Ahead {
    /// The revision.
    pub(crate) rev: u64,
    /// The one the tree carries, when it is past that: who fetched it refuses the other.
    pub(crate) past: Option<u64>,
    /// Whether no signing key is there, so that one is generated.
    pub(crate) new_key: bool,
}

/// What a [`publish`] of `dir` with the key at `key_path` is about to do. The key is looked for and
/// not read: whether it is one is judged when it signs.
pub(crate) fn ahead(dir: &Path, key_path: &Path, rev: Option<u64>) -> Result<Ahead, String> {
    let there = key_path.try_exists().map_err(|e| {
        let key = crate::diag::visible_path(key_path);
        format!("cannot look for the signing key `{key}`: {e}")
    })?;
    let (rev, past) = stamp(&store_tree(dir)?, rev)?;
    Ok(Ahead {
        rev,
        past,
        new_key: !there,
    })
}

/// The revision to stamp the tree `dir` with, `given` or one past its own, and its own when that is
/// past the one given.
fn stamp(dir: &Path, given: Option<u64>) -> Result<(u64, Option<u64>), String> {
    let Some(given) = given else {
        return Ok((next_rev(dir)?, None));
    };
    let past = present_rev(dir).ok().flatten();
    Ok((given, past.filter(|present| given < *present)))
}

/// The directory `dir` names, refused unless it holds the `plugins/` of a store.
fn store_tree(dir: &Path) -> Result<PathBuf, String> {
    let dir = dir
        .canonicalize()
        .map_err(|e| format!("cannot access `{}`: {e}", crate::diag::visible_path(dir)))?;
    if !dir.join("plugins").is_dir() {
        return Err(format!(
            "`{}` has no `plugins/` directory — a store repository holds its plugins under \
             `plugins/`",
            crate::diag::visible_path(&dir)
        ));
    }
    Ok(dir)
}

/// Sign a directory of resolver plugins into a store: produce the `catalogue.toml` (pinning each
/// plugin by the digest of its own subdirectory), a detached `catalogue.toml.sig`, the store's
/// `pubkey`, and a `.gitattributes` that keeps the signed bytes byte-exact across a clone. The
/// operator then commits and hosts the result; sbx does not touch git here. The producing
/// counterpart of [`add`]: it builds exactly what `add`/`update`/`install` later verify, reusing
/// the very digest function the verifier reproduces so the two can never drift.
pub(crate) fn publish(dir: &Path, key_path: &Path, rev: Option<u64>) -> Result<Published, String> {
    use std::os::unix::fs::MetadataExt as _;
    let dir = store_tree(dir)?;
    let plugins_dir = dir.join("plugins");

    // Validate the tree exactly as a consumer's registry will, so a published store lists only
    // installable plugins. `load` reports a malformed manifest or an ambiguous scheme as a
    // warning and drops the plugin; for a deliberate publish that is a hard refusal, not a
    // silent omission.
    let mut warnings = Vec::new();
    // Loaded for what the tree says, so that what this host has no place for is not held against
    // it.
    let registry = crate::plugins::PluginRegistry::load_with(
        &plugins_dir,
        &crate::plugins::Expansion::from_env(),
        &mut warnings,
    );
    warnings.extend(registry.conflict_warnings());
    // Each warning writes out the names it quotes, and a manifest's TOML error keeps the lines that
    // draw the fault, so the list is joined as it stands.
    if !warnings.is_empty() {
        return Err(format!(
            "refusing to publish — the plugins tree has problems:\n  {}",
            warnings.join("\n  ")
        ));
    }
    // `load` skips a directory with no `plugin.toml` silently; for a publish that is almost always
    // a mistake (a renamed or half-added plugin), so name the offenders rather than drop them.
    let skipped = subdirs_without_manifest(&plugins_dir)?;
    if !skipped.is_empty() {
        return Err(format!(
            "refusing to publish — these directories under `plugins/` have no `plugin.toml`: {} \
             (remove them or add a manifest)",
            skipped
                .iter()
                .map(|name| crate::diag::visible(name))
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }
    // Every kind is published from one tree and one key. The store is not the boundary any of them
    // is fenced by — installing a broker grants nothing until a global `[broker.<name>] socket`
    // binds it to a host resource, and installing a signer grants nothing until a `[[secret]]`
    // names it — so a second store would add a trust ritual where nothing is decided, and a second
    // catalogue to keep in step for no property gained.
    struct Listed<'a> {
        name: &'a str,
        dir: &'a Path,
        exec: &'a Path,
        kind: crate::plugins::PluginKind,
        scheme: Option<String>,
        version: Option<&'a String>,
        description: Option<&'a String>,
    }
    let listed: Vec<Listed<'_>> = registry
        .resolvers()
        .map(|p| Listed {
            name: &p.name,
            dir: &p.dir,
            exec: &p.exec,
            kind: crate::plugins::PluginKind::Resolver,
            scheme: Some(p.scheme.clone()),
            version: p.version.as_ref(),
            description: p.description.as_ref(),
        })
        .chain(registry.brokers().map(|p| Listed {
            name: &p.name,
            dir: &p.dir,
            exec: &p.exec,
            kind: crate::plugins::PluginKind::Broker,
            scheme: None,
            version: p.version.as_ref(),
            description: p.description.as_ref(),
        }))
        .chain(registry.signers().map(|p| Listed {
            name: &p.name,
            dir: &p.dir,
            exec: &p.exec,
            kind: crate::plugins::PluginKind::Signer,
            scheme: None,
            version: p.version.as_ref(),
            description: p.description.as_ref(),
        }))
        .collect();
    if listed.is_empty() {
        return Err("refusing to publish — no plugins found under `plugins/`".to_string());
    }
    refuse_a_repository_inside(&dir)?;
    refuse_what_git_would_not_deliver(&dir)?;

    // Build the catalogue: each plugin pinned by the digest of its own subdirectory (`dir_digest`,
    // the exact function a consumer reproduces at install time).
    let mut entries: std::collections::BTreeMap<String, crate::plugins::catalogue::CatalogueEntry> =
        std::collections::BTreeMap::new();
    let mut listing = Vec::new();
    for p in &listed {
        // The name becomes the catalogue key and, on a consumer, the install directory. The loader
        // does not constrain a manifest's `name`, so hold it here to the installer's safe
        // single-component rule — named at its source rather than surfaced only as a downstream
        // parse failure of the catalogue we are about to write.
        crate::plugins::validate_install_name(p.name)
            .map_err(|e| format!("plugin in `{}`: {e}", crate::diag::visible_path(p.dir)))?;
        let meta = std::fs::metadata(p.exec).ok();
        let Some(meta) = meta.filter(std::fs::Metadata::is_file) else {
            return Err(format!(
                "plugin `{}` names an executable that is not a regular file: {}",
                p.name,
                crate::diag::visible_path(p.exec)
            ));
        };
        // The owner's bit is the one git records, so the tree a consumer clones is executable by
        // nobody without it, whatever the others are allowed here.
        if meta.mode() & libc::S_IXUSR == 0 {
            let exec = crate::diag::visible_path(p.exec);
            return Err(format!(
                "plugin `{}` names an executable its owner may not execute, and git keeps no other \
                 executable bit, so no clone of the store could run it — `chmod u+x {exec}` before \
                 publishing",
                p.name
            ));
        }
        let rel = p
            .dir
            .strip_prefix(&dir)
            .map_err(|_| format!("plugin `{}` is not under `{}`", p.name, dir.display()))?;
        let path = rel
            .to_str()
            .ok_or_else(|| format!("plugin `{}` has a non-UTF-8 path", p.name))?
            .replace(std::path::MAIN_SEPARATOR, "/");
        let sha256 = crate::plugins::catalogue::dir_digest_hex(p.dir)?;
        // The catalogue is keyed by the manifest `name`, so two plugins declaring one name would
        // collapse to whichever the iteration reaches last while the confirmation below still
        // listed both — a store that publishes one tree under the name of another, past every
        // signature and digest check. The registry built above refuses that already: a name is one
        // namespace across every type, since `[plugin.<name>]` applies to each plugin of that name,
        // so it disables every claimant and warns, and the publish stops on the warning. The key is
        // formed here, though, so it is checked here too, and the check would hold if the
        // registry's rule were ever narrowed.
        if let Some(previous) = entries.get(p.name) {
            return Err(format!(
                "refusing to publish — `{}` and `{path}` both declare `name = \"{}\"`, and a \
                 catalogue entry is keyed by that name, so only one of them would be published \
                 (give one of them a different `name`)",
                previous.path, p.name
            ));
        }
        // Refused here and not where a catalogue is read: a store published with one is shown cut
        // and still installs, and its author is the one who can shorten it.
        for (field, value, shown) in [
            ("version", p.version, crate::plugins::VERSION_SHOWN),
            (
                "description",
                p.description,
                crate::plugins::DESCRIPTION_SHOWN,
            ),
        ] {
            let long = value.map_or(0, |value| value.chars().count());
            if long > shown {
                return Err(format!(
                    "refusing to publish — the `{field}` of `{}` is {long} characters long, and a \
                     listing shows {shown} at most (shorten it in its plugin.toml)",
                    p.name
                ));
            }
        }
        // What the publish confirmation shows, spelled here rather than by the renderer: a resolver
        // by the namespace it answers for, `scheme://` and all, and a broker by its type — it has
        // no namespace to name, and a `broker://` would read as one it claimed.
        listing.push((
            p.name.to_string(),
            match &p.scheme {
                Some(scheme) => format!("{scheme}://"),
                None => p.kind.token().to_string(),
            },
        ));
        entries.insert(
            p.name.to_string(),
            crate::plugins::catalogue::CatalogueEntry {
                kind: p.kind,
                scheme: p.scheme.clone(),
                version: p.version.cloned().unwrap_or_default(),
                description: p.description.cloned().unwrap_or_default(),
                path,
                sha256,
            },
        );
    }

    refuse_what_git_would_rewrite(&dir)?;

    // The root files are checked before the revision is read, the key touched, or any of them
    // written, so a refused publish leaves the tree and the key as they were. `overwrite` asks the
    // same again before each write; this is what makes the refusal come first.
    for name in ROOT_FILES {
        refuse_unwritable(&dir.join(name))?;
    }

    let (rev, past) = stamp(&dir, rev)?;
    if let Some(present) = past {
        // Asked for by number, so it is stamped, and what it costs is said.
        crate::diag::warn(&format!(
            "revision {rev} is below the {present} the tree's `{CATALOGUE}` carries: a consumer \
             that has fetched revision {present} refuses this one as a rollback"
        ));
    }
    let catalogue = crate::plugins::catalogue::Catalogue {
        rev,
        plugins: entries,
    };
    let bytes = crate::plugins::catalogue::serialize_catalogue(&catalogue)?;

    // The bytes we are about to sign must parse back to the very catalogue we built, so a publish
    // never emits a listing our own verifier would reject.
    let reparsed = crate::plugins::catalogue::Catalogue::parse(bytes.as_bytes())
        .map_err(|e| format!("internal error: produced an unparseable catalogue: {e}"))?;
    if reparsed != catalogue {
        return Err(
            "internal error: the catalogue did not round-trip through serialization".to_string(),
        );
    }

    // The signing key: reuse an existing one (so a consumer's pinned key keeps verifying across
    // publishes) or generate and persist a fresh one. A present-but-corrupt key is a hard error,
    // never silently replaced — replacing it would re-key the store and break every consumer's pin.
    let keypair = load_or_generate_key(key_path)?;
    let pubkey: [u8; 32] = keypair
        .public_key()
        .as_ref()
        .try_into()
        .map_err(|_| "the signing key produced a public key of the wrong length".to_string())?;
    let signature = keypair.sign(bytes.as_bytes());

    // The four store-root artifacts, replacing any from a prior publish.
    overwrite(&dir.join(CATALOGUE), bytes.as_bytes())?;
    overwrite(
        &dir.join(CATALOGUE_SIG),
        format!(
            "{}\n",
            crate::plugins::catalogue::to_hex(signature.as_ref())
        )
        .as_bytes(),
    )?;
    overwrite(
        &dir.join(REPO_PUBKEY),
        crate::plugins::catalogue::to_hex(&pubkey).as_bytes(),
    )?;
    // git must deliver the signed bytes verbatim: `* -text` disables end-of-line conversion so the
    // catalogue a consumer clones is byte-identical to the one signed here. (sbx's own fetch also
    // nulls git's config, neutralizing this verifier-side; the attribute protects other clients.)
    overwrite(&dir.join(GITATTRIBUTES), KEEP_BYTES)?;

    listing.sort();
    Ok(Published {
        pubkey,
        rev,
        plugins: listing,
    })
}

/// Directories directly under `plugins/` that carry no `plugin.toml`, sorted — the ones `load`
/// would skip silently, surfaced so a publish can refuse a typo'd or half-added plugin.
fn subdirs_without_manifest(plugins_dir: &Path) -> Result<Vec<String>, String> {
    let mut bad = Vec::new();
    let rd = std::fs::read_dir(plugins_dir)
        .map_err(|e| format!("cannot read `{}`: {e}", plugins_dir.display()))?;
    for entry in rd {
        let entry = entry.map_err(|e| format!("cannot read `{}`: {e}", plugins_dir.display()))?;
        // `file_type` does not follow a symlink, so a symlinked entry is not treated as a plugin
        // directory here; a symlinked dir the registry does load is refused later by `dir_digest`.
        let ft = entry
            .file_type()
            .map_err(|e| format!("cannot stat `{}`: {e}", entry.path().display()))?;
        if ft.is_dir() && !entry.path().join("plugin.toml").is_file() {
            bad.push(entry.file_name().to_str().unwrap_or("?").to_string());
        }
    }
    bad.sort();
    Ok(bad)
}

/// The revision to stamp when none is given: one past the existing catalogue's, or 1 for a first
/// publish.
fn next_rev(dir: &Path) -> Result<u64, String> {
    present_rev(dir)?
        .map_or(Some(1), |rev| rev.checked_add(1))
        .ok_or_else(|| "the catalogue revision is at its maximum".to_string())
}

/// The revision the tree's own catalogue carries, or `None` before a first publish. One that is
/// there and does not say is an error, whether it does not parse or states no `rev`, as a file
/// emptied by a write cut short does not: a silent default could roll the store backwards, and a
/// consumer's anti-rollback would then refuse the update.
///
/// Read through [`read_plain_file_if_present`], so a `catalogue.toml` that is a link is refused
/// here as [`refuse_unwritable`] refuses it: followed, it would answer the revision of whatever
/// file it names, and a link to `/dev/zero` would be read until the host ran out of memory.
fn present_rev(dir: &Path) -> Result<Option<u64>, String> {
    let Some(bytes) = read_plain_file_if_present(&dir.join(CATALOGUE), CATALOGUE)? else {
        return Ok(None);
    };
    let unknown = |why: &str| {
        format!(
            "cannot determine the next revision: the existing `{CATALOGUE}` {why} — pass an \
             explicit `--rev`, past every revision already published"
        )
    };
    let existing = crate::plugins::catalogue::Catalogue::parse(&bytes)
        .map_err(|e| unknown(&format!("does not parse ({e})")))?;
    let stated = std::str::from_utf8(&bytes)
        .ok()
        .and_then(|text| text.parse::<toml::Table>().ok())
        .is_some_and(|table| table.contains_key("rev"));
    if !stated {
        return Err(unknown("states no `rev`"));
    }
    Ok(Some(existing.rev))
}

/// How long git may take over each question about the files of a store.
const LS_FILES_DEADLINE: std::time::Duration = std::time::Duration::from_secs(30);

/// What git lists of `plugins/` when asked for `what`, in the repository `dir` is the top of, or
/// nothing when it is the top of none: a store is cloned whole, so its root is a repository's, and
/// git has nothing to say of a tree that is not under it yet.
///
/// The operator's own git configuration is read, unlike for a clone, since `core.excludesFile` is
/// where an editor's leftovers are most often ignored. The repository's is read with it, and the
/// two settings there that would have this listing run a program are made to run none:
/// `core.fsmonitor` on the command line, and a remote's `uploadpack` by allowing git no protocol.
/// A partial clone asks that remote for an ignore file it holds neither here nor in its objects,
/// and git then stops and says so, where `GIT_NO_LAZY_FETCH` would have it list without the file.
fn listed_by_git(dir: &Path, what: &[&str]) -> Result<Vec<Vec<u8>>, String> {
    if std::fs::symlink_metadata(dir.join(".git")).is_err() {
        return Ok(Vec::new());
    }
    let git = crate::store::resolve_git().ok_or("no git found on PATH")?;
    let mut cmd = git_command(&git);
    cmd.env_remove("GIT_CONFIG_GLOBAL")
        .env_remove("GIT_CONFIG_SYSTEM")
        .env_remove("GIT_CONFIG_NOSYSTEM")
        .env("GIT_ALLOW_PROTOCOL", "")
        .arg("-C")
        .arg(dir)
        .args(["-c", "core.fsmonitor=false", "ls-files", "-z"])
        .args(what)
        .args(["--", "plugins"]);
    let out = crate::sandbox::resolver::output_within(&mut cmd, LS_FILES_DEADLINE, "git ls-files")
        .map_err(|e| e.to_string())?;
    if !out.status.success() {
        return Err(crate::sandbox::resolver::one_line(&out.stderr));
    }
    Ok(out
        .stdout
        .split(|byte| *byte == 0)
        .filter(|listed| !listed.is_empty())
        .map(<[u8]>::to_vec)
        .collect())
}

/// What a clone of the store `dir` is the top of would not hold of `plugins/`, as paths in it: the
/// files git ignores, and the directories it records as a commit of another repository, whose files
/// it then never looks at. Such an entry stays after the repository is deleted. One whose directory
/// is empty or gone has no file to deliver.
fn undelivered(dir: &Path) -> Result<(Vec<PathBuf>, Vec<PathBuf>), String> {
    use std::os::unix::ffi::OsStrExt as _;
    /// The mode git gives an entry that is a commit.
    const COMMIT: &[u8] = b"160000 ";
    let path = |bytes: &[u8]| PathBuf::from(std::ffi::OsStr::from_bytes(bytes));
    let ignored = listed_by_git(dir, &["--others", "--ignored", "--exclude-standard"])?;
    let recorded = listed_by_git(dir, &["--stage"])?;
    let commits = recorded
        .iter()
        .filter(|entry| entry.starts_with(COMMIT))
        .filter_map(|entry| Some(path(entry.splitn(2, |byte| *byte == b'\t').nth(1)?)))
        .filter(|at| std::fs::read_dir(dir.join(at)).is_ok_and(|mut held| held.next().is_some()));
    Ok((
        ignored.iter().map(|listed| path(listed)).collect(),
        commits.collect(),
    ))
}

/// Refuse to sign a tree a clone would not hold whole ([`undelivered`]). The digest covers every
/// file a plugin's directory holds, and a clone brings only what git records, so a plugin signed
/// with one more would match its digest in no clone and be refused by every consumer.
///
/// git that cannot answer is said and does not stop the publish, which needs no git otherwise.
fn refuse_what_git_would_not_deliver(dir: &Path) -> Result<(), String> {
    let (ignored, commits) = match undelivered(dir) {
        Ok(undelivered) => undelivered,
        Err(why) => {
            crate::diag::warn(&format!(
                "cannot tell which files under `plugins/` git ignores or does not record ({why}): \
                 one of them is signed and reaches no clone of the store, whose consumers then \
                 refuse the plugin"
            ));
            return Ok(());
        }
    };
    if !commits.is_empty() {
        return Err(format!(
            "refusing to publish — git records these as commits of another repository, so no clone \
             of the store would hold their files, and every consumer would refuse the plugin: {} \
             (`git rm --cached -f` each, which leaves its files, then `git add` it)",
            first_named(&commits)
        ));
    }
    if ignored.is_empty() {
        return Ok(());
    }
    Err(format!(
        "refusing to publish — git ignores these files under `plugins/`, so no clone of the store \
         would hold them, and a plugin signed with them would be refused by every consumer: {} \
         (delete them, or have git record them with `git add -f`)",
        first_named(&ignored)
    ))
}

/// Refuse to sign a tree holding a repository of its own under `plugins/`, whether the store is in
/// git yet or not. git records nothing it finds in a `.git`, and of a directory that has one it
/// records the commit alone, so a plugin cloned in place would be signed whole and be empty in
/// every clone of the store.
///
/// The name is held in any letter case: git takes none of them for a file to record.
fn refuse_a_repository_inside(dir: &Path) -> Result<(), String> {
    let mut found = Vec::new();
    each_under_plugins(dir, |entry, _| {
        let is_one = entry.file_name().eq_ignore_ascii_case(".git");
        if is_one {
            let path = entry.path();
            found.push(path.strip_prefix(dir).unwrap_or(&path).to_path_buf());
        }
        !is_one
    })?;
    if found.is_empty() {
        return Ok(());
    }
    found.sort();
    Err(format!(
        "refusing to publish — git records nothing of a repository inside another, so no clone of \
         the store would hold a plugin signed with one, and every consumer would refuse it: {} \
         (delete each, and have git record the files beside it)",
        first_named(&found)
    ))
}

/// Hand every entry under `plugins/` to `each`, with what `lstat` says of it. A directory is
/// entered when `each` returns true for it, and a link is never followed.
fn each_under_plugins(
    dir: &Path,
    mut each: impl FnMut(&std::fs::DirEntry, &std::fs::Metadata) -> bool,
) -> Result<(), String> {
    let mut pending = vec![dir.join("plugins")];
    while let Some(at) = pending.pop() {
        let failed =
            |e: std::io::Error| format!("cannot read `{}`: {e}", crate::diag::visible_path(&at));
        for entry in std::fs::read_dir(&at).map_err(failed)? {
            let entry = entry.map_err(failed)?;
            let meta = entry.metadata().map_err(failed)?;
            if each(&entry, &meta) && meta.is_dir() {
                pending.push(entry.path());
            }
        }
    }
    Ok(())
}

/// The most the files under `plugins/` may hold for [`rewritten`] to compare them with what git
/// makes of them, which takes about as much again on the disk for as long as it lasts.
const COMPARED_MAX: u64 = 256 * 1024 * 1024;

/// Refuse to sign a file a clone would hold with other bytes ([`rewritten`]): the digest covers the
/// bytes that are here, so a plugin signed with one would match its digest in no clone.
///
/// git that cannot answer is said and does not stop the publish, which needs no git otherwise.
fn refuse_what_git_would_rewrite(dir: &Path) -> Result<(), String> {
    let found = match rewritten(dir, Path::new("/var/tmp"), COMPARED_MAX) {
        Ok(found) => found,
        Err(why) => {
            crate::diag::warn(&format!(
                "a `{GITATTRIBUTES}` under `plugins/` can have git rewrite a plugin's files, and \
                 sbx cannot tell whether it does ({why}): a file it rewrites reaches every clone \
                 of the store with other bytes than the ones signed, and its consumers then refuse \
                 the plugin"
            ));
            return Ok(());
        }
    };
    if found.is_empty() {
        return Ok(());
    }
    Err(format!(
        "refusing to publish — a `{GITATTRIBUTES}` under `plugins/` has git rewrite these files, \
         so every clone of the store would hold other bytes than the ones signed, and every \
         consumer would refuse the plugin: {} (take the `text`, `eol`, `ident`, \
         `working-tree-encoding` and `filter` attributes off them)",
        first_named(&found)
    ))
}

/// The files under `plugins/` a clone of the store `dir` would hold with other bytes than they have
/// here, as paths in it. The attributes at the store's root have git rewrite none, and a
/// [`GITATTRIBUTES`] under `plugins/` wins over them for the files beside it. Nothing is asked of
/// git when there is none.
///
/// git is the one to say what it makes of a file, which its content decides as much as its
/// attributes do: the files are recorded in a repository made for this in `scratch`, and checked
/// out from it. Nothing is written in the store. git runs as it does to clone one
/// ([`git_command`]), with neither the operator's configuration nor the repository's, so the
/// program a `filter` attribute names is run by none of this. What it would return cannot be told
/// without it, so a file under one is counted as rewritten.
///
/// Files that hold more than `most` bytes between them are not compared.
fn rewritten(dir: &Path, scratch: &Path, most: u64) -> Result<Vec<PathBuf>, String> {
    let (mut attributes, mut held) = (false, 0u64);
    each_under_plugins(dir, |entry, meta| {
        attributes |= entry.file_name() == GITATTRIBUTES;
        held = held.saturating_add(if meta.is_file() { meta.len() } else { 0 });
        true
    })?;
    if !attributes {
        return Ok(Vec::new());
    }
    if held > most {
        return Err(format!(
            "the files under `plugins/` hold more than {} MiB",
            most / (1024 * 1024)
        ));
    }
    let git = crate::store::resolve_git().ok_or("no git found on PATH")?;
    let made = Stage(crate::plugins::create_fresh_sibling(scratch, || {
        crate::sandbox::atomicfile::temp_name("sbx-publish")
    })?);
    let plugins = dir.join("plugins");
    // The top of the tree git is shown is `plugins/`, so the file at the store's root is not read:
    // it is written anew by this publish, and what it will hold stands here in its place.
    let root = made.0.join("attributes");
    std::fs::write(&root, KEEP_BYTES)
        .map_err(|e| format!("cannot write `{}`: {e}", crate::diag::visible_path(&root)))?;
    let repository = made.0.join("git");
    let ask = |command: &str, args: &[&std::ffi::OsStr]| {
        let mut cmd = git_command(&git);
        cmd.env("GIT_ATTR_NOSYSTEM", "1")
            .current_dir(&plugins)
            .arg("-c")
            .arg(setting("core.attributesFile=", &root))
            .arg(setting("--git-dir=", &repository))
            .arg(setting("--work-tree=", &plugins))
            .arg(command)
            .args(args);
        let what = format!("git {command}");
        let out = crate::sandbox::resolver::output_within(&mut cmd, LS_FILES_DEADLINE, &what)
            .map_err(|e| e.to_string())?;
        match out.status.success() {
            true => Ok(out.stdout),
            false => Err(crate::sandbox::resolver::one_line(&out.stderr)),
        }
    };
    let cloned = made.0.join("cloned");
    ask("init", &["-q", "--template="].map(std::ffi::OsStr::new))?;
    ask("add", &["-f", "-A", "."].map(std::ffi::OsStr::new))?;
    let mut prefix = setting("--prefix=", &cloned);
    prefix.push("/");
    ask("checkout-index", &["-a".as_ref(), "-q".as_ref(), &prefix])?;
    // Every file but those whose `filter` is unspecified or unset.
    let but = [
        "-z",
        "--",
        ":(exclude,attr:!filter)",
        ":(exclude,attr:-filter)",
    ];
    let filtered = ask("ls-files", &but.map(std::ffi::OsStr::new))?;
    let filtered: HashSet<&[u8]> = filtered.split(|byte| *byte == 0).collect();
    let there = crate::plugins::catalogue::files_of(&cloned)?;
    let there: HashSet<_> = there.into_iter().collect();
    let mut found: Vec<PathBuf> = crate::plugins::catalogue::files_of(&plugins)?
        .into_iter()
        .filter(|file| filtered.contains(file.0.as_bytes()) || !there.contains(file))
        .map(|(path, ..)| Path::new("plugins").join(path))
        .collect();
    found.sort();
    Ok(found)
}

/// `name` followed by `path`, as one argument of git's.
fn setting(name: &str, path: &Path) -> std::ffi::OsString {
    let mut setting = std::ffi::OsString::from(name);
    setting.push(path);
    setting
}

/// The first of `paths`, written out for a refusal, and how many more there are.
fn first_named(paths: &[PathBuf]) -> String {
    const NAMED: usize = 10;
    let mut named: Vec<String> = paths
        .iter()
        .take(NAMED)
        .map(|path| crate::diag::visible_path(path))
        .collect();
    if paths.len() > NAMED {
        named.push(format!("and {} more", paths.len() - NAMED));
    }
    named.join(", ")
}

/// Reuse the Ed25519 signing key at `path`, or generate and persist a fresh one if the file does
/// not exist. The three cases are distinct on purpose: a valid key is reused (so the store keeps
/// its identity across publishes), an absent one is created owner-only, and a present-but-invalid
/// one is a hard error — never regenerated, because silently re-keying would invalidate every
/// consumer's pinned key.
fn load_or_generate_key(path: &Path) -> Result<Ed25519KeyPair, String> {
    match std::fs::read(path) {
        Ok(pkcs8) => Ed25519KeyPair::from_pkcs8(&pkcs8).map_err(|_| {
            format!(
                "the signing key `{}` is not a valid Ed25519 PKCS#8 key — refusing to overwrite \
                 it (move it aside to start a new key)",
                crate::diag::visible_path(path)
            )
        }),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let rng = SystemRandom::new();
            let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng)
                .map_err(|_| "could not generate a signing key".to_string())?;
            write_private_key(path, pkcs8.as_ref())?;
            Ed25519KeyPair::from_pkcs8(pkcs8.as_ref())
                .map_err(|_| "could not load the freshly generated signing key".to_string())
        }
        Err(e) => Err(format!(
            "cannot read the signing key `{}`: {e}",
            crate::diag::visible_path(path)
        )),
    }
}

/// Write a freshly generated private key owner-only through the shared writer, whose `create_new`
/// is what refuses to clobber an existing file — so a race that creates the key between the read
/// and the write never overwrites it. Unlike the cache's bookkeeping, this file is written at its
/// final name rather than staged and renamed, so that refusal is the whole guard.
///
/// The wrapper is what keeps the signing key named in the failure: the shared writer reports a path
/// and an errno, which does not say that the file it could not place is the store's identity. It
/// also flushes the key's name after its bytes: the public half is published next, and consumers
/// pin it.
fn write_private_key(path: &Path, bytes: &[u8]) -> Result<(), String> {
    write_owner_only(path, bytes).map_err(|e| format!("cannot write the signing key: {e}"))?;
    crate::sandbox::atomicfile::sync_dir(path.parent().unwrap_or(Path::new("")));
    Ok(())
}

/// Write (or replace) one of the operator's store-repository files. Unlike the owner-only cache
/// writer, these are public files destined for git, so they get the mode the umask gives.
///
/// Replaced by a rename and never emptied first: the next publish counts its revision from the
/// catalogue it finds, so a write cut short must leave the previous one.
///
/// The file itself is replaced, never what it links to. A publish runs over a tree that may come
/// from someone else — a contributor's branch, a cloned repository — and git carries a symlink as
/// faithfully as a file: a `catalogue.toml -> ~/.bashrc` would have the publish write the catalogue
/// over the operator's file. A link is refused, and one put there after that is replaced.
fn overwrite(path: &Path, bytes: &[u8]) -> Result<(), String> {
    refuse_unwritable(path)?;
    crate::sandbox::atomicfile::write_atomic_into_existing_dir(path, bytes, None)
        .map_err(|e| format!("cannot write {}: {e}", crate::diag::visible_path(path)))
}

/// Refuse a root file that is a symlink, or anything present that is not a regular file. An absent
/// one is fine, the publish creates it.
fn refuse_unwritable(path: &Path) -> Result<(), String> {
    // The tree is the one the operator named: a line break in its path is written out.
    let shown = crate::diag::visible_path(path);
    match std::fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(format!("cannot write {shown}: {e}")),
        Ok(meta) if meta.file_type().is_symlink() => Err(format!(
            "refusing to write {shown}: it is a symlink, and a publish writes the store's own \
             files, never where a link in the tree points"
        )),
        Ok(meta) if !meta.file_type().is_file() => Err(format!(
            "refusing to write {shown}: it is not a regular file"
        )),
        Ok(_) => Ok(()),
    }
}

/// A configured remote store as recorded in its owner-only cache: where it is fetched from,
/// the public key its catalogue must verify against (the trust anchor, pinned at add time),
/// the highest catalogue revision yet accepted (the rollback floor), and whether the key was
/// accepted on first use (informational — once pinned, `update` enforces it identically either
/// way).
#[derive(Debug)]
pub(crate) struct Configured {
    pub(crate) name: String,
    pub(crate) url: String,
    pub(crate) pubkey: [u8; 32],
    pub(crate) locked_rev: u64,
    pub(crate) tofu: bool,
}

#[derive(serde::Deserialize)]
struct RawStoreToml {
    url: String,
    pubkey: String,
    /// How the key was first trusted: `"tofu"` or `"pinned"`. Optional and defaulted so a store
    /// configured before this field existed still parses (absent ⇒ a pinned key, the strong form).
    #[serde(default)]
    trust: Option<String>,
}

/// Whether a store is configured under `name`: the question [`read_configured`] and [`remove`] ask
/// first, answered alone so a caller can tell a name that names no store from a store that failed.
pub(crate) fn is_configured(layout: &crate::store::Layout, name: &str) -> bool {
    crate::plugins::validate_store_name(name).is_ok() && is_there(layout, name)
}

/// Whether something is kept under the store `name`. A directory of stores that cannot be searched
/// answers that there is, since it does not tell that there is not: what is asked of the store next
/// then fails saying why, where a store called missing would be added again.
fn is_there(layout: &crate::store::Layout, name: &str) -> bool {
    layout.store_path(name).try_exists().unwrap_or(true)
}

/// Read a configured store's origin, pinned key, and accepted revision from its cache. The
/// cache is trusted by location (owner-only under the data dir), so this does not re-verify a
/// signature — but the two bookkeeping files degrade oppositely and deliberately. `store.toml`
/// holds the trust anchor (the pinned public key): a missing or malformed one is a **hard
/// failure**, because there is no key to fall back to. `catalogue.lock` holds only the rollback
/// floor: a missing or malformed one degrades to `0` (the weakest floor), which is safe —
/// anyone able to corrupt the lock could rewrite the whole owner-only cache, so the floor is
/// not itself a trust boundary.
pub(crate) fn read_configured(
    layout: &crate::store::Layout,
    name: &str,
) -> Result<Configured, String> {
    crate::plugins::validate_store_name(name)?;
    let dir = layout.store_path(name);
    if !is_there(layout, name) {
        return Err(format!("no store named `{name}` is configured"));
    }

    let toml_bytes = std::fs::read(dir.join(STORE_TOML))
        .map_err(|e| format!("cannot read the configuration of store `{name}`: {e}"))?;
    let text = std::str::from_utf8(&toml_bytes)
        .map_err(|_| format!("the configuration of store `{name}` is not valid UTF-8"))?;
    let raw: RawStoreToml = toml::from_str(text)
        .map_err(|e| format!("the configuration of store `{name}` is malformed: {e}"))?;
    let pubkey = decode_key(&raw.pubkey)
        .map_err(|e| format!("the configuration of store `{name}` has an invalid key: {e}"))?;
    // Held to the rule an add holds it to, for a file edited since: every verb takes the URL from
    // here, to print it or to hand it to git. The refusal names both ways out, since every verb
    // that reads the configuration now refuses the store; `store rm` does not read it.
    validate_url(&raw.url).map_err(|e| {
        format!(
            "the configuration of store `{name}` is refused: {e} — correct its `url` in {}, or \
             remove the store with `sbx plugins store rm {name}`",
            crate::diag::visible_path(&dir.join(STORE_TOML))
        )
    })?;

    // The floor is best-effort: a missing or unparsable lock means "no floor yet" (0), never an
    // error, so a legacy or truncated lock cannot wedge a store.
    let locked_rev = std::fs::read_to_string(dir.join(CATALOGUE_LOCK))
        .ok()
        .and_then(|s| s.trim().parse::<u64>().ok())
        .unwrap_or(0);

    // Informational only: any value other than `"tofu"` (including absent or unknown) reads as a
    // pinned key — the safe default, since this never gates verification.
    let tofu = raw.trust.as_deref() == Some("tofu");

    Ok(Configured {
        name: name.to_string(),
        url: raw.url,
        pubkey,
        locked_rev,
        tofu,
    })
}

/// The names of every configured remote store, sorted. Non-directories and dot-prefixed
/// bookkeeping entries (a staging tree never fully swapped in) are skipped; a missing stores
/// directory simply means none is configured.
///
/// Any other failure to read the stores directory is an error, because "none is configured" is an
/// answer only a directory that was read can give. A name that is not UTF-8 is skipped rather than
/// rendered lossily: `validate_store_name` holds a store's name to ASCII, so it names no store.
pub(crate) fn list(layout: &crate::store::Layout) -> Result<Vec<String>, String> {
    let dir = layout.stores_dir();
    let unreadable =
        |e: std::io::Error| format!("cannot read {}: {e}", crate::diag::visible_path(&dir));
    let entries = match std::fs::read_dir(&dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(unreadable(e)),
    };
    let mut names = Vec::new();
    for entry in entries {
        let entry = entry.map_err(unreadable)?;
        if !entry.file_type().is_ok_and(|t| t.is_dir()) {
            continue;
        }
        if let Ok(name) = entry.file_name().into_string()
            && !name.starts_with('.')
        {
            names.push(name);
        }
    }
    names.sort();
    Ok(names)
}

/// Parse the cached catalogue of a configured store, trusting it by location: it was
/// signature-verified before it was written into this owner-only cache, so a read re-checks
/// only its structure, not the signature.
pub(crate) fn cached_catalogue(
    layout: &crate::store::Layout,
    name: &str,
) -> Result<crate::plugins::catalogue::Catalogue, String> {
    crate::plugins::validate_store_name(name)?;
    let path = layout.store_path(name).join(CHECKOUT).join(CATALOGUE);
    let bytes = std::fs::read(&path)
        .map_err(|e| format!("cannot read the cached catalogue of store `{name}`: {e}"))?;
    crate::plugins::catalogue::Catalogue::parse(&bytes)
}

/// Install a resolver plugin from a configured store by name, gated by the catalogue's per-plugin
/// content hash. The store's cached catalogue is trusted by location — its signature was verified
/// when the store was added or updated — so this reads it without re-verifying the signature; the
/// install-time gate is instead the content hash, which pins the plugin's directory to exactly what
/// the signed catalogue listed. On a match the verified directory is handed to
/// [`crate::plugins::install_from_store`], which reconciles the catalogue's advertised name and
/// scheme against the plugin's manifest and places it exactly as a local install would. Fail-closed:
/// an unconfigured store, an unlisted plugin, a missing or content-mismatched directory each refuse
/// before anything is installed. No fetch and no network — only the owner-only cache is read.
pub(crate) fn install_plugin(
    layout: &crate::store::Layout,
    store_name: &str,
    plugin_name: &str,
) -> Result<crate::plugins::Installed, String> {
    place_plugin(layout, store_name, plugin_name, None)
}

/// Replace an installed plugin with what the store's catalogue lists now — `sbx plugins upgrade`.
/// Every gate an install runs is run again here (the checkout must be a real directory, its content
/// must reproduce the signed `sha256`, and its manifest must agree with the catalogue's advertised
/// name and scheme), because an upgrade installs code exactly as an install does. The only
/// difference is that the name being taken is the point rather than a refusal — and the swap keeps
/// the installed plugin until the new one is in place.
///
/// `held` is the plugin's record as the caller read it to decide on the upgrade; a plugin that is
/// no longer that build when it is replaced is left as it is (see
/// [`crate::plugins::replace_from_store`]).
pub(crate) fn upgrade_plugin(
    layout: &crate::store::Layout,
    store_name: &str,
    plugin_name: &str,
    held: &crate::plugins::origin::Origin,
) -> Result<crate::plugins::Installed, String> {
    place_plugin(layout, store_name, plugin_name, Some(held))
}

/// Where a catalogue entry's `path` lands under a store's cached checkout.
#[derive(Debug)]
enum Located {
    /// Every component is a real directory inside the checkout; this is that directory.
    Dir(PathBuf),
    /// The named component is a symlink, so following the path would leave the verified tree.
    Symlink(String),
    /// The named component is not a plain name (a `..`, a `.`, a root), so the path does not
    /// stay inside the checkout.
    NotPlain(String),
    /// The named component could not be read, for a reason other than its absence.
    Unreadable {
        component: String,
        error: std::io::Error,
    },
    /// A component is missing, or is not a directory at all.
    Absent,
}

/// Walk `rel` under `checkout` one component at a time, refusing a symlink at **any** of them.
///
/// The content gate that follows pins the bytes, not their provenance: a digest is computed over a
/// tree whose content the catalogue's own author picked, so any directory whose content he can
/// predict reproduces it — a plugin published by any store, his own included. A link therefore
/// buys a tree read from outside the checkout while the listing still attributes it to this store,
/// and, because the install succeeds only on a match, a confirmation oracle over an arbitrary host
/// directory. Both are closed by never following a link, at the leaf or above it.
///
/// `symlink_metadata` rather than an `openat` walk: the checkout lives under the owner-only data
/// directory, which nothing sbx runs is given writable, so the walk and the read that follows are
/// not separated by an adversary's write.
///
/// Only a `Component::Normal` is walked. `validate_repo_path` refuses anything else when the
/// catalogue is parsed, and the walk refuses it again rather than lean on that: a `..` climbs out
/// of the checkout, and pushing a root replaces the whole path with whatever directory it names.
fn locate_in_checkout(checkout: &Path, rel: &Path) -> Located {
    let mut at = checkout.to_path_buf();
    for component in rel.components() {
        let std::path::Component::Normal(name) = component else {
            return Located::NotPlain(component.as_os_str().to_string_lossy().into_owned());
        };
        at.push(name);
        let meta = match std::fs::symlink_metadata(&at) {
            Ok(meta) => meta,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Located::Absent,
            Err(error) => {
                return Located::Unreadable {
                    component: name.to_string_lossy().into_owned(),
                    error,
                };
            }
        };
        if meta.file_type().is_symlink() {
            return Located::Symlink(component.as_os_str().to_string_lossy().into_owned());
        }
        if !meta.is_dir() {
            return Located::Absent;
        }
    }
    Located::Dir(at)
}

/// What the build a store lists of an installed plugin may do that the installed one cannot
/// ([`crate::plugins::Installed::gains`]), with nothing placed. The checkout is held to what the
/// signed catalogue pins before its manifest is read, as an upgrade holds it: the answer is about
/// the build that would be placed, and a build an upgrade would refuse is refused here.
pub(crate) fn gains_ahead(
    layout: &crate::store::Layout,
    store_name: &str,
    plugin_name: &str,
) -> Result<Vec<String>, String> {
    let (_, plugin_dir) = verified_entry(layout, store_name, plugin_name)?;
    crate::plugins::gains_of(layout, plugin_name, &plugin_dir)
}

/// What a store's cached catalogue lists under `plugin_name`, and that plugin as it would be loaded
/// once installed ([`crate::plugins::as_installed`]), with nothing placed. A build an install would
/// refuse for its content, or for what the catalogue says of it, is refused here.
pub(crate) fn listed_plugin(
    layout: &crate::store::Layout,
    store_name: &str,
    plugin_name: &str,
    unplaced: &mut Vec<String>,
) -> Result<
    (
        crate::plugins::catalogue::CatalogueEntry,
        crate::plugins::Plugin,
    ),
    String,
> {
    let (entry, plugin_dir) = verified_entry(layout, store_name, plugin_name)?;
    let claim = claim_of(plugin_name, &entry);
    let plugin = crate::plugins::as_installed(layout, &plugin_dir, &claim, unplaced)?;
    Ok((entry, plugin))
}

/// What a catalogue's `entry` claims of the plugin it lists as `name`.
fn claim_of<'a>(
    name: &'a str,
    entry: &'a crate::plugins::catalogue::CatalogueEntry,
) -> crate::plugins::StoreClaim<'a> {
    crate::plugins::StoreClaim {
        name,
        kind: entry.kind,
        scheme: entry.scheme.as_deref(),
        sha256: entry.sha256.clone(),
    }
}

/// What a store's cached catalogue lists under `plugin_name`, and the directory of the checkout it
/// lists it at, which holds the very content the signed catalogue pins.
fn verified_entry(
    layout: &crate::store::Layout,
    store_name: &str,
    plugin_name: &str,
) -> Result<(crate::plugins::catalogue::CatalogueEntry, PathBuf), String> {
    crate::plugins::validate_store_name(store_name)?;
    if !is_there(layout, store_name) {
        return Err(format!(
            "no store named `{store_name}` is configured \
             (configure one with `sbx plugins store add`)"
        ));
    }

    let mut catalogue = cached_catalogue(layout, store_name)?;
    let entry = catalogue.plugins.remove(plugin_name).ok_or_else(|| {
        // The name an install was asked for, as the user typed it: nothing before this lookup holds
        // it to a charset, so a line break in it is written out.
        format!(
            "store `{store_name}` lists no plugin named `{}` \
             (see `sbx plugins store info {store_name}`)",
            crate::diag::visible(plugin_name)
        )
    })?;

    // The catalogue's `path` is validated repo-relative (no `..`, no absolute part) when the
    // catalogue is parsed, and the walk below refuses either again, so it stays inside the store's
    // checkout — every component of it, not only the last.
    let checkout = layout.store_path(store_name).join(CHECKOUT);
    let plugin_dir = match locate_in_checkout(&checkout, Path::new(&entry.path)) {
        Located::Dir(dir) => dir,
        Located::Symlink(component) => {
            return Err(format!(
                "store `{store_name}` lists plugin `{plugin_name}` at `{}`, but the component \
                 `{component}` of that path is a symlink — a plugin is installed from the verified \
                 checkout itself, never from wherever a link in it points",
                entry.path
            ));
        }
        Located::NotPlain(component) => {
            return Err(format!(
                "store `{store_name}` lists plugin `{plugin_name}` at `{}`, which is not a plain \
                 path inside the cached checkout: its component `{component}` is not a name",
                entry.path
            ));
        }
        Located::Unreadable { component, error } => {
            return Err(format!(
                "store `{store_name}` lists plugin `{plugin_name}` at `{}`, but the component \
                 `{component}` of that path in the cached checkout cannot be read: {error}",
                entry.path
            ));
        }
        Located::Absent => {
            return Err(format!(
                "store `{store_name}` lists plugin `{plugin_name}` at `{}`, but that directory is \
                 not in the cached checkout — try `sbx plugins store update {store_name}`",
                entry.path
            ));
        }
    };

    // The content gate: the directory must reproduce the digest the signed catalogue pinned, so the
    // bytes about to be installed are exactly what was listed and signed.
    crate::plugins::catalogue::verify_entry(&entry, &plugin_dir)?;
    Ok((entry, plugin_dir))
}

/// The shared body: verify a store's listed plugin and place it, replacing the build `held` names
/// or, without one, refusing a name already taken. The claim it is placed under carries the digest
/// that was verified, and the install checks it again on the copy it places, since an update of
/// this store can replace the checkout between the check and that copy.
fn place_plugin(
    layout: &crate::store::Layout,
    store_name: &str,
    plugin_name: &str,
    held: Option<&crate::plugins::origin::Origin>,
) -> Result<crate::plugins::Installed, String> {
    let (entry, plugin_dir) = verified_entry(layout, store_name, plugin_name)?;

    // The store's URL is carried into the record so a later listing still names where the plugin
    // came from after the store itself is removed, and its key so that another store given the same
    // name is not taken for it; a store whose configuration cannot be read is no reason to refuse
    // an install whose content gate has already passed.
    let store = read_configured(layout, store_name).ok();
    let key = store
        .as_ref()
        .map(|store| crate::plugins::catalogue::to_hex(&store.pubkey));
    let origin = crate::plugins::origin::Origin::Store {
        store: store_name.to_string(),
        url: store.map(|store| store.url),
        key,
        sha256: Some(entry.sha256.clone()),
    };
    let claim = claim_of(plugin_name, &entry);
    match held {
        Some(held) => crate::plugins::replace_from_store(layout, &plugin_dir, claim, origin, held),
        None => crate::plugins::install_from_store(layout, &plugin_dir, claim, origin),
    }
}

/// What a successful [`rekey`] replaced: the key that was pinned, the one now pinned, and how the
/// new one was obtained — so the report can be as explicit as the act deserves.
#[derive(Debug)]
pub(crate) struct Rekeyed {
    pub(crate) name: String,
    pub(crate) old_pubkey: [u8; 32],
    pub(crate) new_pubkey: [u8; 32],
    pub(crate) tofu: bool,
    pub(crate) rev: u64,
    pub(crate) catalogue: crate::plugins::catalogue::Catalogue,
}

/// Replace the key pinned for a configured store, for the case a store legitimately rotates its
/// signing key — which `update` otherwise refuses, correctly and permanently.
///
/// It is a **separate verb on purpose**: an existing `update` in a script must never start
/// accepting a new signing identity because a repository decided to ship one. The caller is
/// responsible for the warning and the confirmation; this performs the exchange, and only when the
/// new key actually verifies the fetched catalogue.
///
/// The rollback floor is carried over: a new key does not reopen the door to a superseded
/// catalogue. A key identical to the pinned one is refused — nothing would rotate, and treating it
/// as a success would hide whatever else made `update` fail.
pub(crate) fn rekey(
    layout: &crate::store::Layout,
    name: &str,
    trust: &TrustChoice,
    git: &Path,
) -> Result<Rekeyed, String> {
    let cfg = read_configured(layout, name)?;

    let (stage, checkout) = staged_clone(layout, STAGE_PREFIX, &cfg.url, git)?;

    let (pubkey, tofu) = match trust {
        TrustChoice::Pinned(k) => (*k, false),
        TrustChoice::Tofu => (read_repo_pubkey(&checkout)?, true),
    };
    if pubkey == cfg.pubkey {
        return Err(format!(
            "store `{name}` is already pinned to that key — nothing to rotate"
        ));
    }

    // The new key must actually verify what the store now serves; otherwise the rotation would
    // leave a store pinned to a key that signs nothing it holds.
    let (catalogue_bytes, signature) = catalogue_and_signature(&checkout)?;
    let catalogue =
        crate::plugins::catalogue::verified_catalogue(&catalogue_bytes, &signature, &pubkey)
            .map_err(|why| match (&why, trust) {
                (Unverified::Content(_), _) => why.to_string(),
                (Unverified::Signature(_), TrustChoice::Pinned(_)) => {
                    format!("{why} — the key you supplied does not sign this store's catalogue")
                }
                (Unverified::Signature(_), TrustChoice::Tofu) => {
                    format!("{why} — the key this store ships does not sign its catalogue")
                }
            })?;

    seal_stage(&stage, &cfg.url, &pubkey, tofu, catalogue.rev)?;
    replace_store(layout, &stage, &cfg, catalogue.rev)?;

    Ok(Rekeyed {
        name: name.to_string(),
        old_pubkey: cfg.pubkey,
        new_pubkey: pubkey,
        tofu,
        rev: catalogue.rev,
        catalogue,
    })
}

/// The entries of a store's listing that differ from the one it replaces, by name.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct Moves {
    /// Listed now, and not before.
    pub(crate) added: Vec<String>,
    /// Listed with another digest: another build, whatever the version says.
    pub(crate) changed: Vec<String>,
    /// Listed before, and not now.
    pub(crate) gone: Vec<String>,
}

impl Moves {
    /// From `was` to `now`.
    fn between(
        was: &crate::plugins::catalogue::Catalogue,
        now: &crate::plugins::catalogue::Catalogue,
    ) -> Self {
        let mut moves = Moves::default();
        for (name, entry) in &now.plugins {
            match was.plugins.get(name) {
                None => moves.added.push(name.clone()),
                Some(held) if held.sha256 != entry.sha256 => moves.changed.push(name.clone()),
                Some(_) => {}
            }
        }
        let dropped = was.plugins.keys().filter(|n| !now.plugins.contains_key(*n));
        moves.gone.extend(dropped.cloned());
        moves
    }
}

/// What a successful [`update`] changed: a revision moves forward only, so the report names the
/// old and new floor and carries the freshly verified catalogue.
#[derive(Debug)]
pub(crate) struct Updated {
    pub(crate) name: String,
    pub(crate) old_rev: u64,
    pub(crate) new_rev: u64,
    pub(crate) catalogue: crate::plugins::catalogue::Catalogue,
    /// What the listing gained, changed and lost. Empty when the one it replaces could not be read,
    /// which an update is a way out of.
    pub(crate) moves: Moves,
}

/// Re-fetch a configured store and atomically replace its cache, enforcing two invariants the
/// transport cannot. The catalogue must still verify against the **pinned** public key — read
/// from the cache, never supplied anew — so a compromised remote cannot rotate the key out from
/// under the user; rotating a store's key is [`rekey`], the verb this refusal names. And the
/// catalogue's revision must not regress below the highest already accepted, so a validly-signed
/// but withdrawn or downgraded listing cannot be replayed. Fail-closed and all-or-nothing: any
/// failure leaves the existing cache exactly as it was.
///
/// Two things the floor does not claim, both of them about the tree rather than the listing. A
/// store may republish *different bytes* under the same `rev`, and they are installed like any
/// other update — what pins a plugin's content is the per-entry `sha256`, checked at each install.
/// And a catalogue that drops an entry stops it being installed again without touching the copy
/// already under `<data>/plugins/`: a store cannot revoke what it has distributed, and
/// `sbx plugins rm` is what removes it.
pub(crate) fn update(
    layout: &crate::store::Layout,
    name: &str,
    git: &Path,
) -> Result<Updated, String> {
    let cfg = read_configured(layout, name)?;

    let (stage, checkout) = staged_clone(layout, STAGE_PREFIX, &cfg.url, git)?;

    // Verify against the pinned key, then enforce the rollback floor — in that order, so a
    // fetch signed by the wrong key is refused before its `rev` is even consulted.
    let (catalogue_bytes, signature) = catalogue_and_signature(&checkout)?;
    let catalogue = crate::plugins::catalogue::verified_catalogue(
        &catalogue_bytes,
        &signature,
        &cfg.pubkey,
    )
    .map_err(|why| {
        // The verifier is deliberately an opaque "it did not verify" (no oracle). But the single
        // likeliest cause is one this side *can* name without weakening that: the store now ships a
        // different key than the one pinned. Saying so turns an unactionable failure into a
        // decision — a rotation the author announced, or a store that is no longer the same one. A
        // catalogue that did verify has nothing to do with the key, whichever the store ships.
        if matches!(why, Unverified::Content(_)) {
            return why.to_string();
        }
        match read_repo_pubkey(&checkout) {
            Ok(shipped) if shipped != cfg.pubkey => format!(
                "the catalogue is no longer signed by the key pinned for store `{name}` — the \
                 key this store ships has CHANGED\n  pinned: {}\n  now:    {}\n  an \
                 announced rotation is legitimate; an unannounced one is what a takeover looks \
                 like. Confirm the new key from a source this store does not control, then:\n    \
                 sbx plugins store rekey {name} --key <the new key you obtained>",
                crate::plugins::catalogue::to_hex(&cfg.pubkey),
                crate::plugins::catalogue::to_hex(&shipped)
            ),
            _ => why.to_string(),
        }
    })?;

    seal_stage(&stage, &cfg.url, &cfg.pubkey, cfg.tofu, catalogue.rev)?;
    let was = cached_catalogue(layout, name);
    replace_store(layout, &stage, &cfg, catalogue.rev)?;

    Ok(Updated {
        name: name.to_string(),
        old_rev: cfg.locked_rev,
        new_rev: catalogue.rev,
        moves: was.map_or_else(|_| Moves::default(), |was| Moves::between(&was, &catalogue)),
        catalogue,
    })
}

/// Put the sealed `stage`, holding revision `rev`, in the place of the store `judged` describes,
/// refusing a revision below the highest one accepted.
///
/// `judged` is what the caller read before its clone, which may take minutes, and what it verified
/// the clone against. The store's configuration is read again here, where no other command can
/// change it: one that has since taken another key, another URL or a confirmation is left as it is,
/// and the floor is the one it holds now. Exchanged on the first reading alone, a slow `update`
/// would put back the key a `rekey` had just replaced, or a revision below one accepted meanwhile.
///
/// The store is already configured, so the cache directory exists: the staged tree is exchanged
/// with it atomically, and the old tree is then at the stage's path, where its guard removes it.
fn replace_store(
    layout: &crate::store::Layout,
    stage: &Stage,
    judged: &Configured,
    rev: u64,
) -> Result<(), String> {
    let name = &judged.name;
    let _held = super::hold(layout, super::Tree::Stores)?;
    let now = read_configured(layout, name)?;
    if (&now.url, now.pubkey, now.tofu) != (&judged.url, judged.pubkey, judged.tofu) {
        return Err(format!(
            "store `{name}` was changed by another command during the fetch, so it is left as it \
             is — run this again"
        ));
    }
    if rev < now.locked_rev {
        return Err(format!(
            "refusing to roll back store `{name}`: the fetched catalogue is revision {rev} but \
             revision {} was already accepted",
            now.locked_rev
        ));
    }
    swap_into_place(&stage.0, &layout.store_path(name))?;
    // Before the tree it replaced is deleted.
    crate::sandbox::atomicfile::sync_dir(&layout.stores_dir());
    Ok(())
}

/// Remove a configured store from the cache, deleting its whole directory. A name that is not
/// configured is a clear error rather than a silent success.
///
/// The directory is renamed aside first (an atomic step), then the renamed tree is deleted — so a
/// concurrent reader sees the store either fully present or fully gone, never the half-deleted tree
/// an in-place `remove_dir_all` would leave if it failed partway.
///
/// The name it is set aside to is reserved by the rename itself, with no existence check to race.
/// What an earlier process that held this pid left there decides the rest: a non-empty directory
/// or a file refuses the rename, and the next name is tried; an empty directory is replaced, as
/// rename(2) replaces one. A per-process counter would not tell the two processes apart, since it
/// restarts at the same value in every process.
pub(crate) fn remove(layout: &crate::store::Layout, name: &str) -> Result<(), String> {
    crate::plugins::validate_store_name(name)?;
    let dir = layout.store_path(name);
    if !is_there(layout, name) {
        return Err(format!("no store named `{name}` is configured"));
    }
    let held = super::hold(layout, super::Tree::Stores)?;
    let mut set_aside = None;
    for attempt in 0..TOMB_ATTEMPTS {
        let candidate = tomb_for(&dir, name, attempt);
        match std::fs::rename(&dir, &candidate) {
            Ok(()) => {
                set_aside = Some(candidate);
                break;
            }
            Err(e)
                if matches!(
                    e.raw_os_error(),
                    Some(libc::ENOTEMPTY | libc::EEXIST | libc::ENOTDIR)
                ) => {}
            Err(e) => return Err(format!("cannot remove store `{name}`: {e}")),
        }
    }
    drop(held);
    let Some(tomb) = set_aside else {
        return Err(format!(
            "cannot remove store `{name}`: the {TOMB_ATTEMPTS} names it can be set aside to are \
             all taken"
        ));
    };
    // The store is already gone from its real path; a failure to delete the renamed tree leaves a
    // directory for the next command that changes the stores to clear, rather than a torn store. The
    // walk that adds write on the way down is used so a read-only directory is not what stops it.
    let _ = crate::sandbox::gc::force_remove_dir_all(&tomb);
    Ok(())
}

/// How many names [`remove`] tries to set a store aside to before it gives up.
const TOMB_ATTEMPTS: u32 = 64;

/// The `attempt`-th name [`remove`] sets the store at `dir` aside to: a dot-name beside it, which
/// [`list`] skips, carrying this process's pid.
fn tomb_for(dir: &Path, name: &str, attempt: u32) -> PathBuf {
    dir.with_file_name(format!(".{name}.removing.{}.{attempt}", std::process::id()))
}

/// The pid in the name [`tomb_for`] gives, and `None` for any other. Read from its end, since a
/// store's name may hold dots.
pub(super) fn tomb_pid(name: &str) -> Option<u32> {
    use crate::sandbox::atomicfile::decimal;
    let (rest, attempt) = name.rsplit_once('.')?;
    decimal::<u32>(attempt)?;
    let (rest, pid) = rest.rsplit_once('.')?;
    let store = rest.strip_suffix(".removing")?.strip_prefix('.')?;
    super::validate_store_name(store).ok()?;
    decimal(pid)
}

/// Atomically replace the live store directory `dest` with the freshly staged `stage` by
/// exchanging the two in a single `renameat2(RENAME_EXCHANGE)`: after it returns, `dest` holds
/// the new tree and `stage` holds the old one (which the staging guard then removes). There is
/// no window in which `dest` is absent or half-built, and it is the only placement path, so it
/// is fully testable. A filesystem that cannot exchange atomically is a hard, named failure —
/// never a silent non-atomic dance that could tear a trusted cache.
fn swap_into_place(stage: &Path, dest: &Path) -> Result<(), String> {
    crate::sandbox::atomicfile::exchange(stage, dest).map_err(|e| {
        if crate::sandbox::atomicfile::cannot_exchange(&e) {
            format!(
                "the data directory's filesystem does not support atomic store replacement \
                 (renameat2 RENAME_EXCHANGE): {e}"
            )
        } else {
            format!("could not replace the store cache: {e}")
        }
    })
}

/// How long a store clone may take before sbx stops waiting for it.
///
/// The clone is `--quiet` and its output is captured, so a server that accepts the connection and
/// then answers slowly forever produces no sign of itself: `sbx plugins store add` waits, prints
/// nothing, and the user has no failure to read. git's own `GIT_TERMINAL_PROMPT=0` covers a
/// credential prompt and nothing covers this.
///
/// Generous rather than tight, because what it must not do is fail a slow but honest fetch: a
/// store is a catalogue repository cloned at `--depth 1`, so five minutes is far past any real
/// one. nix uses the same figure for a stalled download.
const CLONE_DEADLINE: std::time::Duration = std::time::Duration::from_secs(300);

/// Clone a git repository into `dest` (which must not yet exist) with a hardened `git`
/// invocation. Shallow (`--depth 1`, honored over `file://` and `https://`) and single-branch
/// — a store is fetched for its current content, never its history.
///
/// Bounded by [`CLONE_DEADLINE`]: the URL is one a user passed to `sbx plugins store add`, or one
/// a configured store recorded, and neither is a reason to wait on it forever.
///
/// Run from the directory `dest` is made in, a stage of this process's own that holds nothing: git
/// looks for a directory spelled as the URL is before it takes the URL for an address, and the
/// caller's own directory may hold one.
fn clone(git: &Path, url: &str, dest: &Path) -> Result<(), String> {
    let mut cmd = git_command(git);
    if let Some(stage) = dest.parent() {
        cmd.current_dir(stage);
    }
    // **No process group of its own, and the reason is measured.** A group would let the deadline
    // reach the transport: git runs it in a `git-remote-https` helper, and a SIGKILL on git alone
    // leaves that helper on the socket the timeout was about (measured against a listener that
    // accepts and never speaks: still there thirty seconds later). But the terminal signals a
    // *group*, so taking git out of sbx's moves the orphan onto Ctrl-C, which is the trigger a
    // person actually pulls on a hung fetch. Measured both ways on the real binary: in its own
    // group, `git` and `git-remote-http` survive sbx; in sbx's, the terminal takes all of them.
    // Pairing the group with `PR_SET_PDEATHSIG` does not settle it either -- git dies on the
    // signal and its own children do not, so two processes are left instead of two.
    //
    // So the wait is bounded and the transport is not, and the honest reading of that is: the
    // deadline ends sbx's wait, and a helper git left behind ends when the connection does.
    // `output_within` will kill a group when a command asks for one; closing this would mean
    // enumerating git's descendants before the kill rather than after, when their parent is gone.
    cmd.args(["clone", "--quiet", "--depth", "1", "--single-branch", "--"])
        .arg(url)
        .arg(dest);
    let out = crate::sandbox::resolver::output_within(&mut cmd, CLONE_DEADLINE, "the store clone")
        .map_err(|e| match e.kind() {
            std::io::ErrorKind::TimedOut => format!("could not fetch the store: {e}"),
            _ => format!("could not run git: {e}"),
        })?;
    if out.status.success() {
        return Ok(());
    }
    // git's own diagnosis is the useful part, and all of it: a clone of a path that holds no
    // repository ends on a hint ("and the repository exists."), and the cause is the first
    // `fatal:` line. That line quotes the URL it was given, text a user or a store recorded, so
    // the diagnostic goes through `one_line`, as one line a terminal shows as written.
    let detail = crate::sandbox::resolver::one_line(&out.stderr);
    Err(format!(
        "could not fetch the store: {}",
        if detail.is_empty() {
            "git clone failed"
        } else {
            &detail
        }
    ))
}

/// A `git` command with its configuration and credential surface neutralized. Host-side git
/// against remote content is a wide attack surface, so the global and system config files are
/// nulled (defeating `insteadOf` URL rewrites and `core.hooksPath`/template hook injection),
/// the credential prompt is disabled (a fetch never blocks on a password), and the allowed
/// transports are restricted to the two a store uses.
///
/// git reads the same surface from its environment, so the child gets the caller's environment
/// without a single `GIT_*` variable and without `SSH_ASKPASS`, then the five above. Removing only
/// the configuration channels (`GIT_CONFIG_COUNT`, `GIT_CONFIG_PARAMETERS`) would leave the rest of
/// git's namespace in force, and a clone obeys it: `GIT_WORK_TREE` checks the fetched tree out
/// wherever it names, outside the private stage, `GIT_INDEX_FILE` and `GIT_OBJECT_DIRECTORY` write
/// the index and the objects at the paths they name, and `GIT_TEMPLATE_DIR` installs hooks whose
/// `post-checkout` runs on the untrusted tree. Some of these are set without anyone choosing them
/// for a clone: git exports `GIT_DIR`, `GIT_WORK_TREE` and `GIT_INDEX_FILE` to the hooks it runs
/// (githooks(5)), and a hook in a linked worktree is handed that worktree's index as an absolute
/// `GIT_INDEX_FILE`, which a clone started from the hook would overwrite with the store's. The
/// others are settings a user or a tool leaves exported. The variables are dropped by prefix
/// rather than by list, so one git adds later is dropped too.
///
/// `SSH_ASKPASS` is dropped for the prompt's sake: git falls back to it for a username and a
/// password whether the terminal prompt is disabled or not (gitcredentials(7)), so a store that
/// asks for credentials would open a dialog on the desktop and wait for it. `GIT_SSL_CAINFO` goes
/// with the rest of the prefix: its configuration form, `http.sslCAInfo`, is already dropped with
/// the nulled files. The rest of the environment is kept so the system CA bundle and the resolver
/// remain available for `https`.
fn git_command(git: &Path) -> Command {
    git_command_over(git, std::env::vars_os())
}

/// [`git_command`] over an explicit parent environment, so a test can hand it the variables a
/// caller's shell or a git hook would.
fn git_command_over(
    git: &Path,
    parent: impl IntoIterator<Item = (std::ffi::OsString, std::ffi::OsString)>,
) -> Command {
    use std::os::unix::ffi::OsStrExt as _;
    let mut cmd = Command::new(git);
    cmd.env_clear()
        .envs(
            parent
                .into_iter()
                .filter(|(key, _)| !key.as_bytes().starts_with(b"GIT_") && key != "SSH_ASKPASS"),
        )
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_SYSTEM", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_ALLOW_PROTOCOL", "file:https");
    cmd
}

/// Parse a `--key` argument into a 32-byte Ed25519 public key. A leading `@` reads the key
/// from a file (its hex contents); otherwise the argument is the hex key itself. Either way
/// the decoded key must be exactly 32 bytes, fail-closed.
pub(crate) fn parse_pubkey_arg(arg: &str) -> Result<[u8; 32], String> {
    let hex = match arg.strip_prefix('@') {
        Some(path) => read_key_file(Path::new(path))?,
        None => arg.to_string(),
    };
    decode_key(&hex)
}

/// The most `--key @<file>` reads. A key is 64 hex characters, and the bound is far past any
/// whitespace a file puts around them.
const KEY_FILE_MAX: u64 = 4096;

/// Read the file a `--key @<path>` names, bounded by [`KEY_FILE_MAX`]. It is opened as named,
/// through a symlink too: the path is the user's own argument, and a key kept behind a link is a
/// key all the same, so neither `O_NOFOLLOW` nor the regular-file check a store's own files get
/// applies here. The bound is what keeps a path naming `/dev/zero` or a large file from being read
/// until memory runs out.
fn read_key_file(path: &Path) -> Result<String, String> {
    use std::io::Read as _;
    // The user's own argument: a line break in it is written out in each refusal.
    let shown = crate::diag::visible_path(path);
    let unreadable = |e: std::io::Error| format!("cannot read the public key file `{shown}`: {e}");
    let mut bytes = Vec::new();
    std::fs::File::open(path)
        .map_err(unreadable)?
        .take(KEY_FILE_MAX + 1)
        .read_to_end(&mut bytes)
        .map_err(unreadable)?;
    if bytes.len() as u64 > KEY_FILE_MAX {
        return Err(format!(
            "the public key file `{shown}` is longer than {KEY_FILE_MAX} bytes, far past a \
             64-character key"
        ));
    }
    String::from_utf8(bytes)
        .map_err(|_| format!("the public key file `{shown}` is not valid UTF-8"))
}

/// Decode a hex string into a 32-byte Ed25519 public key, fail-closed on bad hex or the wrong
/// length. Shared by the `--key` argument and the pinned key read back from a store's cache.
fn decode_key(hex: &str) -> Result<[u8; 32], String> {
    let bytes = crate::plugins::catalogue::decode_hex(hex)
        .map_err(|e| format!("the public key is not valid hex: {e}"))?;
    bytes.try_into().map_err(|b: Vec<u8>| {
        format!(
            "an Ed25519 public key is 32 bytes (64 hex characters); got {}",
            b.len()
        )
    })
}

/// The most a store-root artifact (catalogue or signature) or a plugin's manifest may be — a
/// generous bound over any real one, so a fetched store cannot make sbx read an unbounded file (a
/// symlink to `/dev/zero`) into memory before its signature is even checked, nor a plugin source
/// before it is refused.
const STORE_FILE_MAX: u64 = 8 * 1024 * 1024;

/// Read a store-root file into memory, refusing a symlink or a non-regular file and bounding the
/// size — these bytes come from an untrusted fetched repository and are read BEFORE the Ed25519
/// verification, so the read itself must not be a lever (an unbounded `/dev/zero` symlink, a device
/// node). `O_NOFOLLOW` refuses a symlink at the leaf without a TOCTOU window, `O_NONBLOCK` keeps a
/// FIFO from holding the open until a writer comes, so it reaches the regular-file check; the size
/// is checked on the open fd. `missing` is the precise message when the file is simply absent.
fn read_store_file(path: &Path, what: &str, missing: &str) -> Result<Vec<u8>, String> {
    read_plain_file_if_present(path, what)?.ok_or_else(|| missing.to_string())
}

/// [`read_store_file`], with an absent file answered `None` rather than refused: the form for a
/// reader to which absence is a state, such as a publish that finds no catalogue yet, or a plugin
/// directory that holds no manifest.
pub(super) fn read_plain_file_if_present(
    path: &Path,
    what: &str,
) -> Result<Option<Vec<u8>>, String> {
    use std::io::Read as _;
    use std::os::unix::fs::OpenOptionsExt as _;
    let f = match std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
    {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("cannot read `{what}`: {e} (a symlink is refused)")),
    };
    let meta = f
        .metadata()
        .map_err(|e| format!("cannot read `{what}`: {e}"))?;
    if !meta.file_type().is_file() {
        return Err(format!("`{what}` is not a regular file"));
    }
    if meta.len() > STORE_FILE_MAX {
        return Err(format!(
            "`{what}` is too large ({} bytes; the limit is {STORE_FILE_MAX})",
            meta.len()
        ));
    }
    let mut buf = Vec::new();
    f.take(STORE_FILE_MAX)
        .read_to_end(&mut buf)
        .map_err(|e| format!("cannot read `{what}`: {e}"))?;
    Ok(Some(buf))
}

/// Read the detached signature file and decode it from hex. The signature is stored hex-encoded
/// (not raw bytes) so it survives a git checkout unchanged regardless of the repository's
/// line-ending configuration.
fn read_signature(path: &Path) -> Result<Vec<u8>, String> {
    let bytes = read_store_file(
        path,
        CATALOGUE_SIG,
        &format!("the store has no `{CATALOGUE_SIG}` (an unsigned store is refused)"),
    )?;
    let text =
        String::from_utf8(bytes).map_err(|_| format!("the `{CATALOGUE_SIG}` is not valid text"))?;
    crate::plugins::catalogue::decode_hex(&text)
        .map_err(|e| format!("the catalogue signature is not valid hex: {e}"))
}

/// Read the catalogue file, mapping its absence to a precise refusal (a repository without a
/// catalogue is not a plugin store).
fn read_file(path: &Path) -> Result<Vec<u8>, String> {
    read_store_file(
        path,
        CATALOGUE,
        &format!("the store has no `{CATALOGUE}` (it is not a plugin store)"),
    )
}

/// A store URL: non-empty and free of control characters and of the characters that reorder a
/// line or separate two. A control character would break the single well-formed line the URL is in `store.toml`
/// (a newline produces a file that fails to parse on the next read), and each kind rewrites
/// what names the store: `plugins store info`, and the message that asks for its trust anchor,
/// where an override lays the URL out as another one.
pub(crate) fn validate_url(url: &str) -> Result<(), String> {
    if url.is_empty() {
        return Err("the store URL is empty".to_string());
    }
    crate::diag::kept_to_its_line(url).map_err(|why| format!("the store URL {why}"))
}

/// The URL a store given as `url` is fetched from and recorded under: `url` itself, or the absolute
/// path of a repository on this machine named by a relative one.
///
/// git reads a relative path from the directory it runs in, so recorded as given it would name
/// another repository, or none, for a `store update` run from elsewhere.
///
/// A path is told from an address by its spelling, never by a directory being there: one with a `:`
/// before any `/` is an address (`https://host/x`, `user@host:x`), and a directory of such a name is
/// written `./name`. The directory this runs in may be a project nobody approved, where
/// `https:/host/x` is a directory like any other, and the store and the key read from it would be
/// recorded as the ones of that address.
fn recorded_url(url: &str) -> Result<String, String> {
    validate_url(url)?;
    let path = Path::new(url);
    let address = url
        .split('/')
        .next()
        .is_some_and(|first| first.contains(':'));
    if address || path.is_absolute() || !path.exists() {
        return Ok(url.to_string());
    }
    let absolute = std::path::absolute(path)
        .map_err(|e| format!("the store path `{url}` cannot be made absolute: {e}"))?;
    let absolute = absolute.to_str().ok_or_else(|| {
        format!(
            "the store path `{url}` is not valid UTF-8 once made absolute, so it cannot be recorded"
        )
    })?;
    validate_url(absolute)?;
    Ok(absolute.to_string())
}

/// A store's `url` as a listing shows it: without the user name and the password it may hold, which
/// open the repository it names. git leaves them out of what it says of a fetch too.
pub(crate) fn shown_url(url: &str) -> String {
    let without = url.split_once("://").and_then(|(scheme, rest)| {
        let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
        let (_, host) = rest[..end].rsplit_once('@')?;
        Some(format!("{scheme}://{host}{}", &rest[end..]))
    });
    without.unwrap_or_else(|| url.to_string())
}

/// The `store.toml` recording a configured store's origin and trust anchor: the git URL it is
/// fetched from, the hex public key its catalogue must verify against, and how that key was first
/// trusted (`"tofu"` or `"pinned"`, informational).
///
/// The URL is rendered by the tree's shared TOML renderer, which escapes the two characters a basic
/// string cannot carry raw and refuses a control character outright rather than writing a record
/// that would not parse back. [`validate_url`] already refuses one when the URL is supplied, so
/// this is the backstop for a hand-edited `store.toml` being rewritten — never the refusal a user
/// normally meets.
fn store_toml(url: &str, pubkey: &[u8; 32], tofu: bool) -> Result<String, String> {
    Ok(format!(
        "url = {}\npubkey = \"{}\"\ntrust = \"{}\"\n",
        super::toml_quoted(url)?,
        crate::plugins::catalogue::to_hex(pubkey),
        if tofu { "tofu" } else { "pinned" }
    ))
}

/// Clone `url` into a fresh, private staging tree under the data directory, returning the guard
/// that owns the tree and the path of the `checkout/` inside it.
///
/// The order is the invariant. The trust-by-location root must be owner-only *before* anything is
/// placed under it, and the stage itself must be owner-only before an untrusted repository is
/// written into it — otherwise the window between the two is one in which another user can read,
/// or plant, what is about to be trusted. Staging in a private sibling rather than at the real
/// name is what keeps a crash or a concurrent fetch from ever leaving a half-built store where a
/// reader would trust it by location, and the guard removes the tree on every exit path, including
/// the early returns of everything the caller does next.
///
/// `prefix` names the tree after the verb that staged it (see [`STAGE_PREFIX`]).
fn staged_clone(
    layout: &crate::store::Layout,
    prefix: &str,
    url: &str,
    git: &Path,
) -> Result<(Stage, PathBuf), String> {
    ensure_owner_only(layout.data_dir())?;
    let name = crate::sandbox::atomicfile::temp_name(prefix);
    let stage = fresh_stage(layout.data_dir().join(name))?;

    let checkout = stage.0.join(CHECKOUT);
    clone(git, url, &checkout)?;
    Ok((stage, checkout))
}

/// Claim `path` as an empty, owner-only stage under its guard. A tree already there was left by an
/// earlier process that held the same pid; it is cleared through the walk that adds write on the
/// way down, as the guard clears a stage, and a tree that cannot be cleared refuses the stage
/// rather than be cloned into. Kept, a leftover would fail the clone if it held a non-empty
/// `checkout/`, fail the seal if it held a `store.toml` or a `catalogue.lock` (both are written
/// `create_new`), and anything else in it would be renamed into the cache with the rest.
fn fresh_stage(path: PathBuf) -> Result<Stage, String> {
    let stage = Stage(path);
    match crate::sandbox::gc::force_remove_dir_all(&stage.0) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => {
            return Err(format!(
                "cannot clear the staging tree {}: {e}",
                crate::diag::visible_path(&stage.0)
            ));
        }
    }
    ensure_owner_only(&stage.0)?;
    Ok(stage)
}

/// Read a fresh checkout's catalogue and its detached signature as a pair, so every verb verifies
/// a signature against the very bytes it then parses.
///
/// The verification itself stays with the caller, which is not tidiness: a missing or unreadable
/// file is a plain failure of the fetch, while a signature that does not verify is the failure each
/// verb dresses in its own terms (the key you supplied, or the pinned key the store no longer uses).
/// Folding the two together would put the first kind of failure into the second kind's words.
fn catalogue_and_signature(checkout: &Path) -> Result<(Vec<u8>, Vec<u8>), String> {
    let catalogue_bytes = read_file(&checkout.join(CATALOGUE))?;
    let signature = read_signature(&checkout.join(CATALOGUE_SIG))?;
    Ok((catalogue_bytes, signature))
}

/// Turn a verified staging tree into a complete store cache, ready to be placed: drop the
/// fetched repository's git metadata, then write the two bookkeeping files the cache carries
/// beside its checkout — the trust anchor (`store.toml`) and the rollback floor
/// (`catalogue.lock`).
///
/// The cached tree is a plain content tree, not a working git repository: the `.git` directory
/// goes so no git metadata (or hooks) sits in the trusted data dir, and the next update re-clones
/// from scratch. A `.git` that cannot be dropped refuses the seal, so a cache never carries one; an
/// absent one is nothing to drop. Both files are written into the stage rather than into the live
/// cache, so the tree that lands at the real name is complete the instant it becomes visible, and
/// the whole of it is flushed to the device, the one step every placement goes through.
fn seal_stage(
    stage: &Stage,
    url: &str,
    pubkey: &[u8; 32],
    tofu: bool,
    rev: u64,
) -> Result<(), String> {
    match std::fs::remove_dir_all(stage.0.join(CHECKOUT).join(".git")) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => {
            return Err(format!(
                "cannot drop the fetched repository's git metadata: {e}"
            ));
        }
    }

    write_owner_only(
        &stage.0.join(STORE_TOML),
        store_toml(url, pubkey, tofu)?.as_bytes(),
    )?;
    let floor = format!("{rev}\n");
    write_owner_only(&stage.0.join(CATALOGUE_LOCK), floor.as_bytes())?;
    crate::plugins::settle(&stage.0)
}

/// A staging directory removed when it goes out of scope, so a fetch never leaks its tree —
/// on success (after the atomic rename has consumed it, where the removal is a no-op) or on
/// any error path.
///
/// Through the walk that adds write on the way down, as [`remove`] does: a stage refused because
/// its `.git` could not be dropped holds the very tree a plain recursive delete stops on. A process
/// that is killed runs no guard: what it leaves goes with the next command that changes the stores.
/// The asymmetry with [`seal_stage`] is the point: the seal refuses on any failure to drop `.git`,
/// and the guard leaves nothing behind.
struct Stage(PathBuf);

impl Drop for Stage {
    fn drop(&mut self) {
        let _ = crate::sandbox::gc::force_remove_dir_all(&self.0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::plugins::catalogue::{decode_hex, dir_digest, to_hex};
    use std::os::unix::fs::PermissionsExt;

    fn keypair() -> Ed25519KeyPair {
        let rng = SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap()
    }

    /// A store key written by the `ring` library keeps its identity and its signatures: consumers
    /// pinned the public half, so a key read as another one would cut every one of them off. The
    /// key below was made for this test and signs nothing else.
    #[test]
    fn a_store_key_written_by_ring_is_read_as_the_same_key() {
        let pkcs8 = decode_hex(
            "3051020101300506032b6570042204202f4854dd29203c08ca823e02ef22014c7a8ebfcd\
             1a8c3eeec892d49e60f63352812100a02f0900759186af77ea962c8aa131e4a3f814b258\
             0e2cd6f2db369a8048c179",
        )
        .unwrap();
        let dir = crate::testutil::TmpDir::new();
        let path = dir.path().join("store-key");
        std::fs::write(&path, &pkcs8).unwrap();
        let key = load_or_generate_key(&path).unwrap();
        assert_eq!(
            to_hex(key.public_key().as_ref()),
            "a02f0900759186af77ea962c8aa131e4a3f814b2580e2cd6f2db369a8048c179"
        );
        assert_eq!(
            to_hex(key.sign(b"catalogue").as_ref()),
            "f3506c92bff61267cd063434d7cd2cd8d3b346eb050d3b1c7ca62e5026b643e67c011fc8\
             d3e014c2f71b0344d749620fa2b3d168161574b1314b2926bee8450b"
        );
        assert_eq!(std::fs::read(&path).unwrap(), pkcs8);
    }

    #[test]
    fn read_store_file_reads_a_regular_file_but_refuses_a_symlink() {
        let dir = crate::testutil::TmpDir::new();
        let real = dir.path().join("catalogue.toml");
        std::fs::write(&real, b"name = \"x\"\n").unwrap();
        assert_eq!(
            read_store_file(&real, "catalogue.toml", "missing").unwrap(),
            b"name = \"x\"\n"
        );
        // A symlink (the untrusted repo's own leaf) is refused, so a `/dev/zero`-style unbounded
        // read can never happen before verification.
        let link = dir.path().join("link.toml");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        assert!(read_store_file(&link, "catalogue.toml", "missing").is_err());
        // An absent file maps to the precise `missing` message.
        let gone = dir.path().join("nope.toml");
        assert_eq!(
            read_store_file(&gone, "catalogue.toml", "the-missing-note").unwrap_err(),
            "the-missing-note"
        );
    }

    /// The `pubkey` doc names its readers, so the count has to be kept honest by something.
    ///
    /// A doc that enumerates is worth more than one that summarises only while the enumeration is
    /// true, and nothing but a count notices when a fifth reader arrives. A reader is easy to leave
    /// out: `update` reads the file only after a verification failure, to name the likeliest cause.
    #[test]
    fn every_repo_pubkey_reader_is_named_in_its_doc() {
        let source = include_str!("stores.rs");
        let production = crate::testutil::production_half(source);
        let calls = production.matches("read_repo_pubkey(").count() - 1; // minus the definition
        let (above, _) = production.split_once("\nconst REPO_PUBKEY").unwrap();
        let doc = above
            .lines()
            .rev()
            .take_while(|line| line.starts_with("///"));
        let readers = doc.filter(|line| line.starts_with("/// - ")).count();
        assert!(calls > 1, "{calls}");
        assert_eq!(
            calls, readers,
            "the `REPO_PUBKEY` doc names each reader — a reader added or removed has to be added \
             to or removed from that list, not left for the next audit to find"
        );
    }

    /// The verb that rotates a store's pinned signing key is `rekey`, and every doc comment that
    /// names a rotation has to send its reader there.
    ///
    /// `store rm` + `store add` also ends with a new key pinned, but it pins whatever the store
    /// ships, with no alert, no confirmation and no rollback floor carried over. A comment naming
    /// that pair as "the deliberate" rotation points a reader at the path the design exists to
    /// avoid, which is why nothing but a scan keeps the two comments and the user guide agreeing.
    #[test]
    fn no_doc_comment_sends_a_key_rotation_to_rm_and_add() {
        let source = include_str!("stores.rs");
        // Split at the *first* module boundary, and spell the marker in two pieces so this test's
        // own source is not a second one: the phrase it forbids is quoted in its doc above.
        let production = source
            .split_once(concat!("#[cfg", "(test)]"))
            .map_or(source, |(before, _)| before);
        let offenders = production
            .lines()
            .filter(|l| l.trim_start().starts_with("///"))
            .filter(|l| l.contains("`rm` + `add`") || l.contains("`store rm` + `store add`"))
            .count();
        assert_eq!(
            offenders, 0,
            "a doc comment names `rm` + `add` as the way to rotate a pinned key; `rekey` is the \
             verb, and it is the one the refusal message and the user guide both point at"
        );
    }

    /// `pubkey` is a root file of a freshly cloned, entirely untrusted repository, and it is read
    /// **before** the catalogue and its signature — earlier than anything there is to verify. A
    /// plain `read_to_string` would follow a leaf symlink and have no ceiling:
    /// `pubkey -> /dev/zero` would read until the host ran out of memory.
    #[test]
    fn the_repo_pubkey_is_read_under_the_same_guard_as_the_catalogue() {
        let dir = crate::testutil::TmpDir::new();
        let checkout = dir.path();

        // A symlinked `pubkey` is refused rather than followed, even when its target is a perfectly
        // good key — the point is that the read itself must not be a lever.
        let real = dir.path().join("elsewhere.hex");
        std::fs::write(&real, "00".repeat(32)).unwrap();
        std::os::unix::fs::symlink(&real, checkout.join(REPO_PUBKEY)).unwrap();
        let err = read_repo_pubkey(checkout).expect_err("a symlinked pubkey must be refused");
        assert!(err.contains("symlink"), "{err}");

        // The ordinary case still reads, so the guard is not simply refusing everything.
        std::fs::remove_file(checkout.join(REPO_PUBKEY)).unwrap();
        std::fs::write(checkout.join(REPO_PUBKEY), "00".repeat(32)).unwrap();
        assert_eq!(read_repo_pubkey(checkout).unwrap(), [0u8; 32]);

        // And an absent one still gives the message that points at `--key`, which is the whole
        // reason `read_store_file` takes a caller-supplied `missing` note.
        std::fs::remove_file(checkout.join(REPO_PUBKEY)).unwrap();
        let err = read_repo_pubkey(checkout).expect_err("absent");
        assert!(err.contains("--key"), "{err}");
    }

    /// What a store's repository holds is read before its signature is checked, so how much of it
    /// is read is bounded: a file at the bound is read whole, and one byte more is refused by its
    /// size.
    #[test]
    fn a_store_file_past_its_bound_is_refused_by_its_size() {
        let dir = crate::testutil::TmpDir::new();
        let path = dir.path().join(CATALOGUE);
        // Sparse, so neither size is written out.
        let file = std::fs::File::create(&path).unwrap();
        let read = |size: u64| {
            file.set_len(size).unwrap();
            read_store_file(&path, CATALOGUE, "missing").map(|bytes| bytes.len() as u64)
        };
        assert_eq!(read(STORE_FILE_MAX), Ok(STORE_FILE_MAX));
        let refused = read(STORE_FILE_MAX + 1).unwrap_err();
        assert!(refused.contains("is too large"), "{refused}");
    }

    /// The signing key a first publish makes and what a consumer keeps of a store are their owner's
    /// alone, and nothing is written through a link that stands at the key's name.
    #[test]
    fn a_signing_key_and_a_stores_records_are_owner_only() {
        let mode = |path: &Path| std::fs::metadata(path).unwrap().permissions().mode() & 0o7777;
        let repo = crate::testutil::TmpDir::new();
        let keys = crate::testutil::TmpDir::new();
        write_source_plugin(repo.path(), "pass", "pass-store");
        let key = keys.path().join("signing.key");
        let target = keys.path().join("elsewhere");
        std::os::unix::fs::symlink(&target, &key).unwrap();
        publish(repo.path(), &key, None).expect_err("the key's name is taken by a link");
        assert!(!target.exists(), "nothing is created where the link leads");
        std::fs::remove_file(&key).unwrap();
        let published = publish(repo.path(), &key, None).expect("a first publish");
        assert_eq!(mode(&key), 0o600);

        let Some(git) = git_or_skip() else { return };
        let data = crate::testutil::TmpDir::new();
        let layout = crate::store::Layout::under(data.path());
        let url = commit_repo(&git, repo.path());
        add(&layout, "default", &url, published.pubkey, &git).expect("add the store");
        let store = layout.store_path("default");
        for file in [STORE_TOML, CATALOGUE_LOCK] {
            assert_eq!(mode(&store.join(file)), 0o600, "{file}");
        }
        record_confirmation(&store, &url, &published.pubkey).expect("confirm the key");
        assert_eq!(mode(&store.join(STORE_TOML)), 0o600, "once confirmed");
    }

    /// git runs the program a repository's `core.fsmonitor` names when it lists files, so a publish
    /// that lists them runs what the repository's configuration names, unless it is told not to.
    #[test]
    fn a_publish_runs_no_program_the_repository_names() {
        let Some(git) = git_or_skip() else { return };
        let repo = crate::testutil::TmpDir::new();
        let keys = crate::testutil::TmpDir::new();
        write_source_plugin(repo.path(), "pass", "pass-store");
        commit_repo(&git, repo.path());
        let ran = keys.path().join("ran");
        let monitor = keys.path().join("monitor");
        let body = format!("echo ran >> {}", crate::testutil::sh_word(&ran));
        crate::testutil::write_script(&monitor, &body);
        let monitor = monitor.to_str().expect("a fixture path is UTF-8");
        git_run(&git, repo.path(), &["config", "core.fsmonitor", monitor]);
        git_run(&git, repo.path(), &["ls-files", "--others"]);
        assert!(ran.exists(), "calibration: a listing runs what is named");
        std::fs::remove_file(&ran).unwrap();
        publish(repo.path(), &keys.path().join("signing.key"), None).expect("a publish");
        assert!(!ran.exists());
    }

    /// A partial clone fetches an ignore file it has neither in its tree nor in its objects, and
    /// has the program the repository's `remote.<name>.uploadpack` names serve it: a publish from
    /// one runs no such program, and is not stopped by git having no answer.
    #[test]
    fn a_publish_from_a_partial_clone_runs_no_program_the_repository_names() {
        let Some(git) = git_or_skip() else { return };
        let outer = crate::testutil::TmpDir::new();
        let origin = outer.path().join("origin");
        write_source_plugin(&origin, "pass", "pass-store");
        std::fs::write(origin.join("plugins/pass/.gitignore"), "*.o\n").unwrap();
        let url = commit_repo(&git, &origin);
        git_run(&git, &origin, &["config", "uploadpack.allowFilter", "true"]);
        let ran = outer.path().join("ran");
        let pack = outer.path().join("pack");
        let body = format!(
            "echo ran >> {}\nexec git-upload-pack \"$@\"",
            crate::testutil::sh_word(&ran)
        );
        crate::testutil::write_script(&pack, &body);
        let pack = pack.to_str().expect("a fixture path is UTF-8");
        let partial = |name: &str| {
            let repo = outer.path().join(name);
            let clone = [
                "clone",
                "-q",
                "--filter=blob:none",
                "--no-checkout",
                &url,
                name,
            ];
            git_run(&git, outer.path(), &clone);
            git_run(&git, &repo, &["read-tree", "HEAD"]);
            let absent = ["update-index", "--skip-worktree", "plugins/pass/.gitignore"];
            git_run(&git, &repo, &absent);
            write_source_plugin(&repo, "pass", "pass-store");
            // The ignore files are read for a file the index does not hold.
            std::fs::write(repo.join("plugins/pass/added"), "new").unwrap();
            git_run(&git, &repo, &["config", "remote.origin.uploadpack", pack]);
            repo
        };
        let listing = ["ls-files", "--others", "--ignored", "--exclude-standard"];
        git_run(&git, &partial("asked"), &listing);
        assert!(ran.exists(), "calibration: a listing runs what is named");
        std::fs::remove_file(&ran).unwrap();
        let repo = partial("published");
        undelivered(&repo).expect_err("git lists nothing without the file it lacks");
        publish(&repo, &outer.path().join("store.key"), None).expect("a publish");
        assert!(!ran.exists());
    }

    fn pubkey_of(kp: &Ed25519KeyPair) -> [u8; 32] {
        kp.public_key().as_ref().try_into().unwrap()
    }

    /// The scheme the proto-signer's plugin manifest always claims. It is deliberately *different*
    /// from the plugin's name (`pass`), so a test that threads a name and a scheme separately —
    /// install-from-store's reconciliation — cannot pass by accident if the two are swapped.
    const MANIFEST_SCHEME: &str = "secret-store";

    /// Write a one-plugin store under `dir`: a `pass` plugin whose manifest claims
    /// [`MANIFEST_SCHEME`], a `catalogue.toml` stamped at `rev` that *advertises* `advertised_scheme`
    /// for it, and a detached signature over the catalogue by `kp`. For a well-formed store the two
    /// schemes are equal (see [`sign_store`]); passing a different `advertised_scheme` simulates a
    /// catalogue that misadvertises what it pins — the signature and the per-plugin `sha256` stay
    /// valid (the `sha256` is computed with the very `dir_digest` the verifier uses, so signer and
    /// verifier never drift), so only the install-time reconciliation can catch the divergence. It
    /// overwrites any prior catalogue and signature, so a second call re-publishes the store at a
    /// new revision and/or under a new key — exactly the moves an update must police.
    fn sign_store_with(dir: &Path, rev: u64, kp: &Ed25519KeyPair, advertised_scheme: &str) {
        let plugin = dir.join("plugins/pass");
        std::fs::create_dir_all(&plugin).unwrap();
        std::fs::write(
            plugin.join("plugin.toml"),
            format!(
                "name = \"pass\"\ntype = \"resolver\"\nscheme = \"{MANIFEST_SCHEME}\"\n\
                 exec = \"resolve\"\nversion = \"0.1.0\"\n\
                 description = \"the password-store resolver\"\n"
            ),
        )
        .unwrap();
        let exec = plugin.join("resolve");
        std::fs::write(&exec, "#!/bin/sh\necho secret\n").unwrap();
        std::fs::set_permissions(&exec, std::fs::Permissions::from_mode(0o755)).unwrap();

        let sha = to_hex(&dir_digest(&plugin).unwrap());
        let catalogue = format!(
            "rev = {rev}\n[plugin.pass]\nscheme = \"{advertised_scheme}\"\nversion = \"0.1.0\"\n\
             description = \"the password-store resolver\"\npath = \"plugins/pass\"\n\
             sha256 = \"{sha}\"\n"
        );
        std::fs::write(dir.join(CATALOGUE), &catalogue).unwrap();
        let sig = kp.sign(catalogue.as_bytes());
        std::fs::write(
            dir.join(CATALOGUE_SIG),
            format!("{}\n", to_hex(sig.as_ref())),
        )
        .unwrap();
    }

    /// A well-formed one-plugin store: the catalogue advertises exactly the scheme the manifest
    /// claims. The common case for the add/update/list/info tests.
    fn sign_store(dir: &Path, rev: u64, kp: &Ed25519KeyPair) {
        sign_store_with(dir, rev, kp, MANIFEST_SCHEME);
    }

    /// Build a signed store under `dir` at `rev` with a fresh key, returning that key's public
    /// half — the shape the `add` tests want when they do not need to re-sign later.
    fn build_signed_store(dir: &Path, rev: u64) -> [u8; 32] {
        let kp = keypair();
        sign_store(dir, rev, &kp);
        pubkey_of(&kp)
    }

    /// Ship a public key as the store's root `pubkey` file (hex) — what a trust-on-first-use add
    /// reads. A well-formed TOFU store ships the same key its catalogue is signed with.
    fn ship_pubkey(dir: &Path, pubkey: &[u8; 32]) {
        std::fs::write(dir.join("pubkey"), to_hex(pubkey)).unwrap();
    }

    /// Build an *unsigned* source plugin under `<dir>/plugins/<name>/` — a manifest claiming
    /// `scheme` and an executable — the raw tree a publish signs (as opposed to [`sign_store`],
    /// which hand-builds an already-signed store the way `add`/`update` expect to find one).
    fn write_source_plugin(dir: &Path, name: &str, scheme: &str) {
        let plugin = dir.join("plugins").join(name);
        std::fs::create_dir_all(&plugin).unwrap();
        std::fs::write(
            plugin.join("plugin.toml"),
            format!(
                "name = \"{name}\"\ntype = \"resolver\"\nscheme = \"{scheme}\"\nexec = \"resolve\"\n\
                 version = \"0.1.0\"\ndescription = \"a test resolver\"\n"
            ),
        )
        .unwrap();
        let exec = plugin.join("resolve");
        std::fs::write(&exec, "#!/bin/sh\necho secret\n").unwrap();
        std::fs::set_permissions(&exec, std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    /// Run a git subcommand in `dir` with an explicit identity and no signing, independent of
    /// the host's git configuration. Asserts success.
    fn git_run(git: &Path, dir: &Path, args: &[&str]) {
        let ok = Command::new(git)
            .arg("-C")
            .arg(dir)
            .args([
                "-c",
                "user.email=t@t",
                "-c",
                "user.name=t",
                "-c",
                "commit.gpgsign=false",
                "-c",
                "init.defaultBranch=main",
            ])
            .args(args)
            .status()
            .unwrap()
            .success();
        assert!(ok, "git {args:?} failed");
    }

    /// Stage and commit the current tree — a publish, or a re-publish on a later call.
    fn commit_all(git: &Path, dir: &Path, message: &str) {
        git_run(git, dir, &["add", "-A"]);
        git_run(git, dir, &["commit", "-q", "-m", message]);
    }

    /// Initialize `dir` as a git repository, commit its tree, and return a `file://` URL for it.
    fn commit_repo(git: &Path, dir: &Path) -> String {
        git_run(git, dir, &["init", "-q"]);
        commit_all(git, dir, "store");
        crate::testutil::file_url(dir)
    }

    /// The revision recorded in a configured store's `catalogue.lock`.
    fn read_lock(layout: &crate::store::Layout, name: &str) -> u64 {
        std::fs::read_to_string(layout.store_path(name).join(CATALOGUE_LOCK))
            .unwrap()
            .trim()
            .parse()
            .unwrap()
    }

    /// `git`, or skip the test (CI without git). The crate's other tool-dependent tests skip
    /// the same way rather than fail when the host lacks a prerequisite.
    fn git_or_skip() -> Option<PathBuf> {
        let git = crate::store::resolve_git();
        if git.is_none() {
            skip_incapable!("skipping remote-store test: git is not on PATH");
        }
        git
    }

    #[test]
    fn add_clones_verifies_and_caches_a_signed_store() {
        let Some(git) = git_or_skip() else { return };
        let repo = crate::testutil::TmpDir::new();
        let data = crate::testutil::TmpDir::new();
        let pubkey = build_signed_store(repo.path(), 3);
        let url = commit_repo(&git, repo.path());
        let layout = crate::store::Layout::under(data.path());

        let added = add(&layout, "default", &url, pubkey, &git).expect("add the signed store");
        assert_eq!(added.name, "default");
        assert_eq!(added.catalogue.rev, 3);
        assert!(added.catalogue.plugins.contains_key("pass"));

        // the cache is populated: config, the verified checkout, and the revision lock
        let store = layout.store_path("default");
        assert!(store.join("store.toml").is_file());
        assert!(store.join("checkout").join(CATALOGUE).is_file());
        assert!(store.join("checkout/plugins/pass/plugin.toml").is_file());
        assert_eq!(
            std::fs::read_to_string(store.join("catalogue.lock"))
                .unwrap()
                .trim(),
            "3"
        );
        // the working git metadata is not carried into the trusted cache
        assert!(!store.join("checkout/.git").exists());
        // no staging tree leaked
        assert!(!leaked_stage(data.path()));
    }

    /// A publisher's file that only its group or others may execute is committed, and cloned, as
    /// not executable, and the catalogue signed from that tree pins it so: the clone a consumer
    /// fetches reproduces the pin. Driven through `publish`, a commit, `add` over `file://`, and the
    /// check an install makes on the checkout.
    #[test]
    fn a_store_published_with_a_file_only_others_may_execute_verifies_from_its_clone() {
        let Some(git) = git_or_skip() else { return };
        let repo = crate::testutil::TmpDir::new();
        let keys = crate::testutil::TmpDir::new();
        let data = crate::testutil::TmpDir::new();
        write_source_plugin(repo.path(), "pass", "secret-store");
        let helper = repo.path().join("plugins/pass/helper.sh");
        std::fs::write(&helper, "#!/bin/sh\n").unwrap();
        std::fs::set_permissions(&helper, std::fs::Permissions::from_mode(0o654)).unwrap();
        let published = publish(repo.path(), &keys.path().join("store.key"), Some(1)).unwrap();
        let url = commit_repo(&git, repo.path());
        let layout = crate::store::Layout::under(data.path());

        let added =
            add(&layout, "default", &url, published.pubkey, &git).expect("add the published store");
        let entry = added
            .catalogue
            .plugins
            .get("pass")
            .expect("the plugin is listed");
        let checkout = layout.store_path("default").join(CHECKOUT);
        crate::plugins::catalogue::verify_entry(entry, &checkout.join(&entry.path))
            .expect("the clone reproduces the pin its publisher signed");
    }

    #[test]
    fn add_refuses_a_catalogue_signed_by_another_key_and_places_nothing() {
        let Some(git) = git_or_skip() else { return };
        let repo = crate::testutil::TmpDir::new();
        let data = crate::testutil::TmpDir::new();
        build_signed_store(repo.path(), 1);
        let url = commit_repo(&git, repo.path());
        let layout = crate::store::Layout::under(data.path());

        // a public key that does not match the signing key
        let wrong = pubkey_of(&keypair());

        let err = add(&layout, "default", &url, wrong, &git).unwrap_err();
        assert!(err.contains("signature"), "{err}");
        // fail-closed: nothing was placed, no stage leaked
        assert!(!layout.store_path("default").exists());
        assert!(!leaked_stage(data.path()));
    }

    #[test]
    fn add_refuses_a_tampered_catalogue() {
        let Some(git) = git_or_skip() else { return };
        let repo = crate::testutil::TmpDir::new();
        let data = crate::testutil::TmpDir::new();
        let pubkey = build_signed_store(repo.path(), 1);
        // tamper the catalogue *after* signing, so the signature no longer matches its bytes
        let cat = repo.path().join(CATALOGUE);
        let mut bytes = std::fs::read(&cat).unwrap();
        bytes[0] ^= 0x01;
        std::fs::write(&cat, &bytes).unwrap();
        let url = commit_repo(&git, repo.path());
        let layout = crate::store::Layout::under(data.path());

        let err = add(&layout, "default", &url, pubkey, &git).unwrap_err();
        assert!(err.contains("signature"), "{err}");
        assert!(!layout.store_path("default").exists());
    }

    #[test]
    fn add_refuses_an_unsigned_store() {
        let Some(git) = git_or_skip() else { return };
        let repo = crate::testutil::TmpDir::new();
        let data = crate::testutil::TmpDir::new();
        let pubkey = build_signed_store(repo.path(), 1);
        std::fs::remove_file(repo.path().join(CATALOGUE_SIG)).unwrap();
        let url = commit_repo(&git, repo.path());
        let layout = crate::store::Layout::under(data.path());

        let err = add(&layout, "default", &url, pubkey, &git).unwrap_err();
        assert!(err.contains("unsigned"), "{err}");
        assert!(!layout.store_path("default").exists());
    }

    #[test]
    fn add_refuses_a_repository_that_is_not_a_store() {
        let Some(git) = git_or_skip() else { return };
        let repo = crate::testutil::TmpDir::new();
        let data = crate::testutil::TmpDir::new();
        std::fs::write(repo.path().join("README"), "not a store").unwrap();
        let url = commit_repo(&git, repo.path());
        let layout = crate::store::Layout::under(data.path());
        // any key; the catalogue is missing before verification is reached
        let err = add(&layout, "default", &url, [0u8; 32], &git).unwrap_err();
        assert!(err.contains("not a plugin store"), "{err}");
        assert!(!layout.store_path("default").exists());
    }

    #[test]
    fn add_refuses_an_already_configured_store() {
        let Some(git) = git_or_skip() else { return };
        let repo = crate::testutil::TmpDir::new();
        let data = crate::testutil::TmpDir::new();
        let pubkey = build_signed_store(repo.path(), 1);
        let url = commit_repo(&git, repo.path());
        let layout = crate::store::Layout::under(data.path());
        add(&layout, "default", &url, pubkey, &git).expect("first add");
        let err = add(&layout, "default", &url, pubkey, &git).unwrap_err();
        assert!(err.contains("already configured"), "{err}");
    }

    #[test]
    fn add_refuses_an_unsafe_store_name() {
        let data = crate::testutil::TmpDir::new();
        let layout = crate::store::Layout::under(data.path());
        let git = PathBuf::from("/nonexistent/git");
        // the name is validated before git is ever consulted, so a bad name fails fast
        for (name, reason) in [
            ("../evil", "must not start with a dot"),
            (".hidden", "must not start with a dot"),
            ("a/../../evil", "may only contain letters"),
        ] {
            let refused = add(&layout, name, "file:///x", [0u8; 32], &git).unwrap_err();
            assert!(refused.contains(reason), "{refused}");
        }
    }

    /// Every way in that takes a store's name refuses one no store can have, as a store's name.
    #[test]
    fn a_name_no_store_can_have_is_refused_as_a_stores() {
        let data = crate::testutil::TmpDir::new();
        let layout = crate::store::Layout::under(data.path());
        let git = PathBuf::from("/nonexistent/git");
        for name in ["../x", "-x", "a/b"] {
            for (asked, refused) in [
                (
                    "add",
                    add(&layout, name, "file:///x", [0u8; 32], &git).map(drop),
                ),
                ("read", read_configured(&layout, name).map(drop)),
                ("catalogue", cached_catalogue(&layout, name).map(drop)),
                ("install", install_plugin(&layout, name, "kp").map(drop)),
                ("remove", remove(&layout, name)),
            ] {
                let why = refused.expect_err(asked);
                assert!(
                    why.starts_with(&format!("store name `{name}` ")),
                    "{asked}: {why}"
                );
            }
        }
    }

    /// A removal deletes a whole directory, so a name that leads out of the stores' is refused,
    /// with a directory standing where it leads.
    #[test]
    fn remove_refuses_an_unsafe_store_name() {
        let data = crate::testutil::TmpDir::new();
        let layout = crate::store::Layout::under(data.path());
        // What the last of the names goes through on its way out.
        std::fs::create_dir_all(layout.store_path("a")).unwrap();
        for (name, reason) in [
            ("../victim", "must not start with a dot"),
            (".hidden", "must not start with a dot"),
            ("a/../../other", "may only contain letters"),
        ] {
            let there = layout.store_path(name);
            std::fs::create_dir_all(there.join("kept")).unwrap();
            let refused = remove(&layout, name).unwrap_err();
            assert!(refused.contains(reason), "{refused}");
            assert!(there.join("kept").is_dir(), "{name} is untouched");
        }
    }

    /// `--key @<file>` reads at most a bound far past a key, so a path naming a device or a large
    /// file is refused by its size rather than read whole. A key padded up to the bound exactly is
    /// still read, and so the shape past it differs from it by one byte.
    #[test]
    fn a_key_file_past_its_bound_is_refused_by_its_size() {
        let dir = crate::testutil::TmpDir::new();
        let key = [0xabu8; 32];
        let mut padded = to_hex(&key).into_bytes();
        padded.resize(KEY_FILE_MAX as usize, b'\n');
        let at_bound = dir.path().join("at-bound.hex");
        std::fs::write(&at_bound, &padded).unwrap();
        let read = read_key_file(&at_bound).and_then(|hex| decode_key(&hex));
        assert_eq!(read, Ok(key), "a key padded up to the bound is read");

        padded.push(b'\n');
        let past = dir.path().join("past-bound.hex");
        std::fs::write(&past, &padded).unwrap();
        let read = read_key_file(&past);
        assert!(
            read.as_ref()
                .is_err_and(|e| e.contains(&KEY_FILE_MAX.to_string())),
            "{read:?}"
        );
    }

    #[test]
    fn parse_pubkey_accepts_hex_and_a_file_and_rejects_the_wrong_length() {
        let key = [0xabu8; 32];
        let hex = to_hex(&key);
        assert_eq!(parse_pubkey_arg(&hex).unwrap(), key);

        let dir = crate::testutil::TmpDir::new();
        let file = dir.path().join("key.hex");
        std::fs::write(&file, format!("{hex}\n")).unwrap();
        assert_eq!(
            parse_pubkey_arg(&format!(
                "@{}",
                file.to_str()
                    .expect("a fixture path is UTF-8: `--key @<file>` takes its path as text")
            ))
            .unwrap(),
            key
        );

        // 31 bytes is not a key
        assert!(parse_pubkey_arg(&"ab".repeat(31)).is_err());
        assert!(parse_pubkey_arg("not-hex").is_err());
        assert!(parse_pubkey_arg("@/nonexistent/key").is_err());
    }

    #[test]
    fn the_git_command_neutralizes_config_and_credential_surface() {
        // `env` in git's place prints the environment the child is given, so what is compared is
        // the process's and not the builder's: a variable the builder neither set nor dropped is
        // still inherited, and only the child shows it.
        let path = std::env::var_os("PATH").expect("the test runs with a PATH");
        let parent = [
            ("HOME", "/home/someone"),
            ("GIT_CONFIG_COUNT", "1"),
            ("GIT_CONFIG_KEY_0", "core.hooksPath"),
            ("GIT_CONFIG_VALUE_0", "/elsewhere"),
            ("GIT_CONFIG_PARAMETERS", "'core.hookspath'='/elsewhere'"),
            ("GIT_CONFIG_GLOBAL", "/home/someone/.gitconfig"),
            ("GIT_WORK_TREE", "/elsewhere"),
            ("GIT_TEMPLATE_DIR", "/elsewhere"),
            ("GIT_SSL_NO_VERIFY", "1"),
            ("SSH_ASKPASS", "/usr/bin/ksshaskpass"),
        ]
        .map(|(k, v)| (std::ffi::OsString::from(k), std::ffi::OsString::from(v)))
        .into_iter()
        .chain([("PATH".into(), path.clone())]);
        let out = git_command_over(Path::new("env"), parent)
            .output()
            .expect("run env in git's place");
        assert!(out.status.success(), "{out:?}");
        let child: std::collections::BTreeSet<String> = String::from_utf8(out.stdout)
            .expect("an environment of text")
            .lines()
            .map(str::to_string)
            .collect();
        let expected: std::collections::BTreeSet<String> = [
            format!("PATH={}", path.to_str().expect("a PATH of text")),
            "HOME=/home/someone".to_string(),
            "GIT_CONFIG_GLOBAL=/dev/null".to_string(),
            "GIT_CONFIG_SYSTEM=/dev/null".to_string(),
            "GIT_CONFIG_NOSYSTEM=1".to_string(),
            "GIT_TERMINAL_PROMPT=0".to_string(),
            "GIT_ALLOW_PROTOCOL=file:https".to_string(),
        ]
        .into();
        assert_eq!(child, expected);
    }

    /// The variables git exports to a hook, and the one that installs hooks, reach no clone sbx
    /// runs. Each is a real clone of a real store under one variable the caller carries, and every
    /// shape is checked before the test fails, so the message names each one that got through.
    #[test]
    fn a_clone_obeys_no_git_variable_its_caller_carries() {
        let Some(git) = git_or_skip() else { return };
        let repo = crate::testutil::TmpDir::new();
        build_signed_store(repo.path(), 1);
        let url = commit_repo(&git, repo.path());
        let base = crate::testutil::TmpDir::new();
        let hooks = base.path().join("templates").join("hooks");
        std::fs::create_dir_all(&hooks).unwrap();
        // The hook names no path: the marker comes through the environment, which a root with a
        // space in it cannot split.
        let hook = hooks.join("post-checkout");
        std::fs::write(&hook, "#!/bin/sh\n: > \"$SBX_TEST_MARKER\"\n").unwrap();
        std::fs::set_permissions(&hook, std::fs::Permissions::from_mode(0o755)).unwrap();
        let marker = base.path().join("hook-ran");

        let mut got_through = Vec::new();
        for (var, value, witness) in [
            (
                "GIT_WORK_TREE",
                base.path().join("work"),
                base.path().join("work"),
            ),
            (
                "GIT_INDEX_FILE",
                base.path().join("index"),
                base.path().join("index"),
            ),
            (
                "GIT_OBJECT_DIRECTORY",
                base.path().join("objects"),
                base.path().join("objects"),
            ),
            (
                "GIT_TEMPLATE_DIR",
                base.path().join("templates"),
                marker.clone(),
            ),
        ] {
            let dest = base.path().join(format!("clone-{var}"));
            let parent = std::env::vars_os().chain([
                (var.into(), value.into_os_string()),
                ("SBX_TEST_MARKER".into(), marker.clone().into_os_string()),
            ]);
            let out = git_command_over(&git, parent)
                .args(["clone", "--quiet", "--depth", "1", "--single-branch", "--"])
                .arg(&url)
                .arg(&dest)
                .output()
                .expect("run git clone");
            if !out.status.success() {
                got_through.push(format!("{var}: the clone failed: {out:?}"));
            } else if !dest.join(CATALOGUE).is_file() {
                got_through.push(format!("{var}: the catalogue is not in the clone"));
            } else if witness.exists() {
                got_through.push(format!("{var}: git wrote or ran `{}`", witness.display()));
            }
        }
        assert!(got_through.is_empty(), "{got_through:#?}");
    }

    #[test]
    fn a_url_with_a_control_character_is_refused() {
        assert!(validate_url("https://example.com/store.git").is_ok());
        assert!(validate_url("file:///tmp/x").is_ok());
        assert!(validate_url("").is_err());
        assert!(validate_url("https://example.com/\nhooksPath=/evil").is_err());
    }

    /// Laid out by its override, this URL reads `https://github.com/evil/org/store.git`, a path it
    /// does not hold, and a URL is printed in the commands that pin the store's key.
    #[test]
    fn a_url_with_a_character_that_reorders_its_line_is_refused() {
        let why = validate_url("https://github.com/evil/\u{202e}tig.erots/gro\u{202c}")
            .expect_err("an override is not part of a URL");
        assert!(why.contains("reorders a line"), "{why}");
        for c in ['\u{200f}', '\u{2066}', '\u{202a}', '\u{2028}', '\u{2029}'] {
            assert!(validate_url(&format!("https://example.com/{c}s.git")).is_err());
        }
        assert!(validate_url("https://example.com/\u{5d0}.git").is_ok());
    }

    #[test]
    fn an_address_is_shown_without_what_opens_it() {
        for (url, shown) in [
            ("https://me:t0ken@h.test/x.git", "https://h.test/x.git"),
            (
                "https://t0ken@h.test:8443/x.git",
                "https://h.test:8443/x.git",
            ),
            ("https://me:a@b@h.test", "https://h.test"),
            ("https://h.test/a@b/x.git", "https://h.test/a@b/x.git"),
            ("https://h.test?at=a@b", "https://h.test?at=a@b"),
            ("file:///srv/me:x@h/store", "file:///srv/me:x@h/store"),
            ("/srv/me:x@h/store", "/srv/me:x@h/store"),
        ] {
            assert_eq!(shown_url(url), shown, "{url}");
        }
    }

    #[test]
    fn update_refetches_and_advances_the_revision() {
        let Some(git) = git_or_skip() else { return };
        let repo = crate::testutil::TmpDir::new();
        let data = crate::testutil::TmpDir::new();
        let kp = keypair();
        sign_store(repo.path(), 3, &kp);
        let url = commit_repo(&git, repo.path());
        let layout = crate::store::Layout::under(data.path());
        add(&layout, "default", &url, pubkey_of(&kp), &git).expect("add at rev 3");

        // the store author re-publishes at rev 5, signed by the same key
        sign_store(repo.path(), 5, &kp);
        commit_all(&git, repo.path(), "rev 5");

        let updated = update(&layout, "default", &git).expect("update to rev 5");
        assert_eq!(updated.old_rev, 3);
        assert_eq!(updated.new_rev, 5);
        assert_eq!(read_lock(&layout, "default"), 5);
        // the replacement is a fresh checkout, with no git metadata and no leaked staging tree
        assert!(!layout.store_path("default").join("checkout/.git").exists());
        assert!(!leaked_stage(data.path()));
    }

    #[test]
    fn update_refuses_a_rollback_and_keeps_the_cache() {
        let Some(git) = git_or_skip() else { return };
        let repo = crate::testutil::TmpDir::new();
        let data = crate::testutil::TmpDir::new();
        let kp = keypair();
        sign_store(repo.path(), 5, &kp);
        let url = commit_repo(&git, repo.path());
        let layout = crate::store::Layout::under(data.path());
        add(&layout, "default", &url, pubkey_of(&kp), &git).expect("add at rev 5");

        // a validly-signed but *older* catalogue — a withdrawn listing replayed
        sign_store(repo.path(), 2, &kp);
        commit_all(&git, repo.path(), "rev 2");

        let err = update(&layout, "default", &git).unwrap_err();
        assert!(err.contains("roll back"), "{err}");
        // the cache is untouched: still the accepted revision
        assert_eq!(read_lock(&layout, "default"), 5);
        assert!(!leaked_stage(data.path()));
    }

    /// A `git` that clones as the real one does, then runs `after`: what another command did to the
    /// store while the fetch was running.
    fn git_then(git: &Path, dir: &Path, after: &str) -> PathBuf {
        let script = dir.join("git-then");
        crate::testutil::write_script(
            &script,
            &format!(
                "#!/bin/sh\n{} \"$@\" || exit 1\n{after}\n",
                crate::testutil::sh_word(git)
            ),
        );
        script
    }

    /// A fetch takes as long as its clone does, and another command may change the store meanwhile.
    /// What it left is kept: a higher floor is not lowered, and a key, a URL or a confirmation it
    /// recorded is not replaced by the ones read before the clone.
    #[test]
    fn a_store_changed_during_a_fetch_is_left_as_the_other_command_left_it() {
        let Some(git) = git_or_skip() else { return };
        let other = to_hex(&pubkey_of(&keypair()));
        type Edit<'a> = (&'a str, String, &'a str);
        let edits: [Edit; 4] = [
            (
                "a floor raised",
                "echo 9 > catalogue.lock".into(),
                "refusing to roll back",
            ),
            (
                "a key rotated",
                format!("sed -i 's/^pubkey = .*/pubkey = \"{other}\"/' store.toml"),
                "changed by another command",
            ),
            (
                "a URL replaced",
                "sed -i 's#^url = .*#url = \"https://other.example/s\"#' store.toml".into(),
                "changed by another command",
            ),
            (
                "a key confirmed",
                "sed -i 's/^trust = .*/trust = \"pinned\"/' store.toml".into(),
                "changed by another command",
            ),
        ];
        for (what, edit, said) in edits {
            for rekeyed in [false, true] {
                let repo = crate::testutil::TmpDir::new();
                let data = crate::testutil::TmpDir::new();
                let tools = crate::testutil::TmpDir::new();
                let first = keypair();
                sign_store(repo.path(), 2, &first);
                ship_pubkey(repo.path(), &pubkey_of(&first));
                let url = commit_repo(&git, repo.path());
                let layout = crate::store::Layout::under(data.path());
                add_tofu(&layout, "mine", &url, &git).expect("add at rev 2");

                let signer = if rekeyed { keypair() } else { first };
                sign_store(repo.path(), 3, &signer);
                ship_pubkey(repo.path(), &pubkey_of(&signer));
                commit_all(&git, repo.path(), "rev 3");
                let store = layout.store_path("mine");
                let meanwhile = git_then(
                    &git,
                    tools.path(),
                    &format!("cd {} && {edit}", crate::testutil::sh_word(&store)),
                );
                let refused = if rekeyed {
                    rekey(&layout, "mine", &TrustChoice::Tofu, &meanwhile).map(|_| ())
                } else {
                    update(&layout, "mine", &meanwhile).map(|_| ())
                };
                let why = refused.expect_err(what);
                assert!(why.contains(said), "{what}, rekeyed {rekeyed}: {why}");
                let kept = read_configured(&layout, "mine").expect("still configured");
                assert_eq!(
                    kept.locked_rev,
                    if what == "a floor raised" { 9 } else { 2 }
                );
                assert_eq!(cached_catalogue(&layout, "mine").expect("cached").rev, 2);
                assert_eq!(kept.tofu, what != "a key confirmed", "{what}");
                assert_eq!(
                    to_hex(&kept.pubkey) == other,
                    what == "a key rotated",
                    "{what}"
                );
                assert!(!leaked_stage(data.path()), "{what}");
            }
        }
    }

    /// Every verb that places, rewrites or removes a store waits for the one doing so.
    #[test]
    fn a_verb_that_changes_a_store_waits_for_the_one_that_holds_them() {
        let Some(git) = git_or_skip() else { return };
        type Verb = fn(&crate::store::Layout, &str, [u8; 32], &Path);
        let verbs: [(&str, Verb); 5] = [
            ("add", |layout, url, key, git| {
                add(layout, "other", url, key, git).expect("add");
            }),
            ("update", |layout, _, _, git| {
                update(layout, "mine", git).expect("update");
            }),
            ("rekey", |layout, url, _, git| {
                let repo = Path::new(url.strip_prefix("file://").unwrap_or(url));
                let pubkey = build_signed_store(repo, 2);
                commit_all(git, repo, "rotated");
                let trust = TrustChoice::Pinned(pubkey);
                rekey(layout, "mine", &trust, git).expect("rekey");
            }),
            ("verify", |layout, _, key, _| {
                verify_key(layout, "mine", key).expect("verify");
            }),
            ("rm", |layout, _, _, _| {
                remove(layout, "mine").expect("remove")
            }),
        ];
        for (name, verb) in verbs {
            let repo = crate::testutil::TmpDir::new();
            let data = crate::testutil::TmpDir::new();
            let pubkey = build_signed_store(repo.path(), 1);
            let url = commit_repo(&git, repo.path());
            let layout = crate::store::Layout::under(data.path());
            add(&layout, "mine", &url, pubkey, &git).expect("add the store");
            let held =
                super::super::hold(&layout, super::super::Tree::Stores).expect("hold the stores");
            let waited =
                crate::testutil::waits_for_the_lock(held, || verb(&layout, &url, pubkey, &git));
            assert!(waited, "`{name}` did not wait");
        }
    }

    /// A store on this machine named by a relative path is recorded under its absolute one, so an
    /// update from another directory fetches the same repository.
    #[test]
    fn a_relative_store_path_is_recorded_as_an_absolute_one() {
        let here = std::env::current_dir().expect("a current directory");
        assert_eq!(
            recorded_url("src"),
            Ok(here.join("src").display().to_string())
        );
        for kept in ["https://example.com/src", "no-such-directory", "/tmp"] {
            assert_eq!(recorded_url(kept), Ok(kept.to_string()));
        }
        assert_eq!(
            recorded_url("./src"),
            Ok(here.join("src").display().to_string())
        );
        let Some(git) = git_or_skip() else { return };
        let repo = crate::testutil::TmpDir::new();
        let data = crate::testutil::TmpDir::new();
        let pubkey = build_signed_store(repo.path(), 1);
        commit_repo(&git, repo.path());
        let up = "../".repeat(here.components().count() - 1);
        let relative = format!(
            "{up}{}",
            repo.path().strip_prefix("/").expect("rooted").display()
        );
        let layout = crate::store::Layout::under(data.path());
        add(&layout, "mine", &relative, pubkey, &git).expect("add by a relative path");
        let recorded = read_configured(&layout, "mine").expect("configured").url;
        assert!(Path::new(&recorded).is_absolute(), "{recorded}");
        update(&layout, "mine", &git).expect("update from it");
    }

    /// The body of [`a_directory_spelled_as_a_url_is_not_the_store_it_names`], in the directory that
    /// holds the two; anywhere else it does nothing.
    #[test]
    #[ignore = "run alone, from a directory of its own, by the test that reads how it ended"]
    fn a_store_is_added_beside_directories_spelled_as_urls() {
        crate::testutil::when_run_alone(|dir| {
            std::env::set_current_dir(dir)?;
            let git = crate::store::resolve_git().expect("the caller found one");
            let data = crate::testutil::TmpDir::new();
            let layout = crate::store::Layout::under(data.path());
            let mut wrong = Vec::new();
            // The port nothing answers on of this machine: no name is asked for, nor sent out.
            for url in ["https://127.0.0.1:1/x", "u@h.invalid:x/r"] {
                if !Path::new(url).join(CATALOGUE).exists() {
                    wrong.push(format!("{url}: the fixture is not there"));
                }
                if recorded_url(url).as_deref() != Ok(url) {
                    wrong.push(format!("{url}: recorded as {:?}", recorded_url(url)));
                }
                if let Ok(key) = shipped_pubkey(&layout, url, &git) {
                    wrong.push(format!("{url}: the key of the directory, {key:?}"));
                }
                if let Ok(added) = add_tofu(&layout, "mine", url, &git) {
                    wrong.push(format!("{url}: added from {}", added.url));
                    remove(&layout, "mine").expect("remove");
                }
            }
            assert!(wrong.is_empty(), "{wrong:#?}");
            // Spelled as a path, the same directory is one.
            let added = add_tofu(&layout, "mine", "./u@h.invalid:x/r", &git);
            let from = added.expect("add by a path").url;
            assert!(Path::new(&from).is_absolute(), "{from}");
            Ok(())
        });
    }

    /// A store given by its address is fetched from there, whatever the directory the command runs in
    /// holds: a project can hold a store under a path spelled as the address is, and its key would be
    /// pinned as the one of the address.
    #[test]
    fn a_directory_spelled_as_a_url_is_not_the_store_it_names() {
        let Some(git) = git_or_skip() else { return };
        let dir = crate::testutil::TmpDir::new();
        for spelled in ["https:/127.0.0.1:1/x", "u@h.invalid:x/r"] {
            let repo = dir.path().join(spelled);
            std::fs::create_dir_all(&repo).unwrap();
            let key = build_signed_store(&repo, 1);
            std::fs::write(repo.join("pubkey"), crate::plugins::catalogue::to_hex(&key)).unwrap();
            commit_repo(&git, &repo);
        }
        let body = concat!(
            module_path!(),
            "::a_store_is_added_beside_directories_spelled_as_urls"
        );
        let ran = crate::testutil::run_within(
            crate::testutil::alone(body, dir.path()).stdin(std::process::Stdio::null()),
            body,
        );
        assert!(ran.ended_well(), "{}{}", ran.stdout, ran.stderr);
    }

    #[test]
    fn update_refuses_a_catalogue_resigned_with_a_different_key() {
        let Some(git) = git_or_skip() else { return };
        let repo = crate::testutil::TmpDir::new();
        let data = crate::testutil::TmpDir::new();
        let kp = keypair();
        sign_store(repo.path(), 3, &kp);
        let url = commit_repo(&git, repo.path());
        let layout = crate::store::Layout::under(data.path());
        add(&layout, "default", &url, pubkey_of(&kp), &git).expect("add at rev 3");

        // the remote is taken over: re-signed with a new key AND a higher revision, so only the
        // pinned-key check — not the rollback floor — can refuse it.
        let attacker = keypair();
        sign_store(repo.path(), 9, &attacker);
        commit_all(&git, repo.path(), "key rotation + rev bump");

        let err = update(&layout, "default", &git).unwrap_err();
        assert!(err.contains("signature"), "{err}");
        // the pinned key held: the cache is still the original revision
        assert_eq!(read_lock(&layout, "default"), 3);
        assert!(!leaked_stage(data.path()));
    }

    #[test]
    fn update_on_an_unconfigured_store_is_an_error() {
        let data = crate::testutil::TmpDir::new();
        let layout = crate::store::Layout::under(data.path());
        // git is never reached: an unconfigured store has no pinned key to fetch against
        let git = PathBuf::from("/nonexistent/git");
        let err = update(&layout, "default", &git).unwrap_err();
        assert!(err.contains("configured"), "{err}");
    }

    #[test]
    fn remove_deletes_a_configured_store() {
        let Some(git) = git_or_skip() else { return };
        let repo = crate::testutil::TmpDir::new();
        let data = crate::testutil::TmpDir::new();
        let pubkey = build_signed_store(repo.path(), 1);
        let url = commit_repo(&git, repo.path());
        let layout = crate::store::Layout::under(data.path());
        add(&layout, "default", &url, pubkey, &git).expect("add");

        assert!(layout.store_path("default").exists());
        remove(&layout, "default").expect("remove the store");
        assert!(!layout.store_path("default").exists());
        // removing a store that is not configured is a clear error
        assert!(remove(&layout, "default").is_err());
    }

    /// A store is removed past whatever an earlier process left at the name it would be set aside
    /// to: that process held this pid, its leftover refuses the rename, and the next name is taken
    /// rather than the removal refused. A directory and a file each refuse it, differently, and
    /// every shape is checked before the test fails.
    #[test]
    fn a_store_is_removed_past_a_leftover_at_its_set_aside_name() {
        let mut refused = Vec::new();
        for shape in ["directory", "file"] {
            let data = crate::testutil::TmpDir::new();
            let layout = crate::store::Layout::under(data.path());
            let dir = layout.store_path("default");
            std::fs::create_dir_all(dir.join(CHECKOUT)).unwrap();
            let leftover = tomb_for(&dir, "default", 0);
            if shape == "directory" {
                std::fs::create_dir_all(leftover.join(CHECKOUT)).unwrap();
            } else {
                std::fs::write(&leftover, b"left").unwrap();
            }

            let removed = remove(&layout, "default");
            if let Err(e) = removed {
                refused.push(format!("{shape}: {e}"));
            } else if dir.exists() {
                refused.push(format!("{shape}: the store is still at its name"));
            }
        }
        assert!(refused.is_empty(), "{refused:#?}");
    }

    #[test]
    fn list_returns_configured_store_names_sorted_ignoring_bookkeeping() {
        let Some(git) = git_or_skip() else { return };
        let repo = crate::testutil::TmpDir::new();
        let data = crate::testutil::TmpDir::new();
        let pubkey = build_signed_store(repo.path(), 1);
        let url = commit_repo(&git, repo.path());
        let layout = crate::store::Layout::under(data.path());
        // two stores from one repo, added out of order
        add(&layout, "beta", &url, pubkey, &git).expect("add beta");
        add(&layout, "alpha", &url, pubkey, &git).expect("add alpha");
        // a dot-prefixed entry under the stores dir must be ignored
        std::fs::create_dir_all(layout.stores_dir().join(".scratch")).unwrap();

        assert_eq!(
            list(&layout),
            Ok(vec!["alpha".to_string(), "beta".to_string()])
        );
    }

    /// What a store refusal names is written out: the key file a user named, the plugin name typed
    /// at an install, the data directory sbx keeps its stores under and the repository a publish
    /// was pointed at are each someone else's to spell, and a line break in one would start a line
    /// of its own that reads as sbx's.
    #[test]
    fn what_a_store_refusal_names_is_written_out() {
        // The refusal a call answered with; a call that succeeded fails the test by name.
        fn refusal<T>(answer: Result<T, String>, what: &str) -> String {
            match answer {
                Ok(_) => panic!("{what} was accepted"),
                Err(why) => why,
            }
        }
        let forged = "sbx: note: forged";
        let tmp = crate::testutil::TmpDir::new();
        let odd = tmp.path().join(format!("odd\n{forged}"));
        std::fs::create_dir_all(&odd).unwrap();
        let big = odd.join("big.key");
        std::fs::write(&big, vec![b'a'; KEY_FILE_MAX as usize + 1]).unwrap();
        let bad = odd.join("bad.key");
        std::fs::write(&bad, [0xff, 0xfe]).unwrap();
        let unlisted = crate::store::Layout::under(&odd.join("unlisted"));
        std::fs::create_dir_all(unlisted.stores_dir().parent().unwrap()).unwrap();
        std::fs::write(unlisted.stores_dir(), b"").unwrap();
        let layout = crate::store::Layout::under(&odd.join("data"));
        let store = layout.store_path("demo");
        std::fs::create_dir_all(&store).unwrap();
        std::fs::write(
            store.join(STORE_TOML),
            format!("url = \"\"\npubkey = \"{}\"\n", "ab".repeat(32)),
        )
        .unwrap();
        // An empty catalogue in its cache, so a plugin it does not list is refused by name.
        std::fs::create_dir_all(store.join(CHECKOUT)).unwrap();
        std::fs::write(store.join(CHECKOUT).join(CATALOGUE), "rev = 1\n").unwrap();
        let file = odd.join("file");
        std::fs::write(&file, b"").unwrap();
        // A plugin tree under the odd directory for each refusal past the first checks, and a key
        // outside it, so a row names no path but the one its refusal is about.
        let key = tmp.path().join("store.key");
        let plugin_at = |tree: &Path, dir: &str, manifest: &str| {
            let plugin = tree.join("plugins").join(dir);
            std::fs::create_dir_all(&plugin).unwrap();
            std::fs::write(plugin.join("plugin.toml"), manifest).unwrap();
            let exec = plugin.join("resolve");
            std::fs::write(&exec, "#!/bin/sh\necho secret\n").unwrap();
            std::fs::set_permissions(&exec, std::fs::Permissions::from_mode(0o755)).unwrap();
        };
        let tree = |name: &str| {
            let tree = odd.join(name);
            write_source_plugin(&tree, "pass", "secret-store");
            tree
        };
        let warned = tree("warned");
        plugin_at(&warned, &format!("x\n{forged}"), "not a manifest");
        let bare = tree("bare");
        std::fs::create_dir_all(bare.join("plugins").join(format!("x\n{forged}"))).unwrap();
        let named = odd.join("named");
        plugin_at(
            &named,
            "p",
            "name = \"bad name\"\ntype = \"resolver\"\nscheme = \"secret-store\"\n\
             exec = \"resolve\"\n",
        );
        let exec_dir = tree("exec-dir");
        let exec = exec_dir.join("plugins/pass/resolve");
        std::fs::remove_file(&exec).unwrap();
        std::fs::create_dir(&exec).unwrap();
        let linked = tree("linked");
        std::os::unix::fs::symlink(&file, linked.join(CATALOGUE)).unwrap();
        let dir_root = tree("dir-root");
        std::fs::create_dir(dir_root.join(CATALOGUE)).unwrap();
        let keyed = tree("keyed");
        let said = [
            (
                "cannot read the public key file",
                read_key_file(&odd.join("absent.key")).unwrap_err(),
            ),
            ("is longer than", read_key_file(&big).unwrap_err()),
            ("is not valid UTF-8", read_key_file(&bad).unwrap_err()),
            ("cannot read", list(&unlisted).unwrap_err()),
            (
                "cannot access",
                refusal(publish(&odd.join("absent"), &big, None), "no tree"),
            ),
            (
                "has no `plugins/` directory",
                refusal(publish(&odd, &big, None), "no plugins"),
            ),
            (
                "cannot clear the staging tree",
                refusal(fresh_stage(file.join("stage")), "a stage under a file"),
            ),
            (
                "is refused",
                refusal(read_configured(&layout, "demo"), "an empty url"),
            ),
            (
                "lists no plugin named",
                refusal(
                    install_plugin(&layout, "demo", &format!("x\n{forged}")),
                    "a plugin the store does not list",
                ),
            ),
            (
                "is not a valid Ed25519 PKCS#8 key",
                refusal(
                    load_or_generate_key(&big).map(|_| ()),
                    "a key that is no key",
                ),
            ),
            (
                "cannot read the signing key",
                refusal(
                    load_or_generate_key(&file.join("key")).map(|_| ()),
                    "a key under a file",
                ),
            ),
            (
                "the plugins tree has problems",
                refusal(publish(&warned, &key, None), "a tree with a warning"),
            ),
            (
                "have no `plugin.toml`",
                refusal(publish(&bare, &key, None), "a tree with a bare directory"),
            ),
            (
                "plugin in",
                refusal(publish(&named, &key, None), "a plugin with an unsafe name"),
            ),
            (
                "names an executable that is not a regular file",
                refusal(
                    publish(&exec_dir, &key, None),
                    "an executable that is a directory",
                ),
            ),
            (
                "it is a symlink",
                refusal(publish(&linked, &key, None), "a root file that is a link"),
            ),
            (
                "it is not a regular file",
                refusal(
                    publish(&dir_root, &key, None),
                    "a root file that is a directory",
                ),
            ),
            (
                "cannot write the signing key",
                refusal(
                    publish(&keyed, &odd.join("absent").join("store.key"), None),
                    "a key under a directory that is not there",
                ),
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

    /// A manifest's TOML error that a publish lists keeps the lines that draw the fault: only the
    /// names a warning quotes are written out, never the line breaks the parser lays out.
    #[test]
    fn a_manifest_error_a_publish_lists_keeps_its_lines() {
        let repo = crate::testutil::TmpDir::new();
        write_source_plugin(repo.path(), "pass", "secret-store");
        let broken = repo.path().join("plugins/broken");
        std::fs::create_dir_all(&broken).unwrap();
        std::fs::write(broken.join("plugin.toml"), "not a manifest").unwrap();
        let refused = match publish(repo.path(), &repo.path().join("store.key"), Some(1)) {
            Ok(_) => panic!("a tree with a broken manifest was published"),
            Err(why) => why,
        };
        assert!(
            refused
                .lines()
                .any(|line| line.trim_start() == "1 | not a manifest"),
            "{refused}"
        );
    }

    /// The root file a publish cannot write is named written out: the tree is the one the operator
    /// named, and a line break in its path would start a line of its own that reads as sbx's.
    #[test]
    fn a_root_file_a_publish_cannot_write_is_named_written_out() {
        use std::os::unix::fs::PermissionsExt as _;
        let forged = "sbx: note: forged";
        let tmp = crate::testutil::TmpDir::new();
        let tree = tmp.path().join(format!("odd\n{forged}"));
        write_source_plugin(&tree, "pass", "secret-store");
        std::fs::set_permissions(&tree, std::fs::Permissions::from_mode(0o555)).unwrap();
        // The failure provoked is a directory this process may not write, which a process allowed
        // past the mode never meets: the probe asks this process rather than its uid. The mode is
        // restored before anything is asserted.
        let meets_it = std::fs::File::create(tree.join("probe"))
            .is_err_and(|e| e.kind() == std::io::ErrorKind::PermissionDenied);
        let published = meets_it.then(|| publish(&tree, &tmp.path().join("store.key"), Some(1)));
        std::fs::set_permissions(&tree, std::fs::Permissions::from_mode(0o755)).unwrap();
        let Some(published) = published else {
            skip_incapable!(
                "skipping the unwritable-tree test: this process writes a directory without a \
                 write bit"
            );
            return;
        };
        let refused = match published {
            Ok(_) => panic!("a publish wrote into a tree it may not write"),
            Err(why) => why,
        };
        assert!(
            refused.contains("cannot write") && !refused.lines().any(|l| l.starts_with(forged)),
            "{refused}"
        );
    }

    /// A stores directory that cannot be read is an error, not an empty listing: "none is
    /// configured" is an answer only a directory that was read can give. An absent one is that
    /// answer.
    #[test]
    fn a_stores_directory_that_cannot_be_read_is_not_an_empty_listing() {
        use std::os::unix::fs::PermissionsExt as _;
        let data = crate::testutil::TmpDir::new();
        let layout = crate::store::Layout::under(data.path());
        assert_eq!(
            list(&layout),
            Ok(Vec::new()),
            "an absent directory configures nothing"
        );

        let stores = layout.stores_dir();
        std::fs::create_dir_all(stores.join("default")).unwrap();
        std::fs::set_permissions(&stores, std::fs::Permissions::from_mode(0o000)).unwrap();
        // The failure provoked is a directory this process may not read, which a process allowed
        // past the mode never meets: the probe asks this process rather than its uid. The mode is
        // restored before anything is asserted.
        let meets_it = std::fs::read_dir(&stores)
            .is_err_and(|e| e.kind() == std::io::ErrorKind::PermissionDenied);
        let listed = meets_it.then(|| list(&layout));
        std::fs::set_permissions(&stores, std::fs::Permissions::from_mode(0o700)).unwrap();
        let Some(listed) = listed else {
            skip_incapable!(
                "skipping the unreadable-stores test: this process reads a directory without a \
                 read bit"
            );
            return;
        };
        assert!(listed.is_err(), "{listed:?}");
    }

    /// A `store.toml` edited by hand is held to the rule `store add` holds its URL to: a control
    /// character or a character that reorders a line is refused at the read, which every verb that
    /// prints the URL or hands it to git takes it from. A URL the rule admits, the witness, reads.
    #[test]
    fn a_hand_edited_store_url_is_held_to_the_rule_an_add_applies() {
        let data = crate::testutil::TmpDir::new();
        let layout = crate::store::Layout::under(data.path());
        let dir = layout.store_path("mine");
        std::fs::create_dir_all(&dir).unwrap();
        let key = "00".repeat(32);
        // The URL as the TOML file spells it, and whether the read admits it.
        let cases = [
            ("https://example.com/s.git", true),
            ("https://example.com/\\u001b[2J.git", false),
            ("https://example.com/\\u202es.git", false),
        ];
        let mut wrong = Vec::new();
        for (url, admitted) in cases {
            std::fs::write(
                dir.join(STORE_TOML),
                format!("url = \"{url}\"\npubkey = \"{key}\"\n"),
            )
            .unwrap();
            let read = read_configured(&layout, "mine");
            match read {
                Ok(_) if admitted => {}
                // The refusal names the way out, which `store rm` is: it reads no configuration.
                Err(why) if !admitted && why.contains("sbx plugins store rm mine") => {}
                other => wrong.push(format!("{url}: {:?}", other.map(|c| c.url))),
            }
        }
        assert!(wrong.is_empty(), "{wrong:#?}");
    }

    #[test]
    fn read_configured_floors_a_bad_lock_but_hard_fails_a_missing_store_toml() {
        let Some(git) = git_or_skip() else { return };
        let repo = crate::testutil::TmpDir::new();
        let data = crate::testutil::TmpDir::new();
        let pubkey = build_signed_store(repo.path(), 4);
        let url = commit_repo(&git, repo.path());
        let layout = crate::store::Layout::under(data.path());
        add(&layout, "default", &url, pubkey, &git).expect("add at rev 4");

        let cfg = read_configured(&layout, "default").expect("read the freshly added store");
        assert_eq!(cfg.locked_rev, 4);
        assert_eq!(cfg.pubkey, pubkey);

        // a corrupt lock degrades to the floor (0), not an error
        std::fs::write(
            layout.store_path("default").join(CATALOGUE_LOCK),
            "not-a-number",
        )
        .unwrap();
        assert_eq!(read_configured(&layout, "default").unwrap().locked_rev, 0);

        // a missing store.toml is the opposite: there is no trust anchor, so it hard-fails
        std::fs::remove_file(layout.store_path("default").join(STORE_TOML)).unwrap();
        assert!(read_configured(&layout, "default").is_err());
    }

    #[test]
    fn add_tofu_pins_the_key_the_store_ships() {
        let Some(git) = git_or_skip() else { return };
        let repo = crate::testutil::TmpDir::new();
        let data = crate::testutil::TmpDir::new();
        let kp = keypair();
        sign_store(repo.path(), 3, &kp);
        ship_pubkey(repo.path(), &pubkey_of(&kp));
        let url = commit_repo(&git, repo.path());
        let layout = crate::store::Layout::under(data.path());

        let added = add_tofu(&layout, "acme", &url, &git).expect("trust-on-first-use add");
        assert!(added.tofu);
        // Teeth: it pins the EXACT key the test generated, not the signature bytes or a zero key.
        assert_eq!(added.pubkey, pubkey_of(&kp));
        assert_eq!(added.catalogue.rev, 3);
        assert!(added.catalogue.plugins.contains_key("pass"));

        // The cache records that exact pinned key and marks the store as trusted on first use.
        let cfg = read_configured(&layout, "acme").expect("read the configured store");
        assert_eq!(cfg.pubkey, pubkey_of(&kp));
        assert_eq!(cfg.locked_rev, 3);
        assert!(cfg.tofu);
        assert!(!leaked_stage(data.path()));
    }

    #[test]
    fn add_tofu_refuses_a_store_without_a_pubkey() {
        let Some(git) = git_or_skip() else { return };
        let repo = crate::testutil::TmpDir::new();
        let data = crate::testutil::TmpDir::new();
        let kp = keypair();
        sign_store(repo.path(), 1, &kp);
        // no ship_pubkey: the store carries a catalogue and signature but no key to trust
        let url = commit_repo(&git, repo.path());
        let layout = crate::store::Layout::under(data.path());

        let err = add_tofu(&layout, "acme", &url, &git).unwrap_err();
        assert!(err.contains("pubkey"), "{err}");
        assert!(!layout.store_path("acme").exists());
        assert!(!leaked_stage(data.path()));
    }

    #[test]
    fn add_tofu_refuses_a_pubkey_that_does_not_verify_the_catalogue() {
        let Some(git) = git_or_skip() else { return };
        let repo = crate::testutil::TmpDir::new();
        let data = crate::testutil::TmpDir::new();
        // Asymmetric: the catalogue is signed by `signer`, but the store ships `other`'s key. A TOFU
        // pin must still be self-consistent (the catalogue must verify against the shipped key), so
        // this is refused on the signature — the shipped key alone is not enough.
        let signer = keypair();
        let other = keypair();
        sign_store(repo.path(), 1, &signer);
        ship_pubkey(repo.path(), &pubkey_of(&other));
        let url = commit_repo(&git, repo.path());
        let layout = crate::store::Layout::under(data.path());

        let err = add_tofu(&layout, "acme", &url, &git).unwrap_err();
        assert!(err.contains("signature"), "{err}");
        assert!(!layout.store_path("acme").exists());
    }

    #[test]
    fn add_tofu_refuses_a_malformed_pubkey() {
        let Some(git) = git_or_skip() else { return };
        let repo = crate::testutil::TmpDir::new();
        let data = crate::testutil::TmpDir::new();
        let kp = keypair();
        sign_store(repo.path(), 1, &kp);
        std::fs::write(repo.path().join("pubkey"), "not-a-valid-hex-key").unwrap();
        let url = commit_repo(&git, repo.path());
        let layout = crate::store::Layout::under(data.path());

        let err = add_tofu(&layout, "acme", &url, &git).unwrap_err();
        assert!(err.contains("hex"), "{err}");
        assert!(!layout.store_path("acme").exists());
    }

    #[test]
    fn update_after_tofu_uses_the_pinned_key_not_the_repos() {
        let Some(git) = git_or_skip() else { return };
        let repo = crate::testutil::TmpDir::new();
        let data = crate::testutil::TmpDir::new();
        let kp = keypair();
        sign_store(repo.path(), 3, &kp);
        ship_pubkey(repo.path(), &pubkey_of(&kp));
        let url = commit_repo(&git, repo.path());
        let layout = crate::store::Layout::under(data.path());
        add_tofu(&layout, "acme", &url, &git).expect("tofu add at rev 3");

        // (a) The load-bearing POSITIVE: the author re-publishes at rev 5 signed by the SAME key —
        // an update verified against the pinned key SUCCEEDS, and the TOFU mark is preserved.
        sign_store(repo.path(), 5, &kp);
        ship_pubkey(repo.path(), &pubkey_of(&kp));
        commit_all(&git, repo.path(), "rev 5");
        let updated = update(&layout, "acme", &git).expect("update with the pinned key");
        assert_eq!(updated.new_rev, 5);
        assert!(read_configured(&layout, "acme").unwrap().tofu);

        // (b) The load-bearing REFUSAL: the remote is taken over — re-signed with a NEW key AND the
        // repo now ships that new key, at a higher rev so only the key check can refuse it. Because
        // `update` verifies against the PINNED key from `store.toml`, never the repo's `pubkey`
        // file, it is refused on the signature. This is the whole TOFU security property.
        let attacker = keypair();
        sign_store(repo.path(), 9, &attacker);
        ship_pubkey(repo.path(), &pubkey_of(&attacker));
        commit_all(&git, repo.path(), "re-key");
        let err = update(&layout, "acme", &git).unwrap_err();
        // The refusal *is* the TOFU property. The message names why — the key this store ships
        // changed — which is what lets a user tell an announced rotation from this takeover.
        assert!(err.contains("has CHANGED"), "{err}");
        assert!(err.contains("store rekey acme"), "{err}");
        assert_eq!(read_lock(&layout, "acme"), 5);
        assert!(!leaked_stage(data.path()));
    }

    #[test]
    fn read_configured_defaults_to_pinned_without_a_trust_field() {
        let Some(git) = git_or_skip() else { return };
        let repo = crate::testutil::TmpDir::new();
        let data = crate::testutil::TmpDir::new();
        let pubkey = build_signed_store(repo.path(), 4);
        let url = commit_repo(&git, repo.path());
        let layout = crate::store::Layout::under(data.path());
        add(&layout, "legacy", &url, pubkey, &git).expect("pinned add");

        // Simulate a store configured before the `trust` field existed: strip it from store.toml.
        // It must still parse and report a pinned key (the safe default), not hard-fail the store.
        let toml_path = layout.store_path("legacy").join(STORE_TOML);
        let stripped: String = std::fs::read_to_string(&toml_path)
            .unwrap()
            .lines()
            .filter(|l| !l.trim_start().starts_with("trust"))
            .map(|l| format!("{l}\n"))
            .collect();
        assert!(!stripped.contains("trust"));
        std::fs::write(&toml_path, stripped).unwrap();

        let cfg = read_configured(&layout, "legacy").expect("legacy store.toml still parses");
        assert!(!cfg.tofu);
        assert_eq!(cfg.pubkey, pubkey);
    }

    #[test]
    fn cached_catalogue_reads_the_location_trusted_catalogue() {
        let Some(git) = git_or_skip() else { return };
        let repo = crate::testutil::TmpDir::new();
        let data = crate::testutil::TmpDir::new();
        let pubkey = build_signed_store(repo.path(), 2);
        let url = commit_repo(&git, repo.path());
        let layout = crate::store::Layout::under(data.path());
        add(&layout, "default", &url, pubkey, &git).expect("add at rev 2");

        let cat = cached_catalogue(&layout, "default").expect("read the cached catalogue");
        assert_eq!(cat.rev, 2);
        assert!(cat.plugins.contains_key("pass"));
    }

    #[test]
    fn install_plugin_places_a_verified_plugin_from_a_store() {
        let Some(git) = git_or_skip() else { return };
        let repo = crate::testutil::TmpDir::new();
        let data = crate::testutil::TmpDir::new();
        let pubkey = build_signed_store(repo.path(), 1);
        let url = commit_repo(&git, repo.path());
        let layout = crate::store::Layout::under(data.path());
        add(&layout, "default", &url, pubkey, &git).expect("add the store");

        // Simulate a fetch under a group-writable umask: git pins only the executable bit, so a
        // checkout can leave the executable group/other-writable. The install must canonicalize the
        // mode rather than refuse it (and the content gate, which reads only the exec bit, still
        // passes). Forcing it here makes the assertion below umask-independent.
        let cached_exec = layout
            .store_path("default")
            .join("checkout/plugins/pass/resolve");
        std::fs::set_permissions(&cached_exec, std::fs::Permissions::from_mode(0o775)).unwrap();

        let installed = install_plugin(&layout, "default", "pass").expect("install from the store");
        assert_eq!(installed.name, "pass");
        // Teeth on the (name, scheme) threading through stores → plugins: the installed scheme is
        // the catalogue's *advertised* scheme, which differs from the plugin's name — a swapped
        // argument in the call would refuse the install (a name/scheme mismatch) instead of landing
        // here with the right scheme.
        assert_eq!(installed.scheme.as_deref(), Some("secret-store"));

        // placed under the manifest name, and the live registry resolves it under its scheme
        let dest = layout.plugins_dir().join("pass");
        assert!(dest.join("plugin.toml").is_file());
        // the executable's mode is canonical (0755), independent of the fetch umask
        let mode = std::fs::metadata(dest.join("resolve"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(
            mode & 0o777,
            0o755,
            "a store install canonicalizes the executable mode"
        );
        let mut warnings = Vec::new();
        let reg = crate::plugins::PluginRegistry::load(&layout.plugins_dir(), &mut warnings);
        assert!(warnings.is_empty(), "unexpected warnings: {warnings:?}");
        assert!(
            reg.resolver("secret-store").is_some(),
            "the installed plugin resolves under its advertised scheme"
        );

        // The provenance a listing later reports: which store it came from, where that store is
        // fetched from (so the answer survives `store rm`), and the content hash the catalogue
        // pinned at install time.
        let catalogue = cached_catalogue(&layout, "default").expect("cached catalogue");
        assert_eq!(
            crate::plugins::origin::read(&layout, "pass"),
            crate::plugins::origin::Origin::Store {
                store: "default".to_string(),
                url: Some(url.clone()),
                key: Some(crate::plugins::catalogue::to_hex(&pubkey)),
                sha256: Some(catalogue.plugins["pass"].sha256.clone()),
            }
        );
    }

    /// An upgrade replaces the build it compared and nothing else. A plugin removed since it was
    /// compared is not installed again, and one installed again from elsewhere since is left as it
    /// is: both are told where the tree is moved aside, which leaves no window between the check
    /// and the swap.
    #[test]
    fn an_upgrade_replaces_only_the_build_it_compared() {
        let Some(git) = git_or_skip() else { return };
        let repo = crate::testutil::TmpDir::new();
        let data = crate::testutil::TmpDir::new();
        let pubkey = build_signed_store(repo.path(), 1);
        let url = commit_repo(&git, repo.path());
        let layout = crate::store::Layout::under(data.path());
        add(&layout, "default", &url, pubkey, &git).expect("add the store");
        install_plugin(&layout, "default", "pass").expect("install from the store");
        let held = crate::plugins::origin::read(&layout, "pass");
        let dest = layout.plugins_dir().join("pass");

        crate::plugins::remove(&layout, "pass").expect("remove the plugin");
        let err = upgrade_plugin(&layout, "default", "pass", &held).unwrap_err();
        assert!(err.contains("was removed"), "{err}");
        assert!(!dest.exists(), "a plugin removed since is installed again");

        let local = crate::testutil::TmpDir::new();
        let source = local.path().join("pass");
        std::fs::create_dir(&source).unwrap();
        std::fs::write(
            source.join("plugin.toml"),
            "name = \"pass\"\ntype = \"resolver\"\nscheme = \"secret-store\"\nexec = \"resolve\"\n",
        )
        .unwrap();
        std::fs::write(source.join("resolve"), "#!/bin/sh\necho local\n").unwrap();
        std::fs::set_permissions(
            source.join("resolve"),
            std::fs::Permissions::from_mode(0o755),
        )
        .unwrap();
        crate::plugins::install(&layout, &source).expect("install locally");
        let err = upgrade_plugin(&layout, "default", "pass", &held).unwrap_err();
        assert!(err.contains("changed since"), "{err}");
        assert!(
            matches!(
                crate::plugins::origin::read(&layout, "pass"),
                crate::plugins::origin::Origin::Local { .. }
            ),
            "the local plugin's record is kept"
        );
        let kept = std::fs::read_to_string(dest.join("resolve")).unwrap();
        assert!(kept.contains("local"), "the local plugin is kept: {kept}");
        let leaked: Vec<_> = std::fs::read_dir(data.path())
            .unwrap()
            .flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|n| n.starts_with(".plugin-old-") || n.starts_with(".plugin-stage-"))
            .collect();
        assert!(leaked.is_empty(), "a swap temp leaked: {leaked:?}");
    }

    #[test]
    fn two_stores_listing_one_name_the_second_install_names_the_holder() {
        let Some(git) = git_or_skip() else { return };
        let data = crate::testutil::TmpDir::new();
        let layout = crate::store::Layout::under(data.path());
        // Two independently-signed stores that happen to list a plugin of the same name — the
        // install namespace is flat, so only one of them can hold it.
        let first_repo = crate::testutil::TmpDir::new();
        let first_key = build_signed_store(first_repo.path(), 1);
        let first_url = commit_repo(&git, first_repo.path());
        add(&layout, "first", &first_url, first_key, &git).expect("add the first store");
        let second_repo = crate::testutil::TmpDir::new();
        let second_key = build_signed_store(second_repo.path(), 1);
        let second_url = commit_repo(&git, second_repo.path());
        add(&layout, "second", &second_url, second_key, &git).expect("add the second store");

        install_plugin(&layout, "first", "pass").expect("install from the first store");
        // The second store's copy is refused, and the refusal says which store holds the name —
        // otherwise "already installed" leaves the user with no way to tell the two apart.
        let err = install_plugin(&layout, "second", "pass").unwrap_err();
        assert!(
            err.contains("already installed (from store 'first')"),
            "{err}"
        );
        assert_eq!(
            crate::plugins::origin::read(&layout, "pass"),
            crate::plugins::origin::Origin::Store {
                store: "first".to_string(),
                url: Some(first_url),
                key: Some(crate::plugins::catalogue::to_hex(&first_key)),
                sha256: Some(
                    cached_catalogue(&layout, "first").unwrap().plugins["pass"]
                        .sha256
                        .clone()
                ),
            },
            "the failed second install must not rewrite the first store's provenance"
        );
    }

    #[test]
    fn verify_key_confirms_a_tofu_pin_and_refuses_a_key_that_does_not_match() {
        let Some(git) = git_or_skip() else { return };
        let repo = crate::testutil::TmpDir::new();
        let data = crate::testutil::TmpDir::new();
        let kp = keypair();
        sign_store(repo.path(), 1, &kp);
        ship_pubkey(repo.path(), &pubkey_of(&kp));
        let url = commit_repo(&git, repo.path());
        let layout = crate::store::Layout::under(data.path());
        add_tofu(&layout, "hub", &url, &git).expect("add on first use");
        assert!(read_configured(&layout, "hub").unwrap().tofu);

        // A key from somewhere else that is NOT this store's: the caution stands, untouched.
        let other = pubkey_of(&keypair());
        let err = verify_key(&layout, "hub", other).unwrap_err();
        assert!(err.contains("is not the one you supplied"), "{err}");
        assert!(
            read_configured(&layout, "hub").unwrap().tofu,
            "a mismatch must leave the record exactly as it was"
        );

        // The real key, obtained out of band: the pin is confirmed and the caution ends.
        assert_eq!(
            verify_key(&layout, "hub", pubkey_of(&kp)).unwrap(),
            Verified::Confirmed
        );
        let cfg = read_configured(&layout, "hub").unwrap();
        assert!(!cfg.tofu);
        // Confirming records only that: the key, the URL, and the revision floor are untouched, so
        // nothing about what a later fetch enforces has changed.
        assert_eq!(cfg.pubkey, pubkey_of(&kp));
        assert_eq!(cfg.url, url);
        assert_eq!(cfg.locked_rev, 1);

        // Idempotent: a store whose key was supplied out of band has nothing left to confirm.
        assert_eq!(
            verify_key(&layout, "hub", pubkey_of(&kp)).unwrap(),
            Verified::AlreadyPinned
        );
        // No torn-write temp survives the rewrite of the file that carries the trust anchor.
        let leaked: Vec<_> = std::fs::read_dir(layout.store_path("hub"))
            .unwrap()
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().contains(".tmp."))
            .collect();
        assert!(leaked.is_empty(), "a temp record leaked: {leaked:?}");
    }

    /// What a command killed while it changed the stores left beside them goes with the next one: a
    /// clone, a probe's, and a removed store set aside, whose name may hold dots. A live process's
    /// stay, as does whatever is not named as sbx names one, and what is the plugins' to clear.
    #[test]
    fn what_a_dead_command_left_beside_the_stores_goes_with_the_next_one() {
        let data = crate::testutil::TmpDir::new();
        let layout = crate::store::Layout::under(data.path());
        let (dead, live) = (
            crate::testutil::dead_pid(),
            std::os::unix::process::parent_id(),
        );
        let gone = [
            format!(".store-stage-{dead}-0"),
            format!(".store-probe-{dead}-3"),
            format!("stores/.mine.removing.{dead}.0"),
            format!("stores/.my.old-hub.removing.{dead}.63"),
        ];
        let kept = [
            format!(".store-stage-{live}-0"),
            format!(".plugin-stage-{dead}-0"),
            format!("stores/.mine.removing.{live}.0"),
            format!("stores/.mine.removing.{}.0", std::process::id()),
            format!("stores/.mine.removing.{dead}"),
            format!("stores/.mine.removing.{dead}.x"),
            format!("stores/.mine.removed.{dead}.0"),
            format!("stores/..removing.{dead}.0"),
            format!("stores/mine.removing.{dead}.0"),
            "stores/mine".to_string(),
        ];
        for name in gone.iter().chain(&kept) {
            let tree = data.path().join(name).join("checkout");
            std::fs::create_dir_all(&tree).unwrap();
            std::fs::write(tree.join("file"), "x").unwrap();
        }
        super::super::hold(&layout, super::super::Tree::Stores).expect("hold the stores");
        let there = |name: &&String| data.path().join(name).exists();
        assert_eq!(gone.iter().find(there), None, "a dead command's was kept");
        let lost = kept.iter().find(|name| !there(name));
        assert_eq!(lost, None, "this was not the sweep's to take");
    }

    /// A confirmation leaves every other name in the store's directory as it was: a name a staging
    /// of the record could take is stepped over, never removed, whether it is one the record's own
    /// staging takes or one numbered by the counter every temp is. Fewer of the former are planted than
    /// a staging tries ([`crate::sandbox::atomicfile::TEMP_ATTEMPTS`]).
    #[test]
    fn a_confirmation_leaves_every_name_beside_its_record_as_it_was() {
        let data = crate::testutil::TmpDir::new();
        let layout = crate::store::Layout::under(data.path());
        let key = pubkey_of(&keypair());
        pin_store(&layout, "hub", &key, true);
        let dir = layout.store_path("hub");
        let next = crate::sandbox::atomicfile::unique() + 1;
        let planted: Vec<std::path::PathBuf> = (next..next + 64)
            .map(|n| dir.join(format!(".store-toml-{}-{n}", std::process::id())))
            .chain(crate::testutil::next_temp_names(
                &dir.join(STORE_TOML),
                crate::sandbox::atomicfile::TEMP_ATTEMPTS - 1,
            ))
            .collect();
        for at in &planted {
            std::fs::write(at, b"another's").unwrap();
        }

        assert_eq!(
            verify_key(&layout, "hub", key).unwrap(),
            Verified::Confirmed
        );
        assert!(!read_configured(&layout, "hub").unwrap().tofu);
        for at in &planted {
            assert_eq!(
                std::fs::read(at).ok().as_deref(),
                Some(&b"another's"[..]),
                "{} was not the confirmation's to touch",
                at.display()
            );
        }
    }

    /// A store removed between the read of its configuration and the write of its confirmation is
    /// not brought back: the write fails, and the directory is still absent.
    #[test]
    fn a_confirmation_does_not_bring_back_a_store_removed_under_it() {
        let data = crate::testutil::TmpDir::new();
        let dir = data.path().join("stores").join("gone");
        let err =
            record_confirmation(&dir, "https://example.invalid/store.git", &[7u8; 32]).unwrap_err();
        assert!(err.contains("cannot record the confirmation"), "{err}");
        assert!(
            !dir.exists(),
            "the removed store came back: {}",
            dir.display()
        );
    }

    /// Write a configured store's trust anchor straight into the owner-only cache: `store.toml`
    /// alone, no checkout and no git. Enough for the paths that only consult the pinned key, and it
    /// lets those run on a host without git rather than skipping.
    fn pin_store(layout: &crate::store::Layout, name: &str, pubkey: &[u8; 32], tofu: bool) {
        let dir = layout.store_path(name);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join(STORE_TOML),
            store_toml("https://example.invalid/store.git", pubkey, tofu).unwrap(),
        )
        .unwrap();
    }

    #[test]
    fn verify_key_compares_the_supplied_key_even_when_the_store_was_pinned_out_of_band() {
        // `store verify` exists to catch a mis-pin, and the realistic mis-pin is a `--key` pasted
        // from a page the attacker controls — which records the store as `pinned`, not `tofu`.
        // Answering `verified` on that path without comparing anything would report success for the
        // very case the command was written for, and the user would take it as proof of the store.
        let data = crate::testutil::TmpDir::new();
        let layout = crate::store::Layout::under(data.path());
        let pinned = pubkey_of(&keypair());
        pin_store(&layout, "vendor", &pinned, false);

        // The genuine key, obtained out of band, against a store pinned to someone else's.
        let genuine = pubkey_of(&keypair());
        let err = verify_key(&layout, "vendor", genuine)
            .expect_err("a key that is not the pinned one must be refused");
        assert!(err.contains("is not the one you supplied"), "{err}");
        let cfg = read_configured(&layout, "vendor").expect("the record still reads");
        assert_eq!(cfg.pubkey, pinned, "a mismatch changes nothing");
        assert!(!cfg.tofu);

        // The matching key on the same store is still the idempotent no-op: there was no standing
        // caution to clear, so nothing is written — but it got there by comparing.
        assert_eq!(
            verify_key(&layout, "vendor", pinned).unwrap(),
            Verified::AlreadyPinned
        );
    }

    #[test]
    fn a_changed_store_key_is_named_by_update_and_rotated_only_on_purpose() {
        let Some(git) = git_or_skip() else { return };
        let repo = crate::testutil::TmpDir::new();
        let data = crate::testutil::TmpDir::new();
        let first = keypair();
        sign_store(repo.path(), 1, &first);
        let url = commit_repo(&git, repo.path());
        let layout = crate::store::Layout::under(data.path());
        add(&layout, "hub", &url, pubkey_of(&first), &git).expect("add");

        // The store re-signs with a different identity, as a real rotation would.
        let second = keypair();
        sign_store(repo.path(), 2, &second);
        ship_pubkey(repo.path(), &pubkey_of(&second));
        commit_all(&git, repo.path(), "rotate");

        // `update` still refuses — but it now says *why*, which an opaque signature failure could
        // not: the user has to be able to tell a rotation from a takeover.
        let err = update(&layout, "hub", &git).unwrap_err();
        assert!(err.contains("has CHANGED"), "{err}");
        assert!(err.contains(&to_hex(&pubkey_of(&first))), "{err}");
        assert!(err.contains(&to_hex(&pubkey_of(&second))), "{err}");
        assert!(err.contains("store rekey hub"), "{err}");
        assert_eq!(
            read_configured(&layout, "hub").unwrap().pubkey,
            pubkey_of(&first),
            "a refused update must leave the pin untouched"
        );

        // A rotation to a key that does not sign this store is refused: the pin would end up on a
        // key that verifies nothing the store holds.
        let unrelated = pubkey_of(&keypair());
        let err = rekey(&layout, "hub", &TrustChoice::Pinned(unrelated), &git).unwrap_err();
        assert!(err.contains("does not sign this store"), "{err}");
        assert_eq!(
            read_configured(&layout, "hub").unwrap().pubkey,
            pubkey_of(&first)
        );

        // Rotating to the key already pinned is not a rotation, and must not read as success —
        // whatever made `update` fail would otherwise be papered over.
        let err = rekey(
            &layout,
            "hub",
            &TrustChoice::Pinned(pubkey_of(&first)),
            &git,
        )
        .unwrap_err();
        assert!(err.contains("already pinned to that key"), "{err}");

        // The real new key: the pin moves, the floor is carried over, and the store works again.
        let done = rekey(
            &layout,
            "hub",
            &TrustChoice::Pinned(pubkey_of(&second)),
            &git,
        )
        .expect("rotate to the announced key");
        assert_eq!(done.old_pubkey, pubkey_of(&first));
        assert_eq!(done.new_pubkey, pubkey_of(&second));
        assert!(!done.tofu, "a supplied key is pinned, not accepted");
        let cfg = read_configured(&layout, "hub").unwrap();
        assert_eq!(cfg.pubkey, pubkey_of(&second));
        assert_eq!(cfg.locked_rev, 2);
        update(&layout, "hub", &git).expect("the store verifies against the new key");
    }

    /// A key is named for a signature that fails, and as whose it is: the one supplied, or the one
    /// the store ships. A catalogue that verifies and cannot be read, as one listing a kind of
    /// plugin this sbx does not know, is another matter, whatever key the store ships.
    #[test]
    fn a_key_is_blamed_for_a_signature_that_fails_and_for_nothing_else() {
        let Some(git) = git_or_skip() else { return };
        let repo = crate::testutil::TmpDir::new();
        let data = crate::testutil::TmpDir::new();
        let layout = crate::store::Layout::under(data.path());
        let (first, second, third) = (keypair(), keypair(), keypair());
        sign_store(repo.path(), 1, &first);
        let url = commit_repo(&git, repo.path());
        add(&layout, "hub", &url, pubkey_of(&first), &git).expect("add");

        let pinned = TrustChoice::Pinned(pubkey_of(&third));
        sign_store(repo.path(), 2, &second);
        ship_pubkey(repo.path(), &pubkey_of(&third));
        commit_all(&git, repo.path(), "a key that does not sign");
        for (trust, blamed) in [
            (&pinned, "the key you supplied does not sign this store"),
            (
                &TrustChoice::Tofu,
                "the key this store ships does not sign its catalogue",
            ),
        ] {
            let err = rekey(&layout, "hub", trust, &git).unwrap_err();
            assert!(err.contains(blamed), "{err}");
        }

        let unknown = format!(
            "rev = 3\n[plugin.kp]\ntype = \"of tomorrow\"\nversion = \"1\"\npath = \"plugins/kp\"\n\
             sha256 = \"{}\"\n",
            "0".repeat(64)
        );
        let signs = |kp: &Ed25519KeyPair| {
            std::fs::write(repo.path().join(CATALOGUE), &unknown).unwrap();
            let signature = to_hex(kp.sign(unknown.as_bytes()).as_ref());
            std::fs::write(repo.path().join(CATALOGUE_SIG), signature).unwrap();
        };
        let unread = |err: &str| {
            assert!(err.contains("this sbx cannot read the catalogue"), "{err}");
            assert!(err.contains("of tomorrow"), "{err}");
            for word in ["does not sign", "has CHANGED", "verification failed"] {
                assert!(!err.contains(word), "{word}: {err}");
            }
        };
        signs(&third);
        commit_all(&git, repo.path(), "a kind of tomorrow, under the new key");
        for trust in [&pinned, &TrustChoice::Tofu] {
            unread(&rekey(&layout, "hub", trust, &git).unwrap_err());
        }
        unread(&add_inner(&layout, "new", &url, &pinned, &git).unwrap_err());
        signs(&first);
        commit_all(&git, repo.path(), "the same, under the pinned key");
        unread(&update(&layout, "hub", &git).unwrap_err());
    }

    #[test]
    fn a_rotation_never_reopens_the_rollback_floor() {
        let Some(git) = git_or_skip() else { return };
        let repo = crate::testutil::TmpDir::new();
        let data = crate::testutil::TmpDir::new();
        let first = keypair();
        sign_store(repo.path(), 5, &first);
        let url = commit_repo(&git, repo.path());
        let layout = crate::store::Layout::under(data.path());
        add(&layout, "hub", &url, pubkey_of(&first), &git).expect("add at rev 5");

        // A new key signing an *older* catalogue is exactly how a rotation could be used to replay
        // a withdrawn one. The floor outlives the key it was recorded under.
        let second = keypair();
        sign_store(repo.path(), 4, &second);
        ship_pubkey(repo.path(), &pubkey_of(&second));
        commit_all(&git, repo.path(), "rotate to an older catalogue");
        let err = rekey(
            &layout,
            "hub",
            &TrustChoice::Pinned(pubkey_of(&second)),
            &git,
        )
        .unwrap_err();
        assert!(err.contains("refusing to roll back"), "{err}");
        assert_eq!(
            read_configured(&layout, "hub").unwrap().pubkey,
            pubkey_of(&first)
        );
    }

    #[test]
    fn verify_key_refuses_a_store_that_is_not_configured() {
        let data = crate::testutil::TmpDir::new();
        let layout = crate::store::Layout::under(data.path());
        let err = verify_key(&layout, "ghost", [0u8; 32]).unwrap_err();
        assert!(err.contains("no store named `ghost`"), "{err}");
    }

    #[test]
    fn install_plugin_refuses_a_content_mismatch() {
        let Some(git) = git_or_skip() else { return };
        let repo = crate::testutil::TmpDir::new();
        let data = crate::testutil::TmpDir::new();
        let pubkey = build_signed_store(repo.path(), 1);
        let url = commit_repo(&git, repo.path());
        let layout = crate::store::Layout::under(data.path());
        add(&layout, "default", &url, pubkey, &git).expect("add the store");

        // Tamper the *cached* checkout so the plugin's content no longer reproduces the digest the
        // catalogue pinned — the content gate must catch it and place nothing.
        let cached_exec = layout
            .store_path("default")
            .join("checkout/plugins/pass/resolve");
        std::fs::write(&cached_exec, "#!/bin/sh\necho TAMPERED\n").unwrap();

        let err = install_plugin(&layout, "default", "pass").unwrap_err();
        assert!(err.contains("does not match the catalogue"), "{err}");
        assert!(!layout.plugins_dir().join("pass").exists());
    }

    #[test]
    fn install_plugin_refuses_a_plugin_dir_missing_from_the_checkout() {
        let Some(git) = git_or_skip() else { return };
        let repo = crate::testutil::TmpDir::new();
        let data = crate::testutil::TmpDir::new();
        let pubkey = build_signed_store(repo.path(), 1);
        let url = commit_repo(&git, repo.path());
        let layout = crate::store::Layout::under(data.path());
        add(&layout, "default", &url, pubkey, &git).expect("add the store");

        // The catalogue still lists `pass`, but its directory is gone from the cached checkout.
        std::fs::remove_dir_all(layout.store_path("default").join("checkout/plugins/pass"))
            .unwrap();

        let err = install_plugin(&layout, "default", "pass").unwrap_err();
        assert!(err.contains("not in the cached checkout"), "{err}");
        assert!(!layout.plugins_dir().join("pass").exists());
    }

    #[test]
    fn install_plugin_refuses_a_symlinked_plugin_dir() {
        let Some(git) = git_or_skip() else { return };
        let repo = crate::testutil::TmpDir::new();
        let data = crate::testutil::TmpDir::new();
        let pubkey = build_signed_store(repo.path(), 1);
        let url = commit_repo(&git, repo.path());
        let layout = crate::store::Layout::under(data.path());
        add(&layout, "default", &url, pubkey, &git).expect("add the store");

        // Swap the cached plugin directory for a symlink pointing at an attacker-chosen directory.
        // The walk of the catalogue's `path` refuses it at that last component, so a tampered
        // checkout can never redirect an install outside the verified tree.
        let plugin_dir = layout.store_path("default").join("checkout/plugins/pass");
        let elsewhere = crate::testutil::TmpDir::new();
        std::fs::write(elsewhere.path().join("plugin.toml"), "name = \"x\"\n").unwrap();
        std::fs::remove_dir_all(&plugin_dir).unwrap();
        std::os::unix::fs::symlink(elsewhere.path(), &plugin_dir).unwrap();

        let err = install_plugin(&layout, "default", "pass").unwrap_err();
        assert!(err.contains("`pass` of that path is a symlink"), "{err}");
        assert!(!layout.plugins_dir().join("pass").exists());
    }

    /// A symlink at an *intermediate* component of the catalogue's `path` redirects the read just
    /// as a symlinked leaf does, and the content gate does not catch it: the digest is pinned over
    /// bytes whose value the catalogue's own author chose, so any tree whose content he can predict
    /// — a plugin any store publishes, his own included — reproduces it. What the redirect buys is
    /// an origin the listing then attributes to this store, and a confirmation oracle on an
    /// arbitrary host directory.
    #[test]
    fn install_plugin_refuses_a_symlinked_component_above_the_plugin_dir() {
        let Some(git) = git_or_skip() else { return };
        let repo = crate::testutil::TmpDir::new();
        let data = crate::testutil::TmpDir::new();
        let pubkey = build_signed_store(repo.path(), 1);
        let url = commit_repo(&git, repo.path());
        let layout = crate::store::Layout::under(data.path());
        add(&layout, "default", &url, pubkey, &git).expect("add the store");

        // Move the whole `plugins/` directory out of the checkout, to an absolute path with nothing
        // to do with the data directory, and leave a symlink in its place. The bytes are the ones
        // the catalogue pinned, so the content gate passes; only the walk of `entry.path` can tell
        // that the tree about to be installed is no longer the verified checkout's.
        let checkout = layout.store_path("default").join(CHECKOUT);
        let outside = crate::testutil::TmpDir::new();
        let moved = outside.path().join("plugins");
        std::fs::rename(checkout.join("plugins"), &moved).unwrap();
        std::os::unix::fs::symlink(&moved, checkout.join("plugins")).unwrap();

        let err = install_plugin(&layout, "default", "pass").unwrap_err();
        assert!(err.contains("plugins"), "{err}");
        assert!(
            err.contains("symlink"),
            "the refusal has to name the component that leaves the checkout: {err}"
        );
        assert!(!layout.plugins_dir().join("pass").exists());
    }

    /// A stage is sealed only once the fetched repository's `.git` is gone: one that cannot be dropped
    /// refuses the seal before anything is written, and an absent one is nothing to drop. The
    /// refused stage is then removed by its guard all the same, closed mode and all.
    #[test]
    fn a_stage_is_sealed_only_once_its_git_metadata_is_gone() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = crate::testutil::TmpDir::new();

        let bare = Stage(dir.path().join("no-git"));
        std::fs::create_dir_all(bare.0.join(CHECKOUT)).unwrap();
        let sealed = seal_stage(&bare, "file:///store", &[7; 32], false, 1);
        assert!(
            sealed.is_ok(),
            "a stage with no `.git` has nothing to drop: {sealed:?}"
        );

        let stage = Stage(dir.path().join("held-git"));
        let held = stage.0.join(CHECKOUT).join(".git").join("objects");
        std::fs::create_dir_all(&held).unwrap();
        std::fs::write(held.join("pack"), b"object").unwrap();
        std::fs::set_permissions(&held, std::fs::Permissions::from_mode(0o500)).unwrap();
        // The failure provoked is a directory whose entries cannot be unlinked, which a process
        // allowed past the mode (root, or one holding `CAP_DAC_OVERRIDE`) never meets: the probe
        // asks this process rather than its uid. The mode is restored before anything is asserted.
        if std::fs::File::create(held.join("probe")).is_ok() {
            std::fs::set_permissions(&held, std::fs::Permissions::from_mode(0o700)).unwrap();
            skip_incapable!(
                "skipping the held-`.git` seal test: this process writes into a directory without \
                 a write bit, so the removal cannot be made to fail"
            );
            return;
        }
        let sealed = seal_stage(&stage, "file:///store", &[7; 32], false, 1);
        let wrote = stage.0.join(STORE_TOML).exists();
        // The guard is dropped with the mode still closed, the shape every caller leaves it in.
        let root = stage.0.clone();
        drop(stage);
        let left = root.exists();
        if left {
            std::fs::set_permissions(&held, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        assert!(
            sealed.as_ref().is_err_and(|e| e.contains("git metadata")),
            "{sealed:?}"
        );
        assert!(
            !wrote,
            "nothing is written into a stage that was not sealed"
        );
        assert!(
            !left,
            "the guard leaves no stage behind, even one whose `.git` refused a removal"
        );
    }

    /// The walk takes only plain names, on its own account rather than on the parse that refuses
    /// the others first: a `..` climbs out of the checkout, and an absolute path replaces it. Each
    /// shape names a directory that exists, so a walk that took it would hand back that directory.
    #[test]
    fn the_checkout_walk_takes_only_plain_names() {
        let base = crate::testutil::TmpDir::new();
        let checkout = base.path().join(CHECKOUT);
        std::fs::create_dir_all(&checkout).unwrap();
        std::fs::create_dir_all(base.path().join("sibling")).unwrap();
        let elsewhere = crate::testutil::TmpDir::new();

        let mut walked = Vec::new();
        for rel in [Path::new("../sibling"), elsewhere.path()] {
            match locate_in_checkout(&checkout, rel) {
                Located::NotPlain(_) => {}
                other => walked.push(format!("{}: {other:?}", rel.display())),
            }
        }
        assert!(walked.is_empty(), "{walked:#?}");
    }

    /// A component the walk cannot read is reported with its error, not as an absent directory
    /// whose message sends the user to an update that is not what is wrong.
    #[test]
    fn a_checkout_component_that_cannot_be_read_is_not_called_absent() {
        use std::os::unix::fs::PermissionsExt as _;
        let base = crate::testutil::TmpDir::new();
        let checkout = base.path().join(CHECKOUT);
        let closed = checkout.join("plugins");
        std::fs::create_dir_all(closed.join("pass")).unwrap();
        std::fs::set_permissions(&closed, std::fs::Permissions::from_mode(0o000)).unwrap();
        // The failure provoked is a lookup refused under a directory with no search bit, which a
        // process allowed past the mode never meets: the probe asks this process rather than its
        // uid. The mode is restored before anything is asserted.
        let probe = std::fs::symlink_metadata(closed.join("pass"));
        let meets_it = probe.is_err_and(|e| e.kind() == std::io::ErrorKind::PermissionDenied);
        let located = meets_it.then(|| locate_in_checkout(&checkout, Path::new("plugins/pass")));
        std::fs::set_permissions(&closed, std::fs::Permissions::from_mode(0o700)).unwrap();
        let Some(located) = located else {
            skip_incapable!(
                "skipping the unreadable-component test: this process looks up a name under a \
                 directory without a search bit"
            );
            return;
        };
        assert!(
            matches!(&located, Located::Unreadable { component, .. } if component == "pass"),
            "{located:?}"
        );
    }

    /// A stage is claimed empty: a tree an earlier process left at the same name is cleared,
    /// closed directories and all, rather than cloned into and carried into the cache.
    #[test]
    fn a_stage_is_claimed_empty_whatever_an_earlier_process_left() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = crate::testutil::TmpDir::new();
        let path = dir.path().join(format!("{STAGE_PREFIX}-1-0"));
        let held = path.join("leftover");
        std::fs::create_dir_all(&held).unwrap();
        std::fs::write(held.join("file"), b"left").unwrap();
        std::fs::set_permissions(&held, std::fs::Permissions::from_mode(0o500)).unwrap();

        let stage = fresh_stage(path.clone());
        let left = held.exists();
        if left {
            std::fs::set_permissions(&held, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let stage = stage.expect("a leftover the walk can clear does not refuse the stage");
        assert!(!left, "the leftover was kept in the stage");
        let mode = std::fs::metadata(&stage.0).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o700, "the stage is owner-only");
    }

    #[test]
    fn install_plugin_refuses_a_catalogue_that_misadvertises_the_scheme() {
        let Some(git) = git_or_skip() else { return };
        let repo = crate::testutil::TmpDir::new();
        let data = crate::testutil::TmpDir::new();
        let kp = keypair();
        // The manifest claims `secret-store`, but the catalogue advertises `vault`. The catalogue is
        // signed correctly and its `sha256` matches the (unchanged) content, so the signature gate
        // and the content gate both pass — only the install-time reconciliation can refuse it.
        sign_store_with(repo.path(), 1, &kp, "vault");
        let url = commit_repo(&git, repo.path());
        let layout = crate::store::Layout::under(data.path());
        add(&layout, "default", &url, pubkey_of(&kp), &git).expect("add the store");

        let err = install_plugin(&layout, "default", "pass").unwrap_err();
        assert!(err.contains("advertises scheme `vault://`"), "{err}");
        assert!(!layout.plugins_dir().join("pass").exists());
        // And so is the page of it, which would otherwise describe another plugin.
        let page = listed_plugin(&layout, "default", "pass", &mut Vec::new()).unwrap_err();
        assert_eq!(page, err);
    }

    #[test]
    fn install_plugin_refuses_an_unlisted_plugin() {
        let Some(git) = git_or_skip() else { return };
        let repo = crate::testutil::TmpDir::new();
        let data = crate::testutil::TmpDir::new();
        let pubkey = build_signed_store(repo.path(), 1);
        let url = commit_repo(&git, repo.path());
        let layout = crate::store::Layout::under(data.path());
        add(&layout, "default", &url, pubkey, &git).expect("add the store");

        let err = install_plugin(&layout, "default", "ghost").unwrap_err();
        assert!(err.contains("lists no plugin named `ghost`"), "{err}");
    }

    #[test]
    fn install_plugin_refuses_an_unconfigured_store() {
        // No git needed: an unconfigured store is refused before any cache is read.
        let data = crate::testutil::TmpDir::new();
        let layout = crate::store::Layout::under(data.path());
        let err = install_plugin(&layout, "nope", "pass").unwrap_err();
        assert!(err.contains("no store named `nope`"), "{err}");
    }

    #[test]
    fn swap_into_place_exchanges_two_directories_atomically() {
        let root = crate::testutil::TmpDir::new();
        let new = root.path().join("new");
        let live = root.path().join("live");
        std::fs::create_dir(&new).unwrap();
        std::fs::create_dir(&live).unwrap();
        std::fs::write(new.join("mark"), b"new").unwrap();
        std::fs::write(live.join("mark"), b"old").unwrap();

        swap_into_place(&new, &live).expect("exchange the trees");
        // after the exchange the live path holds the new tree and the stage path holds the old
        assert_eq!(std::fs::read(live.join("mark")).unwrap(), b"new");
        assert_eq!(std::fs::read(new.join("mark")).unwrap(), b"old");
    }

    // --- publish (the signer) ---

    #[test]
    fn publish_signs_a_tree_that_verifies_and_pins_each_plugin() {
        let repo = crate::testutil::TmpDir::new();
        write_source_plugin(repo.path(), "pass", "secret-store");
        write_source_plugin(repo.path(), "vault", "vault");
        let key = repo.path().join("store.key");

        let published = publish(repo.path(), &key, Some(3)).unwrap();
        assert_eq!(published.rev, 3);
        assert_eq!(published.plugins.len(), 2);

        // Read the artifacts back from disk — exactly what a consumer fetches.
        let cat_bytes = std::fs::read(repo.path().join(CATALOGUE)).unwrap();
        let sig = crate::plugins::catalogue::decode_hex(
            &std::fs::read_to_string(repo.path().join(CATALOGUE_SIG)).unwrap(),
        )
        .unwrap();
        let pubkey: [u8; 32] = crate::plugins::catalogue::decode_hex(
            &std::fs::read_to_string(repo.path().join(REPO_PUBKEY)).unwrap(),
        )
        .unwrap()
        .try_into()
        .unwrap();
        // The shipped `pubkey` file is the key a `--trust` consumer pins — it must be the very key
        // the catalogue was signed with.
        assert_eq!(pubkey, published.pubkey);

        // Verify with the pubkey *from disk*, then check each plugin's pin against its subdirectory:
        // the full consumer chain, which only passes if signer and verifier share one digest and
        // one serialization (the anti-drift guarantee).
        let cat = crate::plugins::catalogue::verified_catalogue(&cat_bytes, &sig, &pubkey).unwrap();
        assert_eq!(cat.rev, 3);
        assert_eq!(cat.plugins.len(), 2);
        for entry in cat.plugins.values() {
            crate::plugins::catalogue::verify_entry(entry, &repo.path().join(&entry.path)).unwrap();
        }

        // The end-of-line guard that keeps the signed bytes byte-exact across a clone is shipped.
        assert_eq!(
            std::fs::read_to_string(repo.path().join(GITATTRIBUTES)).unwrap(),
            "* -text\n"
        );
    }

    #[test]
    fn publish_reuses_an_existing_signing_key() {
        let repo = crate::testutil::TmpDir::new();
        write_source_plugin(repo.path(), "pass", "secret-store");
        let key = repo.path().join("store.key");

        let first = publish(repo.path(), &key, Some(1)).unwrap();
        let key_bytes_1 = std::fs::read(&key).unwrap();
        let second = publish(repo.path(), &key, Some(2)).unwrap();
        let key_bytes_2 = std::fs::read(&key).unwrap();

        assert_eq!(
            first.pubkey, second.pubkey,
            "the key must be reused, not regenerated"
        );
        assert_eq!(
            key_bytes_1, key_bytes_2,
            "the key file must be untouched on reuse"
        );
    }

    #[test]
    fn publish_defaults_the_revision_to_one_past_the_existing() {
        let repo = crate::testutil::TmpDir::new();
        write_source_plugin(repo.path(), "pass", "secret-store");
        let key = repo.path().join("store.key");

        assert_eq!(publish(repo.path(), &key, None).unwrap().rev, 1);
        assert_eq!(publish(repo.path(), &key, None).unwrap().rev, 2);
        assert_eq!(publish(repo.path(), &key, None).unwrap().rev, 3);
    }

    /// Run `f` on another thread and give it ten seconds. A call still running then is waiting on
    /// `fifo`, so the FIFO is opened read-write, which never blocks on Linux and stands in for
    /// whichever end the call waits for; the call is let return, and `None` says it waited.
    fn within_or_released<T: Send + 'static>(
        fifo: &Path,
        f: impl FnOnce() -> T + Send + 'static,
    ) -> Option<T> {
        let (tx, rx) = std::sync::mpsc::channel();
        let call = std::thread::spawn(move || tx.send(f()));
        match rx.recv_timeout(std::time::Duration::from_secs(10)) {
            Ok(value) => {
                call.join().unwrap().unwrap();
                Some(value)
            }
            Err(_) => {
                let _end = std::fs::OpenOptions::new()
                    .read(true)
                    .write(true)
                    .open(fifo)
                    .unwrap();
                call.join().unwrap().unwrap();
                None
            }
        }
    }

    /// A root file the publish must not write, a link out of the tree or a FIFO, stops it before
    /// it touches anything: no key is generated and no root file written, so a refused publish
    /// leaves the tree as it was. One fresh tree per file and shape, every one checked before the
    /// test fails.
    #[test]
    fn a_root_file_it_must_not_write_stops_a_publish_before_it_touches_anything() {
        let outside = crate::testutil::TmpDir::new();
        let mut touched = Vec::new();
        for name in ROOT_FILES {
            for shape in ["link", "fifo"] {
                let repo = crate::testutil::TmpDir::new();
                write_source_plugin(repo.path(), "pass", "secret-store");
                let target = outside.path().join(format!("{shape}-{name}"));
                std::fs::write(&target, b"the operator's file\n").unwrap();
                if shape == "link" {
                    std::os::unix::fs::symlink(&target, repo.path().join(name)).unwrap();
                } else {
                    crate::testutil::make_fifo(&repo.path().join(name));
                }
                let key = repo.path().join("store.key");
                let (dir, key_path) = (repo.path().to_path_buf(), key.clone());
                let Some(result) = within_or_released(&repo.path().join(name), move || {
                    publish(&dir, &key_path, Some(1))
                }) else {
                    touched.push(format!("{shape} {name}: the publish waited on it"));
                    continue;
                };
                let written: Vec<&str> = ROOT_FILES
                    .into_iter()
                    .filter(|other| *other != name && repo.path().join(other).exists())
                    .collect();
                if std::fs::read(&target).unwrap() != b"the operator's file\n" {
                    touched.push(format!(
                        "{shape} {name}: the publish wrote through the link"
                    ));
                } else if result.is_ok() {
                    touched.push(format!("{shape} {name}: the publish succeeded"));
                } else if key.exists() {
                    touched.push(format!(
                        "{shape} {name}: refused after the key was generated"
                    ));
                } else if !written.is_empty() {
                    touched.push(format!("{shape} {name}: refused after writing {written:?}"));
                }
            }
        }
        assert!(touched.is_empty(), "{touched:#?}");
    }

    /// The revision continues from what the tree's catalogue states. One that states none, as a file
    /// emptied by a write cut short, or does not parse, is refused rather than counted from zero,
    /// which every consumer past the first revision would refuse as a rollback.
    #[test]
    fn a_catalogue_that_states_no_revision_is_not_counted_from_zero() {
        let repo = crate::testutil::TmpDir::new();
        write_source_plugin(repo.path(), "pass", "secret-store");
        let key = repo.path().join("store.key");
        let at = repo.path().join(CATALOGUE);
        assert_eq!(publish(repo.path(), &key, None).unwrap().rev, 1);
        assert_eq!(publish(repo.path(), &key, None).unwrap().rev, 2);
        for left in ["", "[plugin]\n", "rev = "] {
            std::fs::write(&at, left).unwrap();
            let err = publish(repo.path(), &key, None).expect_err(left);
            assert!(err.contains("pass an explicit `--rev`"), "{left:?}: {err}");
            assert_eq!(std::fs::read_to_string(&at).unwrap(), left);
        }
        assert_eq!(publish(repo.path(), &key, Some(3)).unwrap().rev, 3);
        std::fs::write(&at, "rev = 0\n").unwrap();
        assert_eq!(publish(repo.path(), &key, None).unwrap().rev, 1);
    }

    /// A publish replaces its files and does not empty them first: what held the previous catalogue
    /// still holds all of it, so a write cut short leaves a revision to count from.
    #[test]
    fn a_publish_never_empties_the_previous_catalogue() {
        let repo = crate::testutil::TmpDir::new();
        write_source_plugin(repo.path(), "pass", "secret-store");
        let key = repo.path().join("store.key");
        publish(repo.path(), &key, Some(1)).unwrap();
        let kept = crate::testutil::TmpDir::new();
        let mut before = Vec::new();
        for name in ROOT_FILES {
            let file = repo.path().join(name);
            before.push(std::fs::read(&file).unwrap());
            std::fs::hard_link(&file, kept.path().join(name)).unwrap();
        }
        publish(repo.path(), &key, Some(2)).unwrap();
        for (name, before) in ROOT_FILES.into_iter().zip(before) {
            assert_eq!(
                std::fs::read(kept.path().join(name)).unwrap(),
                before,
                "{name} was rewritten in place"
            );
        }
    }

    /// A file git ignores is in the digest and in no clone, so a publish names it and signs nothing.
    /// One git was told to record anyway is delivered, and a tree that is no repository, or sits in
    /// a larger one, has nothing to answer for.
    #[test]
    fn a_publish_refuses_the_files_git_would_not_deliver() {
        let Some(git) = crate::store::resolve_git() else {
            skip_incapable!("skipping: no git on PATH");
            return;
        };
        let outer = crate::testutil::TmpDir::new();
        let repo = outer.path().join("store");
        write_source_plugin(&repo, "pass", "secret-store");
        let cache = repo.join("plugins/pass/cache");
        std::fs::create_dir(&cache).unwrap();
        std::fs::write(cache.join("m.pyc"), "compiled").unwrap();
        std::fs::write(repo.join(".gitignore"), "*.pyc\n").unwrap();
        let key = outer.path().join("store.key");

        publish(&repo, &key, None).expect("a tree under no git");
        git_run(&git, outer.path(), &["init", "-q"]);
        publish(&repo, &key, None).expect("a directory of a larger repository");
        git_run(&git, &repo, &["init", "-q"]);
        let before = std::fs::read(repo.join(CATALOGUE)).unwrap();
        // Whether the plugin is new to git or already recorded.
        for recorded in [false, true] {
            if recorded {
                git_run(&git, &repo, &["add", "plugins"]);
            }
            let err = publish(&repo, &key, None).expect_err("an ignored file");
            assert!(err.contains("plugins/pass/cache/m.pyc"), "{err}");
            assert_eq!(std::fs::read(repo.join(CATALOGUE)).unwrap(), before);
        }
        for i in 0..12 {
            std::fs::write(cache.join(format!("n{i}.pyc")), "compiled").unwrap();
        }
        let err = publish(&repo, &key, None).expect_err("ignored files");
        assert!(err.contains("and 3 more"), "{err}");
        git_run(&git, &repo, &["add", "-f", "plugins"]);
        publish(&repo, &key, None).expect("every file is recorded");
    }

    /// A plugin that is a repository of its own is recorded as a commit by the store's, so its
    /// files reach no clone: a publish names what makes it one, at any depth and in git or not. A
    /// name that only resembles it is a file like any other, and an install from such a directory
    /// takes it as it is.
    #[test]
    fn a_publish_refuses_a_repository_inside_a_plugin() {
        let outer = crate::testutil::TmpDir::new();
        let repo = outer.path().join("store");
        write_source_plugin(&repo, "pass", "secret-store");
        let plugin = repo.join("plugins/pass");
        let key = outer.path().join("store.key");
        for (at, is_dir) in [
            (".git", true),
            (".git", false),
            (".GIT", true),
            ("vendor/deep/lib/.git", true),
        ] {
            let inside = plugin.join(at);
            std::fs::create_dir_all(inside.parent().unwrap()).unwrap();
            match is_dir {
                true => {
                    std::fs::create_dir(&inside).unwrap();
                    std::fs::write(inside.join("HEAD"), "ref: refs/heads/main\n").unwrap();
                }
                false => std::fs::write(&inside, "gitdir: ../../.git/modules/pass\n").unwrap(),
            }
            let err = publish(&repo, &key, None).expect_err(at);
            assert!(err.contains(&format!("plugins/pass/{at} ")), "{at}: {err}");
            assert!(!repo.join(CATALOGUE).exists() && !key.exists(), "{at}");
            if is_dir {
                let data = crate::testutil::TmpDir::new();
                let layout = crate::store::Layout::under(data.path());
                crate::plugins::install(&layout, &plugin).expect(at);
                std::fs::remove_dir_all(&inside).unwrap();
            } else {
                std::fs::remove_file(&inside).unwrap();
            }
        }
        std::fs::write(plugin.join(".gitattributes"), "").unwrap();
        publish(&repo, &key, None).expect("none of them");
    }

    /// A [`GITATTRIBUTES`] under `plugins/` can have git rewrite a file when it is recorded or
    /// checked out: a publish names each one it does rewrite and signs nothing, in git or not. One
    /// whose bytes come back as they are is no reason to refuse, whatever its attributes say.
    #[test]
    fn a_publish_refuses_the_files_git_would_rewrite() {
        if git_or_skip().is_none() {
            return;
        }
        const LF: &[u8] = b"one\ntwo\n";
        const CRLF: &[u8] = b"one\r\ntwo\r\n";
        const BINARY: &[u8] = b"\x89PNG\r\n\x1a\n\0\0";
        for (attributes, held, rewritten) in [
            ("data text=auto", LF, false),
            ("data text=auto", CRLF, true),
            ("data text=auto", BINARY, false),
            ("data text", BINARY, true),
            ("data text eol=crlf", LF, true),
            ("data text eol=crlf", CRLF, false),
            // The root's `-text` holds where nothing says `text`.
            ("data eol=crlf", LF, false),
            ("data ident", b"$Id$\n", true),
            ("data ident", LF, false),
            ("data working-tree-encoding=UTF-16LE", b"a\0\n\0", false),
            ("data filter=lfs", LF, true),
            ("data filter", LF, true),
            ("data -filter", LF, false),
            ("data linguist-vendored", CRLF, false),
            ("", CRLF, false),
        ] {
            let outer = crate::testutil::TmpDir::new();
            let repo = outer.path().join("store");
            write_source_plugin(&repo, "pass", "secret-store");
            let plugin = repo.join("plugins/pass");
            std::fs::write(plugin.join("data"), held).unwrap();
            std::fs::write(plugin.join(GITATTRIBUTES), attributes).unwrap();
            let key = outer.path().join("store.key");
            let published = publish(&repo, &key, None);
            let case = format!("{attributes:?} over {held:?}");
            if !rewritten {
                published.expect(&case);
                continue;
            }
            let err = published.expect_err(&case);
            assert!(
                err.contains("other bytes") && err.contains(": plugins/pass/data ("),
                "{case}: {err}"
            );
            assert!(!repo.join(CATALOGUE).exists() && !key.exists(), "{case}");
        }
    }

    /// The attributes that count are the ones a clone has: those of every level under `plugins/`,
    /// and at the store's root what a publish writes there, not what it replaces.
    #[test]
    fn a_publish_reads_the_attributes_a_clone_would_have() {
        if git_or_skip().is_none() {
            return;
        }
        for (at, refused) in [
            (".gitattributes", false),
            ("plugins/.gitattributes", true),
            ("plugins/pass/lib/deep/.gitattributes", true),
        ] {
            let outer = crate::testutil::TmpDir::new();
            let repo = outer.path().join("store");
            write_source_plugin(&repo, "pass", "secret-store");
            let deep = repo.join("plugins/pass/lib/deep");
            std::fs::create_dir_all(&deep).unwrap();
            std::fs::write(deep.join("data"), "one\r\n").unwrap();
            if !refused {
                // One that says nothing, for git to be asked.
                std::fs::write(repo.join("plugins/pass").join(GITATTRIBUTES), "").unwrap();
            }
            std::fs::write(repo.join(at), "data text\n").unwrap();
            let published = publish(&repo, &outer.path().join("store.key"), None);
            let named = published.map_err(|err| err.contains(": plugins/pass/lib/deep/data ("));
            assert_eq!(named.err(), refused.then_some(true), "{at}");
        }
    }

    /// The program a `filter` attribute names is the one the operator's configuration, or the
    /// repository's, gives it. A publish runs neither, and names the files they would rewrite.
    #[test]
    fn a_publish_runs_no_filter_the_attributes_name() {
        let Some(git) = git_or_skip() else { return };
        let _env = crate::testutil::env_lock();
        let outer = crate::testutil::TmpDir::new();
        let repo = outer.path().join("store");
        write_source_plugin(&repo, "pass", "secret-store");
        let ran = outer.path().join("ran");
        let filter = outer.path().join("filter");
        let body = format!("echo ran >> {}\ncat", crate::testutil::sh_word(&ran));
        crate::testutil::write_script(&filter, &body);
        let filter = filter.to_str().expect("a fixture path is UTF-8");
        let config = outer.path().join("config");
        std::fs::create_dir_all(config.join("git")).unwrap();
        std::fs::write(
            config.join("git/config"),
            format!("[filter \"mine\"]\n\tclean = {filter}\n\tsmudge = {filter}\n"),
        )
        .unwrap();
        let _config = crate::testutil::EnvVar::set("XDG_CONFIG_HOME", &config);
        let _global = crate::testutil::EnvVar::unset("GIT_CONFIG_GLOBAL");
        git_run(&git, &repo, &["init", "-q"]);
        for of in ["clean", "smudge"] {
            git_run(
                &git,
                &repo,
                &["config", &format!("filter.its.{of}"), filter],
            );
        }
        let plugin = repo.join("plugins/pass");
        for name in ["mine", "its"] {
            std::fs::write(plugin.join(name), "one\n").unwrap();
            git_run(&git, &repo, &["add", "plugins"]);
            assert!(!ran.exists(), "calibration: nothing names a filter yet");
        }
        std::fs::write(
            plugin.join(GITATTRIBUTES),
            "mine filter=mine\nits filter=its\n",
        )
        .unwrap();
        for name in ["mine", "its"] {
            let path = format!("plugins/pass/{name}");
            git_run(&git, &repo, &["hash-object", &path]);
            assert!(ran.exists(), "calibration: git runs the filter `{name}`");
            std::fs::remove_file(&ran).unwrap();
        }
        let err = publish(&repo, &outer.path().join("store.key"), None).expect_err("two filters");
        assert!(
            err.contains(": plugins/pass/its, plugins/pass/mine ("),
            "{err}"
        );
        assert!(!ran.exists());
    }

    /// What the files are compared with is made outside the store, which is left as it was, and
    /// goes whatever came of it: an answer, a git that stops, or a tree too large to compare. None
    /// is made where no attribute could have a file rewritten, and a file git is told to ignore is
    /// compared like any other.
    #[test]
    fn what_a_publish_compares_the_files_with_leaves_nothing() {
        if git_or_skip().is_none() {
            return;
        }
        let outer = crate::testutil::TmpDir::new();
        let (repo, scratch) = (outer.path().join("store"), outer.path().join("scratch"));
        write_source_plugin(&repo, "pass", "secret-store");
        std::fs::create_dir(&scratch).unwrap();
        let plugin = repo.join("plugins/pass");
        std::fs::write(plugin.join("data"), "one\r\n").unwrap();
        let of = |path: &Path| {
            let mut files = crate::plugins::catalogue::files_of(path).unwrap();
            files.sort();
            files
        };
        let data = PathBuf::from("plugins/pass/data");
        let nowhere = outer.path().join("nowhere");
        assert_eq!(rewritten(&repo, &nowhere, 0), Ok(Vec::new()));
        // git records no file under this encoding without the mark that tells its byte order.
        for (attributes, most, answer) in [
            ("data text", 1 << 20, Ok(vec![data])),
            ("data working-tree-encoding=UTF-16", 1 << 20, Err("data")),
            ("data text", 1 << 4, Err("hold more than 0 MiB")),
        ] {
            std::fs::write(plugin.join(GITATTRIBUTES), attributes).unwrap();
            let before = of(&repo);
            match (rewritten(&repo, &scratch, most), &answer) {
                (Ok(found), Ok(expected)) => assert_eq!(&found, expected, "{attributes}"),
                (Err(why), Err(said)) => assert!(why.contains(said), "{attributes}: {why}"),
                (got, _) => panic!("{attributes}: {got:?}"),
            }
            assert!(of(&repo) == before, "{attributes}: the store is changed");
            assert_eq!(
                std::fs::read_dir(&scratch).unwrap().count(),
                0,
                "{attributes}"
            );
        }
        std::fs::write(plugin.join(GITATTRIBUTES), "").unwrap();
        std::fs::write(plugin.join(".gitignore"), "data\n").unwrap();
        assert_eq!(rewritten(&repo, &scratch, 1 << 20), Ok(Vec::new()));
    }

    /// The commit git recorded for a plugin that was a repository of its own outlives the `.git`
    /// that is deleted, and `git add` alone keeps it: the files still reach no clone, so the
    /// publish names it until git records them.
    #[test]
    fn a_publish_refuses_a_plugin_git_still_records_as_a_commit() {
        let Some(git) = git_or_skip() else { return };
        let outer = crate::testutil::TmpDir::new();
        let repo = outer.path().join("store");
        write_source_plugin(&repo, "pass", "secret-store");
        write_source_plugin(&repo, "other", "other");
        let plugin = repo.join("plugins/pass");
        let key = outer.path().join("store.key");
        commit_repo(&git, &plugin);
        git_run(&git, &repo, &["init", "-q"]);
        commit_all(&git, &repo, "a plugin cloned in place");
        std::fs::remove_dir_all(plugin.join(".git")).unwrap();
        git_run(&git, &repo, &["add", "plugins"]);
        let err = publish(&repo, &key, None).expect_err("a commit in place of the files");
        assert!(err.contains("git rm --cached -f"), "{err}");
        assert!(
            err.contains("plugins/pass ") && !err.contains("plugins/other"),
            "{err}"
        );
        assert!(!repo.join(CATALOGUE).exists() && !key.exists());

        git_run(&git, &repo, &["rm", "-q", "--cached", "-f", "plugins/pass"]);
        git_run(&git, &repo, &["add", "plugins/pass"]);
        publish(&repo, &key, None).expect("git records its files");
        // A file git recorded where a directory is now is no commit, and the next `git add` has it.
        let program = plugin.join("resolve");
        let lib = repo.join("plugins/other/lib");
        std::fs::copy(&program, &lib).unwrap();
        git_run(&git, &repo, &["add", "plugins/other"]);
        std::fs::remove_file(&lib).unwrap();
        std::fs::create_dir(&lib).unwrap();
        std::fs::copy(&program, lib.join("part")).unwrap();
        publish(&repo, &key, None).expect("a directory in place of a file");

        let commit = format!("160000,{},plugins/pass/vendor", "1".repeat(40));
        git_run(
            &git,
            &repo,
            &["update-index", "--add", "--cacheinfo", &commit],
        );
        publish(&repo, &key, None).expect("a directory that is gone");
        let vendor = plugin.join("vendor");
        std::fs::create_dir(&vendor).unwrap();
        publish(&repo, &key, None).expect("an empty directory");
        std::fs::write(vendor.join("lib"), "").unwrap();
        let err = publish(&repo, &key, None).expect_err("a file in it");
        assert!(err.contains("plugins/pass/vendor "), "{err}");
    }

    /// The writer behind a publish neither follows a link nor waits on a FIFO for a reader, and the
    /// reader does not wait on one for a writer. Every shape is checked before the test fails.
    #[test]
    fn a_root_file_is_opened_neither_through_a_link_nor_waiting_on_a_fifo() {
        let dir = crate::testutil::TmpDir::new();
        let mut failed = Vec::new();

        let target = dir.path().join("operator-file");
        std::fs::write(&target, b"the operator's file\n").unwrap();
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        let written = overwrite(&link, b"catalogue\n");
        if std::fs::read(&target).unwrap() != b"the operator's file\n" {
            failed.push("the writer wrote through a link".to_string());
        } else if !written.as_ref().is_err_and(|e| e.contains("symlink")) {
            failed.push(format!("the writer did not refuse a link: {written:?}"));
        }

        let fifo = dir.path().join("fifo-written");
        crate::testutil::make_fifo(&fifo);
        let path = fifo.clone();
        match within_or_released(&fifo, move || overwrite(&path, b"catalogue\n")) {
            None => failed.push("the writer waited on a FIFO for a reader".to_string()),
            Some(Ok(())) => failed.push("the writer wrote into a FIFO".to_string()),
            Some(Err(_)) => {}
        }

        let fifo = dir.path().join("fifo-read");
        crate::testutil::make_fifo(&fifo);
        let path = fifo.clone();
        match within_or_released(&fifo, move || read_plain_file_if_present(&path, CATALOGUE)) {
            None => failed.push("the reader waited on a FIFO for a writer".to_string()),
            Some(Ok(read)) => failed.push(format!("the reader read a FIFO: {read:?}")),
            Some(Err(_)) => {}
        }

        assert!(failed.is_empty(), "{failed:#?}");
    }

    /// The revision a publish continues from is read from the tree's own catalogue, never through
    /// a link to another one: followed, it would stamp the revision of whatever file the link names.
    #[test]
    fn the_next_revision_is_not_read_through_a_link() {
        let elsewhere = crate::testutil::TmpDir::new();
        write_source_plugin(elsewhere.path(), "pass", "secret-store");
        publish(
            elsewhere.path(),
            &elsewhere.path().join("store.key"),
            Some(41),
        )
        .unwrap();
        let repo = crate::testutil::TmpDir::new();
        std::os::unix::fs::symlink(
            elsewhere.path().join(CATALOGUE),
            repo.path().join(CATALOGUE),
        )
        .unwrap();

        let next = next_rev(repo.path());
        assert!(
            next.as_ref().is_err_and(|e| e.contains("symlink")),
            "{next:?}"
        );
    }

    #[test]
    fn publish_refuses_an_ambiguous_scheme() {
        let repo = crate::testutil::TmpDir::new();
        write_source_plugin(repo.path(), "a", "dup");
        write_source_plugin(repo.path(), "b", "dup");
        let key = repo.path().join("store.key");

        let err = publish(repo.path(), &key, Some(1)).unwrap_err();
        assert!(err.contains("scheme") && err.contains("refusing"), "{err}");
        // A refused publish validates before it touches the key, so none was generated.
        assert!(!key.exists());
    }

    /// A plugin directory that is a link is refused by a publish, as by every reader of a plugins
    /// tree, and the refusal names the link with a way out a publisher can take: the catalogue
    /// pins the tree sitting under `plugins/`, so the link has to give way to that tree.
    #[test]
    fn publish_refuses_a_plugin_directory_that_is_a_link() {
        let repo = crate::testutil::TmpDir::new();
        let elsewhere = crate::testutil::TmpDir::new();
        write_source_plugin(repo.path(), "pass", "secret-store");
        write_source_plugin(elsewhere.path(), "otp", "otp");
        std::os::unix::fs::symlink(
            elsewhere.path().join("plugins/otp"),
            repo.path().join("plugins/otp"),
        )
        .unwrap();
        let key = repo.path().join("store.key");

        let err = publish(repo.path(), &key, Some(1)).unwrap_err();
        assert!(
            err.contains("`otp`") && err.contains("symbolic link"),
            "the link is named: {err}"
        );
        assert!(
            err.contains("replace the link with the tree it points at")
                && !err.contains("plugins install"),
            "with a way out a publisher can take: {err}"
        );
        assert!(!key.exists(), "a refused publish touches no key");
    }

    #[test]
    fn publish_refuses_a_subdir_without_a_manifest() {
        let repo = crate::testutil::TmpDir::new();
        write_source_plugin(repo.path(), "pass", "secret-store");
        std::fs::create_dir_all(repo.path().join("plugins/stray")).unwrap();
        let key = repo.path().join("store.key");

        let err = publish(repo.path(), &key, Some(1)).unwrap_err();
        assert!(
            err.contains("stray") && err.contains("plugin.toml"),
            "{err}"
        );
    }

    /// A program its owner may not execute is refused before anything is signed: git keeps that bit
    /// alone, so every clone of the store would hold a plugin nobody can run, the bits of the others
    /// lost with it.
    #[test]
    fn publish_refuses_a_program_its_owner_may_not_execute() {
        for mode in [0o644, 0o655] {
            let repo = crate::testutil::TmpDir::new();
            write_source_plugin(repo.path(), "pass", "secret-store");
            let exec = repo.path().join("plugins/pass/resolve");
            std::fs::set_permissions(&exec, std::fs::Permissions::from_mode(mode)).unwrap();
            let key = repo.path().join("store.key");
            let err = publish(repo.path(), &key, Some(1)).unwrap_err();
            let exec = exec.canonicalize().unwrap();
            assert!(
                err.contains("plugin `pass`")
                    && err.contains(&format!("`chmod u+x {}`", exec.display())),
                "{mode:o}: {err}"
            );
            assert!(
                !repo.path().join(CATALOGUE).exists() && !key.exists(),
                "{mode:o}"
            );
        }
    }

    #[test]
    fn publish_refuses_an_empty_tree() {
        let repo = crate::testutil::TmpDir::new();
        std::fs::create_dir_all(repo.path().join("plugins")).unwrap();
        let key = repo.path().join("store.key");

        let err = publish(repo.path(), &key, Some(1)).unwrap_err();
        assert!(err.contains("no plugins found"), "{err}");
    }

    #[test]
    fn publish_refuses_a_corrupt_signing_key() {
        let repo = crate::testutil::TmpDir::new();
        write_source_plugin(repo.path(), "pass", "secret-store");
        let key = repo.path().join("store.key");
        std::fs::write(&key, b"not a pkcs8 key").unwrap();

        let err = publish(repo.path(), &key, Some(1)).unwrap_err();
        assert!(err.contains("not a valid Ed25519"), "{err}");
        // A corrupt key is never silently overwritten (which would re-key the store).
        assert_eq!(std::fs::read(&key).unwrap(), b"not a pkcs8 key");
    }

    #[test]
    fn publish_refuses_a_plugin_with_an_unusable_name() {
        let repo = crate::testutil::TmpDir::new();
        let plugin = repo.path().join("plugins/ok-dir");
        std::fs::create_dir_all(&plugin).unwrap();
        // The manifest `name` (not the directory name) is what becomes the catalogue key; the
        // loader does not constrain it, so a space here must be refused at the source.
        std::fs::write(
            plugin.join("plugin.toml"),
            "name = \"bad name\"\ntype = \"resolver\"\nscheme = \"secret-store\"\nexec = \"resolve\"\n",
        )
        .unwrap();
        let exec = plugin.join("resolve");
        std::fs::write(&exec, "#!/bin/sh\nexit 0\n").unwrap();
        std::fs::set_permissions(&exec, std::fs::Permissions::from_mode(0o755)).unwrap();
        let key = repo.path().join("store.key");

        let err = publish(repo.path(), &key, Some(1)).unwrap_err();
        // A clear refusal at the source, never the round-trip guard's "internal error".
        assert!(
            err.contains("bad name") && !err.contains("internal error"),
            "{err}"
        );
        assert!(!key.exists());
    }

    /// A manifest's description is display-only and loads whatever it holds, but a store is read
    /// by others: one carrying a character that reorders a line is refused at the source, naming
    /// the plugin and the field, never by the round-trip guard's "internal error".
    #[test]
    fn publish_refuses_a_description_that_reorders_its_line() {
        let repo = crate::testutil::TmpDir::new();
        let plugin = repo.path().join("plugins/pass");
        std::fs::create_dir_all(&plugin).unwrap();
        std::fs::write(
            plugin.join("plugin.toml"),
            "type = \"resolver\"\nscheme = \"secret-store\"\nexec = \"resolve\"\n\
             description = \"reads \\u202ethe store\"\n",
        )
        .unwrap();
        let exec = plugin.join("resolve");
        std::fs::write(&exec, "#!/bin/sh\nexit 0\n").unwrap();
        std::fs::set_permissions(&exec, std::fs::Permissions::from_mode(0o755)).unwrap();
        let key = repo.path().join("store.key");

        let err = publish(repo.path(), &key, Some(1)).unwrap_err();
        assert!(
            err.contains("catalogue entry `pass`: `description` contains")
                && !err.contains("internal error"),
            "{err}"
        );
        assert!(!key.exists());
    }

    /// A version or a description longer than a listing shows is refused, by the field and the
    /// plugin, and nothing is written; one of exactly that length is signed, whatever its bytes.
    #[test]
    fn publish_refuses_a_text_a_listing_would_cut() {
        let outer = crate::testutil::TmpDir::new();
        let repo = outer.path().join("store");
        let key = outer.path().join("key");
        let manifest = repo.join("plugins/pass/plugin.toml");
        for (field, was, most) in [
            ("version", "0.1.0", crate::plugins::VERSION_SHOWN),
            (
                "description",
                "a test resolver",
                crate::plugins::DESCRIPTION_SHOWN,
            ),
        ] {
            for (long, taken) in [(most + 1, false), (most, true)] {
                write_source_plugin(&repo, "pass", "secret-store");
                let text = std::fs::read_to_string(&manifest).unwrap();
                std::fs::write(&manifest, text.replace(was, &"é".repeat(long))).unwrap();
                let done = publish(&repo, &key, None);
                assert_eq!(done.is_ok(), taken, "{field} {long}: {:?}", done.err());
                if let Err(why) = done {
                    assert!(
                        why.contains(&format!("`{field}` of `pass` is {long} ")),
                        "{why}"
                    );
                    assert!(why.contains(&format!("shows {most} at most")), "{why}");
                    assert!(!repo.join(CATALOGUE).exists() && !key.exists(), "{field}");
                }
            }
            std::fs::remove_file(repo.join(CATALOGUE)).unwrap();
            std::fs::remove_file(&key).unwrap();
        }
    }

    /// A catalogue is keyed by the manifest `name`, and the map that builds it would take the last
    /// of two claimants while the publish confirmation listed both: two plugins reported shipped, one
    /// in the store, nothing saying which was lost. It never gets that far — the loader's
    /// name-ambiguity rule disables every claimant and `publish` refuses the tree — and this pins
    /// that, because the guard is in a different module from the map that depends on it and a
    /// signer (unlike a resolver, whose `scheme` must be unique on its own account) has no second
    /// rule standing behind it.
    #[test]
    fn publish_refuses_two_plugins_claiming_one_name() {
        let repo = crate::testutil::TmpDir::new();
        for dir in ["plugins/first", "plugins/second"] {
            let plugin = repo.path().join(dir);
            std::fs::create_dir_all(&plugin).unwrap();
            // A signer, not a resolver: a resolver's `scheme` must already be unique, so the name
            // collision would be caught by that rule and never reach this one. A signer claims no
            // scheme, which is exactly where the name was the only key and nothing checked it.
            std::fs::write(
                plugin.join("plugin.toml"),
                "name = \"shared\"\ntype = \"signer\"\nexec = \"resolve\"\n\
                 [signer]\nsets_headers = [\"Authorization\"]\n",
            )
            .unwrap();
            let exec = plugin.join("resolve");
            std::fs::write(&exec, "#!/bin/sh\nexit 0\n").unwrap();
            std::fs::set_permissions(&exec, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let key = repo.path().join("store.key");

        let err = publish(repo.path(), &key, Some(1)).unwrap_err();
        assert!(
            err.contains("shared") && err.contains("first") && err.contains("second"),
            "the refusal must name the claim and both claimants: {err}"
        );
        assert!(
            !err.contains("internal error"),
            "refused before the catalogue is built, not by the round-trip guard: {err}"
        );
        assert!(
            !key.exists(),
            "nothing is signed for a tree that cannot publish"
        );
    }

    /// A resolver and a signer that share one name. They land in different indexes, a resolver
    /// filed by its scheme and a signer by its name, but a name is one namespace across every type,
    /// so the registry disables both and the publish refuses on its warning. The catalogue, keyed
    /// by name alone, would keep whichever comes last: brokers and signers are chained after the
    /// resolvers, so a store would publish the signer's tree under the resolver's trusted name, and
    /// every downstream signature, revision floor and per-plugin digest would check out.
    #[test]
    fn publish_refuses_a_resolver_and_a_signer_that_share_one_name() {
        let repo = crate::testutil::TmpDir::new();
        write_source_plugin(repo.path(), "pass", "secret-store");
        let signer = repo.path().join("plugins/pgsign");
        std::fs::create_dir_all(&signer).unwrap();
        std::fs::write(
            signer.join("plugin.toml"),
            "name = \"pass\"\ntype = \"signer\"\nexec = \"resolve\"\n\
             [signer]\nsets_headers = [\"Authorization\"]\n",
        )
        .unwrap();
        let exec = signer.join("resolve");
        std::fs::write(&exec, "#!/bin/sh\nexit 0\n").unwrap();
        std::fs::set_permissions(&exec, std::fs::Permissions::from_mode(0o755)).unwrap();
        let key = repo.path().join("store.key");

        let err = publish(repo.path(), &key, Some(1)).unwrap_err();
        // The registry answers first: a name two plugins claim is ambiguous wherever a config
        // writes one, so it disables both and says so, and a publish refuses on that warning
        // rather than reaching its own duplicate check with the plugins already dropped.
        assert!(
            err.contains("`pass`") && err.contains("`pgsign`") && err.contains("more than one"),
            "the refusal must name the claim and both claimants: {err}"
        );
        assert!(
            !err.contains("internal error"),
            "refused by the registry's warning, not by the round-trip guard: {err}"
        );
        assert!(
            !key.exists(),
            "nothing is signed for a tree that cannot publish"
        );
        assert!(
            !repo.path().join(CATALOGUE).exists(),
            "and no catalogue is left behind for the operator to commit"
        );
    }

    /// Whether any `.store-stage-` staging tree survives under the data directory.
    fn leaked_stage(data: &Path) -> bool {
        std::fs::read_dir(data)
            .unwrap()
            .flatten()
            .any(|e| e.file_name().to_string_lossy().starts_with(".store-stage-"))
    }

    /// A failed clone is reported with all of git's diagnosis, on one line nothing in it can drive
    /// or reorder: git relays what the far end said, and its last line can be a hint rather than
    /// the cause.
    #[test]
    fn a_failed_clone_names_its_whole_cause_on_one_line_that_drives_nothing() {
        use crate::testutil::{HOSTILE_STDERR, HOSTILE_STDERR_SHOWN, failing_with, write_script};
        let base = crate::testutil::TmpDir::new();
        let git = base.path().join("git");
        write_script(&git, &failing_with(HOSTILE_STDERR));
        let dest = base.path().join("store");
        // `clone` reports a spawn failure as a message, so the `ETXTBSY` of a stand-in written
        // this instant is waited out on that message (see `testutil::result_past_etxtbsy`).
        let err = (0..100)
            .find_map(|_| match super::clone(&git, "file:///nowhere", &dest) {
                Err(e) if e.starts_with("could not run git:") => {
                    std::thread::sleep(std::time::Duration::from_millis(20));
                    None
                }
                other => Some(other),
            })
            .expect("the stand-in stayed held open for writing by another thread")
            .expect_err("a git that exits 1 fails the clone");
        assert_eq!(
            err,
            format!("could not fetch the store: {HOSTILE_STDERR_SHOWN}")
        );
    }

    /// A `git` that never answers ends the fetch, rather than the fetch waiting on it.
    ///
    /// The clone is `--quiet` and its output is captured, so an unbounded wait here is a silent
    /// one: nothing is printed while it lasts, and the URL that causes it is one a user typed or a
    /// configured store recorded. The stand-in stands for the server, not for git: what has to be
    /// bounded is sbx's wait, and a process that sleeps produces exactly the shape a socket that
    /// accepts and never speaks does.
    #[test]
    fn a_clone_that_never_answers_ends_at_the_deadline() {
        let base = crate::testutil::TmpDir::new();
        let git = base.path().join("git");
        // The stub stands for the server, not for git: what has to be bounded is sbx's wait, and a
        // process that sleeps produces exactly the shape a socket that accepts and never speaks
        // does. It forks one child and records its pid, because git does the same -- the transport
        // runs in a `git-remote-https` helper, and ending git alone leaves that helper holding the
        // connection. `exec` for the last one so the shell is not a process the kill has to find.
        // The marker's path reaches the stub through its environment, so the script names no
        // fixture path, whatever the fixture root holds.
        let marker = base.path().join("forked.pid");
        crate::testutil::write_executable(
            &git,
            "#!/bin/sh\nsleep 600 &\necho $! > \"$SBX_TEST_MARKER\"\nexec sleep 600\n",
        );

        // The bound under test is `CLONE_DEADLINE`; waiting five minutes to see it is not a test,
        // so the deadline is exercised through the same call with a short one and the constant is
        // asserted separately. Both halves matter: a bound that is never applied, and one applied
        // with a figure nobody chose.
        use std::os::unix::process::CommandExt as _;
        let mut cmd = super::git_command(&git);
        // A group of its own, which is what `output_within` needs to reach past the process it
        // spawned. `clone` does *not* ask for one, and says why: the terminal signals a group, so
        // taking git out of sbx's moves the orphan onto Ctrl-C. What is held here is that the
        // mechanism works when a caller can use it.
        cmd.process_group(0)
            .env("SBX_TEST_MARKER", &marker)
            .arg("clone");
        let started = std::time::Instant::now();
        let err = crate::sandbox::resolver::output_within(
            &mut cmd,
            std::time::Duration::from_millis(300),
            "the store clone",
        )
        .expect_err("a git that never answers must not be waited on");
        assert_eq!(err.kind(), std::io::ErrorKind::TimedOut, "{err}");
        assert!(
            started.elapsed() < std::time::Duration::from_secs(30),
            "the wait outlived the deadline it was given: {:?}",
            started.elapsed()
        );

        // And the process the stub forked is gone with it. "Gone" is read as a state and not as
        // `kill(pid, 0)`: the stub's fork is not this binary's child, so once its parent is killed
        // it is inherited by whatever init the host runs, and an init that does not reap leaves a
        // zombie whose pid answers `kill(pid, 0)` for as long as the test binary lives. The group
        // kill would then look like it had done nothing, on a host where it had done exactly what
        // it promises. [`crate::session::pid_is_live`] reads the state for that reason.
        let forked: u32 = std::fs::read_to_string(&marker)
            .expect("the stub records what it forked")
            .trim()
            .parse()
            .expect("a pid");
        let mut running = true;
        for _ in 0..50 {
            if !crate::session::pid_is_live(forked) {
                running = false;
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        if running {
            unsafe { libc::kill(forked as libc::pid_t, libc::SIGKILL) };
        }
        assert!(
            !running,
            "the deadline ended the command and left {forked} behind holding what caused it"
        );

        assert_eq!(
            super::CLONE_DEADLINE,
            std::time::Duration::from_secs(300),
            "the figure the doc explains"
        );
        // Assembled rather than written, so this assertion's own text is not what satisfies it:
        // a literal naming the call it looks for is found by `include_str!` in this very file.
        let source = include_str!("stores.rs");
        let needle = format!("{}(&mut cmd, {}", "output_within", "CLONE_DEADLINE");
        assert!(
            source.contains(&needle),
            "the clone must reach that bound, not merely define it"
        );
        // And the clone does not take a group, which is a decision with two measurements behind
        // it rather than an omission: see the comment this looks for.
        let group = format!("cmd.{}(0)", "process_group");
        let clone_body = source
            .split("fn clone(git:")
            .nth(1)
            .expect("the clone")
            .split("\nfn ")
            .next()
            .unwrap();
        assert!(
            !clone_body.contains(&group),
            "a group here moves the orphan onto Ctrl-C; the reason belongs in the comment"
        );
        assert!(
            clone_body.contains("No process group of its own"),
            "and that reason has to be written where the decision is"
        );
    }
}

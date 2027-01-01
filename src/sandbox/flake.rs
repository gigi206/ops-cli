//! Pinning `flake:` `[packages]` to a fixed revision for `sbx upgrade`.
//!
//! A `flake:<ref>` package is a remote reference, so it is built **host-side** into sbx's store
//! and seeded per project, the way a `nix:` tool is; only an inline `[flakes.<name>]` builds in
//! the cage. By default the ref *floats* — each cold launch resolves the flake's latest revision. `sbx upgrade` pins
//! it: it resolves each declared ref to its current immutable revision with `nix flake
//! metadata` and records `(declared ref → revision, locked ref)` in a per-project lock. A launch
//! then builds the *locked* ref rather than the declared one (`packages::realise`), host-side into
//! the shared store under the package's own project gcroot — so a lock change changes the build
//! target, the next launch builds the new revision and the gcroot moves to it, with no home
//! enumerated: the host-side lock rewrite is the whole roll. A package with no lock entry keeps the
//! floating behaviour, so a project that never runs `sbx upgrade` is unchanged.
//!
//! The revision is recorded and displayed, not used as a path: nothing here is keyed by it. Only an
//! **inline** flake has a content-keyed out-link (`binds::flake_out_link_hash`), because it builds
//! in the cage and has no revision to name.
//!
//! The lock is keyed by the *declared* reference (the floating `flake:<ref>` value), not the
//! package name: two packages naming the same ref in different homes share one pin, and a
//! package whose declared ref changes re-resolves rather than reusing a stale pin.

use crate::store::{self, Layout};
use std::collections::BTreeMap;
use std::io;
use std::path::{Path, PathBuf};

const FLAKE_LOCK: &str = "flake-packages.lock";

/// A locked flake package: the immutable revision (40-hex, recorded and displayed only — nothing
/// here is keyed by it, as the module header explains) and the immutable build reference (the
/// locked URL plus any `#<attr>` from the declared ref), which is what the launch actually builds
/// and what the out-link is named beside.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct FlakePin {
    pub(crate) rev: String,
    pub(crate) locked_ref: String,
}

/// A git revision: exactly 40 lowercase hex characters. Validated before a stored value flows
/// back into a flake reference or an on-disk path component. Lowercase-only, matching how nix and
/// `crate::store::valid_revision` spell a rev — an off-case value is a corrupt lock line, refused.
fn is_rev(s: &str) -> bool {
    lower_hex(s, 40)
}

/// Exactly `len` lowercase hex characters.
fn lower_hex(s: &str, len: usize) -> bool {
    s.len() == len
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// A locked reference is the metadata URL (plus optional `#<attr>`): non-empty, single-line, no
/// control characters or whitespace — so a corrupt lock line can never inject into the build.
fn is_locked_ref(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b > 0x20 && b != 0x7f)
}

/// The per-project flake lock path, beside the other per-project locks.
///
/// The id must be one `binds::project_id` spells, 16 lowercase hex characters, before it is joined:
/// it names a directory under the data dir, and a `..` or a `/` in it would name another one. Every
/// caller passes `project_runtime_id`'s answer today; the check is what keeps the read and the write
/// of this lock from following one that is not.
fn lock_path(layout: &Layout, project_id: &str) -> io::Result<PathBuf> {
    if !lower_hex(project_id, 16) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("`{project_id}` is not a project id"),
        ));
    }
    Ok(layout
        .data_dir()
        .join("projects")
        .join(project_id)
        .join(FLAKE_LOCK))
}

/// Split a declared `flake:` reference (the value after the `flake:` prefix) into its flake
/// reference and optional output attribute. The `#` separates the fragment (the output) from
/// the flake itself; `nix flake metadata` operates on the flake, the attribute is reattached to
/// the locked reference for the build.
fn split_attr(reference: &str) -> (&str, Option<&str>) {
    match reference.split_once('#') {
        Some((base, attr)) => (base, Some(attr)),
        None => (reference, None),
    }
}

/// The locked pins recorded for a project, keyed by the declared reference. Empty when the lock
/// is absent (the floating behaviour); a corrupt line self-heals by being dropped, and so does a
/// line that is not UTF-8, so one bad line never costs the others their pins. A line is kept only
/// if [`write_pins`] would write it back: every field one, the declared reference included, or a
/// roll would carry what it read to a write that refuses it.
///
/// A line whose locked reference names no remote flake ([`crate::config::names_a_remote_flake`])
/// is dropped too, and the declared reference builds in its place: [`resolve`] held what nix
/// answered to that shape before writing it, so such a line is not one it wrote, and the
/// declaration was held to the same shape.
///
/// Any other failure to read the lock is an error. Read as "nothing pinned", it would have a launch
/// build every `flake:` package at its latest upstream revision, and `sbx upgrade` rewrite the lock
/// from what it resolved alone, dropping every pin it did not roll: the unpinning the pin model
/// exists to forbid.
pub(crate) fn pins(layout: &Layout, project_id: &str) -> io::Result<BTreeMap<String, FlakePin>> {
    let path = lock_path(layout, project_id)?;
    let bytes = match std::fs::read(&path) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(BTreeMap::new()),
        Err(e) => {
            // The lock lies under sbx's data directory, which the environment places, so the
            // refusal names it the way `diag::visible_path` writes it: a line break there would
            // start a line of its own.
            return Err(io::Error::new(
                e.kind(),
                format!(
                    "cannot read the flake lock {}: {e}",
                    crate::diag::visible_path(&path)
                ),
            ));
        }
    };
    let mut entries = BTreeMap::new();
    for line in bytes.split(|&b| b == b'\n') {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        let Ok(line) = std::str::from_utf8(line) else {
            continue;
        };
        if let [declared, rev, locked] = line.split('\t').collect::<Vec<_>>()[..]
            && is_locked_ref(declared)
            && is_rev(rev)
            && is_locked_ref(locked)
            && crate::config::names_a_remote_flake(locked)
        {
            entries.insert(
                declared.to_string(),
                FlakePin {
                    rev: rev.to_string(),
                    locked_ref: locked.to_string(),
                },
            );
        }
    }
    Ok(entries)
}

/// The pinned revisions for a project's `flake:` packages, keyed by the declared reference —
/// which is byte-identical to a package's locator, so a caller can look each up directly. Reads
/// only the per-project lock, exactly as the launch path does, so surfacing a pin realises and
/// fetches nothing — the property `sbx config` relies on. Empty when the data dir or the project
/// identity is unavailable, or nothing is pinned (the floating state). A lock that cannot be read is
/// warned about and shown as no pins: the pins are a detail of the view, not its subject.
pub(crate) fn pinned_revs(cwd: &Path) -> BTreeMap<String, String> {
    let Some(layout) = store::Layout::from_env() else {
        return BTreeMap::new();
    };
    let Ok(id) = super::binds::project_runtime_id(cwd) else {
        return BTreeMap::new();
    };
    match pins(&layout, &id) {
        Ok(pins) => pins
            .into_iter()
            .map(|(declared, pin)| (declared, pin.rev))
            .collect(),
        Err(e) => {
            crate::diag::warn(&format!("the `flake:` pins are not shown: {e}"));
            BTreeMap::new()
        }
    }
}

/// Write the lock atomically (temp + rename), creating the owner-only parent — so a concurrent
/// launch reading it sees the old or the new file, never a torn one.
///
/// Every entry must read back as the line it is written as, so one that would not is refused before
/// anything is written: a tab or a line break in the declared reference would split the line, and
/// [`pins`] would drop it, pin and all. The declaration's charset excludes both, so this holds the
/// format rather than any input that reaches it today.
fn write_pins(
    layout: &Layout,
    project_id: &str,
    entries: &BTreeMap<String, FlakePin>,
) -> io::Result<()> {
    let path = lock_path(layout, project_id)?;
    if let Some((declared, _)) = entries.iter().find(|(declared, pin)| {
        !is_locked_ref(declared) || !is_rev(&pin.rev) || !is_locked_ref(&pin.locked_ref)
    }) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("the flake lock entry for {declared:?} would not read back as one line"),
        ));
    }
    let mut body = String::new();
    for (declared, pin) in entries {
        body.push_str(&format!("{declared}\t{}\t{}\n", pin.rev, pin.locked_ref));
    }
    super::atomicfile::write_atomic(&path, body.as_bytes())
}

/// How a `nix flake metadata` is bounded, and when a caller standing still for one is told so.
///
/// Three durations and not one, because a slow resolution and a dead one look alike from here. To
/// report the `narHash` nix fetches the source itself, unpacks it and copies it into the store, and
/// for nixpkgs that last part is most of the work: a processor core spends half a minute on it,
/// ten times that when it is given a tenth of its time, and nix writes nothing meanwhile. So what
/// is held to a short bound is the network's silence, which nix and git each measure for
/// themselves, and the whole is held to a wide one.
struct MetadataBounds {
    /// How long nix lets a transfer bring nothing before it gives that attempt up.
    silence: std::time::Duration,
    /// How long the whole may take, whatever it is doing.
    whole: std::time::Duration,
    /// How long it runs before the wait is announced.
    announced: std::time::Duration,
}

/// The bounds of both calls that run a `nix flake metadata`.
///
/// `silence` is per attempt, and nix makes [`NIX_ATTEMPTS`]: a far end that accepts and then says
/// nothing is given up after five minutes. It goes on the command line, where it wins over the
/// `stalled-download-timeout` of a `nix.conf`: a launch stands behind this wait.
///
/// `whole` is what ends the rest: a server sending a few bytes a second, which is never silent, and
/// a fetch neither nix nor git watches, such as one over ssh. It is sixty times what nixpkgs takes
/// a processor core, and twice what its archive takes over a link of 512 kbit/s, so that what it
/// cuts is not a slow machine at work.
const METADATA_BOUNDS: MetadataBounds = MetadataBounds {
    silence: std::time::Duration::from_secs(60),
    whole: std::time::Duration::from_secs(30 * 60),
    announced: std::time::Duration::from_secs(20),
};

/// How many times nix tries a download before it gives up, its `download-attempts` where nothing
/// sets it.
const NIX_ATTEMPTS: u32 = 5;

/// The call a `nix flake metadata` on `reference` is, as an error names it.
pub(crate) fn metadata_subject(reference: &str) -> String {
    format!("`nix flake metadata {reference}`")
}

/// What nix answers for `nix flake metadata <options> -- <reference>`, run against the user-owned
/// store and bounded by [`METADATA_BOUNDS`]. An exit other than 0 is the error
/// [`metadata_failed`] words. The one definition of that call, for this module's [`resolve`] and
/// the nixpkgs channel's revision in `crate::store::channel`.
///
/// The reference follows a `--`. A flake's is the config's, and its flake part is what is left
/// before the `#`: `--impure#x:y` leaves `--impure`, which nix would take as an option with no
/// reference after it, and resolve the flake of the directory it runs in instead.
pub(crate) fn metadata(
    nix: &Path,
    layout: &Layout,
    options: &[&str],
    reference: &str,
) -> io::Result<std::process::Output> {
    metadata_within(&METADATA_BOUNDS, nix, layout, options, reference, &|| {
        crate::diag::note(&metadata_wait_note(reference));
    })
}

/// What a caller is told once a resolution has run for [`MetadataBounds::announced`].
fn metadata_wait_note(reference: &str) -> String {
    format!(
        "still resolving `{reference}`: nix downloads its source and unpacks it, which takes \
         minutes on a slow machine or a slow link"
    )
}

/// [`metadata`] with its bounds and what announces the wait passed in, so a test need not wait for
/// the real ones.
fn metadata_within(
    bounds: &MetadataBounds,
    nix: &Path,
    layout: &Layout,
    options: &[&str],
    reference: &str,
    announce: &(dyn Fn() + Sync),
) -> io::Result<std::process::Output> {
    // Whole seconds are what nix and git both read, and a 0 is no bound to either.
    let seconds = |bound: std::time::Duration| bound.as_secs().max(1).to_string();
    let mut cmd = store::flake_ref_command(nix, layout);
    cmd.env("NO_COLOR", "1")
        .args(["--extra-experimental-features", "nix-command flakes"])
        .args(["--option", "stalled-download-timeout"])
        .arg(seconds(bounds.silence))
        .args(["flake", "metadata"])
        .args(options)
        .arg("--")
        .arg(reference);
    // A `git+http(s)` source is fetched by git, which does not read nix's setting and waits on a
    // silent server without end. git tries once, so it is given what nix's attempts add up to.
    // What the environment already sets is the user's.
    for (name, value) in [
        ("GIT_HTTP_LOW_SPEED_LIMIT", "1".to_string()),
        (
            "GIT_HTTP_LOW_SPEED_TIME",
            seconds(bounds.silence * NIX_ATTEMPTS),
        ),
    ] {
        if std::env::var_os(name).is_none() {
            cmd.env(name, value);
        }
    }
    let (ended, running) = std::sync::mpsc::channel::<()>();
    let out = std::thread::scope(|scope| {
        scope.spawn(move || {
            let waited = running.recv_timeout(bounds.announced);
            if waited == Err(std::sync::mpsc::RecvTimeoutError::Timeout) {
                announce();
            }
        });
        let out =
            super::resolver::output_within(&mut cmd, bounds.whole, &metadata_subject(reference));
        drop(ended);
        out
    })?;
    if !out.status.success() {
        return Err(metadata_failed(reference, &out.stderr));
    }
    Ok(out)
}

/// The error for a `nix flake metadata` that exited non-zero. nix spreads its message over several
/// lines and quotes the reference it was fetching, text a config chose, so the message goes through
/// [`super::resolver::one_line`]: whole, on the one line a terminal shows as written.
pub(super) fn metadata_failed(reference: &str, stderr: &[u8]) -> io::Error {
    let detail = super::resolver::one_line(stderr);
    io::Error::other(format!(
        "{} failed{}",
        metadata_subject(reference),
        if detail.is_empty() {
            String::new()
        } else {
            format!(": {detail}")
        }
    ))
}

/// Resolve a declared `flake:` reference to its current immutable pin via `nix flake metadata`.
/// The flake (the part before `#`) is locked to a revision and an immutable URL; the output
/// attribute is reattached, so the result is the exact reference a launch builds. Uses sbx's
/// nix with the flakes feature, like the nixhub fetcher.
fn resolve(nix: &Path, layout: &Layout, reference: &str) -> io::Result<FlakePin> {
    let (base, attr) = split_attr(reference);
    // `--refresh`, because an upgrade is what calls this: nix keeps a branch's revision for an hour
    // and answers from that without asking. Where the network then fails it, nix still exits 0 on
    // the revision it had, and only its warning says so.
    let out = metadata(nix, layout, &["--json", "--refresh"], base)?;
    if let Some(warnings) = store::cached_answer(&out.stderr) {
        return Err(store::unchecked(&metadata_subject(base), &warnings));
    }
    let value: serde_json::Value = serde_json::from_slice(&out.stdout)
        .map_err(|e| io::Error::other(format!("parsing flake metadata for {base}: {e}")))?;
    let rev = value
        .get("revision")
        .and_then(serde_json::Value::as_str)
        .filter(|r| is_rev(r))
        .ok_or_else(|| io::Error::other(format!("{base} resolved to no usable revision")))?;
    let url = value
        .get("url")
        .and_then(serde_json::Value::as_str)
        .filter(|u| is_locked_ref(u))
        .ok_or_else(|| io::Error::other(format!("{base} resolved to no usable locked url")))?;
    // The last place a reference can be refused before it is pinned and built host-side: the
    // declaration was held to this shape, and so is what nix answered for it.
    if !crate::config::names_a_remote_flake(url) {
        return Err(io::Error::other(format!(
            "{base} resolved to `{url}`, which names no remote source a `flake:` package \
             builds from"
        )));
    }
    let locked_ref = match attr {
        Some(attr) => format!("{url}#{attr}"),
        None => url.to_string(),
    };
    // The reference a launch builds is checked whole, the attribute with it: it is written to the
    // lock as one field of a line, and read back only if it still is one.
    if !is_locked_ref(&locked_ref) {
        return Err(io::Error::other(format!(
            "{base} resolved to a reference that cannot be locked, whitespace or a control \
             character in it"
        )));
    }
    Ok(FlakePin {
        rev: rev.to_string(),
        locked_ref,
    })
}

/// The outcome of rolling one declared `flake:` reference, for the report.
pub(crate) enum FlakeUpgrade {
    /// Re-resolved to the same revision it was already pinned to.
    Unchanged { reference: String, rev: String },
    /// Rolled from one pinned revision to a newer one.
    Rolled {
        reference: String,
        from: String,
        to: String,
    },
    /// Pinned for the first time (no prior lock entry).
    Pinned { reference: String, rev: String },
    /// A lock entry whose reference is no longer declared, removed from the lock.
    Pruned { reference: String },
    /// Re-resolution failed; the prior pin (if any) is kept.
    Failed {
        reference: String,
        error: String,
        kept: Option<String>,
    },
}

/// The two views `sbx upgrade` needs of a project's declared `flake:` references, collected
/// in one pass over the baseline and each app overlay (see [`declared`]).
struct Declared {
    /// Deterministic, deduplicated, **trusted-only** — the set to roll forward (baseline first,
    /// then apps in name order, first occurrence kept).
    trusted: Vec<String>,
    /// Every declared reference **regardless of trust** — the universe the lock is pruned against,
    /// so an entry is removed only when its package is genuinely gone from the config, never merely
    /// because the project is currently untrusted.
    all: std::collections::BTreeSet<String>,
}

/// Collect both views in a single walk of the layers. Each app overlay is materialized once (a
/// `merge_app` clone), then contributes to both the trusted roll set and the trust-agnostic prune
/// universe — so `sbx upgrade` walks the apps once, not twice.
///
/// Which layers are visited, and which of them `sbx upgrade --app <name>` still offers for
/// rolling, is [`super::packages::walk_roll_layers`]'s rule — the same walk the prebuilt backends
/// run. It applies here for the same reason: the `flake:` lock is one per project, so a narrowed
/// roll must leave the baseline alone while the prune universe stays project-wide, and no per-app
/// roll can unpin another app's reference.
fn declared(cfg: &crate::config::Resolved, only: Option<&str>) -> Declared {
    let mut seen = std::collections::BTreeSet::new();
    let mut trusted = Vec::new();
    let mut all = std::collections::BTreeSet::new();
    super::packages::walk_roll_layers(cfg, only, |pkgs, roll| {
        if roll {
            for (_, reference) in super::packages::flake_packages(pkgs) {
                if seen.insert(reference.clone()) {
                    trusted.push(reference);
                }
            }
        }
        for p in pkgs {
            if let crate::config::Backend::Flake(reference) = &p.backend {
                all.insert(reference.clone());
            }
        }
    });
    Declared { trusted, all }
}

/// How many declared `flake:` packages are withheld for being untrusted — across the project
/// baseline and each app's own overlay. A count only: the per-package withholding reason is
/// already warned on the launch path, so `sbx upgrade` just needs to not read as "none declared".
pub(crate) fn withheld(cfg: &crate::config::Resolved, only: Option<&str>) -> usize {
    let untrusted_flake = |pkgs: &[crate::config::Package]| {
        pkgs.iter()
            .filter(|p| {
                matches!(p.backend, crate::config::Backend::Flake(_))
                    && p.state != crate::trust::TrustState::Trusted
            })
            .count()
    };
    super::packages::count_in_roll_layers(cfg, only, untrusted_flake)
}

/// Re-resolve a project's declared `flake:` references against their upstreams and rewrite the
/// per-project lock — pinning new ones, rolling changed ones forward, and pruning entries whose
/// reference is no longer declared (so a removed-then-readded package never reuses a stale pin).
/// References are collected generically by [`declared`]; resolution is best-effort per
/// reference (a failure keeps the prior pin and is reported), and the lock is rewritten once at
/// the end — or, under [`super::RollMode::DryRun`], left as it is.
pub(crate) fn upgrade(
    nix: &Path,
    layout: &Layout,
    project: &Path,
    cfg: &crate::config::Resolved,
    only: Option<&str>,
    mode: super::RollMode,
) -> io::Result<Vec<FlakeUpgrade>> {
    let project_id = super::binds::project_runtime_id(project)?;
    let project_id = project_id.as_str();
    // One walk of the layers yields both the trusted roll set and the trust-agnostic prune universe.
    let Declared {
        trusted: declared,
        all: prune_universe,
    } = declared(cfg, only);
    let snapshot = pins(layout, project_id)?;
    let mut outcomes = Vec::new();

    // Prune entries whose reference is truly no longer declared — measured against ALL declared
    // refs regardless of trust, NOT the trusted-only roll set. A withheld (untrusted/Changed)
    // project's refs are absent from that set, so pruning against it would drop a still-declared
    // package's pin, silently unpinning it — a later re-trust would then float to the latest
    // upstream revision, exactly the movement the pin model forbids. Re-resolution below stays
    // trusted-only (over `declared`); pruning is state-agnostic.
    //
    // Not under a selector: pruning says "no layer declares this any more", which is a statement
    // about the project that a roll narrowed to one app never makes.
    let stale: Vec<(String, FlakePin)> = if only.is_some() {
        Vec::new()
    } else {
        snapshot
            .iter()
            .filter(|(k, _)| !prune_universe.contains(k.as_str()))
            .map(|(k, pin)| (k.clone(), pin.clone()))
            .collect()
    };
    for (reference, _) in &stale {
        outcomes.push(FlakeUpgrade::Pruned {
            reference: reference.clone(),
        });
    }

    let mut resolved = BTreeMap::new();
    for reference in &declared {
        let previous = snapshot.get(reference).map(|p| p.rev.clone());
        match resolve(nix, layout, reference) {
            Ok(pin) => {
                let outcome = match &previous {
                    Some(old) if old == &pin.rev => FlakeUpgrade::Unchanged {
                        reference: reference.clone(),
                        rev: pin.rev.clone(),
                    },
                    Some(old) => FlakeUpgrade::Rolled {
                        reference: reference.clone(),
                        from: old.clone(),
                        to: pin.rev.clone(),
                    },
                    None => FlakeUpgrade::Pinned {
                        reference: reference.clone(),
                        rev: pin.rev.clone(),
                    },
                };
                resolved.insert(reference.clone(), pin);
                outcomes.push(outcome);
            }
            Err(e) => outcomes.push(FlakeUpgrade::Failed {
                reference: reference.clone(),
                error: e.to_string(),
                kept: previous,
            }),
        }
    }

    if !mode.applies() {
        return Ok(outcomes);
    }
    // Under the lock's writer guard, as the prebuilt rolls write theirs, and from what the lock
    // holds now rather than from the snapshot: the resolutions above reach the network and can take
    // minutes, and another `sbx upgrade` of this project (another app's, say) may have written its
    // pins meanwhile. An entry is pruned only if it is still exactly as the snapshot found it, a
    // resolution just made lands over whatever its key holds, every other key is left as found, and
    // a roll that changed nothing leaves the file as it was.
    let _writing = store::hold_lock_for_write(
        layout,
        &lock_path(layout, project_id)?,
        &store::waiting_for_writer("the flake lock"),
    )?;
    let mut disk = pins(layout, project_id)?;
    let before = disk.clone();
    let kept = store::prune_unchanged(&mut disk, stale);
    outcomes
        .retain(|o| !matches!(o, FlakeUpgrade::Pruned { reference } if kept.contains(reference)));
    disk.extend(resolved);
    if disk != before {
        write_pins(layout, project_id, &disk)?;
    }
    Ok(outcomes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::{TmpDir, app_with, resolved};

    const REV: &str = "11707dc2f618dd54ca8739b309ec4fc024de578b";
    /// A project id as `binds::project_id` spells one, for a test that needs no real project.
    const PROJ: &str = "0123456789abcdef";

    /// A `nix flake metadata` that fails is reported with all of nix's message, on one line
    /// nothing in it can drive or reorder, and a message that folds to nothing adds nothing.
    #[test]
    fn a_failed_flake_metadata_is_reported_as_one_line_that_drives_nothing() {
        use crate::testutil::{HOSTILE_STDERR, HOSTILE_STDERR_SHOWN, failing_with, write_script};
        let data = TmpDir::new();
        let nix = data.path().join("nix");
        write_script(&nix, &failing_with(HOSTILE_STDERR));
        let layout = Layout::under(data.path());
        let err = crate::testutil::result_past_etxtbsy("nix", || {
            resolve(&nix, &layout, "path:/nowhere#hello")
        })
        .expect_err("a nix that exits 1 fails the resolution");
        assert_eq!(
            err.to_string(),
            format!("`nix flake metadata path:/nowhere` failed: {HOSTILE_STDERR_SHOWN}")
        );
        assert_eq!(
            metadata_failed("path:/nowhere", b" \n\x1b\n").to_string(),
            "`nix flake metadata path:/nowhere` failed"
        );
    }

    /// The flake handed to `nix flake metadata` follows a `--`, so a flake part that reads as an
    /// option is taken as a reference. Without it, `--impure#x:y` would leave nix `--impure` and no
    /// reference, and nix would resolve the flake of the directory sbx runs in, a local one.
    #[test]
    fn the_flake_resolved_follows_a_double_dash() {
        let data = TmpDir::new();
        let nix = data.path().join("nix");
        crate::testutil::write_script(
            &nix,
            &format!(
                "printf '%s\\n' \"$@\" > \"$(dirname \"$0\")/argv\"\n\
                 printf '{{\"revision\":\"{REV}\",\"url\":\"github:o/r/{REV}\"}}'"
            ),
        );
        let layout = Layout::under(data.path());
        let pin =
            crate::testutil::result_past_etxtbsy("nix", || resolve(&nix, &layout, "--impure#x:y"))
                .expect("the stand-in answers");
        let argv = std::fs::read_to_string(data.path().join("argv")).unwrap();
        let argv: Vec<&str> = argv.lines().collect();
        assert_eq!(
            argv[argv.len().saturating_sub(2)..],
            ["--", "--impure"],
            "the flake is last, behind a `--`: {argv:?}"
        );
        assert_eq!(pin.locked_ref, format!("github:o/r/{REV}#x:y"));
    }

    /// An upgrade asks nix for each flake's current revision, `--refresh` ahead of the `--`, and a
    /// revision nix could give only from its cache pins nothing. A retry that went through is no
    /// failure.
    #[test]
    fn a_flake_revision_nix_answered_from_its_cache_pins_nothing() {
        use crate::testutil::{
            CACHED_ANSWER_SHOWN, CACHED_ANSWER_STDERR, RETRIED_STDERR, answering,
            result_past_etxtbsy, write_script,
        };
        let data = TmpDir::new();
        let nix = data.path().join("nix");
        let layout = Layout::under(data.path());
        let answer = format!("{{\"revision\":\"{REV}\",\"url\":\"github:o/r/{REV}\"}}");
        let resolved = || result_past_etxtbsy("nix", || resolve(&nix, &layout, "github:o/r#x"));
        write_script(&nix, &answering(&answer, CACHED_ANSWER_STDERR));
        let err = match resolved() {
            Ok(pin) => panic!("a cached revision was pinned: {}", pin.locked_ref),
            Err(e) => e.to_string(),
        };
        assert_eq!(
            err,
            format!(
                "`nix flake metadata github:o/r` could not be checked: nix could not reach the \
                 source and answered from its cache ({CACHED_ANSWER_SHOWN})"
            )
        );
        let argv = std::fs::read_to_string(data.path().join("argv")).unwrap();
        assert!(argv.ends_with("--refresh\n--\ngithub:o/r\n"), "{argv}");
        write_script(&nix, &answering(&answer, RETRIED_STDERR));
        let pin = match resolved() {
            Ok(pin) => pin,
            Err(e) => panic!("a retry that went through: {e}"),
        };
        assert_eq!(pin.locked_ref, format!("github:o/r/{REV}#x"));
    }

    /// How [`Served`] sends the body of a file it has.
    #[derive(Clone, Copy)]
    enum Pace {
        AtOnce,
        /// In so many pieces, each this long after the one before it.
        Dripped(usize, std::time::Duration),
        /// Not at all: the request is read, and nothing is said until the client leaves.
        Silent,
    }

    /// The files under `root`, served over HTTP on a local port until the guard is dropped: a git
    /// remote, in the dumb protocol, or an archive, that a test can take away again.
    struct Served {
        port: u16,
        stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
        thread: Option<std::thread::JoinHandle<()>>,
    }

    impl Served {
        fn new(root: std::path::PathBuf, pace: Pace) -> Self {
            use std::io::{BufRead as _, Read as _, Write as _};
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let port = listener.local_addr().unwrap().port();
            let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
            let stopping = stop.clone();
            let thread = std::thread::spawn(move || {
                for stream in listener.incoming() {
                    if stopping.load(std::sync::atomic::Ordering::SeqCst) {
                        break;
                    }
                    let Ok(mut stream) = stream else { continue };
                    let mut reader = std::io::BufReader::new(stream.try_clone().unwrap());
                    let mut request = String::new();
                    let _ = reader.read_line(&mut request);
                    let mut header = String::new();
                    while reader.read_line(&mut header).is_ok_and(|n| n > 2) {
                        header.clear();
                    }
                    if matches!(pace, Pace::Silent) {
                        // A client that never leaves does not hold the test either. Longer than any
                        // wait a test allows, so that it is the client that gives up.
                        let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(120)));
                        let _ = stream.read(&mut [0]);
                        continue;
                    }
                    let path = request.split_whitespace().nth(1).unwrap_or("/");
                    let path = path.split('?').next().unwrap_or("/");
                    let _ = match std::fs::read(root.join(path.trim_start_matches('/'))) {
                        Ok(body) => stream
                            .write_all(
                                format!(
                                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: \
                                     close\r\n\r\n",
                                    body.len()
                                )
                                .as_bytes(),
                            )
                            .and_then(|()| match pace {
                                Pace::Dripped(pieces, every) => body
                                    .chunks(body.len().div_ceil(pieces))
                                    .take_while(|_| {
                                        !stopping.load(std::sync::atomic::Ordering::SeqCst)
                                    })
                                    .try_for_each(|piece| {
                                        std::thread::sleep(every);
                                        stream.write_all(piece)
                                    }),
                                Pace::AtOnce | Pace::Silent => stream.write_all(&body),
                            }),
                        Err(_) => stream.write_all(
                            b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\
                              Connection: close\r\n\r\n",
                        ),
                    };
                }
            });
            Self {
                port,
                stop,
                thread: Some(thread),
            }
        }
    }

    impl Drop for Served {
        fn drop(&mut self) {
            self.stop.store(true, std::sync::atomic::Ordering::SeqCst);
            let _ = std::net::TcpStream::connect(("127.0.0.1", self.port));
            if let Some(thread) = self.thread.take() {
                let _ = thread.join();
            }
        }
    }

    /// The stand-ins above write what the real nix is taken to. This drives the real one against a
    /// git remote it fetched and that is then gone: it exits 0 on the revision its cache kept, the
    /// warnings are ones [`store::cached_answer`] reads, and the revision is not pinned. nix runs
    /// with a cache of the test's own ([`caching_under`](crate::testutil::caching_under)).
    #[test]
    fn the_real_nix_answers_a_git_remote_that_is_gone_from_its_cache_and_nothing_is_pinned() {
        use crate::testutil::{caching_under, result_past_etxtbsy, write_script};
        let Some(real) = store::resolve_nix(None) else {
            skip_incapable!("skipping the cached git fetch: no nix on this host");
            return;
        };
        let tmp = TmpDir::new();
        let nix = tmp.join("nix");
        write_script(&nix, &caching_under(&real, &tmp.join("cache")));
        let git = |args: &[&str]| {
            crate::testutil::git()
                .args(["-c", "user.name=t", "-c", "user.email=t@t.test"])
                .args(args)
                .current_dir(tmp.path())
                .output()
                .is_ok_and(|out| out.status.success())
        };
        if !git(&["init", "-q", "-b", "main", "src"]) {
            skip_incapable!("skipping the cached git fetch: no git on this host");
            return;
        }
        std::fs::write(tmp.join("src/flake.nix"), "{ outputs = _: { }; }\n").unwrap();
        assert!(git(&["-C", "src", "add", "flake.nix"]));
        assert!(git(&["-C", "src", "commit", "-q", "-m", "init"]));
        assert!(git(&["clone", "-q", "--bare", "src", "served/r.git"]));
        assert!(git(&["-C", "served/r.git", "update-server-info"]));

        let layout = Layout::under(&tmp.join("data"));
        let served = Served::new(tmp.join("served"), Pace::AtOnce);
        let reference = format!("git+http://127.0.0.1:{}/r.git", served.port);
        let resolved = || result_past_etxtbsy("nix", || resolve(&nix, &layout, &reference));
        if let Err(e) = resolved() {
            panic!("the remote is resolved: {e}");
        }
        drop(served);
        let err = match resolved() {
            Ok(pin) => panic!("a cached revision was pinned: {}", pin.locked_ref),
            Err(e) => e.to_string(),
        };
        assert!(
            err.starts_with(&format!(
                "`nix flake metadata {reference}` could not be checked: "
            )) && err.contains("; using expired cached ref")
                && err.contains("; continuing with the most recent version"),
            "{err}"
        );
        assert!(
            tmp.join("cache/nix/gitv3").is_dir(),
            "nix cloned the remote outside the test's cache"
        );
    }

    /// [`metadata_within`] on `reference`, by a `nix` a test wrote, with what it announced counted.
    fn bounded(
        nix: &Path,
        tmp: &TmpDir,
        [silence, whole, announced]: [u64; 3],
        reference: &str,
    ) -> (io::Result<std::process::Output>, usize) {
        let bounds = MetadataBounds {
            silence: std::time::Duration::from_secs(silence),
            whole: std::time::Duration::from_secs(whole),
            announced: std::time::Duration::from_secs(announced),
        };
        let layout = Layout::under(&tmp.join("data"));
        let told = std::sync::atomic::AtomicUsize::new(0);
        let out = crate::testutil::result_past_etxtbsy("nix", || {
            metadata_within(&bounds, nix, &layout, &[], reference, &|| {
                told.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            })
        });
        (out, told.into_inner())
    }

    /// The real nix, with a cache of the test's own, and an archive holding a flake at
    /// `served/flake.tar`. `None` on a host with no nix.
    fn nix_and_an_archive(tmp: &TmpDir) -> Option<PathBuf> {
        let real = store::resolve_nix(None)?;
        let nix = tmp.join("nix");
        crate::testutil::write_script(
            &nix,
            &crate::testutil::caching_under(&real, &tmp.join("cache")),
        );
        std::fs::create_dir(tmp.join("served")).unwrap();
        let mut archive =
            tar::Builder::new(std::fs::File::create(tmp.join("served/flake.tar")).unwrap());
        let flake = b"{ outputs = _: { }; }\n";
        let mut header = tar::Header::new_gnu();
        header.set_size(flake.len() as u64);
        header.set_mode(0o644);
        archive
            .append_data(&mut header, "flake/flake.nix", flake.as_slice())
            .unwrap();
        archive.finish().unwrap();
        Some(nix)
    }

    /// A machine that is slow at unpacking a source says nothing for as long as it takes, and is
    /// not a dead far end: a nix that is silent past the bound put on the network's silence is
    /// waited for. The wait is announced, once, when it has lasted, and a quick one is not.
    #[test]
    fn a_nix_at_work_in_silence_is_waited_for_and_the_wait_is_announced() {
        let tmp = TmpDir::new();
        let nix = tmp.join("nix");
        crate::testutil::write_script(&nix, "sleep 3; printf done");
        let (out, told) = bounded(&nix, &tmp, [1, 60, 1], "github:o/r");
        assert_eq!(out.expect("nix is waited for").stdout, b"done");
        assert_eq!(told, 1, "the wait is announced once");

        crate::testutil::write_script(&nix, "printf done");
        let (out, told) = bounded(&nix, &tmp, [1, 60, 30], "github:o/r");
        assert_eq!(out.expect("nix answers").stdout, b"done");
        assert_eq!(told, 0, "a quick answer is not announced");

        // What nixpkgs takes: its archive of 56 MB over a link of 512 kbit/s, and the half minute a
        // processor core needs for it on a machine that has a tenth of one.
        let nixpkgs = std::time::Duration::from_secs(56_000_000 / 64_000 + 30 * 10);
        assert!(METADATA_BOUNDS.whole > nixpkgs, "nixpkgs is cut short");
        assert!(METADATA_BOUNDS.silence * NIX_ATTEMPTS < METADATA_BOUNDS.whole);
    }

    /// nix tells a slow transfer from a dead one by the bound it is given: an archive that keeps
    /// coming is fetched whole though it takes longer than the bound, and a server that accepts and
    /// says nothing is given up without waiting for the bound on the whole. One that drips is never
    /// silent, and only the bound on the whole ends it.
    #[test]
    fn the_real_nix_fetches_a_slow_archive_and_gives_up_a_silent_server() {
        let tmp = TmpDir::new();
        let Some(nix) = nix_and_an_archive(&tmp) else {
            skip_incapable!("skipping the paced fetches: no nix on this host");
            return;
        };
        let every = std::time::Duration::from_secs(1);
        let from = |served: &Served| format!("tarball+http://127.0.0.1:{}/flake.tar", served.port);

        let served = Served::new(tmp.join("served"), Pace::Dripped(6, every));
        let (out, _) = bounded(&nix, &tmp, [3, 60, 60], &from(&served));
        out.expect("an archive that keeps coming is fetched");
        drop(served);

        let served = Served::new(tmp.join("served"), Pace::Silent);
        let (out, _) = bounded(&nix, &tmp, [1, 60, 60], &from(&served));
        let err = out.expect_err("a server that says nothing is given up");
        assert_ne!(err.kind(), io::ErrorKind::TimedOut, "{err}");
        assert!(err.to_string().contains("unable to download"), "{err}");
        drop(served);

        let served = Served::new(tmp.join("served"), Pace::Dripped(100, every));
        let (out, _) = bounded(&nix, &tmp, [3, 6, 60], &from(&served));
        let err = out.expect_err("a server that drips is cut");
        assert_eq!(err.kind(), io::ErrorKind::TimedOut, "{err}");
    }

    /// A `git+http(s)` source is fetched by git, which does not read nix's bound: git is given its
    /// own, so a git server that accepts and says nothing is given up too.
    #[test]
    fn a_silent_git_server_is_given_up() {
        let tmp = TmpDir::new();
        let Some(nix) = nix_and_an_archive(&tmp) else {
            skip_incapable!("skipping the silent git server: no nix on this host");
            return;
        };
        if !crate::testutil::git()
            .arg("--version")
            .output()
            .is_ok_and(|out| out.status.success())
        {
            skip_incapable!("skipping the silent git server: no git on this host");
            return;
        }
        let served = Served::new(tmp.join("served"), Pace::Silent);
        let reference = format!("git+http://127.0.0.1:{}/r.git?ref=main", served.port);
        let (out, _) = bounded(&nix, &tmp, [1, 60, 60], &reference);
        let err = out.expect_err("a git server that says nothing is given up");
        assert_ne!(err.kind(), io::ErrorKind::TimedOut, "{err}");
        assert!(
            err.to_string().contains("Failed to fetch git repository"),
            "{err}"
        );
    }

    /// The pin is resolved in `/`, for the reason a flake package is built there
    /// ([`store::flake_ref_command`]): nix reads a reference it cannot take as a remote one as a
    /// path under the directory it runs in. The stand-in records where it ran.
    #[test]
    fn the_flake_pin_is_resolved_in_the_root_directory() {
        let data = TmpDir::new();
        let nix = data.path().join("nix");
        crate::testutil::write_script(
            &nix,
            &format!(
                "pwd > \"$(dirname \"$0\")/cwd\"\n\
                 printf '{{\"revision\":\"{REV}\",\"url\":\"github:o/r/{REV}\"}}'"
            ),
        );
        let layout = Layout::under(data.path());
        crate::testutil::result_past_etxtbsy("nix", || resolve(&nix, &layout, "github:o/r"))
            .expect("the stand-in answers");
        let cwd = std::fs::read_to_string(data.path().join("cwd")).unwrap();
        assert_eq!(cwd.trim_end(), "/");
    }

    /// A lock line is read back only when its locked reference names a remote flake, the shape
    /// `resolve` held it to before writing it: a line naming a local source, a path with no scheme,
    /// or a `..` segment is dropped, and the declared reference builds in its place. The shape nix
    /// answers, a `%`-encoded `narHash` and a fragment, is kept. Every line is checked before the
    /// test fails.
    #[test]
    fn a_lock_line_naming_no_remote_flake_is_dropped() {
        let data = TmpDir::new();
        let layout = Layout::under(data.path());
        let id = "0123456789abcdef";
        let path = lock_path(&layout, id).unwrap();
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        let kept = format!(
            "github:o/r/{REV}?narHash=sha256-t1cU1hUQKunPRSGjTMoygHZmmYOl7IYCU2WGr528/qM%3D#default"
        );
        let dropped = [
            "path:/srv/x#z",
            "a/b/x:y#z",
            "github:o/r/../../x#z",
            "flake:nixpkgs#z",
        ];
        let mut body = format!("github:o/kept#default\t{REV}\t{kept}\n");
        for (i, locked) in dropped.iter().enumerate() {
            body.push_str(&format!("github:o/d{i}#z\t{REV}\t{locked}\n"));
        }
        std::fs::write(&path, body).unwrap();
        let read = pins(&layout, id).unwrap();
        let mut wrong = Vec::new();
        let got = read
            .get("github:o/kept#default")
            .map(|pin| pin.locked_ref.clone());
        if got.as_deref() != Some(kept.as_str()) {
            wrong.push(format!("the line nix shapes was not kept: {got:?}"));
        }
        for (i, locked) in dropped.iter().enumerate() {
            if read.contains_key(&format!("github:o/d{i}#z")) {
                wrong.push(format!("`{locked}` was read back"));
            }
        }
        assert!(wrong.is_empty(), "{wrong:#?}");
    }

    /// What `resolve` pins is checked whole before it is: a reference whose attribute would break
    /// its lock line is refused, and so is a locked url naming a local source, the last place one
    /// can be stopped before a launch builds it host-side. Every shape is checked before the test
    /// fails.
    #[test]
    fn resolve_pins_nothing_a_lock_line_or_the_local_source_rule_refuses() {
        let data = TmpDir::new();
        let layout = Layout::under(data.path());
        let mut pinned = Vec::new();
        for (reference, url) in [
            ("github:o/r#a\tb", format!("github:o/r/{REV}")),
            ("github:o/r#a b", format!("github:o/r/{REV}")),
            ("github:o/r", format!("git+file:///srv/r?rev={REV}")),
            ("github:o/r", format!("path:/srv/r?rev={REV}")),
            ("github:o/r", format!("PATH:/srv/r?rev={REV}")),
            ("github:o/r", format!("a/b/x:y?rev={REV}")),
            ("github:o/r", format!("github:o/r/../../x/{REV}")),
            ("github:o/r", format!("flake:x?rev={REV}")),
        ] {
            let nix = data.path().join("nix");
            crate::testutil::write_script(
                &nix,
                &format!("printf '{{\"revision\":\"{REV}\",\"url\":\"{url}\"}}'"),
            );
            let resolved =
                crate::testutil::result_past_etxtbsy("nix", || resolve(&nix, &layout, reference));
            if let Ok(pin) = resolved {
                pinned.push(format!("{reference:?} -> {:?}", pin.locked_ref));
            }
        }
        assert!(pinned.is_empty(), "{pinned:#?}");
    }

    #[test]
    fn split_attr_separates_the_output_fragment() {
        assert_eq!(
            split_attr("github:o/r#default"),
            ("github:o/r", Some("default"))
        );
        assert_eq!(split_attr("github:o/r"), ("github:o/r", None));
        // Only the first `#` splits — an attribute path may itself be dotted, never `#`-ed.
        assert_eq!(
            split_attr("github:o/r#packages.x86_64-linux.hello"),
            ("github:o/r", Some("packages.x86_64-linux.hello"))
        );
    }

    #[test]
    fn is_rev_accepts_only_40_lowercase_hex() {
        assert!(is_rev(REV));
        assert!(!is_rev("abc"));
        assert!(!is_rev(&"z".repeat(40)));
        assert!(!is_rev(&format!("{REV}0")));
        // Uppercase hex is refused — nix and `store::valid_revision` spell a rev lowercase, so an
        // off-case value is a corrupt lock line.
        assert!(!is_rev(&REV.to_uppercase()));
    }

    fn flake_pkg(name: &str, reference: &str, trusted: bool) -> crate::config::Package {
        crate::config::Package {
            name: name.into(),
            backend: crate::config::Backend::Flake(reference.into()),
            state: if trusted {
                crate::trust::TrustState::Trusted
            } else {
                crate::trust::TrustState::Untrusted
            },
            libs: Vec::new(),
            main: String::new(),
        }
    }

    #[test]
    fn declared_trusted_covers_baseline_and_apps_dedups_and_drops_untrusted() {
        let cfg = resolved(
            vec![
                flake_pkg("a", "github:o/a#default", true),
                flake_pkg("evil", "github:o/evil#x", false), // untrusted: dropped
            ],
            vec![
                // an app with its own flake ref, plus one that repeats the baseline ref
                (
                    "alpha",
                    app_with(vec![
                        flake_pkg("b", "github:o/b#default", true),
                        flake_pkg("a2", "github:o/a#default", true), // duplicate ref: deduped
                    ]),
                ),
                ("beta", app_with(vec![])), // no flake package: contributes nothing
            ],
        );
        let refs = declared(&cfg, None).trusted;
        // Baseline first, then the app's new ref; the duplicate and the untrusted one are gone.
        assert_eq!(refs, vec!["github:o/a#default", "github:o/b#default"]);
    }

    #[test]
    fn the_prune_universe_keeps_untrusted_refs_so_upgrade_never_prunes_a_withheld_pin() {
        // The prune universe must NOT drop a still-declared ref just because the project is
        // untrusted — otherwise `sbx upgrade` on a Changed project unpins it and a later
        // re-trust floats to latest. Unlike the trusted roll set, `declared().all` keeps the ref.
        let cfg = resolved(
            vec![
                flake_pkg("a", "github:o/a#default", true),
                flake_pkg("evil", "github:o/evil#x", false), // untrusted: still in the universe
            ],
            vec![],
        );
        let universe = declared(&cfg, None).all;
        assert!(universe.contains("github:o/a#default"));
        assert!(
            universe.contains("github:o/evil#x"),
            "a withheld-but-declared ref must survive pruning"
        );
    }

    #[test]
    fn pins_round_trip_through_the_lock_and_a_corrupt_line_self_heals() {
        let data = TmpDir::new();
        let layout = Layout::under(data.path());
        let mut entries = BTreeMap::new();
        entries.insert(
            "github:o/r#default".to_string(),
            FlakePin {
                rev: REV.to_string(),
                locked_ref: format!("github:o/r/{REV}?narHash=sha256-x#default"),
            },
        );
        write_pins(&layout, PROJ, &entries).unwrap();

        // A round trip preserves the pin.
        let read = pins(&layout, PROJ).unwrap();
        assert_eq!(
            read.get("github:o/r#default"),
            entries.get("github:o/r#default")
        );

        // A corrupt line (a non-rev second field) is dropped, the valid one kept.
        let path = lock_path(&layout, PROJ).unwrap();
        let mut text = std::fs::read_to_string(&path).unwrap();
        text.push_str("github:o/bad\tnot-a-rev\tref\n");
        std::fs::write(&path, text).unwrap();
        let read = pins(&layout, PROJ).unwrap();
        assert_eq!(read.len(), 1, "only the valid pin survives");
        assert!(read.contains_key("github:o/r#default"));
    }

    /// A dry run reports the entry a roll would prune and leaves it in the lock; the roll then
    /// removes it. Offline: nothing is declared, so nothing is resolved.
    #[test]
    fn a_dry_run_reports_the_prune_and_leaves_the_lock_whole() {
        let data = TmpDir::new();
        let layout = Layout::under(data.path());
        let project = TmpDir::new();
        let id = super::super::binds::project_runtime_id(project.path()).expect("project id");
        let reference = "github:o/gone#default".to_string();
        let mut entries = BTreeMap::new();
        entries.insert(
            reference.clone(),
            FlakePin {
                rev: REV.to_string(),
                locked_ref: format!("github:o/gone/{REV}#default"),
            },
        );
        write_pins(&layout, &id, &entries).unwrap();
        let seeded = std::fs::read(lock_path(&layout, &id).unwrap()).unwrap();
        let cfg = resolved(vec![], vec![]);
        let nix = Path::new("/nonexistent/nix");

        let dry = upgrade(
            nix,
            &layout,
            project.path(),
            &cfg,
            None,
            crate::sandbox::RollMode::DryRun,
        )
        .unwrap();
        assert!(
            matches!(dry.as_slice(), [FlakeUpgrade::Pruned { reference: r }] if *r == reference)
        );
        assert_eq!(
            std::fs::read(lock_path(&layout, &id).unwrap()).unwrap(),
            seeded,
            "a dry run writes nothing"
        );

        upgrade(
            nix,
            &layout,
            project.path(),
            &cfg,
            None,
            crate::sandbox::RollMode::Apply,
        )
        .unwrap();
        assert!(
            pins(&layout, &id).unwrap().is_empty(),
            "the roll prunes what the dry run named"
        );
    }

    /// A reference that cannot be resolved keeps the pin it has, which the outcome names, and holds
    /// back none of the others: a launch goes on building the revision an upgrade last chose.
    #[test]
    fn a_reference_that_fails_keeps_its_pin_and_the_others_roll() {
        let data = TmpDir::new();
        let layout = Layout::under(data.path());
        let project = TmpDir::new();
        let id = super::super::binds::project_runtime_id(project.path()).expect("project id");
        const ROLLED: &str = "22707dc2f618dd54ca8739b309ec4fc024de578b";
        let pin = |name: &str, rev: &str| FlakePin {
            rev: rev.to_string(),
            locked_ref: format!("github:o/{name}/{rev}#x"),
        };
        let (down, up) = ("github:o/down#x", "github:o/up#x");
        let before = [(down, pin("down", REV)), (up, pin("up", REV))];
        let before = before.map(|(reference, pin)| (reference.to_string(), pin));
        write_pins(&layout, &id, &BTreeMap::from(before)).unwrap();
        let cfg = resolved(
            vec![
                flake_pkg("down", down, true),
                flake_pkg("new", "github:o/down#y", true),
                flake_pkg("up", up, true),
            ],
            vec![],
        );
        let nix = data.path().join("nix");
        crate::testutil::write_script(
            &nix,
            &format!(
                "for flake; do :; done\n\
                 if [ \"$flake\" != github:o/up ]; then echo unreachable >&2; exit 1; fi\n\
                 printf '{{\"revision\":\"{ROLLED}\",\"url\":\"github:o/up/{ROLLED}\"}}'"
            ),
        );
        let roll = |mode| {
            crate::testutil::result_past_etxtbsy("nix", || {
                upgrade(&nix, &layout, project.path(), &cfg, None, mode)
            })
            .expect("the roll reports what failed and goes on")
        };
        for mode in [
            crate::sandbox::RollMode::DryRun,
            crate::sandbox::RollMode::Apply,
        ] {
            let outcomes = roll(mode);
            let [
                FlakeUpgrade::Failed {
                    reference: failed,
                    error,
                    kept: Some(kept),
                },
                FlakeUpgrade::Failed { kept: None, .. },
                FlakeUpgrade::Rolled {
                    reference: rolled,
                    from,
                    to,
                },
            ] = outcomes.as_slice()
            else {
                panic!("one failed, a new one failed, one rolled");
            };
            assert!(error.contains("unreachable"), "{error}");
            assert_eq!([&**failed, &**kept], [down, REV]);
            assert_eq!([&**rolled, &**from, &**to], [up, REV, ROLLED]);
        }
        let after = [(down, pin("down", REV)), (up, pin("up", ROLLED))];
        let after = after.map(|(reference, pin)| (reference.to_string(), pin));
        assert_eq!(pins(&layout, &id).ok(), Some(BTreeMap::from(after)));
    }

    /// A lock line whose declared reference is not one field is dropped on the read, as
    /// `write_pins` refuses it on the write: kept, a roll narrowed to one app, which prunes
    /// nothing, would carry the line it read back to the write and fail on it whenever it has
    /// something to write.
    #[test]
    fn a_line_the_writer_refuses_is_dropped_on_the_read() {
        let data = TmpDir::new();
        let layout = Layout::under(data.path());
        let project = TmpDir::new();
        let id = super::super::binds::project_runtime_id(project.path()).expect("project id");
        let app = "github:o/app#default";
        let mut entries = BTreeMap::new();
        entries.insert(
            app.to_string(),
            FlakePin {
                rev: REV.to_string(),
                locked_ref: format!("github:o/app/{REV}#default"),
            },
        );
        write_pins(&layout, &id, &entries).unwrap();
        let lock = lock_path(&layout, &id).unwrap();
        let mut bytes = std::fs::read(&lock).unwrap();
        bytes.extend_from_slice(format!("a b\t{REV}\tgithub:o/x\n").as_bytes());
        std::fs::write(&lock, bytes).unwrap();
        let cfg = resolved(
            vec![],
            vec![("alpha", app_with(vec![flake_pkg("a", app, true)]))],
        );
        // The app resolves to a newer revision, so the roll has something to write.
        const ROLLED: &str = "22707dc2f618dd54ca8739b309ec4fc024de578b";
        let nix = data.path().join("nix");
        crate::testutil::write_script(
            &nix,
            &format!("printf '{{\"revision\":\"{ROLLED}\",\"url\":\"github:o/app/{ROLLED}\"}}'"),
        );

        assert_eq!(pins(&layout, &id).ok(), Some(entries));
        let rolled = crate::testutil::result_past_etxtbsy("nix", || {
            upgrade(
                &nix,
                &layout,
                project.path(),
                &cfg,
                Some("alpha"),
                crate::sandbox::RollMode::Apply,
            )
        });
        assert!(rolled.is_ok(), "{:?}", rolled.err());
    }

    /// A roll writes the lock from what it holds once the resolutions are done, under its writer
    /// guard, not from the snapshot taken before they went to the network. The stand-in nix is
    /// another sbx here, writing to the lock while this roll resolves its own app: a pin it adds is
    /// kept, and an entry the roll found stale and would prune is kept too once it has re-pinned it.
    #[test]
    fn a_pin_written_while_the_roll_resolves_is_kept() {
        use std::os::unix::ffi::OsStrExt as _;
        let data = TmpDir::new();
        let layout = Layout::under(data.path());
        let project = TmpDir::new();
        let id = super::super::binds::project_runtime_id(project.path()).expect("project id");
        let (app, other) = ("github:o/app#default", "github:o/other#default");
        let cfg = resolved(
            vec![],
            vec![("alpha", app_with(vec![flake_pkg("a", app, true)]))],
        );
        let gone = "github:o/gone#default";
        let mut entries = BTreeMap::new();
        entries.insert(
            gone.to_string(),
            FlakePin {
                rev: REV.to_string(),
                locked_ref: format!("github:o/gone/{REV}#default"),
            },
        );
        write_pins(&layout, &id, &entries).unwrap();
        let lock = lock_path(&layout, &id).unwrap();
        let repinned = "22707dc2f618dd54ca8739b309ec4fc024de578b";
        // The stand-in reads the lock's path and the line to append from files beside it, so the
        // script names no path a root with a space in it could split.
        std::fs::write(data.path().join("lockpath"), lock.as_os_str().as_bytes()).unwrap();
        std::fs::write(
            data.path().join("meanwhile"),
            format!(
                "{other}\t{REV}\tgithub:o/other/{REV}#default\n\
                 {gone}\t{repinned}\tgithub:o/gone/{repinned}#default\n"
            ),
        )
        .unwrap();
        let nix = data.path().join("nix");
        crate::testutil::write_script(
            &nix,
            &format!(
                "here=$(dirname \"$0\")\n\
                 cat \"$here/meanwhile\" >> \"$(cat \"$here/lockpath\")\"\n\
                 printf '{{\"revision\":\"{REV}\",\"url\":\"github:o/app/{REV}\"}}'"
            ),
        );

        let outcomes = crate::testutil::result_past_etxtbsy("nix", || {
            upgrade(
                &nix,
                &layout,
                project.path(),
                &cfg,
                None,
                crate::sandbox::RollMode::Apply,
            )
        })
        .expect("the roll resolves its app");
        assert!(
            !outcomes
                .iter()
                .any(|o| matches!(o, FlakeUpgrade::Pruned { reference } if reference == gone)),
            "the roll does not report as pruned the entry it kept"
        );
        let after = pins(&layout, &id).unwrap();
        assert!(
            after.contains_key(app),
            "the roll pinned its app: {after:?}"
        );
        assert!(
            after.contains_key(other),
            "the pin written meanwhile is kept: {after:?}"
        );
        assert_eq!(
            after.get(gone).map(|pin| pin.rev.as_str()),
            Some(repinned),
            "a stale entry re-pinned meanwhile is not pruned"
        );
    }

    /// The roll's write waits for the lock's writer guard: while another sbx holds it, the lock is
    /// neither read again nor written, and the roll lands once the guard is let go. The guard is
    /// released before the join, so a roll that did not wait fails the test rather than hangs it.
    #[test]
    fn a_roll_waits_for_the_lock_writer_guard() {
        let data = TmpDir::new();
        let layout = Layout::under(data.path());
        let project = TmpDir::new();
        let id = super::super::binds::project_runtime_id(project.path()).expect("project id");
        let app = "github:o/app#default";
        let cfg = resolved(vec![flake_pkg("a", app, true)], vec![]);
        let nix = data.path().join("nix");
        crate::testutil::write_script(
            &nix,
            &format!("printf '{{\"revision\":\"{REV}\",\"url\":\"github:o/app/{REV}\"}}'"),
        );
        let lock = lock_path(&layout, &id).unwrap();
        let guard = store::hold_lock_for_write(&layout, &lock, &|_| {}).expect("the guard");

        let roll = {
            let (layout, project, nix) =
                (layout.clone(), project.path().to_path_buf(), nix.clone());
            std::thread::spawn(move || {
                crate::testutil::result_past_etxtbsy("nix", || {
                    upgrade(
                        &nix,
                        &layout,
                        &project,
                        &cfg,
                        None,
                        crate::sandbox::RollMode::Apply,
                    )
                })
            })
        };
        std::thread::sleep(std::time::Duration::from_secs(1));
        let waited = !roll.is_finished();
        let untouched = !lock.exists();
        drop(guard);
        let rolled = roll.join().unwrap();

        assert!(waited, "the roll did not wait for the guard");
        assert!(untouched, "the lock was written while the guard was held");
        rolled.expect("the roll lands once the guard is let go");
        assert!(pins(&layout, &id).unwrap().contains_key(app));
    }

    /// A roll that changes nothing leaves the lock as it was, the same file: written anyway, it
    /// would be replaced by a new one each time.
    #[test]
    fn a_roll_that_changes_nothing_leaves_the_lock_as_it_was() {
        use std::os::unix::fs::MetadataExt as _;
        let data = TmpDir::new();
        let layout = Layout::under(data.path());
        let project = TmpDir::new();
        let id = super::super::binds::project_runtime_id(project.path()).expect("project id");
        let app = "github:o/app#default";
        let mut entries = BTreeMap::new();
        entries.insert(
            app.to_string(),
            FlakePin {
                rev: REV.to_string(),
                locked_ref: format!("github:o/app/{REV}#default"),
            },
        );
        write_pins(&layout, &id, &entries).unwrap();
        let cfg = resolved(vec![flake_pkg("a", app, true)], vec![]);
        let nix = data.path().join("nix");
        crate::testutil::write_script(
            &nix,
            &format!("printf '{{\"revision\":\"{REV}\",\"url\":\"github:o/app/{REV}\"}}'"),
        );
        let lock = lock_path(&layout, &id).unwrap();
        let before = std::fs::metadata(&lock).unwrap().ino();

        let rolled = crate::testutil::result_past_etxtbsy("nix", || {
            upgrade(
                &nix,
                &layout,
                project.path(),
                &cfg,
                None,
                crate::sandbox::RollMode::Apply,
            )
        })
        .expect("the roll resolves its package");
        assert!(
            matches!(rolled.as_slice(), [FlakeUpgrade::Unchanged { .. }]),
            "the package resolved to the revision it was pinned to"
        );
        assert_eq!(
            std::fs::metadata(&lock).unwrap().ino(),
            before,
            "the lock is the same file"
        );
    }

    /// An entry that would not read back as the line it is written as is refused before anything is
    /// written, and the lock keeps what it held. Each shape is checked before the test fails.
    #[test]
    fn an_entry_that_would_not_read_back_is_not_written() {
        let data = TmpDir::new();
        let layout = Layout::under(data.path());
        let pin = FlakePin {
            rev: REV.to_string(),
            locked_ref: format!("github:o/r/{REV}#default"),
        };
        let mut seeded = BTreeMap::new();
        seeded.insert("github:o/r#default".to_string(), pin.clone());
        write_pins(&layout, PROJ, &seeded).unwrap();
        let lock = lock_path(&layout, PROJ).unwrap();
        let before = std::fs::read(&lock).unwrap();

        let mut written = Vec::new();
        for declared in ["github:o/r#a\tb", "github:o/r#a\nb"] {
            let mut entries = seeded.clone();
            entries.insert(declared.to_string(), pin.clone());
            let wrote = write_pins(&layout, PROJ, &entries);
            if wrote.is_ok() || std::fs::read(&lock).unwrap() != before {
                written.push(format!("{declared:?}: {wrote:?}"));
                write_pins(&layout, PROJ, &seeded).unwrap();
            }
        }
        assert!(written.is_empty(), "{written:#?}");
    }

    /// A lock line that is not UTF-8 is dropped like any corrupt line, and the other lines keep
    /// their pins: read whole as text, one such byte would cost every pin in the file.
    #[test]
    fn a_lock_line_that_is_not_utf8_costs_only_itself() {
        let data = TmpDir::new();
        let layout = Layout::under(data.path());
        let mut entries = BTreeMap::new();
        entries.insert(
            "github:o/r#default".to_string(),
            FlakePin {
                rev: REV.to_string(),
                locked_ref: format!("github:o/r/{REV}#default"),
            },
        );
        write_pins(&layout, PROJ, &entries).unwrap();
        let path = lock_path(&layout, PROJ).unwrap();
        let mut bytes = std::fs::read(&path).unwrap();
        // A line whose declared reference carries a byte that is not UTF-8, then a bare one.
        bytes.extend_from_slice(b"github:o/\xff\t");
        bytes.extend_from_slice(REV.as_bytes());
        bytes.extend_from_slice(b"\tgithub:o/x\ngithub:o/\xff\n");
        std::fs::write(&path, bytes).unwrap();

        let read = pins(&layout, PROJ);
        assert_eq!(read.ok(), Some(entries), "the valid line keeps its pin");
    }

    /// A lock that cannot be read fails the roll and is left as it was. Read as "nothing pinned",
    /// the roll would rewrite it from what it resolved alone: narrowed to one app, it would drop
    /// the baseline's pin, which the next launch would then build at its latest revision.
    #[test]
    fn an_unreadable_lock_fails_the_roll_and_keeps_every_pin() {
        use std::os::unix::fs::PermissionsExt as _;
        let data = TmpDir::new();
        let layout = Layout::under(data.path());
        let project = TmpDir::new();
        let id = super::super::binds::project_runtime_id(project.path()).expect("project id");
        let (base, app) = ("github:o/base#default", "github:o/app#default");
        let entries: BTreeMap<String, FlakePin> = [base, app]
            .into_iter()
            .map(|reference| {
                let pin = FlakePin {
                    rev: REV.to_string(),
                    locked_ref: format!("{reference}-{REV}"),
                };
                (reference.to_string(), pin)
            })
            .collect();
        write_pins(&layout, &id, &entries).unwrap();
        let cfg = resolved(
            vec![flake_pkg("b", base, true)],
            vec![("alpha", app_with(vec![flake_pkg("a", app, true)]))],
        );
        let nix = data.path().join("nix");
        crate::testutil::write_script(
            &nix,
            &format!("printf '{{\"revision\":\"{REV}\",\"url\":\"github:o/app/{REV}\"}}'"),
        );
        let lock = lock_path(&layout, &id).unwrap();
        let seeded = std::fs::read(&lock).unwrap();

        std::fs::set_permissions(&lock, std::fs::Permissions::from_mode(0o000)).unwrap();
        // The failure provoked is a lock this process may not read, which a process allowed past
        // the mode never meets: the probe asks this process rather than its uid. The mode is
        // restored before anything is asserted.
        let meets_it =
            std::fs::read(&lock).is_err_and(|e| e.kind() == io::ErrorKind::PermissionDenied);
        let rolled = meets_it.then(|| {
            crate::testutil::result_past_etxtbsy("nix", || {
                upgrade(
                    &nix,
                    &layout,
                    project.path(),
                    &cfg,
                    Some("alpha"),
                    crate::sandbox::RollMode::Apply,
                )
            })
        });
        std::fs::set_permissions(&lock, std::fs::Permissions::from_mode(0o600)).unwrap();
        let Some(rolled) = rolled else {
            skip_incapable!(
                "skipping the unreadable-lock roll: this process reads a file without a read bit"
            );
            return;
        };
        assert!(rolled.is_err(), "the roll read an unreadable lock as empty");
        assert_eq!(
            std::fs::read(&lock).unwrap(),
            seeded,
            "the lock is left as it was"
        );
    }

    /// A launch whose flake lock cannot be read fails naming the lock, rather than building the
    /// declared reference at its latest revision as though nothing were pinned.
    #[test]
    fn a_launch_over_an_unreadable_lock_fails_rather_than_floats() {
        use std::os::unix::fs::PermissionsExt as _;
        let data = TmpDir::new();
        let layout = Layout::under(data.path());
        let project = TmpDir::new();
        let id = super::super::binds::project_runtime_id(project.path()).expect("project id");
        let reference = "github:o/r#default";
        let mut entries = BTreeMap::new();
        entries.insert(
            reference.to_string(),
            FlakePin {
                rev: REV.to_string(),
                locked_ref: format!("github:o/r/{REV}#default"),
            },
        );
        write_pins(&layout, &id, &entries).unwrap();
        let lock = lock_path(&layout, &id).unwrap();

        std::fs::set_permissions(&lock, std::fs::Permissions::from_mode(0o000)).unwrap();
        // The probe asks this process rather than its uid, and the mode is restored before
        // anything is asserted.
        let meets_it =
            std::fs::read(&lock).is_err_and(|e| e.kind() == io::ErrorKind::PermissionDenied);
        let provisioned = meets_it.then(|| {
            super::super::packages::provision(
                Path::new("/nonexistent/nix"),
                &layout,
                project.path(),
                None,
                &format!("github:NixOS/nixpkgs/{REV}"),
                &[flake_pkg("tool", reference, true)],
            )
        });
        std::fs::set_permissions(&lock, std::fs::Permissions::from_mode(0o600)).unwrap();
        let Some(provisioned) = provisioned else {
            skip_incapable!(
                "skipping the unreadable-lock launch: this process reads a file without a read bit"
            );
            return;
        };
        let err = provisioned.err().map(|e| e.to_string());
        assert!(
            err.as_deref().is_some_and(|e| e.contains("flake lock")),
            "{err:?}"
        );
    }

    /// A launch builds each `flake:` package at the reference its lock pins, and at the declared
    /// one when the lock holds nothing for it. The stand-in records its arguments and fails the
    /// build, whose error names the declared reference either way, so what it was asked for is read
    /// from its arguments.
    #[test]
    fn a_launch_builds_a_flake_package_at_the_reference_its_lock_pins() {
        let data = TmpDir::new();
        let layout = Layout::under(data.path());
        let project = TmpDir::new();
        let id = super::super::binds::project_runtime_id(project.path()).expect("project id");
        let (pinned, floating) = ("github:o/r#default", "github:o/other#default");
        let locked = format!("github:o/r/{REV}#default");
        let pin = FlakePin {
            rev: REV.to_string(),
            locked_ref: locked.clone(),
        };
        write_pins(&layout, &id, &BTreeMap::from([(pinned.to_string(), pin)])).unwrap();
        let nix = data.path().join("nix");
        crate::testutil::write_script(
            &nix,
            "printf '%s\\n' \"$@\" > \"$(dirname \"$0\")/argv\"\nexit 1",
        );
        for (declared, built) in [(pinned, locked.as_str()), (floating, floating)] {
            let launched = crate::testutil::result_past_etxtbsy("nix", || {
                super::super::packages::provision(
                    &nix,
                    &layout,
                    project.path(),
                    None,
                    &format!("github:NixOS/nixpkgs/{REV}"),
                    &[flake_pkg("tool", declared, true)],
                )
            });
            assert!(launched.is_err(), "the stand-in fails the build");
            let argv = std::fs::read_to_string(data.path().join("argv")).unwrap();
            std::fs::remove_file(data.path().join("argv")).unwrap();
            let argv: Vec<&str> = argv.lines().collect();
            assert_eq!(
                argv[argv.len().saturating_sub(2)..],
                ["--", built],
                "`{declared}` was built from {argv:?}"
            );
        }
    }

    /// The flake lock a failed read names is written out. It lies under sbx's data directory,
    /// which the environment places, so a line break in that directory's name would start a line
    /// that reads as sbx's own.
    #[test]
    fn the_flake_lock_a_failed_read_names_is_written_out() {
        const FORGED: &str = "sbx: note: forged";
        let tmp = TmpDir::new();
        let layout = Layout::under(&tmp.join(&format!("o\n{FORGED}")));
        // A directory where the lock belongs: there, so not `NotFound`, and unreadable as a file
        // whatever this process's rights.
        std::fs::create_dir_all(lock_path(&layout, PROJ).unwrap())
            .expect("the obstruction is placed");
        let message = pins(&layout, PROJ)
            .expect_err("a directory is not a lock")
            .to_string();
        let forged = message.lines().any(|line| line.starts_with(FORGED));
        assert!(
            !forged && message.contains("cannot read the flake lock"),
            "{message:?}"
        );
    }

    /// A launch with no `flake:` package to build reads no flake lock: one that cannot be read,
    /// kept from a package the project no longer declares, is nothing it would look a pin up in.
    #[test]
    fn a_launch_without_a_flake_package_reads_no_lock() {
        let data = TmpDir::new();
        let layout = Layout::under(data.path());
        let project = TmpDir::new();
        let id = super::super::binds::project_runtime_id(project.path()).expect("project id");
        // A directory, which no process reads as a file whatever its rights.
        std::fs::create_dir_all(lock_path(&layout, &id).unwrap()).unwrap();
        let provision = |package| {
            super::super::packages::provision(
                Path::new("/nonexistent/nix"),
                &layout,
                project.path(),
                None,
                &format!("github:NixOS/nixpkgs/{REV}"),
                &[package],
            )
        };
        let mise = crate::config::Package {
            backend: crate::config::Backend::Mise("npm:tool".into()),
            ..flake_pkg("tool", "github:o/r#default", true)
        };
        let bins = provision(mise)
            .expect("a launch that has no pin to look up")
            .bins;
        assert!(bins.is_empty(), "{bins:?}");
        for withheld in [false, true] {
            let flake = flake_pkg("tool", "github:o/r#default", !withheld);
            let err = provision(flake).err().map(|e| e.to_string());
            assert_eq!(
                err.as_deref().map(|e| e.contains("flake lock")),
                (!withheld).then_some(true),
                "withheld {withheld}: {err:?}"
            );
        }
    }

    /// The lock is addressed only by an id `binds::project_id` spells, so a `..` or a `/` in what a
    /// caller hands over never names a directory beside the project's: the read and the write both
    /// refuse it, and every shape is checked before the test fails.
    #[test]
    fn the_lock_is_addressed_only_by_a_project_id() {
        let data = TmpDir::new();
        let layout = Layout::under(data.path());
        let mut followed = Vec::new();
        for id in ["../x", "0123456789abcde/", "0123456789ABCDEF", ""] {
            if pins(&layout, id).is_ok() {
                followed.push(format!("pins read under `{id}`"));
            }
            if write_pins(&layout, id, &BTreeMap::new()).is_ok() {
                followed.push(format!("write_pins wrote under `{id}`"));
            }
        }
        assert!(followed.is_empty(), "{followed:#?}");
    }

    #[test]
    fn a_pin_is_keyed_by_the_real_project_runtime_id() {
        // `sbx upgrade` (the writer) and `sbx config`/launch (the readers, via `pinned_revs`)
        // both key the per-project lock by `binds::project_runtime_id(cwd)` — the same function on
        // the same project path — so a pin written for a project is read back for it, and never for
        // a different one. Exercise that shared keying through the real id derivation (no nix, no
        // network): the silent-miss the display would otherwise hide is a divergence here.
        let data = TmpDir::new();
        let layout = Layout::under(data.path());
        let proj = TmpDir::new();
        let other = TmpDir::new();
        let id = super::super::binds::project_runtime_id(proj.path()).expect("project id");
        let other_id =
            super::super::binds::project_runtime_id(other.path()).expect("other project id");
        assert_ne!(id, other_id, "distinct projects must key to distinct ids");

        let reference = "github:o/r#default".to_string();
        let mut entries = BTreeMap::new();
        entries.insert(
            reference.clone(),
            FlakePin {
                rev: REV.to_string(),
                locked_ref: format!("github:o/r/{REV}?narHash=sha256-x#default"),
            },
        );
        write_pins(&layout, &id, &entries).unwrap();

        // The owning project reads its pin back, the `rev` flattened exactly as `pinned_revs` does.
        let read = pins(&layout, &id).unwrap();
        assert_eq!(read.get(&reference).map(|p| p.rev.as_str()), Some(REV));

        // A different project sees nothing — the lock is project-scoped by the runtime id.
        assert!(pins(&layout, &other_id).unwrap().is_empty());
    }
}

//! The remote signed plugin store — its offline trust core.
//!
//! A plugin store is a git repository of resolver plugins that sbx fetches on the
//! user's behalf. Because the user does not inspect what is fetched, authenticity
//! cannot come from the transport (git moves bytes and checks their integrity, not
//! their origin); it comes from an Ed25519 signature over a `catalogue.toml` that
//! pins every plugin by a content hash. The trust chain is: the store's public key
//! verifies the catalogue signature, the catalogue's per-plugin `sha256` pins each
//! plugin's directory, and the plugin's own `plugin.toml` is re-validated at install
//! exactly as a locally installed one. Every link fails closed.
//!
//! This module is the link that needs no network and no transport: parse and verify
//! the catalogue, and recompute a plugin directory's content digest. The git fetch,
//! the per-store cache, and the embedded default public key live with their
//! consumers (`crate::stores` and the `plugins` command surface).

use aws_lc_rs::signature::{ED25519, UnparsedPublicKey};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::os::unix::fs::PermissionsExt;
use std::path::{Component, Path};

use crate::diag::visible_path;

/// One plugin as listed in a store's signed catalogue.
///
/// The fields are the store's *pre-fetch claims*: `scheme`/`version`/`description`
/// let the user browse without fetching, while `sha256` is the load-bearing pin —
/// the [`dir_digest`] a plugin's directory must reproduce once fetched. Authoritative
/// validation is still the plugin's own `plugin.toml` at install time, so a catalogue
/// claim that disagrees with the manifest is reconciled there (fail-closed), not
/// trusted blindly here.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CatalogueEntry {
    /// What kind of plugin this is. A store lists both kinds, because the decision a user makes
    /// about a broker is not made here: installing one grants nothing until a global
    /// `[broker.<name>] socket` binds it to a host resource.
    pub kind: crate::plugins::PluginKind,
    /// The `scheme://` this plugin claims, for a resolver. `None` for a broker, which claims no
    /// ref namespace and is reached by its name.
    pub scheme: Option<String>,
    pub version: String,
    pub description: String,
    pub path: String,
    pub sha256: String,
}

/// A store's catalogue: a monotonic revision and its plugins keyed by name, in sorted
/// order.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Catalogue {
    /// A monotonically increasing revision the store author stamps on each publish. It
    /// anchors freshness: a fetch refuses a catalogue whose `rev` is below the one last
    /// accepted, so a validly-signed but *stale* listing cannot replay a withdrawn or
    /// downgraded plugin. Absent in the TOML means `0` (an unversioned store, the floor).
    pub rev: u64,
    pub plugins: BTreeMap<String, CatalogueEntry>,
}

#[derive(Debug, Deserialize)]
struct RawCatalogue {
    #[serde(default)]
    rev: u64,
    #[serde(default)]
    plugin: BTreeMap<String, RawEntry>,
}

#[derive(Debug, Deserialize)]
struct RawEntry {
    /// Absent means `resolver`: the kind every catalogue listed before there was a second one,
    /// and the one a store author need not spell to publish what they always published.
    #[serde(rename = "type")]
    plugin_type: Option<String>,
    scheme: Option<String>,
    version: String,
    #[serde(default)]
    description: String,
    path: String,
    sha256: String,
}

impl Catalogue {
    /// Parse and validate a `catalogue.toml`. Pure: it checks structure only — the
    /// name and scheme charsets (the same rules the installer enforces, so a listed
    /// plugin can actually be installed under its name), a repo-relative `path` with
    /// no `..`, and a 64-hex `sha256`. It does **not** verify the signature; that is
    /// [`verify_catalogue`], and the two are composed by [`verified_catalogue`] so
    /// verification always runs on the exact bytes parsed.
    ///
    /// Every field is first refused for a character that alters the line it is printed on,
    /// uniformly and before the shape checks, because a shape refusal quotes the value it refuses:
    /// see [`validate_entry_text`].
    pub(crate) fn parse(bytes: &[u8]) -> Result<Catalogue, String> {
        let text = std::str::from_utf8(bytes).map_err(|_| "catalogue.toml is not valid UTF-8")?;
        // The parser's message draws the line at fault, which is the store's own text: a raw
        // escape byte in a string is exactly what it refuses, and it would be drawn as it is.
        let raw: RawCatalogue = toml::from_str(text).map_err(|e| {
            format!(
                "invalid catalogue.toml: {}",
                crate::diag::visible_lines(&e.to_string())
            )
        })?;
        let mut plugins = BTreeMap::new();
        for (name, entry) in raw.plugin {
            // Every field of an entry reaches a terminal verbatim: the free-text pair through
            // `sbx plugins store list/info`, `path` through an install error naming where the
            // plugin was listed, `type` through the refusal naming the types that exist, and all
            // of them through the shape refusals below, which quote the value they refuse. A TOML
            // basic string carries a control byte through a `\uXXXX` escape, so a TOFU-pinned
            // store can put a terminal escape in any of them.
            //
            // The serializer refuses the same characters in every field uniformly; this is the
            // consuming half, and it has to be uniform too: guarding only the fields that are
            // *displayed on success* left the ones that are only displayed on *failure*, where a
            // refusal quoting the value is itself the injection. It runs first for the same reason.
            validate_entry_text(
                &name,
                entry.plugin_type.as_deref().unwrap_or(""),
                entry.scheme.as_deref(),
                &entry.version,
                &entry.description,
                &entry.path,
                &entry.sha256,
            )?;
            let here = |e: String| format!("catalogue entry `{name}`: {e}");
            crate::plugins::validate_install_name(&name).map_err(here)?;
            let kind = match entry.plugin_type.as_deref() {
                Some(raw) => crate::plugins::PluginKind::parse(raw).map_err(here)?,
                None => crate::plugins::PluginKind::Resolver,
            };
            // The same rule the manifest is held to, so a listing cannot advertise something no
            // install could reconcile: a resolver is reached through a scheme, every other kind
            // by its name.
            let scheme = match (kind.claims_a_scheme(), entry.scheme) {
                (true, Some(scheme)) => {
                    crate::plugins::validate_scheme(&scheme).map_err(here)?;
                    Some(scheme)
                }
                (true, None) => return Err(here("missing `scheme`".to_string())),
                (false, None) => None,
                (false, Some(_)) => {
                    return Err(here(format!(
                        "a `{}` plugin declares no `scheme`",
                        kind.token()
                    )));
                }
            };
            validate_repo_path(&entry.path).map_err(here)?;
            validate_sha256(&entry.sha256).map_err(here)?;
            plugins.insert(
                name,
                CatalogueEntry {
                    kind,
                    scheme,
                    version: entry.version,
                    description: entry.description,
                    path: entry.path,
                    sha256: entry.sha256,
                },
            );
        }
        Ok(Catalogue {
            rev: raw.rev,
            plugins,
        })
    }
}

/// Verify a detached Ed25519 signature over the catalogue bytes with a store's
/// public key. Fail-closed: a wrong key, tampered bytes, or a malformed signature all
/// return the same opaque error (no verification oracle).
pub(crate) fn verify_catalogue(
    catalogue_bytes: &[u8],
    signature: &[u8],
    public_key: &[u8; 32],
) -> Result<(), String> {
    UnparsedPublicKey::new(&ED25519, public_key)
        .verify(catalogue_bytes, signature)
        .map_err(|_| "store catalogue signature verification failed".to_string())
}

/// Why [`verified_catalogue`] gave no catalogue. The two call for different things: another key, or
/// another catalogue or sbx.
#[derive(Debug)]
pub(crate) enum Unverified {
    /// The signature does not verify under the key, so nothing was read of the bytes.
    Signature(String),
    /// It verifies, and the bytes are no catalogue this sbx reads.
    Content(String),
}

impl std::fmt::Display for Unverified {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Unverified::Signature(why) => f.write_str(why),
            Unverified::Content(why) => write!(
                f,
                "the signature is right, and this sbx cannot read the catalogue it signs: {why}"
            ),
        }
    }
}

/// Verify a catalogue's signature and parse the **same** bytes — the single
/// chokepoint that binds the verdict to the consumed artifact, so a re-serialized or
/// swapped buffer can never be parsed as if it were the signed one. Verify first;
/// parse only on success.
pub(crate) fn verified_catalogue(
    catalogue_bytes: &[u8],
    signature: &[u8],
    public_key: &[u8; 32],
) -> Result<Catalogue, Unverified> {
    verify_catalogue(catalogue_bytes, signature, public_key).map_err(Unverified::Signature)?;
    Catalogue::parse(catalogue_bytes).map_err(Unverified::Content)
}

/// The deterministic content digest of a plugin directory, as pinned by a catalogue
/// entry's `sha256`. It covers exactly what git records — the set of regular files,
/// their repo-relative paths (`/`-separated), the executable bit, and their bytes — so
/// a clone of the store reproduces it; it ignores mtime, owner, and the non-exec mode
/// bits, which git does not track. The executable bit is the owner's, the one git records:
/// a file executable by its group or others alone is committed, and cloned, as not
/// executable. The framing per file, in path-sorted order, is
/// `relpath ‖ 0x00 ‖ ('1'|'0') ‖ 0x00 ‖ sha256(bytes) ‖ '\n'`, hashed with SHA-256. A
/// symlink or any non-regular file is refused (fail-closed: a store must not smuggle a
/// link or device into a trusted tree).
pub(crate) fn dir_digest(root: &Path) -> Result<[u8; 32], String> {
    // The children of every directory are lstat'd as they are walked, refusing any symlink or
    // non-regular file — but the root handed in is not walked, only read, so check it here too.
    // A symlinked root would otherwise be followed by `read_dir`, letting a fetched store redirect
    // a plugin's whole directory outside the verified checkout; refuse it fail-closed at the source,
    // so `verify_entry` and every other caller inherit the guarantee.
    let root_meta = std::fs::symlink_metadata(root).map_err(|e| failed_at("stat", root, &e))?;
    if root_meta.file_type().is_symlink() {
        return Err(format!("plugin root is a symlink: {}", visible_path(root)));
    }
    if !root_meta.is_dir() {
        return Err(format!(
            "plugin root is not a directory: {}",
            visible_path(root)
        ));
    }

    let mut entries: Vec<(String, bool, [u8; 32])> = Vec::new();
    collect_files(root, &mut entries)?;
    entries.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
    let mut h = Sha256::new();
    for (rel, exec, file_hash) in &entries {
        h.update(rel.as_bytes());
        h.update([0u8]);
        h.update([if *exec { b'1' } else { b'0' }]);
        h.update([0u8]);
        h.update(file_hash);
        h.update(*b"\n");
    }
    Ok(h.finalize().into())
}

/// [`dir_digest`] in the form every record stores it in: lowercase hex.
///
/// Both sides of every content comparison go through here — the `sha256` a publisher writes into a
/// catalogue and an installer's origin record on the writing side, [`verify_entry`] and
/// [`crate::plugins::integrity`] on the reading side. Hashing and encoding as one step is what
/// keeps a comparison from being between two strings produced by two encoders that merely happen
/// to agree.
pub(crate) fn dir_digest_hex(root: &Path) -> Result<String, String> {
    Ok(to_hex(&dir_digest(root)?))
}

/// Every regular file under `root`, with its repo-relative path, executable bit and SHA-256, in no
/// particular order: [`dir_digest`] sorts them.
///
/// The directories still to read are kept on the heap rather than on the call stack. A fetched
/// store chooses its tree's depth, and a checkout can write one a few thousand levels deep: a
/// descent that spent a stack frame per level overflowed a thread's stack there, which aborts sbx
/// where it should have hashed the tree or refused it.
fn collect_files(root: &Path, out: &mut Vec<(String, bool, [u8; 32])>) -> Result<(), String> {
    let mut pending = vec![root.to_path_buf()];
    while let Some(dir) = pending.pop() {
        collect_dir(root, &dir, out, &mut pending)?;
    }
    Ok(())
}

/// The regular files of `dir` into `out`, and its subdirectories onto `pending`.
fn collect_dir(
    root: &Path,
    dir: &Path,
    out: &mut Vec<(String, bool, [u8; 32])>,
    pending: &mut Vec<std::path::PathBuf>,
) -> Result<(), String> {
    let rd = std::fs::read_dir(dir).map_err(|e| failed_at("reading", dir, &e))?;
    for entry in rd {
        let entry = entry.map_err(|e| failed_at("reading", dir, &e))?;
        let path = entry.path();
        let meta = std::fs::symlink_metadata(&path).map_err(|e| failed_at("stat", &path, &e))?;
        let ft = meta.file_type();
        if ft.is_symlink() {
            return Err(format!(
                "plugin tree contains a symlink: {}",
                visible_path(&path)
            ));
        } else if ft.is_dir() {
            pending.push(path);
        } else if ft.is_file() {
            let rel = path
                .strip_prefix(root)
                .map_err(|_| format!("path {} is not under the plugin root", path.display()))?;
            let rel = repo_rel(rel)?;
            let file_hash = std::fs::File::open(&path)
                .and_then(stream_digest)
                .map_err(|e| failed_at("read", &path, &e))?;
            let exec = (meta.permissions().mode() & 0o100) != 0;
            out.push((rel, exec, file_hash));
        } else {
            return Err(format!(
                "plugin tree contains a non-regular file: {}",
                visible_path(&path)
            ));
        }
    }
    Ok(())
}

/// What a step of the walk says when it fails on `path`: the step, the path written out, and
/// why. Every name below the root was chosen by whoever wrote the tree, and the root is a path the
/// user named or one under the data directory.
fn failed_at(step: &str, path: &Path, e: &std::io::Error) -> String {
    format!("{step} {}: {e}", visible_path(path))
}

/// How much of a plugin's file [`stream_digest`] holds at once.
const DIGEST_CHUNK: usize = 64 * 1024;

/// The SHA-256 of what `reader` holds, read [`DIGEST_CHUNK`] bytes at a time. A plugin's file is a
/// fetched store's, whose size the store chooses: read whole, it would be held in memory at once,
/// before the digest that judges it is even known.
fn stream_digest(mut reader: impl std::io::Read) -> std::io::Result<[u8; 32]> {
    let mut h = Sha256::new();
    let mut buf = vec![0u8; DIGEST_CHUNK];
    loop {
        match reader.read(&mut buf) {
            Ok(0) => return Ok(h.finalize().into()),
            Ok(n) => h.update(&buf[..n]),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
}

/// A path relative to the plugin root, as a `/`-joined string of plain components —
/// the stable key the digest sorts and frames by. A non-`Normal` component or a
/// non-UTF-8 name is refused (it could not be reproduced portably across a clone).
fn repo_rel(rel: &Path) -> Result<String, String> {
    let mut parts = Vec::new();
    for comp in rel.components() {
        match comp {
            Component::Normal(s) => {
                let s = s.to_str().ok_or_else(|| {
                    format!("plugin tree has a non-UTF-8 path: {}", visible_path(rel))
                })?;
                parts.push(s);
            }
            _ => {
                return Err(format!(
                    "plugin tree has an unexpected path: {}",
                    rel.display()
                ));
            }
        }
    }
    Ok(parts.join("/"))
}

/// Whether a fetched plugin directory reproduces the digest the catalogue pinned —
/// the content half of the trust chain, checked after the signature gate. Fail-closed
/// and named, so a mismatch points at the offending plugin.
pub(crate) fn verify_entry(entry: &CatalogueEntry, root: &Path) -> Result<(), String> {
    let got = dir_digest_hex(root)?;
    if got == entry.sha256 {
        Ok(())
    } else {
        Err(format!(
            "plugin content does not match the catalogue (expected {}, got {got})",
            entry.sha256
        ))
    }
}

/// A `path` field from the catalogue: a non-empty, repo-relative location with no
/// `..`, `.`, or absolute parts — so a fetched plugin can never be read from outside
/// the cloned store.
fn validate_repo_path(path: &str) -> Result<(), String> {
    if path.is_empty() {
        return Err("`path` is empty".to_string());
    }
    let p = Path::new(path);
    if p.is_absolute() {
        return Err(format!(
            "`path` `{path}` must be relative to the repository"
        ));
    }
    if !p.components().all(|c| matches!(c, Component::Normal(_))) {
        return Err(format!(
            "`path` `{path}` must be a plain path inside the repository \
             (no `..`, `.`, or absolute parts)"
        ));
    }
    Ok(())
}

/// A `sha256` field from the catalogue: exactly 64 lowercase hex characters, the
/// shape [`to_hex`] produces, so the comparison in [`verify_entry`] is well-defined.
fn validate_sha256(hash: &str) -> Result<(), String> {
    let ok = hash.len() == 64
        && hash
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
    if ok {
        Ok(())
    } else {
        Err(format!(
            "`sha256` `{hash}` must be 64 lowercase hex characters"
        ))
    }
}

/// Lowercase hex of a byte string — the encoding a catalogue's `sha256`, a store's
/// public key, and a detached signature all travel in (text-safe across a git clone,
/// unlike raw bytes). The inverse of [`decode_hex`].
pub(crate) fn to_hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    out
}

/// Serialize a catalogue back to the exact `[plugin.<name>]` TOML shape [`Catalogue::parse`]
/// accepts — the producing side of the format, used when signing a store. Deterministic: the
/// `rev` first, then each plugin in the map's sorted order, fields in a fixed order, so the same
/// catalogue always yields the same bytes (the bytes a signature is taken over). Every name and
/// value is emitted as a quoted TOML string, which round-trips any valid install name (including
/// one with a `.`, which a bare key would mis-parse as nested tables) and any manifest text. A
/// control character (including a newline) in a free field — `version` or `description` from a
/// plugin's manifest — is refused fail-closed rather than escaped, so a manifest cannot smuggle a
/// second key/value into the signed catalogue. The constrained fields (`scheme`/`path`/`sha256`)
/// carry no such characters, but pass through the same guard uniformly.
///
/// Each entry is first held to [`validate_entry_text`], the check the parser applies, so a publish
/// is refused naming the entry and the field rather than signing a listing no consumer would read.
pub(crate) fn serialize_catalogue(cat: &Catalogue) -> Result<String, String> {
    let mut out = format!("rev = {}\n", cat.rev);
    for (name, entry) in &cat.plugins {
        validate_entry_text(
            name,
            entry.kind.token(),
            entry.scheme.as_deref(),
            &entry.version,
            &entry.description,
            &entry.path,
            &entry.sha256,
        )?;
        out.push('\n');
        out.push_str(&format!("[plugin.{}]\n", super::toml_quoted(name)?));
        // The type is always written, even for a resolver: a signed listing should say what it
        // lists rather than leave a reader to infer it from which fields are present. The scheme
        // is written only where there is one, which is what keeps the bytes deterministic.
        out.push_str(&format!(
            "type = {}\n",
            super::toml_quoted(entry.kind.token())?
        ));
        if let Some(scheme) = &entry.scheme {
            out.push_str(&format!("scheme = {}\n", super::toml_quoted(scheme)?));
        }
        out.push_str(&format!(
            "version = {}\n",
            super::toml_quoted(&entry.version)?
        ));
        out.push_str(&format!(
            "description = {}\n",
            super::toml_quoted(&entry.description)?
        ));
        out.push_str(&format!("path = {}\n", super::toml_quoted(&entry.path)?));
        out.push_str(&format!(
            "sha256 = {}\n",
            super::toml_quoted(&entry.sha256)?
        ));
    }
    Ok(out)
}

/// The text of one entry, field by field, as both directions hold it: [`Catalogue::parse`] on a
/// store's bytes and [`serialize_catalogue`] on what a publish is about to sign. One list for
/// both, so a field added to it is checked in both directions or in neither, and one gate,
/// [`validate_free_text`]. The name is checked first, because every other refusal quotes it.
fn validate_entry_text(
    name: &str,
    plugin_type: &str,
    scheme: Option<&str>,
    version: &str,
    description: &str,
    path: &str,
    sha256: &str,
) -> Result<(), String> {
    validate_free_text("the entry name", name)?;
    for (field, value) in [
        ("type", plugin_type),
        ("scheme", scheme.unwrap_or("")),
        ("version", version),
        ("description", description),
        ("path", path),
        ("sha256", sha256),
    ] {
        validate_free_text(field, value).map_err(|e| format!("catalogue entry `{name}`: {e}"))?;
    }
    Ok(())
}

/// Refuse a control character, a character that reorders a line or a line separator in a catalogue
/// field, which is displayed verbatim: on success for `version` and `description`, in a refusal for every
/// field. The serializer refuses them too, so this is symmetric: no store published by this
/// version carries one, and a malicious TOFU-pinned store cannot smuggle a terminal escape or
/// rearrange the line it is shown on. Text in a right-to-left script is not refused.
fn validate_free_text(field: &str, s: &str) -> Result<(), String> {
    crate::diag::kept_to_its_line(s).map_err(|why| format!("`{field}` {why}"))
}

/// Decode a lowercase-hex string back to bytes, trimming surrounding ASCII whitespace
/// first (a `.sig` or key file committed to git may carry a trailing newline). Strict
/// on the hex itself: an odd length or a non-`[0-9a-f]` character is refused, so a
/// malformed signature or key fails closed rather than decoding to silent garbage.
pub(crate) fn decode_hex(s: &str) -> Result<Vec<u8>, String> {
    let s = s.trim();
    if !s.len().is_multiple_of(2) {
        return Err("hex input has an odd number of digits".to_string());
    }
    let val = |b: u8| -> Result<u8, String> {
        match b {
            b'0'..=b'9' => Ok(b - b'0'),
            b'a'..=b'f' => Ok(b - b'a' + 10),
            // Written out unless printable ASCII: the input is a store's file, and a line break
            // or the first byte of a UTF-8 sequence, cited as itself, would break the line or
            // misname the byte.
            _ => Err(format!(
                "hex input has a non-hex character `{}`",
                crate::diag::visible_byte(b)
            )),
        }
    };
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.as_chunks::<2>().0 {
        out.push(val(pair[0])? << 4 | val(pair[1])?);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use aws_lc_rs::rand::SystemRandom;
    use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair};
    use std::os::unix::ffi::OsStrExt;

    fn gen_key() -> (Ed25519KeyPair, [u8; 32]) {
        let rng = SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let kp = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
        let pk: [u8; 32] = kp.public_key().as_ref().try_into().unwrap();
        (kp, pk)
    }

    fn sign(kp: &Ed25519KeyPair, msg: &[u8]) -> Vec<u8> {
        kp.sign(msg).as_ref().to_vec()
    }

    fn write(path: &Path, bytes: &[u8], exec: bool) {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        std::fs::write(path, bytes).unwrap();
        let mode = if exec { 0o755 } else { 0o644 };
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    fn sample_catalogue() -> String {
        let h = "a".repeat(64);
        format!(
            "[plugin.pass]\n\
             scheme = \"pass\"\n\
             version = \"0.1.0\"\n\
             description = \"the password-store resolver\"\n\
             path = \"plugins/pass\"\n\
             sha256 = \"{h}\"\n\
             \n\
             [plugin.vault]\n\
             scheme = \"vault\"\n\
             version = \"0.2.0\"\n\
             description = \"the HashiCorp Vault resolver\"\n\
             path = \"plugins/vault\"\n\
             sha256 = \"{h}\"\n"
        )
    }

    // --- the digest: independent golden, sort, and the discriminants it must catch ---

    #[test]
    fn dir_digest_matches_an_independently_constructed_preimage() {
        let root = crate::testutil::TmpDir::new();
        // Three files whose repo-relative paths sort non-trivially: byte order puts
        // `a/z` (`a`,0x2f,…) before `ab` (`a`,0x62,…), then `plugin.toml`. So the test
        // also exercises the sort, not just the per-file framing.
        write(&root.path().join("ab"), b"one", false);
        write(&root.path().join("a/z"), b"two", true);
        write(&root.path().join("plugin.toml"), b"three", false);

        // Rebuild the expected digest by hand from the documented framing — NOT by
        // capturing `dir_digest`'s own output, so a wrong sort or framing fails here.
        let mut pre = Vec::new();
        for (rel, exec, content) in [
            ("a/z", true, &b"two"[..]),
            ("ab", false, &b"one"[..]),
            ("plugin.toml", false, &b"three"[..]),
        ] {
            pre.extend_from_slice(rel.as_bytes());
            pre.push(0);
            pre.push(if exec { b'1' } else { b'0' });
            pre.push(0);
            pre.extend_from_slice(&Sha256::digest(content));
            pre.push(b'\n');
        }
        let expected: [u8; 32] = Sha256::digest(&pre).into();

        assert_eq!(dir_digest(root.path()).unwrap(), expected);
    }

    #[test]
    fn changing_a_file_changes_the_digest() {
        let a = crate::testutil::TmpDir::new();
        let b = crate::testutil::TmpDir::new();
        write(&a.path().join("resolve"), b"original", true);
        write(&b.path().join("resolve"), b"tampered", true);
        assert_ne!(dir_digest(a.path()).unwrap(), dir_digest(b.path()).unwrap());
    }

    #[test]
    fn flipping_the_exec_bit_changes_the_digest() {
        let a = crate::testutil::TmpDir::new();
        let b = crate::testutil::TmpDir::new();
        write(&a.path().join("resolve"), b"same", true);
        write(&b.path().join("resolve"), b"same", false);
        assert_ne!(dir_digest(a.path()).unwrap(), dir_digest(b.path()).unwrap());
    }

    /// The executable bit is the owner's, as git records it: a publisher's file executable by its
    /// group or others alone is committed, and cloned, as not executable, so it hashes as a file
    /// that is not, and a catalogue signed from that tree verifies against its clone.
    #[test]
    fn the_executable_bit_is_the_owners_as_git_records_it() {
        let digest_with_mode = |mode: u32| {
            let dir = crate::testutil::TmpDir::new();
            let file = dir.path().join("resolve");
            std::fs::write(&file, b"same").unwrap();
            std::fs::set_permissions(&file, std::fs::Permissions::from_mode(mode)).unwrap();
            dir_digest(dir.path()).unwrap()
        };
        for (mode, as_git_records) in [
            (0o654, 0o644),
            (0o645, 0o644),
            (0o744, 0o755),
            (0o700, 0o755),
        ] {
            assert_eq!(
                digest_with_mode(mode),
                digest_with_mode(as_git_records),
                "{mode:o} hashes as git records it, {as_git_records:o}"
            );
        }
    }

    /// A plugin tree holding a file larger than what is left of this process's address space,
    /// hashed under that limit, run alone by
    /// [`a_plugin_file_larger_than_memory_allows_is_hashed_a_chunk_at_a_time`]; anywhere else it
    /// does nothing. The file is sparse, so it costs no disk.
    #[test]
    #[ignore = "run alone by the test that reads how it ended"]
    fn a_large_plugin_file_under_a_tight_address_space() {
        crate::testutil::when_run_alone(|dir| {
            const LARGE: u64 = 96 << 20;
            const HEADROOM: u64 = 48 << 20;
            let root = Path::new(dir).join("plugin");
            std::fs::create_dir(&root)?;
            std::fs::File::create(root.join("large"))?.set_len(LARGE)?;
            let status = std::fs::read_to_string("/proc/self/status")?;
            let size_kib: u64 = status
                .lines()
                .find_map(|line| line.strip_prefix("VmSize:"))
                .and_then(|rest| rest.trim().trim_end_matches("kB").trim().parse().ok())
                .ok_or_else(|| std::io::Error::other("no VmSize in /proc/self/status"))?;
            let mut limit = libc::rlimit {
                rlim_cur: 0,
                rlim_max: 0,
            };
            // SAFETY: `limit` is a live struct for the kernel to fill.
            if unsafe { libc::getrlimit(libc::RLIMIT_AS, &mut limit) } != 0 {
                return Err(std::io::Error::last_os_error());
            }
            limit.rlim_cur = (size_kib * 1024 + HEADROOM).min(limit.rlim_max);
            // SAFETY: as above, read by the kernel; the hard limit is left as it was.
            if unsafe { libc::setrlimit(libc::RLIMIT_AS, &limit) } != 0 {
                return Err(std::io::Error::last_os_error());
            }
            dir_digest(&root).map(|_| ()).map_err(|e| {
                eprintln!("sbx-alone: {e}");
                std::io::Error::other(e)
            })
        });
    }

    /// A plugin's file is hashed a chunk at a time, so one larger than the memory left to the
    /// process is hashed rather than read whole into it. In a process of its own, since the limit
    /// it sets would hold every other test.
    #[test]
    fn a_plugin_file_larger_than_memory_allows_is_hashed_a_chunk_at_a_time() {
        let ran = crate::testutil::run_alone(concat!(
            module_path!(),
            "::a_large_plugin_file_under_a_tight_address_space"
        ));
        assert!(
            ran.ended_well(),
            "{}: {}{}",
            ran.status,
            ran.stdout,
            ran.stderr
        );
    }

    /// What is hashed a chunk at a time is the whole file: the digest of one larger than a chunk
    /// is the digest of its bytes.
    #[test]
    fn a_file_larger_than_a_chunk_hashes_as_its_bytes() {
        let bytes: Vec<u8> = (0..3 * DIGEST_CHUNK + 17)
            .map(|i| (i % 251) as u8)
            .collect();
        let expected: [u8; 32] = Sha256::digest(&bytes).into();
        assert_eq!(stream_digest(&bytes[..]).unwrap(), expected);
    }

    #[test]
    fn a_symlink_in_the_tree_is_refused() {
        let root = crate::testutil::TmpDir::new();
        write(&root.path().join("plugin.toml"), b"x", false);
        std::os::unix::fs::symlink("/etc/passwd", root.path().join("link")).unwrap();
        assert!(dir_digest(root.path()).is_err());
    }

    /// A plugin tree as deep as a walk by full path reads, hashed on a thread with a small stack,
    /// run alone by [`a_tree_as_deep_as_a_checkout_writes_is_hashed_without_overflowing`];
    /// anywhere else it does nothing. The tree is taken down from its deepest directory up, by
    /// this process, so no recursive removal meets it.
    #[test]
    #[ignore = "run alone by the test that reads how it ended"]
    fn a_deep_plugin_tree() {
        crate::testutil::when_run_alone(|dir| {
            let root = Path::new(dir).join("plugin");
            // Single-letter levels up to a full path a little short of PATH_MAX, which is as deep
            // as a walk by full path reads. A checkout, which writes by relative path, goes deeper
            // still: a shallow clone writes a tree two thousand levels deep.
            let depth = 4000usize.saturating_sub(root.as_os_str().len()) / 2;
            let mut deepest = root.clone();
            for _ in 0..depth {
                deepest.push("a");
            }
            std::fs::create_dir_all(&deepest)?;
            std::fs::write(deepest.join("f"), b"x")?;
            let hashed = {
                let root = root.clone();
                std::thread::Builder::new()
                    .stack_size(1 << 20)
                    .spawn(move || dir_digest(&root))?
                    .join()
                    .map_err(|_| std::io::Error::other("the digest panicked"))?
            };
            std::fs::remove_file(deepest.join("f"))?;
            while deepest != root {
                std::fs::remove_dir(&deepest)?;
                deepest.pop();
            }
            hashed.map(|_| ()).map_err(std::io::Error::other)
        });
    }

    /// A tree as deep as a walk by full path reads is hashed, where a descent spending a stack
    /// frame per level would overflow the thread and abort the process. In a process of its own,
    /// since an overflow ends the whole of it.
    #[test]
    fn a_tree_as_deep_as_a_checkout_writes_is_hashed_without_overflowing() {
        let ran = crate::testutil::run_alone(concat!(module_path!(), "::a_deep_plugin_tree"));
        assert!(
            ran.ended_well(),
            "{}: {}{}",
            ran.status,
            ran.stdout,
            ran.stderr
        );
    }

    #[test]
    fn a_symlink_root_is_refused() {
        // A real plugin directory, plus a symlink pointing *at* it. Digesting through the symlink
        // must be refused (the children-only symlink check would otherwise follow the root).
        let real = crate::testutil::TmpDir::new();
        write(&real.path().join("plugin.toml"), b"x", false);
        let link = real.path().join("link-root");
        std::os::unix::fs::symlink(real.path(), &link).unwrap();
        let err = dir_digest(&link).unwrap_err();
        assert!(err.contains("symlink"), "{err}");
    }

    #[test]
    fn a_non_regular_file_in_the_tree_is_refused() {
        let root = crate::testutil::TmpDir::new();
        write(&root.path().join("plugin.toml"), b"x", false);
        let fifo = root.path().join("fifo");
        let c = std::ffi::CString::new(fifo.as_os_str().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
        assert!(dir_digest(root.path()).is_err());
    }

    #[test]
    fn verify_entry_passes_then_fails_when_the_content_drifts() {
        let root = crate::testutil::TmpDir::new();
        write(&root.path().join("plugin.toml"), b"hello", false);
        let entry = CatalogueEntry {
            kind: crate::plugins::PluginKind::Resolver,
            scheme: Some("pass".into()),
            version: "0.1.0".into(),
            description: String::new(),
            path: "plugins/pass".into(),
            sha256: to_hex(&dir_digest(root.path()).unwrap()),
        };
        verify_entry(&entry, root.path()).unwrap();

        write(&root.path().join("plugin.toml"), b"changed", false);
        assert!(verify_entry(&entry, root.path()).is_err());
    }

    // --- the signature ---

    #[test]
    fn a_valid_signature_verifies_and_a_tampered_one_does_not() {
        let (kp, pk) = gen_key();
        let msg = sample_catalogue();
        let sig = sign(&kp, msg.as_bytes());

        verify_catalogue(msg.as_bytes(), &sig, &pk).unwrap();
        // tampered bytes
        let mut bad = msg.clone().into_bytes();
        bad[0] ^= 0x01;
        assert!(verify_catalogue(&bad, &sig, &pk).is_err());
        // tampered signature
        let mut bad_sig = sig.clone();
        bad_sig[0] ^= 0x01;
        assert!(verify_catalogue(msg.as_bytes(), &bad_sig, &pk).is_err());
    }

    #[test]
    fn a_signature_from_another_key_is_refused() {
        let (kp1, _) = gen_key();
        let (_, pk2) = gen_key();
        let msg = sample_catalogue();
        let sig = sign(&kp1, msg.as_bytes());
        assert!(verify_catalogue(msg.as_bytes(), &sig, &pk2).is_err());
    }

    #[test]
    fn verified_catalogue_verifies_before_it_parses() {
        let (kp, pk) = gen_key();
        let (other, _) = gen_key();

        // a signature by the right key over a good catalogue → verify, then parse
        let good = sample_catalogue();
        let cat = verified_catalogue(good.as_bytes(), &sign(&kp, good.as_bytes()), &pk).unwrap();
        assert_eq!(cat.plugins.len(), 2);

        // Unparseable bytes prove the *ordering*, not just the outcome: with the
        // wrong key the error is the signature (parse never ran), with the right key
        // the error is the parse (verify passed, then parse ran) — so a bad signature
        // short-circuits before the parser ever sees the bytes.
        let junk = b"not valid toml @@@";
        let by_wrong = verified_catalogue(junk, &sign(&other, junk), &pk).unwrap_err();
        assert!(matches!(by_wrong, Unverified::Signature(_)), "{by_wrong}");
        let by_right = verified_catalogue(junk, &sign(&kp, junk), &pk).unwrap_err();
        let Unverified::Content(why) = &by_right else {
            panic!("{by_right}");
        };
        assert!(why.contains("invalid catalogue.toml"), "{why}");
    }

    // --- catalogue parsing and validation ---

    #[test]
    fn a_well_formed_catalogue_parses_every_field() {
        let cat = Catalogue::parse(sample_catalogue().as_bytes()).unwrap();
        // `rev` is absent in the sample → the unversioned floor.
        assert_eq!(cat.rev, 0);
        assert_eq!(cat.plugins.len(), 2);
        let vault = &cat.plugins["vault"];
        assert_eq!(vault.scheme.as_deref(), Some("vault"));
        assert_eq!(vault.version, "0.2.0");
        assert_eq!(vault.description, "the HashiCorp Vault resolver");
        assert_eq!(vault.path, "plugins/vault");
        assert_eq!(vault.sha256, "a".repeat(64));
    }

    #[test]
    fn a_catalogue_revision_parses() {
        let with_rev = format!("rev = 7\n{}", sample_catalogue());
        let cat = Catalogue::parse(with_rev.as_bytes()).unwrap();
        assert_eq!(cat.rev, 7);
        assert_eq!(cat.plugins.len(), 2);
    }

    #[test]
    fn an_empty_catalogue_is_valid_and_empty() {
        let cat = Catalogue::parse(b"").unwrap();
        assert_eq!(cat.rev, 0);
        assert!(cat.plugins.is_empty());
    }

    #[test]
    fn hex_round_trips_and_rejects_malformed_input() {
        assert_eq!(to_hex(&[0x00, 0x0f, 0xa5, 0xff]), "000fa5ff");
        assert_eq!(
            decode_hex("000fa5ff").unwrap(),
            vec![0x00, 0x0f, 0xa5, 0xff]
        );
        // a trailing newline (as a committed `.sig`/key file carries) is tolerated
        assert_eq!(decode_hex("00ff\n").unwrap(), vec![0x00, 0xff]);
        // odd length, a non-hex digit, and uppercase are all refused
        assert!(decode_hex("abc").is_err());
        assert!(decode_hex("zz").is_err());
        assert!(decode_hex("00FF").is_err());
    }

    /// Every path a digest refusal names is written out: the tree is the one a publish was pointed
    /// at, or a store's checkout, and a line break in a path, or in a name the tree holds, would
    /// start a line of its own that reads as sbx's.
    #[test]
    fn every_path_a_digest_refusal_names_is_written_out() {
        use std::os::unix::ffi::OsStrExt as _;
        let forged = "sbx: note: forged";
        let tmp = crate::testutil::TmpDir::new();
        let odd = tmp.path().join(format!("odd\n{forged}"));
        let tree = |name: &str| {
            let root = odd.join(name);
            write(&root.join("plugin.toml"), b"x", false);
            root
        };
        let file = odd.join("file");
        write(&file, b"", false);
        let link = odd.join("link");
        std::os::unix::fs::symlink(&file, &link).unwrap();
        let linked = tree("linked");
        std::os::unix::fs::symlink(&file, linked.join("out")).unwrap();
        let fifo = tree("fifo");
        crate::testutil::make_fifo(&fifo.join("pipe"));
        let named = tree("named");
        let mut name = b"x\xff\n".to_vec();
        name.extend_from_slice(forged.as_bytes());
        write(&named.join(std::ffi::OsStr::from_bytes(&name)), b"", false);
        let said = [
            ("stat", dir_digest(&odd.join("absent")).unwrap_err()),
            ("plugin root is a symlink", dir_digest(&link).unwrap_err()),
            (
                "plugin root is not a directory",
                dir_digest(&file).unwrap_err(),
            ),
            (
                "plugin tree contains a symlink",
                dir_digest(&linked).unwrap_err(),
            ),
            (
                "contains a non-regular file",
                dir_digest(&fifo).unwrap_err(),
            ),
            ("non-UTF-8 path", dir_digest(&named).unwrap_err()),
        ];
        let failed: Vec<&(&str, String)> = said
            .iter()
            .filter(|(phrase, text)| {
                !text.contains(phrase) || text.lines().any(|line| line.starts_with(forged))
            })
            .collect();
        assert!(failed.is_empty(), "{failed:#?}");
    }

    /// A directory or a file of the tree that cannot be read, or an entry of a directory that can
    /// be listed but not searched, is named written out, as every other path a digest refusal
    /// names is.
    #[test]
    fn an_unreadable_part_of_a_digested_tree_is_named_written_out() {
        let forged = "sbx: note: forged";
        let tmp = crate::testutil::TmpDir::new();
        let odd = tmp.path().join(format!("odd\n{forged}"));
        let closed = odd.join("closed");
        write(&closed.join("sub/run"), b"x", false);
        let sealed = odd.join("sealed");
        write(&sealed.join("run"), b"x", false);
        let unsearched = odd.join("unsearched");
        let hidden = unsearched.join("sub/hidden");
        write(&hidden, b"x", false);
        let set = |path: &Path, mode: u32| {
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
        };
        set(&closed.join("sub"), 0o000);
        set(&sealed.join("run"), 0o000);
        set(&unsearched.join("sub"), 0o400);
        // The failures provoked are a directory and a file this process may not read, and an entry
        // of a directory it may list but not search, which a process allowed past the mode never
        // meets: the probes ask this process rather than its uid. The modes are restored before
        // anything is asserted.
        let denied = |e: std::io::Error| e.kind() == std::io::ErrorKind::PermissionDenied;
        let meets_it = std::fs::read_dir(closed.join("sub")).is_err_and(denied)
            && std::fs::symlink_metadata(&hidden).is_err_and(denied);
        // The root's own refusal says `stat` too; only the entry's names a path inside the tree.
        let unstated = format!("stat {}", visible_path(&hidden));
        let said = meets_it.then(|| {
            [
                ("reading", dir_digest(&closed)),
                ("read", dir_digest(&sealed)),
                (unstated.as_str(), dir_digest(&unsearched)),
            ]
        });
        set(&closed.join("sub"), 0o700);
        set(&sealed.join("run"), 0o600);
        set(&unsearched.join("sub"), 0o700);
        let Some(said) = said else {
            skip_incapable!(
                "skipping the unreadable-tree test: this process reads a directory without a \
                 read bit, or searches one without a search bit"
            );
            return;
        };
        let failed: Vec<String> = said
            .iter()
            .filter_map(|(phrase, digest)| match digest {
                Ok(_) => Some(format!("{phrase}: digested")),
                Err(why) if !why.contains(phrase) || why.lines().any(|l| l.starts_with(forged)) => {
                    Some(format!("{phrase}: {why}"))
                }
                Err(_) => None,
            })
            .collect();
        assert!(failed.is_empty(), "{failed:#?}");
    }

    /// The byte a refusal names is written out unless it is a printable ASCII one: a signature or a
    /// key file is a store's to write, and a line break cited as itself would end the line, the
    /// first byte of a UTF-8 sequence would show as a letter nobody wrote.
    #[test]
    fn a_non_hex_byte_is_named_written_out() {
        assert_eq!(
            decode_hex("ab\nc").unwrap_err(),
            "hex input has a non-hex character `\\x0a`"
        );
        assert_eq!(
            decode_hex("abé").unwrap_err(),
            "hex input has a non-hex character `\\xc3`"
        );
        assert_eq!(
            decode_hex("zz").unwrap_err(),
            "hex input has a non-hex character `z`"
        );
    }

    #[test]
    fn a_catalogue_round_trips_through_serialization() {
        // A free-text description with the two characters TOML basic strings must escape, and a
        // dotted name a bare key would mis-parse — both must survive serialize → parse unchanged.
        let mut plugins = BTreeMap::new();
        plugins.insert(
            "pass.v2".to_string(),
            CatalogueEntry {
                kind: crate::plugins::PluginKind::Resolver,
                scheme: Some("secret-store".into()),
                version: "0.1.0".into(),
                description: r#"a "quoted" \back\slash"#.into(),
                path: "plugins/pass".into(),
                sha256: "a".repeat(64),
            },
        );
        plugins.insert(
            "vault".to_string(),
            CatalogueEntry {
                kind: crate::plugins::PluginKind::Resolver,
                scheme: Some("vault".into()),
                version: String::new(),
                description: String::new(),
                path: "plugins/vault".into(),
                sha256: "b".repeat(64),
            },
        );
        let cat = Catalogue { rev: 9, plugins };
        let text = serialize_catalogue(&cat).unwrap();
        assert_eq!(Catalogue::parse(text.as_bytes()).unwrap(), cat);
    }

    #[test]
    fn serializing_a_control_character_is_refused() {
        let mut plugins = BTreeMap::new();
        plugins.insert(
            "pass".to_string(),
            CatalogueEntry {
                kind: crate::plugins::PluginKind::Resolver,
                scheme: Some("pass".into()),
                version: "0.1.0".into(),
                // A newline in the description would otherwise smuggle a second TOML line into the
                // signed catalogue.
                description: "line one\nkey = \"evil\"".into(),
                path: "plugins/pass".into(),
                sha256: "a".repeat(64),
            },
        );
        let err = serialize_catalogue(&Catalogue { rev: 1, plugins }).unwrap_err();
        assert!(err.contains("control character"), "{err}");
    }

    /// The serializer refuses what the parser would, field by field and naming the entry, so a
    /// publish never signs a listing its consumers would refuse whole, and is told what to fix.
    #[test]
    fn serializing_a_character_that_reorders_a_line_is_refused_by_field() {
        let clean = || CatalogueEntry {
            kind: crate::plugins::PluginKind::Resolver,
            scheme: Some("pass".into()),
            version: "0.1.0".into(),
            description: "d".into(),
            path: "plugins/pass".into(),
            sha256: "a".repeat(64),
        };
        let hostile = || "a\u{202e}b".to_string();
        for field in ["scheme", "version", "description", "path", "sha256"] {
            let mut entry = clean();
            match field {
                "scheme" => entry.scheme = Some(hostile()),
                "version" => entry.version = hostile(),
                "description" => entry.description = hostile(),
                "path" => entry.path = hostile(),
                _ => entry.sha256 = hostile(),
            }
            let plugins = BTreeMap::from([("pass".to_string(), entry)]);
            let err = match serialize_catalogue(&Catalogue { rev: 1, plugins }) {
                Err(e) => e,
                Ok(_) => panic!("`{field}` carrying an override must not be serialized"),
            };
            assert!(
                err.starts_with(&format!("catalogue entry `pass`: `{field}` contains")),
                "{err}"
            );
        }
        let plugins = BTreeMap::from([(hostile(), clean())]);
        let err = serialize_catalogue(&Catalogue { rev: 1, plugins }).unwrap_err();
        assert!(err.starts_with("`the entry name` contains"), "{err}");
    }

    fn one_entry(field: &str, value: &str) -> String {
        let mut scheme = "pass".to_string();
        let mut version = "0.1.0".to_string();
        let mut path = "plugins/pass".to_string();
        let mut sha256 = "a".repeat(64);
        let mut description = "a credential resolver".to_string();
        // Absent unless the test sets it: an entry may leave its `type` out.
        let mut plugin_type = String::new();
        match field {
            "type" => plugin_type = format!("type = \"{value}\"\n"),
            "scheme" => scheme = value.to_string(),
            "version" => version = value.to_string(),
            "path" => path = value.to_string(),
            "sha256" => sha256 = value.to_string(),
            "description" => description = value.to_string(),
            other => panic!("unknown field `{other}`"),
        }
        format!(
            "[plugin.pass]\n{plugin_type}scheme = \"{scheme}\"\nversion = \"{version}\"\n\
             description = \"{description}\"\npath = \"{path}\"\nsha256 = \"{sha256}\"\n"
        )
    }

    /// A listing carries the same rule the manifest does: a resolver is reached through a scheme,
    /// a broker by its name. A catalogue that broke it would advertise something no install could
    /// reconcile, which is a listing that lies.
    #[test]
    fn a_listing_is_held_to_the_rule_the_manifest_is_held_to() {
        let broker = "[plugin.gpg-agent]\ntype = \"broker\"\nversion = \"0.1.0\"\n\
                      path = \"plugins/gpg-agent\"\nsha256 = \"";
        let ok = format!("{broker}{}\"\n", "a".repeat(64));
        let cat = Catalogue::parse(ok.as_bytes()).expect("a broker needs no scheme");
        let entry = &cat.plugins["gpg-agent"];
        assert_eq!(entry.kind, crate::plugins::PluginKind::Broker);
        assert_eq!(entry.scheme, None);

        let schemed = format!(
            "[plugin.gpg-agent]\ntype = \"broker\"\nscheme = \"gpg\"\nversion = \"0\"\n\
             path = \"p\"\nsha256 = \"{}\"\n",
            "a".repeat(64)
        );
        let err = Catalogue::parse(schemed.as_bytes()).expect_err("a broker claims no scheme");
        assert!(err.contains("no `scheme`"), "{err}");

        let bare = format!(
            "[plugin.pass]\ntype = \"resolver\"\nversion = \"0\"\npath = \"p\"\nsha256 = \"{}\"\n",
            "a".repeat(64)
        );
        let err = Catalogue::parse(bare.as_bytes()).expect_err("a resolver needs one");
        assert!(err.contains("missing `scheme`"), "{err}");
    }

    /// An entry may leave its `type` out, and it then describes a resolver.
    #[test]
    fn an_entry_without_a_type_is_a_resolver() {
        let cat = Catalogue::parse(one_entry("version", "1.0.0").as_bytes()).expect("parses");
        assert_eq!(
            cat.plugins["pass"].kind,
            crate::plugins::PluginKind::Resolver
        );
    }

    /// The signed bytes must say what they list rather than leave a reader to infer it, and they
    /// must be reproducible: the same catalogue serialises to the same bytes, which is what a
    /// signature is taken over.
    #[test]
    fn the_signed_bytes_name_each_kind_and_round_trip() {
        let mut plugins = BTreeMap::new();
        plugins.insert(
            "gpg-agent".to_string(),
            CatalogueEntry {
                kind: crate::plugins::PluginKind::Broker,
                scheme: None,
                version: "0.1.0".into(),
                description: String::new(),
                path: "plugins/gpg-agent".into(),
                sha256: "b".repeat(64),
            },
        );
        plugins.insert(
            "pass".to_string(),
            CatalogueEntry {
                kind: crate::plugins::PluginKind::Resolver,
                scheme: Some("pass".into()),
                version: "0.2.0".into(),
                description: String::new(),
                path: "plugins/pass".into(),
                sha256: "a".repeat(64),
            },
        );
        let cat = Catalogue {
            rev: 9,
            plugins: plugins.clone(),
        };
        let text = serialize_catalogue(&cat).expect("serialises");
        assert!(text.contains("type = \"broker\""), "{text}");
        assert!(text.contains("type = \"resolver\""), "{text}");
        assert_eq!(
            text.matches("scheme = ").count(),
            1,
            "only the kind that has one carries a scheme: {text}"
        );
        assert_eq!(Catalogue::parse(text.as_bytes()).expect("parses back"), cat);
        assert_eq!(
            serialize_catalogue(&cat).expect("again"),
            text,
            "the bytes a signature covers are reproducible"
        );
    }

    #[test]
    fn a_bad_sha256_is_refused() {
        assert!(Catalogue::parse(one_entry("sha256", "deadbeef").as_bytes()).is_err());
        assert!(Catalogue::parse(one_entry("sha256", &"A".repeat(64)).as_bytes()).is_err());
    }

    #[test]
    fn a_control_character_in_a_free_text_field_is_refused() {
        // A `\uXXXX` escape decodes to a real control byte in the value; the serializer refuses
        // control chars, so the parser must too — a TOFU-pinned store cannot smuggle a terminal
        // escape sequence into the verbatim-displayed version/description (the escape is U+001B).
        assert!(Catalogue::parse(one_entry("version", "\\u001b]0;x").as_bytes()).is_err());
        // a clean value still parses
        assert!(Catalogue::parse(one_entry("version", "1.2.3").as_bytes()).is_ok());
    }

    /// The guard covers every field an entry carries, not the pair displayed on success.
    ///
    /// `type`, `scheme`, `path`, `sha256` and the entry name reach a terminal mainly through a
    /// *refusal*, and every one of those refusals quotes the value it is refusing, so leaving them
    /// unguarded would make the refusal itself the injection. For the same reason the guard runs
    /// before the shape checks rather than beside them.
    #[test]
    fn a_control_character_is_refused_in_every_catalogue_field() {
        const ESC: char = '\u{1b}';
        for field in ["type", "scheme", "version", "description", "path", "sha256"] {
            let entry = one_entry(field, "a\\u001b]0;x");
            let err = match Catalogue::parse(entry.as_bytes()) {
                Err(e) => e,
                Ok(_) => panic!("`{field}` carrying a terminal escape must be refused"),
            };
            assert!(
                !err.contains(ESC),
                "the refusal for `{field}` echoes the escape it refuses: {err:?}"
            );
        }
        // The entry name too: `here` quotes it into every other message, its own included.
        let named = format!(
            "[plugin.\"a\\u001b]0;x\"]\nscheme = \"pass\"\nversion = \"0\"\n\
             description = \"d\"\npath = \"p\"\nsha256 = \"{}\"\n",
            "a".repeat(64)
        );
        let err = match Catalogue::parse(named.as_bytes()) {
            Err(e) => e,
            Ok(_) => panic!("a terminal escape in the entry name must be refused"),
        };
        assert!(!err.contains(ESC), "the refusal echoes the name: {err:?}");
    }

    /// A character that reorders a line or separates two is refused where a control character is, in every field
    /// and in the entry name, and the refusal names it rather than carrying it. Text written in a
    /// right-to-left script is not such a character, and a store may list it.
    #[test]
    fn a_character_that_reorders_a_line_is_refused_in_every_catalogue_field() {
        for mark in ["\\u202e", "\\u2066", "\\u200f", "\\u2028", "\\u2029"] {
            for field in ["type", "scheme", "version", "description", "path", "sha256"] {
                let entry = one_entry(field, &format!("a{mark}b"));
                let err = match Catalogue::parse(entry.as_bytes()) {
                    Err(e) => e,
                    Ok(_) => panic!("`{field}` carrying {mark} must be refused"),
                };
                assert!(err.contains("reorders a line"), "{err}");
                assert!(
                    !err.chars().any(crate::diag::alters_its_line),
                    "the refusal for `{field}` carries what it refuses: {err:?}"
                );
            }
            let named = format!(
                "[plugin.\"a{mark}b\"]\nscheme = \"pass\"\nversion = \"0\"\n\
                 description = \"d\"\npath = \"p\"\nsha256 = \"{}\"\n",
                "a".repeat(64)
            );
            let err = match Catalogue::parse(named.as_bytes()) {
                Err(e) => e,
                Ok(_) => panic!("{mark} in the entry name must be refused"),
            };
            assert!(!err.chars().any(crate::diag::alters_its_line), "{err:?}");
        }
        let cat = Catalogue::parse(one_entry("description", "קורא סיסמאות من المخزن").as_bytes())
            .expect("a right-to-left script is text");
        assert_eq!(cat.plugins["pass"].description, "קורא סיסמאות من المخزن");
    }

    /// A catalogue the parser refuses is quoted back a line at a time, each line escaped: the line
    /// the parser draws under its caret is the store's own text, and a raw escape byte in a string
    /// is precisely what gets it refused.
    #[test]
    fn a_catalogue_that_is_not_toml_is_refused_in_a_form_that_drives_nothing() {
        // A raw ESC in a basic string, which TOML forbids, and a right-to-left override after it.
        let bytes = b"[plugin.pass]\nversion = \"1\x1b[2J\xe2\x80\xae\"\n";
        let err = match Catalogue::parse(bytes) {
            Err(e) => e,
            Ok(_) => panic!("a raw control byte in a string is not TOML"),
        };
        assert!(err.starts_with("invalid catalogue.toml: "), "{err:?}");
        assert!(
            !err.contains('\u{1b}') && !err.contains('\u{202e}'),
            "the refusal draws the line as it is: {err:?}"
        );
        assert!(
            err.contains("\\x1b[2J\\u{202e}"),
            "the line at fault is shown as written: {err:?}"
        );
        assert!(
            err.contains('\n'),
            "the parser's own lines are kept: {err:?}"
        );
    }

    #[test]
    fn a_path_escaping_the_repository_is_refused() {
        for path in ["../etc", "/etc/passwd", "a/../../x", "a/..", "./x", "."] {
            let refused = Catalogue::parse(one_entry("path", path).as_bytes()).err();
            let refused = refused.expect("a path that is not a plain one is refused");
            assert!(refused.contains(&format!("`path` `{path}`")), "{refused}");
        }
        let refused = Catalogue::parse(one_entry("path", "").as_bytes()).err();
        assert!(refused.unwrap().contains("`path` is empty"));
    }

    #[test]
    fn a_bad_name_or_a_builtin_scheme_is_refused() {
        // a name that could not be an install directory
        let bad_name = "[plugin.\".hidden\"]\nscheme = \"pass\"\nversion = \"0\"\n\
                        path = \"p\"\nsha256 = \""
            .to_string()
            + &"a".repeat(64)
            + "\"\n";
        assert!(Catalogue::parse(bad_name.as_bytes()).is_err());
        // a name every `sbx plugins` verb would read as an option
        let dashed = bad_name.replace(".hidden", "-x");
        match Catalogue::parse(dashed.as_bytes()) {
            Err(why) => assert!(why.contains("must not start with `-`"), "{why}"),
            Ok(_) => panic!("a catalogue entry named `-x` was accepted"),
        }
        // a built-in scheme a plugin may never claim
        assert!(Catalogue::parse(one_entry("scheme", "env").as_bytes()).is_err());
    }
}

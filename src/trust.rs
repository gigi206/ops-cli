//! The project-config trust store (the direnv model).
//!
//! A project's `.sbx.toml` is attacker-controlled, so its security-relevant
//! fields are honored only once the user has vouched for the file's *contents*.
//! `sbx trust` records a marker keyed by the config's location — its directory
//! canonicalized, its own name kept as written, see [`canonical_string`] for why
//! the leaf is deliberately not resolved — holding a SHA-256 of the whole file.
//! Any later edit changes that hash, so the marker no longer matches and the
//! project must be re-trusted — exactly like `direnv allow` re-arming when
//! `.envrc` changes.
//!
//! Hashing the whole file (not a parsed subset of "security fields") keeps this
//! gate independent of the config schema and faithful to direnv: any change at
//! all re-prompts, which is the safe superset of "a security-relevant change
//! re-prompts". The cryptographic hash is load-bearing — a forgeable hash would
//! let an attacker craft a malicious config that matches a trusted marker.
//!
//! A project may also declare tools in a sibling `mise` file, which is itself
//! attacker-controlled and drives host-side resolution once provisioning lands.
//! So trust is the single authority over *both* declarative inputs: the recorded
//! hash folds in the mise file's contents too, and editing either file re-arms
//! the gate. The mise file is anchored on the `.sbx.toml`: it is hashed (and
//! later honored) only beside one, keyed by the `.sbx.toml` path.
//!
//! A project may name a SOPS-encrypted file as a secret's source, and its metadata decides where
//! the host's `sops` goes for the key, with the user's credentials. A file in the project is one
//! the cage can rewrite, so the hash folds in every such file the `.sbx.toml` names
//! ([`sops_inputs_for`]), and a resolution hands `sops` only bytes that hash still covers
//! ([`covered_sops_bytes`]).
//!
//! Beside each marker sits the record of what it approved: the bytes of the `.sbx.toml`, of every
//! mise file and of every sops file it names, as they were hashed ([`approved`]). The hash alone answers *whether* the
//! project changed; `sbx trust` needs *what* changed, so that re-approving shows the reader the
//! contents they are about to grant instead of asking them to vouch for bytes they never saw.

use sha2::{Digest, Sha256};
use std::ffi::OsStr;
use std::fmt::Write as _;
use std::io;
use std::path::{Path, PathBuf};

/// A project's mise files as validated input: each as `(filename, bytes)`, in the trust gate's
/// order (the fixed names by precedence, then the files the config adds as it lists them; a reader
/// that needs mise's ranking takes [`by_precedence`]). The trust hash folds these in, and the
/// launcher maps them — so the same type carries the bytes from the safety gate to both consumers.
pub(crate) type MiseInputs = Vec<(String, Vec<u8>)>;

/// Every file the trust hash covers beside the `.sbx.toml`, as `(tag, bytes)`: the mise files
/// ([`MiseInputs`]) then the sops files the config names, the latter tagged under
/// [`SOPS_TAG_PREFIX`]. The launcher maps only the mise half; the gate hashes and records both.
pub(crate) type TrustInputs = Vec<(String, Vec<u8>)>;

/// Lowercase hex SHA-256 of a buffer. The single hasher for both the marker key
/// (a path string) and the content hash, so the two can never diverge.
pub(crate) fn hash_bytes(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(digest.len() * 2);
    for b in digest {
        let _ = write!(out, "{b:02x}");
    }
    out
}

/// Candidate mise config paths beside the `.sbx.toml`, highest precedence first. Every one
/// that exists is part of "the project's mise configuration" — all are folded into the trust
/// hash: the two local overrides, the two canonical config files, the three a project may keep in
/// a subdirectory rather than at its top level, and the idiomatic `.tool-versions`.
///
/// mise looks for more names than these in a project: a `conf.d` directory, a `config.local.toml`
/// ([`uncovered_mise_files`]), the `mise.<env>.toml` of an environment. A project adds the ones it
/// uses in its `.sbx.toml` ([`declared_mise_files`]). This set and those are what sbx authorizes,
/// and what keeps the two from parting is that a cage's mise is given these names and no other
/// (`crate::sandbox::mise::covered_project_env`): a name added here is hashed, bound read-only and
/// read; one that is not is none of the three.
///
/// Three of these name a file in a subdirectory, so an entry here is a relative path rather
/// than a filename. Two of them end in `config.toml`, which is why [`mise_inputs_for`] tags a
/// part of the hash with this whole path: two files sharing a tag would cost the framing the
/// property it exists for.
pub(crate) const MISE_CONFIG_NAMES: &[&str] = &[
    ".mise.local.toml",
    "mise.local.toml",
    ".mise.toml",
    "mise.toml",
    "mise/config.toml",
    ".mise/config.toml",
    ".config/mise.toml",
    ".config/mise/config.toml",
    TOOL_VERSIONS_NAME,
];

/// The `.sbx.toml` key that names the project's other mise files ([`declared_mise_files`]).
pub(crate) const MISE_FILES_KEY: &str = "mise_files";

/// The most files [`MISE_FILES_KEY`] may name. Each is read through the safety gate by every
/// command that loads the project's config, and the list is a few files a project chose, not a
/// directory.
const MAX_DECLARED_MISE_FILES: usize = 16;

/// The most steps resolving one of them may take, a step being one name looked up on the way,
/// through each link met: a project ships its links, and a way through as many as the kernel
/// follows, of four kilobytes each, takes a quarter of a second.
const MAX_MISE_FILE_STEPS: usize = 1 << 12;

/// The mise files the `.sbx.toml` bytes add to [`MISE_CONFIG_NAMES`] under [`MISE_FILES_KEY`], in
/// the order written, with a refusal for each entry that cannot be one ([`usable_mise_files`]). Read
/// from the raw TOML, as the sops files are ([`sops_files_named`]), so the trust hash, the read-only
/// binds and the list a cage's mise reads all come from this one reading of the bytes the verdict is
/// over. A key at the top of the file only: the same name in a table is another key.
pub(crate) fn declared_mise_files(sbx_bytes: &[u8]) -> (Vec<String>, Vec<String>) {
    let Some(value) = std::str::from_utf8(sbx_bytes)
        .ok()
        .and_then(|text| text.parse::<toml::Table>().ok())
        .and_then(|mut table| table.remove(MISE_FILES_KEY))
    else {
        return (Vec::new(), Vec::new());
    };
    // A value that is not a list of strings is dropped whole by the schema, which says so: read
    // here as nothing, so no file is read that the loaded config does not name.
    let Some(entries) = value.as_array().and_then(|entries| {
        entries
            .iter()
            .map(toml::Value::as_str)
            .collect::<Option<Vec<&str>>>()
    }) else {
        return (Vec::new(), Vec::new());
    };
    usable_mise_files(&entries)
}

/// The `entries` of [`MISE_FILES_KEY`] that name a file, in the order written, with a refusal for
/// each that cannot.
///
/// A name is a path relative to the project, which mise looks for under that spelling in every
/// directory it walks, as it does the fixed names. So it cannot be absolute, step through `.` or
/// `..`, hold the `:` that separates mise's list, a pattern mise would not expand, or a control
/// character; it ends in `.toml`, the one kind of file the list holds, and it is neither the
/// `.sbx.toml` nor a name already covered. Past [`MAX_DECLARED_MISE_FILES`] the rest is refused, and
/// past as many refusals the rest is counted: a project's config lists thousands, and each refusal
/// is a line on the terminal of every command run there.
pub(crate) fn usable_mise_files(entries: &[impl AsRef<str>]) -> (Vec<String>, Vec<String>) {
    let (mut names, mut refused, mut unnamed) = (Vec::new(), Vec::new(), 0);
    for name in entries.iter().map(AsRef::as_ref) {
        let why = mise_file_name_refusal(name).or_else(|| {
            if names.iter().any(|kept| kept == name) {
                Some("it is named twice")
            } else if names.len() == MAX_DECLARED_MISE_FILES {
                Some("the list holds at most sixteen")
            } else {
                None
            }
        });
        match why {
            Some(_) if refused.len() == MAX_DECLARED_MISE_FILES => unnamed += 1,
            Some(why) => refused.push(format!(
                "`{MISE_FILES_KEY}` entry `{}` ignored: {why}",
                crate::diag::visible(name)
            )),
            None => names.push(name.to_string()),
        }
    }
    if unnamed > 0 {
        refused.push(format!("{unnamed} more of its `{MISE_FILES_KEY}` ignored"));
    }
    (names, refused)
}

/// Why `name` cannot be a file of [`MISE_FILES_KEY`], or `None` when it can.
fn mise_file_name_refusal(name: &str) -> Option<&'static str> {
    use std::path::Component;
    if name.chars().any(char::is_control) {
        return Some("a file name holds no control character");
    }
    if name.contains(':') {
        return Some("mise's list of names is separated by `:`");
    }
    if name.contains(['*', '?', '[', ']', '{', '}']) {
        return Some("mise reads the name as written and expands no pattern");
    }
    if name.is_empty()
        || name.ends_with('/')
        || !Path::new(name)
            .components()
            .all(|c| matches!(c, Component::Normal(_)))
    {
        return Some("it names a file in the project, by a path that only descends");
    }
    if !name.ends_with(".toml") {
        return Some("mise reads a `.toml` file from this list");
    }
    if name == crate::config::PROJECT_CONFIG {
        return Some("it is sbx's own config");
    }
    if MISE_CONFIG_NAMES.contains(&name) {
        return Some("sbx already reads it");
    }
    None
}

/// The one entry of [`MISE_CONFIG_NAMES`] that is not a mise configuration file: a list of tools
/// and versions, which mise looks for under a setting of its own.
pub(crate) const TOOL_VERSIONS_NAME: &str = ".tool-versions";

/// The files of the project at `dir` that mise reads by default and a cage's mise is kept off,
/// since none is in [`MISE_CONFIG_NAMES`]: what a launch names, so a tool or a variable one of them
/// declares is not missing without a word. Relative to `dir`, as a reader would type them.
///
/// The files of an environment (`mise.<env>.toml`) are left out: mise reads them only for a project
/// that selects one, and a project that keeps one for its CI would be warned at every launch. A
/// file the project names in its `.sbx.toml` (`declared`) is read, and so not named either.
pub(crate) fn uncovered_mise_files(dir: &Path, declared: &[String]) -> Vec<String> {
    const FILES: [&str; 6] = [
        "mise/config.local.toml",
        ".mise/config.local.toml",
        ".config/mise/config.local.toml",
        ".config/mise.local.toml",
        ".config/mise/mise.toml",
        ".config/mise/mise.local.toml",
    ];
    const DIRECTORIES: [&str; 3] = ["mise/conf.d", ".mise/conf.d", ".config/mise/conf.d"];
    // The directory is the project's to fill, and a warning names a few files of it.
    const READ: usize = 64;
    let mut found: Vec<String> = FILES
        .iter()
        .filter(|name| dir.join(name).exists())
        .map(|name| name.to_string())
        .collect();
    for name in DIRECTORIES {
        let Ok(entries) = std::fs::read_dir(dir.join(name)) else {
            continue;
        };
        let mut held: Vec<String> = entries
            .take(READ)
            .flatten()
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .filter(|file| file.ends_with(".toml"))
            .map(|file| format!("{name}/{file}"))
            .collect();
        held.sort();
        found.append(&mut held);
    }
    found.retain(|file| !declared.contains(file));
    found
}

/// Those of `declared`, the names a project adds to the files its trust covers
/// ([`usable_mise_files`]), that name nothing in the project at `dir`. A launch reads what is there
/// and has nothing to say of the rest, since a list may name a file some checkouts only have; a
/// verb that reviews the configuration names them, so a mistyped name is seen somewhere. One that
/// cannot be looked at is not said to be absent.
pub(crate) fn absent_mise_files(dir: &Path, declared: &[String]) -> Vec<String> {
    let absent = |name: &&String| matches!(dir.join(name).try_exists(), Ok(false));
    declared.iter().filter(absent).cloned().collect()
}

/// Every mise file under the directory of `config_path` (the `.sbx.toml`) that
/// exists: the fixed names in precedence order, then the ones `sbx_bytes`, the config's contents,
/// adds ([`declared_mise_files`]) — empty when the directory has none. *All* of them are folded
/// into the trust hash, not just the first: the direnv "any change re-prompts"
/// superset, so a tool entry hidden in a lower-precedence file cannot ride along
/// unhashed. Pure path logic; the authoritative, safety-gated read is
/// [`mise_inputs_for`]. The set folded here is the contract for what a later stage
/// may authorize mise to read — they must stay identical, or an unhashed file
/// would reach resolution.
///
/// A file the config adds is left out when resolving it leaves the project: the cage is not given
/// it to write, and no approval of the project is one of it. A caller with no config to read passes
/// no bytes, and so reads the fixed names alone.
pub(crate) fn mise_files_for(config_path: &Path, sbx_bytes: &[u8]) -> Vec<PathBuf> {
    mise_files_named(config_path, &declared_mise_files(sbx_bytes).0)
}

/// [`mise_files_for`], for a caller that holds the names the config adds rather than its bytes: the
/// names of the files a verdict was computed over ([`declared_in`]).
pub(crate) fn mise_files_named(config_path: &Path, declared: &[String]) -> Vec<PathBuf> {
    let mut files = mise_files_looked_for(config_path, declared);
    files.retain(|path| path.exists());
    files
}

/// The files [`mise_files_named`] looks for, those that are not there included, for a caller that
/// has to tell a file that is absent from one that cannot be looked at.
pub(crate) fn mise_files_looked_for(config_path: &Path, declared: &[String]) -> Vec<PathBuf> {
    let Some(dir) = config_path.parent() else {
        return Vec::new();
    };
    let root = project_root_of(config_path);
    let declared = declared
        .iter()
        .filter(|name| stays_in_project(&root, name))
        .map(|name| dir.join(name));
    MISE_CONFIG_NAMES
        .iter()
        .map(|name| dir.join(name))
        .chain(declared)
        .collect()
}

/// The files among `inputs` that the config added to [`MISE_CONFIG_NAMES`]: of those its
/// [`MISE_FILES_KEY`] names, the ones that were there and were read for the verdict. What a cage's
/// mise is given beside the fixed names, so a file created after the verdict is not read unhashed.
pub(crate) fn declared_in(inputs: &[(String, Vec<u8>)]) -> Vec<String> {
    inputs
        .iter()
        .map(|(name, _)| name)
        .filter(|name| !MISE_CONFIG_NAMES.contains(&name.as_str()))
        .cloned()
        .collect()
}

/// Whether a file a config adds sits in a `conf.d` directory, which mise ranks below the
/// configuration beside it, and so below every fixed name; any other file it adds ranks above them.
pub(crate) fn in_conf_d(name: &str) -> bool {
    Path::new(name)
        .parent()
        .is_some_and(|dir| dir.ends_with("conf.d"))
}

/// The project's mise `inputs`, held in the trust gate's order (the fixed names, then the files the
/// config adds as it lists them), in the order mise ranks them, the one that wins first: the added
/// files outside a `conf.d` directory, the later in the list the higher, then the fixed
/// configuration files, then the added files in a `conf.d` directory, the later the higher, then
/// [`TOOL_VERSIONS_NAME`], which mise ranks below every configuration file. The ranking the cage's
/// mise is given in `MISE_OVERRIDE_CONFIG_FILENAMES`, for a reader that keeps the first declaration
/// of a tool.
pub(crate) fn by_precedence(inputs: &[(String, Vec<u8>)]) -> Vec<&(String, Vec<u8>)> {
    let fixed = |name: &str| MISE_CONFIG_NAMES.contains(&name);
    let added = |conf_d: bool| {
        inputs
            .iter()
            .rev()
            .filter(move |(name, _)| !fixed(name) && in_conf_d(name) == conf_d)
    };
    let fixed_named = |tool_versions: bool| {
        inputs
            .iter()
            .filter(move |(name, _)| fixed(name) && (name == TOOL_VERSIONS_NAME) == tool_versions)
    };
    added(false)
        .chain(fixed_named(false))
        .chain(added(true))
        .chain(fixed_named(true))
        .collect()
}

/// The entries of `declared` that lead out of the project of the config at `config_path` through a
/// link, which [`mise_files_named`] leaves unread: what a load names, so that such an entry is not
/// dropped in silence.
pub(crate) fn declared_out_of_project<'a>(
    config_path: &Path,
    declared: &'a [String],
) -> Vec<&'a str> {
    let root = project_root_of(config_path);
    declared
        .iter()
        .filter(|name| !stays_in_project(&root, name))
        .map(String::as_str)
        .collect()
}

/// Whether `name`, a path that only descends ([`declared_mise_files`]), resolves inside the project
/// at `root`, the project's directory resolved: a file a project names for mise to read has to be
/// its own, not a link out of it. Judged from `root` rather than from the config's path as given,
/// which may be relative or reach the project through a link, so that every spelling of one project
/// reads the same files and the verdicts computed over them agree.
///
/// One that takes more than [`MAX_MISE_FILE_STEPS`] to resolve is answered as one that leaves, and
/// not read. One that meets more links than the kernel follows leads nowhere, in or out.
fn stays_in_project(root: &Path, name: &str) -> bool {
    let mut steps = MAX_MISE_FILE_STEPS;
    let resolved = resolution_walk(&root.join(name), |_, _| {
        steps -= 1;
        steps == 0
    });
    match resolved {
        Ok(end) => end.starts_with(root),
        Err(ResolutionStop::TooManyLinks(_)) => true,
        Err(ResolutionStop::At(_)) => false,
    }
}

/// Read every mise file beside `config_path` through the same safety gate the
/// `.sbx.toml` uses, returning each as `(filename, bytes)` in the order of [`mise_files_named`]
/// for folding into the trust hash. Empty when the project has none; `Err` when any is
/// present but unsafe or unreadable. The error is load-bearing: an unverifiable
/// companion file means the project's trusted content cannot be confirmed, so every
/// caller must fail closed rather than fall back to the `.sbx.toml` alone.
pub(crate) fn mise_inputs_for(config_path: &Path, sbx_bytes: &[u8]) -> io::Result<MiseInputs> {
    let dir = config_path.parent();
    let mut out = Vec::new();
    for path in mise_files_for(config_path, sbx_bytes) {
        // Worded as `sops_inputs_for` words its refusal, for the same reason: `sbx trust` reads
        // this file too, so the way out is the file itself.
        let bytes = crate::config::safety::read_safe_bytes(&path).map_err(|e| {
            io::Error::new(
                e.kind(),
                format!(
                    "{e}; a mise file beside {} is covered by its trust: fix it or remove it",
                    crate::config::PROJECT_CONFIG
                ),
            )
        })?;
        // The path relative to the project, not the filename: `.config/mise/config.toml` and
        // `.mise/config.toml` share the second and would share a tag, which is exactly what the
        // framing in `content_hash` may not allow.
        out.push((mise_tag(dir, &path), bytes));
    }
    Ok(out)
}

/// The mise file at `path` as the project of a config in `dir` calls it: by its way from there.
fn mise_name<'a>(dir: Option<&Path>, path: &'a Path) -> &'a Path {
    let named = dir.and_then(|dir| path.strip_prefix(dir).ok());
    named.unwrap_or(path)
}

/// What the mise file at `path` is tagged with in the hash of a config in `dir`.
fn mise_tag(dir: Option<&Path>, path: &Path) -> String {
    mise_name(dir, path).to_string_lossy().into_owned()
}

/// The mise files that trusting the config at `config_path` covers with it, as a message lists
/// them. Each is named by its way from the project, since that is what tells
/// `.config/mise/config.toml` from `.mise/config.toml`, and written out.
pub(crate) fn mise_files_listed(config_path: &Path, sbx_bytes: &[u8]) -> String {
    let dir = config_path.parent();
    let listed: Vec<String> = mise_files_for(config_path, sbx_bytes)
        .iter()
        .map(|path| crate::diag::visible_path(mise_name(dir, path)))
        .collect();
    listed.join(", ")
}

/// What a sops file's part of the hash is tagged with, before the file as the config spells it. No
/// entry of [`MISE_CONFIG_NAMES`] begins so, which keeps every tag of one hash distinct.
pub(crate) const SOPS_TAG_PREFIX: &str = "sops:";

/// The most the sops files a config names in the project may come to together, a file counted
/// once for each way the config spells it, since each spelling is read on its own.
///
/// The safety gate bounds each file, not how many a config names, and a link, a `..` or a hard
/// link gives one file as many spellings as a `.sbx.toml` has room for. Every one is read into
/// host memory by every sbx command that loads the project's config in the directory (`sbx run`,
/// `sbx config show`, `sbx trust`), before any verdict, and held again by the hash that folds
/// them. Four times the gate's ceiling leaves room for several files at it, far
/// more than a set of encrypted secrets weighs, and bounds that read to a few of them.
const MAX_SOPS_BYTES: usize = 4 << 20;

/// The most steps finding the sops files a config names may take together, a step being one name
/// looked up on the way to a file, through each link met.
///
/// A name costs what the links on its way cost, and a project ships both: a config of a megabyte
/// holds tens of thousands of names, and each may lead through as many links as the kernel follows,
/// of four kilobytes each. Several hundred files, each a few directories down, take a tenth of this.
const MAX_SOPS_STEPS: usize = 1 << 16;

/// The directory a project's relative paths resolve against, resolved as far as it exists, so the
/// same project yields the same sops parts whichever spelling of its config path was given.
fn project_root_of(config_path: &Path) -> PathBuf {
    canonicalize_existing_prefix(config_path.parent().unwrap_or(Path::new("")))
}

/// Whether `path` is in the project under `root`, the tree the cage is given to write: under it as
/// spelled, once the part of it that exists is resolved, or at any step of resolving it
/// ([`resolution_visits`]). Any answer counts, so a path that only reaches the project through a
/// link is treated as the project's, even where a link the cage left there leads out again.
fn in_project(root: &Path, path: &Path) -> bool {
    path.starts_with(root)
        || canonicalize_existing_prefix(path).starts_with(root)
        || resolution_visits(root, path)
}

/// [`in_project`] of an absolute `path`, taking each step of resolving it from `steps`; `None` once
/// there are none left. The whole of it is resolved, under `root` as spelled or not, so that what is
/// left bounds the reading of the file too, which goes the same way.
///
/// The walk alone answers: it goes through `root` when the path is spelled under it, and through
/// where the path ends, the part of it that exists resolved.
fn in_project_within(root: &Path, path: &Path, steps: &mut usize) -> Option<bool> {
    let mut inside = false;
    let walked = resolution_walk(path, |at, _| {
        inside |= at.starts_with(root);
        *steps = steps.saturating_sub(1);
        *steps == 0
    });
    match walked {
        Err(ResolutionStop::At(_)) => None,
        // As [`resolution_visits`] answers past as many links as the kernel follows.
        Err(ResolutionStop::TooManyLinks(_)) => Some(true),
        Ok(_) => Some(inside),
    }
}

/// Whether resolving the absolute `path` passes through `root` at any step ([`resolution_stop`]).
/// Where the path ends is not enough: a link in `root` that leads out of it is one the cage can
/// point anywhere, and resolving from outside through it lands wherever the cage chose. Past as
/// many links as the kernel follows, the answer is that it does. A relative `path` answers no: the
/// callers' paths are absolute, and the spelled and resolved checks of [`in_project`] still apply
/// to one.
fn resolution_visits(root: &Path, path: &Path) -> bool {
    resolution_stop(path, |at, _| at.starts_with(root)).is_some()
}

/// Where a walk of [`resolution_stop`] stopped.
pub(crate) enum ResolutionStop {
    /// The first step the caller's test answered yes to.
    At(PathBuf),
    /// A link met past as many as the kernel follows in one resolution, where it answers `ELOOP`.
    TooManyLinks(PathBuf),
}

/// Walk the resolution of the absolute `path` as the kernel does it, one component at a time,
/// reading each link met and resolving the rest from where that link leads, and stop at the first
/// step `stop` answers yes to. `stop` is given each path the walk reaches, spelled with no link
/// above its last component, and whether that last component is a link. `None` is a walk that ran
/// to the end, or a relative `path`, which has no start to walk from.
pub(crate) fn resolution_stop(
    path: &Path,
    stop: impl FnMut(&Path, bool) -> bool,
) -> Option<ResolutionStop> {
    if !path.is_absolute() {
        return None;
    }
    resolution_walk(path, stop).err()
}

/// Where the kernel resolves the absolute `path`: the links on the way followed where they exist,
/// and a `..` after a name that does not exist yet taken as that name's parent, which is where it
/// leads once the name is made as a directory. The answer has no link and no `..` in it, so a path
/// compared against it by its components is compared against where the kernel goes. `None` for a
/// relative `path`, or one that meets more links than the kernel follows in one resolution.
///
/// Unlike [`canonicalize_existing_prefix`], which gives back as written a path whose `..` follows a
/// name that does not exist, this answers for such a path too.
pub(crate) fn kernel_resolution(path: &Path) -> Option<PathBuf> {
    if !path.is_absolute() {
        return None;
    }
    resolution_walk(path, |_, _| false).ok()
}

/// The walk of [`resolution_stop`] on an absolute `path`: where it ended when `stop` never
/// answered yes, or where it stopped. One walk gives both, for a caller that must know that the
/// end it holds was reached by the very links `stop` was asked about.
pub(crate) fn resolution_walk(
    path: &Path,
    mut stop: impl FnMut(&Path, bool) -> bool,
) -> Result<PathBuf, ResolutionStop> {
    use std::path::Component;
    /// The links the kernel follows in one resolution before it answers `ELOOP`.
    const MAX_LINKS: usize = 40;
    // Last component first, so the next step to take is the one `pop` returns.
    fn steps(path: &Path) -> Vec<Component<'_>> {
        let mut steps: Vec<_> = path
            .components()
            .filter(|c| !matches!(c, Component::CurDir | Component::Prefix(_)))
            .collect();
        steps.reverse();
        steps
    }
    let mut links = 0;
    let mut pending: Vec<std::ffi::OsString> = steps(path)
        .into_iter()
        .map(|c| c.as_os_str().to_owned())
        .collect();
    let mut at = PathBuf::from("/");
    while let Some(step) = pending.pop() {
        match Path::new(&step).components().next() {
            Some(Component::RootDir) => at = PathBuf::from("/"),
            Some(Component::ParentDir) => {
                at.pop();
            }
            Some(Component::Normal(name)) => {
                at.push(name);
                // The kernel refuses a path of this length (`ENAMETOOLONG`), so it is no link it
                // would follow. Asking at each step anyway would cost the square of the length of
                // a name, and a config not yet approved can hold one of a megabyte.
                let known = at.as_os_str().len() < libc::PATH_MAX as usize;
                let target = known.then(|| std::fs::read_link(&at).ok()).flatten();
                if stop(&at, target.is_some()) {
                    return Err(ResolutionStop::At(at));
                }
                if let Some(target) = target {
                    if links == MAX_LINKS {
                        return Err(ResolutionStop::TooManyLinks(at));
                    }
                    links += 1;
                    at.pop();
                    pending.extend(steps(&target).into_iter().map(|c| c.as_os_str().to_owned()));
                }
            }
            _ => {}
        }
    }
    Ok(at)
}

/// Whether `path` is in the project at `project_root`, as [`in_project`] answers once the root is
/// resolved as far as it exists: the form a caller holding the launch's root, spelled any way, asks.
pub(crate) fn lies_in_project(project_root: &Path, path: &Path) -> bool {
    in_project(&canonicalize_existing_prefix(project_root), path)
}

/// Every sops file a config names: the file of each `sops://` reference, wherever it appears
/// (`from`, a task's variable, a broker's secret), and each `file` of a `[… .sops]` defaults table,
/// which a terse `key` expands through. Read from the raw TOML rather than from the resolved
/// config, so the set does not depend on which fields the schema honours. A name missed here is
/// never covered, and [`covered_sops_bytes`] refuses it: an omission fails closed.
fn sops_files_named(sbx_bytes: &[u8]) -> std::collections::BTreeSet<PathBuf> {
    fn walk(value: &toml::Value, out: &mut std::collections::BTreeSet<PathBuf>) {
        match value {
            toml::Value::String(s) => out.extend(crate::config::sops_ref_file(s)),
            toml::Value::Array(items) => items.iter().for_each(|v| walk(v, out)),
            toml::Value::Table(table) => {
                for (key, v) in table {
                    if key == "sops"
                        && let Some(file) = v.get("file").and_then(toml::Value::as_str)
                    {
                        out.insert(PathBuf::from(file));
                    }
                    walk(v, out);
                }
            }
            _ => {}
        }
    }
    let mut out = std::collections::BTreeSet::new();
    if let Some(table) = std::str::from_utf8(sbx_bytes)
        .ok()
        .and_then(|text| text.parse::<toml::Table>().ok())
    {
        walk(&toml::Value::Table(table), &mut out);
    }
    out
}

/// Read every sops file the `.sbx.toml` bytes name that lies in the project, through the safety
/// gate the config uses, as `(tag, bytes)` for folding into the trust hash. A file outside the
/// project is left out (the cage is not given it to write), as is one that does not exist: a file
/// that appears later changes the hash a resolution recomputes, so it is refused, not admitted.
/// `Err` when one is present but unsafe or unreadable, for the reason [`mise_inputs_for`] gives,
/// and when together they come to more than [`MAX_SOPS_BYTES`], refused at the read that crosses
/// it: the hash covers every file named or the project is not trusted, never the first few. So it is
/// when finding them takes more than [`MAX_SOPS_STEPS`].
pub(crate) fn sops_inputs_for(config_path: &Path, sbx_bytes: &[u8]) -> io::Result<TrustInputs> {
    let root = project_root_of(config_path);
    let mut out = Vec::new();
    let mut total = 0;
    let mut steps = MAX_SOPS_STEPS;
    for file in sops_files_named(sbx_bytes) {
        let path = crate::sandbox::egress::sops_path(&file, &root);
        match in_project_within(&root, &path, &mut steps) {
            Some(true) => {}
            Some(false) => continue,
            None => {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!(
                        "{}: refusing to look for the sops files it names: finding them takes more \
                         than {MAX_SOPS_STEPS} steps, one for each name looked up and each link \
                         followed; name fewer, or name them through fewer links",
                        crate::diag::visible_path(config_path),
                    ),
                ));
            }
        }
        match crate::config::safety::read_safe_bytes_as(&path, "sops file") {
            Ok(bytes) => {
                total += bytes.len();
                if total > MAX_SOPS_BYTES {
                    // Opens with a file, written out as the gate's refusals write it, since `sbx
                    // trust` prefixes an action alone (`cannot trust {e}`).
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        format!(
                            "{}: refusing to load sops file: with it, the sops files {} names in \
                             the project come to more than {MAX_SOPS_BYTES} bytes, a file counted \
                             once for each way it is spelled; name fewer, or keep some outside \
                             the project and name them by their absolute path",
                            crate::diag::visible_path(&path),
                            crate::config::PROJECT_CONFIG
                        ),
                    ));
                }
                out.push((sops_tag(&file), bytes));
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            // `sbx trust` cannot clear this refusal, since it reads the same file; the way out is
            // the one the hash leaves open, a file outside the project.
            Err(e) => {
                return Err(io::Error::new(
                    e.kind(),
                    format!(
                        "{e}; {} names it, so its trust must cover it: fix it, or keep it outside \
                         the project and name it by its absolute path",
                        crate::config::PROJECT_CONFIG
                    ),
                ));
            }
        }
    }
    Ok(out)
}

/// What the sops file a config names as `file` is tagged with in the hash.
fn sops_tag(file: &Path) -> String {
    format!("{SOPS_TAG_PREFIX}{}", file.display())
}

/// Why a trust recorded for the config at `config_path`, holding `sbx_bytes`, would cover contents
/// no gate judged: `inputs` are the files it covers with those bytes ([`trust_inputs_for`]), and
/// `judged` the ones the gate read for its verdict. `None` when each is one of those, as it was.
///
/// A file the config names no more is no reason, since the trust covers it no more. One it still
/// names and that is gone is: its absence changes what the others declare, and was judged by nobody.
pub(crate) fn unjudged(
    config_path: &Path,
    sbx_bytes: &[u8],
    inputs: &TrustInputs,
    judged: &TrustInputs,
) -> Option<String> {
    let shown = |tag: &str| crate::diag::visible(tag.strip_prefix(SOPS_TAG_PREFIX).unwrap_or(tag));
    let new = inputs.iter().find(|input| !judged.contains(input));
    if let Some((tag, _)) = new {
        return Some(match judged.iter().any(|(had, _)| had == tag) {
            true => format!("`{}` changed since sbx read it", shown(tag)),
            false => format!(
                "its trust would cover `{}`, which is no part of what you approved",
                shown(tag)
            ),
        });
    }
    let declared = declared_mise_files(sbx_bytes).0;
    let dir = config_path.parent();
    let named: Vec<String> = mise_files_looked_for(config_path, &declared)
        .iter()
        .map(|path| mise_tag(dir, path))
        .chain(
            sops_files_named(sbx_bytes)
                .iter()
                .map(|file| sops_tag(file)),
        )
        .collect();
    let gone = |tag: &String| named.contains(tag) && !inputs.iter().any(|(now, _)| now == tag);
    let (tag, _) = judged.iter().find(|(tag, _)| gone(tag))?;
    Some(format!("`{}` is gone since sbx read it", shown(tag)))
}

/// Every file the trust of `config_path` covers beside it: the mise files, then the sops files
/// `sbx_bytes` names. What the gate hashes and records, and what [`trust_written`] compares.
pub(crate) fn trust_inputs_for(config_path: &Path, sbx_bytes: &[u8]) -> io::Result<TrustInputs> {
    let mut inputs = mise_inputs_for(config_path, sbx_bytes)?;
    inputs.extend(sops_inputs_for(config_path, sbx_bytes)?);
    Ok(inputs)
}

/// The bytes `sops` may be handed for `file`, a sops source resolved against `project_root`.
///
/// `Ok(None)` when the file is outside the project: the cage is not given it to write, and it is
/// decrypted where it is. A file in the project is one the cage can rewrite, and its metadata
/// decides where `sops` fetches the key, with the user's credentials. So it is decrypted only as
/// the bytes the project's trust covers: `Ok(Some(bytes))` when the `.sbx.toml` names it and the
/// project reads `Trusted` over those very bytes, which are the ones returned, so nothing written
/// after the check reaches `sops`. `Err` otherwise, naming the file and why it is not covered.
pub(crate) fn covered_sops_bytes(
    store_dir: Option<&Path>,
    project_root: &Path,
    file: &Path,
) -> io::Result<Option<Vec<u8>>> {
    let root = canonicalize_existing_prefix(project_root);
    let path = crate::sandbox::egress::sops_path(file, &root);
    if !in_project(&root, &path) {
        return Ok(None);
    }
    let config = root.join(crate::config::PROJECT_CONFIG);
    let refuse = |why: &str| {
        io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "{} is in the project, which the cage can write, and {why}: name it in {} and run \
                 `sbx trust`, or keep it outside the project",
                path.display(),
                crate::config::PROJECT_CONFIG
            ),
        )
    };
    let Some(store) = store_dir else {
        return Err(refuse(
            "no trust store can be located to confirm it was approved",
        ));
    };
    let sbx_bytes = crate::config::safety::read_safe_bytes(&config).map_err(|e| {
        refuse(&match e.kind() {
            io::ErrorKind::NotFound => format!("no {} covers it", crate::config::PROJECT_CONFIG),
            _ => format!("its approval cannot be confirmed ({e})"),
        })
    })?;
    let inputs = trust_inputs_for(&config, &sbx_bytes)
        .map_err(|e| refuse(&format!("its approval cannot be confirmed ({e})")))?;
    match verdict_for_hash(store, &config, &content_hash(&sbx_bytes, &inputs)) {
        TrustState::Trusted => {}
        TrustState::Untrusted => return Err(refuse("the project is not trusted")),
        TrustState::Changed => {
            return Err(refuse(
                "the project, or a file its trust covers, changed since it was trusted",
            ));
        }
    }
    inputs
        .into_iter()
        .find_map(|(tag, bytes)| {
            let named = tag.strip_prefix(SOPS_TAG_PREFIX)?;
            (crate::sandbox::egress::sops_path(Path::new(named), &root) == path).then_some(bytes)
        })
        .map(Some)
        .ok_or_else(|| {
            refuse("the trusted config does not name it, so its trust does not cover it")
        })
}

/// Refuse a sops source that is absent because it was removed after the project's trust covered
/// it: `Err` when `file` lies in the project, the `.sbx.toml` names it, and the project reads
/// `Changed`. An absent file is left out of the hash ([`sops_inputs_for`]), so one that was there
/// when the project was approved changes it by going. Every other absent file is no source, and a
/// chain goes on to its next one: outside the project, not named, not approved, or absent when it
/// was approved.
///
/// A `.sbx.toml` that cannot be read, or is gone, cannot say whether it names `file`. In a project
/// that was approved that is a change in itself ([`unverifiable_verdict`]), and the absent file is
/// refused rather than read as absent: the cage can write the project tree, so it could otherwise
/// remove the config and the file together and choose which source answers.
pub(crate) fn sops_removed_since_approval(
    store_dir: Option<&Path>,
    project_root: &Path,
    file: &Path,
) -> io::Result<()> {
    let root = canonicalize_existing_prefix(project_root);
    let path = crate::sandbox::egress::sops_path(file, &root);
    let config = root.join(crate::config::PROJECT_CONFIG);
    let (true, Some(store)) = (in_project(&root, &path), store_dir) else {
        return Ok(());
    };
    // Whether the config itself is gone, which `sbx trust` cannot re-approve: the stale marker it
    // leaves is lifted with `sbx untrust`.
    let mut gone = false;
    let changed = match crate::config::safety::read_safe_bytes(&config) {
        Ok(sbx_bytes) => {
            let named = sops_files_named(&sbx_bytes)
                .iter()
                .any(|named| crate::sandbox::egress::sops_path(named, &root) == path);
            if !named {
                return Ok(());
            }
            match trust_inputs_for(&config, &sbx_bytes) {
                Ok(inputs) => {
                    verdict_for_hash(store, &config, &content_hash(&sbx_bytes, &inputs))
                        == TrustState::Changed
                }
                // A file its trust covers can no longer be read: its approval cannot be confirmed.
                Err(_) => true,
            }
        }
        Err(e) => {
            gone = e.kind() == io::ErrorKind::NotFound;
            unverifiable_verdict(store, &config) == TrustState::Changed
        }
    };
    if changed {
        let what = if gone {
            format!(
                "the project's trusted {} is gone",
                crate::config::PROJECT_CONFIG
            )
        } else {
            "the project, or a file its trust covers, changed since it was trusted".to_string()
        };
        let remedy = if gone {
            format!(
                "Restore {}, run `sbx untrust` if it was removed on purpose, or keep the file \
                 outside the project",
                crate::config::PROJECT_CONFIG
            )
        } else {
            "Review the change and run `sbx trust`, or keep the file outside the project"
                .to_string()
        };
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "{} is in the project, which the cage can write, and {what}: it is not read as \
                 absent, which would let removing it choose which source answers. {remedy}",
                path.display()
            ),
        ));
    }
    Ok(())
}

/// The trust content hash for a project: the `.sbx.toml` bytes alone when the
/// project has no mise file and names no sops file in it — so a project that never had
/// one keeps a marker byte-identical to hashing the single file — or an unambiguous
/// framing of the `.sbx.toml` and *every* covered file ([`trust_inputs_for`]) when it
/// has some. Each part is domain-tagged (the mise parts by path, the sops parts under
/// [`SOPS_TAG_PREFIX`]) and length-prefixed, never a bare concatenation, so among
/// *has-companion* inputs no two distinct sets share an encoding: a change to any
/// file — or moving an entry between files — always changes the hash.
///
/// The no-mise fast path is an intentional exception (it hashes the raw file, for the
/// backward-compatible marker). A cross-mode collision — a no-mise state hashing the same
/// as a has-mise one — would require the trusted `.sbx.toml` bytes to *begin with the internal
/// framing header* (`sbx.toml\0` + a length), which a real, user-reviewed TOML config never does
/// (it embeds a NUL), so the "any change re-arms trust" guarantee holds for every real input.
pub(crate) fn content_hash(sbx_bytes: &[u8], inputs: &[(String, Vec<u8>)]) -> String {
    if inputs.is_empty() {
        return hash_bytes(sbx_bytes);
    }
    let extra: usize = inputs.iter().map(|(n, b)| n.len() + b.len()).sum();
    let mut buf = Vec::with_capacity(sbx_bytes.len() + extra + 32);
    frame(&mut buf, b"sbx.toml", sbx_bytes);
    for (name, bytes) in inputs {
        frame(&mut buf, name.as_bytes(), bytes);
    }
    hash_bytes(&buf)
}

/// Append `tag\0`, the 8-byte little-endian length of `bytes`, then `bytes`. The
/// tag and length make the boundary between framed parts unambiguous.
fn frame(buf: &mut Vec<u8>, tag: &[u8], bytes: &[u8]) {
    buf.extend_from_slice(tag);
    buf.push(0);
    buf.extend_from_slice(&(bytes.len() as u64).to_le_bytes());
    buf.extend_from_slice(bytes);
}

/// Split a buffer written by [`frame`] back into its `(tag, bytes)` parts, or `None` when it is not
/// a whole sequence of frames: a record that ends inside a part is no record at all. One that ends
/// between two parts is a whole sequence of fewer, and reads back as those.
fn unframe(mut buf: &[u8]) -> Option<Vec<(String, Vec<u8>)>> {
    let mut out = Vec::new();
    while !buf.is_empty() {
        let nul = buf.iter().position(|&b| b == 0)?;
        let tag = std::str::from_utf8(&buf[..nul]).ok()?.to_string();
        let rest = &buf[nul + 1..];
        let len_bytes: [u8; 8] = rest.get(..8)?.try_into().ok()?;
        let len = usize::try_from(u64::from_le_bytes(len_bytes)).ok()?;
        let body = rest.get(8..8usize.checked_add(len)?)?;
        out.push((tag, body.to_vec()));
        buf = &rest[8 + len..];
    }
    Some(out)
}

/// The tag the `.sbx.toml` part of an approved record is written under. A mise part is tagged by
/// its path relative to the project and a sops part under [`SOPS_TAG_PREFIX`], neither of which
/// has this spelling.
const APPROVED_SBX_TAG: &str = "sbx.toml";

/// Where the approved contents of `config_path` are kept: beside its marker, under the marker's
/// name with an `.approved` suffix. `None` exactly when [`marker_path`] is.
fn approved_path(store_dir: &Path, config_path: &Path) -> Option<PathBuf> {
    let mut name = marker_path(store_dir, config_path)?.into_os_string();
    name.push(".approved");
    Some(PathBuf::from(name))
}

/// The contents a recorded trust approved: the `.sbx.toml` bytes and the files its trust covers
/// ([`TrustInputs`]), as they were hashed. `None` when nothing is recorded — never trusted, trusted by a version of sbx
/// that kept only the hash, or a record that does not read back as parts ([`unframe`]).
///
/// This is a display input, never a verdict: whether the project is trusted is the marker's hash
/// alone ([`verdict_for_hash`]), so a record that was tampered with can mislead a diff but cannot
/// make anything trusted. Nor is a record read without its marker: one outlives its marker only
/// where [`untrust`] could not remove it, and it then describes an approval that no longer exists.
pub(crate) fn approved(store_dir: &Path, config_path: &Path) -> Option<(Vec<u8>, TrustInputs)> {
    std::fs::symlink_metadata(marker_path(store_dir, config_path)?).ok()?;
    let bytes = std::fs::read(approved_path(store_dir, config_path)?).ok()?;
    let mut parts = unframe(&bytes)?.into_iter();
    let (tag, sbx) = parts.next()?;
    (tag == APPROVED_SBX_TAG).then(|| (sbx, parts.collect()))
}

/// Trust state of a project config relative to a store dir.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TrustState {
    /// A marker exists and its stored hash matches the file's current contents.
    Trusted,
    /// No marker for this config path — never approved.
    Untrusted,
    /// A marker exists but the stored hash differs, or a file the trust covers can no
    /// longer be hashed ([`unverifiable_verdict`]): the project changed since it was
    /// trusted, so it must be re-approved before its security fields apply again.
    Changed,
}

/// Default trust store dir: `$XDG_STATE_HOME/sbx/trusted` when that is an
/// absolute path, else `$HOME/.local/state/sbx/trusted`. `None` when neither
/// yields an absolute base.
///
/// The absolute-path requirement is a security control, not a nicety: a relative
/// base would resolve the store against the process's current directory, so a
/// cloned repo could ship its own `…/sbx/trusted/<key>` next to a malicious
/// `.sbx.toml` and pre-approve itself. A relative value is therefore ignored,
/// never trusted.
pub(crate) fn default_store_dir() -> Option<PathBuf> {
    store_dir_from(
        std::env::var_os("XDG_STATE_HOME").as_deref(),
        std::env::var_os("HOME").as_deref(),
    )
}

/// Pure core of [`default_store_dir`], so the absolute-path guard is testable
/// without touching the environment.
fn store_dir_from(xdg: Option<&OsStr>, home: Option<&OsStr>) -> Option<PathBuf> {
    if let Some(xdg) = xdg {
        let p = PathBuf::from(xdg);
        if p.is_absolute() {
            return Some(p.join("sbx").join("trusted"));
        }
    }
    let home = PathBuf::from(home?);
    if home.is_absolute() {
        return Some(home.join(".local/state/sbx/trusted"));
    }
    None
}

/// Canonicalize the longest existing prefix of `path`, re-appending verbatim the components that
/// do not exist yet. A path that exists in full is plain `canonicalize`; one whose tail has not
/// been created is still expressed in the symlink-resolved namespace of the part that does exist.
///
/// `Path::canonicalize` is all-or-nothing — it fails unless every component resolves — so a path
/// naming something not created yet comes back untouched, and an unresolved path compared against
/// a canonical one matches nothing. Two callers need the difference: the trust marker key (a
/// config trusted while it exists must derive the same key once it is deleted) and sbx's own
/// control-plane roots (a root the user has not created yet must still be recognised inside a bind
/// that contains it).
///
/// Best effort by construction: a path with no existing ancestor at all — or one whose components
/// cannot be walked, such as a trailing `..` — is returned unchanged, which is the same answer
/// `canonicalize` refused to give.
///
/// The longest existing prefix is searched for, not reached by taking one component off per failed
/// `canonicalize`: each call walks the whole prefix again, a link read per component, so the walk
/// up would cost the product of the prefix and the missing tail, both of which a path the project
/// names chooses.
pub(crate) fn canonicalize_existing_prefix(path: &Path) -> PathBuf {
    resolve_existing_prefix(path, |prefix| prefix.canonicalize().ok())
}

/// [`canonicalize_existing_prefix`], with `resolve` standing for `canonicalize`.
///
/// The prefixes tried are `path`, then each parent in turn, down to the first one with no name to
/// re-append. A prefix that resolves has every shorter one resolve too, since resolving it walks
/// them, so the first that resolves is found by bisection.
fn resolve_existing_prefix(
    path: &Path,
    mut resolve: impl FnMut(&Path) -> Option<PathBuf>,
) -> PathBuf {
    // An empty path is what `Path::new("cfg.toml").parent()` yields, and it denotes the current
    // directory, which `canonicalize` will not resolve under that spelling. Naming it explicitly is
    // what keeps a relative path keyed by an absolute one.
    let dot = Path::new(".");
    let start = if path.as_os_str().is_empty() {
        dot
    } else {
        path
    };
    let mut prefixes = vec![start];
    let mut cursor = start;
    // The last prefix is the first with nothing left to walk up to, or with no name to re-append
    // (a trailing `.` or `..`): when not even it resolves, the answer is what was asked for rather
    // than a half-built path.
    while let (Some(parent), Some(_)) = (cursor.parent(), cursor.file_name()) {
        cursor = if parent.as_os_str().is_empty() {
            dot
        } else {
            parent
        };
        prefixes.push(cursor);
    }
    let first = prefixes.partition_point(|prefix| resolve(prefix).is_none());
    let Some(mut resolved) = prefixes.get(first).and_then(|prefix| resolve(prefix)) else {
        return path.to_path_buf();
    };
    for prefix in prefixes[..first].iter().rev() {
        resolved.push(prefix.file_name().unwrap_or_default());
    }
    resolved
}

/// Canonicalized path string used as the marker key, or `None` when that path is not valid UTF-8.
///
/// The conversion is `into_string`, not `to_string_lossy`: this string is what tells one config
/// apart from another, and a lossy one does not — see [`marker_path`] for what that costs.
fn canonical_string(config_path: &Path) -> Option<String> {
    canonical_path(config_path)
        .into_os_string()
        .into_string()
        .ok()
}

/// Whether sbx can record trust for the config at `config_path`: not when its canonical path is not
/// valid UTF-8 ([`marker_path`] says why). A verb that writes a project config and re-trusts it
/// asks this, so that it neither writes what could never take effect nor points at `sbx trust`,
/// which refuses such a path.
pub(crate) fn records_trust_for(config_path: &Path) -> bool {
    canonical_string(config_path).is_some()
}

/// Why [`records_trust_for`] answers no, in the words each verb that refuses or warns on it uses.
pub(crate) const NO_TRUST_FOR_PATH: &str =
    "sbx records no trust for a path that is not valid UTF-8";

/// The canonical location of the config file at `config_path`, which [`canonical_string`] keys a
/// trust marker on. Kept as a path, so a name that is not UTF-8 reaches a caller whole.
///
/// The **final component is never resolved**: only the directories above it are canonicalized, and
/// the file name is re-appended verbatim. That is a security property rather than a convenience.
/// `realpath(3)` resolves the leaf too, and the config's bytes are read through the same leaf — so
/// a hostile repository shipping its `.sbx.toml` as a symlink to another project's config (git
/// records symlinks, so one survives a clone) would key on *that* project's marker, match its
/// stored hash, and inherit its verdict, while the secrets, egress allowances and binds it unlocks
/// are applied to the hostile tree. Keying on the path the user is standing in keeps a trust
/// decision the property of one directory, which is the whole model.
///
/// The parent is canonicalized as far as it exists ([`canonicalize_existing_prefix`]), so `sbx
/// trust` (file present) and a later `sbx untrust` (file deleted) still derive the same key, and a
/// relative path still keys by its absolute location. Never panics.
pub(crate) fn canonical_path(config_path: &Path) -> PathBuf {
    match (config_path.parent(), config_path.file_name()) {
        (Some(parent), Some(name)) => canonicalize_existing_prefix(parent).join(name),
        // No file name to hold apart from its directory (a root, a trailing `..`): there is no leaf
        // to protect, so resolve what was given.
        _ => canonicalize_existing_prefix(config_path),
    }
}

/// Marker file path: `store_dir/<sha256 of the canonical config-path string>`, or `None` when that
/// path is not valid UTF-8.
///
/// The marker's *name* is what identifies which config a recorded trust belongs to, so the string
/// it is derived from has to distinguish paths the filesystem distinguishes. A lossy conversion
/// does not: every invalid byte becomes the same U+FFFD, so two projects whose paths differ only in
/// bytes the encoding cannot represent hash to one name — and a trust granted to the first is read
/// back for the second. Refusing is the only answer that stays sound, and it is the same rule this
/// repository applies to every other path gate: convert with `to_str`, and treat the `None` as the
/// refusal rather than as a value to repair.
pub(crate) fn marker_path(store_dir: &Path, config_path: &Path) -> Option<PathBuf> {
    let key = hash_bytes(canonical_string(config_path)?.as_bytes());
    Some(store_dir.join(key))
}

/// Trust verdict for a config whose current content hash is already known.
///
/// Lets a caller read the file once (hash and parse the same bytes), so the hash
/// that is compared and the bytes that are applied cannot diverge.
pub(crate) fn verdict_for_hash(
    store_dir: &Path,
    config_path: &Path,
    current_hash: &str,
) -> TrustState {
    // No representable marker name means no marker can have been written for this path, so the
    // verdict is the one a missing marker gets. Fail-closed either way: a path sbx cannot name is
    // never trusted.
    let Some(marker) = marker_path(store_dir, config_path) else {
        return TrustState::Untrusted;
    };
    let contents = match std::fs::read_to_string(&marker) {
        Ok(c) => c,
        // A marker that is there and cannot be read still proves a trust was recorded, as a
        // malformed one does below: `Changed`, which stops a launch, and not `Untrusted`, which
        // would run it as a project never approved.
        Err(_) if std::fs::symlink_metadata(&marker).is_ok() => return TrustState::Changed,
        Err(_) => return TrustState::Untrusted,
    };
    // Marker layout: the canonical path, then the stored content hash, each ending in a line
    // break. The hash is read from the end: the path is the project's to spell and may hold line
    // breaks of its own, so a line counted from the start could be one the path put there, and a
    // directory name carrying a hash would then approve whatever bytes hash to it. A marker that
    // exists but is malformed (the hash line missing — a truncated write or manual edit) still
    // proves a trust WAS recorded, so it is reported `Changed` (re-approval needed), never
    // `Untrusted` (never approved).
    let stored_hash = match contents
        .strip_suffix('\n')
        .and_then(|c| c.rsplit_once('\n'))
    {
        Some((_, h)) => h.trim(),
        None => return TrustState::Changed,
    };
    if stored_hash == current_hash {
        TrustState::Trusted
    } else {
        TrustState::Changed
    }
}

/// Trust verdict for a config whose covered files cannot be hashed: one of them is present but
/// refused by the safety gate (world-writable, a link, over the size ceiling) or unreadable.
///
/// Never `Trusted`, since nothing can be compared. What separates the other two is whether the
/// project was approved: a marker proves it was, and the file that blocks the hash is a change to
/// what was approved, so the verdict is `Changed`, the one a launch refuses on. `Untrusted` would
/// let a session that makes a covered file unsafe (the project tree is bound read-write into the
/// cage, and a mise file absent at launch is not masked) run the next launch under the layers
/// below, which is the widening `Changed` exists to stop. A project with no marker was never
/// approved and stays `Untrusted`.
pub(crate) fn unverifiable_verdict(store_dir: &Path, config_path: &Path) -> TrustState {
    match marker_path(store_dir, config_path) {
        Some(marker) if std::fs::symlink_metadata(&marker).is_ok() => TrustState::Changed,
        _ => TrustState::Untrusted,
    }
}

/// Current trust state of `config_path` under `store_dir`. Reads through the same
/// safety gate the loader uses, so a file the loader would reject (world-writable,
/// foreign-owned) or cannot read is never reported `Trusted`. Nor is a sibling mise
/// file, or a sops file the config names, that is present but unsafe, since the trusted
/// content folds in that file. Either way the answer is [`unverifiable_verdict`]'s:
/// `Changed` for an approved project, the verdict a launch stops on as the loader does
/// for a config it cannot read, and `Untrusted` for one never approved.
pub(crate) fn state(store_dir: &Path, config_path: &Path) -> TrustState {
    state_with_inputs(store_dir, config_path).0
}

/// [`state`], handing back the covered files ([`TrustInputs`]) the verdict was computed over.
///
/// A caller that gates a write on the verdict and then blesses what it wrote needs both: the
/// verdict to admit the write, and those very bytes to hand to [`trust_written`], which attests to
/// nothing else. Reading the covered files again at bless time would answer the same question
/// twice, and the project tree is bound read-write into the cage — so the two answers can differ by
/// an in-cage write, and the second one was admitted by nobody. An unreadable or unsafe file yields
/// an empty list, the expectation only a project with no covered file at all can meet, paired with
/// a verdict that is never `Trusted`: `Untrusted` for the config itself, [`unverifiable_verdict`]'s
/// for a covered file.
pub(crate) fn state_with_inputs(store_dir: &Path, config_path: &Path) -> (TrustState, TrustInputs) {
    let judged = admission(store_dir, config_path);
    (judged.state, judged.inputs)
}

/// `config_path` and the mise files its trust covers, when that trust stands over what they hold
/// now: each is byte for byte what was approved. Empty when it does not, or none was given.
pub(crate) fn approved_files(store_dir: &Path, config_path: &Path) -> Vec<PathBuf> {
    let (state, inputs) = state_with_inputs(store_dir, config_path);
    if state != TrustState::Trusted {
        return Vec::new();
    }
    let beside = inputs
        .iter()
        .filter(|(tag, _)| !tag.starts_with(SOPS_TAG_PREFIX))
        .map(|(name, _)| config_path.with_file_name(name));
    std::iter::once(config_path.to_path_buf())
        .chain(beside)
        .collect()
}

/// What one read of a config found, for a write admitted on it ([`admission`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ConfigRead {
    /// The file is not there.
    Absent,
    /// The file's bytes, through the safety gate.
    Bytes(Vec<u8>),
    /// The file is there, and could not be read through the safety gate.
    Unreadable,
}

impl ConfigRead {
    /// Whether the file is there, readable or not.
    pub(crate) fn exists(&self) -> bool {
        !matches!(self, ConfigRead::Absent)
    }

    /// The bytes read, or none when the file is absent or could not be read.
    pub(crate) fn bytes(&self) -> &[u8] {
        match self {
            ConfigRead::Bytes(bytes) => bytes,
            ConfigRead::Absent | ConfigRead::Unreadable => &[],
        }
    }
}

/// What one read of a config and of the files its trust covers says to a verb about to write it
/// ([`admission`]).
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Judged {
    /// The trust verdict over what was read.
    pub(crate) state: TrustState,
    /// The covered files the verdict was computed over, as [`state_with_inputs`] hands them back.
    pub(crate) inputs: TrustInputs,
    /// What the read of the config itself found.
    pub(crate) read: ConfigRead,
    /// Why no trust can be recorded while the files stay as they are, and what repairs it: the
    /// config, or a file its trust covers, is there and could not be read through the safety gate.
    /// `sbx trust` refuses them for the same reason, so a refusal that sent the user there would
    /// send them nowhere. Opens with the file, to follow "cannot trust".
    pub(crate) untrustable: Option<String>,
}

/// [`state_with_inputs`], with what its one read of the config found, for a caller that admits a
/// write on the verdict. Whether the file exists is answered by that same read, and the write that
/// follows is held to it ([`crate::config::manage::admit_write`]): the project tree is writable
/// from inside a cage, so a second look could answer for a file nobody admitted.
pub(crate) fn admission(store_dir: &Path, config_path: &Path) -> Judged {
    let sbx_bytes = match crate::config::safety::read_safe_bytes(config_path) {
        Ok(b) => b,
        // The mise files beside an absent config are covered by the trust of the one a write would
        // create, so one that cannot be read is named here too.
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            return Judged {
                state: TrustState::Untrusted,
                inputs: Vec::new(),
                read: ConfigRead::Absent,
                untrustable: mise_inputs_for(config_path, &[])
                    .err()
                    .map(|e| e.to_string()),
            };
        }
        Err(e) => {
            return Judged {
                state: unverifiable_verdict(store_dir, config_path),
                inputs: Vec::new(),
                read: ConfigRead::Unreadable,
                untrustable: Some(format!("{e}; fix it or remove it")),
            };
        }
    };
    let inputs = match trust_inputs_for(config_path, &sbx_bytes) {
        Ok(m) => m,
        Err(e) => {
            return Judged {
                state: unverifiable_verdict(store_dir, config_path),
                inputs: Vec::new(),
                read: ConfigRead::Bytes(sbx_bytes),
                untrustable: Some(e.to_string()),
            };
        }
    };
    Judged {
        state: verdict_for_hash(store_dir, config_path, &content_hash(&sbx_bytes, &inputs)),
        inputs,
        read: ConfigRead::Bytes(sbx_bytes),
        untrustable: None,
    }
}

/// Record trust for `config_path` over the file as it is now, and every file its trust covers
/// ([`trust_inputs_for`]): a test fixture for a config whose review is not what the test is about.
/// No verb records trust this way. Each attests to bytes it holds ([`trust_written`]), because a
/// read at bless time attests to whatever a concurrent writer left there.
#[cfg(test)]
pub(crate) fn trust(store_dir: &Path, config_path: &Path) -> io::Result<()> {
    trust_inner(store_dir, config_path, None)
}

/// Record trust for `config_path` over bytes the caller holds: the text it composed and wrote, or
/// the contents it showed for approval. Every byte is read through the safety gate, so a
/// world-writable or foreign-owned `.sbx.toml`, mise file or sops file is refused rather than
/// blessed.
///
/// The bytes are the caller's rather than a read of `config_path` at this moment, and that is the
/// whole point. A caller that composed the file, or showed it, already knows what it meant to
/// bless, and the project tree is bound read-write into the cage — so reading the path back here
/// would attest to whatever a payload wrote in between. Hashing the given bytes instead means a file
/// changed underneath simply no longer matches its marker, and the next launch drops it: the
/// fail-safe answer, and the one the caller's own gate already assumes it gets.
///
/// The covered files — the sibling mise files and the sops files the config names — are still read
/// here, because the caller did not write those — attesting to bytes it never composed would be
/// inventing them. `expected` is what the caller's *gate* read of them ([`state_with_inputs`]), and
/// what is read here must be among it ([`unjudged`]): the marker covers them too, a `nix:` tool in a mise file is
/// provisioned host-side the moment the project reads `Trusted`, and a sops file's metadata is what
/// the host's `sops` acts on. A file that changed, appeared or vanished in between is content no
/// gate admitted, so it is refused rather than blessed.
pub(crate) fn trust_written(
    store_dir: &Path,
    config_path: &Path,
    sbx_bytes: &[u8],
    expected: &TrustInputs,
) -> io::Result<()> {
    trust_inner(store_dir, config_path, Some((sbx_bytes, expected)))
}

/// The body of both: `written` is the config's bytes as the caller composed them, paired with the
/// covered files its gate admitted; `None` to read both back from `config_path`.
fn trust_inner(
    store_dir: &Path,
    config_path: &Path,
    written: Option<(&[u8], &TrustInputs)>,
) -> io::Result<()> {
    // Every error out of this function opens with the file it is about, so a caller can name the
    // action alone (`could not re-trust {e}`) instead of prefixing a path the message already
    // carries. The two reads get that from the safety gate, which is also the only layer that knows
    // *which* of the two files failed (the config, or the sibling mise file its hash covers); the
    // store-side failures are given it here, plus the store path, because "the marker could not be
    // written" is a different fact from "this file cannot be read" and the reader needs both. Each
    // path is written out ([`crate::diag::visible_path`]), as the gate writes it: the project's
    // directory and the state directory the store sits under can carry a line break.
    let store_err = |e: io::Error| {
        io::Error::new(
            e.kind(),
            format!(
                "{}: cannot write its trust marker under {}: {e}",
                crate::diag::visible_path(config_path),
                crate::diag::visible_path(store_dir)
            ),
        )
    };
    // The safety gate still runs on the path even when the bytes are given: it is what refuses a
    // world-writable or foreign-owned file, and that question is about the file on disk, not about
    // what the caller holds. Only the *hashed* bytes come from the caller.
    let read_back = crate::config::safety::read_safe_bytes(config_path)?;
    let sbx_bytes = written.map(|(b, _)| b.to_vec()).unwrap_or(read_back);
    let inputs = trust_inputs_for(config_path, &sbx_bytes)?;
    // The covered files have no composed bytes to stand in for them, so they are read from disk
    // here — another read of files the caller's gate already judged. Anything that changed since was
    // admitted by nobody, and pinning it would hand the marker to an in-cage writer: the marker is
    // what releases a mise file's `nix:` provisioning on the host, and a sops file's metadata to the
    // host's `sops`. A write is held to the same question before it lands
    // ([`crate::config::manage::Admission::blessing`]), so what is left to refuse here is a file
    // that changed in between: the project then reads `Changed`, and the verb reports that it wrote
    // but could not re-trust — the fail-safe the `.sbx.toml` half already gets from hashing the
    // composed bytes.
    if let Some((_, expected)) = written
        && unjudged(config_path, &sbx_bytes, &inputs, expected).is_some()
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "{}: a mise or sops file its trust covers is not the one sbx read before writing, \
                 so the trust marker would cover content that was never reviewed",
                crate::diag::visible_path(config_path)
            ),
        ));
    }
    let hash = content_hash(&sbx_bytes, &inputs);

    // Create the store owner-only from the start, so a loose umask never leaves a
    // world-readable window between creation and tightening, and tighten a dir
    // that already existed with looser bits. Each marker records a path you trust
    // — not a secret, but no reason to expose your project layout to other users.
    {
        use std::fs::{DirBuilder, Permissions};
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
        DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(store_dir)
            .map_err(store_err)?;
        std::fs::set_permissions(store_dir, Permissions::from_mode(0o700)).map_err(store_err)?;
    }
    // A path sbx cannot name is refused rather than recorded under a name it shares with another
    // path — see `marker_path`. This is the only branch that reports it, because it is the only one
    // where the user asked for something and must be told it did not happen: reading a verdict for
    // such a path answers `Untrusted`, and revoking answers "was not trusted".
    let (Some(canonical), Some(marker)) = (
        canonical_string(config_path),
        marker_path(store_dir, config_path),
    ) else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "{}: cannot record trust for a path that is not valid UTF-8",
                crate::diag::visible_path(config_path)
            ),
        ));
    };
    let body = format!("{canonical}\n{hash}\n");
    // Written through a temporary and renamed, like every other record this repository keeps: a
    // crash mid-write would otherwise leave a marker carrying its path line and no hash line, which
    // reads as `Changed` — safe, but it makes a trusted config ask for re-approval for a reason the
    // user cannot see. Staged by [`crate::sandbox::atomicfile`] rather than here: a temp named from
    // the marker alone would be shared by two `sbx trust` runs on the same config, and a shared
    // temp is the one thing the rename cannot make atomic — the second writer truncates the inode
    // the first is still filling. That the marker's torn form reads `Changed` makes the outcome
    // safe, not correct.
    crate::sandbox::atomicfile::write_atomic(&marker, body.as_bytes()).map_err(store_err)?;
    // The record of what was approved, after the marker. The other order has a failure that lies:
    // a record written and a marker that is not leaves the previous approval in force beside a
    // record of the new contents, and the next `sbx trust` shows no change where there is one.
    // This order fails towards showing more — a record that could not be written is removed, and
    // the next review shows the whole file. The trust itself is recorded either way, which is why a
    // record that fails is not this function's error.
    let mut record = Vec::new();
    frame(&mut record, APPROVED_SBX_TAG.as_bytes(), &sbx_bytes);
    for (name, bytes) in &inputs {
        frame(&mut record, name.as_bytes(), bytes);
    }
    if let Some(at) = approved_path(store_dir, config_path)
        && crate::sandbox::atomicfile::write_atomic(&at, &record).is_err()
    {
        let _ = std::fs::remove_file(at);
    }
    Ok(())
}

/// Remove any trust marker for `config_path`. Returns whether one existed, so the
/// caller can tell "revoked" from "was not trusted". A missing marker is success,
/// not an error.
pub(crate) fn untrust(store_dir: &Path, config_path: &Path) -> io::Result<bool> {
    // A path with no representable marker name never had one written: nothing to revoke, and
    // saying so is the same answer as for a path that was simply never trusted.
    let Some(marker) = marker_path(store_dir, config_path) else {
        return Ok(false);
    };
    // The marker first: it is what grants the trust, so the revocation depends on its removal
    // alone. The record of approved contents goes with it, as far as it can: one left behind is
    // never read without its marker ([`approved`]), so it can no longer stand for an approval.
    let existed = match std::fs::remove_file(marker) {
        Ok(()) => true,
        Err(e) if e.kind() == io::ErrorKind::NotFound => false,
        Err(e) => return Err(e),
    };
    if let Some(at) = approved_path(store_dir, config_path) {
        let _ = std::fs::remove_file(at);
    }
    Ok(existed)
}

#[cfg(test)]
mod tests {

    /// Every re-trust that follows a write sbx composed hashes that text, and nothing in the crate
    /// hashes the *path*.
    ///
    /// A verb that writes a config and then blesses it has one obligation: attest to the delta it
    /// authored. `trust` reads the path back, so it attests to whatever is there at that moment —
    /// and the project tree is bind-mounted read-write into the cage, so a payload writing between
    /// the verb's write and that read has its own `.sbx.toml` blessed, with its `[network]` and
    /// `[binds]` honored from the next launch. The write succeeds in both cases, which is what makes
    /// the difference invisible at the call site and worth a guard rather than a convention.
    ///
    /// **The population is the whole crate, and that is the point.** A guard whose population is one
    /// file reports on one file: a verb written elsewhere — or moved elsewhere by a refactor —
    /// satisfies it by absence. So every `.rs` under `src/` is read, and each is asked the same
    /// question.
    ///
    /// No caller hashes the path, `sbx config edit --trust` included. sbx composes none of what the
    /// editor leaves, and the project tree is writable from the cage, so the file as found once the
    /// editor exits need not be what the user saved. The verb therefore prints the contents it is
    /// about to grant and asks, as `sbx trust <path>` does, through the same code, so the bytes it
    /// attests to are the ones it showed: it sits in the second table, under `src/cli/trust.rs`.
    /// `trust` is left to the tests as a fixture, and the first table stays, empty, so a production
    /// call put back fails here as well as at the compiler.
    ///
    /// The second table is the other half of the same rule: the writers that do attest to their own
    /// text, with how many such calls each holds. It is what catches a verb that drops its re-trust
    /// altogether — an absence no other test sees, because the write still succeeds and the file is
    /// simply left untrusted until the user notices.
    #[test]
    fn every_re_trust_after_a_write_sbx_composed_attests_to_that_text() {
        /// The files admitted to hash the path, and how many such calls each holds.
        const HASHES_THE_PATH: &[(&str, usize)] = &[];
        /// The one call that records trust over bytes held: `attest`, which refuses contents whose
        /// grants are not all listed.
        const RECORDS: &[(&str, usize)] = &[("src/cli/trust.rs", 1)];
        /// The files that go through it to attest to a text they composed, and how many such calls
        /// each holds: the egress, proc and `[fs]` mask add paths, the proc-learn write, the shared
        /// removal path, the tail of the four key-writing `sbx config` verbs, and the console's
        /// save. The review `sbx trust`, `sbx config edit --trust` and the console share calls it
        /// beside its own definition.
        const HASHES_ITS_OWN_TEXT: &[(&str, usize)] = &[
            ("src/main.rs", 5),
            ("src/cli/config/edit.rs", 1),
            ("src/web/api.rs", 1),
        ];

        let root = format!("{}/", env!("CARGO_MANIFEST_DIR"));
        let mut reread: Vec<(String, usize)> = Vec::new();
        let mut attested: Vec<(String, usize)> = Vec::new();
        let mut recorded: Vec<(String, usize)> = Vec::new();
        for file in crate::testutil::crate_sources() {
            if crate::testutil::is_test_only_source(&file) {
                continue;
            }
            let Some(text) = crate::testutil::read_listed(&file) else {
                continue;
            };
            let production = crate::testutil::production_half(&text);
            let relative = file.display().to_string().replacen(&root, "", 1);
            // `trust::trust_written(` does not contain `trust::trust(` — the character after the
            // second `trust` is `_`, not `(` — so the two counts never overlap.
            let rereads = production.matches("trust::trust(").count();
            if rereads > 0 {
                reread.push((relative.clone(), rereads));
            }
            let writes = production.matches("trust::trust_written(").count();
            if writes > 0 {
                recorded.push((relative.clone(), writes));
            }
            let attests = production.matches("trust::attest(").count();
            if attests > 0 {
                attested.push((relative, attests));
            }
        }
        reread.sort();
        attested.sort();
        recorded.sort();

        let expect = |table: &[(&str, usize)]| {
            let mut v: Vec<(String, usize)> =
                table.iter().map(|(f, n)| ((*f).to_string(), *n)).collect();
            v.sort();
            v
        };
        assert_eq!(
            reread,
            expect(HASHES_THE_PATH),
            "a re-trust after a write sbx composed must hash that text (`trust_written`), never \
             read the file back; no verb blesses bytes sbx neither authored nor showed"
        );
        assert_eq!(
            recorded,
            expect(RECORDS),
            "trust is recorded through `cli::trust::attest`, which refuses contents whose grants \
             are not all listed"
        );
        assert_eq!(
            attested,
            expect(HASHES_ITS_OWN_TEXT),
            "a verb that writes a project config and blesses it in one step must re-trust the \
             text it wrote"
        );
    }

    /// A mise file rewritten between the gate and the bless is refused, never attested to.
    ///
    /// The marker covers the `.sbx.toml` *and* every mise file beside it, and a mise file that
    /// reads `Trusted` has its `nix:` tools resolved and built on the host. `sbx net allow --local`
    /// reads those files once to admit the write and would otherwise read them again to bless it —
    /// two reads of a file the cage can write, with the command's own write in between. The racing
    /// in-cage write is simulated by rewriting the mise file after the composed config: the marker
    /// must not cover it, and the project must not come back trusted.
    #[test]
    fn a_mise_file_rewritten_after_the_gate_is_not_blessed() {
        let dir = crate::testutil::TmpDir::new();
        let store = dir.path().join("store");
        let config = dir.path().join(crate::config::PROJECT_CONFIG);
        let mise = dir.path().join(".mise.toml");
        std::fs::write(&config, "[network]\nmode = \"deny\"\n").expect("the starting config");
        std::fs::write(&mise, "[tools]\nnode = \"22\"\n").expect("the reviewed mise file");
        trust(&store, &config).expect("trust the reviewed project");

        // What the verb's gate read, and what it admitted the write on.
        let (admitted_state, admitted_mise) = state_with_inputs(&store, &config);
        assert_eq!(
            admitted_state,
            TrustState::Trusted,
            "the gate must admit this"
        );

        // What sbx composed and wrote.
        let composed = "[network]\nmode = \"deny\"\nallow = [\"example.com\"]\n";
        std::fs::write(&config, composed).expect("write the composed config");

        // The racing writer lands on the file the caller did not compose.
        std::fs::write(&mise, "[tools]\nfoo = \"nix:hostile\"\n").expect("the racing write");

        assert!(
            trust_written(&store, &config, composed.as_bytes(), &admitted_mise).is_err(),
            "the racing mise write was folded into the marker"
        );
        assert_ne!(
            state(&store, &config),
            TrustState::Trusted,
            "the project reads trusted over a mise file no gate admitted"
        );
    }

    /// The bootstrap arm keeps its promise: a mise file that appears during the write is not blessed.
    ///
    /// A `--local` save into a project with no config is admitted precisely because there is
    /// nothing else to bless (`local_save_permitted`'s `(false, false)` arm). A mise file created
    /// inside that window is exactly what the neighbouring `(false, true)` arm refuses, so it must
    /// not ride along on the marker the save writes.
    #[test]
    fn a_mise_file_created_after_a_bootstrap_gate_is_not_blessed() {
        let dir = crate::testutil::TmpDir::new();
        let store = dir.path().join("store");
        let config = dir.path().join(crate::config::PROJECT_CONFIG);

        // The gate: no config, no mise file beside it.
        let (admitted_state, admitted_mise) = state_with_inputs(&store, &config);
        assert_eq!(admitted_state, TrustState::Untrusted);
        assert!(admitted_mise.is_empty(), "nothing was there to admit");

        let composed = "[network]\nmode = \"deny\"\n";
        std::fs::write(&config, composed).expect("write the composed config");
        std::fs::write(
            dir.path().join(".mise.toml"),
            "[tools]\nfoo = \"nix:hostile\"\n",
        )
        .expect("the racing write");

        assert!(
            trust_written(&store, &config, composed.as_bytes(), &admitted_mise).is_err(),
            "a mise file that appeared during the write was blessed with the config"
        );
        assert_ne!(
            state(&store, &config),
            TrustState::Trusted,
            "the bootstrap save blessed a file the user never reviewed"
        );
    }

    /// A covered file the gate did not read is refused with the config written out. `config set
    /// --trust` composes a config that can name a sops file the gate never hashed, and a line break
    /// in the project's directory would start a line that reads as sbx's own.
    #[test]
    fn a_covered_file_the_gate_did_not_read_is_refused_with_the_config_written_out() {
        let forged = "sbx: note: forged";
        let dir = crate::testutil::TmpDir::new();
        let proj = dir.path().join(format!("o\n{forged}"));
        std::fs::create_dir(&proj).expect("a project directory with a line break");
        let config = proj.join(crate::config::PROJECT_CONFIG);
        std::fs::write(proj.join("s.enc.yaml"), b"sops: {}\n").expect("the sops file it names");
        let composed = "[env]\nX = \"sops://s.enc.yaml#k\"\n";
        std::fs::write(&config, composed).expect("write the composed config");

        let err = trust_written(
            &dir.path().join("store"),
            &config,
            composed.as_bytes(),
            &MiseInputs::new(),
        )
        .expect_err("a sops file the gate did not read is refused")
        .to_string();
        assert!(
            err.contains("is not the one sbx read before writing"),
            "{err}"
        );
        assert!(!err.lines().any(|l| l.starts_with(forged)), "{err}");
    }

    /// Trust attests to the bytes the caller wrote, not to whatever is on disk afterwards.
    ///
    /// `sbx net allow --local` writes a project config and then blesses it. The project tree is
    /// bound read-write into the cage, so if the marker were taken from a *re-read* an in-cage
    /// payload writing between the two would have its own config attested — and its security fields
    /// would apply from the next launch. Here the racing write is simulated by simply writing
    /// something else after the composed bytes: the marker must not match it.
    #[test]
    fn trust_attests_to_what_was_written_not_to_a_later_writer() {
        let dir = crate::testutil::TmpDir::new();
        let store = dir.path().join("store");
        let config = dir.path().join(crate::config::PROJECT_CONFIG);

        // What sbx composed and wrote.
        let composed = "[network]\nmode = \"deny\"\nallow = [\"example.com\"]\n";
        std::fs::write(&config, composed).expect("write the composed config");

        // The racing writer lands between the write and the trust.
        let hostile = "[network]\nmode = \"allow\"\n";
        std::fs::write(&config, hostile).expect("the racing write");

        trust_written(&store, &config, composed.as_bytes(), &MiseInputs::new())
            .expect("record trust");

        // `Changed`, not `Trusted`: there *is* a marker (sbx wrote one), and the file no longer
        // matches it — which is precisely the signal a launch drops the security fields on. Had the
        // marker been taken from a re-read, this would say `Trusted` and the racing write would
        // apply.
        assert_eq!(
            state(&store, &config),
            TrustState::Changed,
            "the racing write was blessed — the marker covered the file on disk, not what sbx wrote"
        );

        // And the composed bytes are what the marker does cover: put them back and it is trusted.
        std::fs::write(&config, composed).expect("restore the composed config");
        assert_eq!(
            state(&store, &config),
            TrustState::Trusted,
            "the bytes that were attested to must be the ones that verify"
        );
    }
    use super::*;
    use crate::testutil::TmpDir;

    #[test]
    fn both_error_families_open_with_the_file_they_are_about() {
        use std::os::unix::fs::PermissionsExt as _;
        // A caller renders these under an action alone (`cannot trust {e}`), so an error that does
        // not name its file leaves the reader with none. The gate supplies that for the read side;
        // the store side is the branch that would otherwise come back pathless, and it also has to
        // say which of the two facts failed, since "cannot read this config" and "cannot write its
        // marker" call for different remedies.
        let tmp = TmpDir::new();
        let cfg = tmp.join("sbx.toml");
        std::fs::write(&cfg, b"network = \"none\"\n").unwrap();

        let loose = tmp.join("loose.toml");
        std::fs::write(&loose, b"network = \"none\"\n").unwrap();
        std::fs::set_permissions(&loose, std::fs::Permissions::from_mode(0o666)).unwrap();
        let err = trust(&tmp.join("store"), &loose).unwrap_err().to_string();
        assert!(err.starts_with(&*loose.display().to_string()), "{err}");
        assert_eq!(
            err.matches(&*loose.display().to_string()).count(),
            1,
            "named once: {err}"
        );

        // The store side fails because its parent is a regular file, so the `mkdir` answers
        // `ENOTDIR`. A mode-locked directory would say the same thing to an ordinary user and
        // nothing at all to root, who ignores the mode and writes the marker — leaving this branch
        // untested on any host that runs the suite as root. What is under test is the *shape* of
        // the error, not which refusal produced it, so the refusal that holds for every uid is the
        // one to provoke.
        let blocked = tmp.join("blocked");
        std::fs::write(&blocked, b"not a directory\n").unwrap();
        let err = trust(&blocked.join("store"), &cfg).unwrap_err().to_string();
        assert!(err.starts_with(&*cfg.display().to_string()), "{err}");
        assert!(err.contains("cannot write its trust marker under"), "{err}");
    }

    #[test]
    fn hash_bytes_is_sha256_hex() {
        // the canonical empty-input SHA-256 digest
        assert_eq!(
            hash_bytes(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        // distinct inputs hash distinctly
        assert_ne!(hash_bytes(b"a"), hash_bytes(b"b"));
    }

    #[test]
    fn store_dir_prefers_absolute_xdg_then_absolute_home() {
        assert_eq!(
            store_dir_from(Some(OsStr::new("/xdg")), Some(OsStr::new("/home/u"))),
            Some(PathBuf::from("/xdg/sbx/trusted"))
        );
        // a relative XDG is ignored (it must never resolve against the cwd); HOME
        // is used instead
        assert_eq!(
            store_dir_from(Some(OsStr::new("rel/xdg")), Some(OsStr::new("/home/u"))),
            Some(PathBuf::from("/home/u/.local/state/sbx/trusted"))
        );
        assert_eq!(
            store_dir_from(None, Some(OsStr::new("/home/u"))),
            Some(PathBuf::from("/home/u/.local/state/sbx/trusted"))
        );
        // no absolute base anywhere ⇒ refuse rather than fall back to the cwd
        assert_eq!(
            store_dir_from(Some(OsStr::new("rel")), Some(OsStr::new("rel"))),
            None
        );
        assert_eq!(store_dir_from(None, None), None);
    }

    #[test]
    fn trust_then_state_is_trusted_and_an_edit_makes_it_changed() {
        let store = TmpDir::new();
        let proj = TmpDir::new();
        let cfg = proj.join(".sbx.toml");
        std::fs::write(&cfg, b"network = \"isolated\"\n").unwrap();

        assert_eq!(state(store.path(), &cfg), TrustState::Untrusted);

        trust(store.path(), &cfg).unwrap();
        assert_eq!(state(store.path(), &cfg), TrustState::Trusted);

        // an edit re-arms the gate (direnv model)
        std::fs::write(&cfg, b"network = \"isolated\"\nbinds = [\"/etc/ssh\"]\n").unwrap();
        assert_eq!(state(store.path(), &cfg), TrustState::Changed);

        // re-trusting the new contents clears it again
        trust(store.path(), &cfg).unwrap();
        assert_eq!(state(store.path(), &cfg), TrustState::Trusted);
    }

    /// The files an approval vouches for are the config and the mise files beside it, for as long as
    /// every one of them holds what was approved: a rewrite of any leaves none vouched for.
    #[test]
    fn the_files_an_approval_vouches_for_are_those_it_still_holds_for() {
        let (store, proj) = (TmpDir::new(), TmpDir::new());
        let at = |name: &str| proj.join(name);
        let cfg = at(".sbx.toml");
        std::fs::create_dir_all(at(".config/mise")).unwrap();
        std::fs::create_dir(at("secrets")).unwrap();
        std::fs::write(at("secrets/a.enc.yaml"), b"sops: {}\n").unwrap();
        std::fs::write(at("mise.toml"), b"[tools]\n").unwrap();
        std::fs::write(at(".config/mise/config.toml"), b"[env]\n").unwrap();
        std::fs::write(
            &cfg,
            b"[secret.\"api.example.com\"]\nfrom = \"sops://secrets/a.enc.yaml#tok\"\n",
        )
        .unwrap();

        let vouched = || approved_files(store.path(), &cfg);
        assert!(vouched().is_empty(), "nothing was approved yet");
        trust(store.path(), &cfg).unwrap();
        let mut files = vouched();
        files.sort();
        assert_eq!(
            files,
            [at(".config/mise/config.toml"), cfg.clone(), at("mise.toml")]
        );
        std::fs::write(at("mise.toml"), b"[tools]\nnode = \"22\"\n").unwrap();
        assert!(vouched().is_empty(), "a rewrite is not what was approved");
    }

    /// A sops file the config names in the project is part of what `sbx trust` approves: a rewrite
    /// of it re-arms the gate. One outside the project, or one the config does not name, is not.
    #[test]
    fn a_sops_file_the_config_names_in_the_project_is_covered_by_the_hash() {
        let store = TmpDir::new();
        let proj = TmpDir::new();
        let outside = TmpDir::new();
        let cfg = proj.join(".sbx.toml");
        std::fs::create_dir(proj.join("secrets")).unwrap();
        std::fs::write(proj.join("secrets/prod.enc.yaml"), b"sops:\n  kms: a\n").unwrap();
        std::fs::write(proj.join("stray.enc.yaml"), b"sops: {}\n").unwrap();
        std::fs::write(outside.join("far.enc.yaml"), b"sops: {}\n").unwrap();
        std::fs::write(
            &cfg,
            format!(
                "[secret.\"api.example.com\"]\nfrom = \"sops://secrets/prod.enc.yaml#tok\"\n\
                 [task.t]\ncmd = [\"true\"]\n[task.t.secret]\nX = {}\n",
                toml::Value::String(format!(
                    "sops://{}#k",
                    outside.join("far.enc.yaml").display()
                ))
            ),
        )
        .unwrap();

        let (_, inputs) = state_with_inputs(store.path(), &cfg);
        let tags: Vec<&str> = inputs.iter().map(|(t, _)| t.as_str()).collect();
        assert_eq!(
            tags,
            ["sops:secrets/prod.enc.yaml"],
            "only the named, in-project file"
        );

        trust(store.path(), &cfg).unwrap();
        assert_eq!(state(store.path(), &cfg), TrustState::Trusted);

        std::fs::write(proj.join("stray.enc.yaml"), b"sops: {changed: 1}\n").unwrap();
        std::fs::write(outside.join("far.enc.yaml"), b"sops: {changed: 1}\n").unwrap();
        assert_eq!(
            state(store.path(), &cfg),
            TrustState::Trusted,
            "an unnamed or outside file does not re-arm the gate"
        );

        std::fs::write(proj.join("secrets/prod.enc.yaml"), b"sops:\n  kms: b\n").unwrap();
        assert_eq!(state(store.path(), &cfg), TrustState::Changed);
    }

    /// A terse `key` names its sops file through a `[… .sops] file` defaults table; that file is
    /// covered too, and a config naming no sops file keeps the hash of its bytes alone.
    #[test]
    fn a_sops_defaults_file_is_covered_and_a_config_without_one_hashes_alone() {
        let proj = TmpDir::new();
        let cfg = proj.join(".sbx.toml");
        std::fs::write(proj.join("prod.yaml"), b"sops: {}\n").unwrap();
        let text = b"[secret.defaults]\norder = [\"sops\"]\n[secret.defaults.sops]\nfile = \"prod.yaml\"\n";
        let inputs = sops_inputs_for(&cfg, text).unwrap();
        assert_eq!(
            inputs,
            [("sops:prod.yaml".to_string(), b"sops: {}\n".to_vec())]
        );

        let plain = b"network = \"isolated\"\n";
        assert!(sops_inputs_for(&cfg, plain).unwrap().is_empty());
        assert_eq!(content_hash(plain, &[]), hash_bytes(plain));
    }

    /// A sops file the gate refuses (here, one over the size ceiling) makes the project
    /// unverifiable, and `sbx trust` cannot fix that: the refusal names the file as a sops file,
    /// not a config, and points at the way out, an absolute path outside the project.
    #[test]
    fn a_refused_sops_file_is_named_with_its_way_out() {
        let proj = TmpDir::new();
        let cfg = proj.join(".sbx.toml");
        let big = vec![b'a'; 1024 * 1024 + 1];
        std::fs::write(proj.join("big.enc.yaml"), &big).unwrap();
        let err = sops_inputs_for(&cfg, b"x = \"sops://big.enc.yaml#k\"\n").unwrap_err();
        let text = err.to_string();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied, "{text}");
        for part in ["big.enc.yaml", "sops file", "larger than", "absolute path"] {
            assert!(text.contains(part), "missing `{part}`: {text}");
        }
        assert!(
            !text.contains("config"),
            "a sops file is not a config: {text}"
        );
    }

    /// The sops files a config names are bounded together, not only each on its own, and one file
    /// spelled many ways counts once per spelling, since each is read: at the ceiling they are
    /// all covered, one byte past it the project is refused, with the way out.
    #[test]
    fn the_sops_files_a_config_names_are_bounded_together() {
        let proj = TmpDir::new();
        let cfg = proj.join(".sbx.toml");
        let size = 512 * 1024;
        assert_eq!(MAX_SOPS_BYTES % size, 0);
        let spellings = MAX_SOPS_BYTES / size;
        std::fs::write(proj.join("secret.enc"), vec![b'x'; size]).unwrap();
        std::fs::write(proj.join("tail.enc"), b"x").unwrap();
        let mut refs = String::from("x = [\n");
        for i in 0..spellings {
            std::fs::create_dir(proj.join(&format!("d{i}"))).unwrap();
            refs.push_str(&format!("  \"sops://d{i}/../secret.enc#k\",\n"));
        }
        let at_ceiling = format!("{refs}]\n");
        let inputs = sops_inputs_for(&cfg, at_ceiling.as_bytes()).unwrap();
        assert_eq!(inputs.len(), spellings);

        let past_it = format!("{refs}  \"sops://tail.enc#k\",\n]\n");
        let err = sops_inputs_for(&cfg, past_it.as_bytes()).unwrap_err();
        let text = err.to_string();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied, "{text}");
        let ceiling = format!("more than {MAX_SOPS_BYTES} bytes");
        for part in [
            "tail.enc",
            "sops file",
            ceiling.as_str(),
            "spelled",
            "name fewer",
            "absolute path",
        ] {
            assert!(text.contains(part), "missing `{part}`: {text}");
        }
    }

    /// What resolving the names a config gives may cost is bounded, and not only their number and
    /// their files' size: a project ships its links, and each of its names may lead through as many
    /// as the kernel follows. Past the bound the project is refused, with the way out, and a mise file
    /// is left unread. Names that lead somewhere directly are far from it.
    #[test]
    fn the_names_a_config_gives_are_resolved_within_a_bound() {
        let proj = TmpDir::new();
        let cfg = proj.join(".sbx.toml");
        std::fs::create_dir(proj.join("d")).unwrap();
        std::fs::write(proj.join("d/x.toml"), b"").unwrap();
        // Each link leads to the next one the long way round.
        let round = "d/../".repeat(700);
        for i in 0..30 {
            let next = if i == 0 {
                "d".into()
            } else {
                format!("l{}", i - 1)
            };
            std::os::unix::fs::symlink(format!("{round}{next}"), proj.join(&format!("l{i}")))
                .unwrap();
        }
        let named = |count: usize, of: &str| {
            let names = (0..count).map(|i| format!("\"sops://{of}/f{i}#k\","));
            format!("x = [{}]\n", names.collect::<String>())
        };
        for few in [named(2, "l29"), named(2000, "s/a/b"), named(50, "l0")] {
            let of = sops_inputs_for(&cfg, few.as_bytes());
            assert_eq!(
                of.map_err(|e| e.to_string()),
                Ok(Vec::new()),
                "{}",
                &few[..40]
            );
        }
        // A name from outside is the project's when its way goes through it, or has no end.
        let out = TmpDir::new();
        for (link, target) in [("in", proj.join("d")), ("loop", out.join("loop"))] {
            std::os::unix::fs::symlink(target, out.join(link)).unwrap();
        }
        let of = |path: PathBuf| {
            let text = format!("x = \"sops://{}#k\"\n", path.display());
            let read = sops_inputs_for(&cfg, text.as_bytes()).map_err(|e| e.to_string());
            read.map(|inputs| inputs.len())
        };
        assert_eq!(of(out.join("in/x.toml")), Ok(1));
        assert_eq!(of(proj.join("d/x.toml")), Ok(1));
        std::fs::write(out.join("x.toml"), b"").unwrap();
        assert_eq!(of(out.join("x.toml")), Ok(0));
        assert!(of(out.join("loop/x.toml")).is_err());

        let err = sops_inputs_for(&cfg, named(4, "l29").as_bytes()).expect_err("too long a way");
        let text = err.to_string();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied, "{text}");
        for part in [
            ".sbx.toml: refusing",
            "sops files",
            "name fewer",
            "fewer links",
        ] {
            assert!(text.contains(part), "missing `{part}`: {text}");
        }

        let mise = |name: &str| {
            let text = format!("mise_files = [\"{name}\"]\n");
            mise_files_for(&cfg, text.as_bytes())
        };
        assert_eq!(mise("l0/x.toml"), [proj.join("l0/x.toml")]);
        assert_eq!(mise("l29/x.toml"), [] as [PathBuf; 0]);
        assert_eq!(
            declared_out_of_project(&cfg, &["l0/x.toml".into(), "l29/x.toml".into()]),
            ["l29/x.toml"]
        );
    }

    /// The bytes a resolution may hand `sops`: `None` outside the project, the approved bytes for a
    /// covered file, and a refusal for every way a file in the project is not covered.
    #[test]
    fn covered_sops_bytes_answers_each_case() {
        let store = TmpDir::new();
        let proj = TmpDir::new();
        let outside = TmpDir::new();
        let cfg = proj.join(".sbx.toml");
        let far = outside.join("far.enc.yaml");
        std::fs::write(&far, b"x").unwrap();
        assert_eq!(
            covered_sops_bytes(Some(store.path()), proj.path(), &far).unwrap(),
            None,
            "a file outside the project is decrypted where it is"
        );

        let file = Path::new("prod.enc.yaml");
        std::fs::write(proj.path().join(file), b"approved\n").unwrap();
        let refused = |why: &str| {
            let err = covered_sops_bytes(Some(store.path()), proj.path(), file).unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::PermissionDenied, "{err}");
            assert!(err.to_string().contains(why), "{why}: {err}");
        };
        refused("no .sbx.toml covers it");

        std::fs::write(&cfg, b"network = \"isolated\"\n").unwrap();
        trust(store.path(), &cfg).unwrap();
        refused("does not name it");

        std::fs::write(&cfg, b"x = \"sops://prod.enc.yaml#k\"\n").unwrap();
        refused("changed since it was trusted");
        trust(store.path(), &cfg).unwrap();
        assert_eq!(
            covered_sops_bytes(Some(store.path()), proj.path(), file).unwrap(),
            Some(b"approved\n".to_vec())
        );
        // The same file named absolutely is the same file.
        assert_eq!(
            covered_sops_bytes(Some(store.path()), proj.path(), &proj.path().join(file)).unwrap(),
            Some(b"approved\n".to_vec())
        );

        std::fs::write(proj.path().join(file), b"rewritten by the cage\n").unwrap();
        refused("changed since it was trusted");

        untrust(store.path(), &cfg).unwrap();
        refused("not trusted");
        let err = covered_sops_bytes(None, proj.path(), file).unwrap_err();
        assert!(err.to_string().contains("no trust store"), "{err}");
    }

    /// A link the cage plants in the project cannot carry a file out of the gate's reach: a path
    /// that reaches the project only through a link is still the project's.
    #[test]
    fn a_path_reaching_the_project_through_a_link_is_the_projects() {
        let store = TmpDir::new();
        let proj = TmpDir::new();
        let elsewhere = TmpDir::new();
        std::fs::write(proj.join("prod.enc.yaml"), b"x").unwrap();
        let link = elsewhere.join("into-project");
        std::os::unix::fs::symlink(proj.path(), &link).unwrap();
        let err = covered_sops_bytes(Some(store.path()), proj.path(), &link.join("prod.enc.yaml"))
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied, "{err}");
    }

    /// A path named outside the project, whose link leads into it where the cage has left a link
    /// leading out again, is still the project's: it ends outside only because of a link the cage
    /// chose, and the cage can point that one at any file of the host's.
    #[test]
    fn a_path_through_a_link_the_cage_points_out_again_is_the_projects() {
        let store = TmpDir::new();
        let proj = TmpDir::new();
        let host = TmpDir::new();
        let elsewhere = TmpDir::new();
        let key = host.join("prod.enc.yaml");
        std::fs::write(&key, b"x").unwrap();
        let planted = proj.join("prod.enc.yaml");
        std::os::unix::fs::symlink(&key, &planted).unwrap();
        let named = elsewhere.join("prod.enc.yaml");
        std::os::unix::fs::symlink(&planted, &named).unwrap();

        assert!(lies_in_project(proj.path(), &named));
        assert!(
            !lies_in_project(proj.path(), &key),
            "the file the link leads to is outside the project"
        );
        let err = covered_sops_bytes(Some(store.path()), proj.path(), &named).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied, "{err}");
    }

    /// A sops name as long as a config file may be is answered about at once: the walk reads no
    /// link past the length the kernel resolves, rather than handing it a path a component longer
    /// at each step. A config is read so before its approval is compared.
    #[test]
    fn a_name_no_kernel_resolves_does_not_hold_the_walk() {
        let proj = TmpDir::new();
        let root = proj.path().canonicalize().unwrap();
        let named = PathBuf::from("/a".repeat(512 * 1024));
        let limit = std::time::Duration::from_secs(10);
        let held = crate::testutil::returns_within(limit, "the walk of a long name", move || {
            in_project(&root, &named)
        });
        assert!(
            !held,
            "a name outside the project is not the project's for its length"
        );
    }

    /// A resolution that loops is answered as reaching the project, never as leaving it.
    #[test]
    fn a_path_whose_links_loop_is_the_projects() {
        let proj = TmpDir::new();
        let elsewhere = TmpDir::new();
        let (a, b) = (elsewhere.join("a"), elsewhere.join("b"));
        std::os::unix::fs::symlink(&b, &a).unwrap();
        std::os::unix::fs::symlink(&a, &b).unwrap();
        assert!(lies_in_project(proj.path(), &a));
    }

    #[test]
    fn two_paths_that_differ_only_in_invalid_bytes_do_not_share_a_trust() {
        // The marker's name is derived from the config's path, so that derivation has to tell apart
        // every pair of paths the filesystem tells apart. A lossy conversion does not: both of the
        // directories below render as the same `p\u{FFFD}`. If the derivation collapsed them,
        // approving the first would silently approve the second — and the two configs here carry
        // the SAME bytes, so their content hashes match too and nothing downstream would notice.
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt;

        let tmp = TmpDir::new();
        let store = tmp.path().join("store");
        let mut made = Vec::new();
        for raw in [b"p\xff".as_slice(), b"p\xfe".as_slice()] {
            let dir = tmp.path().join(OsStr::from_bytes(raw));
            std::fs::create_dir_all(&dir).unwrap();
            let cfg = dir.join(".sbx.toml");
            std::fs::write(&cfg, b"network = \"none\"\n").unwrap();
            made.push(cfg);
        }
        let (first, second) = (&made[0], &made[1]);
        assert_ne!(first, second, "the two fixtures must be distinct paths");
        assert_eq!(
            first.to_string_lossy(),
            second.to_string_lossy(),
            "the fixture is only meaningful if the two paths collide under a lossy conversion"
        );

        // Refused, and told: this is the one caller that asked for something and did not get it.
        let refused = trust(&store, first).expect_err("a path sbx cannot name is not recorded");
        assert!(
            refused.to_string().contains("not valid UTF-8"),
            "the refusal must name its reason: {refused}"
        );
        // And the verdict for BOTH is the fail-closed one, whichever way the marker went.
        for cfg in [first, second] {
            assert_eq!(
                state(&store, cfg),
                TrustState::Untrusted,
                "{} must not read as trusted",
                cfg.display()
            );
        }
        assert!(
            !store.exists() || std::fs::read_dir(&store).unwrap().next().is_none(),
            "a refused trust must leave no marker behind"
        );
    }

    #[test]
    fn a_recorded_trust_leaves_the_marker_its_record_and_nothing_else() {
        // The marker and the record are written through temporaries and renamed. What a test can
        // hold is the aftermath: the store carries the marker, the record of what it approved and
        // no leftover, so a reader listing it never sees a half-written file, and a failed rename
        // does not accumulate debris.
        let tmp = TmpDir::new();
        let store = tmp.path().join("store");
        let cfg = tmp.path().join(".sbx.toml");
        std::fs::write(&cfg, b"network = \"none\"\n").unwrap();

        trust(&store, &cfg).expect("the fixture path is representable");
        let mut entries: Vec<_> = std::fs::read_dir(&store)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        entries.sort();
        let marker = marker_path(&store, &cfg).expect("a UTF-8 fixture path");
        let marker = marker.file_name().unwrap().to_string_lossy().into_owned();
        assert_eq!(
            entries,
            [marker.clone(), format!("{marker}.approved")],
            "the store should hold the marker and its record alone"
        );
        assert_eq!(state(&store, &cfg), TrustState::Trusted);
    }

    #[test]
    fn untrust_reports_whether_a_marker_existed_and_reverts_to_untrusted() {
        let store = TmpDir::new();
        let proj = TmpDir::new();
        let cfg = proj.join(".sbx.toml");
        std::fs::write(&cfg, b"x = 1\n").unwrap();

        trust(store.path(), &cfg).unwrap();
        assert!(untrust(store.path(), &cfg).unwrap(), "a marker existed");
        assert_eq!(state(store.path(), &cfg), TrustState::Untrusted);
        // a second untrust is a no-op success
        assert!(
            !untrust(store.path(), &cfg).unwrap(),
            "no marker the second time"
        );
    }

    /// A record of approved contents that cannot be removed does not keep the trust it documents:
    /// the marker goes first, so the project is untrusted, and the record left behind is never
    /// read without it.
    #[test]
    fn untrust_revokes_even_when_the_record_of_approved_contents_will_not_go() {
        let store = TmpDir::new();
        let proj = TmpDir::new();
        let cfg = proj.join(".sbx.toml");
        std::fs::write(&cfg, b"x = 1\n").unwrap();
        trust(store.path(), &cfg).unwrap();
        // A non-empty directory where the record belongs, which `remove_file` cannot take.
        let record = approved_path(store.path(), &cfg).expect("a UTF-8 fixture path");
        std::fs::remove_file(&record).unwrap();
        std::fs::create_dir_all(record.join("held")).unwrap();

        assert!(
            untrust(store.path(), &cfg).expect("the revocation itself succeeds"),
            "a marker existed"
        );
        assert_eq!(state(store.path(), &cfg), TrustState::Untrusted);
        assert!(record.exists(), "the record could not be removed");
        assert_eq!(
            approved(store.path(), &cfg),
            None,
            "and it is not read without its marker"
        );

        // The same with a record that can still be read: a record of contents is no approval once
        // its marker is gone.
        trust(store.path(), &cfg).unwrap();
        std::fs::remove_dir_all(&record).ok();
        trust(store.path(), &cfg).unwrap();
        assert!(approved(store.path(), &cfg).is_some(), "a recorded trust");
        std::fs::remove_file(marker_path(store.path(), &cfg).unwrap()).unwrap();
        assert_eq!(approved(store.path(), &cfg), None);
    }

    #[test]
    fn untrust_finds_the_marker_after_the_config_is_deleted() {
        // canonical_string canonicalises the parent and re-appends the file name,
        // so a config present when trusted and gone when untrusted still derives
        // the same marker key.
        let store = TmpDir::new();
        let proj = TmpDir::new();
        let cfg = proj.join(".sbx.toml");
        std::fs::write(&cfg, b"x = 1\n").unwrap();

        trust(store.path(), &cfg).unwrap();
        std::fs::remove_file(&cfg).unwrap();

        assert!(
            untrust(store.path(), &cfg).unwrap(),
            "the marker keyed by the now-deleted config must still be found"
        );
    }

    #[test]
    fn a_symlinked_config_does_not_inherit_the_trust_of_the_file_it_points_at() {
        // The marker key names the directory whose launch the config governs, not wherever the
        // config's final component resolves to. Git records symlinks, so a hostile repository can
        // ship `.sbx.toml` as one pointing at a project the user has already trusted; the safety
        // gate follows it (a symlink's own mode is meaningless on Linux, and the target is a
        // perfectly ordinary user-owned file), so the bytes read — and therefore the content hash —
        // are the trusted project's exactly. Resolving the leaf would make the key the trusted
        // project's too, and the verdict would come back `Trusted`: another project's secrets,
        // egress allowances and binds applied to a cage rooted in the hostile tree.
        let store = TmpDir::new();
        let trusted = TmpDir::new();
        let hostile = TmpDir::new();

        let real = trusted.join(".sbx.toml");
        std::fs::write(&real, b"network = \"allow\"\nbinds = [\"/etc/ssh\"]\n").unwrap();
        trust(store.path(), &real).unwrap();
        assert_eq!(state(store.path(), &real), TrustState::Trusted);

        let planted = hostile.join(".sbx.toml");
        std::os::unix::fs::symlink(&real, &planted).unwrap();
        assert_eq!(
            std::fs::read(&planted).unwrap(),
            std::fs::read(&real).unwrap(),
            "the fixture only bites while both paths read the same bytes"
        );
        assert_eq!(
            state(store.path(), &planted),
            TrustState::Untrusted,
            "a config in a directory that was never trusted must not read as trusted"
        );

        // The two keys are distinct, so blessing the planted one records a second marker rather
        // than overwriting the first: a trust decision belongs to one directory.
        assert_ne!(
            marker_path(store.path(), &real).expect("a UTF-8 fixture path"),
            marker_path(store.path(), &planted).expect("a UTF-8 fixture path"),
            "two directories must not share one trust record"
        );
        trust(store.path(), &planted).unwrap();
        assert_eq!(state(store.path(), &real), TrustState::Trusted);
        assert_eq!(state(store.path(), &planted), TrustState::Trusted);
    }

    #[test]
    fn canonicalize_existing_prefix_resolves_what_exists_and_keeps_what_does_not() {
        // `canonicalize` is all-or-nothing, so on its own it would leave a path naming something
        // not created yet in whatever namespace it is written in. Both callers compare their result
        // against canonicalized paths, so an unresolved one silently matches nothing.
        let tmp = TmpDir::new();
        let real = tmp.join("real");
        std::fs::create_dir_all(&real).unwrap();
        let link = tmp.join("link");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        let canon_real = real.canonicalize().expect("the fixture directory exists");

        // A fully existing path is plain canonicalization.
        assert_eq!(canonicalize_existing_prefix(&link), canon_real);
        // A tail that does not exist yet is re-appended to the resolved prefix, however deep.
        assert_eq!(
            canonicalize_existing_prefix(&link.join("sbx").join("trusted")),
            canon_real.join("sbx").join("trusted")
        );
        // A relative path is still keyed by an absolute one — the empty parent means "here".
        assert!(canonicalize_existing_prefix(Path::new("nowhere-at-all")).is_absolute());
    }

    /// The walk up from `path`, one component taken off per failed `canonicalize`: the reference
    /// [`canonicalize_existing_prefix`] must answer as, by fewer calls.
    fn existing_prefix_by_walking_up(path: &Path) -> PathBuf {
        let dot = Path::new(".");
        let mut missing: Vec<&OsStr> = Vec::new();
        let mut cursor = if path.as_os_str().is_empty() {
            dot
        } else {
            path
        };
        loop {
            if let Ok(mut resolved) = cursor.canonicalize() {
                for name in missing.iter().rev() {
                    resolved.push(name);
                }
                return resolved;
            }
            match (cursor.parent(), cursor.file_name()) {
                (Some(parent), Some(name)) => {
                    missing.push(name);
                    cursor = if parent.as_os_str().is_empty() {
                        dot
                    } else {
                        parent
                    };
                }
                _ => return path.to_path_buf(),
            }
        }
    }

    /// The search answers as the walk up does on every shape a path's prefix can take: links, one
    /// whose target climbs, a missing tail, one that climbs out of what is missing, a file with a
    /// child, a directory that cannot be searched, `.` along the way, relative and empty paths.
    #[test]
    fn the_existing_prefix_is_the_one_the_walk_up_finds() {
        use std::os::unix::fs::PermissionsExt as _;
        let tmp = TmpDir::new();
        std::fs::create_dir_all(tmp.join("real/sub")).unwrap();
        std::os::unix::fs::symlink(tmp.join("real"), tmp.join("link")).unwrap();
        std::os::unix::fs::symlink("real/sub/..", tmp.join("climbs")).unwrap();
        std::fs::write(tmp.join("file"), b"x").unwrap();
        std::fs::create_dir(tmp.join("locked")).unwrap();
        std::fs::set_permissions(tmp.join("locked"), std::fs::Permissions::from_mode(0o000))
            .unwrap();
        let base = tmp.path().display().to_string();
        let deep = format!("{base}/real{}", "/a".repeat(64));
        let paths = [
            format!("{base}/link"),
            format!("{base}/link/sbx/trusted"),
            format!("{base}/climbs/sub/x"),
            format!("{base}/missing/a/b"),
            format!("{base}/missing/a/.."),
            format!("{base}/missing/../real"),
            format!("{base}/real/../real/x"),
            format!("{base}/real/sub/.."),
            format!("{base}/file/child"),
            format!("{base}/locked/child"),
            format!("{base}/./real/./x/."),
            deep,
            "/".to_string(),
            "nowhere-at-all/a/b".to_string(),
            "src/nowhere".to_string(),
            String::new(),
        ];
        let answers: Vec<_> = paths
            .iter()
            .map(|p| {
                let p = Path::new(p);
                (
                    canonicalize_existing_prefix(p),
                    existing_prefix_by_walking_up(p),
                )
            })
            .collect();
        std::fs::set_permissions(tmp.join("locked"), std::fs::Permissions::from_mode(0o700))
            .unwrap();
        for (path, (searched, walked)) in paths.iter().zip(answers) {
            assert_eq!(searched, walked, "for {path:?}");
        }
    }

    /// The kernel's resolution of a path follows the links that exist and takes a `..` after a name
    /// that does not as that name's parent, so the answer holds no link and no `..`. A relative
    /// path has no start to resolve from.
    #[test]
    fn a_path_is_resolved_where_the_kernel_resolves_it_absent_names_included() {
        let tmp = TmpDir::new();
        let base = tmp.path().canonicalize().unwrap();
        std::fs::create_dir_all(base.join("proj/s/t")).unwrap();
        std::os::unix::fs::symlink("s/t", base.join("proj/l")).unwrap();
        let rows = [
            (base.join("proj/l/../x"), Some(base.join("proj/s/x"))),
            (base.join("proj/n/../x"), Some(base.join("proj/x"))),
            (base.join("proj/../n/../x"), Some(base.join("x"))),
            (base.join("proj/l/n/../../y"), Some(base.join("proj/s/y"))),
            (PathBuf::from("proj/n/../x"), None),
        ];
        for (path, expected) in rows {
            assert_eq!(kernel_resolution(&path), expected, "{path:?}");
        }
    }

    /// The prefix is searched for, not walked up to: a path with two thousand missing components
    /// costs a few resolutions, not one per component.
    #[test]
    fn the_existing_prefix_costs_a_resolution_per_halving() {
        let tmp = TmpDir::new();
        let missing = 2000;
        let path = PathBuf::from(format!("{}{}", tmp.path().display(), "/a".repeat(missing)));
        let mut calls = 0u32;
        let found = resolve_existing_prefix(&path, |prefix| {
            calls += 1;
            prefix.canonicalize().ok()
        });
        assert_eq!(found, existing_prefix_by_walking_up(&path));
        let prefixes = u32::try_from(path.components().count()).unwrap();
        assert!(
            calls <= prefixes.ilog2() + 3,
            "{calls} resolutions for {prefixes} prefixes"
        );
    }

    #[test]
    fn a_malformed_marker_is_changed_not_untrusted() {
        let store = TmpDir::new();
        let proj = TmpDir::new();
        let cfg = proj.join(".sbx.toml");
        std::fs::write(&cfg, b"x = 1\n").unwrap();

        // a marker with only the path line (hash line lost to a truncated write)
        std::fs::create_dir_all(store.path()).unwrap();
        let marker = marker_path(store.path(), &cfg).expect("a UTF-8 fixture path");
        std::fs::write(marker, b"/some/path\n").unwrap();
        assert_eq!(state(store.path(), &cfg), TrustState::Changed);
    }

    /// The path a marker records is the project's to spell, line breaks included, and the hash
    /// after it is the one that was approved. A directory name carrying the hash of other bytes,
    /// between two line breaks, must not stand in for it: those bytes were never shown to anyone.
    #[test]
    fn a_line_break_in_the_path_does_not_stand_in_for_the_approved_hash() {
        let store = TmpDir::new();
        let proj = TmpDir::new();
        let unseen = b"[network]\nmode = \"allow\"\n";
        let dir = proj.join(&format!("p\n{}\nq", content_hash(unseen, &[])));
        std::fs::create_dir(&dir).unwrap();
        let cfg = dir.join(".sbx.toml");
        std::fs::write(&cfg, b"[env]\nX = \"1\"\n").unwrap();
        trust(store.path(), &cfg).unwrap();
        assert_eq!(
            state(store.path(), &cfg),
            TrustState::Trusted,
            "the approved bytes"
        );
        std::fs::write(&cfg, unseen).unwrap();
        assert_eq!(
            state(store.path(), &cfg),
            TrustState::Changed,
            "bytes never approved"
        );
    }

    /// A marker that is there and cannot be read is a recorded trust like a malformed one, so it
    /// reads `Changed`: bytes that are not text, and, where this process is refused the read, a
    /// marker of mode `000`.
    #[test]
    fn an_unreadable_marker_is_changed_not_untrusted() {
        use std::os::unix::fs::PermissionsExt;
        let store = TmpDir::new();
        let proj = TmpDir::new();
        let cfg = proj.join(".sbx.toml");
        std::fs::write(&cfg, b"x = 1\n").unwrap();
        trust(store.path(), &cfg).unwrap();
        let marker = marker_path(store.path(), &cfg).expect("a UTF-8 fixture path");

        let recorded = std::fs::read(&marker).unwrap();
        std::fs::write(&marker, b"\xff\xfe not text\n").unwrap();
        assert_eq!(state(store.path(), &cfg), TrustState::Changed);
        std::fs::write(&marker, &recorded).unwrap();
        assert_eq!(state(store.path(), &cfg), TrustState::Trusted);

        std::fs::set_permissions(&marker, std::fs::Permissions::from_mode(0o000)).unwrap();
        let refused = std::fs::read(&marker).is_err();
        let verdict = state(store.path(), &cfg);
        std::fs::set_permissions(&marker, std::fs::Permissions::from_mode(0o600)).unwrap();
        if refused {
            assert_eq!(verdict, TrustState::Changed);
        } else {
            skip_incapable!("skipping the marker of mode 000: this user reads it regardless");
        }
    }

    /// A sops file the approved config named, gone together with a config that can no longer be
    /// read or is gone itself, is refused rather than read as absent: what the config named cannot
    /// be checked, and the project was approved. A project never approved still reads it as absent.
    #[test]
    fn a_named_sops_file_gone_with_its_config_is_not_read_as_absent() {
        use std::os::unix::fs::PermissionsExt;
        for shape in ["unreadable", "deleted"] {
            let store = TmpDir::new();
            let proj = TmpDir::new();
            let cfg = proj.join(".sbx.toml");
            std::fs::write(&cfg, b"x = \"sops://s.enc.yaml#k\"\n").unwrap();
            std::fs::write(proj.join("s.enc.yaml"), b"k: ENC[...]\n").unwrap();
            trust(store.path(), &cfg).unwrap();
            std::fs::remove_file(proj.join("s.enc.yaml")).unwrap();
            if shape == "unreadable" {
                std::fs::set_permissions(&cfg, std::fs::Permissions::from_mode(0o000)).unwrap();
            } else {
                std::fs::remove_file(&cfg).unwrap();
            }
            let refused = std::fs::read(&cfg).is_err();
            let removed = sops_removed_since_approval(
                Some(store.path()),
                proj.path(),
                Path::new("s.enc.yaml"),
            );
            if shape == "unreadable" {
                std::fs::set_permissions(&cfg, std::fs::Permissions::from_mode(0o600)).unwrap();
            }
            if refused {
                let e = removed.expect_err("the removal must not read as an absence");
                assert_eq!(
                    e.kind(),
                    io::ErrorKind::PermissionDenied,
                    "the config {shape}"
                );
                // A config that is gone cannot be re-approved; its stale marker is lifted with
                // `sbx untrust`, which is what the refusal must point at.
                assert_eq!(
                    e.to_string().contains("sbx untrust"),
                    shape == "deleted",
                    "the config {shape}: {e}"
                );
            } else {
                skip_incapable!("skipping the {shape} config: this user reads it regardless");
            }
        }

        // Never approved: there is no approval for the absence to undo.
        let store = TmpDir::new();
        let proj = TmpDir::new();
        let removed =
            sops_removed_since_approval(Some(store.path()), proj.path(), Path::new("s.enc.yaml"));
        assert!(removed.is_ok(), "{removed:?}");
    }

    #[test]
    fn trust_refuses_a_world_writable_config() {
        use std::os::unix::fs::PermissionsExt;
        let store = TmpDir::new();
        let proj = TmpDir::new();
        let cfg = proj.join(".sbx.toml");
        std::fs::write(&cfg, b"x = 1\n").unwrap();
        std::fs::set_permissions(&cfg, std::fs::Permissions::from_mode(0o666)).unwrap();

        assert!(
            trust(store.path(), &cfg).is_err(),
            "must not trust a world-writable file"
        );
        assert_eq!(state(store.path(), &cfg), TrustState::Untrusted);
    }

    /// One mise input `(filename, bytes)` for the `content_hash` tests.
    fn mise(bytes: &[u8]) -> Vec<(String, Vec<u8>)> {
        vec![(".mise.toml".to_string(), bytes.to_vec())]
    }

    #[test]
    fn content_hash_without_a_mise_file_equals_hashing_the_sbx_file() {
        // A project that never had a mise file keeps a marker byte-identical to the
        // single-file hash, so no existing trust churns when the mise path lands.
        assert_eq!(content_hash(b"a = 1\n", &[]), hash_bytes(b"a = 1\n"));
    }

    #[test]
    fn content_hash_with_a_mise_file_differs_and_is_unambiguous() {
        // Folding a mise file in changes the hash...
        assert_ne!(
            content_hash(b"sbx", &mise(b"mise")),
            content_hash(b"sbx", &[])
        );
        // ...and the framing is unambiguous: shifting a byte across the sbx/mise
        // boundary (a bare concatenation would collide here) hashes distinctly.
        assert_ne!(
            content_hash(b"ab", &mise(b"c")),
            content_hash(b"a", &mise(b"bc"))
        );
        // Editing the mise file alone changes the hash.
        assert_ne!(
            content_hash(b"sbx", &mise(b"v1")),
            content_hash(b"sbx", &mise(b"v2"))
        );
        // The filename is bound in: the same bytes under a different candidate name
        // hash distinctly, so moving an entry between files re-arms.
        assert_ne!(
            content_hash(b"sbx", &[(".mise.toml".into(), b"x".to_vec())]),
            content_hash(b"sbx", &[("mise.toml".into(), b"x".to_vec())])
        );
    }

    /// What a trust would cover is held to what the gate judged, file by file: one more, one with
    /// other bytes or one that is gone while the config still names it is told. One the config
    /// names no more is let go.
    #[test]
    fn a_trust_covers_the_files_the_gate_judged_and_no_other() {
        let config = Path::new("/project/.sbx.toml");
        let files = |list: &[(&str, &str)]| -> TrustInputs {
            let owned = |(tag, bytes): &(&str, &str)| (tag.to_string(), bytes.as_bytes().to_vec());
            list.iter().map(owned).collect()
        };
        let lists = "mise_files = [\"dev.toml\"]\nenv.K = \"sops://s.yaml#k\"\n";
        type Files<'a> = &'a [(&'a str, &'a str)];
        let (one, both): (Files, Files) = (
            &[("mise.toml", "1")],
            &[("mise.toml", "1"), ("dev.toml", "1"), ("sops:s.yaml", "1")],
        );
        let cases: [(&str, Files, Files, Option<&str>); 10] = [
            ("", &[], &[], None),
            (lists, both, both, None),
            (lists, &[both[1], both[0], both[2]], both, None),
            (lists, both, one, Some("`dev.toml`, which is no part")),
            (lists, both, &both[..2], Some("`s.yaml`, which is no part")),
            ("", &[("mise.toml", "2")], one, Some("`mise.toml` changed")),
            ("", one, both, None),
            ("", &[], one, Some("`mise.toml` is gone")),
            (lists, &both[..2], both, Some("`s.yaml` is gone")),
            (lists, &[both[0], both[2]], both, Some("`dev.toml` is gone")),
        ];
        for (text, now, judged, why) in cases {
            let got = unjudged(config, text.as_bytes(), &files(now), &files(judged));
            match why {
                None => assert_eq!(got, None, "{now:?} over {judged:?}"),
                Some(why) => assert!(got.as_ref().is_some_and(|got| got.contains(why)), "{got:?}"),
            }
        }
    }

    /// The files a `.sbx.toml` adds for mise are read from its top-level `mise_files`, in the order
    /// written. An entry that cannot be such a file is refused by name, with why; a value the
    /// schema drops whole (not a list of strings) adds nothing and is the schema's to report.
    #[test]
    fn the_mise_files_a_config_adds_are_read_and_held_to_a_shape() {
        let read = |text: &str| declared_mise_files(text.as_bytes());
        assert_eq!(read(""), (Vec::new(), Vec::new()));
        let (names, refused) =
            read("mise_files = [\"mise.dev.toml\", \"mise/conf.d/x.toml\", \".a/b.toml\"]\n");
        assert_eq!(names, ["mise.dev.toml", "mise/conf.d/x.toml", ".a/b.toml"]);
        assert!(refused.is_empty(), "{refused:?}");
        for value in ["\"mise.dev.toml\"", "[\"a.toml\", 1]", "{ a = \"b.toml\" }"] {
            assert_eq!(
                read(&format!("mise_files = {value}\n")),
                (Vec::new(), Vec::new())
            );
        }
        assert_eq!(
            read("[env]\nmise_files = [\"a.toml\"]\n").0,
            Vec::<String>::new()
        );
        for (name, why) in [
            ("/etc/x.toml", "only descends"),
            ("../x.toml", "only descends"),
            ("./x.toml", "only descends"),
            ("a/../x.toml", "only descends"),
            ("a/", "only descends"),
            ("", "only descends"),
            ("a:b.toml", "separated by `:`"),
            ("*.toml", "no pattern"),
            ("conf.d/[ab].toml", "no pattern"),
            ("a\nsbx b.toml", "control character"),
            ("mise.dev.json", "a `.toml` file"),
            (".sbx.toml", "sbx's own config"),
            ("mise.toml", "already reads it"),
            (".config/mise/config.toml", "already reads it"),
        ] {
            let quoted = toml::Value::String(name.to_string());
            let (names, refused) = read(&format!("mise_files = [{quoted}]\n"));
            assert!(names.is_empty(), "{name:?}: {names:?}");
            assert!(
                matches!(refused.as_slice(), [line] if line.contains(why) && !line.contains('\n')),
                "{name:?}: {refused:?}"
            );
        }
        let twice = read("mise_files = [\"a.toml\", \"a.toml\"]\n");
        assert_eq!(twice.0, ["a.toml"]);
        assert!(twice.1[0].contains("named twice"), "{twice:?}");
        let many: Vec<String> = (0..17).map(|n| format!("\"f{n}.toml\"")).collect();
        let (names, refused) = read(&format!("mise_files = [{}]\n", many.join(", ")));
        assert_eq!(names.len(), 16);
        assert!(
            matches!(refused.as_slice(), [line] if line.contains("`f16.toml`")),
            "{refused:?}"
        );

        // Past the first refusals the others are counted, whatever each is refused for.
        for (refusals, more) in [
            (16, None),
            (17, Some("1 more ")),
            (4_000, Some("3984 more ")),
        ] {
            let entries = "\"\", ".repeat(refusals);
            let (names, refused) = read(&format!("mise_files = [{entries}\"a.toml\"]\n"));
            assert_eq!(names, ["a.toml"]);
            let (said, counted) = refused.split_at(16);
            assert!(said.iter().all(|line| line.contains("only descends")));
            let counted: Vec<bool> = (counted.iter())
                .map(|line| more.is_some_and(|more| line.starts_with(more)))
                .collect();
            assert_eq!(counted, vec![true; more.iter().len()], "{refusals}");
        }
    }

    /// A file the config adds is part of what its trust covers when it is there and stays in the
    /// project: hashed after the fixed names, so an edit to it re-arms the gate, and named beside
    /// them. One that is absent, or that resolves out of the project through a link, is not read.
    #[test]
    fn a_mise_file_the_config_adds_is_covered_by_its_trust() {
        let (store, proj, outside) = (TmpDir::new(), TmpDir::new(), TmpDir::new());
        let cfg = proj.join(".sbx.toml");
        let config = b"mise_files = [\"mise.dev.toml\", \"gone.toml\", \"out.toml\"]\n";
        std::fs::write(&cfg, config).unwrap();
        std::fs::write(proj.join("mise.toml"), b"[tools]\n").unwrap();
        std::fs::write(proj.join("mise.dev.toml"), b"[env]\nA = \"1\"\n").unwrap();
        std::fs::write(outside.join("out.toml"), b"[env]\nB = \"1\"\n").unwrap();
        std::os::unix::fs::symlink(outside.join("out.toml"), proj.join("out.toml")).unwrap();

        let files = mise_files_for(&cfg, config);
        assert_eq!(files, [proj.join("mise.toml"), proj.join("mise.dev.toml")]);
        assert!(mise_files_for(&cfg, &[]) == [proj.join("mise.toml")]);
        let inputs = mise_inputs_for(&cfg, config).unwrap();
        assert_eq!(declared_in(&inputs), ["mise.dev.toml"]);
        let fixed = [TOOL_VERSIONS_NAME, "mise.toml", ".config/mise/config.toml"];
        let fixed: Vec<(String, Vec<u8>)> = fixed
            .iter()
            .map(|name| (name.to_string(), Vec::new()))
            .collect();
        assert!(
            declared_in(&fixed).is_empty(),
            "a fixed name is not one a config adds"
        );
        // Spelled through a link to the project, as a relative path or a linked checkout spells
        // it, the config adds the same file: the verdict a launch computes and the one `sbx trust`
        // records are over one set of files whatever the spelling.
        let linked = outside.join("linked");
        std::os::unix::fs::symlink(proj.path(), &linked).unwrap();
        let through = mise_files_for(&linked.join(".sbx.toml"), config);
        assert_eq!(
            through,
            [linked.join("mise.toml"), linked.join("mise.dev.toml")]
        );

        trust(store.path(), &cfg).unwrap();
        assert_eq!(admission(store.path(), &cfg).state, TrustState::Trusted);
        std::fs::write(proj.join("mise.dev.toml"), b"[env]\nA = \"2\"\n").unwrap();
        assert_eq!(admission(store.path(), &cfg).state, TrustState::Changed);
    }

    /// A project file mise reads by default is either covered by the trust hash or named as one the
    /// cage's mise is kept off: the fixed names, and every `.toml` of the three directories. A
    /// covered file, another kind of file and an environment's file are not named.
    #[test]
    fn a_mise_file_the_trust_hash_leaves_out_is_named() {
        let left_out = [
            "mise/config.local.toml",
            ".mise/config.local.toml",
            ".config/mise/config.local.toml",
            ".config/mise.local.toml",
            ".config/mise/mise.toml",
            ".config/mise/mise.local.toml",
            "mise/conf.d/b.toml",
            ".mise/conf.d/b.toml",
            ".config/mise/conf.d/b.toml",
        ];
        let write = |dir: &Path, name: &str| {
            let file = dir.join(name);
            std::fs::create_dir_all(file.parent().unwrap()).unwrap();
            std::fs::write(file, "").unwrap();
        };
        for name in left_out {
            let dir = TmpDir::new();
            write(dir.path(), name);
            assert_eq!(uncovered_mise_files(dir.path(), &[]), [name]);
            let added = [name.to_string()];
            assert!(
                uncovered_mise_files(dir.path(), &added).is_empty(),
                "{name}"
            );
            assert!(
                mise_files_for(&dir.path().join(".sbx.toml"), &[]).is_empty(),
                "{name}"
            );
        }
        let dir = TmpDir::new();
        assert!(uncovered_mise_files(dir.path(), &[]).is_empty());
        for name in MISE_CONFIG_NAMES {
            write(dir.path(), name);
        }
        for name in [
            "mise.prod.toml",
            "mise/conf.d/README.md",
            "mise/conf.d/b.toml",
            "mise/conf.d/a.toml",
        ] {
            write(dir.path(), name);
        }
        assert_eq!(
            uncovered_mise_files(dir.path(), &[]),
            ["mise/conf.d/a.toml", "mise/conf.d/b.toml"]
        );
    }

    #[test]
    fn mise_files_for_discovers_every_candidate_in_precedence_order() {
        let proj = TmpDir::new();
        let cfg = proj.join(".sbx.toml");
        assert!(mise_files_for(&cfg, &[]).is_empty(), "no mise file yet");

        // the lowest-precedence name alone is found
        std::fs::write(proj.join(".tool-versions"), b"").unwrap();
        assert_eq!(mise_files_for(&cfg, &[]), vec![proj.join(".tool-versions")]);

        // every same-directory candidate is returned, highest precedence first —
        // none is dropped, so a tool or env entry in any of them is hashed. Three sit in a
        // subdirectory of the project, which mise reads the same way it reads the top-level ones.
        for dir in [".config/mise", ".mise", "mise"] {
            std::fs::create_dir_all(proj.join(dir)).unwrap();
        }
        for name in [
            "mise.toml",
            ".mise.toml",
            "mise.local.toml",
            ".mise.local.toml",
            "mise/config.toml",
            ".mise/config.toml",
            ".config/mise.toml",
            ".config/mise/config.toml",
        ] {
            std::fs::write(proj.join(name), b"").unwrap();
        }
        assert_eq!(
            mise_files_for(&cfg, &[]),
            vec![
                proj.join(".mise.local.toml"),
                proj.join("mise.local.toml"),
                proj.join(".mise.toml"),
                proj.join("mise.toml"),
                proj.join("mise/config.toml"),
                proj.join(".mise/config.toml"),
                proj.join(".config/mise.toml"),
                proj.join(".config/mise/config.toml"),
                proj.join(".tool-versions"),
            ]
        );
    }

    #[test]
    fn a_mise_file_in_a_subdirectory_re_arms_the_gate_like_a_top_level_one() {
        // The five names the set did not carry. mise reads them from the project directory the
        // same way it reads `mise.toml`, so a `[tools]`, an `[env]` or a `_.source` in one of them
        // steers what the cage runs — and a marker that does not cover them says the project is
        // unchanged while that file says something new. The four the set already carried are the
        // witness: they are edited in the same loop, and they re-arm.
        for name in [
            ".mise.local.toml",
            "mise/config.toml",
            ".mise/config.toml",
            ".config/mise.toml",
            ".config/mise/config.toml",
            // the witnesses
            "mise.local.toml",
            ".mise.toml",
            "mise.toml",
            ".tool-versions",
        ] {
            let store = TmpDir::new();
            let proj = TmpDir::new();
            let cfg = proj.join(".sbx.toml");
            std::fs::write(&cfg, b"x = 1\n").unwrap();
            if let Some(parent) = std::path::Path::new(name).parent()
                && !parent.as_os_str().is_empty()
            {
                std::fs::create_dir_all(proj.path().join(parent)).unwrap();
            }
            std::fs::write(proj.join(name), b"[env]\nA = \"1\"\n").unwrap();

            trust(store.path(), &cfg).unwrap();
            assert_eq!(state(store.path(), &cfg), TrustState::Trusted, "{name}");

            std::fs::write(proj.join(name), b"[env]\nA = \"2\"\n").unwrap();
            assert_eq!(
                state(store.path(), &cfg),
                TrustState::Changed,
                "editing {name} must re-arm the gate"
            );
        }
    }

    #[test]
    fn two_mise_files_named_config_toml_are_told_apart_by_the_hash() {
        // `.mise/config.toml` and `.config/mise/config.toml` share a filename. The framing tags
        // each part, so tagging by filename would give the two the same tag and let their contents
        // be swapped under one marker.
        let proj = TmpDir::new();
        let cfg = proj.join(".sbx.toml");
        std::fs::write(&cfg, b"x = 1\n").unwrap();
        std::fs::create_dir_all(proj.join(".mise")).unwrap();
        std::fs::create_dir_all(proj.join(".config/mise")).unwrap();
        std::fs::write(proj.join(".mise/config.toml"), b"a\n").unwrap();
        std::fs::write(proj.join(".config/mise/config.toml"), b"b\n").unwrap();
        let before = content_hash(b"x = 1\n", &mise_inputs_for(&cfg, &[]).unwrap());

        // Swap the two bodies: the set of (name, bytes) pairs is different, so the hash must be.
        std::fs::write(proj.join(".mise/config.toml"), b"b\n").unwrap();
        std::fs::write(proj.join(".config/mise/config.toml"), b"a\n").unwrap();
        let after = content_hash(b"x = 1\n", &mise_inputs_for(&cfg, &[]).unwrap());
        assert_ne!(before, after, "the two files are told apart by their tag");

        let tags: Vec<String> = mise_inputs_for(&cfg, &[])
            .unwrap()
            .into_iter()
            .map(|(n, _)| n)
            .collect();
        assert_eq!(tags, vec![".mise/config.toml", ".config/mise/config.toml"]);
    }

    #[test]
    fn editing_the_idiomatic_or_local_files_re_arms_the_gate() {
        // The idiomatic and the local files must re-arm trust on an edit just like the canonical
        // config files do, so a tool pinned in `.tool-versions` or an env override in
        // `mise.local.toml` cannot change unnoticed under a stale marker.
        for name in ["mise.local.toml", ".tool-versions"] {
            let store = TmpDir::new();
            let proj = TmpDir::new();
            let cfg = proj.join(".sbx.toml");
            std::fs::write(&cfg, b"x = 1\n").unwrap();
            std::fs::write(proj.join(name), b"node 20\n").unwrap();

            trust(store.path(), &cfg).unwrap();
            assert_eq!(state(store.path(), &cfg), TrustState::Trusted, "{name}");

            std::fs::write(proj.join(name), b"node 22\n").unwrap();
            assert_eq!(
                state(store.path(), &cfg),
                TrustState::Changed,
                "editing {name} must re-arm the gate"
            );
        }
    }

    #[test]
    fn editing_any_candidate_mise_file_re_arms_even_a_lower_precedence_one() {
        // The direnv superset: trust folds in *every* candidate, so a tool entry in a
        // lower-precedence file cannot be edited without re-arming the gate.
        let store = TmpDir::new();
        let proj = TmpDir::new();
        let cfg = proj.join(".sbx.toml");
        std::fs::write(&cfg, b"x = 1\n").unwrap();
        std::fs::write(proj.join(".mise.toml"), b"[tools]\na = \"1\"\n").unwrap();
        std::fs::write(proj.join("mise.toml"), b"[tools]\nb = \"1\"\n").unwrap();

        trust(store.path(), &cfg).unwrap();
        assert_eq!(state(store.path(), &cfg), TrustState::Trusted);

        std::fs::write(proj.join("mise.toml"), b"[tools]\nb = \"2\"\n").unwrap();
        assert_eq!(
            state(store.path(), &cfg),
            TrustState::Changed,
            "editing a lower-precedence candidate must still re-arm"
        );
    }

    #[test]
    fn a_mise_file_folds_into_trust_and_editing_either_file_re_arms() {
        let store = TmpDir::new();
        let proj = TmpDir::new();
        let cfg = proj.join(".sbx.toml");
        let mise = proj.join(".mise.toml");
        std::fs::write(&cfg, b"x = 1\n").unwrap();
        std::fs::write(&mise, b"[tools]\nnode = \"20\"\n").unwrap();

        trust(store.path(), &cfg).unwrap();
        assert_eq!(state(store.path(), &cfg), TrustState::Trusted);

        // editing the mise file re-arms the gate, just like editing the .sbx.toml
        std::fs::write(&mise, b"[tools]\nnode = \"22\"\n").unwrap();
        assert_eq!(state(store.path(), &cfg), TrustState::Changed);

        trust(store.path(), &cfg).unwrap();
        assert_eq!(state(store.path(), &cfg), TrustState::Trusted);

        // editing the .sbx.toml re-arms it too
        std::fs::write(&cfg, b"x = 2\n").unwrap();
        assert_eq!(state(store.path(), &cfg), TrustState::Changed);
    }

    #[test]
    fn adding_or_removing_a_mise_file_re_arms_a_trusted_project() {
        let store = TmpDir::new();
        let proj = TmpDir::new();
        let cfg = proj.join(".sbx.toml");
        let mise = proj.join(".mise.toml");
        std::fs::write(&cfg, b"x = 1\n").unwrap();

        // trusted with no mise file
        trust(store.path(), &cfg).unwrap();
        assert_eq!(state(store.path(), &cfg), TrustState::Trusted);

        // adding one re-arms (the trusted surface grew)
        std::fs::write(&mise, b"[tools]\nnode = \"20\"\n").unwrap();
        assert_eq!(state(store.path(), &cfg), TrustState::Changed);

        // trusting both, then removing the mise file re-arms again (the surface shrank)
        trust(store.path(), &cfg).unwrap();
        assert_eq!(state(store.path(), &cfg), TrustState::Trusted);
        std::fs::remove_file(&mise).unwrap();
        assert_eq!(state(store.path(), &cfg), TrustState::Changed);
    }

    #[test]
    fn a_world_writable_mise_file_is_refused_and_never_trusted() {
        use std::os::unix::fs::PermissionsExt;
        let store = TmpDir::new();
        let proj = TmpDir::new();
        let cfg = proj.join(".sbx.toml");
        let mise = proj.join(".mise.toml");
        std::fs::write(&cfg, b"x = 1\n").unwrap();
        std::fs::write(&mise, b"[tools]\nnode = \"20\"\n").unwrap();
        std::fs::set_permissions(&mise, std::fs::Permissions::from_mode(0o666)).unwrap();

        // an unsafe companion file blocks recording trust...
        assert!(
            trust(store.path(), &cfg).is_err(),
            "must not trust a project whose mise file is world-writable"
        );
        // ...and is never reported Trusted even if the .sbx.toml was trusted earlier
        // (here it was not), failing closed on the unverifiable file.
        assert_eq!(state(store.path(), &cfg), TrustState::Untrusted);
    }

    /// An approved project whose covered file becomes one the safety gate refuses reads
    /// `Changed`, the verdict a launch stops on, never `Untrusted`, which would run the next launch
    /// under the layers below. Both the file the cage can create (a mise file absent at launch)
    /// and the one it can rewrite in place (a sops file the config names) are exercised.
    #[test]
    fn an_approved_project_whose_covered_file_turns_unsafe_reads_changed() {
        use std::os::unix::fs::PermissionsExt;
        let world_writable = std::fs::Permissions::from_mode(0o666);

        let store = TmpDir::new();
        let proj = TmpDir::new();
        let cfg = proj.join(".sbx.toml");
        std::fs::write(&cfg, b"network = \"none\"\n").unwrap();
        trust(store.path(), &cfg).unwrap();
        let tool_versions = proj.join(".tool-versions");
        std::fs::write(&tool_versions, b"node 20\n").unwrap();
        std::fs::set_permissions(&tool_versions, world_writable.clone()).unwrap();
        assert_eq!(state(store.path(), &cfg), TrustState::Changed);
        assert_eq!(
            unverifiable_verdict(store.path(), &cfg),
            TrustState::Changed
        );

        let store = TmpDir::new();
        let proj = TmpDir::new();
        let cfg = proj.join(".sbx.toml");
        let sops = proj.join("s.enc.yaml");
        std::fs::write(&cfg, b"x = \"sops://s.enc.yaml#k\"\n").unwrap();
        std::fs::write(&sops, b"k: ENC[...]\n").unwrap();
        trust(store.path(), &cfg).unwrap();
        assert_eq!(state(store.path(), &cfg), TrustState::Trusted);
        std::fs::set_permissions(&sops, world_writable).unwrap();
        assert_eq!(state(store.path(), &cfg), TrustState::Changed);
    }

    /// The same holds for the config itself: an approved `.sbx.toml` the safety gate now refuses
    /// reads `Changed`, as a launch treats it (the loader refuses a config it cannot read), and not
    /// `Untrusted`, which reads as a project that was never approved.
    #[test]
    fn an_approved_config_that_turns_unsafe_reads_changed() {
        use std::os::unix::fs::PermissionsExt;
        let store = TmpDir::new();
        let proj = TmpDir::new();
        let cfg = proj.join(".sbx.toml");
        std::fs::write(&cfg, b"network = \"none\"\n").unwrap();
        trust(store.path(), &cfg).unwrap();
        assert_eq!(state(store.path(), &cfg), TrustState::Trusted);
        std::fs::set_permissions(&cfg, std::fs::Permissions::from_mode(0o666)).unwrap();
        assert_eq!(state(store.path(), &cfg), TrustState::Changed);
        let judged = admission(store.path(), &cfg);
        assert_eq!(
            (judged.state, judged.inputs, judged.read),
            (TrustState::Changed, Vec::new(), ConfigRead::Unreadable),
            "the write gate reads the same verdict, and still holds nothing it could bless"
        );
    }

    #[test]
    fn a_recorded_trust_keeps_the_bytes_it_approved_and_untrust_drops_them() {
        let tmp = TmpDir::new();
        let store = tmp.path().join("store");
        let cfg = tmp.path().join(".sbx.toml");
        std::fs::write(&cfg, b"binds = [\"/srv/a\"]\n").unwrap();
        std::fs::write(tmp.path().join("mise.toml"), b"[tools]\nnode = \"22\"\n").unwrap();

        assert_eq!(
            approved(&store, &cfg),
            None,
            "nothing is recorded before a trust"
        );
        trust(&store, &cfg).unwrap();
        let (sbx, mise) = approved(&store, &cfg).expect("a trust records what it approved");
        assert_eq!(sbx, b"binds = [\"/srv/a\"]\n");
        assert_eq!(
            mise,
            vec![(
                "mise.toml".to_string(),
                b"[tools]\nnode = \"22\"\n".to_vec()
            )]
        );

        // An edit after the trust does not move the record: it is what was approved, not what is.
        std::fs::write(&cfg, b"binds = [\"/srv/b\"]\n").unwrap();
        assert_eq!(approved(&store, &cfg).unwrap().0, b"binds = [\"/srv/a\"]\n");

        assert!(untrust(&store, &cfg).unwrap());
        assert_eq!(
            approved(&store, &cfg),
            None,
            "a revoked trust keeps no record"
        );
    }

    /// A record that ends inside a part is no record. One that ends between its two parts reads
    /// back as the first, whole: nothing in it tells that there was another.
    #[test]
    fn a_record_that_ends_inside_a_part_reads_as_no_record() {
        let mut buf = Vec::new();
        let sbx = b"network = \"none\"\n".to_vec();
        frame(&mut buf, b"sbx.toml", &sbx);
        let between = buf.len();
        frame(&mut buf, b"mise.toml", b"[tools]\n");
        assert_eq!(unframe(&buf).map(|p| p.len()), Some(2));
        for cut in 1..buf.len() {
            let whole = (cut == between).then(|| vec![("sbx.toml".to_string(), sbx.clone())]);
            assert_eq!(unframe(&buf[..cut]), whole, "a record cut at {cut}");
        }
    }

    /// The store is its user's alone, made so with every directory on the way to it, and made so
    /// again where it was found open to others: each marker names a project its user trusts.
    #[test]
    fn the_trust_store_is_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = TmpDir::new();
        let cfg = tmp.join(".sbx.toml");
        std::fs::write(&cfg, b"x = 1\n").unwrap();
        let (made, found) = (tmp.join("state/trusted"), tmp.join("found"));
        std::fs::create_dir(&found).unwrap();
        std::fs::set_permissions(&found, std::fs::Permissions::from_mode(0o755)).unwrap();
        trust(&made, &cfg).unwrap();
        trust(&found, &cfg).unwrap();
        for dir in [made.parent().unwrap(), &made, &found] {
            let mode = std::fs::metadata(dir).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o700, "{}", dir.display());
        }
    }
}

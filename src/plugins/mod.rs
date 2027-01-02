//! Secret-resolver plugin registry.
//!
//! A resolver plugin turns a secret *reference* (`scheme://locator`) into the secret's
//! plaintext, host-side. sbx discovers installed plugins under `<data>/plugins/<name>/`,
//! validates each manifest, and exposes the result as a scheme → plugin map the secret
//! validator consults: a `from = "scheme://…"` whose scheme a plugin claims resolves to a
//! [`ResolverPlugin`] the launcher later runs under least privilege.
//!
//! The registry is **trusted by location**, which rests on the data directory being
//! owner-only: a plugin is installed into `<data>/plugins/`, under a tree the runner keeps
//! `0700`, so a project (which writes only the project directory) cannot plant one. That
//! owner-only guarantee is what the *runner* must establish before it execs a resolver host-side
//! in the trusted computing base; loading a manifest here neither runs nor provisions anything.
//! A project's `.sbx.toml` may only *reference* a scheme; whether it may do so is the existing
//! secret trust gate (an untrusted project's whole `[secret]` section is dropped before any
//! scheme is looked up).
//!
//! Loading is **infallible and fail-closed**: a malformed manifest, an unsupported type, a
//! reserved or ill-formed scheme, or two plugins claiming one scheme drops the offending
//! plugin(s) with a warning — never a failed launch, and never a silently-honored bad plugin.
//! A claimed-twice scheme resolves to *nothing* and every claimant is disabled until one remains;
//! installing is refused on both sides of that state, so the only way to reach it is to place a
//! plugin directory by hand, and the conflict is then reported (not merely warned about) by
//! `sbx plugins list` and `sbx plugins info <scheme>`.
//!
//! The remote signed-store subsystem lives alongside the registry: [`catalogue`] is the
//! offline Ed25519 trust core, and [`stores`] is the impure git-driven fetch/verify/cache
//! shell around it. [`origin`] records where each installed plugin came from, which a manifest
//! (identical whatever the source) cannot say.
//! [`broker`] and [`signer`] hold the two plugin types that are not resolvers: a filter in front
//! of a host resource, and a value-former at an HTTP request's auth point. The registry indexes
//! both by name rather than by scheme, because neither claims a ref namespace.

pub(crate) mod broker;
pub(crate) mod catalogue;
mod gains;
pub(crate) mod origin;
pub(crate) mod programs;
pub(crate) mod signer;
pub(crate) mod stores;

use serde::Deserialize;
use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::path::{Path, PathBuf};

use crate::sandbox::atomicfile::temp_name;

/// The resolver schemes sbx implements itself; a plugin can never claim one of these (the
/// built-in always wins). Kept in sync with [`crate::config`]'s `parse_secret_ref`.
const BUILTIN_SCHEMES: &[&str] = &["env", "file", "sops"];

/// The resolver schemes sbx implements itself — for `sbx plugins`, so a user sees the full
/// namespace and why these can never be a plugin.
pub(crate) fn builtin_schemes() -> &'static [&'static str] {
    BUILTIN_SCHEMES
}

/// The types a manifest may declare, as an error message spells them. Written once because two
/// messages name the set — the one for a `type` that is not a type, and the one for a manifest with
/// no `type` at all — and a list that grew in only one of them would tell half the authors that a
/// type they can use does not exist.
const SUPPORTED_TYPES: &str = "\"resolver\", \"broker\", \"signer\"";

/// What kind of plugin something is, wherever that has to be said: a `plugin.toml` manifest, a
/// signed store catalogue, or a listing. One vocabulary, so a manifest and a catalogue cannot
/// disagree about how a type is spelled, and a new type is added in one place.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum PluginKind {
    /// Turns a `scheme://locator` reference into a secret's plaintext, host-side.
    Resolver,
    /// Stands between the cage and a host resource, ruling on the protocol's messages.
    Broker,
    /// Forms the credential that authenticates one outbound request, at the auth point of a
    /// destination a `[[secret]]` names.
    Signer,
}

/// The grant rules a plugin's **type** imposes, whatever its manifest asked for.
///
/// One definition, because it is applied twice on purpose: once when the manifest is loaded, so a
/// bad declaration is refused with a reason its author can act on, and once at the spawn, where the
/// grant is actually honoured. The load path is the only way a plugin is built today; the spawn is
/// where a second one — a cache, an alternate loader, a regression — would otherwise hand a broker
/// or a signer the host network without anything left to stop it.
///
/// A resolver is unrestricted here by design: reaching a vault over the network is what most of them
/// are for. The two that are restricted hold, or stand in front of, the secret itself.
///
/// This answers what the manifest *declared*. What its grant paths turn out to **be** is the other
/// half of the same rule, and it is asked by [`check_kind_grant_paths`], at the same two sites.
pub(crate) fn check_kind_sandbox(kind: PluginKind, grant: &SandboxGrant) -> Result<(), String> {
    match kind {
        PluginKind::Resolver => Ok(()),
        PluginKind::Broker => broker::check_sandbox(grant),
        PluginKind::Signer => signer::check_sandbox(grant),
    }
}

/// The rule a plugin's **type** imposes on what its grant paths may *be*.
///
/// The companion of [`check_kind_sandbox`], and it exists because that one cannot answer this
/// question: `network`, `state` and `brokers` are fields of the manifest, while a path's file type
/// is a fact about the machine. Applied twice for the reason its companion is: once when the
/// manifest is loaded, so a bad declaration is refused with a reason its author can act on, and
/// once at the spawn, where the grant is honoured and where the variable-valued paths have
/// resolved.
///
/// A broker and a signer stand in front of a credential, and the three grants they are refused all
/// rest on the same premise — the plugin holds nothing that reaches out. A bound **socket** defeats
/// that whatever the manifest declared: read-only governs writes to a filesystem and says nothing
/// about what a connected socket carries, which is the very premise of the `brokers` grant, and
/// `AF_UNIX` crosses an empty network namespace. So does a **FIFO**, and so does the **directory**
/// that holds either: the session bus and the GnuPG agent are each one entry inside one, and a
/// directory grant is that socket grant spelled one level up. What is left is what the field is
/// documented for on these two types: a data file. A resolver is unrestricted, as it is in
/// [`check_kind_sandbox`] and for the same reason — reaching a vault, over a socket or otherwise,
/// is what most of them are for.
///
/// An **absent** path is not a refusal: every grant path is a `--ro-bind-try`, so a path that is
/// not there binds nothing, and refusing here would disagree with the mount over a manifest that is
/// merely portable. Any *other* stat error is a refusal, because it leaves the question unanswered.
///
/// `field` travels with each path so the refusal names the list its author has to edit: two of them
/// arrive here, the manifest's own `allow_paths` and the values `allow_env_paths` resolved to. The
/// second is included because the manifest picks the variable: naming `SSH_AUTH_SOCK` there is the
/// grant `allow_paths` on that socket would have been. The paths sbx itself resolves — a program's
/// binary and the store closure behind it — are not the manifest's to choose and are not held to
/// this rule.
///
/// The check and the bind that follows are not one operation, so a same-uid process could in
/// principle exchange the file in between. Closing that would take binding by descriptor, which the
/// argument list this composes to has no form for; the window is inside the same-uid class sbx
/// already accepts, and the store's own trees are owner-only.
pub(crate) fn check_kind_grant_paths<'a>(
    kind: PluginKind,
    paths: impl IntoIterator<Item = (&'a str, &'a Path)>,
) -> Result<(), String> {
    if matches!(kind, PluginKind::Resolver) {
        return Ok(());
    }
    for (field, path) in paths {
        // The manifest's or the environment's to spell: a line break in it is written out.
        let shown = crate::diag::visible_path(path);
        // Follows, deliberately: bwrap binds what the path resolves to, so a symlink to a socket
        // has to read as the socket it reaches.
        let meta = match std::fs::metadata(path) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => {
                return Err(format!(
                    "a {} plugin's `{field}` entry `{shown}` cannot be examined: {e} — what it is \
                     has to be known before it is bound",
                    kind.token(),
                ));
            }
        };
        if !meta.is_file() {
            return Err(format!(
                "a {} plugin's `{field}` entry `{shown}` is {}, and only a regular file may be \
                 bound into this cage — a socket carries in both directions whatever the mount is \
                 read-only, and a directory grants every socket inside it",
                kind.token(),
                describe_file_type(&meta.file_type())
            ));
        }
    }
    Ok(())
}

/// Name a file type in the voice a refusal uses, so the message says what was found rather than
/// leaving the reader to stat the path themselves.
fn describe_file_type(ft: &std::fs::FileType) -> &'static str {
    use std::os::unix::fs::FileTypeExt as _;
    if ft.is_dir() {
        "a directory"
    } else if ft.is_socket() {
        "a socket"
    } else if ft.is_fifo() {
        "a FIFO"
    } else if ft.is_block_device() {
        "a block device"
    } else if ft.is_char_device() {
        "a character device"
    } else {
        "not a regular file"
    }
}

/// Whether a path climbs with a `..` component. A grant path is judged against sbx's control plane
/// by resolving it as far as it exists, and a `..` behind a component that does not exist stops
/// that walk: the path comes back as written, inside no root component by component, whatever the
/// kernel would make of it once the component appeared. No grant needs one, so a path that has one
/// is refused (a manifest's entry) or dropped (a variable's value) rather than judged.
pub(crate) fn climbs(path: &Path) -> bool {
    path.components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
}

/// Refuse a grant path that names sbx's own control plane, whatever kind of plugin declared it.
///
/// The `state` grant is a boolean and never a path precisely so that a plugin cannot pick a
/// directory: sbx chooses the location, one per plugin, and no plugin reaches another's. That
/// closure is only as good as the *other* list of paths a manifest may write, and `allow_paths` had
/// no denylist while the sibling surface — a project config's `binds` — has one and is held to it.
/// This traverses that same list, [`crate::config::sbx_control_plane_roots`], so the two answer one
/// question once: the data directory (plugin trees and store caches, and every plugin's state
/// beneath it), what stands behind a storage volume, the trust-marker store, and the global-config
/// directory, whose `[plugin.<name>] env` carries other plugins' credentials in the clear because
/// that is what the table is for.
///
/// **Refused, not degraded.** A `binds` entry is forced read-only because a project config is a
/// file the user may not have written; a manifest is a fixed file its author can correct, so the
/// entry is named and the plugin does not run. The mount would be read-only either way, which is
/// why the write side of this was never open — what the refusal closes is the read.
///
/// Each entry is canonicalized the way the roots are ([`crate::trust::canonicalize_existing_prefix`],
/// which resolves as far as the path exists), because a root reached through a symlinked `$HOME`
/// would otherwise pass a plain prefix test.
///
/// `roots` is taken explicitly so the rule is testable without an environment;
/// [`check_grant_control_plane`] is the caller that resolves them.
pub(crate) fn check_grant_control_plane_for<'a>(
    paths: impl IntoIterator<Item = (&'a str, &'a Path)>,
    roots: &[PathBuf],
) -> Result<(), String> {
    for (field, path) in paths {
        // A grant path is the manifest's or the environment's to spell, and a root is a directory
        // the environment names: a line break in either is written out.
        let shown = crate::diag::visible_path(path);
        // Before anything is resolved: a `..` is what can leave the resolution short of the root
        // the kernel reaches, so a path that has one is not judged at all (see [`climbs`]).
        if climbs(path) {
            return Err(format!(
                "an `{field}` entry names `{shown}`, which climbs with `..` — a grant path names \
                 its target directly, so what it reaches is known before it is mounted"
            ));
        }
        let canon = crate::trust::canonicalize_existing_prefix(path);
        if let Some(root) = roots.iter().find(|r| canon.starts_with(r)) {
            return Err(format!(
                "an `{field}` entry names `{shown}`, which is inside sbx's own control plane \
                 `{}` — a plugin's grant does not reach the directory holding the other plugins' \
                 credentials, the store caches, or the trust markers",
                crate::diag::visible_path(root)
            ));
        }
        // The other direction of the same overlap. A grant that *contains* a root reaches it just
        // as surely: `$HOME` is one entry, and the mount it becomes carries the global config's
        // `[plugin.<name>] env`, every plugin's state directory and the trust markers with it. The
        // sibling surface, a project config's `binds`, has always answered both directions.
        if let Some(root) = roots
            .iter()
            .find(|r| r.starts_with(&canon) && r.as_path() != canon)
        {
            return Err(format!(
                "an `{field}` entry names `{shown}`, which contains sbx's own control plane \
                 `{}` — a plugin's grant does not reach the directory holding the other plugins' \
                 credentials, the store caches, or the trust markers, whether it names it or a \
                 parent of it",
                crate::diag::visible_path(root)
            ));
        }
        // The cage's own filesystems. A grant is mounted after them, and bwrap resolves a bind's
        // source in the original root, so naming one replaces what the cage mounted for itself
        // with the host's copy.
        let structural = crate::sandbox::resolver::CAGE_OWN_FILESYSTEMS
            .iter()
            .map(Path::new)
            .find(|m| canon.starts_with(m) || m.starts_with(&canon))
            .or_else(|| {
                let home = Path::new(crate::sandbox::resolver::CAGE_HOME_MOUNT);
                home.starts_with(&canon).then_some(home)
            });
        if let Some(mount) = structural {
            return Err(format!(
                "an `{field}` entry names `{shown}`, which reaches `{}` — the plugin cage mounts \
                 that for itself, and a grant is layered over it, so the bind would give the \
                 plugin the host's copy and every same-uid process's environment and open files \
                 with it",
                mount.display()
            ));
        }
    }
    Ok(())
}

/// [`check_grant_control_plane_for`] against the roots this host resolves to.
pub(crate) fn check_grant_control_plane<'a>(
    paths: impl IntoIterator<Item = (&'a str, &'a Path)>,
) -> Result<(), String> {
    check_grant_control_plane_for(paths, &crate::config::sbx_control_plane_roots())
}

impl PluginKind {
    /// The token a manifest and a catalogue both write.
    pub(crate) fn token(self) -> &'static str {
        match self {
            PluginKind::Resolver => "resolver",
            PluginKind::Broker => "broker",
            PluginKind::Signer => "signer",
        }
    }

    /// Whether this kind claims a `scheme://` namespace. A resolver is *reached* through one; a
    /// broker and a signer are reached by name, so a scheme on either would be read by nothing.
    pub(crate) fn claims_a_scheme(self) -> bool {
        matches!(self, PluginKind::Resolver)
    }

    /// Parse a declared type, naming every kind that exists when it is not one of them.
    pub(crate) fn parse(raw: &str) -> Result<Self, String> {
        match raw {
            "resolver" => Ok(PluginKind::Resolver),
            "broker" => Ok(PluginKind::Broker),
            "signer" => Ok(PluginKind::Signer),
            other => Err(format!(
                "unsupported plugin type `{other}` (supported: {SUPPORTED_TYPES})"
            )),
        }
    }
}

/// Render names as `` `a`, `b`, `c` `` — the one shape every conflict message uses, so a listing
/// and a refusal never disagree about how they spell the plugins to remove. Each name is written
/// out: a directory placed by hand may be named anything, and a line break in one would start a
/// line of its own. So is a backtick, which would end the quotation: what follows it would read as
/// sbx's words, in a terminal and in the console, which draws as code what stands between two.
pub(crate) fn quoted_list(names: &[String]) -> String {
    names
        .iter()
        .map(|n| format!("`{}`", crate::diag::visible(n).replace('`', "\\x60")))
        .collect::<Vec<_>>()
        .join(", ")
}

/// A validated resolver plugin: running `exec` with a `scheme://locator` ref as its single
/// argument prints the secret's plaintext to stdout. The launcher runs it sandboxed per
/// `sandbox`; this declaration carries no secret and is safe to log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ResolverPlugin {
    /// The plugin's name (its directory name), for diagnostics.
    pub(crate) name: String,
    /// The ref scheme this plugin claims — the namespace, unique across the registry.
    pub(crate) scheme: String,
    /// The plugin's own directory, bound read-only into the runner's cage so the executable
    /// (and any sibling helper it ships) is reachable at its real path. Held separately from
    /// `exec` because the manifest's `name` may differ from the directory name, so the directory
    /// cannot be reconstructed from `name`.
    pub(crate) dir: PathBuf,
    /// Absolute path to the executable: the plugin directory joined with the manifest's
    /// (directory-relative, traversal-free) `exec`.
    pub(crate) exec: PathBuf,
    /// The least-privilege grant the runner gives the plugin.
    pub(crate) sandbox: SandboxGrant,
    /// The manifest's declared version, if any. Display-only: sbx never compares or acts on it
    /// (version semantics belong to the plugin store's update mechanism).
    pub(crate) version: Option<String>,
    /// The manifest's one-line description, if any. Display-only.
    pub(crate) description: Option<String>,
    /// What the *host* supplies to this plugin, from a `[plugin.<name>]` table in the global or a
    /// trusted project config. Empty unless one is declared.
    ///
    /// Kept beside the manifest rather than folded into `sandbox`, because the two answer
    /// different questions and must stay legible apart: the grant is what the plugin **asked
    /// for** and was signed with; this is what this machine **answers**. `sbx plugins info`
    /// shows them as separate lines for the same reason.
    pub(crate) host: HostConfig,
}

/// The host's answer to what a plugin's manifest declares: values for the variables it reads, and
/// where to get the programs it runs when this machine does not already have them.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(crate) struct HostConfig {
    /// Values for variables the manifest declares in `allow_env`/`allow_env_paths`, validated
    /// against it: a variable the plugin does not read is refused, not passed. These take
    /// precedence over the same name in sbx's own environment — a config that names a value is
    /// more deliberate than whatever the invoking shell happened to export.
    pub(crate) env: Vec<(String, String)>,
    /// Nixpkgs attributes for programs the manifest declares, as `(program, attribute)`, validated
    /// against it: a program the plugin does not run is refused, and so is any prefix but `nix:`
    /// (the attribute is stored with the prefix removed).
    ///
    /// A *fallback*, consulted only where `PATH` has no answer. What is recorded here is the
    /// intent; the build happens at `sbx plugins install`, which is where a user expects one, and
    /// a launch only ever reads the resulting out-link.
    pub(crate) programs: Vec<(String, String)>,
}

impl ResolverPlugin {
    /// The plugin's on-disk identity: its directory name, which is the token `sbx plugins rm`
    /// takes and the key its origin record is filed under. It may differ from `name` (a
    /// hand-placed tree can declare any manifest `name`), so every message whose remedy is a
    /// command must use this, never `name`. Falls back to `name` only if the directory name is
    /// not UTF-8, which discovery refuses, so a loaded plugin never reaches the fallback.
    pub(crate) fn dir_name(&self) -> &str {
        dir_name_of(&self.dir, &self.name)
    }

    /// Whether the executable would be accepted by the runner at launch: a regular file owned by
    /// us and not writable by group or other. A plugin can pass [`PluginRegistry::load`] (the
    /// manifest is well-formed) yet fail this — so `sbx plugins` surfaces the gap, using the very
    /// check the runner enforces. Returns the refusal reason on failure.
    pub(crate) fn check_exec(&self) -> Result<(), String> {
        check_exec_at(&self.dir, &self.exec)
    }
}

/// A plugin's on-disk identity: the directory name, falling back to the manifest `name` only if
/// it is not UTF-8, which discovery refuses, so a loaded plugin never reaches it. The plugin's
/// origin record and its provisioned programs are filed under it. It is the token `sbx plugins rm`
/// takes only where the command accepts the name at all, so a remedy that names the command spells
/// [`removal_token`]'s answer instead; the manifest `name` may differ from both.
pub(crate) fn dir_name_of<'a>(dir: &'a Path, name: &'a str) -> &'a str {
    dir.file_name().and_then(OsStr::to_str).unwrap_or(name)
}

/// The token `sbx plugins rm` takes for the installed plugin at `dir`, or `None` when it takes
/// none. The command names a plugin by its directory, and takes a name held to the install-name
/// rules ([`validate_install_name`]), which keep out a `-` at the start, read as an option. A
/// tree placed by hand may be named otherwise, and a remedy naming the command for it would fail as
/// well: such a tree is named by its path, written out, instead.
pub(crate) fn removal_token(dir: &Path) -> Option<&str> {
    dir.file_name()
        .and_then(OsStr::to_str)
        .filter(|name| validate_install_name(name).is_ok())
}

/// The way out of a collision with the installed plugin at `dir`, as the clause a refusal ends on:
/// the command where [`removal_token`] finds a token, else the path to remove by hand.
pub(crate) fn removal_remedy(dir: &Path) -> String {
    match removal_token(dir) {
        Some(name) => format!("remove it first with `sbx plugins rm {name}`"),
        None => format!("{} first", by_hand(dir)),
    }
}

/// How the installed plugin at `dir` is removed where a listing shows it as `name` and
/// `sbx plugins rm <name>` would not remove it: the command with the token its directory takes
/// ([`removal_token`]), else its path, written out, to remove by hand. `None` when the directory
/// carries that name and the command takes it, which is every plugin an install placed.
pub(crate) fn listed_removal(dir: &Path, name: &str) -> Option<String> {
    match removal_token(dir) {
        Some(token) if token == name => None,
        Some(token) => Some(format!(
            "remove it with `sbx plugins rm {token}`, the name of its directory"
        )),
        None => Some(by_hand(dir)),
    }
}

/// The way out of a key that `claimants`, directories under `plugins_dir`, all claim, as the clause
/// a refusal ends on: `sbx plugins rm` with their names, and the path, written out, of each one
/// whose name the command does not take ([`removal_token`]), to remove by hand.
fn claimants_remedy(plugins_dir: &Path, claimants: &[String]) -> String {
    let by_hand: Vec<String> = claimants
        .iter()
        .map(|name| plugins_dir.join(name))
        .filter(|dir| removal_token(dir).is_none())
        .map(|dir| crate::diag::visible_path(&dir))
        .collect();
    if by_hand.is_empty() {
        "remove all but one with `sbx plugins rm <name>` first".to_string()
    } else {
        format!(
            "remove all but one first, with `sbx plugins rm <name>`, or by hand for a directory \
             whose name the command does not take: {}",
            by_hand.join(", ")
        )
    }
}

/// The removal of the installed plugin at `dir` by hand, as a clause naming its path, written out,
/// for a directory [`removal_token`] finds no token for.
fn by_hand(dir: &Path) -> String {
    format!(
        "`sbx plugins rm` cannot name its directory, so remove {} by hand",
        crate::diag::visible_path(dir)
    )
}

/// How the programs `[plugin.<name>] programs` configures for the installed plugin at `dir` are
/// built, as the clause that follows "build it": by `sbx plugins upgrade` with the name, which
/// builds them whether or not there is an upgrade, and leaves the plugin and its private state
/// where they are. A tree whose directory no install would have named ([`removal_token`] finds
/// none) is moved out by hand from its path, written out, and installed from where it lands. Moved
/// rather than removed, because it was placed by hand, and may be the only copy there is.
pub(crate) fn rebuild_remedy(dir: &Path) -> String {
    match removal_token(dir) {
        Some(name) => format!("with `sbx plugins upgrade {name}`"),
        None => format!(
            "by moving {} out of the plugins directory by hand, since no install gives a \
             directory that name, then installing the moved copy",
            crate::diag::visible_path(dir)
        ),
    }
}

/// The executable's own metadata, reached from the plugin directory without following a link at
/// any step. `exec` is held to plain components by the manifest's rules, but only lexically: a
/// link as the executable, or as a directory on the way to it, would run a file outside the tree
/// the registry is trusted for, and the cage runs it whenever a grant path reaches the target. An
/// install never places a link, so only a tree placed by hand, or edited since, carries one. The
/// reason names the link by its path inside the plugin, never the executable's: callers name that.
fn exec_metadata(dir: &Path, exec: &Path) -> Result<std::fs::Metadata, String> {
    let rel = exec
        .strip_prefix(dir)
        .map_err(|_| "not inside the plugin's directory".to_string())?;
    let mut at = dir.to_path_buf();
    let mut parts = rel.components().peekable();
    while let Some(part) = parts.next() {
        at.push(part);
        let meta = std::fs::symlink_metadata(&at).map_err(|e| e.to_string())?;
        let last = parts.peek().is_none();
        if meta.file_type().is_symlink() {
            return Err(if last {
                "a symbolic link, which is never followed".to_string()
            } else {
                let link = at.strip_prefix(dir).unwrap_or(&at);
                format!(
                    "reached through the symbolic link `{}`, which is never followed",
                    crate::diag::visible_path(link)
                )
            });
        }
        if last {
            return Ok(meta);
        }
    }
    Err("the plugin's directory itself".to_string())
}

/// Whether an executable would be accepted by a runner: a regular file owned by us, executable by
/// us and not writable by group or other, reached from the plugin's directory `dir` through no link
/// (see [`exec_metadata`]). Shared by every plugin type and by `sbx plugins`, so what a listing
/// flags and what a runner refuses can never disagree.
///
/// The reason carries no path: callers already name the plugin or its executable, so prefixing it
/// here would print the path twice.
pub(crate) fn check_exec_at(dir: &Path, exec: &Path) -> Result<(), String> {
    use std::os::unix::fs::MetadataExt;
    let meta = exec_metadata(dir, exec)?;
    // SAFETY: `geteuid` has no pointer argument and no failure mode; it reads the effective uid
    // `verdict_exec` compares the executable's owner to.
    let euid = unsafe { libc::geteuid() };
    verdict_exec(meta.mode(), meta.uid(), euid)
}

/// Whether a *source* executable may be copied in: a regular file we own, that no other user can
/// rewrite and that someone may execute. Deliberately weaker than [`verdict_exec`], which governs
/// the artifact about to run — a checkout under `umask 002` is group-writable, and refusing that
/// would make a plugin uninstallable from its own repository, while the copy that is actually
/// executed is placed `0755` under an owner-only tree.
fn verdict_source(dir: &Path, exec: &Path) -> Result<(), String> {
    use std::os::unix::fs::MetadataExt;
    // A path under the source the user named: a line break in it is written out.
    let shown = crate::diag::visible_path(exec);
    let meta = exec_metadata(dir, exec)
        .map_err(|why| format!("cannot use the plugin's executable {shown}: {why}"))?;
    // SAFETY: no argument, nothing mutated — `geteuid` reads this process's own effective uid, the
    // one the source executable's ownership is checked against below.
    let euid = unsafe { libc::geteuid() };
    if meta.mode() & libc::S_IFMT != libc::S_IFREG {
        return Err(format!(
            "the plugin's executable {shown} is not a regular file"
        ));
    }
    if meta.uid() != euid {
        return Err(format!(
            "the plugin's executable {shown} is owned by uid {}, expected {euid}",
            meta.uid()
        ));
    }
    if meta.mode() & 0o002 != 0 {
        return Err(format!(
            "the plugin's executable {shown} is writable by anyone — `chmod o-w {shown}` before \
             installing"
        ));
    }
    // Any bit will do, as it does for the copy ([`copy_file`]), which is placed with all three.
    if meta.mode() & 0o111 == 0 {
        return Err(format!(
            "the plugin's executable {shown} may not be executed — `chmod u+x {shown}` before \
             installing"
        ));
    }
    Ok(())
}

/// Pure ownership/mode decision for a plugin executable, shared by the runner (which refuses to
/// launch a failing one) and `sbx plugins` (which flags it). Refuses a non-regular file, one not
/// owned by us, one writable by group or other — stricter than the config-file safety gate,
/// because this is code about to run in the trusted computing base — or one we may not execute,
/// which would fail at the exec with nothing to say which program it was. Split from the I/O so the
/// foreign-owner branch is unit-testable without a file owned by another uid.
pub(crate) fn verdict_exec(mode: u32, file_uid: u32, euid: u32) -> Result<(), String> {
    if mode & libc::S_IFMT != libc::S_IFREG {
        return Err("not a regular file".to_string());
    }
    if file_uid != euid {
        return Err(format!("owned by uid {file_uid}, expected {euid}"));
    }
    if mode & 0o022 != 0 {
        return Err("writable by group or other".to_string());
    }
    if mode & libc::S_IXUSR == 0 {
        return Err("not executable by its owner".to_string());
    }
    Ok(())
}

/// The most characters of a plugin's version a listing shows, and a publish takes.
pub(crate) const VERSION_SHOWN: usize = 64;

/// The most characters of a plugin's description a listing shows, and a publish takes.
pub(crate) const DESCRIPTION_SHOWN: usize = crate::sandbox::lens::DETAIL_MAX;

/// `version`, a manifest's or a store's, as a listing shows it: cut past [`VERSION_SHOWN`], so that
/// its length, which its author chooses, takes nothing beside it out of sight. For what is shown
/// alone: two versions are compared whole.
pub(crate) fn shown_version(version: &str) -> String {
    crate::sandbox::lens::cut(version, VERSION_SHOWN)
}

/// `description` as a listing shows it, cut past [`DESCRIPTION_SHOWN`] as [`shown_version`] is.
pub(crate) fn shown_description(description: &str) -> String {
    crate::sandbox::lens::cut(description, DESCRIPTION_SHOWN)
}

/// The host-side least-privilege grant a resolver runs under: the host programs it runs, the
/// extra read-only paths it needs, the host environment variables to pass through, and whether
/// it may reach the network. The runner supplies a structural environment (a minimal PATH, a
/// read-only host userland, `HOME`, and — under `network` — DNS/TLS files) on top of this; the
/// grant declares only the resolver-specific extra.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(crate) struct SandboxGrant {
    /// Host programs the plugin runs, by **name**. The runner locates each on sbx's own `PATH`
    /// and binds the resolved binary into the cage, on the cage's `PATH`, so the plugin calls it
    /// by name. This is what a manifest declares instead of guessing install locations in
    /// `allow_paths`: where a tool lives is a property of the machine, not of the plugin, and
    /// enumerating candidates is at once too wide (a nix profile's binaries are symlinks into
    /// the store, so the whole store had to be bound to reach one of them) and too narrow (no
    /// list covers every package manager).
    pub(crate) programs: Vec<String>,
    /// Extra host paths bound read-only, each absolute after expanding a leading `~`/`$HOME`
    /// or `$XDG_RUNTIME_DIR`. For the plugin's **data** — a token file, a database, a socket;
    /// a binary belongs in `programs`.
    pub(crate) allow_paths: Vec<PathBuf>,
    /// Host environment variable names passed through into the otherwise-cleared environment.
    pub(crate) allow_env: Vec<String>,
    /// Paths to hide **inside** a granted one, each covered by an empty tmpfs after the binds are
    /// applied.
    ///
    /// A grant is sometimes wide for a reason that has nothing to do with what the plugin needs:
    /// `~/.gnupg` has to be bound whole because the public material it holds has no single name
    /// (`pubring.kbx`, `pubring.gpg`, `public-keys.d/` under keyboxd, plus the `.conf` files), and
    /// binding it drags in `private-keys-v1.d` — which the resolver never needs to read, since the
    /// host agent does the decryption. Naming that subdirectory here removes it without narrowing
    /// the grant to a list of files that breaks on the next layout.
    ///
    /// What a mask buys is that the material cannot be *copied out*, not that it is beyond *use*:
    /// the same grant binds the agent socket, so decryption stays available for the length of the
    /// run. Copying is the capability worth removing, being the one that outlives it.
    ///
    /// A mask can only ever take away, so it needs no trust gate of its own: the widest thing a
    /// manifest can do with it is hide something from itself. Applied after every bind, since a
    /// tmpfs laid before one would simply be covered by it.
    ///
    /// Deliberately a **fixed path**, expanded like an `allow_paths` entry, so it cannot follow a
    /// location that [`Self::allow_env_paths`] supplies: that value may come from the environment
    /// *or* from the host's `[plugin.<name>]` table, and the two are known at different times. A
    /// protection that held for one source and not the other would be worse than one whose limit
    /// is stated, so a relocated home is bound whole and documented as unmasked.
    pub(crate) mask_paths: Vec<PathBuf>,
    /// Environment variables whose **value is a path to bind**, read-only, when they are set.
    ///
    /// A manifest can only name paths it knows in advance (`~/.password-store`, `~/.gnupg`), yet
    /// every tool it drives offers a variable to move that path (`PASSWORD_STORE_DIR`,
    /// `GNUPGHOME`, `VAULT_CACERT`). Passing the variable without binding what it names is worse
    /// than not passing it at all: the tool is told to look somewhere the cage does not have, so
    /// it fails where it would otherwise have worked. The only remedy left to a user was to edit
    /// the installed `plugin.toml`, which changes the tree digest — `sbx plugins list` then
    /// reports the plugin as MODIFIED, and the next upgrade or reinstall drops the edit.
    ///
    /// Listing a name here **implies** the pass-through, so it must not also appear in
    /// `allow_env`: one name, one place, and no way for the two lists to disagree.
    ///
    /// The value is supplied at invocation, so it is checked then: it must be **absolute**, for
    /// the same reason `$SBX_DATA_DIR` refuses a relative override — a relative bind argument
    /// silently means something other than what it says. A variable that is unset, or that names
    /// a path which does not exist, binds nothing; the plugin then fails closed on its own, with
    /// its own message about what it could not find.
    pub(crate) allow_env_paths: Vec<String>,
    /// Whether the plugin may reach the network (`false` runs it in an empty network namespace).
    pub(crate) network: bool,
    /// Whether the plugin gets a private, **writable** directory to keep state in across runs.
    ///
    /// Everything else a plugin is granted is read-only, deliberately: a resolver reads a secret
    /// from somewhere and prints it, and one that could write had a larger blast radius for no
    /// gain. A credential with a *rotating* refresh token breaks that symmetry — each exchange
    /// invalidates the token that bought it, so a resolver which cannot persist what it just
    /// received destroys the session it was resolving. Providers that detect the reuse revoke
    /// everything, and recovery is an interactive re-login.
    ///
    /// So the grant exists, and is narrow: a boolean, never a path. sbx picks the location
    /// (`<data>/plugin-state/<name>`, owner-only), one per plugin, and tells the plugin where it
    /// landed through `SBX_PLUGIN_STATE`. A plugin cannot name the directory, cannot reach
    /// another plugin's, and nothing in the agent's cage ever sees any of them. The half of that
    /// closure this field cannot state itself is [`check_grant_control_plane`]: a boolean is only
    /// unnameable while the *other* path list a manifest writes cannot reach the same directory.
    pub(crate) state: bool,
    /// Broker plugins, by name, whose fenced socket this plugin is given instead of the host
    /// resource behind it.
    ///
    /// The narrowest grant in this struct, and the only one that can take something away: a
    /// resolver that reads a password store needs the gpg-agent to decrypt, and the way to reach
    /// one used to be `allow_paths` on the agent's own socket — every operation the agent can
    /// perform, signing included. Naming a broker here binds the *filtered* socket at that same
    /// address instead, so the tool finds what it always looked for and the connection carries
    /// only what `[broker.<name>] allow` admits.
    ///
    /// Both sides consent: the manifest asks by name, and the grant is answered only where a
    /// **global** `[broker.<name>]` binds that name to a host resource. A name nothing binds is a
    /// warning and no socket, never a fallback to the raw one — the same fail-closed direction the
    /// broker takes in the agent's cage.
    ///
    /// A broker plugin may not declare this: a broker that reached another broker would be a chain
    /// whose ends nothing bounds, and the fence sbx stands up needs no fence of its own.
    pub(crate) brokers: Vec<String>,
}

/// The installed plugins under two indexes, plus, for each, the keys no plugin gets to claim
/// because more than one does.
///
/// Two indexes rather than one widened map, because the two types are named by different things:
/// a resolver is reached through the `scheme://` it claims, a broker through its name. A scheme
/// and a broker name cannot collide with one another, and neither should have to be spelled in
/// the other's namespace to be found.
#[derive(Debug, Default)]
pub(crate) struct PluginRegistry {
    resolvers: BTreeMap<String, ResolverPlugin>,
    brokers: BTreeMap<String, broker::BrokerPlugin>,
    signers: BTreeMap<String, signer::SignerPlugin>,
    /// Every ambiguous scheme → the directory names claiming it, in discovery order. A scheme
    /// listed here is claimed by no one: all of its claimants are disabled until exactly one
    /// remains. Recorded rather than merely warned about, so every surface can *show* the
    /// conflict and name the plugins to remove.
    conflicts: BTreeMap<String, Vec<String>>,
    /// The same, for a plugin **name** — the key a broker and a signer are each reached by. One
    /// map for both, because they are one namespace: a name is how a config names a plugin, so two
    /// plugins answering to one name are ambiguous whether or not they are the same type.
    name_conflicts: BTreeMap<String, Vec<String>>,
    /// Whether the plugins directory, an entry of it or the manifest of one could not be read. A
    /// plugin may then be installed that is in none of the maps above: a key missing from them is
    /// not one nothing claims.
    unread: bool,
    /// What this host has no place for among the paths each plugin asks to read, a line for each,
    /// under the name of the plugin's directory. The plugin is loaded without it, so it is told
    /// where the plugins are loaded to run or to be listed ([`load_quiet`](Self::load_quiet)), and
    /// is nothing against the plugin elsewhere.
    unplaced: BTreeMap<String, Vec<String>>,
}

/// What the claim rule needs of a plugin: the token `sbx plugins rm` takes for it.
trait Claimant {
    fn claimant_name(&self) -> &str;
}

impl Claimant for ResolverPlugin {
    fn claimant_name(&self) -> &str {
        self.dir_name()
    }
}

impl Claimant for broker::BrokerPlugin {
    fn claimant_name(&self) -> &str {
        self.dir_name()
    }
}

impl Claimant for signer::SignerPlugin {
    fn claimant_name(&self) -> &str {
        self.dir_name()
    }
}

/// The name of an entry of the plugins directory as a warning quotes it. A directory placed by hand
/// may be named anything, so a line break in its name is written out.
pub(crate) fn shown_name(name: &OsStr) -> String {
    crate::diag::visible(&name.to_string_lossy())
}

/// File one plugin under `key`, or record the ambiguity if something already claims it.
///
/// One rule for both indexes: the second claimant unseats the first, so an ambiguous key resolves
/// to **nothing** and every claimant is disabled until one remains. A key already known to be
/// ambiguous records this claimant too, so the conflict names every plugin that has to be dealt
/// with, not just the first two. The claimants are directory names, because that is what
/// `plugins rm` takes — a conflict whose remedy names something else is a remedy that fails.
fn claim<T: Claimant>(
    index: &mut BTreeMap<String, T>,
    conflicts: &mut BTreeMap<String, Vec<String>>,
    key: String,
    plugin: T,
) {
    if let Some(claimants) = conflicts.get_mut(&key) {
        claimants.push(plugin.claimant_name().to_string());
        return;
    }
    if let Some(prev) = index.remove(&key) {
        conflicts.insert(
            key,
            vec![
                prev.claimant_name().to_string(),
                plugin.claimant_name().to_string(),
            ],
        );
        return;
    }
    index.insert(key, plugin);
}

impl PluginRegistry {
    /// Discover and validate every plugin under `<plugins_dir>/<name>/plugin.toml`, reporting
    /// every reason a plugin was dropped — including scheme conflicts — and what one is loaded
    /// without as text in `warnings`.
    ///
    /// This is the form for a caller that only relays diagnostics (a launch, a config load); a
    /// caller that renders conflicts itself wants [`load_quiet`](Self::load_quiet).
    pub(crate) fn load(plugins_dir: &Path, warnings: &mut Vec<String>) -> Self {
        let registry = Self::load_quiet(plugins_dir, warnings);
        warnings.extend(registry.conflict_warnings());
        registry
    }

    /// Discovery without the conflict warnings: a directory without a manifest is silently skipped
    /// (not every data subdirectory is a plugin) and a manifest that fails validation still warns,
    /// but an ambiguous scheme is left to [`conflicts`](Self::conflicts) for the caller to render.
    pub(crate) fn load_quiet(plugins_dir: &Path, warnings: &mut Vec<String>) -> Self {
        let exp = Expansion::from_env();
        let registry = Self::load_with(plugins_dir, &exp, warnings);
        warnings.extend(registry.unplaced.values().flatten().cloned());
        registry
    }

    /// Core of [`load`](Self::load) with the environment expansion injected, so the path
    /// expansion is testable without touching the process environment. What this host has no place
    /// for is left in the registry rather than added to `warnings`, which hold what is wrong with
    /// the tree itself: a publish refuses it over any of them.
    fn load_with(plugins_dir: &Path, exp: &Expansion, warnings: &mut Vec<String>) -> Self {
        // Each entry is judged by its own type, never by what a link points at: a plugin is
        // trusted because its tree sits under this owner-only directory, and a link resolves
        // elsewhere, so following one would run, as code in the trusted computing base, whatever
        // can write its target. An install never places a link (it refuses one anywhere in the
        // tree), so a link to a directory here was placed by hand, and it is named rather than
        // followed. A link to anything else was never a plugin and is passed over as a file is.
        //
        // What cannot be read is said rather than passed over: an unreadable directory or entry
        // holds plugins this load does not see, and a silent inventory reads as none being there.
        // The data directory's, or the tree a publish reads, which a user names: a line break in
        // it is written out in both warnings that name it.
        let shown_dir = crate::diag::visible_path(plugins_dir);
        let entries = match std::fs::read_dir(plugins_dir) {
            Ok(entries) => entries,
            // No plugins directory means no plugins — the common case, not an error.
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Self::default(),
            Err(e) => {
                warnings.push(format!(
                    "plugins: cannot read {shown_dir} ({e}) — no plugin is loaded from it"
                ));
                return Self {
                    unread: true,
                    ..Self::default()
                };
            }
        };
        let mut unread = false;
        let mut unplaced = BTreeMap::new();
        let mut dirs: Vec<(PathBuf, bool)> = Vec::new();
        for entry in entries {
            let entry = match entry {
                Ok(entry) => entry,
                Err(e) => {
                    unread = true;
                    warnings.push(format!(
                        "plugins: cannot read an entry of {shown_dir} ({e}) — it is not loaded"
                    ));
                    continue;
                }
            };
            let ft = match entry.file_type() {
                Ok(ft) => ft,
                Err(e) => {
                    unread = true;
                    warnings.push(format!(
                        "plugins: ignoring `{}` — its type cannot be read ({e})",
                        shown_name(&entry.file_name())
                    ));
                    continue;
                }
            };
            let link = ft.is_symlink() && entry.path().is_dir();
            if ft.is_dir() || link {
                dirs.push((entry.path(), link));
            }
        }
        // A stable order makes a collision's "both dropped" outcome deterministic and the
        // warnings reproducible.
        dirs.sort();

        let mut resolvers: BTreeMap<String, ResolverPlugin> = BTreeMap::new();
        let mut brokers: BTreeMap<String, broker::BrokerPlugin> = BTreeMap::new();
        let mut signers: BTreeMap<String, signer::SignerPlugin> = BTreeMap::new();
        let mut conflicts: BTreeMap<String, Vec<String>> = BTreeMap::new();
        let mut name_conflicts: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for (dir, link) in dirs {
            let shown = shown_name(dir.file_name().unwrap_or_default());
            if link {
                warnings.push(format!(
                    "plugins: ignoring `{shown}` — it is a symbolic link, and a plugin is read \
                     only from a tree that sits here itself: replace the link with the tree it \
                     points at"
                ));
                continue;
            }
            let manifest = match read_manifest(&dir) {
                Ok(Some(manifest)) => manifest,
                // Not a plugin directory (no manifest) — skip quietly.
                Ok(None) => continue,
                Err(e) => {
                    unread = true;
                    warnings.push(format!("plugins: ignoring `{shown}` — {e}"));
                    continue;
                }
            };
            let mut without = Vec::new();
            let plugin = match parse_manifest(&dir, &manifest, exp, &mut without) {
                // A plugin is managed by its directory name: `sbx plugins rm`, `verify` and
                // `upgrade` take it as their argument, and its origin record is filed under it.
                // A name that is not UTF-8 cannot be written as any of those, so a plugin loaded
                // from it would run at every launch while each of them could neither name it nor
                // see it. It is refused here, where it would otherwise become live.
                // The name is quoted with its bytes escaped, so the directory to rename can be
                // told from another that renders alike and typed back into a shell.
                Ok(_) if dir.file_name().and_then(OsStr::to_str).is_none() => {
                    let raw = dir.file_name().unwrap_or_default();
                    warnings.push(format!(
                        "plugins: ignoring {raw:?} — its directory name is not UTF-8, and a \
                         plugin is managed by that name: rename the directory"
                    ));
                    continue;
                }
                Ok(plugin) => plugin,
                Err(e) => {
                    warnings.push(format!("plugins: ignoring `{shown}` — {e}"));
                    continue;
                }
            };
            if !without.is_empty() {
                let dir_name = dir.file_name().unwrap_or_default();
                unplaced.insert(dir_name.to_string_lossy().into_owned(), without);
            }
            match plugin {
                Plugin::Resolver(plugin) => {
                    let scheme = plugin.scheme.clone();
                    claim(&mut resolvers, &mut conflicts, scheme, *plugin);
                }
                // A broker claims its **name**: that is the key `[broker.<name>]` answers under
                // and the one a launch names, so two brokers sharing a name are as ambiguous as
                // two resolvers sharing a scheme, and are disabled on the same rule.
                Plugin::Broker(plugin) => {
                    let name = plugin.name.clone();
                    claim(&mut brokers, &mut name_conflicts, name, *plugin);
                }
                // A signer claims its **name** for the same reason: that is what a `[[secret]]`
                // names to be signed by it. Both file into one conflict map, since both are that
                // one namespace.
                Plugin::Signer(plugin) => {
                    let name = plugin.name.clone();
                    claim(&mut signers, &mut name_conflicts, name, *plugin);
                }
            }
        }

        // `claim` catches two plugins of one *type* sharing a name, each index knowing only its
        // own. A broker and a signer sharing one is the case it cannot see, and it is ambiguous for
        // the same reason: a name is what a config names, and nothing about `[broker.foo]` and
        // `sign = "foo"` says they are two plugins. Reaching this takes placing directories by hand
        // — an install refuses a name already installed — but the registry describes it rather than
        // handing each namespace a different plugin under one name.
        //
        // The sweep reads the conflict map as well as the two indexes, because `claim` *removes* an
        // ambiguous key from its index: a name already ambiguous within one type is no longer there
        // to be compared against the other, so the other type's claimant stayed live under a name
        // every surface reports as ambiguous. Two brokers and one signer named `foo` left
        // `sign = "foo"` resolving to that signer.
        // A resolver claims its **scheme**, so two of them are never ambiguous to the resolution
        // path. They are ambiguous everywhere a *name* is what a config writes: `[plugin.<name>]
        // env` is applied to every plugin whose `name` matches, and that table is where a token
        // for one plugin is written, so two resolvers sharing a name each receive the other's.
        // Indexed here by name rather than claimed by it, since the scheme is what makes them
        // usable at all.
        let mut resolvers_by_name: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for (scheme, plugin) in &resolvers {
            resolvers_by_name
                .entry(plugin.name.clone())
                .or_default()
                .push(scheme.clone());
        }

        let shared: std::collections::BTreeSet<String> = brokers
            .keys()
            .filter(|name| signers.contains_key(*name))
            .cloned()
            .chain(
                name_conflicts
                    .keys()
                    .filter(|name| brokers.contains_key(*name) || signers.contains_key(*name))
                    .cloned(),
            )
            .chain(
                resolvers_by_name
                    .iter()
                    .filter(|(name, schemes)| {
                        schemes.len() > 1
                            || brokers.contains_key(*name)
                            || signers.contains_key(*name)
                            || name_conflicts.contains_key(*name)
                    })
                    .map(|(name, _)| name.clone()),
            )
            .collect();
        for name in shared {
            // The claimants already recorded for this name are kept: a conflict names every plugin
            // that has to be dealt with, and replacing the entry would drop the two that made the
            // name ambiguous in the first place.
            let mut claimants = name_conflicts.remove(&name).unwrap_or_default();
            for scheme in resolvers_by_name.get(&name).into_iter().flatten() {
                if let Some(plugin) = resolvers.remove(scheme) {
                    claimants.push(plugin.dir_name().to_string());
                }
            }
            if let Some(plugin) = brokers.remove(&name) {
                claimants.push(plugin.dir_name().to_string());
            }
            if let Some(plugin) = signers.remove(&name) {
                claimants.push(plugin.dir_name().to_string());
            }
            claimants.sort();
            claimants.dedup();
            name_conflicts.insert(name, claimants);
        }

        Self {
            resolvers,
            brokers,
            signers,
            conflicts,
            name_conflicts,
            unread,
            unplaced,
        }
    }

    /// Whether everything in the plugins directory could be read, so that a key nothing here
    /// answers is one no installed plugin claims.
    pub(crate) fn all_read(&self) -> bool {
        !self.unread
    }

    /// What the plugin installed in the directory `dir_name` is loaded without on this host, a line
    /// for each path it asks to read that has no place here.
    pub(crate) fn unplaced_of(&self, dir_name: &str) -> &[String] {
        self.unplaced.get(dir_name).map_or(&[], Vec::as_slice)
    }

    /// The resolver claiming `scheme`, if any. A scheme claimed by more than one plugin has no
    /// resolver — ask [`conflict`](Self::conflict) to tell that apart from nothing claiming it.
    pub(crate) fn resolver(&self, scheme: &str) -> Option<&ResolverPlugin> {
        self.resolvers.get(scheme)
    }

    /// The directory names claiming `scheme` when more than one does — all of them disabled.
    pub(crate) fn conflict(&self, scheme: &str) -> Option<&[String]> {
        self.conflicts.get(scheme).map(Vec::as_slice)
    }

    /// Every ambiguous scheme with its claimants, ordered by scheme.
    pub(crate) fn conflicts(&self) -> impl Iterator<Item = (&str, &[String])> {
        self.conflicts
            .iter()
            .map(|(scheme, claimants)| (scheme.as_str(), claimants.as_slice()))
    }

    /// One line per ambiguous key, for a caller that relays diagnostics as text.
    pub(crate) fn conflict_warnings(&self) -> Vec<String> {
        self.conflicts
            .iter()
            .map(|(scheme, claimants)| {
                format!(
                    "plugins: scheme `{scheme}` is claimed by more than one plugin ({}) — all are \
                     disabled until one remains (a scheme must be unique)",
                    quoted_list(claimants)
                )
            })
            .chain(self.name_conflicts.iter().map(|(name, claimants)| {
                format!(
                    "plugins: the name `{name}` is claimed by more than one plugin ({}) — all are \
                     disabled until one remains (a plugin's name is how a config names it, so it \
                     must be unique)",
                    quoted_list(claimants)
                )
            }))
            .collect()
    }

    /// The broker plugin called `name`, if any. A name claimed by more than one plugin has no
    /// broker — ask [`name_conflict`](Self::name_conflict) to tell that apart from nothing
    /// claiming it.
    pub(crate) fn broker(&self, name: &str) -> Option<&broker::BrokerPlugin> {
        self.brokers.get(name)
    }

    /// The signer plugin called `name`, if any, with the same distinction to draw on `None`.
    pub(crate) fn signer(&self, name: &str) -> Option<&signer::SignerPlugin> {
        self.signers.get(name)
    }

    /// The directory names claiming the plugin name `name` when more than one does — of either
    /// type, since a name is one namespace.
    pub(crate) fn name_conflict(&self, name: &str) -> Option<&[String]> {
        self.name_conflicts.get(name).map(Vec::as_slice)
    }

    /// Every ambiguous plugin name with its claimants, ordered by name.
    pub(crate) fn name_conflicts(&self) -> impl Iterator<Item = (&str, &[String])> {
        self.name_conflicts
            .iter()
            .map(|(name, claimants)| (name.as_str(), claimants.as_slice()))
    }

    /// The installed broker plugins, ordered by name — for `sbx plugins`.
    pub(crate) fn brokers(&self) -> impl Iterator<Item = &broker::BrokerPlugin> {
        self.brokers.values()
    }

    /// The installed signer plugins, ordered by name — for `sbx plugins`.
    pub(crate) fn signers(&self) -> impl Iterator<Item = &signer::SignerPlugin> {
        self.signers.values()
    }

    /// The installed resolver plugins, ordered by scheme (the `BTreeMap` key) — for `sbx plugins`.
    pub(crate) fn resolvers(&self) -> impl Iterator<Item = &ResolverPlugin> {
        self.resolvers.values()
    }

    /// Whether any **resolver** plugin is installed. Deliberately not a claim about the registry
    /// as a whole: the broker index is separate, and a caller asking this is asking whether a
    /// `scheme://` can resolve.
    pub(crate) fn is_empty(&self) -> bool {
        self.resolvers.is_empty()
    }

    /// Build a registry directly from validated plugins, for tests that exercise the secret
    /// validator without staging manifests on disk.
    #[cfg(test)]
    pub(crate) fn with(plugins: impl IntoIterator<Item = ResolverPlugin>) -> Self {
        Self {
            resolvers: plugins.into_iter().map(|p| (p.scheme.clone(), p)).collect(),
            ..Self::default()
        }
    }

    /// The same for brokers, which the config layer also reads a manifest from — it validates a
    /// `[plugin.<name>]` table against the grant the registry holds.
    #[cfg(test)]
    pub(crate) fn with_brokers(plugins: impl IntoIterator<Item = broker::BrokerPlugin>) -> Self {
        Self {
            brokers: plugins.into_iter().map(|p| (p.name.clone(), p)).collect(),
            ..Self::default()
        }
    }

    /// The same for signers, for the config tests that check what a `[plugin.<name>]` table
    /// reaches: a signer is named by a credential's `sign` and configured by that table, so the
    /// resolver needs one in the registry to attach an answer to.
    #[cfg(test)]
    pub(crate) fn with_signers(plugins: impl IntoIterator<Item = signer::SignerPlugin>) -> Self {
        Self {
            signers: plugins.into_iter().map(|p| (p.name.clone(), p)).collect(),
            ..Self::default()
        }
    }
}

/// The raw `plugin.toml` manifest, before validation. Every field is optional so a missing
/// one yields a precise "missing X" error rather than a generic parse failure.
///
/// Unknown fields are **refused**, here and in [`RawSandbox`]. A manifest is a security
/// declaration read by a machine, so a key nothing reads is never a harmless extra: a
/// misspelled `program` or `allow_path` would otherwise be accepted in silence and leave the
/// author believing they had granted (or withheld) something they had not.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawManifest {
    name: Option<String>,
    #[serde(rename = "type")]
    plugin_type: Option<String>,
    scheme: Option<String>,
    exec: Option<String>,
    version: Option<String>,
    description: Option<String>,
    #[serde(default)]
    sandbox: RawSandbox,
    /// The `[broker]` table, required by (and only by) `type = "broker"`.
    broker: Option<broker::RawBroker>,
    /// The `[signer]` table, required by (and only by) `type = "signer"`.
    signer: Option<signer::RawSigner>,
}

/// The raw `[sandbox]` table, before path expansion and key validation.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawSandbox {
    #[serde(default)]
    programs: Vec<String>,
    #[serde(default)]
    allow_paths: Vec<String>,
    #[serde(default)]
    allow_env: Vec<String>,
    #[serde(default)]
    allow_env_paths: Vec<String>,
    #[serde(default)]
    mask_paths: Vec<String>,
    #[serde(default)]
    network: bool,
    #[serde(default)]
    state: bool,
    #[serde(default)]
    brokers: Vec<String>,
}

/// What a signed store claims about a plugin, reconciled against its manifest before anything is
/// placed. A claim, never an authority: the manifest is what a launch reads, so a listing that
/// disagrees with it is refused rather than followed.
pub(crate) struct StoreClaim<'a> {
    pub(crate) name: &'a str,
    pub(crate) kind: PluginKind,
    /// The scheme the listing advertises, for a resolver. `None` for a broker.
    pub(crate) scheme: Option<&'a str>,
    /// The digest the signed catalogue pins the plugin's tree to
    /// ([`catalogue::dir_digest_hex`]).
    pub(crate) sha256: String,
}

impl StoreClaim<'_> {
    /// Refuse a `plugin` that is not the one this claims: a divergence means the listing does not
    /// describe what would be installed.
    fn holds_of(&self, plugin: &Plugin) -> Result<(), String> {
        if plugin.name() != self.name {
            return Err(format!(
                "the store lists this plugin as `{}`, but its manifest declares `name = \"{}\"` \
                 — refusing the mismatch",
                self.name,
                plugin.name()
            ));
        }
        // The type is reconciled before the scheme, because it decides whether a scheme is even
        // the right question. A listing that describes one kind and a manifest that is another is
        // not the plugin that was browsed, whatever its name says.
        if plugin.type_token() != self.kind.token() {
            return Err(format!(
                "the store lists this plugin as a `{}`, but its manifest declares `type = \"{}\"` \
                 — refusing the mismatch",
                self.kind.token(),
                plugin.type_token()
            ));
        }
        match (plugin.scheme(), self.scheme) {
            (Some(scheme), Some(want)) if scheme == want => Ok(()),
            (Some(scheme), Some(want)) => Err(format!(
                "the store advertises scheme `{want}://`, but the plugin's manifest claims \
                 `{scheme}://` — refusing the mismatch"
            )),
            (None, None) => Ok(()),
            // Unreachable through a parsed catalogue, which holds a listing to the same rule the
            // manifest is held to. Refused rather than assumed, since a claim is a caller's.
            (scheme, want) => Err(format!(
                "the store's listing and the plugin's manifest disagree about a scheme \
                 ({want:?} vs {scheme:?}) — refusing the mismatch"
            )),
        }
    }
}

/// A validated plugin of any type. They are indexed differently (a resolver by the scheme it
/// claims, a broker and a signer by their name) and run under different contracts, so discovery
/// hands back which one it read rather than a single widened struct that would have to carry all.
#[derive(Debug)]
pub(crate) enum Plugin {
    Resolver(Box<ResolverPlugin>),
    Broker(Box<broker::BrokerPlugin>),
    Signer(Box<signer::SignerPlugin>),
}

impl Plugin {
    /// The manifest's name — the install key, and what a store catalogue is reconciled against.
    fn name(&self) -> &str {
        match self {
            Plugin::Resolver(p) => &p.name,
            Plugin::Broker(p) => &p.name,
            Plugin::Signer(p) => &p.name,
        }
    }

    /// The version its manifest declares.
    fn version(&self) -> Option<&str> {
        match self {
            Plugin::Resolver(p) => p.version.as_deref(),
            Plugin::Broker(p) => p.version.as_deref(),
            Plugin::Signer(p) => p.version.as_deref(),
        }
    }

    /// The scheme this plugin claims, or `None` for the types reached by name, which claim none.
    fn scheme(&self) -> Option<&str> {
        match self {
            Plugin::Resolver(p) => Some(&p.scheme),
            Plugin::Broker(_) | Plugin::Signer(_) => None,
        }
    }

    /// The directory the plugin was read from, which its executable is reached from.
    fn dir(&self) -> &Path {
        match self {
            Plugin::Resolver(p) => &p.dir,
            Plugin::Broker(p) => &p.dir,
            Plugin::Signer(p) => &p.dir,
        }
    }

    /// The executable a runner would launch.
    fn exec(&self) -> &Path {
        match self {
            Plugin::Resolver(p) => &p.exec,
            Plugin::Broker(p) => &p.exec,
            Plugin::Signer(p) => &p.exec,
        }
    }

    /// Have the plugin be the one at `dir`: its directory and its executable in it, which are all
    /// a manifest's plugin takes from where the manifest was read.
    fn move_to(&mut self, dir: &Path) {
        let (at, exec) = match self {
            Plugin::Resolver(p) => (&mut p.dir, &mut p.exec),
            Plugin::Broker(p) => (&mut p.dir, &mut p.exec),
            Plugin::Signer(p) => (&mut p.dir, &mut p.exec),
        };
        if let Ok(moved) = exec.strip_prefix(&*at).map(|inside| dir.join(inside)) {
            *exec = moved;
        }
        *at = dir.to_path_buf();
    }

    /// Whether the executable would be accepted by a runner. Applied to the *staged* copy during
    /// an install, so what lands is held to the rule the runner enforces.
    fn check_exec(&self) -> Result<(), String> {
        check_exec_at(self.dir(), self.exec())
    }

    /// What kind this is, for a message (or a listing) that has to say what was read.
    fn kind(&self) -> PluginKind {
        match self {
            Plugin::Resolver(_) => PluginKind::Resolver,
            Plugin::Broker(_) => PluginKind::Broker,
            Plugin::Signer(_) => PluginKind::Signer,
        }
    }

    /// The manifest's `type` as a token. Spelled by [`PluginKind`], so a listing and a manifest
    /// cannot disagree about how a type is written.
    fn type_token(&self) -> &'static str {
        self.kind().token()
    }
}

/// Load and validate one plugin directory. `Ok(None)` when the directory holds no
/// `plugin.toml` (skip it); `Ok(Some)` for a valid plugin; `Err` (with a reason) for a
/// present-but-invalid manifest, which the registry turns into a warning and an install into a
/// refusal.
///
/// Each path it asks to read that this host has no place for adds a line to `unplaced`.
fn load_one(
    dir: &Path,
    exp: &Expansion,
    unplaced: &mut Vec<String>,
) -> Result<Option<Plugin>, String> {
    read_manifest(dir)?
        .map(|manifest| parse_manifest(dir, &manifest, exp, unplaced))
        .transpose()
}

/// The manifest of a plugin directory, as it is written, or `None` where there is none.
///
/// It is read as a plain file of a bounded size: an install reads it from the source before
/// anything else judges that tree, which may be a project a cage writes, and a FIFO or a link to a
/// file without end would hold the command or fill its memory.
fn read_manifest(dir: &Path) -> Result<Option<Vec<u8>>, String> {
    stores::read_plain_file_if_present(&dir.join("plugin.toml"), "plugin.toml")
}

/// The plugin the `manifest` of `dir` declares, or the reason it is refused. What it is loaded
/// without is added to `unplaced`, as [`load_one`] says.
fn parse_manifest(
    dir: &Path,
    manifest: &[u8],
    exp: &Expansion,
    unplaced: &mut Vec<String>,
) -> Result<Plugin, String> {
    let text = std::str::from_utf8(manifest).map_err(|_| "plugin.toml is not valid UTF-8")?;
    // A refusal quotes the value it refuses, and a manifest is text sbx did not write: a store's
    // plugin carries the publisher's. An install prints the refusal through `diag::error`, which
    // escapes what would drive the terminal but keeps line breaks, so the refusal is written the
    // way `diag::visible` writes it, whole: a line break in a value cannot start a line. That is
    // done here rather than where each is built, so a check added later is covered without anyone
    // remembering to. The parser's message spans lines on purpose, drawing the line at fault, so
    // it is escaped a line at a time. What it says under the drawing quotes a key it does not know
    // as the document decoded it, a line break included, so that part is written out whole.
    let raw: RawManifest = toml::from_str(text).map_err(|e| {
        let said = e.message();
        format!(
            "invalid plugin.toml: {}",
            crate::diag::visible_lines(&e.to_string().replace(said, &crate::diag::visible(said)))
        )
    })?;
    admit_manifest(dir, raw, exp, unplaced).map_err(|e| crate::diag::visible(&e))
}

/// A parsed manifest held to the rules of its type: the plugin it declares, or the reason it is
/// refused, quoting the value at fault as it is written. What it is loaded without is added to
/// `unplaced`.
fn admit_manifest(
    dir: &Path,
    raw: RawManifest,
    exp: &Expansion,
    unplaced: &mut Vec<String>,
) -> Result<Plugin, String> {
    let dir_name = dir.file_name().and_then(OsStr::to_str).unwrap_or("?");
    let name = raw.name.unwrap_or_else(|| dir_name.to_string());

    // The name and the version are printed as they are wherever the plugin is listed (`plugins
    // list`, a store's markers, an upgrade), and a manifest is not held to a charset for either
    // until an install checks the name. A character that would drive the terminal, reorder the
    // line or end it is refused here, once, rather than filtered at each place that prints them. The
    // message names the character rather than quoting the value.
    for (field, value) in [
        ("name", name.as_str()),
        ("version", raw.version.as_deref().unwrap_or("")),
    ] {
        crate::diag::kept_to_its_line(value).map_err(|why| {
            format!("`{field}` {why}: it is printed as written wherever the plugin is listed")
        })?;
    }

    // The discriminator is what makes a second type possible without widening the first: each
    // arm below validates the fields its own type reads, and refuses the other type's.
    let kind = match raw.plugin_type.as_deref() {
        Some(raw) => PluginKind::parse(raw)?,
        None => return Err(format!("missing `type` (supported: {SUPPORTED_TYPES})")),
    };

    // A scheme is the resolver's namespace and the other types claim none: accepting one from them
    // would leave an author believing a `scheme://` ref routed to their plugin, when nothing reads
    // it. The reverse is the long-standing requirement.
    let scheme = match (kind.claims_a_scheme(), raw.scheme) {
        (true, Some(scheme)) => {
            validate_scheme(&scheme)?;
            Some(scheme)
        }
        (true, None) => return Err("missing `scheme`".to_string()),
        (false, None) => None,
        (false, Some(_)) => {
            return Err(format!(
                "a {} plugin declares no `scheme` — it is reached by its name rather than by \
                 claiming a `scheme://` a secret's `from` can name",
                kind.token()
            ));
        }
    };

    let exec = raw.exec.ok_or("missing `exec`")?;
    let exec = resolve_exec(dir, &exec)?;

    for program in &raw.sandbox.programs {
        validate_program_name(program)?;
    }
    let mut allow_paths = Vec::with_capacity(raw.sandbox.allow_paths.len());
    for entry in &raw.sandbox.allow_paths {
        match expand_allow_path("allow_paths", entry, exp)? {
            Some(p) => allow_paths.push(p),
            None => unplaced.push(not_binding(entry)),
        }
    }
    let mut mask_paths = Vec::with_capacity(raw.sandbox.mask_paths.len());
    for entry in &raw.sandbox.mask_paths {
        match expand_allow_path("mask_paths", entry, exp)? {
            Some(p) => mask_paths.push(p),
            // Dropping a grant shows the plugin less, and dropping a mask shows it more: what the
            // entry hides may sit in a path granted by another name. With nothing granted, there is
            // nothing to hide.
            None if allow_paths.is_empty() && raw.sandbox.allow_env_paths.is_empty() => {}
            None => {
                return Err(format!(
                    "`mask_paths` entry `{entry}` cannot be placed, since {} is not set to an \
                     absolute path, and the plugin would be shown what it hides",
                    leading_variable(entry)
                ));
            }
        }
    }
    for key in &raw.sandbox.allow_env {
        if !is_valid_env_key(key) {
            return Err(format!("`allow_env` has an invalid variable name `{key}`"));
        }
    }
    for key in &raw.sandbox.allow_env_paths {
        if !is_valid_env_key(key) {
            return Err(format!(
                "`allow_env_paths` has an invalid variable name `{key}`"
            ));
        }
        // Naming it here already passes it through, so listing it twice is not a harmless
        // redundancy: it is two declarations of one grant that a later edit can make disagree.
        // Refused rather than deduplicated, so the manifest keeps saying exactly one thing.
        if raw.sandbox.allow_env.iter().any(|e| e == key) {
            return Err(format!(
                "`{key}` is in both `allow_env` and `allow_env_paths` — `allow_env_paths` \
                 already passes the variable through, so list it there only"
            ));
        }
    }

    for (i, broker) in raw.sandbox.brokers.iter().enumerate() {
        // The same identity an installed plugin has, because that is what it names: the key a
        // `[broker.<name>]` table binds and the registry indexes a broker plugin under.
        validate_install_name(broker)
            .map_err(|why| format!("a `brokers` entry is invalid: {why}"))?;
        if raw.sandbox.brokers[..i].contains(broker) {
            return Err(format!(
                "`brokers` names `{broker}` twice — one broker, one declaration"
            ));
        }
    }

    let sandbox = SandboxGrant {
        programs: raw.sandbox.programs,
        allow_paths,
        mask_paths,
        allow_env: raw.sandbox.allow_env,
        allow_env_paths: raw.sandbox.allow_env_paths,
        network: raw.sandbox.network,
        state: raw.sandbox.state,
        brokers: raw.sandbox.brokers,
    };
    // Applied here so a manifest naming sbx's own directories is refused with a reason its author
    // can act on, and applied again at the spawn, where the grant becomes mounts. Only the literal
    // list can be answered here: what `allow_env_paths` resolves to is a fact about the host at
    // launch, and it is held to the same rule there.
    check_grant_control_plane(
        sandbox
            .allow_paths
            .iter()
            .map(|p| ("allow_paths", p.as_path())),
    )?;
    // The type's rule on what a path may be, for the same reason and with the same reach: only the
    // literal list can be answered here, and an entry that is not there yet is not a refusal, so
    // the spawn asks again once every path has resolved.
    check_kind_grant_paths(
        kind,
        sandbox
            .allow_paths
            .iter()
            .map(|p| ("allow_paths", p.as_path())),
    )?;

    // A table belonging to another type declares something nothing reads, which is the same trap
    // `deny_unknown_fields` closes one level down: an author who wrote `[signer]` under
    // `type = "resolver"` has declared an auth point no request will ever reach. Checked for every
    // type against its own table, so each arm below meets a manifest carrying only what it reads.
    let foreign = match kind {
        PluginKind::Broker => raw.signer.is_some().then_some("[signer]"),
        PluginKind::Signer => raw.broker.is_some().then_some("[broker]"),
        PluginKind::Resolver => raw
            .broker
            .is_some()
            .then_some("[broker]")
            .or(raw.signer.is_some().then_some("[signer]")),
    };
    if let Some(table) = foreign {
        return Err(format!(
            "a `{table}` table on a {} plugin declares something nothing reads — that table \
             belongs to `type = \"{}\"`",
            kind.token(),
            table.trim_matches(['[', ']'])
        ));
    }

    // `host` is filled in by the config layer once `[plugin.<name>]` has been layered and gated: a
    // manifest is loaded from disk with no notion of what this host answers.
    match kind {
        PluginKind::Broker => {
            let raw_broker = raw
                .broker
                .ok_or("missing the `[broker]` table, which a broker plugin is defined by")?;
            check_kind_sandbox(PluginKind::Broker, &sandbox)?;
            let spec = broker::validate(
                raw_broker,
                &name,
                is_valid_env_key,
                crate::config::is_reserved_env_key,
            )?;
            Ok(Plugin::Broker(Box::new(broker::BrokerPlugin {
                name,
                dir: dir.to_path_buf(),
                exec,
                sandbox,
                broker: spec,
                version: raw.version,
                description: raw.description,
                host: HostConfig::default(),
            })))
        }
        PluginKind::Signer => {
            let raw_signer = raw
                .signer
                .ok_or("missing the `[signer]` table, which a signer plugin is defined by")?;
            check_kind_sandbox(PluginKind::Signer, &sandbox)?;
            let spec = signer::validate(raw_signer, &name)?;
            Ok(Plugin::Signer(Box::new(signer::SignerPlugin {
                name,
                dir: dir.to_path_buf(),
                exec,
                sandbox,
                signer: spec,
                version: raw.version,
                description: raw.description,
                host: HostConfig::default(),
            })))
        }
        PluginKind::Resolver => Ok(Plugin::Resolver(Box::new(ResolverPlugin {
            name,
            #[expect(
                clippy::expect_used,
                reason = "a resolver with no `scheme` is refused earlier in this function, so the \
                          arm building one has a scheme by the time it is reached"
            )]
            scheme: scheme.expect("a resolver's scheme is required above"),
            dir: dir.to_path_buf(),
            exec,
            sandbox,
            version: raw.version,
            description: raw.description,
            host: HostConfig::default(),
        }))),
    }
}

/// Validate a ref scheme: a lowercase URI scheme (`[a-z][a-z0-9+.-]*`) that is not one of the
/// built-in schemes sbx resolves itself. Lowercase-only keeps the comparison against a ref's
/// scheme unambiguous, and the built-in guard means a plugin can never shadow `env`/`file`/`sops`.
pub(crate) fn validate_scheme(scheme: &str) -> Result<(), String> {
    if scheme.is_empty() {
        return Err("`scheme` is empty".to_string());
    }
    let mut chars = scheme.chars();
    #[expect(
        clippy::unwrap_used,
        reason = "the empty scheme is refused on the line above, so the iterator has a first \
                  character"
    )]
    let first = chars.next().unwrap();
    if !first.is_ascii_lowercase() {
        return Err(format!(
            "scheme `{scheme}` must start with a lowercase letter"
        ));
    }
    if !chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '+' | '-' | '.'))
    {
        return Err(format!(
            "scheme `{scheme}` may only contain lowercase letters, digits, `+`, `-`, `.`"
        ));
    }
    if BUILTIN_SCHEMES.contains(&scheme) {
        return Err(format!(
            "scheme `{scheme}` is built in and cannot be claimed by a plugin"
        ));
    }
    Ok(())
}

/// Resolve the manifest's `exec` against the plugin directory, refusing an absolute path or any
/// `..`/`.` component so the executable can never point outside the plugin directory.
fn resolve_exec(dir: &Path, exec: &str) -> Result<PathBuf, String> {
    if exec.is_empty() {
        return Err("`exec` is empty".to_string());
    }
    let rel = Path::new(exec);
    if rel.is_absolute() {
        return Err(format!(
            "`exec` `{exec}` must be relative to the plugin directory"
        ));
    }
    use std::path::Component;
    for comp in rel.components() {
        match comp {
            Component::Normal(_) => {}
            _ => {
                return Err(format!(
                    "`exec` `{exec}` must be a plain path inside the plugin directory \
                     (no `..`, `.`, or absolute parts)"
                ));
            }
        }
    }
    // Rebuilt from its components, which is what every check here and at a launch reads: a trailing
    // slash is none of them, and a path that kept one passes them all and then does not execute.
    Ok(dir.join(rel.components().collect::<PathBuf>()))
}

/// Validate a `programs` entry: a bare executable **name**, never a path. It is used twice, and
/// both uses demand it: as the needle for a `PATH` lookup, and as the file name the resolved
/// binary is bound under inside the cage. A separator or a `.`/`..` component would let a
/// manifest name a binary outside the search (or a destination outside the programs directory),
/// and a leading dot would hide it from the cage's `PATH` lookup.
pub(crate) fn validate_program_name(name: &str) -> Result<(), String> {
    if name.is_empty() {
        return Err("a `programs` entry is empty".to_string());
    }
    if name.starts_with('.') {
        return Err(format!(
            "`programs` entry `{name}` must not start with a dot"
        ));
    }
    if !name
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '+'))
    {
        return Err(format!(
            "`programs` entry `{name}` must be a bare program name \
             (letters, digits, `.`, `_`, `-`, `+`; no path)"
        ));
    }
    Ok(())
}

/// The home and runtime directories used to expand a leading `~`/`$HOME`/`$XDG_RUNTIME_DIR` in
/// an `allow_paths` or a `mask_paths` entry.
#[derive(Debug, Default)]
struct Expansion {
    home: Option<PathBuf>,
    runtime: Option<PathBuf>,
}

impl Expansion {
    fn from_env() -> Self {
        Self::new(
            std::env::var_os("HOME"),
            std::env::var_os("XDG_RUNTIME_DIR"),
        )
    }

    /// From the values the two variables hold. An empty or a relative one counts as unset: what it
    /// would expand to is relative as well, and a mount would read it from the directory sbx runs
    /// in, which is most often the project's.
    fn new(home: Option<std::ffi::OsString>, runtime: Option<std::ffi::OsString>) -> Self {
        let absolute = |value: Option<std::ffi::OsString>| {
            value.map(PathBuf::from).filter(|path| path.is_absolute())
        };
        Self {
            home: absolute(home),
            runtime: absolute(runtime),
        }
    }
}

/// Expand an `allow_paths` entry to an absolute host path. A leading `~` or `$HOME` expands to
/// the home directory and a leading `$XDG_RUNTIME_DIR` to the runtime directory (the gpg-agent
/// socket and similar runtime sockets live there); **any other `$` is rejected** — there is no
/// arbitrary environment interpolation into a bind path. A literal path must be absolute. `None`
/// when the variable is not set, which each caller answers for: what a grant and a mask do then
/// are opposites.
///
/// This shares its expandable-prefix set with the config layer's `binds` expander
/// (`config::expand_bind_path`) so the user sees one variable vocabulary, but the two differ
/// intentionally: this resolver allowlist rejects *any* stray `$`, whereas a `binds` source keeps
/// a literal `$` past the head (a real mount path may contain one). Keep them separate.
///
/// `field` is the manifest key the entry came from, because two of them come here: `allow_paths`
/// and `mask_paths`. Every refusal used to say `allow_paths`, so a bad `mask_paths` entry sent its
/// author to look at the wrong list.
fn expand_allow_path(field: &str, raw: &str, exp: &Expansion) -> Result<Option<PathBuf>, String> {
    if raw.is_empty() {
        return Err(format!("an `{field}` entry is empty"));
    }
    // Asked of the expanded path, so a `..` after `~` is caught as surely as a literal one, and
    // for both lists: a mask that climbs would hide something other than what its author named.
    let plain = |path: PathBuf| {
        if climbs(&path) {
            Err(format!(
                "`{field}` entry `{raw}` climbs with `..` — a grant path names its target directly"
            ))
        } else {
            Ok(Some(path))
        }
    };
    let (head, rest) = match raw.split_once('/') {
        Some((h, r)) => (h, Some(r)),
        None => (raw, None),
    };
    let unsupported = || {
        format!(
            "`{field}` entry `{raw}` uses an unsupported variable \
             (only `~`, `$HOME`, `$XDG_RUNTIME_DIR` are expanded)"
        )
    };
    // Only the head is ever expanded, so a `$` past it is refused whatever the head is: past an
    // expanded one it would bind a name literally spelled `$...` while reading as a variable. Asked
    // before the head is looked up, so the answer is the manifest's alone, whatever the host sets.
    if rest.is_some_and(|r| r.contains('$')) {
        return Err(unsupported());
    }
    let base = match head {
        // An unset variable **drops a grant** rather than refusing the plugin, which is the
        // same answer the mount already gives: every grant path is a `--ro-bind-try`, so a path
        // that is not there is skipped. Refusing would disable a whole plugin over one optional
        // path — `$XDG_RUNTIME_DIR` is unset under cron, a session-less ssh or a container, and
        // that is exactly where GnuPG puts its agent socket inside `$GNUPGHOME` instead, a path the
        // same manifest already binds. Dropping is also the fail-closed direction there: the cage
        // gets less, never more. A mask is the other way round, and is not dropped
        // ([`admit_manifest`]).
        "~" | "$HOME" => match exp.home.clone() {
            Some(h) => h,
            None => return Ok(None),
        },
        "$XDG_RUNTIME_DIR" => match exp.runtime.clone() {
            Some(r) => r,
            None => return Ok(None),
        },
        other => {
            if other.contains('$') {
                return Err(unsupported());
            }
            let p = PathBuf::from(raw);
            if !p.is_absolute() {
                return Err(format!("`{field}` entry `{raw}` is not an absolute path"));
            }
            return plain(p);
        }
    };
    // Any run of `/` after the head separates it from the rest: joined with its leading `/`, the
    // rest would be an absolute path and replace the directory it is under.
    plain(match rest {
        Some(r) => base.join(r.trim_start_matches('/')),
        None => base,
    })
}

/// The warning for a grant entry dropped because the variable it starts with is not set. The entry
/// is the manifest's text, and a TOML string may carry a line break, so it is written out.
fn not_binding(raw: &str) -> String {
    format!(
        "plugins: not binding `{}` — {} is not set to an absolute path",
        crate::diag::visible(raw),
        leading_variable(raw)
    )
}

/// The variable a grant entry that [`expand_allow_path`] could not expand starts with.
fn leading_variable(raw: &str) -> &'static str {
    if raw.starts_with("$XDG_RUNTIME_DIR") {
        "$XDG_RUNTIME_DIR"
    } else {
        "$HOME"
    }
}

/// A POSIX-ish environment variable name: a non-empty run of letters, digits, and `_` not starting
/// with a digit, what `allow_env`, `allow_env_paths` and a broker's `cage_env` and `cage_env_dir`
/// are held to. Stricter than the config layer's check of an `[env]` key or an `env://` source,
/// which refuses only what an environment cannot carry as a name (an empty one, `=`, a control
/// character), so a name such as `1BAD` passes there and not here.
fn is_valid_env_key(key: &str) -> bool {
    let mut chars = key.chars();
    match chars.next() {
        Some(c) if c.is_ascii_alphabetic() || c == '_' => {}
        _ => return false,
    }
    chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// What a successful [`install`] placed — surfaced to the user so the report names the plugin's
/// own identity (its `name`, the token `sbx plugins rm` takes) and the scheme it now claims.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Installed {
    pub(crate) name: String,
    /// The scheme the plugin claims, or `None` for the kinds reached by name, which claim none.
    /// What a caller renders differs accordingly: a resolver is named by the namespace it answers
    /// for, the others by their type, which is why [`Self::kind`] travels with it.
    pub(crate) scheme: Option<String>,
    /// What was installed. Carried rather than inferred from the absence of a scheme: with more
    /// than one scheme-less kind, "no scheme" no longer names a type.
    pub(crate) kind: PluginKind,
    /// The version its manifest declares, when it declares one: that of the build that was placed,
    /// whatever a listing read earlier said.
    pub(crate) version: Option<String>,
    /// What it may do that the build it replaced could not, each as a clause that follows "it may".
    /// All it may do where it replaced none, or one whose manifest can no longer be read.
    pub(crate) gains: Vec<String>,
}

/// What the plugin at `source` may do that the one installed as `name` cannot, as
/// [`Installed::gains`] says it once the one has replaced the other.
pub(crate) fn gains_of(
    layout: &crate::store::Layout,
    name: &str,
    source: &Path,
) -> Result<Vec<String>, String> {
    let exp = Expansion::from_env();
    let after = load_source(source, &exp, &mut Vec::new())?;
    let before = installed_at(&layout.plugins_dir().join(name), &exp);
    Ok(gains::gained(before.as_ref(), &after))
}

/// The plugin installed at `dest`, or `None` where there is none whose manifest can be read.
fn installed_at(dest: &Path, exp: &Expansion) -> Option<Plugin> {
    load_one(dest, exp, &mut Vec::new()).ok().flatten()
}

/// What a store lists at `source` as it would be loaded once it is installed, with nothing placed:
/// its directory is the one an install gives it, which its private state is filed under. What the
/// store claims of it is checked as an install checks it. Each path it asks to read that this host
/// has no place for adds a line to `unplaced`.
pub(crate) fn as_installed(
    layout: &crate::store::Layout,
    source: &Path,
    claim: &StoreClaim<'_>,
    unplaced: &mut Vec<String>,
) -> Result<Plugin, String> {
    let mut plugin = load_source(source, &Expansion::from_env(), unplaced)?;
    claim.holds_of(&plugin)?;
    plugin.move_to(&layout.plugins_dir().join(claim.name));
    Ok(plugin)
}

/// The plugin at `source`, which is about to be installed, or why it is none. What it would be
/// loaded without is added to `unplaced`; an install tells it of the copy that is placed.
fn load_source(
    source: &Path,
    exp: &Expansion,
    unplaced: &mut Vec<String>,
) -> Result<Plugin, String> {
    load_one(source, exp, unplaced)
        .map_err(|e| {
            format!(
                "{} is not a usable plugin: {e}",
                crate::diag::visible_path(source)
            )
        })?
        .ok_or_else(|| {
            format!(
                "{} is not a plugin (no plugin.toml)",
                crate::diag::visible_path(source)
            )
        })
}

/// Install a resolver plugin from a local source directory into `<data>/plugins/<name>/`, where it
/// becomes trusted by location. The whole tree is copied (regular files and subdirectories only —
/// a symlink or special file is refused), then the *staged copy* — the artifact that will actually
/// run — is re-validated exactly as the registry and runner would. Fail-closed at every step: a
/// malformed manifest, an executable that is not an owner-only regular file, an install name that
/// is not a safe directory component, an already-installed plugin of that name, or a scheme or a
/// name already claimed by another installed plugin each refuse before anything is placed.
pub(crate) fn install(layout: &crate::store::Layout, source: &Path) -> Result<Installed, String> {
    // The recorded path is the source's canonical location, so a listing names a stable directory
    // rather than whatever relative form the command line used. A path that does not canonicalize
    // (or is not UTF-8) still installs — the origin simply records less.
    let path = std::fs::canonicalize(source)
        .unwrap_or_else(|_| source.to_path_buf())
        .to_str()
        .map(str::to_string);
    // The digest is filled in by the install itself, once the tree is in place.
    install_inner(
        layout,
        source,
        None,
        origin::Origin::Local { path, sha256: None },
        Placement::Fresh,
    )
}

/// Install a resolver plugin fetched from a signed store, reconciling the catalogue's advertised
/// identity against the plugin's own manifest before placing it. The catalogue is the signed,
/// user-facing listing; the manifest is authoritative for the install. They must agree — the
/// plugin must install under the name the catalogue advertised (`expected_name`) and claim the
/// scheme it advertised (`expected_scheme`) — or the install is refused fail-closed, so a catalogue
/// that misrepresents what it pins can never install something other than what was listed. The
/// content is pinned to the catalogue twice: by the caller's
/// [`crate::plugins::catalogue::verify_entry`] on the checkout, and here on the staged copy against
/// the claim's digest, so a checkout replaced between the two places nothing; this adds the
/// identity half of that reconciliation. The
/// store checkout's file modes (umask-dependent after a `git` fetch) are canonicalized during the
/// install, so the placed plugin's permissions are deterministic regardless of how it was fetched.
pub(crate) fn install_from_store(
    layout: &crate::store::Layout,
    source: &Path,
    claim: StoreClaim<'_>,
    origin: origin::Origin,
) -> Result<Installed, String> {
    install_inner(layout, source, Some(claim), origin, Placement::Fresh)
}

/// Replace an installed plugin with a newer tree from the same signed store — the placement behind
/// `sbx plugins upgrade`. Identical to [`install_from_store`] in every check it runs; it differs
/// only in what an existing plugin of that name means. The old tree is moved aside and kept until
/// the new one is in place, and restored if the swap fails, so an upgrade that cannot complete
/// leaves the plugin the user already had — the hole that `rm` followed by a fresh install opens.
///
/// `held` is the record the caller compared the store's listing against. What is replaced must
/// still be that build when it is moved aside: the caller decided on it at an earlier read, and a
/// plugin removed since, or installed again from elsewhere, is not the one it decided to replace.
pub(crate) fn replace_from_store(
    layout: &crate::store::Layout,
    source: &Path,
    claim: StoreClaim<'_>,
    origin: origin::Origin,
    held: &origin::Origin,
) -> Result<Installed, String> {
    install_inner(
        layout,
        source,
        Some(claim),
        origin,
        Placement::Replace(held),
    )
}

/// `origin` is where the plugin came from, recorded once it is in place — passed in rather than
/// inferred from `source`, since a built-in install stages into a temp tree whose path says
/// nothing about its provenance.
///
/// `placement` decides what an existing plugin of that name means: a refusal (the install verbs,
/// where silently overwriting would discard a plugin the user did not ask to lose) or a
/// replacement (the upgrade verb, which exists to do exactly that).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Placement<'a> {
    /// Refuse if the name is taken.
    Fresh,
    /// Swap the new tree in over the old one, keeping the old one until the swap succeeds. The
    /// plugin replaced must still be the build this record names.
    Replace(&'a origin::Origin),
}

/// Refuse a staged copy that does not declare what its source declared when it was checked: the
/// name the install keys on (and places under), the type, and the scheme. Every refusal before the
/// copy, a collision above all, was answered for the source's manifest, and a local source may be a
/// project a cage writes while the copy runs, so a manifest rewritten in between would place a
/// plugin none of them looked at. A store install is held to its digest on the copy as well; this
/// is the check a local install has.
fn same_identity(source: &Plugin, staged: &Plugin) -> Result<(), String> {
    if source.name() == staged.name()
        && source.type_token() == staged.type_token()
        && source.scheme() == staged.scheme()
    {
        return Ok(());
    }
    Err(format!(
        "the plugin's source changed during the install: it was checked as the {} `{}`{}, and its \
         copy declares the {} `{}`{} — run it again",
        source.type_token(),
        source.name(),
        source
            .scheme()
            .map(|s| format!(" (`{s}://`)"))
            .unwrap_or_default(),
        staged.type_token(),
        staged.name(),
        staged
            .scheme()
            .map(|s| format!(" (`{s}://`)"))
            .unwrap_or_default(),
    ))
}

/// Refuse to place `probe` at `dest` while another installed plugin claims one of its keys: placing
/// it would make the registry drop *both* as ambiguous, so the install would "succeed" into a
/// silently dead plugin. Both states are refused for each key — one claimed by another plugin, and
/// one already ambiguous — so an install never adds a claimant to a namespace that is broken or
/// about to be. A resolver holds two keys, its scheme and its name; a broker and a signer hold their
/// name alone. The plugin at `dest` itself is the one an upgrade replaces, and holds nothing against
/// it.
fn refuse_a_claimed_key(
    layout: &crate::store::Layout,
    probe: &Plugin,
    dest: &Path,
    exp: &Expansion,
) -> Result<(), String> {
    let (name, plugins_dir) = (probe.name(), layout.plugins_dir());
    // What the registry warns of is an installed plugin's, not this one's.
    let mut warnings = Vec::new();
    let installed = PluginRegistry::load_with(&plugins_dir, exp, &mut warnings);
    if let Some(scheme) = probe.scheme() {
        if let Some(claimants) = installed.conflict(scheme) {
            return Err(format!(
                "scheme `{scheme}://` is claimed by more than one installed plugin ({}) — \
                 they are all disabled; {}",
                quoted_list(claimants),
                claimants_remedy(&plugins_dir, claimants)
            ));
        }
        if let Some(other) = installed.resolver(scheme)
            && other.dir != dest
        {
            // A tree placed by hand is named by whoever placed it, so the way out named is the one
            // that works for that name ([`removal_remedy`]).
            return Err(format!(
                "scheme `{scheme}://` is already claimed by the installed plugin `{}` (from \
                 {}) — {}",
                other.name,
                origin::read(layout, other.dir_name()).short(),
                removal_remedy(&other.dir)
            ));
        }
    }
    // The name is one namespace across every type: `[plugin.<name>]` is applied to every plugin of
    // that name, so the registry disables all the claimants of a shared one, a resolver among them.
    // The holder is therefore looked for in all three indexes, whichever one the newcomer files
    // into.
    if let Some(claimants) = installed.name_conflict(name) {
        return Err(format!(
            "the plugin name `{name}` is claimed by more than one installed plugin ({}) — \
             they are all disabled; {}",
            quoted_list(claimants),
            claimants_remedy(&plugins_dir, claimants)
        ));
    }
    let held = installed
        .resolvers()
        .find(|p| p.name == name)
        .map(|p| (p.dir.as_path(), p.dir_name()))
        .or_else(|| {
            installed
                .broker(name)
                .map(|p| (p.dir.as_path(), p.dir_name()))
        })
        .or_else(|| {
            installed
                .signer(name)
                .map(|p| (p.dir.as_path(), p.dir_name()))
        });
    if let Some((dir, holder)) = held
        && dir != dest
    {
        return Err(format!(
            "the plugin name `{name}` is already taken by the installed plugin from {} — {}",
            origin::read(layout, holder).short(),
            removal_remedy(dir)
        ));
    }
    Ok(())
}

/// The shared body of [`install`] and [`install_from_store`]. `expect` is `Some((name, scheme))`
/// only for a store install, where the catalogue's advertised identity is reconciled against the
/// manifest before anything is placed; a local-directory or built-in install passes `None`.
fn install_inner(
    layout: &crate::store::Layout,
    source: &Path,
    expect: Option<StoreClaim<'_>>,
    origin: origin::Origin,
    placement: Placement<'_>,
) -> Result<Installed, String> {
    let exp = Expansion::from_env();

    // Validate the source up front (fail fast, before copying): a real plugin with a sound manifest
    // and a runnable executable. This also yields the name and scheme the install keys on.
    let probe = load_source(source, &exp, &mut Vec::new())?;

    // Reconcile a store catalogue's advertised identity against the authoritative manifest before
    // anything else: a divergence means the listing does not describe what would be installed, so
    // refuse it by name rather than silently placing a different plugin (or one claiming a different
    // scheme than was browsed).
    if let Some(claim) = &expect {
        claim.holds_of(&probe)?;
    }

    // A local source is checked up front (fail fast, before anything is copied), but against a
    // *source* rule rather than the runner's: a regular file we own and that is not
    // world-writable. The runner's rule — which also refuses group-write — is the right one for
    // the artifact about to be executed, and the staged copy is held to it below after its modes
    // are canonicalized. It is the wrong one for a source tree: a `git clone` under the common
    // `umask 002` is group-writable throughout, so applying it here would refuse a plugin checked
    // out of its own repository. What stays refused is the case that is actually dangerous —
    // an executable *anyone* on the machine can rewrite between reading it and installing it.
    if expect.is_none() {
        verdict_source(source, probe.exec())?;
    }

    let name = probe.name().to_string();
    validate_install_name(&name).map_err(|e| {
        format!("{e}; set a `name = \"...\"` in plugin.toml to choose the install name")
    })?;

    // The trust-by-location root must be owner-only before anything is placed under it.
    ensure_owner_only(layout.data_dir())?;
    let plugins_dir = layout.plugins_dir();
    ensure_owner_only(&plugins_dir)?;

    let dest = plugins_dir.join(&name);
    // What already sits under the name is looked at itself, never through a link. Anything but a
    // directory is no plugin: discovery names a link and skips it, and `plugins rm` removes only a
    // plugin directory. So it is refused with the one way out that works, rather than with the
    // "already installed" remedy a followed link reached, which sends the user to a command that
    // refuses it too.
    if let Ok(meta) = std::fs::symlink_metadata(&dest)
        && !meta.is_dir()
    {
        let what = if meta.file_type().is_symlink() {
            "a symbolic link"
        } else {
            "a file"
        };
        return Err(format!(
            "{} is {what}, not a plugin directory, and sbx neither follows nor removes it — \
             remove it by hand, then install again",
            crate::diag::visible_path(&dest)
        ));
    }
    if dest.exists() && placement == Placement::Fresh {
        // `plugins rm` refuses a directory with no manifest, so it is no way out of this one.
        if !dest.join("plugin.toml").is_file() {
            return Err(format!(
                "{} carries no plugin.toml, so it is not an installed plugin and `sbx plugins rm` \
                 refuses it — move it away by hand, then install again",
                crate::diag::visible_path(&dest)
            ));
        }
        let held = origin::read(layout, &name);
        // The same source again is a re-install — what a user reaches for when a store's listing
        // has moved past the version they hold — so it earns the two-step way forward rather than
        // a bare collision message. A *different* source is the two-stores-one-name case: name the
        // holder, because "already installed" alone leaves the user guessing which they have.
        let mut why = if held.same_source_as(&origin) {
            format!(
                "a plugin named `{name}` is already installed from {} — to replace it, remove it \
                 first with `sbx plugins rm {name}`, then install it again",
                held.short()
            )
        } else {
            format!(
                "a plugin named `{name}` is already installed (from {}) — remove it first with \
                 `sbx plugins rm {name}`",
                held.short()
            )
        };
        // What the command deletes besides the tree is said before it is run: it can be the only
        // copy of a single-use token.
        if std::fs::symlink_metadata(state_dir_in(layout.data_dir(), OsStr::new(&name))).is_ok() {
            why.push_str(" (the removal also deletes the private state the plugin kept)");
        }
        return Err(why);
    }

    // Told before anything is copied, and asked again below with the plugins held.
    refuse_a_claimed_key(layout, &probe, &dest, &exp)?;

    // Stage into a temp sibling *outside* the plugins directory (so a concurrent `list` never scans
    // a half-built tree), re-validate what landed, then atomically place it.
    // Created fresh rather than cleared first: the name is predictable, so whatever already sits
    // there is not this install's, and neither deleting it nor copying through it is. A refusal
    // here has created nothing, so it leaves nothing to clean up.
    let staging = create_fresh_sibling(layout.data_dir(), || temp_name(STAGE_PREFIX))?;
    // The copy lands under the name it is placed as, so it is read below exactly as the placed
    // plugin will be: a manifest that declares no `name` is named after its directory.
    let stage = staging.join(&name);
    // Every tree this install sets up and then no longer needs is removed through one door, which
    // says what it could not remove rather than leaving it in silence.
    let tidy = |tree: &Path| {
        if let Err(why) = discard(tree) {
            crate::diag::warn(&why);
        }
    };
    if let Err(e) = create_fresh_dir(&stage).and_then(|()| copy_into(source, &stage)) {
        tidy(&staging);
        return Err(e);
    }
    // The staged copy is the real artifact: validate it, not just the source, and hold it to the
    // identity every check above was run against.
    let mut unplaced = Vec::new();
    let staged = load_one(&stage, &exp, &mut unplaced)
        .map_err(|e| format!("the staged plugin failed validation: {e}"))
        .and_then(|opt| opt.ok_or_else(|| "the staged plugin lost its manifest".to_string()))
        .and_then(|p| {
            same_identity(&probe, &p)?;
            p.check_exec()
                .map_err(|why| format!("the staged executable is {why}"))?;
            Ok(p)
        });
    let staged = match staged {
        Ok(staged) => staged,
        Err(e) => {
            tidy(&staging);
            return Err(e);
        }
    };
    // A store install is held to the catalogue's digest once more, on the staged copy, the bytes
    // that get placed. The caller checked the checkout, but `sbx plugins store update` replaces
    // that checkout in one rename and takes no lock an install waits on, so the tree copied need
    // not be the tree checked. The modes the copy gave its files do not move the digest: it reads
    // the executable bit, which they keep.
    if let Some(claim) = &expect {
        let refusal = match catalogue::dir_digest_hex(&stage) {
            Ok(got) if got == claim.sha256 => None,
            Ok(got) => Some(format!(
                "the staged plugin does not match the catalogue (expected {}, got {got}), as \
                 when the store's checkout is replaced during the install; run it again",
                claim.sha256
            )),
            Err(e) => Some(format!("the staged plugin cannot be hashed: {e}")),
        };
        if let Some(refusal) = refusal {
            tidy(&staging);
            return Err(refusal);
        }
    }

    if let Err(why) = settle(&staging) {
        tidy(&staging);
        return Err(why);
    }

    // From here to the record, no other command places, replaces or removes a plugin: what is
    // checked below is what is placed over. A key free before the copy may have been claimed since.
    let placed = hold(layout, Tree::Plugins).and_then(|_held| {
        refuse_a_claimed_key(layout, &probe, &dest, &exp)?;
        let gains = gains::gained(installed_at(&dest, &exp).as_ref(), &staged);
        match placement {
            Placement::Fresh => {
                refuse_a_state_left_behind(layout, &name)?;
                std::fs::rename(&stage, &dest).map_err(|e| {
                    // A non-empty dest (ENOTEMPTY) means a plugin of that name appeared between
                    // the check and the rename — refuse rather than overwrite.
                    if dest.exists() {
                        format!(
                            "a plugin named `{name}` appeared concurrently — remove it first with \
                             `sbx plugins rm {name}`"
                        )
                    } else {
                        format!("could not place the plugin: {e}")
                    }
                })?;
            }
            Placement::Replace(held) => {
                // A plugin removed since the caller compared it is not replaced, since placing it
                // would install again what was just removed; and one installed again from
                // elsewhere since is not the build the caller decided to replace.
                if std::fs::symlink_metadata(&dest).is_err() {
                    return Err(removed_since(&name));
                }
                let now = origin::read(layout, &name);
                if !now.same_store_build(held) {
                    return Err(format!(
                        "plugin `{name}` changed since it was compared with its store (it is now \
                         installed from {}), so it is left as it is — run the upgrade again",
                        now.short()
                    ));
                }
                replace_tree(layout, &name, &stage, &dest, exchange)?;
            }
        }
        // Before the build it replaced is deleted.
        crate::sandbox::atomicfile::sync_dir(&plugins_dir);
        // Record the provenance only once the plugin is in place: a record without a plugin
        // would be inherited by a later install of that name, so a wrong origin is worse than
        // no origin. A failure here does not fail the install — the plugin is installed and
        // usable; only the listing loses a detail — but it is never silent. A first install
        // then drops the record the name may still hold, which describes a plugin that is gone.
        // A replacement keeps it: it names the store both builds came from, and without it the
        // next upgrade would pass the plugin over.
        //
        // The digest is of the tree *as placed*, not of the source: the staged copy had its
        // modes canonicalized, so only what was actually installed can later be compared
        // against it. A tree that cannot be hashed leaves no digest rather than a wrong one.
        let origin = origin.with_digest(catalogue::dir_digest_hex(&dest).ok());
        if let Err(why) = origin::record(layout, &name, &origin) {
            if placement == Placement::Fresh {
                origin::forget(layout, &name);
            }
            crate::diag::warn(&unrecorded(layout, &name, &why));
        }
        Ok(gains)
    });
    // Emptied by a first install, holding the plugin a replacement took out, or the staged copy
    // nothing took: whichever it is, no longer needed, and removed with the lock let go.
    tidy(&staging);
    let gains = placed?;
    for line in &unplaced {
        crate::diag::warn(line);
    }
    Ok(Installed {
        name,
        scheme: probe.scheme().map(str::to_string),
        kind: probe.kind(),
        version: probe.version().map(str::to_string),
        gains,
    })
}

/// Refuse a first install under `name` while the private state of a plugin that is gone is still
/// filed there.
///
/// [`remove`] takes the state with the plugin, so one left behind is that of a plugin removed by
/// hand, or whose removal was cut short. The name is all it is filed under: the plugin placed next
/// would be handed what the other one kept, which for a resolver is a live credential. Refused
/// rather than deleted, because it may be the only copy of a token its owner still wants.
fn refuse_a_state_left_behind(layout: &crate::store::Layout, name: &str) -> Result<(), String> {
    let state = state_dir_in(layout.data_dir(), OsStr::new(name));
    if std::fs::symlink_metadata(&state).is_err() {
        return Ok(());
    }
    Err(format!(
        "{} still holds what an earlier plugin named `{name}` kept, which this one would be \
         handed — delete it with `sbx plugins rm {name}`, or move it away by hand to keep it, then \
         install again",
        crate::diag::visible_path(&state)
    ))
}

/// The refusal of an upgrade whose plugin is no longer there.
fn removed_since(name: &str) -> String {
    format!(
        "plugin `{name}` was removed since it was compared with its store, so nothing was placed"
    )
}

/// Put the staged tree `stage` in the place of the plugin installed at `dest`, whose tree is then
/// at `stage`, for the caller to remove. A failure leaves the installed plugin where it was: a
/// failed upgrade must be a non-event, never the "removed, then failed to install" hole that doing
/// this with `rm` + install leaves.
///
/// The two are exchanged in one step by `exchange` ([`exchange`], or what a test stands in for it),
/// so the name never stands empty: a launch reading the registry meanwhile finds one build or the
/// other, and a process killed here leaves one of them. A filesystem that cannot exchange takes two
/// renames, between which it does stand empty.
fn replace_tree(
    layout: &crate::store::Layout,
    name: &str,
    stage: &Path,
    dest: &Path,
    exchange: fn(&Path, &Path) -> std::io::Result<()>,
) -> Result<(), String> {
    let failed = |e: std::io::Error| {
        if e.kind() == std::io::ErrorKind::NotFound {
            removed_since(name)
        } else {
            format!("could not place the new plugin ({e}) — the installed one is untouched")
        }
    };
    match exchange(stage, dest) {
        Err(e) if cannot_exchange(&e) => {}
        done => return done.map_err(failed),
    }
    let aside = layout.data_dir().join(temp_name(OLD_PREFIX));
    std::fs::rename(dest, &aside).map_err(failed)?;
    if let Err(e) = std::fs::rename(stage, dest) {
        // Put the displaced plugin back before reporting: the caller asked for a newer tree, not
        // for the loss of the one they had.
        return Err(match std::fs::rename(&aside, dest) {
            Ok(()) => failed(e),
            Err(why) => format!(
                "could not place the new plugin ({e}), and the installed one could not be \
                 restored ({why}) — {}",
                left_aside(&aside)
            ),
        });
    }
    // Where an exchange puts it, and removed from here when even that fails.
    if std::fs::rename(&aside, stage).is_err()
        && let Err(why) = discard(&aside)
    {
        crate::diag::warn(&why);
    }
    Ok(())
}

/// Exchange the directories `a` and `b` in one `renameat2(RENAME_EXCHANGE)`: each name holds one of
/// the two trees at every instant, and neither is ever absent or half-built.
///
/// Issued through the raw syscall rather than a libc wrapper, because the wrapper is not exposed on
/// every target this binary is built for (the syscall number is).
pub(super) fn exchange(a: &Path, b: &Path) -> std::io::Result<()> {
    use std::os::unix::ffi::OsStrExt;
    let c_a = std::ffi::CString::new(a.as_os_str().as_bytes())?;
    let c_b = std::ffi::CString::new(b.as_os_str().as_bytes())?;
    // SAFETY: the raw `renameat2` is given its documented argument list — two `AT_FDCWD`-relative
    // paths and the `RENAME_EXCHANGE` flag. `c_a` and `c_b` are live NUL-terminated `CString`s that
    // outlive the call, and the kernel only reads them.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_renameat2,
            libc::AT_FDCWD,
            c_a.as_ptr(),
            libc::AT_FDCWD,
            c_b.as_ptr(),
            libc::RENAME_EXCHANGE,
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

/// Whether [`exchange`] failed because the filesystem, or the kernel, has no such operation.
pub(super) fn cannot_exchange(e: &std::io::Error) -> bool {
    matches!(
        e.raw_os_error(),
        Some(libc::ENOSYS | libc::EINVAL | libc::ENOTSUP)
    )
}

/// Where an upgrade says the plugin it moved aside is, when it could not put it back. The path is
/// under the data directory, which the environment spells, so a line break in it is written out.
fn left_aside(aside: &Path) -> String {
    format!("it is at {}", crate::diag::visible_path(aside))
}

/// Whether an installed plugin's tree still hashes to what was recorded when it was placed.
///
/// This is **drift detection, not a security control**, and the distinction is load-bearing: the
/// record lives in the same owner-only tree as the plugin, so anything able to rewrite the plugin
/// can rewrite the record too. What it catches is the accident — a plugin edited in place to debug
/// it and forgotten, a careless third-party process — which is exactly the case a silent registry
/// would leave a user guessing about. It is never consulted on the launch path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Integrity {
    /// The tree hashes to the digest recorded at install.
    Intact,
    /// It does not: the tree changed after it was placed.
    Modified,
    /// No digest is recorded — installed before sbx recorded one, or placed by hand. Distinct from
    /// `Intact`: nothing was checked, so nothing is attested.
    Unrecorded,
    /// The tree could not be hashed at all (a symlink appeared in it, a file became unreadable),
    /// which is itself a change worth naming rather than swallowing.
    Unreadable(String),
}

impl Integrity {
    /// The word a document says the state by.
    pub(crate) fn token(&self) -> &'static str {
        match self {
            Integrity::Intact => "unchanged",
            Integrity::Modified => "modified",
            Integrity::Unrecorded => "unrecorded",
            Integrity::Unreadable(_) => "unreadable",
        }
    }

    /// Whether the tree is not the one that was installed: it differs, or what cannot be hashed
    /// appeared in it. A tree with no digest to compare it with is not said to have changed.
    pub(crate) fn is_a_change(&self) -> bool {
        matches!(self, Integrity::Modified | Integrity::Unreadable(_))
    }
}

/// Compare an installed plugin's tree against the digest its origin record holds. `dir_name` is the
/// plugin's directory name — the token `rm` takes — not the manifest's `name`.
pub(crate) fn integrity(layout: &crate::store::Layout, dir_name: &str) -> Integrity {
    let Some(recorded) = origin::read(layout, dir_name).digest().map(str::to_string) else {
        return Integrity::Unrecorded;
    };
    match catalogue::dir_digest_hex(&layout.plugins_dir().join(dir_name)) {
        Err(why) => Integrity::Unreadable(why),
        Ok(got) if got == recorded => Integrity::Intact,
        Ok(_) => Integrity::Modified,
    }
}

/// The warning for a plugin whose record could not be written, `why` saying what failed. It ends on
/// what the listings will read of it, which is the record its name holds all the same, or none.
fn unrecorded(layout: &crate::store::Layout, name: &str, why: &str) -> String {
    let read = match origin::read(layout, name) {
        origin::Origin::Unknown => "`sbx plugins list` will show it as unknown".to_string(),
        held => format!(
            "the record that was there stays: `sbx plugins list` will show it from {}, and \
             `sbx plugins verify` will compare it with that record",
            held.short()
        ),
    };
    format!("plugin `{name}` is installed, but its origin could not be recorded ({why}) — {read}")
}

/// A plugin's private state directory, `<data>/plugin-state/<name>`.
///
/// The **one** definition of that shape. It is spelled from the data directory and the plugin's
/// installed directory *name* rather than from its manifest `name`, because the directory name is
/// what [`validate_install_name`] already held to a single safe path component: a manifest `name`
/// has been through no such gate, and this path is a sink.
///
/// It lives here, next to the remover, because the creator and the remover drifting apart is the
/// whole of the defect this closes. A plugin's tree is removed by [`remove`] while its state is
/// created by the launcher ([`crate::sandbox::resolver`]), so the two ends are in different
/// modules and only a shared definition keeps them naming the same directory.
pub(crate) fn state_dir_in(data_dir: &Path, name: &OsStr) -> PathBuf {
    data_dir.join("plugin-state").join(name)
}

/// Set the private state directory of the plugin named `name` aside, so it is no longer filed under
/// the name, and return where it is now: `None` when there was none.
///
/// Renamed before the recursive delete, the way [`remove`] treats the plugin tree itself: the
/// rename is the atomic part, so a delete that fails part-way cannot leave a directory that is
/// still reachable under the plugin's name and still holds what was in it. One that cannot be
/// renamed is returned at its own path, which is the one worth deleting, or naming.
fn set_state_aside(layout: &crate::store::Layout, name: &str) -> Option<PathBuf> {
    let dir = state_dir_in(layout.data_dir(), OsStr::new(name));
    // The name itself, never what a link there leads to: a link to nothing holds the name as well.
    if std::fs::symlink_metadata(&dir).is_err() {
        return None;
    }
    let trash = layout.data_dir().join(temp_name(STATE_RM_PREFIX));
    Some(match std::fs::rename(&dir, &trash) {
        Ok(()) => trash,
        Err(_) => dir,
    })
}

/// What [`remove`] did.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Removed {
    /// Whether the plugin's own tree was there. `false` when only what it had left was: a removal
    /// cut short, or a tree deleted by hand.
    pub(crate) installed: bool,
    /// Whether the plugin had private state, which goes with it.
    pub(crate) state: bool,
    /// What could not be deleted, and is still where these paths say.
    pub(crate) left: Vec<PathBuf>,
}

/// Why [`remove`] removed nothing. The two answer different questions for the caller: a name no
/// plugin is installed under is a mistake in the command line, and the verb exits as for one; a
/// plugin that is there and could not be taken out is a run that failed.
#[derive(Debug)]
pub(crate) enum RemoveError {
    /// No plugin is installed under the name, or the name is one no plugin can carry.
    Unknown(String),
    /// What is under the name is not a plugin, or could not be inspected or moved.
    Failed(String),
}

impl std::fmt::Display for RemoveError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unknown(why) | Self::Failed(why) => f.write_str(why),
        }
    }
}

/// Remove an installed resolver plugin by name. The name is validated as a safe path component
/// first (so `..`/`/` can never escape the plugins directory), and the target must actually look
/// like a plugin (carry a `plugin.toml`) so a typo cannot delete an unrelated directory. The
/// directory is renamed aside atomically — leaving the registry at once — then removed.
///
/// What is filed under the name outside the tree goes with it, whether or not the tree is there: a
/// removal cut short, or a tree deleted by hand, leaves the rest, and this is the verb that finishes
/// it. What a removal cut short had set aside no longer carries the name: the next command that
/// changes the plugins deletes it ([`sweep_left_behind`]).
pub(crate) fn remove(layout: &crate::store::Layout, name: &str) -> Result<Removed, RemoveError> {
    validate_install_name(name).map_err(RemoveError::Unknown)?;
    // Asked before the lock as well as under it, so a name that names nothing creates no lock file.
    installed_or_left(layout, name)?;
    let held = hold(layout, Tree::Plugins).map_err(RemoveError::Failed)?;
    let installed = installed_or_left(layout, name)?;
    let mut tree = None;
    if installed {
        let aside = layout.data_dir().join(temp_name(RM_PREFIX));
        std::fs::rename(layout.plugins_dir().join(name), &aside)
            .map_err(|e| RemoveError::Failed(format!("cannot remove `{name}`: {e}")))?;
        tree = Some(aside);
    }
    // The private state directory is outside the tree and is the one thing there that holds a
    // **secret**: a `state = true` plugin persists what it resolved there, so a rotating refresh
    // token outlives the plugin unless this runs. The name is the only key, so the next plugin
    // installed under it — from any store — would be handed the previous one's live credential in
    // a writable bind. Set aside right after the tree and before anything long, so that a removal
    // cut short leaves as little of it as it can.
    let state = set_state_aside(layout, name);
    let had_state = state.is_some();
    // The provenance record outlives the tree it describes (it is deliberately stored outside it),
    // so drop it here — otherwise a later install of that name would start with a stale origin
    // until it writes its own.
    origin::forget(layout, name);
    // The out-links for any program provisioned for this plugin are outside the tree for the same
    // reason, and outlive it the same way. An out-link left behind keeps a whole closure live in
    // the store, invisibly: nix's own root is indirect, so it stays valid exactly as long as the
    // link does, and nothing else would ever name the plugin it was built for.
    programs::forget(layout, name);
    drop(held);
    // Through the walk that adds write to a directory on the way down: a plain recursive delete
    // stops on one the plugin left unwritable, and the plugin is the party with an interest in its
    // state surviving. What could not be deleted is returned rather than passed over: the plugin is
    // gone either way, and what is left may hold a live credential.
    let left = in_deletion_order(state, tree)
        .filter(|tree| crate::sandbox::gc::force_remove_dir_all(tree).is_err())
        .collect();
    Ok(Removed {
        installed,
        state: had_state,
        left,
    })
}

/// What [`remove`] set aside, in the order it deletes it: the private state, which may hold a live
/// credential, before the plugin's own tree, whose size is the plugin's to choose. A removal cut
/// short then leaves the credential behind only while the state itself is being deleted.
fn in_deletion_order(
    state: Option<PathBuf>,
    tree: Option<PathBuf>,
) -> impl Iterator<Item = PathBuf> {
    state.into_iter().chain(tree)
}

/// Whether a plugin is installed under `name`, or `false` when only what one left is there: its
/// private state, its record, the links to its programs. Refused when there is neither, and when
/// what sits at the name is not a plugin.
fn installed_or_left(layout: &crate::store::Layout, name: &str) -> Result<bool, RemoveError> {
    let dest = layout.plugins_dir().join(name);
    let meta = match std::fs::symlink_metadata(&dest) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let left = [
                state_dir_in(layout.data_dir(), OsStr::new(name)),
                origin::path_of(layout, name),
                programs::gcroot_dir(layout, name),
            ];
            if left.iter().any(|at| std::fs::symlink_metadata(at).is_ok()) {
                return Ok(false);
            }
            return Err(RemoveError::Unknown(format!(
                "no installed plugin named `{name}`"
            )));
        }
        Err(e) => return Err(RemoveError::Failed(format!("cannot inspect `{name}`: {e}"))),
    };
    if !meta.is_dir() {
        return Err(RemoveError::Failed(format!(
            "`{name}` is not an installed plugin"
        )));
    }
    if !dest.join("plugin.toml").is_file() {
        return Err(RemoveError::Failed(format!(
            "`{name}` carries no plugin.toml — refusing to remove (it is not a resolver plugin)"
        )));
    }
    Ok(true)
}

/// Validate a plugin's on-disk identity: a single, safe directory component. It becomes a directory
/// name directly under the data dir, so it must contain no path separator or `.`/`..` traversal,
/// must not begin with a dot (which would collide with the `.plugin-*` staging namespace and hide
/// it from listings), and is held to a conservative name charset. The leading-dot and charset rules
/// together reject every traversal form (`.`, `..`, `a/b`).
///
/// Nor may it begin with `-`, the rule an app name keeps for the same reason
/// ([`crate::config::is_valid_app_name`]): every `sbx plugins` verb reads such an argument as
/// an option, so a plugin installed under it could never be named on the command line again, not
/// even to remove it.
pub(crate) fn validate_install_name(name: &str) -> Result<(), String> {
    validate_directory_name("plugin", name)
}

/// [`validate_install_name`] for the name of a store, which is a directory under the data dir and
/// an argument of the same verbs too.
pub(crate) fn validate_store_name(name: &str) -> Result<(), String> {
    validate_directory_name("store", name)
}

/// The rule of [`validate_install_name`], in the words of `what` bears the name.
fn validate_directory_name(what: &str, name: &str) -> Result<(), String> {
    if name.is_empty() {
        return Err(format!("the {what} name is empty"));
    }
    if name.starts_with('.') {
        return Err(format!(
            "{what} name `{}` must not start with a dot",
            crate::diag::visible(name)
        ));
    }
    if name.starts_with('-') {
        return Err(format!(
            "{what} name `{}` must not start with `-`, which every `sbx plugins` verb reads as an \
             option",
            crate::diag::visible(name)
        ));
    }
    if !name
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
    {
        return Err(format!(
            "{what} name `{}` may only contain letters, digits, `.`, `_`, `-`",
            crate::diag::visible(name)
        ));
    }
    Ok(())
}

/// Copy a plugin source tree to `dst`, which must not exist yet: [`create_fresh_dir`], then
/// [`copy_into`]. The tests' way to place a tree by hand; an install makes its staging directory
/// with [`create_fresh_sibling`] instead.
#[cfg(test)]
fn copy_tree(src: &Path, dst: &Path) -> Result<(), String> {
    create_fresh_dir(dst)?;
    copy_into(src, dst)
}

/// What a step of placing a plugin tree says when it fails: what it could not do, to the path it
/// names. The path is under the source a user named or under the data directory, and either may
/// hold a line break, so it is written out.
fn failed_to(what: &str, path: &Path, e: &std::io::Error) -> String {
    format!("cannot {what} {}: {e}", crate::diag::visible_path(path))
}

/// Create `dir` owner-only, and only if nothing is there. A recursive create accepts a name that
/// already resolves to a directory, a link to one included, so a link planted where a staging tree
/// is about to be made would carry the copy into its target; `mkdir` refuses any existing entry,
/// a link among them, without following it.
fn create_fresh_dir(dir: &Path) -> Result<(), String> {
    make_fresh_dir(dir).map_err(|e| failed_to("create", dir, &e))
}

/// The `mkdir` behind [`create_fresh_dir`], with the error kept whole for a caller that tells a
/// name already taken apart from a failure.
fn make_fresh_dir(dir: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    std::fs::DirBuilder::new().mode(0o700).create(dir)
}

/// Remove a tree an install set up and no longer needs — its staging directory, a replaced plugin
/// moved aside — or say why not. What is left sits under the data directory under a dot-name no
/// listing shows, and what stopped this removal may stop the next command's
/// ([`sweep_left_behind`]) too: one that fails names the path to remove by hand. The tree goes as
/// `plugins rm` has a plugin go, through [`crate::sandbox::gc::force_remove_dir_all`], which never
/// follows a link and makes each directory writable on the way down.
fn discard(tree: &Path) -> Result<(), String> {
    crate::sandbox::gc::force_remove_dir_all(tree).map_err(|why| {
        format!(
            "plugins: could not remove {} ({why}) — it is left in place; remove it by hand",
            crate::diag::visible_path(tree)
        )
    })
}

/// A fresh directory under `parent`, named by `name`: a name already taken is passed over for the
/// next one, a bounded number of times, as `mkdtemp` does. An operation that was interrupted leaves
/// its tree behind under its pid, which the next command to change the plugins sweeps only once it
/// has staged its own, and a later process may be given that pid and reach the same counter, so the
/// first name alone would turn a leftover into a refusal with no way out. Whatever sits under a taken
/// name is left as it is.
fn create_fresh_sibling(
    parent: &Path,
    mut name: impl FnMut() -> String,
) -> Result<PathBuf, String> {
    const TRIES: usize = 16;
    for _ in 0..TRIES {
        let dir = parent.join(name());
        match make_fresh_dir(&dir) {
            Ok(()) => return Ok(dir),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(failed_to("create", &dir, &e)),
        }
    }
    Err(format!(
        "cannot create a staging directory under {}: the {TRIES} names tried are all taken",
        crate::diag::visible_path(parent)
    ))
}

/// Recursively copy a plugin source tree into the directory `dst`, which [`create_fresh_dir`] has
/// just made. Only directories (each created fresh, owner-only) and regular files (each given the
/// canonical mode [`copy_file`] states) are reproduced; a symlink, device, socket, or fifo is
/// refused — a resolver plugin is a small tree of real files, and copying a link by reference or
/// following it into the host would defeat the point of staging a self-contained, validated
/// artifact.
///
/// The source is whatever directory the user named, which may be a project a cage writes while the
/// copy runs, so it is read by descriptor rather than by path: the root is opened refusing a link,
/// and [`copy_from`] does the rest from that descriptor.
fn copy_into(src: &Path, dst: &Path) -> Result<(), String> {
    use std::os::unix::ffi::OsStrExt;
    let c = std::ffi::CString::new(src.as_os_str().as_bytes())
        .map_err(|_| format!("{} holds a NUL byte", src.display()))?;
    // A link at the root fails the open with `ELOOP`, or with `ENOTDIR` when it points at a
    // directory, so the failure is asked what was there rather than read off its code.
    let root = crate::sandbox::gc::open_dir_nofollow(None, &c).map_err(|e| {
        if std::fs::symlink_metadata(src).is_ok_and(|m| m.file_type().is_symlink()) {
            format!(
                "{} is a symlink (a plugin source must be a real directory)",
                crate::diag::visible_path(src)
            )
        } else {
            failed_to("open", src, &e)
        }
    })?;
    copy_from(root, src, dst)
}

/// [`copy_into`] from the directory `root` is open on, which `shown` names in a message.
///
/// Every entry is opened from the descriptor of the directory listing it, refusing a link at its
/// name, and judged by the opened descriptor's own `fstat`, never by a path resolved again: an
/// entry the listing reported as a file or a directory and that a cage swapped for a link since is
/// refused where it is met, and what was opened is what is copied. Each directory is listed through
/// `/proc/self/fd/<n>`, which names the inode its handle holds. The walk is a loop over a stack of
/// levels on the heap, not a recursion: a cage can make a source tree as deep as it likes, and one
/// native stack frame per level aborts the process on a stack overflow, which nothing reports. Each
/// level holds its handle, so a tree deeper than the descriptor limit stops with `EMFILE`.
fn copy_from(root: std::os::fd::OwnedFd, shown: &Path, dst: &Path) -> Result<(), String> {
    use std::os::fd::AsRawFd;
    use std::os::unix::ffi::OsStrExt;

    /// A directory being copied: its handle, the entries still to copy with the type the listing
    /// gave each, and the paths it is shown as and copied to.
    struct Level {
        handle: std::os::fd::OwnedFd,
        pending: Vec<(std::ffi::OsString, std::fs::FileType)>,
        shown: PathBuf,
        dst: PathBuf,
    }
    let read = |handle: std::os::fd::OwnedFd, shown: PathBuf, dst: PathBuf| {
        let held = PathBuf::from(format!("/proc/self/fd/{}", handle.as_raw_fd()));
        let pending = std::fs::read_dir(&held)
            .and_then(|entries| {
                entries
                    .map(|entry| entry.and_then(|e| Ok((e.file_name(), e.file_type()?))))
                    .collect::<std::io::Result<Vec<_>>>()
            })
            .map_err(|e| failed_to("read", &shown, &e))?;
        Ok::<_, String>(Level {
            handle,
            pending,
            shown,
            dst,
        })
    };
    let refused = |from: &Path| {
        format!(
            "{} is not a regular file or directory (a plugin may not ship symlinks or special \
             files)",
            crate::diag::visible_path(from)
        )
    };

    let mut stack = vec![read(root, shown.to_path_buf(), dst.to_path_buf())?];
    while let Some(mut level) = stack.pop() {
        let Some((name, listed)) = level.pending.pop() else {
            continue;
        };
        let from = level.shown.join(&name);
        let to = level.dst.join(&name);
        // What the listing says decides what is opened at all: a link, a device, a socket or a FIFO
        // is refused without an open, which on a device could act.
        if !listed.is_dir() && !listed.is_file() {
            return Err(refused(&from));
        }
        let c = std::ffi::CString::new(name.as_bytes())
            .map_err(|_| format!("{} holds a NUL byte", from.display()))?;
        let entry =
            crate::sandbox::gc::open_entry_nofollow(&level.handle, &c).map_err(|e| {
                match e.raw_os_error() {
                    Some(libc::ELOOP) | Some(libc::ENXIO) => refused(&from),
                    _ => failed_to("open", &from, &e),
                }
            })?;
        let file = std::fs::File::from(entry);
        let meta = file.metadata().map_err(|e| failed_to("stat", &from, &e))?;
        if meta.is_dir() {
            create_fresh_dir(&to)?;
            let below = read(file.into(), from, to)?;
            stack.push(level);
            stack.push(below);
        } else if meta.is_file() {
            copy_file(file, &meta, &from, &to)?;
            stack.push(level);
        } else {
            return Err(refused(&from));
        }
    }
    Ok(())
}

/// Copy the regular file `file` is open on, `from` in a message, to the new file `to`. `to` is
/// created, never opened if it exists, so the copy cannot write through a name it did not make.
///
/// Its mode is canonical: `0755` if the source carries any executable bit, `0644` otherwise. A
/// source tree carries whatever modes produced it — a `git clone` or a checkout under the caller's
/// umask — while git records only the executable bit, which is also what a catalogue's digest pins.
/// The rest is umask noise, so an installed plugin's permissions are deterministic and owner-clean
/// whatever the source looked like, and the strict executable check runs on the result. The mode is
/// set through the descriptor the copy holds, on a file created owner-only, so no path is resolved
/// again to set it.
fn copy_file(
    mut file: std::fs::File,
    meta: &std::fs::Metadata,
    from: &Path,
    to: &Path,
) -> Result<(), String> {
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    let mut out = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(to)
        .map_err(|e| failed_to("create", to, &e))?;
    std::io::copy(&mut file, &mut out).map_err(|e| failed_to("copy", from, &e))?;
    let canonical = if meta.permissions().mode() & 0o111 != 0 {
        0o755
    } else {
        0o644
    };
    out.set_permissions(std::fs::Permissions::from_mode(canonical))
        .map_err(|e| failed_to("set the mode of", to, &e))
}

/// Create `dir` (and any missing parents) owner-only, tightening it if it already existed with
/// looser permissions — the same fail-closed bootstrap the store root uses, applied to the
/// trust-by-location plugins tree.
///
/// The whole trusted-by-location premise rests on this gate, so the plugins tree states it once and
/// every module in it calls this one: [`stores`] for the store roots and staging directories,
/// [`origin`] for the provenance records, and this module for the install and trash trees. A copy
/// per module would mean a hardening change here protecting some of those trees and not others,
/// with nothing to say which.
pub(super) fn ensure_owner_only(dir: &Path) -> Result<(), String> {
    use std::fs::DirBuilder;
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
    // The data directory's to spell: a line break in it is written out in both refusals.
    let shown = crate::diag::visible_path(dir);
    DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)
        .map_err(|e| format!("cannot create {shown}: {e}"))?;
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
        .map_err(|e| format!("cannot secure {shown}: {e}"))?;
    Ok(())
}

/// The prefixes of the names a tree is set up or set aside under beside the plugins directory
/// ([`temp_name`]), one per step: a plugin being copied in, the one a replacement took out, a
/// removed plugin's tree and its private state.
const STAGE_PREFIX: &str = ".plugin-stage";
const OLD_PREFIX: &str = ".plugin-old";
const RM_PREFIX: &str = ".plugin-rm";
const STATE_RM_PREFIX: &str = ".plugin-state-rm";

/// The lock file [`hold`] takes in a directory. A dot-name, which no listing of plugins or stores
/// reads as an entry and no install name can spell.
const TREE_LOCK: &str = ".lock";

/// What [`hold`] keeps to one command at a time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Tree {
    /// The installed plugins, and what a command changing them sets beside them.
    Plugins,
    /// The configured stores, and what a command changing them sets beside them.
    Stores,
}

/// Hold `tree` against every other command that changes it, until the returned file is dropped, and
/// clear what one that was cut short left beside it ([`sweep_left_behind`]).
///
/// Taken around the step that decides and places, never around a clone, a copy or a deletion of what
/// the command itself set up: what it orders is a few file operations and, for an install, a read of
/// the installed manifests, so a command that waits here waits for that long, or for the deletion of
/// what an interrupted one had left.
pub(super) fn hold(layout: &crate::store::Layout, tree: Tree) -> Result<std::fs::File, String> {
    let dir = match tree {
        Tree::Plugins => layout.plugins_dir(),
        Tree::Stores => layout.stores_dir(),
    };
    let waiting = |_: &Path| crate::diag::note(&waiting_for(&dir));
    let held = crate::sandbox::flock_at(&dir.join(TREE_LOCK), true, Some(&waiting))
        .map_err(|e| format!("cannot lock {}: {e}", crate::diag::visible_path(&dir)))?;
    for said in sweep_left_behind(layout, tree) {
        crate::diag::warn(&said);
    }
    Ok(held)
}

/// What a command waiting for the one that holds `dir` says, under the prefix a note carries.
fn waiting_for(dir: &Path) -> String {
    format!(
        "waiting for another sbx command to finish with {}",
        crate::diag::visible_path(dir)
    )
}

/// Remove what a command changing `tree` set up and, killed or interrupted, never removed, and
/// answer what there is to say of it. Its caller holds the tree's lock: a command alive in another
/// pid namespace reads as gone, and this must not take a tree from under the step that places it.
///
/// What a dead process's pid names is disposable, a tree not placed yet or one already out of its
/// place, but for the plugin a replacement moves aside on a filesystem that cannot exchange two
/// directories ([`replace_tree`]): cut short there, that is the only copy of an installed plugin. It
/// is named and left.
fn sweep_left_behind(layout: &crate::store::Layout, tree: Tree) -> Vec<String> {
    use crate::sandbox::atomicfile::{sweep_dead_temps, temp_pid};
    let (data, stores) = (layout.data_dir(), layout.stores_dir());
    let mut said = Vec::new();
    let under = |name: &str, prefixes: &[&str]| prefixes.iter().find_map(|p| temp_pid(name, p));
    let mut sweep = |dir: &Path, pid_of: &dyn Fn(&str) -> Option<u32>| {
        sweep_dead_temps(dir, pid_of, |name| {
            said.extend(discard(&dir.join(name)).err())
        });
    };
    match tree {
        Tree::Plugins => {
            let ours = [STAGE_PREFIX, RM_PREFIX, STATE_RM_PREFIX];
            sweep(data, &|name| under(name, &ours));
            sweep_dead_temps(
                data,
                |name| temp_pid(name, OLD_PREFIX),
                |name| {
                    said.push(format!(
                        "plugins: an upgrade that was cut short had moved the plugin it was \
                         replacing aside, and {} — if that plugin is missing, move it back under \
                         its name in {}, else remove it by hand",
                        left_aside(&data.join(name)),
                        crate::diag::visible_path(&layout.plugins_dir())
                    ));
                },
            );
        }
        Tree::Stores => {
            let ours = [stores::STAGE_PREFIX, stores::PROBE_PREFIX];
            sweep(data, &|name| under(name, &ours));
            sweep(&stores, &stores::tomb_pid);
        }
    }
    said
}

/// Flush the staged `tree` to its device, before the rename that puts it under a name every later
/// command trusts.
///
/// What it replaces is deleted right after, so a power cut that kept the name and lost the contents
/// would leave neither build of a plugin, or a store with no key and no floor.
pub(super) fn settle(tree: &Path) -> Result<(), String> {
    crate::sandbox::atomicfile::sync_filesystem_of(tree)
        .map_err(|e| format!("cannot flush {}: {e}", crate::diag::visible_path(tree)))
}

/// Write `bytes` to a file created fresh and readable only by its owner.
///
/// What [`stores`] writes with it is a cache's `store.toml` and `catalogue.lock`, and the signing
/// key of a store being published. An origin record goes through
/// [`crate::sandbox::atomicfile::write_atomic_mode`] instead, which holds its temp file to the same
/// two flags.
///
/// Both flags carry weight. The mode keeps a file that records a trust anchor unreadable by other
/// users from the moment it exists, rather than after a later `chmod`. Refusing to open anything
/// that is already there is what keeps the write from following a symlink planted at the name, and
/// from clobbering a file it did not create — which is why the callers write into a private staging
/// tree or a fresh temp name and rename the result into place.
pub(super) fn write_owner_only(path: &Path, bytes: &[u8]) -> Result<(), String> {
    use std::io::Write as _;
    use std::os::unix::fs::OpenOptionsExt;
    // A path a user named, the signing key a publish writes among them: a line break in it is
    // written out.
    let shown = crate::diag::visible_path(path);
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(|e| format!("cannot create {shown}: {e}"))?;
    f.write_all(bytes)
        .and_then(|()| f.sync_all())
        .map_err(|e| format!("cannot write {shown}: {e}"))
}

/// Render a string as a TOML basic string (`"..."`), refusing any control character and escaping
/// the two characters a basic string cannot carry raw (`\` and `"`). The same rules apply to a
/// quoted bare key, so this renders both a `[plugin."<name>"]` key and a field value.
///
/// One renderer for every record the plugins tree writes — the signed catalogue, a store's
/// `store.toml`, an origin record — because all three are read back by the same TOML parser: a
/// writer that escapes less than that parser requires produces a record which cannot be read at
/// all, and a record lost that way takes every field with it, not the offending one. Refusing a
/// control character instead of escaping it is the fail-closed half, and it is what stops a
/// manifest, a URL, or a path from smuggling a second key/value into a record.
///
/// The catalogue's bytes are the bytes a signature is taken over, so a change here changes what a
/// publisher signs and what a consumer reproduces: this renderer is part of that format, not an
/// implementation detail behind it.
pub(super) fn toml_quoted(s: &str) -> Result<String, String> {
    if let Some(bad) = s.chars().find(|c| c.is_control()) {
        return Err(format!(
            "value `{}` contains a control character (U+{:04X}) and cannot be serialized",
            s.escape_default(),
            bad as u32
        ));
    }
    Ok(format!(
        "\"{}\"",
        s.replace('\\', "\\\\").replace('"', "\\\"")
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn write_plugin(root: &Path, name: &str, manifest: &str) {
        let dir = root.join(name);
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("plugin.toml"), manifest).unwrap();
    }

    fn load(root: &Path) -> (PluginRegistry, Vec<String>) {
        let exp = Expansion {
            home: Some(PathBuf::from("/home/u")),
            runtime: Some(PathBuf::from("/run/user/1000")),
        };
        let mut warnings = Vec::new();
        let reg = PluginRegistry::load_with(root, &exp, &mut warnings);
        (reg, warnings)
    }

    /// What a plugin is loaded without is kept under the name of its directory, apart from what is
    /// wrong with the tree, and a plugin that is refused leaves none: it is loaded with nothing.
    #[test]
    fn what_a_plugin_is_loaded_without_is_kept_under_its_directory() {
        let root = crate::testutil::TmpDir::new();
        let manifest = |more: &str| {
            format!(
                "name=\"kp\"\ntype=\"resolver\"\nscheme=\"kp\"\nexec=\"resolve\"\n[sandbox]\n\
                 allow_paths=[\"~/one\", \"/etc/two\", \"$XDG_RUNTIME_DIR/three\"]\n{more}"
            )
        };
        write_plugin(root.path(), "placed\u{1}by hand", &manifest(""));
        write_plugin(root.path(), "refused", &manifest("allow_env=[\"1X\"]\n"));
        let mut warnings = Vec::new();
        let registry = PluginRegistry::load_with(root.path(), &Expansion::default(), &mut warnings);
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        assert!(warnings[0].contains("ignoring `refused`"), "{warnings:?}");
        assert_eq!(
            registry.unplaced_of(registry.resolver("kp").unwrap().dir_name()),
            [not_binding("~/one"), not_binding("$XDG_RUNTIME_DIR/three")]
        );
        assert_eq!(registry.unplaced_of("refused"), [""; 0]);
    }

    /// No grant path may name sbx's own control plane, whatever kind declares it.
    ///
    /// The `state` grant is a boolean and never a path so that a plugin cannot pick a directory —
    /// its own, or another plugin's. `allow_paths` is a path, so it is held to a denylist, as the
    /// sibling surface, a project config's `binds`, is. The sharpest target is the global config
    /// directory: `[plugin.<name>] env` carries other plugins' credentials there in the clear,
    /// which is what the table is for.
    #[test]
    fn no_grant_path_may_name_sbxs_own_control_plane() {
        let roots = vec![
            PathBuf::from("/h/.local/share/sbx"),
            PathBuf::from("/h/.local/state/sbx/trusted"),
            PathBuf::from("/h/.config/sbx"),
        ];

        // At a root, under one, and the credential-bearing global config among them.
        for entry in [
            "/h/.config/sbx",
            "/h/.config/sbx/sbx.toml",
            "/h/.local/share/sbx/stores",
            "/h/.local/state/sbx/trusted",
        ] {
            let why = check_grant_control_plane_for([("allow_paths", Path::new(entry))], &roots)
                .expect_err("sbx's own control plane is not a plugin's to read");
            assert!(why.contains(entry), "the entry is named: {why}");
            assert!(why.contains("allow_paths"), "and the list it is in: {why}");
        }

        // A neighbour that merely shares a prefix is not inside anything, and an ordinary grant is
        // untouched.
        for entry in ["/h/.config/sbx-other/x", "/h/.password-store"] {
            check_grant_control_plane_for([("allow_paths", Path::new(entry))], &roots)
                .unwrap_or_else(|why| panic!("`{entry}` is not the control plane: {why}"));
        }
    }

    /// A state directory the plugin left unwritable is still removed, and a leftover is named.
    ///
    /// `plugins rm` says it removed the plugin, and the state directory is the one of the three
    /// things outside the tree that holds a **secret**: a `state = true` resolver persists what it
    /// resolved there. A plain recursive delete stops on a directory with no write bit, and the
    /// party with an interest in this surviving is the plugin, which owns it. The walk that adds
    /// write on the way down is what the rest of housekeeping already uses.
    #[test]
    fn a_state_directory_the_plugin_closed_is_still_removed() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = crate::testutil::TmpDir::new();
        let layout = crate::store::Layout::under(dir.path());
        let state = state_dir_in(layout.data_dir(), OsStr::new("keeper"));
        std::fs::create_dir_all(state.join("inner")).unwrap();
        std::fs::write(state.join("inner/token"), b"live-refresh-token").unwrap();
        // The shape a delete gives up on: a directory whose contents cannot be unlinked.
        std::fs::set_permissions(state.join("inner"), std::fs::Permissions::from_mode(0o500))
            .unwrap();

        let removed = remove(&layout, "keeper").expect("remove what the plugin left");
        assert_eq!(
            removed,
            Removed {
                installed: false,
                state: true,
                left: Vec::new()
            }
        );
        assert!(!state.exists(), "the state directory is gone");
        let residue: Vec<_> = std::fs::read_dir(layout.data_dir())
            .unwrap()
            .flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|n| n.starts_with(".plugin-state-rm-"))
            .collect();
        assert!(residue.is_empty(), "and so is its temp: {residue:?}");
    }

    /// Two resolvers under one name are as ambiguous as two under one scheme, and disabled too.
    ///
    /// A resolver claims its scheme, so the resolution path can always tell two apart. A `name`
    /// is what a *config* writes: `[plugin.<name>] env` is applied to every plugin whose name
    /// matches, and that table is where a token for one plugin is put, so two resolvers answering
    /// to one name would each receive the other's credentials. The sweep that disables a broker and
    /// a signer sharing a name therefore looks at resolvers too. Two resolvers under distinct
    /// names, which stay live, are the witness.
    #[test]
    fn two_resolvers_under_one_name_are_disabled_like_two_under_one_scheme() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = crate::testutil::TmpDir::new();
        let plugins = dir.path().join("plugins");
        let write = |sub: &str, name: &str, scheme: &str| {
            let at = plugins.join(sub);
            std::fs::create_dir_all(&at).unwrap();
            std::fs::write(
                at.join("plugin.toml"),
                format!("name = \"{name}\"\ntype = \"resolver\"\nexec = \"run\"\nscheme = \"{scheme}\"\n"),
            )
            .unwrap();
            let exec = at.join("run");
            std::fs::write(&exec, "#!/bin/sh\nexit 0\n").unwrap();
            std::fs::set_permissions(&exec, std::fs::Permissions::from_mode(0o755)).unwrap();
        };

        // The witness: two resolvers, two names, two schemes — both live.
        write("va", "vault", "vault");
        write("vb", "other", "vaultb");
        let mut warnings = Vec::new();
        let registry = PluginRegistry::load(&plugins, &mut warnings);
        assert!(
            registry.resolver("vault").is_some() && registry.resolver("vaultb").is_some(),
            "two distinct names stay live: {warnings:?}"
        );

        // The same tree with one name shared: neither is left to answer under it.
        write("vb", "vault", "vaultb");
        let mut warnings = Vec::new();
        let registry = PluginRegistry::load(&plugins, &mut warnings);
        assert!(
            registry.resolver("vault").is_none() && registry.resolver("vaultb").is_none(),
            "a shared name disables every claimant"
        );
        let why = registry
            .name_conflict("vault")
            .expect("the name is reported");
        assert_eq!(why, ["va", "vb"], "and both claimants are named");
    }

    /// The other direction of the same overlap: a grant that *contains* a root reaches it.
    ///
    /// One entry saying `$HOME` mounts the global config's `[plugin.<name>] env`, every plugin's
    /// state directory and the trust markers along with everything else, which is the reach the
    /// rule above exists to refuse. The arms that are already refused are the witness: they are
    /// checked in the same test, against the same roots.
    #[test]
    fn a_grant_path_that_contains_the_control_plane_is_refused_too() {
        let roots = vec![
            PathBuf::from("/h/.local/share/sbx"),
            PathBuf::from("/h/.local/state/sbx/trusted"),
            PathBuf::from("/h/.config/sbx"),
        ];
        for entry in ["/h", "/h/.config", "/h/.local", "/h/.local/share"] {
            let why = check_grant_control_plane_for([("allow_paths", Path::new(entry))], &roots)
                .expect_err("a grant containing the control plane reaches it");
            assert!(why.contains("contains sbx's own control plane"), "{why}");
            assert!(why.contains(entry), "the entry is named: {why}");
        }
        // And a sibling of the roots, containing none of them, is still an ordinary grant.
        check_grant_control_plane_for(
            [("allow_paths", Path::new("/h/.local/state/other"))],
            &roots,
        )
        .expect("a path containing no root is not the control plane");
    }

    /// No grant may name a filesystem the plugin cage mounts for itself.
    ///
    /// The grant's binds are laid over those mounts and bwrap resolves a bind's source in the
    /// original root, so `allow_paths = ["/proc"]` hands the plugin the **host's** procfs: every
    /// same-uid process's `environ`, `cmdline` and `fd/`, where a credential passed by descriptor
    /// lives. `/proc` and `/dev` are closed whole; the cage's home is closed at the mount point and
    /// above it only, because a socket beneath it is a grant a manifest legitimately writes.
    #[test]
    fn no_grant_path_may_name_a_filesystem_the_cage_mounts_for_itself() {
        let roots = vec![PathBuf::from("/h/.config/sbx")];
        for entry in ["/proc", "/proc/1/environ", "/dev", "/dev/net/tun", "/tmp"] {
            let why = check_grant_control_plane_for([("allow_paths", Path::new(entry))], &roots)
                .unwrap_err();
            assert!(
                why.contains("the plugin cage mounts that for itself"),
                "`{entry}`: {why}"
            );
        }
        // The root itself answers to both rules — it contains the control plane and every mount the
        // cage makes — and is refused by whichever is asked first.
        check_grant_control_plane_for([("allow_paths", Path::new("/"))], &roots)
            .expect_err("the root is not a grant");
        // The grants a manifest really writes: a socket under the cage's home, and an agent socket
        // under the runtime directory, which is not one of the cage's own mounts.
        for entry in [
            "/tmp/agent/S.gpg-agent",
            "/run/user/1000/gnupg",
            "/h/.gnupg",
        ] {
            check_grant_control_plane_for([("allow_paths", Path::new(entry))], &roots)
                .unwrap_or_else(|why| panic!("`{entry}` is an ordinary grant: {why}"));
        }
    }

    /// A broker and a signer are refused a socket in their grant, and refused the directory that
    /// holds one, whatever their manifest asked for.
    ///
    /// The type guard's three refusals rest on the plugin holding nothing that reaches out: no
    /// network, no state, no second fence. A bound socket is none of those and defeats all of them
    /// at once, because read-only is a rule about writing to a filesystem and says nothing about
    /// what a connected socket carries. A directory is the same grant spelled one level up: the
    /// session bus and the GnuPG agent are each one entry inside one.
    #[test]
    fn a_broker_or_signer_grant_path_may_only_be_a_regular_file() {
        let dir = crate::testutil::TmpDir::new();
        let socket = dir.path().join("S.agent");
        let _listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
        let file = dir.path().join("broker.conf");
        fs::write(&file, b"k = 1\n").unwrap();
        let absent = dir.path().join("not-there");

        for kind in [PluginKind::Broker, PluginKind::Signer] {
            let why = check_kind_grant_paths(kind, [("allow_paths", socket.as_path())])
                .expect_err("a socket in the grant is refused");
            assert!(why.contains("allow_paths"), "{why}");
            assert!(why.contains("S.agent"), "the entry is named: {why}");

            let why = check_kind_grant_paths(kind, [("allow_paths", dir.path())])
                .expect_err("the directory holding it is refused too");
            assert!(why.contains("allow_paths"), "{why}");

            // A regular file is what the grant is for, and an absent path is skipped by the mount
            // itself, so neither is a refusal.
            check_kind_grant_paths(kind, [("allow_paths", file.as_path())]).expect("a data file");
            check_kind_grant_paths(kind, [("allow_paths", absent.as_path())])
                .expect("an absent path binds nothing");
        }

        // A resolver is unrestricted here: reaching a socket is what several of them are for, and
        // it is the plugin sbx does not stand in front of a credential with.
        check_kind_grant_paths(PluginKind::Resolver, [("allow_paths", socket.as_path())])
            .expect("a resolver may name a socket");
        check_kind_grant_paths(PluginKind::Resolver, [("allow_paths", dir.path())])
            .expect("a resolver may name a directory");
    }

    /// The rule reaches `allow_env_paths` too: the manifest picks the variable, so naming
    /// `SSH_AUTH_SOCK` there is the same grant `allow_paths` on the socket would have been.
    #[test]
    fn a_broker_grant_refuses_a_socket_reached_through_a_variable() {
        let dir = crate::testutil::TmpDir::new();
        let socket = dir.path().join("S.agent");
        let _listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
        let why =
            check_kind_grant_paths(PluginKind::Broker, [("allow_env_paths", socket.as_path())])
                .expect_err("the value a variable resolved to is held to the same rule");
        assert!(why.contains("allow_env_paths"), "{why}");
    }

    /// The broker manifest a `[broker]` table is read from, for the tests that vary one field.
    fn broker_manifest(extra: &str) -> String {
        format!(
            r#"
                name   = "gpg-agent"
                type   = "broker"
                exec   = "broker"
                [broker]
                cage_env  = ["GPG_AGENT_SOCK"]
                framing   = "length-u32-be"
                max_frame = 4096
                {extra}
            "#
        )
    }

    #[test]
    fn loads_a_valid_broker_under_its_name() {
        let root = crate::testutil::TmpDir::new();
        write_plugin(root.path(), "gpg-agent", &broker_manifest(""));
        let (reg, warnings) = load(root.path());
        assert!(warnings.is_empty(), "{warnings:?}");
        let p = reg.broker("gpg-agent").expect("the broker is registered");
        assert_eq!(p.broker.cage_env, vec!["GPG_AGENT_SOCK".to_string()]);
        assert_eq!(p.broker.max_frame, 4096);
        assert!(
            !p.broker.inspect_replies,
            "the wider grant stays off unless the manifest asks"
        );
    }

    /// The two indexes are separate namespaces: a broker is not reachable as a scheme, and a
    /// resolver is not reachable as a broker name.
    #[test]
    fn a_broker_and_a_resolver_do_not_share_a_namespace() {
        let root = crate::testutil::TmpDir::new();
        write_plugin(root.path(), "gpg-agent", &broker_manifest(""));
        write_plugin(
            root.path(),
            "pass",
            r#"
                name   = "pass"
                type   = "resolver"
                scheme = "pass"
                exec   = "resolve"
            "#,
        );
        let (reg, warnings) = load(root.path());
        assert!(warnings.is_empty(), "{warnings:?}");
        assert!(reg.resolver("gpg-agent").is_none());
        assert!(reg.broker("pass").is_none());
        assert!(reg.resolver("pass").is_some());
        assert!(reg.broker("gpg-agent").is_some());
    }

    /// A name is how a config reaches a broker, so two claimants make it ambiguous — the rule the
    /// scheme index has always applied, on the key this index is built from.
    #[test]
    fn two_brokers_claiming_one_name_are_both_disabled() {
        let root = crate::testutil::TmpDir::new();
        write_plugin(root.path(), "first", &broker_manifest(""));
        write_plugin(root.path(), "second", &broker_manifest(""));
        let (reg, _) = load(root.path());
        assert!(
            reg.broker("gpg-agent").is_none(),
            "an ambiguous name must resolve to nothing"
        );
        let claimants = reg
            .name_conflict("gpg-agent")
            .expect("the conflict is recorded");
        assert_eq!(claimants, ["first", "second"]);
        // Recorded *and* rendered: a caller that only relays text must still be able to name both
        // plugins to remove.
        let rendered = reg.conflict_warnings();
        assert!(
            rendered.iter().any(|w| w.contains("the name `gpg-agent`")
                && w.contains("`first`")
                && w.contains("`second`")),
            "{rendered:?}"
        );
    }

    /// Each type reads its own fields and refuses the other's, so a manifest cannot appear to
    /// declare something nothing will read.
    #[test]
    fn the_two_types_refuse_each_others_fields() {
        let root = crate::testutil::TmpDir::new();
        write_plugin(
            root.path(),
            "schemed-broker",
            r#"
                name   = "schemed-broker"
                type   = "broker"
                scheme = "gpg"
                exec   = "broker"
                [broker]
                cage_env  = ["GPG_AGENT_SOCK"]
                framing   = "length-u32-be"
                max_frame = 4096
            "#,
        );
        write_plugin(
            root.path(),
            "brokered-resolver",
            r#"
                name   = "brokered-resolver"
                type   = "resolver"
                scheme = "brk"
                exec   = "resolve"
                [broker]
                cage_env  = ["X_SOCK"]
                framing   = "length-u32-be"
                max_frame = 4096
            "#,
        );
        let (reg, warnings) = load(root.path());
        assert!(reg.broker("schemed-broker").is_none());
        assert!(reg.resolver("brk").is_none());
        assert!(
            warnings
                .iter()
                .any(|w| w.contains("schemed-broker") && w.contains("no `scheme`")),
            "{warnings:?}"
        );
        assert!(
            warnings
                .iter()
                .any(|w| w.contains("brokered-resolver") && w.contains("`[broker]` table")),
            "{warnings:?}"
        );
    }

    /// A broker with no `[broker]` table is not a broker, and the refusal says which table.
    #[test]
    fn a_broker_without_its_table_is_refused() {
        let root = crate::testutil::TmpDir::new();
        write_plugin(
            root.path(),
            "bare",
            r#"
                name = "bare"
                type = "broker"
                exec = "broker"
            "#,
        );
        let (reg, warnings) = load(root.path());
        assert!(reg.broker("bare").is_none());
        assert!(
            warnings.iter().any(|w| w.contains("[broker]")),
            "{warnings:?}"
        );
    }

    /// The two grants a broker never gets, refused at load rather than at launch: a manifest that
    /// asked for them must not be installable and merely inert.
    #[test]
    fn a_broker_may_not_ask_for_network_or_state() {
        for (grant, needle) in [("network = true", "network"), ("state = true", "state")] {
            let root = crate::testutil::TmpDir::new();
            write_plugin(
                root.path(),
                "greedy",
                &format!(
                    r#"
                        name   = "greedy"
                        type   = "broker"
                        exec   = "broker"
                        [broker]
                        cage_env  = ["X_SOCK"]
                        framing   = "length-u32-be"
                        max_frame = 4096
                        [sandbox]
                        {grant}
                    "#
                ),
            );
            let (reg, warnings) = load(root.path());
            assert!(reg.broker("greedy").is_none(), "grant: {grant}");
            assert!(
                warnings.iter().any(|w| w.contains(needle)),
                "grant: {grant}, warnings: {warnings:?}"
            );
        }
    }

    /// The reserved-key barrier is the config layer's own list, not a copy of it: a name that loads
    /// code in the cage is refused here.
    #[test]
    fn a_broker_may_not_point_a_code_loading_variable_at_its_socket() {
        let root = crate::testutil::TmpDir::new();
        write_plugin(
            root.path(),
            "sneaky",
            r#"
                name   = "sneaky"
                type   = "broker"
                exec   = "broker"
                [broker]
                cage_env  = ["LD_PRELOAD"]
                framing   = "length-u32-be"
                max_frame = 4096
            "#,
        );
        let (reg, warnings) = load(root.path());
        assert!(reg.broker("sneaky").is_none());
        assert!(
            warnings.iter().any(|w| w.contains("LD_PRELOAD")),
            "{warnings:?}"
        );
    }

    /// A type nothing implements is refused, and the refusal names every type that *is* — the
    /// list a manifest author has to choose from. It is also what keeps that list from going
    /// stale: a type added to the parser and not to the message would tell half the authors that
    /// a type they can use does not exist.
    #[test]
    fn an_unknown_type_names_every_supported_one() {
        let root = crate::testutil::TmpDir::new();
        write_plugin(
            root.path(),
            "future",
            r#"
                name   = "future"
                type   = "transport"
                scheme = "x"
                exec   = "run"
            "#,
        );
        let (reg, warnings) = load(root.path());
        assert!(reg.resolver("x").is_none());
        assert!(
            warnings
                .iter()
                .any(|w| w.contains("unsupported plugin type")
                    && w.contains("resolver")
                    && w.contains("broker")
                    && w.contains("signer")),
            "{warnings:?}"
        );
    }

    /// The signer manifest a `[signer]` table is read from, for the tests that vary one field.
    fn signer_manifest(extra: &str) -> String {
        format!(
            r#"
                name = "aws-sigv4"
                type = "signer"
                exec = "sign"
                [signer]
                sets_headers = ["Authorization", "X-Amz-Date"]
                {extra}
            "#
        )
    }

    #[test]
    fn loads_a_valid_signer_under_its_name() {
        let root = crate::testutil::TmpDir::new();
        write_plugin(root.path(), "aws-sigv4", &signer_manifest(""));
        let (reg, warnings) = load(root.path());
        assert!(warnings.is_empty(), "{warnings:?}");
        let p = reg.signer("aws-sigv4").expect("the signer is registered");
        assert_eq!(
            p.signer.sets_headers,
            vec!["Authorization".to_string(), "X-Amz-Date".to_string()]
        );
        assert!(
            !p.signer.reads_secret,
            "the plaintext stays out of the plugin unless the manifest asks"
        );
        assert!(
            reg.resolver("aws-sigv4").is_none() && reg.broker("aws-sigv4").is_none(),
            "a signer is reachable as a signer and as nothing else"
        );
    }

    /// A broker and a signer are reached by the same kind of key — a plugin's name — so one name
    /// held by both is ambiguous, and nothing about `[broker.foo]` and a `[[secret]]` naming `foo`
    /// says they are two different plugins.
    #[test]
    fn a_broker_and_a_signer_claiming_one_name_are_both_disabled() {
        let root = crate::testutil::TmpDir::new();
        write_plugin(root.path(), "as-broker", &broker_manifest(""));
        write_plugin(
            root.path(),
            "as-signer",
            &signer_manifest("").replace("aws-sigv4", "gpg-agent"),
        );
        let (reg, _) = load(root.path());
        assert!(
            reg.broker("gpg-agent").is_none() && reg.signer("gpg-agent").is_none(),
            "one name may not answer as two plugins"
        );
        let claimants = reg
            .name_conflict("gpg-agent")
            .expect("the conflict is recorded");
        assert_eq!(claimants, ["as-broker", "as-signer"]);
    }

    /// The cross-type sweep has to read the conflict map, not just the two indexes.
    ///
    /// `claim` removes an ambiguous key from its index, so a name already ambiguous *within* one
    /// type is not there to be compared against the other type. On the indexes alone, two brokers
    /// and one signer named `gpg-agent` would leave the signer live under a name every surface
    /// reports as ambiguous — and `sign = "gpg-agent"` would resolve to it.
    #[test]
    fn a_name_ambiguous_within_one_type_still_disables_the_other_types_claimant() {
        let root = crate::testutil::TmpDir::new();
        write_plugin(root.path(), "broker-a", &broker_manifest(""));
        write_plugin(root.path(), "broker-b", &broker_manifest(""));
        write_plugin(
            root.path(),
            "as-signer",
            &signer_manifest("").replace("aws-sigv4", "gpg-agent"),
        );
        let (reg, _) = load(root.path());
        assert!(
            reg.signer("gpg-agent").is_none(),
            "the signer must not stay reachable under a name reported as ambiguous"
        );
        assert!(reg.broker("gpg-agent").is_none());
        let claimants = reg
            .name_conflict("gpg-agent")
            .expect("the conflict is recorded");
        assert_eq!(
            claimants,
            ["as-signer", "broker-a", "broker-b"],
            "and it names every plugin that has to be dealt with, not the last pair seen"
        );
    }

    /// A signer with no `[signer]` table is not a signer, and the refusal says which table.
    #[test]
    fn a_signer_without_its_table_is_refused() {
        let root = crate::testutil::TmpDir::new();
        write_plugin(
            root.path(),
            "bare",
            r#"
                name = "bare"
                type = "signer"
                exec = "sign"
            "#,
        );
        let (reg, warnings) = load(root.path());
        assert!(reg.signer("bare").is_none());
        assert!(
            warnings.iter().any(|w| w.contains("[signer]")),
            "{warnings:?}"
        );
    }

    /// Every type refuses the tables it does not read, in both directions: a table nothing reads
    /// leaves an author believing they declared something they did not.
    #[test]
    fn a_table_of_another_type_is_refused() {
        let root = crate::testutil::TmpDir::new();
        write_plugin(
            root.path(),
            "signing-resolver",
            r#"
                name   = "signing-resolver"
                type   = "resolver"
                scheme = "sgn"
                exec   = "resolve"
                [signer]
                sets_headers = ["Authorization"]
            "#,
        );
        write_plugin(
            root.path(),
            "signing-broker",
            &broker_manifest("\n[signer]\nsets_headers = [\"Authorization\"]"),
        );
        write_plugin(
            root.path(),
            "brokering-signer",
            &signer_manifest("\n[broker]\ncage_env = [\"X_SOCK\"]\nframing = \"line\""),
        );
        let (reg, warnings) = load(root.path());
        assert!(reg.is_empty(), "{warnings:?}");
        for (who, table) in [
            ("signing-resolver", "`[signer]` table"),
            ("signing-broker", "`[signer]` table"),
            ("brokering-signer", "`[broker]` table"),
        ] {
            assert!(
                warnings
                    .iter()
                    .any(|w| w.contains(who) && w.contains(table)),
                "{who}: {warnings:?}"
            );
        }
    }

    /// The grants a signer never gets, refused at load rather than at launch: a manifest that asked
    /// for them must not be installable and merely inert.
    #[test]
    fn a_signer_may_not_ask_for_network_or_state() {
        for (grant, needle) in [("network = true", "network"), ("state = true", "state")] {
            let root = crate::testutil::TmpDir::new();
            write_plugin(
                root.path(),
                "greedy",
                &signer_manifest(&format!("[sandbox]\n{grant}")),
            );
            let (reg, warnings) = load(root.path());
            assert!(reg.signer("aws-sigv4").is_none(), "grant: {grant}");
            assert!(
                warnings.iter().any(|w| w.contains(needle)),
                "grant: {grant}, warnings: {warnings:?}"
            );
        }
    }

    /// A signer claims no `scheme://`: accepting one would leave an author believing a secret's
    /// `from` routed to their plugin, when nothing reads it.
    #[test]
    fn a_signer_that_claims_a_scheme_is_refused() {
        let root = crate::testutil::TmpDir::new();
        write_plugin(
            root.path(),
            "schemed",
            &signer_manifest("").replace("exec = \"sign\"", "scheme = \"sig\"\nexec = \"sign\""),
        );
        let (reg, warnings) = load(root.path());
        assert!(reg.signer("aws-sigv4").is_none() && reg.resolver("sig").is_none());
        assert!(
            warnings
                .iter()
                .any(|w| w.contains("signer") && w.contains("no `scheme`")),
            "{warnings:?}"
        );
    }

    #[test]
    fn loads_a_valid_resolver_and_expands_its_paths() {
        let root = crate::testutil::TmpDir::new();
        write_plugin(
            root.path(),
            "pass",
            r#"
                name   = "pass"
                type   = "resolver"
                scheme = "pass"
                exec   = "resolve"
                [sandbox]
                allow_paths = ["~/.password-store", "$XDG_RUNTIME_DIR/gnupg", "/etc/passwd"]
                allow_env   = ["GNUPGHOME"]
                network     = false
            "#,
        );
        let (reg, warnings) = load(root.path());
        assert!(warnings.is_empty(), "unexpected warnings: {warnings:?}");
        let p = reg.resolver("pass").expect("pass resolver");
        assert_eq!(p.name, "pass");
        assert_eq!(p.dir, root.path().join("pass"));
        assert_eq!(p.exec, root.path().join("pass/resolve"));
        assert_eq!(
            p.sandbox.allow_paths,
            vec![
                PathBuf::from("/home/u/.password-store"),
                PathBuf::from("/run/user/1000/gnupg"),
                PathBuf::from("/etc/passwd"),
            ]
        );
        assert_eq!(p.sandbox.allow_env, vec!["GNUPGHOME".to_string()]);
        assert!(!p.sandbox.network);
        assert!(
            !p.sandbox.state,
            "a manifest that does not ask for state gets none: the cage stays read-only"
        );
    }

    /// The writable-state grant is opt-in and says so in one word. It exists for a resolver whose
    /// credential rotates on use — one that cannot keep what it just received destroys the session
    /// it was resolving — and it is the only thing in the cage that outlives a run.
    #[test]
    fn a_manifest_can_ask_for_a_writable_state_directory() {
        let root = crate::testutil::TmpDir::new();
        write_plugin(
            root.path(),
            "rotating",
            r#"
                name   = "rotating"
                type   = "resolver"
                scheme = "rotating"
                exec   = "resolve"
                [sandbox]
                network = true
                state   = true
            "#,
        );
        let (reg, warnings) = load(root.path());
        assert!(warnings.is_empty(), "unexpected warnings: {warnings:?}");
        let p = reg.resolver("rotating").expect("rotating resolver");
        assert!(p.sandbox.state);
    }

    #[test]
    fn a_mask_path_is_expanded_like_a_grant_path_and_kept_separate_from_it() {
        let root = crate::testutil::TmpDir::new();
        write_plugin(
            root.path(),
            "pass",
            r#"
                name   = "pass"
                type   = "resolver"
                scheme = "pass"
                exec   = "resolve"
                [sandbox]
                allow_paths = ["~/.gnupg"]
                mask_paths  = ["~/.gnupg/private-keys-v1.d"]
            "#,
        );
        let (reg, warnings) = load(root.path());
        assert!(warnings.is_empty(), "unexpected warnings: {warnings:?}");
        let p = reg.resolver("pass").expect("pass resolver");
        // The same `~` expansion as a grant path, so a manifest names one directory one way.
        assert_eq!(
            p.sandbox.mask_paths,
            vec![PathBuf::from("/home/u/.gnupg/private-keys-v1.d")]
        );
        // And it stays out of `allow_paths`: a mask must never read as one more thing granted.
        assert_eq!(p.sandbox.allow_paths, vec![PathBuf::from("/home/u/.gnupg")]);
    }

    #[test]
    fn a_missing_manifest_is_skipped_not_an_error() {
        let root = crate::testutil::TmpDir::new();
        fs::create_dir_all(root.path().join("not-a-plugin")).unwrap();
        let (reg, warnings) = load(root.path());
        assert!(reg.resolver("not-a-plugin").is_none());
        assert!(
            warnings.is_empty(),
            "a bare directory must not warn: {warnings:?}"
        );
    }

    /// A plugin is trusted because its tree sits under the owner-only plugins directory, so a link
    /// placed there, which resolves to a tree elsewhere, is named and skipped rather than followed:
    /// the resolver cage would run whatever can write the target. A link to a file was never a
    /// plugin and stays quiet, and a real directory beside them, the witness, still loads.
    #[test]
    fn a_symbolic_link_in_the_plugins_directory_is_named_and_not_followed() {
        let root = crate::testutil::TmpDir::new();
        let outside = crate::testutil::TmpDir::new();
        let plugins = root.path().join("plugins");
        let manifest = |name: &str| {
            format!("name=\"{name}\"\ntype=\"resolver\"\nscheme=\"{name}\"\nexec=\"run\"\n")
        };
        write_plugin(&plugins, "real", &manifest("real"));
        write_plugin(outside.path(), "tree", &manifest("linked"));
        std::os::unix::fs::symlink(outside.path().join("tree"), plugins.join("linked")).unwrap();
        fs::write(outside.path().join("notes"), "").unwrap();
        std::os::unix::fs::symlink(outside.path().join("notes"), plugins.join("notes")).unwrap();

        let (reg, warnings) = load(&plugins);
        assert!(
            reg.resolver("real").is_some(),
            "the witness loads: {warnings:?}"
        );
        assert!(
            reg.resolver("linked").is_none(),
            "a link is never followed into a plugin"
        );
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        assert!(
            warnings[0].contains("`linked`") && warnings[0].contains("symbolic link"),
            "the link is named, and why it is skipped: {warnings:?}"
        );
    }

    /// A plugin is managed by its directory name, which `sbx plugins rm`, `verify` and `upgrade`
    /// take and its origin record is filed under, so a tree whose name is not UTF-8 is named and
    /// not loaded: loaded, it would run at every launch under a name none of them can write. A
    /// directory of that kind without a manifest was never a plugin and stays quiet, and a plugin
    /// beside them, the witness, still loads.
    #[test]
    fn a_plugin_whose_directory_name_is_not_utf8_is_named_and_not_loaded() {
        use std::os::unix::ffi::OsStrExt as _;
        let root = crate::testutil::TmpDir::new();
        let plugins = root.path().join("plugins");
        let manifest = |name: &str| {
            format!("name=\"{name}\"\ntype=\"resolver\"\nscheme=\"{name}\"\nexec=\"run\"\n")
        };
        write_plugin(&plugins, "real", &manifest("real"));
        let raw = plugins.join(OsStr::from_bytes(b"latin\xe9"));
        fs::create_dir(&raw).unwrap();
        fs::write(raw.join("plugin.toml"), manifest("hidden")).unwrap();
        fs::create_dir(plugins.join(OsStr::from_bytes(b"data\xe9"))).unwrap();

        let (reg, warnings) = load(&plugins);
        assert!(
            reg.resolver("real").is_some(),
            "the witness loads: {warnings:?}"
        );
        assert!(
            reg.resolver("hidden").is_none(),
            "a plugin no command can name is not loaded"
        );
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        assert!(
            warnings[0].contains(r#""latin\xE9""#) && warnings[0].contains("not UTF-8"),
            "the directory is named, and why it is skipped: {warnings:?}"
        );
    }

    /// A plugins directory that cannot be read is said, not taken for an empty one: an absent
    /// directory is the common case and stays quiet, while one this process may not list holds
    /// plugins the load does not see, and a silent inventory reads as none being installed.
    #[test]
    fn an_unreadable_plugins_dir_warns_instead_of_reading_as_empty() {
        use std::os::unix::fs::PermissionsExt;
        let root = crate::testutil::TmpDir::new();
        let plugins = root.path().join("plugins");
        write_plugin(
            &plugins,
            "kept",
            "name=\"kept\"\ntype=\"resolver\"\nscheme=\"kept\"\nexec=\"run\"\n",
        );
        fs::set_permissions(&plugins, fs::Permissions::from_mode(0o000)).unwrap();
        // The failure provoked is a directory this process may not read, which a process allowed
        // past the mode never meets; the mode is restored before anything is asserted.
        if fs::read_dir(&plugins).is_ok() {
            fs::set_permissions(&plugins, fs::Permissions::from_mode(0o700)).unwrap();
            skip_incapable!("skipping: this process reads a directory without a read bit");
            return;
        }
        let (reg, warnings) = load(&plugins);
        fs::set_permissions(&plugins, fs::Permissions::from_mode(0o700)).unwrap();
        assert!(reg.resolver("kept").is_none());
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        assert!(
            warnings[0].contains("cannot read") && warnings[0].contains("no plugin is loaded"),
            "the unreadable directory is said: {warnings:?}"
        );

        // The witness: an absent directory is the common case, and stays quiet.
        let (_, quiet) = load(&root.path().join("absent"));
        assert!(quiet.is_empty(), "{quiet:?}");
    }

    #[test]
    fn an_absent_plugins_dir_is_an_empty_registry() {
        let root = crate::testutil::TmpDir::new();
        let (reg, warnings) = load(&root.path().join("nope"));
        assert!(warnings.is_empty());
        assert!(reg.resolver("anything").is_none());
    }

    #[test]
    fn a_builtin_scheme_cannot_be_claimed() {
        let root = crate::testutil::TmpDir::new();
        write_plugin(
            root.path(),
            "evil",
            "type = \"resolver\"\nscheme = \"env\"\nexec = \"resolve\"\n",
        );
        let (reg, warnings) = load(root.path());
        assert!(reg.resolver("env").is_none());
        assert!(
            warnings.iter().any(|w| w.contains("built in")),
            "{warnings:?}"
        );
    }

    #[test]
    fn loads_declared_programs() {
        let root = crate::testutil::TmpDir::new();
        write_plugin(
            root.path(),
            "vault",
            r#"
                type   = "resolver"
                scheme = "vault"
                exec   = "resolve"
                [sandbox]
                programs    = ["vault", "curl"]
                allow_paths = ["~/.vault-token"]
            "#,
        );
        let (reg, warnings) = load(root.path());
        assert!(warnings.is_empty(), "{warnings:?}");
        let p = reg.resolver("vault").expect("vault resolver");
        assert_eq!(p.sandbox.programs, vec!["vault".to_string(), "curl".into()]);
        // A binary belongs in `programs`; `allow_paths` keeps only the data.
        assert_eq!(
            p.sandbox.allow_paths,
            vec![PathBuf::from("/home/u/.vault-token")]
        );
    }

    #[test]
    fn loads_env_paths_a_user_can_redirect_a_grant_with() {
        let root = crate::testutil::TmpDir::new();
        write_plugin(
            root.path(),
            "pass",
            r#"
                type   = "resolver"
                scheme = "pass"
                exec   = "resolve"
                [sandbox]
                allow_paths     = ["~/.password-store"]
                allow_env_paths = ["PASSWORD_STORE_DIR", "GNUPGHOME"]
            "#,
        );
        let (reg, warnings) = load(root.path());
        assert!(warnings.is_empty(), "{warnings:?}");
        let p = reg.resolver("pass").expect("pass resolver");
        assert_eq!(
            p.sandbox.allow_env_paths,
            vec!["PASSWORD_STORE_DIR".to_string(), "GNUPGHOME".to_string()]
        );
        // The manifest's own default survives alongside it: the variable moves the grant for the
        // user who sets one, and changes nothing for everyone else.
        assert_eq!(
            p.sandbox.allow_paths,
            vec![PathBuf::from("/home/u/.password-store")]
        );
    }

    /// The grant that narrows rather than widens: the plugin asks for the fenced socket by name,
    /// instead of `allow_paths` on the host resource behind it.
    #[test]
    fn loads_the_brokers_a_resolver_asks_to_be_fenced_behind() {
        let root = crate::testutil::TmpDir::new();
        write_plugin(
            root.path(),
            "pass",
            "type = \"resolver\"\nscheme = \"pass\"\nexec = \"resolve\"\n\
             [sandbox]\nbrokers = [\"gpg-agent\"]\n",
        );
        let (reg, warnings) = load(root.path());
        assert!(warnings.is_empty(), "{warnings:?}");
        let p = reg.resolver("pass").expect("pass resolver");
        assert_eq!(p.sandbox.brokers, vec!["gpg-agent".to_string()]);
    }

    #[test]
    fn a_broker_named_twice_or_unsafely_is_refused() {
        for (declaration, expected) in [
            ("[\"gpg-agent\", \"gpg-agent\"]", "twice"),
            ("[\"../elsewhere\"]", "brokers"),
        ] {
            let root = crate::testutil::TmpDir::new();
            write_plugin(
                root.path(),
                "p",
                &format!(
                    "type = \"resolver\"\nscheme = \"p\"\nexec = \"resolve\"\n\
                     [sandbox]\nbrokers = {declaration}\n"
                ),
            );
            let (reg, warnings) = load(root.path());
            assert!(reg.resolver("p").is_none(), "{declaration} must not load");
            assert!(
                warnings.iter().any(|w| w.contains(expected)),
                "{declaration}: {warnings:?}"
            );
        }
    }

    /// A broker behind a broker is a chain nothing bounds, so the type that stands the fence up
    /// may not ask for one.
    #[test]
    fn a_broker_plugin_may_not_ask_to_be_fenced_itself() {
        let root = crate::testutil::TmpDir::new();
        write_plugin(
            root.path(),
            "gpg-agent",
            "type = \"broker\"\nexec = \"broker\"\n\
             [broker]\ncage_env = [\"GPG_AGENT_SOCK\"]\nframing = \"line\"\nmax_frame = 2048\n\
             [sandbox]\nbrokers = [\"another\"]\n",
        );
        let (reg, warnings) = load(root.path());
        assert!(reg.broker("gpg-agent").is_none());
        assert!(
            warnings.iter().any(|w| w.contains("brokers")),
            "{warnings:?}"
        );
    }

    #[test]
    fn a_variable_in_both_env_lists_is_refused() {
        // `allow_env_paths` already passes the variable through, so listing it twice is two
        // declarations of one grant that a later edit can make disagree.
        let root = crate::testutil::TmpDir::new();
        write_plugin(
            root.path(),
            "p",
            "type = \"resolver\"\nscheme = \"p\"\nexec = \"resolve\"\n\
             [sandbox]\nallow_env = [\"GNUPGHOME\"]\nallow_env_paths = [\"GNUPGHOME\"]\n",
        );
        let (reg, warnings) = load(root.path());
        assert!(reg.resolver("p").is_none());
        assert!(
            warnings
                .iter()
                .any(|w| w.contains("allow_env_paths") && w.contains("GNUPGHOME")),
            "the refusal names the field and the variable: {warnings:?}"
        );
    }

    #[test]
    fn an_invalid_env_path_variable_name_is_refused() {
        let root = crate::testutil::TmpDir::new();
        write_plugin(
            root.path(),
            "p",
            "type = \"resolver\"\nscheme = \"p\"\nexec = \"resolve\"\n\
             [sandbox]\nallow_env_paths = [\"2BAD\"]\n",
        );
        let (reg, warnings) = load(root.path());
        assert!(reg.resolver("p").is_none());
        assert!(
            warnings.iter().any(|w| w.contains("allow_env_paths")),
            "{warnings:?}"
        );
    }

    #[test]
    fn a_program_that_is_a_path_is_refused() {
        // A path here would name a binary the `PATH` search never chose, and a `..` would land the
        // bind outside the cage's programs directory.
        for bad in ["/usr/bin/vault", "../vault", "sub/vault", ".hidden"] {
            let root = crate::testutil::TmpDir::new();
            write_plugin(
                root.path(),
                "p",
                &format!(
                    "type = \"resolver\"\nscheme = \"p\"\nexec = \"resolve\"\n\
                     [sandbox]\nprograms = [\"{bad}\"]\n"
                ),
            );
            let (reg, warnings) = load(root.path());
            assert!(reg.resolver("p").is_none(), "`{bad}` must be refused");
            assert!(
                warnings.iter().any(|w| w.contains("programs")),
                "the refusal names the field for `{bad}`: {warnings:?}"
            );
        }
    }

    /// A manifest that is no plain file, or is past any real one's size, is refused by what it is
    /// rather than read, at an install from a source a cage may write as in an installed tree. A
    /// FIFO nobody writes to holds neither.
    #[test]
    fn a_manifest_that_is_no_plain_file_is_refused_rather_than_read() {
        let root = crate::testutil::TmpDir::new();
        let (sources, data) = (root.path().join("sources"), root.path().join("data"));
        let sound = "type = \"resolver\"\nscheme = \"p\"\nexec = \"resolve\"\n";
        write_plugin(&sources, "sound", sound);
        for name in ["fifo", "link", "directory", "long"] {
            fs::create_dir_all(sources.join(name)).unwrap();
        }
        let manifest = |name: &str| sources.join(name).join("plugin.toml");
        crate::testutil::make_fifo(&manifest("fifo"));
        std::os::unix::fs::symlink(manifest("sound"), manifest("link")).unwrap();
        fs::create_dir(manifest("directory")).unwrap();
        fs::write(manifest("long"), sound).unwrap();
        let long = fs::OpenOptions::new().write(true).open(manifest("long"));
        long.unwrap().set_len(9 << 20).unwrap();

        let limit = std::time::Duration::from_secs(20);
        let mut wrong = Vec::new();
        for (name, reason) in [
            ("fifo", "not a regular file"),
            ("link", "a symlink is refused"),
            ("directory", "not a regular file"),
            ("long", "too large"),
        ] {
            let (layout, source) = (crate::store::Layout::under(&data), sources.join(name));
            let said = crate::testutil::returns_within(limit, name, move || {
                install(&layout, &source).map(|placed| placed.name)
            });
            if !said.as_ref().is_err_and(|why| why.contains(reason)) {
                wrong.push(format!("{name}: {said:?}"));
            }
        }
        let placed = sources.clone();
        let (reg, warnings) =
            crate::testutil::returns_within(limit, "the registry", move || load(&placed));
        assert!(reg.resolver("p").is_some(), "the sound one: {warnings:?}");
        if warnings.len() != 4 {
            wrong.push(format!("installed: {warnings:#?}"));
        }
        assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    }

    #[test]
    fn an_unknown_manifest_field_is_refused_rather_than_ignored() {
        // A manifest is a security declaration: a key nothing reads must not pass in silence, or a
        // misspelled `program`/`allow_path` leaves the author believing they granted something.
        for manifest in [
            "type = \"resolver\"\nscheme = \"p\"\nexec = \"resolve\"\naliases = [\"q\"]\n",
            "type = \"resolver\"\nscheme = \"p\"\nexec = \"resolve\"\n[sandbox]\nprogram = [\"x\"]\n",
        ] {
            let root = crate::testutil::TmpDir::new();
            write_plugin(root.path(), "p", manifest);
            let (reg, warnings) = load(root.path());
            assert!(reg.resolver("p").is_none(), "{manifest}");
            assert!(
                warnings.iter().any(|w| w.contains("invalid plugin.toml")),
                "{warnings:?}"
            );
        }
    }

    #[test]
    fn a_colliding_scheme_drops_both_plugins_and_names_them_by_directory() {
        let root = crate::testutil::TmpDir::new();
        // The first calls itself something else in its manifest: the remedy is
        // `sbx plugins rm <directory>`, so that is what a conflict must name.
        write_plugin(
            root.path(),
            "a-vault",
            "name = \"vault-one\"\ntype = \"resolver\"\nscheme = \"vault\"\nexec = \"resolve\"\n",
        );
        write_plugin(
            root.path(),
            "b-vault",
            "type = \"resolver\"\nscheme = \"vault\"\nexec = \"resolve\"\n",
        );
        let (reg, warnings) = load(root.path());
        assert!(
            reg.resolver("vault").is_none(),
            "an ambiguous scheme must resolve to nothing"
        );
        assert_eq!(
            reg.conflict("vault"),
            Some(&["a-vault".to_string(), "b-vault".to_string()][..])
        );
        assert!(
            warnings.is_empty(),
            "a conflict is state, not a per-plugin validation warning: {warnings:?}"
        );
        let text = reg.conflict_warnings();
        assert_eq!(text.len(), 1, "{text:?}");
        assert!(text[0].contains("`a-vault`, `b-vault`"), "{text:?}");
    }

    #[test]
    fn three_plugins_one_scheme_all_dropped_and_all_named() {
        let root = crate::testutil::TmpDir::new();
        for n in ["a", "b", "c"] {
            write_plugin(
                root.path(),
                n,
                "type = \"resolver\"\nscheme = \"dup\"\nexec = \"resolve\"\n",
            );
        }
        let (reg, _warnings) = load(root.path());
        assert!(reg.resolver("dup").is_none());
        // The third claimant is recorded too — a report listing only the first two would leave the
        // user removing one plugin and still holding a conflict.
        assert_eq!(
            reg.conflict("dup"),
            Some(&["a".to_string(), "b".to_string(), "c".to_string()][..])
        );
        let text = reg.conflict_warnings();
        assert_eq!(text.len(), 1, "one line per scheme, not per pair: {text:?}");
        assert!(text[0].contains("`a`, `b`, `c`"), "{text:?}");
    }

    #[test]
    fn the_text_form_of_load_relays_the_conflict() {
        // A caller that only relays diagnostics (a launch, a config load) must still hear about an
        // ambiguous scheme — it silently disables a plugin the project's config may depend on.
        let root = crate::testutil::TmpDir::new();
        for n in ["one", "two"] {
            write_plugin(
                root.path(),
                n,
                "type = \"resolver\"\nscheme = \"vault\"\nexec = \"resolve\"\n",
            );
        }
        let mut warnings = Vec::new();
        let reg = PluginRegistry::load(root.path(), &mut warnings);
        assert!(reg.resolver("vault").is_none());
        assert!(
            warnings.iter().any(
                |w| w.contains("claimed by more than one plugin") && w.contains("`one`, `two`")
            ),
            "{warnings:?}"
        );
    }

    #[test]
    fn an_exec_escaping_the_dir_is_refused() {
        let root = crate::testutil::TmpDir::new();
        write_plugin(
            root.path(),
            "esc",
            "type = \"resolver\"\nscheme = \"esc\"\nexec = \"../../etc/evil\"\n",
        );
        let (reg, warnings) = load(root.path());
        assert!(reg.resolver("esc").is_none());
        assert!(warnings.iter().any(|w| w.contains("exec")), "{warnings:?}");
    }

    #[test]
    fn an_absolute_exec_is_refused() {
        let root = crate::testutil::TmpDir::new();
        write_plugin(
            root.path(),
            "abs",
            "type = \"resolver\"\nscheme = \"abs\"\nexec = \"/usr/bin/evil\"\n",
        );
        let (reg, _warnings) = load(root.path());
        assert!(reg.resolver("abs").is_none());
    }

    /// Two slashes after the head name what one does: the rest stays under the directory the head
    /// stands for, rather than naming a path of the host's own.
    #[test]
    fn a_doubled_slash_after_a_variable_stays_under_it() {
        let exp = Expansion {
            home: Some(PathBuf::from("/home/u")),
            runtime: Some(PathBuf::from("/run/user/1000")),
        };
        for (entry, path) in [
            ("~//.password-store", "/home/u/.password-store"),
            ("$HOME///x", "/home/u/x"),
            ("$XDG_RUNTIME_DIR//gnupg", "/run/user/1000/gnupg"),
        ] {
            for field in ["allow_paths", "mask_paths"] {
                assert_eq!(
                    expand_allow_path(field, entry, &exp),
                    Ok(Some(PathBuf::from(path))),
                    "{field} {entry}"
                );
            }
        }
    }

    #[test]
    fn an_unsupported_path_variable_is_refused() {
        assert!(expand_allow_path("allow_paths", "$SECRET_DIR/x", &Expansion::default()).is_err());
        assert!(expand_allow_path("allow_paths", "/etc/$injected", &Expansion::default()).is_err());
    }

    /// A `$` past an expanded head is refused as one in a literal path is: only the head is ever
    /// expanded, so `~/$SECRET` would bind a directory literally named `$SECRET` while reading as a
    /// variable, which is what the documented rule (any other `$` is refused) exists to rule out.
    /// Each head is its own branch, and every admitted shape is reported.
    #[test]
    fn a_variable_past_an_expanded_head_is_refused() {
        let exp = Expansion {
            home: Some(PathBuf::from("/home/u")),
            runtime: Some(PathBuf::from("/run/user/1000")),
        };
        let mut admitted = Vec::new();
        for entry in ["~/$SECRET", "$HOME/x/$Y", "$XDG_RUNTIME_DIR/$Z/sock"] {
            match expand_allow_path("allow_paths", entry, &exp) {
                Err(why) if why.contains(entry) && why.contains("unsupported variable") => {}
                other => admitted.push(format!("{entry}: {other:?}")),
            }
        }
        assert!(admitted.is_empty(), "a `$` past the head: {admitted:#?}");
        // The answer is the manifest's alone: with no `$HOME` to expand, the entry is still refused
        // rather than dropped as an unset variable's would be.
        let unset = expand_allow_path("allow_paths", "~/$X", &Expansion::default());
        assert!(
            unset
                .as_ref()
                .is_err_and(|why| why.contains("unsupported variable")),
            "refused whatever the host sets: {unset:?}"
        );
        // The witness: an expanded head with a plain tail still expands.
        assert_eq!(
            expand_allow_path("allow_paths", "~/.password-store", &exp),
            Ok(Some(PathBuf::from("/home/u/.password-store")))
        );
    }

    #[test]
    fn a_relative_literal_path_is_refused() {
        assert!(expand_allow_path("allow_paths", "relative/path", &Expansion::default()).is_err());
        // Two manifest keys reach this function, and a refusal names the one the entry is in: a
        // message that always said `allow_paths` would send the author of a bad `mask_paths` entry
        // to the wrong list.
        for (field, entry) in [
            ("mask_paths", "relative/path"),
            ("mask_paths", ""),
            ("mask_paths", "/etc/$injected"),
        ] {
            let why = expand_allow_path(field, entry, &Expansion::default())
                .expect_err("each of these is refused");
            assert!(
                why.contains("mask_paths") && !why.contains("allow_paths"),
                "the refusal must name the field the entry is in: {why}"
            );
        }
    }

    /// A grant path that climbs with `..` is refused, at admission and by the control-plane check
    /// every spawn applies. That check resolves a path as far as it exists, and a `..` behind a
    /// missing component stops the walk: `/h/.config/nope/../sbx` would come back as written and,
    /// compared component by component, be inside no root. The mount is a `try`, so it would bind
    /// nothing while `nope` is missing, and the check would refuse it as soon as `nope` exists; a
    /// component appearing between the two would be the one way to the root. No manifest needs
    /// `..`, so it is refused rather than resolved. Every admitted shape is reported.
    #[test]
    fn a_grant_path_that_climbs_with_dot_dot_is_refused() {
        let roots = vec![PathBuf::from("/h/.config/sbx")];
        let mut admitted = Vec::new();
        for entry in [
            "/h/.config/nope/../sbx",
            "/h/.config/nope/../sbx/sbx.toml",
            "/srv/a/../b",
        ] {
            match check_grant_control_plane_for([("allow_paths", Path::new(entry))], &roots) {
                Err(why) if why.contains(entry) && why.contains("`..`") => {}
                other => admitted.push(format!("check {entry}: {other:?}")),
            }
        }
        let exp = Expansion {
            home: Some(PathBuf::from("/home/u")),
            runtime: None,
        };
        for (field, entry) in [
            ("allow_paths", "~/nope/../.config/sbx"),
            ("mask_paths", "/etc/x/../shadow"),
        ] {
            match expand_allow_path(field, entry, &exp) {
                Err(why) if why.contains(field) && why.contains("`..`") => {}
                other => admitted.push(format!("{field} {entry}: {other:?}")),
            }
        }
        assert!(admitted.is_empty(), "a climbing grant path: {admitted:#?}");
        // The witness: a plain path is untouched by the rule.
        check_grant_control_plane_for([("allow_paths", Path::new("/srv/a/b"))], &roots)
            .expect("a plain path passes");
    }

    #[test]
    fn an_unset_variable_drops_its_entry_instead_of_refusing_the_plugin() {
        // An entry needing an unset variable is dropped, not fatal. Refusing would disable the
        // whole plugin over one optional path: `$XDG_RUNTIME_DIR` is unset under cron, a
        // session-less ssh or a container, and `pass://` would then vanish from the registry
        // entirely. Dropping matches what the mount already does — every grant path is a
        // `--ro-bind-try`, so an absent one is skipped — and it only ever gives the cage *less*.
        // The runner warns, so the narrower grant is stated rather than silent.
        let exp = Expansion {
            home: Some(PathBuf::from("/home/u")),
            runtime: None,
        };
        assert_eq!(
            expand_allow_path("allow_paths", "$XDG_RUNTIME_DIR/gnupg", &exp).unwrap(),
            None
        );
        assert_eq!(
            expand_allow_path("allow_paths", "~/.ssh", &exp).unwrap(),
            Some(PathBuf::from("/home/u/.ssh"))
        );
        // A malformed entry is still an error: it can never be right on any host, while an unset
        // variable is a fact about this one.
        assert!(expand_allow_path("allow_paths", "relative/path", &exp).is_err());
        assert!(expand_allow_path("allow_paths", "$SECRET_DIR/x", &exp).is_err());
    }

    /// A variable that is empty or relative counts as unset: expanded, `$XDG_RUNTIME_DIR/s` would be
    /// `s`, which a mount reads from the directory sbx runs in.
    #[test]
    fn an_empty_or_relative_variable_counts_as_unset() {
        for value in ["", "run/user", "./x"] {
            let exp = Expansion::new(Some(value.into()), Some(value.into()));
            for entry in ["~/s", "$HOME", "$XDG_RUNTIME_DIR/s"] {
                assert_eq!(
                    expand_allow_path("allow_paths", entry, &exp),
                    Ok(None),
                    "{entry} with {value:?}"
                );
            }
        }
        let exp = Expansion::new(Some("/h".into()), Some("/r".into()));
        for (entry, at) in [("~/s", "/h/s"), ("$XDG_RUNTIME_DIR/s", "/r/s")] {
            assert_eq!(
                expand_allow_path("allow_paths", entry, &exp),
                Ok(Some(PathBuf::from(at)))
            );
        }
    }

    /// A mask whose variable is not set cannot be placed, and the plugin that would then be shown
    /// what it hides is refused, whether what it is granted is a path or a variable's. One granted
    /// nothing has nothing to hide, and a grant alone is dropped.
    #[test]
    fn a_mask_that_cannot_be_placed_refuses_the_plugin_that_is_granted_anything() {
        let exp = Expansion::new(None, Some("/run/user/1000".into()));
        let mask = "mask_paths = [\"~/.gnupg/private-keys-v1.d\"]\n";
        let mut wrong = Vec::new();
        for (grants, admitted) in [
            (format!("allow_paths = [\"/srv/gnupg\"]\n{mask}"), false),
            (format!("allow_env_paths = [\"GNUPGHOME\"]\n{mask}"), false),
            (format!("allow_paths = [\"~/.gnupg\"]\n{mask}"), true),
            (mask.to_string(), true),
            (
                "allow_paths = [\"~/.gnupg\", \"/srv/x\"]\n".to_string(),
                true,
            ),
        ] {
            let root = crate::testutil::TmpDir::new();
            write_plugin(
                root.path(),
                "pass",
                &format!(
                    "type = \"resolver\"\nscheme = \"pass\"\nexec = \"resolve\"\n[sandbox]\n{grants}"
                ),
            );
            let mut warnings = Vec::new();
            let registry = PluginRegistry::load_with(root.path(), &exp, &mut warnings);
            let named = warnings
                .iter()
                .any(|w| w.contains("`mask_paths` entry") && w.contains("$HOME"));
            if registry.resolver("pass").is_some() != admitted || named == admitted {
                wrong.push(format!("{grants}: {warnings:?}"));
            }
        }
        assert!(wrong.is_empty(), "{wrong:#?}");
    }

    /// The path kept is the one every check reads, component by component: a trailing slash passes
    /// them all, and an executable named with one does not execute.
    #[test]
    fn an_executable_named_with_a_trailing_slash_is_the_file_it_names() {
        for exec in ["bin/run", "bin/run/", "bin//run", "bin/run/."] {
            assert_eq!(
                resolve_exec(Path::new("/p"), exec).map(PathBuf::into_os_string),
                Ok("/p/bin/run".into()),
                "{exec}"
            );
        }
    }

    #[test]
    fn a_bare_home_or_runtime_token_expands() {
        let exp = Expansion {
            home: Some(PathBuf::from("/home/u")),
            runtime: Some(PathBuf::from("/run/user/1000")),
        };
        assert_eq!(
            expand_allow_path("allow_paths", "$HOME", &exp).unwrap(),
            Some(PathBuf::from("/home/u"))
        );
        assert_eq!(
            expand_allow_path("allow_paths", "$XDG_RUNTIME_DIR", &exp).unwrap(),
            Some(PathBuf::from("/run/user/1000"))
        );
    }

    #[test]
    fn a_malformed_manifest_warns_and_drops() {
        let root = crate::testutil::TmpDir::new();
        write_plugin(root.path(), "bad", "this is not = valid toml [[[");
        let (reg, warnings) = load(root.path());
        assert!(reg.resolver("bad").is_none());
        assert!(
            warnings.iter().any(|w| w.contains("invalid plugin.toml")),
            "{warnings:?}"
        );
    }

    #[test]
    fn a_bad_allow_env_key_is_refused() {
        let root = crate::testutil::TmpDir::new();
        write_plugin(
            root.path(),
            "p",
            "type=\"resolver\"\nscheme=\"p\"\nexec=\"resolve\"\n[sandbox]\nallow_env=[\"BAD-KEY\"]\n",
        );
        let (reg, warnings) = load(root.path());
        assert!(reg.resolver("p").is_none());
        assert!(
            warnings.iter().any(|w| w.contains("allow_env")),
            "{warnings:?}"
        );
    }

    #[test]
    fn the_registry_surfaces_version_description_and_the_namespace() {
        let root = crate::testutil::TmpDir::new();
        write_plugin(
            root.path(),
            "pass",
            "type=\"resolver\"\nscheme=\"pass\"\nexec=\"resolve\"\n\
             version=\"0.1.0\"\ndescription=\"read from pass\"\n",
        );
        for scheme in ["vault", "aws"] {
            let manifest = format!("type=\"resolver\"\nscheme=\"{scheme}\"\nexec=\"resolve\"\n");
            write_plugin(root.path(), scheme, &manifest);
        }
        let (reg, _w) = load(root.path());
        assert!(!reg.is_empty());
        let p = reg.resolver("pass").unwrap();
        assert_eq!(p.version.as_deref(), Some("0.1.0"));
        assert_eq!(p.description.as_deref(), Some("read from pass"));
        // resolvers() iterates the installed set, ordered by scheme
        let schemes: Vec<&str> = reg.resolvers().map(|p| p.scheme.as_str()).collect();
        assert_eq!(schemes, ["aws", "pass", "vault"]);
        // the reserved namespace is what a plugin can never claim
        assert_eq!(builtin_schemes(), &["env", "file", "sops"]);
    }

    /// A manifest's `name` and `version` are printed as they are wherever the plugin is listed, so
    /// a character that would drive the terminal, reorder the line or end it refuses the plugin,
    /// the directory name standing in for a missing `name` included. A version written in a
    /// right-to-left script is text, and loads.
    #[test]
    fn a_manifest_name_or_version_that_would_drive_the_terminal_is_refused() {
        let base = "type=\"resolver\"\nexec=\"resolve\"\n";
        for (dir, extra) in [
            ("esc-version", "scheme=\"a\"\nversion=\"1\\u001b[2J\"\n"),
            ("rlo-version", "scheme=\"b\"\nversion=\"1\\u202e0\"\n"),
            ("lrm-version", "scheme=\"c\"\nversion=\"1\\u200e\"\n"),
            ("esc-name", "scheme=\"d\"\nname=\"x\\u001b]0;t\"\n"),
            ("lri-name", "scheme=\"e\"\nname=\"x\\u2066y\"\n"),
            ("dir\u{202e}name", "scheme=\"f\"\n"),
            ("lsep-version", "scheme=\"g\"\nversion=\"1\\u20280\"\n"),
            ("psep-name", "scheme=\"i\"\nname=\"x\\u2029y\"\n"),
        ] {
            let root = crate::testutil::TmpDir::new();
            write_plugin(root.path(), dir, &format!("{base}{extra}"));
            let (reg, warnings) = load(root.path());
            assert!(reg.is_empty(), "`{dir}` must be refused");
            assert_eq!(warnings.len(), 1, "{warnings:?}");
            assert!(warnings[0].contains("reorders a line"), "{warnings:?}");
        }
        let root = crate::testutil::TmpDir::new();
        write_plugin(
            root.path(),
            "hebrew",
            &format!("{base}scheme=\"h\"\nversion=\"גרסה 1\"\n"),
        );
        let (reg, warnings) = load(root.path());
        assert!(warnings.is_empty(), "{warnings:?}");
        assert_eq!(
            reg.resolver("h").and_then(|p| p.version.as_deref()),
            Some("גרסה 1")
        );
    }

    /// An install prints its refusal through `diag::error`, which keeps line breaks, and a refusal
    /// quotes the manifest value it refuses: each comes back escaped and on one line, while the
    /// parser's own message keeps its lines.
    #[test]
    fn every_refusal_of_a_manifest_is_quoted_in_a_form_that_drives_nothing() {
        let data = crate::testutil::TmpDir::new();
        let src_root = crate::testutil::TmpDir::new();
        let layout = crate::store::Layout::under(data.path());
        // An escape sequence, a right-to-left override and a newline, as a TOML string spells them.
        const HOSTILE: &str = "a\\u001b[2J\\u202eb\\nc";
        const SHOWN: &str = "a\\x1b[2J\\u{202e}b\\x0ac";
        let top = "name=\"p\"\nexec=\"resolve\"\n";
        let resolver = "type=\"resolver\"\nscheme=\"s\"\n";
        let cases = [
            ("type", format!("{top}type=\"{HOSTILE}\"\n")),
            (
                "scheme",
                format!("{top}type=\"resolver\"\nscheme=\"{HOSTILE}\"\n"),
            ),
            (
                "allow_env",
                format!("{top}{resolver}[sandbox]\nallow_env=[\"{HOSTILE}\"]\n"),
            ),
            (
                "programs",
                format!("{top}{resolver}[sandbox]\nprograms=[\"{HOSTILE}\"]\n"),
            ),
            (
                "brokers",
                format!("{top}{resolver}[sandbox]\nbrokers=[\"{HOSTILE}\"]\n"),
            ),
        ];
        for (field, manifest) in cases {
            let source = source_plugin(src_root.path(), field, &manifest, 0o755);
            let err = match install(&layout, &source) {
                Err(e) => e,
                Ok(_) => panic!("a hostile `{field}` must be refused"),
            };
            assert!(
                !err.chars()
                    .any(|c| c.is_control() || crate::diag::reorders(c)),
                "the refusal for `{field}` carries what it refuses: {err:?}"
            );
            assert!(
                err.contains(SHOWN),
                "the refusal for `{field}` shows the value as written: {err:?}"
            );
        }

        // A raw escape byte in a string is not TOML, and the parser draws the line it is on.
        let raw = format!("{top}{resolver}version=\"1\u{1b}[2J\u{202e}\"\n");
        let source = source_plugin(src_root.path(), "not-toml", &raw, 0o755);
        let err = match install(&layout, &source) {
            Err(e) => e,
            Ok(_) => panic!("a raw control byte in a string is not TOML"),
        };
        assert!(err.contains("invalid plugin.toml: "), "{err:?}");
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

    /// A source whose program belongs to another user is not copied in, whatever its mode: that
    /// user chooses what it holds. The shell of the host is one, for a user that is not root.
    #[test]
    fn a_source_program_of_another_user_is_refused() {
        let shell = fs::canonicalize("/bin/sh").expect("the host has a shell");
        // SAFETY: a call that takes nothing and cannot fail.
        let own = unsafe { libc::geteuid() };
        let owner = std::os::unix::fs::MetadataExt::uid(&fs::metadata(&shell).unwrap());
        if owner == own {
            skip_incapable!("skipping: the host's shell belongs to the user of this test");
            return;
        }
        let refused = verdict_source(shell.parent().unwrap(), &shell).unwrap_err();
        let said = format!("is owned by uid {owner}, expected {own}");
        assert!(refused.contains(&said), "{refused}");
    }

    #[test]
    fn verdict_exec_accepts_an_owned_non_writable_regular_file() {
        let reg = libc::S_IFREG;
        assert!(verdict_exec(reg | 0o755, 1000, 1000).is_ok());
        assert!(verdict_exec(reg | 0o700, 1000, 1000).is_ok());
    }

    #[test]
    fn verdict_exec_refuses_foreign_owner_group_or_world_write_and_non_regular() {
        let reg = libc::S_IFREG;
        assert!(
            verdict_exec(reg | 0o755, 1234, 1000)
                .unwrap_err()
                .contains("owned by uid 1234")
        );
        // group-writable is refused here (stricter than the config gate)
        assert!(
            verdict_exec(reg | 0o775, 1000, 1000)
                .unwrap_err()
                .contains("group or other")
        );
        assert!(
            verdict_exec(reg | 0o777, 1000, 1000)
                .unwrap_err()
                .contains("group or other")
        );
        // a directory (no S_IFREG) is refused
        assert!(
            verdict_exec(libc::S_IFDIR | 0o755, 1000, 1000)
                .unwrap_err()
                .contains("not a regular file")
        );
    }

    /// A program its owner may not execute is one no runner starts: refused by the verdict the
    /// runners and the listing share, whatever the bits of the others say.
    #[test]
    fn verdict_exec_refuses_a_program_its_owner_may_not_execute() {
        for mode in [0o644, 0o600, 0o655] {
            let said = verdict_exec(libc::S_IFREG | mode, 1000, 1000);
            assert_eq!(
                said,
                Err("not executable by its owner".to_string()),
                "{mode:o}"
            );
        }
    }

    /// A plugin whose program carries no executable bit is not installed, from a directory, where
    /// the refusal names the command that sets one, or from a store, whose copy is not the user's to
    /// change. A bit for the others alone is enough in a directory: the copy is placed with all
    /// three.
    #[test]
    fn install_refuses_a_plugin_whose_program_cannot_be_run() {
        let data = crate::testutil::TmpDir::new();
        let src_root = crate::testutil::TmpDir::new();
        let layout = crate::store::Layout::under(data.path());
        let manifest = "name=\"pass\"\ntype=\"resolver\"\nscheme=\"pass\"\nexec=\"resolve\"\n";
        let source = source_plugin(src_root.path(), "inert", manifest, 0o644);
        let err = install(&layout, &source).unwrap_err();
        let exec = source.join("resolve");
        let remedy = format!("`chmod u+x {}` before installing", exec.display());
        assert!(
            err.contains("may not be executed") && err.contains(&remedy),
            "{err}"
        );
        let claim = resolver_claim(&source, "pass", "pass");
        let err = install_from_store(&layout, &source, claim, store_origin()).unwrap_err();
        assert!(
            err.contains("the staged executable is not executable by its owner")
                && !err.contains("chmod"),
            "{err}"
        );
        assert!(!layout.plugins_dir().join("pass").exists());

        let others = source_plugin(src_root.path(), "others", manifest, 0o645);
        install(&layout, &others).expect("the copy carries the bit");
    }

    #[test]
    fn check_exec_flags_a_group_writable_executable() {
        use std::os::unix::fs::PermissionsExt;
        let root = crate::testutil::TmpDir::new();
        write_plugin(
            root.path(),
            "p",
            "type=\"resolver\"\nscheme=\"p\"\nexec=\"resolve\"\n",
        );
        let exec = root.path().join("p/resolve");
        std::fs::write(&exec, "#!/bin/sh\n").unwrap();
        std::fs::set_permissions(&exec, std::fs::Permissions::from_mode(0o755)).unwrap();
        let (reg, _w) = load(root.path());
        let p = reg.resolver("p").unwrap();
        assert!(
            p.check_exec().is_ok(),
            "an owner-only 0755 exec is runnable"
        );

        std::fs::set_permissions(&exec, std::fs::Permissions::from_mode(0o775)).unwrap();
        assert!(p.check_exec().unwrap_err().contains("group or other"));
    }

    /// The executable is reached from the plugin directory without following a link at any step.
    /// `exec` is held to plain components, but only lexically: a link as the executable, or as a
    /// directory on the way to it, runs a file outside the tree the registry is trusted for, and
    /// the cage runs it whenever a grant path reaches its target. The check every runner and
    /// listing applies refuses both, naming where the link is; a plain executable, the witness,
    /// still passes. Every admitted shape is reported.
    #[test]
    fn an_executable_reached_through_a_link_is_refused() {
        use std::os::unix::fs::PermissionsExt;
        let outside = crate::testutil::TmpDir::new();
        let tool = outside.path().join("tool");
        fs::write(&tool, "#!/bin/sh\nexit 0\n").unwrap();
        fs::set_permissions(&tool, fs::Permissions::from_mode(0o755)).unwrap();
        let root = crate::testutil::TmpDir::new();
        let manifest = |name: &str, exec: &str| {
            format!("name=\"{name}\"\ntype=\"resolver\"\nscheme=\"{name}\"\nexec=\"{exec}\"\n")
        };
        write_plugin(root.path(), "plain", &manifest("plain", "bin/tool"));
        fs::create_dir_all(root.path().join("plain/bin")).unwrap();
        fs::copy(&tool, root.path().join("plain/bin/tool")).unwrap();
        write_plugin(root.path(), "leaf", &manifest("leaf", "run"));
        std::os::unix::fs::symlink(&tool, root.path().join("leaf/run")).unwrap();
        write_plugin(root.path(), "via", &manifest("via", "bin/tool"));
        std::os::unix::fs::symlink(outside.path(), root.path().join("via/bin")).unwrap();

        let (reg, warnings) = load(root.path());
        let check = |scheme: &str| {
            reg.resolver(scheme)
                .unwrap_or_else(|| panic!("`{scheme}` loads: {warnings:?}"))
                .check_exec()
        };
        assert_eq!(check("plain"), Ok(()), "a plain executable is runnable");
        let mut admitted = Vec::new();
        for (scheme, says) in [("leaf", "a symbolic link"), ("via", "`bin`")] {
            match check(scheme) {
                Err(why) if why.contains(says) => {}
                other => admitted.push(format!("{scheme}: {other:?}")),
            }
        }
        assert!(
            admitted.is_empty(),
            "an executable reached through a link: {admitted:?}"
        );
    }

    /// The claim a store makes about a resolver, as its catalogue would carry it: pinned to the
    /// digest of `source`, the tree its checkout holds.
    fn resolver_claim<'a>(source: &Path, name: &'a str, scheme: &'a str) -> StoreClaim<'a> {
        StoreClaim {
            name,
            kind: PluginKind::Resolver,
            scheme: Some(scheme),
            sha256: catalogue::dir_digest_hex(source).expect("a digest of the source"),
        }
    }

    /// The provenance a store install carries, for the tests that exercise the store path. The
    /// store subsystem builds the real one from the configured store and the catalogue entry.
    fn store_origin() -> origin::Origin {
        origin::Origin::Store {
            store: "mine".to_string(),
            url: Some("https://example.invalid/plugins.git".to_string()),
            key: None,
            sha256: Some("b".repeat(64)),
        }
    }

    /// Build a source plugin directory (a `plugin.toml` and an owner-owned `resolve` executable at
    /// `mode`) under `root`, returning its path — the kind of directory `sbx plugins install` takes.
    fn source_plugin(root: &Path, dirname: &str, manifest: &str, exec_mode: u32) -> PathBuf {
        use std::os::unix::fs::PermissionsExt;
        let dir = root.join(dirname);
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("plugin.toml"), manifest).unwrap();
        let exec = dir.join("resolve");
        fs::write(&exec, "#!/bin/sh\necho secret\n").unwrap();
        fs::set_permissions(&exec, fs::Permissions::from_mode(exec_mode)).unwrap();
        dir
    }

    #[test]
    fn install_places_a_plugin_under_its_manifest_name_and_the_registry_finds_it() {
        let data = crate::testutil::TmpDir::new();
        let src_root = crate::testutil::TmpDir::new();
        let layout = crate::store::Layout::under(data.path());
        // the source directory name differs from the manifest name on purpose
        let source = source_plugin(
            src_root.path(),
            "source-checkout",
            "name=\"pass\"\ntype=\"resolver\"\nscheme=\"pass\"\nexec=\"resolve\"\nversion=\"0.1.0\"\n",
            0o755,
        );

        let installed = install(&layout, &source).expect("install the plugin");
        assert_eq!(installed.name, "pass");
        assert_eq!(installed.scheme.as_deref(), Some("pass"));

        // placed under the manifest name, not the source directory name, with its files intact
        let dest = layout.plugins_dir().join("pass");
        assert!(dest.join("plugin.toml").is_file());
        assert!(dest.join("resolve").is_file());
        // the executable bit must survive the copy — the load-bearing property of `copy_into` for
        // an executable plugin — and the mode is the canonical one, which `check_exec` does not
        // hold it to.
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(dest.join("resolve"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(
            mode & 0o777,
            0o755,
            "the copy must preserve the executable bit"
        );
        // And a file without one is given none: the canonical `0644`, not the owner-only mode the
        // copy creates it with, nor the executable's.
        let manifest_mode = std::fs::metadata(dest.join("plugin.toml"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(manifest_mode & 0o777, 0o644, "a plain file is 0644");

        // teeth: the live registry surfaces it under its scheme with zero warnings
        let (reg, warnings) = load(&layout.plugins_dir());
        assert!(warnings.is_empty(), "unexpected warnings: {warnings:?}");
        let p = reg.resolver("pass").expect("the installed plugin resolves");
        assert!(
            p.check_exec().is_ok(),
            "the placed executable stays runnable"
        );
    }

    /// What a plugin refusal names is written out: a name that failed the charset, the source a
    /// user named with the paths and the links under it, the data directory sbx installs under, a
    /// key of the manifest the parser does not know, a tree placed by hand under the plugins
    /// directory, and a grant path with the control plane it reaches are each someone else's to
    /// spell, and a line break in one would start a line of its own that reads as sbx's.
    #[test]
    fn what_a_plugin_refusal_names_is_written_out() {
        // The refusal a call answered with; a call that succeeded fails the test by name.
        fn refusal<T>(answer: Result<T, String>, what: &str) -> String {
            match answer {
                Ok(_) => panic!("{what} was accepted"),
                Err(why) => why,
            }
        }
        let forged = "sbx: note: forged";
        let data = crate::testutil::TmpDir::new();
        let src_root = crate::testutil::TmpDir::new();
        let layout = crate::store::Layout::under(&data.path().join(format!("data\n{forged}")));
        let empty = src_root.path().join(format!("empty\n{forged}"));
        fs::create_dir_all(&empty).unwrap();
        let broken = src_root.path().join(format!("broken\n{forged}"));
        fs::create_dir_all(&broken).unwrap();
        fs::write(broken.join("plugin.toml"), "not = = toml").unwrap();
        let source = source_plugin(
            src_root.path(),
            "ok",
            "name=\"pass\"\ntype=\"resolver\"\nscheme=\"pass\"\nexec=\"resolve\"\nversion=\"0.1.0\"\n",
            0o755,
        );
        fs::create_dir_all(layout.plugins_dir()).unwrap();
        fs::write(layout.plugins_dir().join("pass"), b"").unwrap();
        let file = src_root.path().join(format!("file\n{forged}"));
        fs::write(&file, b"").unwrap();
        // A source under a directory whose name breaks the line, for the refusals past the
        // manifest, installed into a data directory that names nothing odd.
        let clean = crate::store::Layout::under(&data.path().join("clean"));
        let odd = src_root.path().join(format!("odd\n{forged}"));
        let manifest = |exec: &str| {
            format!("name=\"pass\"\ntype=\"resolver\"\nscheme=\"pass\"\nexec={exec:?}\n")
        };
        let writable = source_plugin(&odd, "writable", &manifest("resolve"), 0o757);
        let exec_dir = source_plugin(&odd, "exec-dir", &manifest("resolve"), 0o755);
        fs::remove_file(exec_dir.join("resolve")).unwrap();
        fs::create_dir(exec_dir.join("resolve")).unwrap();
        let exec_absent = source_plugin(&odd, "exec-absent", &manifest("absent"), 0o755);
        // The link is named by its path inside the plugin, so it is the link's own name that
        // breaks the line here, under a source that names nothing odd.
        let exec_linked = source_plugin(
            src_root.path(),
            "exec-linked",
            &manifest(&format!("x\n{forged}/resolve")),
            0o755,
        );
        std::os::unix::fs::symlink(&exec_linked, exec_linked.join(format!("x\n{forged}"))).unwrap();
        let linked_source = odd.join("linked-source");
        std::os::unix::fs::symlink(&source, &linked_source).unwrap();
        let holds_link = source_plugin(&odd, "holds-link", &manifest("resolve"), 0o755);
        std::os::unix::fs::symlink(&file, holds_link.join("out")).unwrap();
        // The parser quotes a key it does not know as the document decoded it, so it is the key
        // that breaks the line here, under a source and a data directory that name nothing odd.
        let unknown_key = source_plugin(
            src_root.path(),
            "unknown-key",
            &format!("\"a\\n{forged}\" = 1\n"),
            0o755,
        );
        // A tree placed by hand under the plugins directory is named by whoever placed it, and an
        // install that collides with it names it as the plugin to remove: by the scheme it claims,
        // then by its manifest name.
        let held_scheme = crate::store::Layout::under(&data.path().join("held-scheme"));
        source_plugin(
            &held_scheme.plugins_dir(),
            &format!("taken\n{forged}"),
            "name=\"other\"\ntype=\"resolver\"\nscheme=\"pass\"\nexec=\"resolve\"\n",
            0o755,
        );
        let held_name = crate::store::Layout::under(&data.path().join("held-name"));
        source_plugin(
            &held_name.plugins_dir(),
            &format!("named\n{forged}"),
            "name=\"pass\"\ntype=\"resolver\"\nscheme=\"other\"\nexec=\"resolve\"\n",
            0o755,
        );
        // The control plane a grant is held off is the data and config directories, which the
        // environment spells; the directory stands for both a root and a grant path.
        let plane = data.path().join(format!("plane\n{forged}"));
        fs::create_dir_all(plane.join("inner")).unwrap();
        let plane = plane.canonicalize().unwrap();
        // A directory every name tried under is already taken, and a fresh file to copy into.
        let full = data.path().join(format!("full\n{forged}"));
        fs::create_dir_all(full.join("taken")).unwrap();
        let copied = data.path().join("copied");
        let opened = |path: &Path| fs::File::open(path).unwrap();
        let said = [
            (
                "must not start with a dot",
                validate_install_name(&format!(".\n{forged}")).unwrap_err(),
            ),
            (
                "may only contain",
                validate_install_name(&format!("a\n{forged}")).unwrap_err(),
            ),
            (
                "is not a plugin (no plugin.toml)",
                refusal(install(&layout, &empty), "an empty source"),
            ),
            (
                "is not a usable plugin",
                refusal(install(&layout, &broken), "a broken manifest"),
            ),
            (
                "unknown field",
                refusal(
                    install(&clean, &unknown_key),
                    "a manifest with an unknown key",
                ),
            ),
            (
                "not a plugin directory",
                refusal(install(&layout, &source), "a file at the name"),
            ),
            (
                "cannot create",
                ensure_owner_only(&file.join("x")).unwrap_err(),
            ),
            (
                "is writable by anyone",
                refusal(install(&clean, &writable), "an executable anyone may write"),
            ),
            (
                "is not a regular file",
                refusal(
                    install(&clean, &exec_dir),
                    "an executable that is a directory",
                ),
            ),
            (
                "cannot use the plugin's executable",
                refusal(
                    install(&clean, &exec_absent),
                    "an executable that is not there",
                ),
            ),
            (
                "reached through the symbolic link",
                refusal(install(&clean, &exec_linked), "an executable behind a link"),
            ),
            (
                "a plugin source must be a real directory",
                refusal(install(&clean, &linked_source), "a source that is a link"),
            ),
            (
                "may not ship symlinks or special files",
                refusal(install(&clean, &holds_link), "a source holding a link"),
            ),
            (
                "is already claimed by the installed plugin",
                refusal(
                    install(&held_scheme, &source),
                    "a scheme a tree placed by hand claims",
                ),
            ),
            (
                "is already taken by the installed plugin",
                refusal(
                    install(&held_name, &source),
                    "a name a tree placed by hand claims",
                ),
            ),
            (
                "cannot be examined",
                check_kind_grant_paths(PluginKind::Broker, [("allow_paths", &*file.join("x"))])
                    .unwrap_err(),
            ),
            (
                "only a regular file may be bound",
                check_kind_grant_paths(PluginKind::Broker, [("allow_paths", &*plane)]).unwrap_err(),
            ),
            (
                "which climbs with",
                check_grant_control_plane_for(
                    [("allow_paths", Path::new(&format!("/x\n{forged}/../y")))],
                    &[],
                )
                .unwrap_err(),
            ),
            (
                "is inside sbx's own control plane",
                check_grant_control_plane_for(
                    [("allow_paths", &*plane.join("inner"))],
                    std::slice::from_ref(&plane),
                )
                .unwrap_err(),
            ),
            (
                "contains sbx's own control plane",
                check_grant_control_plane_for([("allow_paths", &*plane)], &[plane.join("inner")])
                    .unwrap_err(),
            ),
            (
                "the plugin cage mounts that for itself",
                check_grant_control_plane_for(
                    [("allow_paths", Path::new(&format!("/proc/x\n{forged}")))],
                    &[],
                )
                .unwrap_err(),
            ),
            (
                "a-fresh-dir",
                create_fresh_dir(&file.join("a-fresh-dir")).unwrap_err(),
            ),
            (
                "a-staging-name",
                create_fresh_sibling(&file, || "a-staging-name".to_string()).unwrap_err(),
            ),
            (
                "names tried are all taken",
                create_fresh_sibling(&full, || "taken".to_string()).unwrap_err(),
            ),
            (
                "cannot open",
                copy_into(&file.join("x"), &copied).unwrap_err(),
            ),
            (
                "cannot read",
                copy_from(opened(&file).into(), &file, &copied).unwrap_err(),
            ),
            (
                "a-copy-target",
                copy_file(
                    opened(&plane),
                    &fs::metadata(&plane).unwrap(),
                    &plane,
                    &file.join("a-copy-target"),
                )
                .unwrap_err(),
            ),
            (
                "cannot copy",
                copy_file(
                    opened(&plane),
                    &fs::metadata(&plane).unwrap(),
                    &plane,
                    &copied,
                )
                .unwrap_err(),
            ),
            (
                "could not remove",
                discard(&data.path().join(format!("gone\n{forged}"))).unwrap_err(),
            ),
            (
                "it is at",
                left_aside(&data.path().join(format!("aside\n{forged}"))),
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

    /// Every name a plugin warning quotes is written out: a directory placed by hand under the
    /// plugins directory may be named anything, and so may the tree a publish reads and the grant
    /// path a manifest spells, and a line break in one would start a line of its own that reads as
    /// sbx's.
    #[test]
    fn every_name_a_plugin_warning_quotes_is_written_out() {
        let forged = "sbx: note: forged";
        let tmp = crate::testutil::TmpDir::new();
        let not_a_dir = tmp.path().join(format!("odd\n{forged}"));
        fs::write(&not_a_dir, b"").unwrap();
        let root = tmp.path().join("plugins");
        let elsewhere = tmp.path().join("elsewhere");
        fs::create_dir_all(&elsewhere).unwrap();
        fs::create_dir_all(&root).unwrap();
        std::os::unix::fs::symlink(&elsewhere, root.join(format!("link\n{forged}"))).unwrap();
        let broken = root.join(format!("broken\n{forged}"));
        fs::create_dir_all(&broken).unwrap();
        fs::write(broken.join("plugin.toml"), "not a manifest").unwrap();
        let resolver = |name: &str| {
            format!("name=\"{name}\"\ntype=\"resolver\"\nscheme=\"same\"\nexec=\"resolve\"\n")
        };
        source_plugin(&root, &format!("one\n{forged}"), &resolver("one"), 0o755);
        source_plugin(&root, "two", &resolver("two"), 0o755);
        let mut from_a_file = Vec::new();
        PluginRegistry::load(&not_a_dir, &mut from_a_file);
        let mut from_the_root = Vec::new();
        PluginRegistry::load(&root, &mut from_the_root);
        let warned = |phrase: &str| {
            from_a_file
                .iter()
                .chain(&from_the_root)
                .find(|w| w.contains(phrase))
                .cloned()
                .unwrap_or_default()
        };
        let said = [
            ("cannot read", warned("cannot read")),
            ("it is a symbolic link", warned("it is a symbolic link")),
            ("invalid plugin.toml", warned("invalid plugin.toml")),
            (
                "is claimed by more than one plugin",
                warned("is claimed by more than one plugin"),
            ),
            ("$HOME is not set", not_binding(&format!("~/x\n{forged}"))),
            (
                "$XDG_RUNTIME_DIR is not set",
                not_binding(&format!("$XDG_RUNTIME_DIR/x\n{forged}")),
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

    /// A file of the source the copy cannot open is named written out, as every other path an
    /// install refusal names is.
    #[test]
    fn a_source_file_the_copy_cannot_open_is_named_written_out() {
        use std::os::unix::fs::PermissionsExt;
        let forged = "sbx: note: forged";
        let data = crate::testutil::TmpDir::new();
        let src_root = crate::testutil::TmpDir::new();
        let layout = crate::store::Layout::under(data.path());
        let sealed = source_plugin(
            &src_root.path().join(format!("odd\n{forged}")),
            "sealed",
            "name=\"pass\"\ntype=\"resolver\"\nscheme=\"pass\"\nexec=\"resolve\"\n",
            0o755,
        );
        let data_file = sealed.join("data");
        fs::write(&data_file, b"x").unwrap();
        fs::set_permissions(&data_file, fs::Permissions::from_mode(0o000)).unwrap();
        // The failure provoked is a file this process may not read, which a process allowed past
        // the mode never meets: the probe asks this process rather than its uid. The mode is
        // restored before anything is asserted.
        let meets_it = fs::File::open(&data_file)
            .is_err_and(|e| e.kind() == std::io::ErrorKind::PermissionDenied);
        let installed = meets_it.then(|| install(&layout, &sealed));
        fs::set_permissions(&data_file, fs::Permissions::from_mode(0o600)).unwrap();
        let Some(installed) = installed else {
            skip_incapable!(
                "skipping the unreadable-source test: this process reads a file without a read bit"
            );
            return;
        };
        let refused = match installed {
            Ok(_) => panic!("a source with a file the copy cannot open was installed"),
            Err(why) => why,
        };
        assert!(
            refused.contains("cannot open") && !refused.lines().any(|l| l.starts_with(forged)),
            "{refused}"
        );
    }

    #[test]
    fn install_refuses_a_source_that_is_not_a_plugin() {
        let data = crate::testutil::TmpDir::new();
        let src_root = crate::testutil::TmpDir::new();
        let layout = crate::store::Layout::under(data.path());
        let empty = src_root.path().join("empty");
        fs::create_dir_all(&empty).unwrap();
        let err = install(&layout, &empty).unwrap_err();
        assert!(err.contains("not a plugin"), "{err}");
    }

    #[test]
    fn install_refuses_an_invalid_manifest() {
        let data = crate::testutil::TmpDir::new();
        let src_root = crate::testutil::TmpDir::new();
        let layout = crate::store::Layout::under(data.path());
        // a built-in scheme can never be claimed by a plugin
        let source = source_plugin(
            src_root.path(),
            "evil",
            "type=\"resolver\"\nscheme=\"env\"\nexec=\"resolve\"\n",
            0o755,
        );
        assert!(install(&layout, &source).is_err());
        assert!(!layout.plugins_dir().join("evil").exists());
    }

    #[test]
    fn install_refuses_a_world_writable_executable_but_places_a_group_writable_one_owner_only() {
        let data = crate::testutil::TmpDir::new();
        let src_root = crate::testutil::TmpDir::new();
        let layout = crate::store::Layout::under(data.path());
        let manifest = "type=\"resolver\"\nscheme=\"pass\"\nexec=\"resolve\"\n";

        // World-writable: anyone on the machine could swap the program between reading it and
        // installing it. Refused, and nothing is placed.
        let open = source_plugin(src_root.path(), "open", manifest, 0o777);
        let err = install(&layout, &open).unwrap_err();
        assert!(err.contains("writable by anyone"), "{err}");
        assert!(err.contains("chmod o-w"), "the fix is named: {err}");
        assert!(!layout.plugins_dir().join("open").exists());

        // Group-writable is what a checkout under the common `umask 002` looks like, so a plugin
        // must install from its own repository. What lands is owner-only regardless of the source.
        use std::os::unix::fs::PermissionsExt;
        let shared = source_plugin(src_root.path(), "shared", manifest, 0o775);
        install(&layout, &shared).expect("a group-writable source installs");
        // The manifest names no `name`, so it installs under its source directory name.
        let placed = layout.plugins_dir().join("shared/resolve");
        let mode = std::fs::metadata(&placed).unwrap().permissions().mode();
        assert_eq!(
            mode & 0o777,
            0o755,
            "the placed executable is canonicalized, whatever the source mode was"
        );
        // ...and it passes the runner's own, stricter check — the one that governs execution.
        let mut warnings = Vec::new();
        let reg = PluginRegistry::load(&layout.plugins_dir(), &mut warnings);
        assert!(reg.resolver("pass").unwrap().check_exec().is_ok());
    }

    /// A local source whose executable is a link is refused by the source check, before anything
    /// is copied: the check reaches the executable as the runner does, through no link, rather than
    /// reading its target and leaving the refusal to the copy's walk of the tree.
    #[test]
    fn install_refuses_a_source_whose_executable_is_a_link_before_copying_it() {
        use std::os::unix::fs::PermissionsExt;
        let data = crate::testutil::TmpDir::new();
        let src_root = crate::testutil::TmpDir::new();
        let outside = crate::testutil::TmpDir::new();
        let layout = crate::store::Layout::under(data.path());
        let source = source_plugin(
            src_root.path(),
            "pass",
            "type=\"resolver\"\nscheme=\"pass\"\nexec=\"resolve\"\n",
            0o755,
        );
        let tool = outside.path().join("tool");
        fs::write(&tool, "#!/bin/sh\nexit 0\n").unwrap();
        fs::set_permissions(&tool, fs::Permissions::from_mode(0o755)).unwrap();
        fs::remove_file(source.join("resolve")).unwrap();
        std::os::unix::fs::symlink(&tool, source.join("resolve")).unwrap();

        let err = install(&layout, &source).unwrap_err();
        assert!(
            err.contains("cannot use the plugin's executable") && err.contains("a symbolic link"),
            "the source check names the link: {err}"
        );
        assert!(!layout.plugins_dir().join("pass").exists());
    }

    /// A staging directory, and every directory the copy makes in it, is created fresh and never
    /// adopted. A recursive create accepts a name that already resolves to a directory, a link to
    /// one included, so a link planted at the destination would redirect the whole copy into its
    /// target. Both shapes are refused and leave what is there untouched; a fresh destination, the
    /// witness, still receives the tree.
    #[test]
    fn a_copy_never_adopts_what_already_sits_at_its_destination() {
        let src_root = crate::testutil::TmpDir::new();
        let elsewhere = crate::testutil::TmpDir::new();
        let source = source_plugin(
            src_root.path(),
            "pass",
            "type=\"resolver\"\nscheme=\"pass\"\nexec=\"resolve\"\n",
            0o755,
        );
        let data = crate::testutil::TmpDir::new();
        let link = data.path().join("linked-stage");
        std::os::unix::fs::symlink(elsewhere.path(), &link).unwrap();
        let existing = data.path().join("existing-stage");
        fs::create_dir(&existing).unwrap();

        let mut adopted = Vec::new();
        for (shape, at) in [("a link", &link), ("a directory", &existing)] {
            if copy_tree(&source, at).is_ok() {
                adopted.push(shape);
            }
        }
        assert!(adopted.is_empty(), "the copy adopted {adopted:?}");
        assert_eq!(
            fs::read_dir(elsewhere.path()).unwrap().count(),
            0,
            "nothing was copied through the link"
        );
        assert_eq!(fs::read_dir(&existing).unwrap().count(), 0);

        let fresh = data.path().join("fresh-stage");
        copy_tree(&source, &fresh).expect("a fresh destination receives the tree");
        assert!(fresh.join("plugin.toml").is_file() && fresh.join("resolve").is_file());
    }

    /// A staging name already taken is passed over for the next, so a tree an interrupted install
    /// left behind, under a pid a later process is given, does not turn into a refusal with no way
    /// out; what sits under the taken name, a link here, is left as it was. When every name tried
    /// is taken, the refusal says so.
    #[test]
    fn a_taken_staging_name_is_passed_over_for_the_next() {
        let data = crate::testutil::TmpDir::new();
        let elsewhere = crate::testutil::TmpDir::new();
        std::os::unix::fs::symlink(elsewhere.path(), data.path().join("taken")).unwrap();
        let mut names = ["taken", "taken", "free"].into_iter();
        let dir = create_fresh_sibling(data.path(), || names.next().unwrap().to_string())
            .expect("a free name is found");
        assert_eq!(dir, data.path().join("free"));
        assert!(dir.is_dir() && !dir.is_symlink());
        assert!(
            fs::symlink_metadata(data.path().join("taken")).is_ok_and(|m| m.is_symlink()),
            "the taken name is left as it was"
        );
        assert_eq!(fs::read_dir(elsewhere.path()).unwrap().count(), 0);

        let why = create_fresh_sibling(data.path(), || "taken".to_string())
            .expect_err("every name taken");
        assert!(why.contains("all taken"), "{why}");
    }

    /// The source is read from the descriptor it was opened on, never by its path again. With the
    /// path swapped for a link to another tree once the root is open, as a cage writing the source
    /// during an install could, the copy still takes the tree that was opened, down to a file in a
    /// subdirectory: a path walk would resolve the link and copy the decoy instead.
    #[test]
    fn a_source_swapped_for_a_link_after_it_was_opened_is_not_followed() {
        use std::os::unix::ffi::OsStrExt;
        let root = crate::testutil::TmpDir::new();
        let source = root.path().join("src");
        fs::create_dir_all(source.join("sub")).unwrap();
        fs::write(source.join("sub/data"), "original").unwrap();
        let decoy = root.path().join("decoy");
        fs::create_dir_all(decoy.join("sub")).unwrap();
        fs::write(decoy.join("sub/data"), "decoy").unwrap();

        let c = std::ffi::CString::new(source.as_os_str().as_bytes()).unwrap();
        let opened = crate::sandbox::gc::open_dir_nofollow(None, &c).unwrap();
        fs::rename(&source, root.path().join("moved")).unwrap();
        std::os::unix::fs::symlink(&decoy, &source).unwrap();

        let dst = root.path().join("dst");
        create_fresh_dir(&dst).unwrap();
        copy_from(opened, &source, &dst).expect("the opened tree copies");
        assert_eq!(
            fs::read_to_string(dst.join("sub/data")).unwrap(),
            "original"
        );
    }

    /// A source can be as deep as whatever wrote it made it, and a cage writing a project can make
    /// a chain of any depth, so the copy is a loop over a stack on the heap: one native stack frame
    /// per level aborts the process on a stack overflow, which nothing reports. Run on a small stack
    /// that a few thousand levels of recursion overflow, the tree kept short enough for every path
    /// in it to resolve (a descriptor on a path past `PATH_MAX` fails nix's root search for a test
    /// running nix at the same time).
    #[test]
    fn a_source_deeper_than_its_stack_is_copied() {
        crate::testutil::hold_a_descriptor_a_level();
        let tmp = crate::testutil::TmpDir::new();
        let source = tmp.path().join("deep");
        let mut dir = source.clone();
        for _ in 0..1_800 {
            dir.push("a");
        }
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("bottom"), b"x").unwrap();

        let dst = tmp.path().join("copy");
        let (from, to) = (source.clone(), dst.clone());
        std::thread::Builder::new()
            .stack_size(128 * 1024)
            .spawn(move || copy_tree(&from, &to))
            .unwrap()
            .join()
            .unwrap()
            .expect("the deep tree is copied");
        let mut bottom = dst;
        for _ in 0..1_800 {
            bottom.push("a");
        }
        assert_eq!(fs::read(bottom.join("bottom")).unwrap(), b"x");
    }

    /// The staged copy must declare the identity its source declared when every check ran: the
    /// name, the type and the scheme. A local source may be written while it is copied, and a copy
    /// that declares something else was never held to the collision checks. Each field is its own
    /// shape, and the identical copy, the witness, passes.
    #[test]
    fn a_copy_declaring_another_identity_than_its_source_is_refused() {
        let root = crate::testutil::TmpDir::new();
        let exp = Expansion::default();
        let loaded = |dir: &str, manifest: &str| {
            write_plugin(root.path(), dir, manifest);
            load_one(&root.path().join(dir), &exp, &mut Vec::new())
                .expect("a valid manifest")
                .expect("a plugin")
        };
        let resolver = |name: &str, scheme: &str| {
            format!("name=\"{name}\"\ntype=\"resolver\"\nscheme=\"{scheme}\"\nexec=\"run\"\n")
        };
        let source = loaded("source", &resolver("kp", "kp"));
        assert_eq!(
            same_identity(&source, &loaded("same", &resolver("kp", "kp"))),
            Ok(())
        );
        let mut admitted = Vec::new();
        for (shape, staged) in [
            ("another name", loaded("renamed", &resolver("other", "kp"))),
            (
                "another scheme",
                loaded("rescheme", &resolver("kp", "vault")),
            ),
            (
                "another type",
                loaded(
                    "retyped",
                    "name=\"kp\"\ntype=\"signer\"\nexec=\"run\"\n\
                     [signer]\nsets_headers=[\"Authorization\"]\n",
                ),
            ),
        ] {
            match same_identity(&source, &staged) {
                Err(why) if why.contains("changed during the install") => {}
                other => admitted.push(format!("{shape}: {other:?}")),
            }
        }
        // The type alone: a broker and a signer both claim no scheme, so only the type tells
        // their copies apart.
        let broker = loaded("broker", &broker_manifest("").replace("gpg-agent", "kp"));
        let signer = loaded(
            "signer",
            "name=\"kp\"\ntype=\"signer\"\nexec=\"run\"\n[signer]\nsets_headers=[\"Authorization\"]\n",
        );
        match same_identity(&broker, &signer) {
            Err(why) if why.contains("changed during the install") => {}
            other => admitted.push(format!("another type alone: {other:?}")),
        }
        assert!(admitted.is_empty(), "a changed identity: {admitted:#?}");
    }

    /// A source root that is a link is refused rather than followed: the copy would otherwise take
    /// whatever tree the link points at, which the user did not name.
    #[test]
    fn a_source_root_that_is_a_link_is_refused() {
        let root = crate::testutil::TmpDir::new();
        let source = source_plugin(
            root.path(),
            "real",
            "type=\"resolver\"\nscheme=\"pass\"\nexec=\"resolve\"\n",
            0o755,
        );
        let link = root.path().join("link");
        std::os::unix::fs::symlink(&source, &link).unwrap();
        let dst = root.path().join("dst");
        let err = copy_tree(&link, &dst).expect_err("a linked root is not copied");
        assert!(err.contains("is a symlink"), "{err}");
        assert_eq!(fs::read_dir(&dst).unwrap().count(), 0, "nothing was copied");
    }

    /// An entry is opened refusing a link at its name, and without waiting. A link answers
    /// `ELOOP`, so one swapped in under a name the listing reported as a file is refused where it is
    /// met; a FIFO opens at once and is told apart by its own `fstat`, so one swapped in does not
    /// hold the copy until a writer appears.
    #[test]
    fn an_entry_open_refuses_a_link_and_does_not_wait_on_a_fifo() {
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::fs::FileTypeExt;
        let dir = crate::testutil::TmpDir::new();
        fs::write(dir.path().join("target"), "x").unwrap();
        std::os::unix::fs::symlink("target", dir.path().join("link")).unwrap();
        crate::testutil::make_fifo(&dir.path().join("fifo"));
        let c = std::ffi::CString::new(dir.path().as_os_str().as_bytes()).unwrap();
        let handle = crate::sandbox::gc::open_dir_nofollow(None, &c).unwrap();

        let err = crate::sandbox::gc::open_entry_nofollow(&handle, c"link")
            .expect_err("a link is not opened");
        assert_eq!(err.raw_os_error(), Some(libc::ELOOP), "{err}");

        let fifo = crate::testutil::returns_within(
            std::time::Duration::from_secs(10),
            "opening a FIFO with no writer",
            move || {
                crate::sandbox::gc::open_entry_nofollow(&handle, c"fifo")
                    .and_then(|fd| fs::File::from(fd).metadata())
                    .map(|meta| meta.file_type().is_fifo())
                    .map_err(|e| e.to_string())
            },
        );
        assert_eq!(fifo, Ok(true), "the FIFO is opened at once and seen as one");
    }

    /// A tree an install no longer needs and cannot remove is said, naming where it is left, since it
    /// sits under a dot-name no listing shows. Once it can be removed, it goes, which is the witness.
    #[test]
    fn a_tree_that_cannot_be_discarded_is_named() {
        use std::os::unix::fs::PermissionsExt;
        let root = crate::testutil::TmpDir::new();
        let held = root.path().join("held");
        let tree = held.join(".plugin-old-1-1");
        fs::create_dir_all(tree.join("inner")).unwrap();
        fs::write(tree.join("inner/file"), "x").unwrap();
        fs::set_permissions(&held, fs::Permissions::from_mode(0o500)).unwrap();
        // A tree is unlinked from its parent, which this process may not write now; a process
        // allowed past the mode never meets the failure. The mode is restored before asserting.
        if fs::write(held.join("probe"), "").is_ok() {
            fs::set_permissions(&held, fs::Permissions::from_mode(0o700)).unwrap();
            skip_incapable!("skipping: this process writes a directory without a write bit");
            return;
        }
        let refused = discard(&tree);
        fs::set_permissions(&held, fs::Permissions::from_mode(0o700)).unwrap();
        let why = refused.expect_err("the tree cannot be unlinked from its parent");
        assert!(
            why.contains(&tree.display().to_string()) && why.contains("by hand"),
            "the leftover is named: {why}"
        );

        discard(&tree).expect("removable once its parent is writable");
        assert!(!tree.exists());
    }

    #[test]
    fn install_refuses_a_symlink_in_the_tree() {
        let data = crate::testutil::TmpDir::new();
        let src_root = crate::testutil::TmpDir::new();
        let layout = crate::store::Layout::under(data.path());
        let source = source_plugin(
            src_root.path(),
            "pass",
            "type=\"resolver\"\nscheme=\"pass\"\nexec=\"resolve\"\n",
            0o755,
        );
        std::os::unix::fs::symlink("/etc/passwd", source.join("link")).unwrap();
        let err = install(&layout, &source).unwrap_err();
        assert!(err.contains("not a regular file or directory"), "{err}");
        assert!(!layout.plugins_dir().join("pass").exists());
        // the staging temp was cleaned up on the error path
        let leaked: Vec<_> = fs::read_dir(data.path())
            .unwrap()
            .flatten()
            .filter(|e| {
                e.file_name()
                    .to_string_lossy()
                    .starts_with(".plugin-stage-")
            })
            .collect();
        assert!(leaked.is_empty(), "a staging temp leaked: {leaked:?}");
    }

    #[test]
    fn install_refuses_an_unsafe_install_name() {
        let data = crate::testutil::TmpDir::new();
        let src_root = crate::testutil::TmpDir::new();
        let layout = crate::store::Layout::under(data.path());
        let source = source_plugin(
            src_root.path(),
            "weird",
            "name=\"../evil\"\ntype=\"resolver\"\nscheme=\"pass\"\nexec=\"resolve\"\n",
            0o755,
        );
        let err = install(&layout, &source).unwrap_err();
        assert!(err.contains("must not start with a dot"), "{err}");
    }

    /// A name that opens on a `-` is no install name: every `sbx plugins` verb reads it as an
    /// option, so a plugin installed under it could never be named again, not even to remove it.
    /// A `-` anywhere else is a name like any other. The install is refused before anything is
    /// placed, with the way to choose another name.
    #[test]
    fn an_install_name_that_opens_on_a_dash_is_refused() {
        let why = validate_install_name("-x").unwrap_err();
        assert!(why.contains("must not start with `-`"), "{why}");
        for (name, says) in [
            ("", "the store name is empty"),
            (".x", "store name `.x` must not start with a dot"),
            ("-x", "store name `-x` must not start with `-`"),
            ("a/b", "store name `a/b` may only contain letters"),
        ] {
            let why = validate_store_name(name).unwrap_err();
            assert!(why.starts_with(says), "{why}");
        }
        assert_eq!(validate_store_name("a-b"), Ok(()));
        assert_eq!(validate_install_name("x-"), Ok(()));
        assert_eq!(validate_install_name("a-b"), Ok(()));
        let data = crate::testutil::TmpDir::new();
        let src_root = crate::testutil::TmpDir::new();
        let layout = crate::store::Layout::under(data.path());
        let source = source_plugin(
            src_root.path(),
            "dashed",
            "name=\"-x\"\ntype=\"resolver\"\nscheme=\"dashx\"\nexec=\"resolve\"\n",
            0o755,
        );
        let err = install(&layout, &source).unwrap_err();
        assert!(
            err.contains("must not start with `-`") && err.contains("set a `name"),
            "{err}"
        );
        assert!(!layout.plugins_dir().join("-x").exists());
    }

    #[test]
    fn install_refuses_an_already_installed_name() {
        let data = crate::testutil::TmpDir::new();
        let src_root = crate::testutil::TmpDir::new();
        let layout = crate::store::Layout::under(data.path());
        let a = source_plugin(
            src_root.path(),
            "a",
            "name=\"pass\"\ntype=\"resolver\"\nscheme=\"pass\"\nexec=\"resolve\"\n",
            0o755,
        );
        install(&layout, &a).expect("first install");
        // a second source of the same name (a different scheme, so the dest-exists guard is what
        // fires, not the scheme-collision guard)
        let b = source_plugin(
            src_root.path(),
            "b",
            "name=\"pass\"\ntype=\"resolver\"\nscheme=\"other\"\nexec=\"resolve\"\n",
            0o755,
        );
        let err = install(&layout, &b).unwrap_err();
        assert!(err.contains("already installed"), "{err}");
        // Both are local installs — the same source — so the refusal offers the way to replace it
        // rather than only naming the collision.
        assert!(err.contains("then install it again"), "{err}");
        // What the removal deletes besides the tree is named where there is some, and only there.
        assert!(!err.contains("private state"), "{err}");
        fs::create_dir_all(state_dir_in(layout.data_dir(), OsStr::new("pass"))).unwrap();
        let err = install(&layout, &b).unwrap_err();
        assert!(err.contains("deletes the private state"), "{err}");
    }

    /// The way to build a plugin's configured programs works for its directory: `sbx plugins
    /// upgrade` with a name an install gives, else the path, written out, to move by hand. One row
    /// per shape no install gives, beside the one it does.
    #[test]
    fn a_rebuild_names_the_way_that_works_for_the_directory() {
        use std::os::unix::ffi::OsStrExt;
        let at = |name: &[u8]| Path::new("/d/plugins").join(OsStr::from_bytes(name));
        assert_eq!(
            rebuild_remedy(&at(b"kp-2.x_y")),
            "with `sbx plugins upgrade kp-2.x_y`"
        );
        for name in [
            &b"with space"[..],
            b"-dash",
            b".dot",
            b"a\nsbx: note: forged",
            b"p\xff",
        ] {
            let dir = at(name);
            assert_eq!(removal_token(&dir), None, "{dir:?}");
            assert_eq!(
                rebuild_remedy(&dir),
                format!(
                    "by moving {} out of the plugins directory by hand, since no install gives a \
                     directory that name, then installing the moved copy",
                    crate::diag::visible_path(&dir)
                ),
                "{dir:?}"
            );
        }
    }

    /// Something other than a plugin directory under the name an install takes is refused with
    /// the one way out that works. Discovery names a link and skips it, and `sbx plugins rm`
    /// removes only a plugin directory, so the "already installed — remove it first with
    /// `sbx plugins rm`" remedy, reached by following the link, would send the user to a command
    /// that refuses it. Each shape sits in a tree of its own and every miss is reported.
    #[test]
    fn install_refuses_a_link_or_a_file_under_its_name_with_a_way_out_that_works() {
        let src_root = crate::testutil::TmpDir::new();
        let outside = crate::testutil::TmpDir::new();
        let source = source_plugin(
            src_root.path(),
            "checkout",
            "name=\"kp\"\ntype=\"resolver\"\nscheme=\"kp\"\nexec=\"resolve\"\n",
            0o755,
        );
        let tree = source_plugin(
            outside.path(),
            "tree",
            "name=\"kp\"\ntype=\"resolver\"\nscheme=\"kp\"\nexec=\"resolve\"\n",
            0o755,
        );
        let mut missed = Vec::new();
        for (shape, says) in [
            ("a link to a plugin tree", "a symbolic link"),
            ("a dangling link", "a symbolic link"),
            ("a file", "a file"),
        ] {
            let data = crate::testutil::TmpDir::new();
            let layout = crate::store::Layout::under(data.path());
            fs::create_dir_all(layout.plugins_dir()).unwrap();
            let at = layout.plugins_dir().join("kp");
            match shape {
                "a link to a plugin tree" => std::os::unix::fs::symlink(&tree, &at).unwrap(),
                "a dangling link" => {
                    std::os::unix::fs::symlink(outside.path().join("gone"), &at).unwrap()
                }
                _ => fs::write(&at, "").unwrap(),
            }
            assert!(
                remove(&layout, "kp").is_err(),
                "{shape}: `plugins rm` is no way out"
            );
            match install(&layout, &source) {
                Err(err) if err.contains(says) && err.contains("remove it by hand") => {}
                other => missed.push(format!("{shape}: {other:?}")),
            }
            assert!(
                fs::symlink_metadata(&at).is_ok_and(|m| !m.is_dir()),
                "{shape}: what sits there is left as it was"
            );
        }
        assert!(
            tree.join("plugin.toml").is_file(),
            "the linked tree is untouched"
        );
        assert!(missed.is_empty(), "no way out that works: {missed:#?}");
    }

    #[test]
    fn a_collision_with_a_different_source_names_the_holder() {
        let data = crate::testutil::TmpDir::new();
        let src_root = crate::testutil::TmpDir::new();
        let layout = crate::store::Layout::under(data.path());
        // A store placed `vault`; a local directory then claims that name. The refusal has to say
        // who holds it, since the user has two plausible sources in mind.
        let from_store = source_plugin(
            src_root.path(),
            "checkout",
            "name=\"vault\"\ntype=\"resolver\"\nscheme=\"secret-store\"\nexec=\"resolve\"\n",
            0o755,
        );
        install_from_store(
            &layout,
            &from_store,
            resolver_claim(&from_store, "vault", "secret-store"),
            store_origin(),
        )
        .expect("install from the store");
        let local = source_plugin(
            src_root.path(),
            "mine",
            "name=\"vault\"\ntype=\"resolver\"\nscheme=\"other\"\nexec=\"resolve\"\n",
            0o755,
        );
        let err = install(&layout, &local).unwrap_err();
        assert!(
            err.contains("already installed (from store 'mine')"),
            "{err}"
        );
    }

    #[test]
    fn install_refuses_a_scheme_another_plugin_already_claims() {
        let data = crate::testutil::TmpDir::new();
        let src_root = crate::testutil::TmpDir::new();
        let layout = crate::store::Layout::under(data.path());
        let a = source_plugin(
            src_root.path(),
            "a",
            "name=\"alpha\"\ntype=\"resolver\"\nscheme=\"vault\"\nexec=\"resolve\"\n",
            0o755,
        );
        install(&layout, &a).expect("install alpha");
        // a different name, same scheme → reaches the collision guard (placing it would make the
        // registry drop both as ambiguous)
        let b = source_plugin(
            src_root.path(),
            "b",
            "name=\"beta\"\ntype=\"resolver\"\nscheme=\"vault\"\nexec=\"resolve\"\n",
            0o755,
        );
        let err = install(&layout, &b).unwrap_err();
        assert!(
            err.contains("already claimed by the installed plugin `alpha`"),
            "{err}"
        );
        // teeth: the original still resolves cleanly and the rejected one was never placed
        let (reg, warnings) = load(&layout.plugins_dir());
        assert!(warnings.is_empty(), "{warnings:?}");
        assert_eq!(
            reg.resolver("vault").map(|p| p.name.as_str()),
            Some("alpha")
        );
        assert!(!layout.plugins_dir().join("beta").exists());
    }

    #[test]
    fn install_refuses_a_scheme_that_is_already_in_conflict() {
        // The only way into a conflict is a hand-placed tree, so stage one: two directories under
        // the plugins dir claiming one scheme. Neither resolves, so a guard that only asked "does
        // this scheme resolve?" would wave a third claimant in and deepen the breakage.
        let data = crate::testutil::TmpDir::new();
        let src_root = crate::testutil::TmpDir::new();
        let layout = crate::store::Layout::under(data.path());
        for n in ["one", "two"] {
            let src = source_plugin(
                src_root.path(),
                n,
                &format!("name=\"{n}\"\ntype=\"resolver\"\nscheme=\"vault\"\nexec=\"resolve\"\n"),
                0o755,
            );
            fs::create_dir_all(layout.plugins_dir()).unwrap();
            copy_tree(&src, &layout.plugins_dir().join(n)).expect("hand-place");
        }
        let third = source_plugin(
            src_root.path(),
            "three",
            "name=\"three\"\ntype=\"resolver\"\nscheme=\"vault\"\nexec=\"resolve\"\n",
            0o755,
        );
        let err = install(&layout, &third).unwrap_err();
        assert!(
            err.contains("claimed by more than one installed plugin (`one`, `two`)"),
            "{err}"
        );
        assert!(!layout.plugins_dir().join("three").exists());

        // And the way out works: with one claimant left, the scheme resolves again.
        remove(&layout, "two").expect("remove one claimant");
        let (reg, _warnings) = load(&layout.plugins_dir());
        assert_eq!(reg.resolver("vault").map(|p| p.name.as_str()), Some("one"));
        assert!(reg.conflict("vault").is_none());
    }

    #[test]
    fn install_from_store_installs_when_the_advertised_identity_matches() {
        let data = crate::testutil::TmpDir::new();
        let src_root = crate::testutil::TmpDir::new();
        let layout = crate::store::Layout::under(data.path());
        // the manifest's scheme differs from its name on purpose, so the reconciliation threads
        // name and scheme separately and a swap cannot pass by accident
        let source = source_plugin(
            src_root.path(),
            "checkout",
            "name=\"pass\"\ntype=\"resolver\"\nscheme=\"secret-store\"\nexec=\"resolve\"\n",
            0o755,
        );
        let installed = install_from_store(
            &layout,
            &source,
            resolver_claim(&source, "pass", "secret-store"),
            store_origin(),
        )
        .expect("install");
        assert_eq!(installed.name, "pass");
        assert_eq!(installed.scheme.as_deref(), Some("secret-store"));
        assert!(layout.plugins_dir().join("pass").exists());
    }

    #[test]
    fn install_from_store_refuses_a_name_the_catalogue_misadvertised() {
        let data = crate::testutil::TmpDir::new();
        let src_root = crate::testutil::TmpDir::new();
        let layout = crate::store::Layout::under(data.path());
        let source = source_plugin(
            src_root.path(),
            "checkout",
            "name=\"pass\"\ntype=\"resolver\"\nscheme=\"secret-store\"\nexec=\"resolve\"\n",
            0o755,
        );
        // the catalogue listed this as `other`, but the manifest declares `pass`
        let err = install_from_store(
            &layout,
            &source,
            resolver_claim(&source, "other", "secret-store"),
            store_origin(),
        )
        .unwrap_err();
        assert!(err.contains("lists this plugin as `other`"), "{err}");
        assert!(!layout.plugins_dir().join("pass").exists());
        assert!(!layout.plugins_dir().join("other").exists());
    }

    #[test]
    fn install_from_store_refuses_a_scheme_the_catalogue_misadvertised() {
        let data = crate::testutil::TmpDir::new();
        let src_root = crate::testutil::TmpDir::new();
        let layout = crate::store::Layout::under(data.path());
        let source = source_plugin(
            src_root.path(),
            "checkout",
            "name=\"pass\"\ntype=\"resolver\"\nscheme=\"secret-store\"\nexec=\"resolve\"\n",
            0o755,
        );
        // the catalogue advertised `vault://`, but the plugin's manifest claims `secret-store://`
        let err = install_from_store(
            &layout,
            &source,
            resolver_claim(&source, "pass", "vault"),
            store_origin(),
        )
        .unwrap_err();
        assert!(err.contains("advertises scheme `vault://`"), "{err}");
        assert!(!layout.plugins_dir().join("pass").exists());
    }

    /// A broker source tree: the same shape as [`source_plugin`], with an executable named for
    /// what it is.
    fn source_broker(root: &Path, dirname: &str, name: &str) -> PathBuf {
        use std::os::unix::fs::PermissionsExt;
        let dir = root.join(dirname);
        fs::create_dir_all(&dir).unwrap();
        fs::write(
            dir.join("plugin.toml"),
            format!(
                "name=\"{name}\"\ntype=\"broker\"\nexec=\"broker\"\n\
                 [broker]\ncage_env=[\"GPG_AGENT_SOCK\"]\n\
                 framing=\"length-u32-be\"\nmax_frame=4096\n"
            ),
        )
        .unwrap();
        let exec = dir.join("broker");
        fs::write(&exec, "#!/bin/sh\nexit 0\n").unwrap();
        fs::set_permissions(&exec, fs::Permissions::from_mode(0o755)).unwrap();
        dir
    }

    /// A local install is the one path a broker arrives by, so it is the path that has to place it
    /// under its manifest name and leave the registry able to find it.
    #[test]
    fn install_places_a_broker_and_the_registry_finds_it_by_name() {
        let data = crate::testutil::TmpDir::new();
        let src_root = crate::testutil::TmpDir::new();
        let layout = crate::store::Layout::under(data.path());
        // the source directory name differs from the manifest name on purpose
        let source = source_broker(src_root.path(), "checkout", "gpg-agent");
        let installed = install(&layout, &source).expect("install");
        assert_eq!(installed.name, "gpg-agent");
        assert_eq!(
            installed.scheme, None,
            "a broker claims no scheme, and the install must say so rather than invent one"
        );
        let (reg, warnings) = load(&layout.plugins_dir());
        assert!(warnings.is_empty(), "{warnings:?}");
        assert!(reg.broker("gpg-agent").is_some());
        assert!(
            reg.is_empty(),
            "a broker is not a resolver: the scheme index stays empty"
        );
    }

    /// The name is the whole namespace of a broker and of a signer alike, so a second claimant is
    /// refused at install for the reason a contested scheme is: placing it would make the registry
    /// drop both, and call that success. The holder here sits in a directory of another name (a
    /// hand-placed tree, or one whose manifest renames it), which is what puts the two on
    /// different paths and takes the question past the plain "already installed" guard.
    #[test]
    fn install_refuses_a_plugin_name_another_plugin_already_claims() {
        let data = crate::testutil::TmpDir::new();
        let src_root = crate::testutil::TmpDir::new();
        let layout = crate::store::Layout::under(data.path());
        fs::create_dir_all(layout.plugins_dir()).unwrap();
        let holder = source_broker(&layout.plugins_dir(), "hand-placed", "gpg-agent");
        assert!(holder.exists());

        let source = source_broker(src_root.path(), "checkout", "gpg-agent");
        let err = install(&layout, &source).unwrap_err();
        assert!(
            err.contains("plugin name `gpg-agent`") && err.contains("hand-placed"),
            "the refusal must name the key and the holder to remove: {err}"
        );
        assert!(err.contains("sbx plugins rm"), "{err}");

        // Teeth: the holder still resolves cleanly and the rejected one was never placed.
        let (reg, warnings) = load(&layout.plugins_dir());
        assert!(warnings.is_empty(), "{warnings:?}");
        assert!(reg.broker("gpg-agent").is_some());
        assert!(reg.name_conflict("gpg-agent").is_none());
        assert!(!layout.plugins_dir().join("gpg-agent").exists());
    }

    /// A plugin's name is one namespace across every type, so a name held by a plugin of *another*
    /// type, or one already contested, refuses the install as a broker's name does. The registry
    /// disables a resolver that shares its name with any plugin, because `[plugin.<name>] env` is
    /// applied to every plugin of that name; an install that weighed only a resolver's scheme, and
    /// a broker's or signer's name against those two types, would succeed into that disabled state.
    /// Each shape is placed in a tree of its own and every admission is reported, so a guard that
    /// covers one shape cannot stand in for the others.
    #[test]
    fn install_refuses_a_name_another_type_holds_or_that_is_contested() {
        use std::os::unix::fs::PermissionsExt as _;
        let place = |plugins: &Path, sub: &str, manifest: &str, exec: &str| {
            let at = plugins.join(sub);
            fs::create_dir_all(&at).unwrap();
            fs::write(at.join("plugin.toml"), manifest).unwrap();
            fs::write(at.join(exec), "#!/bin/sh\nexit 0\n").unwrap();
            fs::set_permissions(at.join(exec), fs::Permissions::from_mode(0o755)).unwrap();
        };
        let resolver = |name: &str, scheme: &str| {
            format!("name=\"{name}\"\ntype=\"resolver\"\nscheme=\"{scheme}\"\nexec=\"resolve\"\n")
        };
        let signer = "name=\"pass\"\ntype=\"signer\"\nexec=\"sign\"\n\
                      [signer]\nsets_headers=[\"Authorization\"]\n";
        // (shape, the hand-placed holders, whether the newcomer is a broker, the name at stake,
        // what the refusal must say)
        let shapes = [
            (
                "a broker under a resolver's name",
                vec![("hand-placed", resolver("gpg-agent", "vault"), "resolve")],
                true,
                "gpg-agent",
                "hand-placed",
            ),
            (
                "a resolver under a broker's name",
                vec![(
                    "hand-placed",
                    broker_manifest("").replace("gpg-agent", "pass"),
                    "broker",
                )],
                false,
                "pass",
                "hand-placed",
            ),
            (
                "a resolver under a signer's name",
                vec![("hand-placed", signer.to_string(), "sign")],
                false,
                "pass",
                "hand-placed",
            ),
            (
                "a resolver under another resolver's name",
                vec![("hand-placed", resolver("pass", "vault"), "resolve")],
                false,
                "pass",
                "hand-placed",
            ),
            (
                "a resolver under a name already contested",
                vec![
                    ("va", resolver("pass", "va"), "resolve"),
                    ("vb", resolver("pass", "vb"), "resolve"),
                ],
                false,
                "pass",
                "more than one installed plugin (`va`, `vb`)",
            ),
        ];

        let mut admitted = Vec::new();
        for (shape, holders, broker, name, says) in shapes {
            let data = crate::testutil::TmpDir::new();
            let src_root = crate::testutil::TmpDir::new();
            let layout = crate::store::Layout::under(data.path());
            for (sub, manifest, exec) in &holders {
                place(&layout.plugins_dir(), sub, manifest, exec);
            }
            let source = if broker {
                source_broker(src_root.path(), "checkout", name)
            } else {
                source_plugin(src_root.path(), "checkout", &resolver(name, "pass"), 0o755)
            };
            match install(&layout, &source) {
                Ok(_) => {
                    let (reg, _) = load(&layout.plugins_dir());
                    admitted.push(format!(
                        "{shape}, contested by {:?}",
                        reg.name_conflict(name)
                    ));
                }
                Err(err) => {
                    assert!(
                        err.contains(&format!("plugin name `{name}`")) && err.contains(says),
                        "{shape}: the refusal names the key and its holders: {err}"
                    );
                    assert!(err.contains("sbx plugins rm"), "{shape}: {err}");
                    assert!(
                        !layout.plugins_dir().join(name).exists(),
                        "{shape}: the refused plugin was never placed"
                    );
                }
            }
        }
        assert!(
            admitted.is_empty(),
            "installed into a name the registry disables: {admitted:?}"
        );
    }

    /// One store serves both kinds. The store is not the boundary a broker is fenced by —
    /// installing one grants nothing until a global `[broker.<name>] socket` binds it to a host
    /// resource — so a second store would put a trust ritual where nothing is decided.
    #[test]
    fn a_store_serves_a_broker_under_the_kind_it_advertises() {
        let data = crate::testutil::TmpDir::new();
        let src_root = crate::testutil::TmpDir::new();
        let layout = crate::store::Layout::under(data.path());
        let source = source_broker(src_root.path(), "checkout", "gpg-agent");
        let installed = install_from_store(
            &layout,
            &source,
            StoreClaim {
                name: "gpg-agent",
                kind: PluginKind::Broker,
                scheme: None,
                sha256: catalogue::dir_digest_hex(&source).expect("a digest of the source"),
            },
            store_origin(),
        )
        .expect("a store may serve a broker");
        assert_eq!(installed.name, "gpg-agent");
        assert_eq!(installed.scheme, None);
        let (reg, _) = load(&layout.plugins_dir());
        assert!(reg.broker("gpg-agent").is_some());
    }

    /// The type is reconciled before the scheme, because it decides whether a scheme is even the
    /// right question. A listing describing one kind over a manifest that is another is not the
    /// plugin that was browsed, and nothing is placed.
    #[test]
    fn a_kind_the_catalogue_misadvertised_is_refused() {
        let data = crate::testutil::TmpDir::new();
        let src_root = crate::testutil::TmpDir::new();
        let layout = crate::store::Layout::under(data.path());
        let source = source_broker(src_root.path(), "checkout", "gpg-agent");
        let err = install_from_store(
            &layout,
            &source,
            resolver_claim(&source, "gpg-agent", "gpg"),
            store_origin(),
        )
        .unwrap_err();
        assert!(
            err.contains("as a `resolver`") && err.contains("type = \"broker\""),
            "the refusal names both sides of the mismatch: {err}"
        );
        assert!(!layout.plugins_dir().join("gpg-agent").exists());
    }

    /// `plugins rm` must take the plugin's private state directory with it, because that is where
    /// a `state = true` plugin keeps what it resolved.
    ///
    /// The name is the only key the state is filed under, so leaving it behind does not merely
    /// waste a directory: the next plugin installed under that name, from any store at all, is
    /// handed the previous one's live credential in a writable bind. The credential here stands in
    /// for a rotating refresh token, and the second install stands in for a different author's
    /// plugin that happens to claim the same name.
    #[test]
    fn remove_takes_the_plugins_private_state_with_it() {
        let data = crate::testutil::TmpDir::new();
        let src_root = crate::testutil::TmpDir::new();
        let layout = crate::store::Layout::under(data.path());
        let source = source_plugin(
            src_root.path(),
            "oauth",
            "type=\"resolver\"\nscheme=\"oauth\"\nexec=\"resolve\"\n[sandbox]\nstate=true\n",
            0o755,
        );
        install(&layout, &source).expect("install");

        // Stand in for what the plugin persists on its first run: the launcher creates this
        // directory, so the test writes it by the same shared rule the launcher uses.
        let state = state_dir_in(layout.data_dir(), OsStr::new("oauth"));
        fs::create_dir_all(&state).unwrap();
        fs::write(state.join("token"), b"refresh-token-live").unwrap();
        // The link that keeps a program built for it in the store, which is filed outside its tree.
        let built = programs::gcroot_dir(&layout, "oauth");
        fs::create_dir_all(&built).unwrap();
        std::os::unix::fs::symlink("/nix/store/x-helper", built.join("helper")).unwrap();

        remove(&layout, "oauth").expect("remove");

        assert!(!built.exists(), "the plugin's programs are still rooted");

        assert!(
            !state.exists(),
            "the private state outlived the plugin it belonged to: {state:?}"
        );
        // And the aside-rename is cleaned up like the plugin tree's own.
        let leaked: Vec<_> = fs::read_dir(data.path())
            .unwrap()
            .flatten()
            .filter(|e| {
                e.file_name()
                    .to_string_lossy()
                    .starts_with(".plugin-state-rm-")
            })
            .collect();
        assert!(leaked.is_empty(), "a state removal temp leaked: {leaked:?}");
    }

    /// A removal cut short, or a tree deleted by hand, leaves what is filed under the plugin's name
    /// outside its tree. The next plugin of that name is not handed it: the install refuses and
    /// names `plugins rm`, which finishes the removal without the tree.
    #[test]
    fn what_a_removal_left_is_handed_to_no_other_plugin() {
        let data = crate::testutil::TmpDir::new();
        let src_root = crate::testutil::TmpDir::new();
        let layout = crate::store::Layout::under(data.path());
        let source = source_plugin(
            src_root.path(),
            "oauth",
            "type=\"resolver\"\nscheme=\"oauth\"\nexec=\"resolve\"\n[sandbox]\nstate=true\n",
            0o755,
        );
        install(&layout, &source).expect("install");
        let state = state_dir_in(layout.data_dir(), OsStr::new("oauth"));
        fs::create_dir_all(&state).unwrap();
        fs::write(state.join("token"), b"refresh-token-live").unwrap();
        fs::remove_dir_all(layout.plugins_dir().join("oauth")).unwrap();

        let why = install(&layout, &source).expect_err("the state is another plugin's");
        assert!(why.contains("`sbx plugins rm oauth`"), "{why}");
        assert!(
            state.join("token").exists(),
            "and it is not deleted unasked"
        );
        assert!(!layout.plugins_dir().join("oauth").exists());

        let removed = remove(&layout, "oauth").expect("finish the removal");
        assert_eq!((removed.installed, removed.state), (false, true));
        assert!(!state.exists());
        assert!(!origin::path_of(&layout, "oauth").exists());
        assert!(
            matches!(remove(&layout, "oauth"), Err(RemoveError::Unknown(_))),
            "nothing is left to remove"
        );
        install(&layout, &source).expect("the name is free again");
    }

    /// Whatever holds the name a plugin's state is filed under goes with the plugin, a link that
    /// leads to nothing included, and what a link leads to stays. An install refuses the name while
    /// it is held, so one left there would send the person back to the removal without end.
    #[test]
    fn a_link_where_the_private_state_is_filed_goes_with_the_plugin() {
        let data = crate::testutil::TmpDir::new();
        let src_root = crate::testutil::TmpDir::new();
        let layout = crate::store::Layout::under(data.path());
        let source = source_plugin(
            src_root.path(),
            "oauth",
            "type=\"resolver\"\nscheme=\"oauth\"\nexec=\"resolve\"\n[sandbox]\nstate=true\n",
            0o755,
        );
        let elsewhere = src_root.path().join("elsewhere");
        fs::create_dir(&elsewhere).unwrap();
        fs::write(elsewhere.join("kept"), b"x").unwrap();
        let state = state_dir_in(layout.data_dir(), OsStr::new("oauth"));
        for to in [src_root.path().join("nothing"), elsewhere.clone()] {
            install(&layout, &source).expect("the name is free");
            fs::create_dir_all(state.parent().unwrap()).unwrap();
            std::os::unix::fs::symlink(&to, &state).unwrap();
            let why = install(&layout, &source).expect_err("one is installed");
            assert!(why.contains("private state"), "{to:?}: {why}");

            let removed = remove(&layout, "oauth").expect("remove");
            assert!(removed.installed && removed.state, "{to:?}: {removed:?}");
            assert_eq!(removed.left, Vec::<PathBuf>::new(), "{to:?}");
            assert!(fs::symlink_metadata(&state).is_err(), "{to:?}");
        }
        assert!(elsewhere.join("kept").exists());
    }

    /// A directory with no manifest under the name is not one `plugins rm` removes, so the install
    /// it stops does not send the user there.
    #[test]
    fn a_directory_without_a_manifest_is_not_sent_to_rm() {
        let data = crate::testutil::TmpDir::new();
        let src_root = crate::testutil::TmpDir::new();
        let layout = crate::store::Layout::under(data.path());
        let source = source_plugin(
            src_root.path(),
            "pass",
            "type=\"resolver\"\nscheme=\"pass\"\nexec=\"resolve\"\n",
            0o755,
        );
        fs::create_dir_all(layout.plugins_dir().join("pass")).unwrap();
        let why = install(&layout, &source).expect_err("the name is taken");
        assert!(why.contains("move it away by hand"), "{why}");
        assert!(matches!(
            remove(&layout, "pass"),
            Err(RemoveError::Failed(_))
        ));
    }

    /// The second of the two renames failing puts the installed plugin back under its name: a
    /// failed upgrade is no removal.
    #[test]
    fn a_replacement_that_fails_half_way_puts_the_installed_plugin_back() {
        let data = crate::testutil::TmpDir::new();
        let layout = crate::store::Layout::under(data.path());
        let (stage, dest) = (data.join("stage"), data.join("dest"));
        fs::create_dir(&dest).unwrap();
        fs::write(dest.join("build"), "old").unwrap();
        let unsupported = |_: &Path, _: &Path| Err(std::io::Error::from_raw_os_error(libc::EINVAL));
        // Nothing is staged, so the first rename moves the plugin aside and the second has nothing
        // to put in its place.
        let why = replace_tree(&layout, "kp", &stage, &dest, unsupported).unwrap_err();
        assert!(!why.contains("could not be restored"), "{why}");
        assert_eq!(fs::read_to_string(dest.join("build")).unwrap(), "old");
        assert_eq!(
            fs::read_dir(data.path()).unwrap().count(),
            1,
            "nothing else is left"
        );
    }

    /// The trees are exchanged in one step, so the name never stands empty, and a filesystem with
    /// no such step takes two renames. Either way the plugin that was replaced ends at the stage's
    /// path, and a failure leaves the installed one where it was.
    #[test]
    fn a_replaced_tree_ends_at_the_stage_whatever_the_filesystem_can_do() {
        fn unsupported(_: &Path, _: &Path) -> std::io::Result<()> {
            Err(std::io::Error::from_raw_os_error(libc::EINVAL))
        }
        fn refused(_: &Path, _: &Path) -> std::io::Result<()> {
            Err(std::io::Error::from_raw_os_error(libc::EACCES))
        }
        type Exchange = fn(&Path, &Path) -> std::io::Result<()>;
        let ways: [(&str, Exchange, bool); 3] = [
            ("an exchange", exchange, true),
            ("two renames", unsupported, true),
            ("a failure", refused, false),
        ];
        for (what, way, placed) in ways {
            let data = crate::testutil::TmpDir::new();
            let layout = crate::store::Layout::under(data.path());
            let (stage, dest) = (data.join("stage"), data.join("dest"));
            for (dir, build) in [(&stage, "new"), (&dest, "old")] {
                fs::create_dir(dir).unwrap();
                fs::write(dir.join("build"), build).unwrap();
            }
            let done = replace_tree(&layout, "kp", &stage, &dest, way);
            assert_eq!(done.is_ok(), placed, "{what}: {done:?}");
            let build = |dir: &Path| fs::read_to_string(dir.join("build")).unwrap();
            let (now, then) = if placed {
                ("new", "old")
            } else {
                ("old", "new")
            };
            assert_eq!(
                (build(&dest).as_str(), build(&stage).as_str()),
                (now, then),
                "{what}"
            );
            assert_eq!(
                fs::read_dir(data.path()).unwrap().count(),
                2,
                "{what}: nothing else"
            );
            fs::remove_dir_all(&dest).unwrap();
            if placed {
                let gone = replace_tree(&layout, "kp", &stage, &dest, way).unwrap_err();
                assert!(gone.contains("was removed since"), "{what}: {gone}");
            }
        }
    }

    /// What a command killed while it changed the plugins left beside them goes with the next one,
    /// here the removal of another plugin: a copy, a removed plugin's tree, and the private state it
    /// kept, which may hold a live credential. A link under such a name goes and its target stays. A
    /// live process's stay, as does whatever is not named as sbx names one, and what is the stores'
    /// to clear. One that cannot be removed is named, and so is the plugin an upgrade had moved
    /// aside, which may be the only copy there is.
    #[test]
    fn what_a_dead_command_left_beside_the_plugins_goes_with_the_next_one() {
        let data = crate::testutil::TmpDir::new();
        let src_root = crate::testutil::TmpDir::new();
        let layout = crate::store::Layout::under(data.path());
        let manifest = "type=\"resolver\"\nscheme=\"pass\"\nexec=\"resolve\"\n";
        let source = source_plugin(src_root.path(), "pass", manifest, 0o755);
        install(&layout, &source).expect("install");
        let (dead, live) = (
            crate::testutil::dead_pid(),
            std::os::unix::process::parent_id(),
        );
        let gone = [
            format!(".plugin-stage-{dead}-0"),
            format!(".plugin-rm-{dead}-12"),
            format!(".plugin-state-rm-{dead}-0"),
        ];
        let aside = format!(".plugin-old-{dead}-0");
        let kept = [
            aside.clone(),
            format!(".plugin-old-{live}-0"),
            format!(".plugin-stage-{live}-0"),
            format!(".plugin-stage-{}-99999", std::process::id()),
            format!(".plugin-stage-+{dead}-0"),
            format!(".plugin-stage-{dead}"),
            format!(".plugin-stage-{dead}-0x"),
            format!(".plugin-stage-{dead}-0-1"),
            format!(".plugin-stages-{dead}-0"),
            format!(".store-stage-{dead}-0"),
        ];
        for name in gone.iter().chain(&kept) {
            let tree = data.path().join(name).join("inner");
            fs::create_dir_all(&tree).unwrap();
            fs::write(tree.join("token"), "x").unwrap();
        }
        let link = data.path().join(format!(".plugin-rm-{dead}-13"));
        std::os::unix::fs::symlink(&source, &link).unwrap();
        let file = data.path().join(format!(".plugin-rm-{dead}-14"));
        fs::write(&file, "no tree").unwrap();

        remove(&layout, "pass").expect("remove");
        let there = |name: &&String| data.path().join(name).exists();
        assert_eq!(gone.iter().find(there), None, "a dead command's was kept");
        let lost = kept.iter().find(|name| !there(name));
        assert_eq!(lost, None, "this was not the sweep's to take");
        assert!(fs::symlink_metadata(&link).is_err(), "the link was kept");
        assert!(source.join("resolve").is_file(), "the link was followed");

        let said = sweep_left_behind(&layout, Tree::Plugins);
        let names = |at: &Path| {
            let at = at.display().to_string();
            said.iter().filter(|line| line.contains(&at)).count()
        };
        assert_eq!(
            (said.len(), names(&file), names(&data.path().join(&aside))),
            (2, 1, 1),
            "{said:?}"
        );
    }

    /// The private state goes before the tree, whose deletion the plugin can make last.
    #[test]
    fn a_removal_deletes_the_private_state_first() {
        let (state, tree) = (PathBuf::from("state"), PathBuf::from("tree"));
        let order: Vec<_> = in_deletion_order(Some(state.clone()), Some(tree.clone())).collect();
        assert_eq!(order, [state, tree]);
    }

    /// The wait is said once as sbx's: a note carries that prefix already.
    #[test]
    fn a_wait_on_the_plugins_carries_the_prefix_once() {
        let said = waiting_for(Path::new("/d/plugins"));
        assert!(said.starts_with("waiting for another sbx"), "{said}");
        assert!(said.ends_with("/d/plugins"), "{said}");
    }

    /// Placing, replacing and removing a plugin each wait for the command doing one of them.
    #[test]
    fn a_verb_that_changes_the_plugins_waits_for_the_one_that_holds_them() {
        let data = crate::testutil::TmpDir::new();
        let src_root = crate::testutil::TmpDir::new();
        let layout = crate::store::Layout::under(data.path());
        let source = source_plugin(
            src_root.path(),
            "pass",
            "type=\"resolver\"\nscheme=\"pass\"\nexec=\"resolve\"\n",
            0o755,
        );
        let verbs: [(&str, &(dyn Fn() + Sync)); 2] = [
            ("install", &|| {
                install(&layout, &source).expect("install");
            }),
            ("rm", &|| {
                remove(&layout, "pass").expect("remove");
            }),
        ];
        for (name, verb) in verbs {
            let held = hold(&layout, Tree::Plugins).expect("hold the plugins");
            let waited = crate::testutil::waits_for_the_lock(held, verb);
            assert!(waited, "`{name}` did not wait");
        }
    }

    /// A key another plugin claims while the copy is made is refused, for a first install as for an
    /// upgrade whose new build claims it: both placed, the registry would drop both. What was there
    /// stays, the copy goes, and the refusal names the plugin that came first.
    #[test]
    fn a_key_claimed_while_the_copy_is_made_is_refused_under_the_lock() {
        let old = "name=\"kp\"\ntype=\"resolver\"\nscheme=\"kp\"\nexec=\"resolve\"\n";
        let new = "name=\"kp\"\ntype=\"resolver\"\nscheme=\"shared\"\nexec=\"resolve\"\n";
        let scheme = "name=\"first\"\ntype=\"resolver\"\nscheme=\"shared\"\nexec=\"resolve\"\n";
        let name = "name=\"kp\"\ntype=\"resolver\"\nscheme=\"other\"\nexec=\"resolve\"\n";
        for (shape, upgrade, rival, reason) in [
            (
                "a scheme",
                false,
                scheme,
                "scheme `shared://` is already claimed by",
            ),
            (
                "a name",
                false,
                name,
                "the plugin name `kp` is already taken by",
            ),
            (
                "an upgrade",
                true,
                scheme,
                "scheme `shared://` is already claimed by",
            ),
        ] {
            let data = crate::testutil::TmpDir::new();
            let src_root = crate::testutil::TmpDir::new();
            let layout = crate::store::Layout::under(data.path());
            let dest = layout.plugins_dir().join("kp");
            let first = source_plugin(src_root.path(), "v1", old, 0o755);
            let second = source_plugin(src_root.path(), "v2", new, 0o755);
            if upgrade {
                let claim = resolver_claim(&first, "kp", "kp");
                install_from_store(&layout, &first, claim, store_origin()).expect("install");
            } else {
                ensure_owner_only(&layout.plugins_dir()).unwrap();
            }
            let before = origin::read(&layout, "kp");

            let mut said = None;
            let waited = crate::testutil::waits_for_the_lock_while(
                hold(&layout, Tree::Plugins).expect("hold the plugins"),
                || write_plugin(&layout.plugins_dir(), "first", rival),
                || {
                    said = Some(if upgrade {
                        let claim = resolver_claim(&second, "kp", "shared");
                        replace_from_store(&layout, &second, claim, store_origin(), &before)
                    } else {
                        install(&layout, &second)
                    })
                },
            );
            assert!(waited, "{shape}: it did not wait");
            let why = said.unwrap().map(|placed| placed.name).unwrap_err();
            assert!(why.contains(reason), "{shape}: {why}");
            assert!(why.contains("`sbx plugins rm first`"), "{shape}: {why}");

            assert_eq!(dest.exists(), upgrade, "{shape}");
            assert_eq!(origin::read(&layout, "kp"), before, "{shape}");
            if upgrade {
                assert_eq!(integrity(&layout, "kp"), Integrity::Intact, "{shape}");
            }
            let (reg, warnings) = load(&layout.plugins_dir());
            let held = if rival == scheme { "shared" } else { "other" };
            assert_eq!(
                reg.resolver(held).map(|p| p.dir_name()),
                Some("first"),
                "{shape}: {warnings:?}"
            );
            let staged = fs::read_dir(data.path()).unwrap().flatten();
            let staged: Vec<_> = staged
                .map(|e| e.file_name())
                .filter(|n| n.to_string_lossy().starts_with(".plugin-"))
                .collect();
            assert!(staged.is_empty(), "{shape}: {staged:?}");
        }
    }

    #[test]
    fn remove_deletes_an_installed_plugin() {
        let data = crate::testutil::TmpDir::new();
        let src_root = crate::testutil::TmpDir::new();
        let layout = crate::store::Layout::under(data.path());
        let source = source_plugin(
            src_root.path(),
            "pass",
            "type=\"resolver\"\nscheme=\"pass\"\nexec=\"resolve\"\n",
            0o755,
        );
        install(&layout, &source).expect("install");
        assert!(layout.plugins_dir().join("pass").exists());

        remove(&layout, "pass").expect("remove");
        assert!(!layout.plugins_dir().join("pass").exists());
        let (reg, _w) = load(&layout.plugins_dir());
        assert!(reg.is_empty());
        // no removal temp left behind
        let leaked: Vec<_> = fs::read_dir(data.path())
            .unwrap()
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().starts_with(".plugin-rm-"))
            .collect();
        assert!(leaked.is_empty(), "a removal temp leaked: {leaked:?}");
    }

    #[test]
    fn each_install_path_records_where_the_plugin_came_from() {
        let data = crate::testutil::TmpDir::new();
        let src_root = crate::testutil::TmpDir::new();
        let layout = crate::store::Layout::under(data.path());

        // A local directory records its canonical path, so a listing names a stable location.
        let source = source_plugin(
            src_root.path(),
            "kp",
            "type=\"resolver\"\nscheme=\"kp\"\nexec=\"resolve\"\n",
            0o755,
        );
        install(&layout, &source).expect("install");
        let placed = catalogue::to_hex(
            &catalogue::dir_digest(&layout.plugins_dir().join("kp")).expect("hash the placed tree"),
        );
        assert_eq!(
            origin::read(&layout, "kp"),
            origin::Origin::Local {
                path: Some(
                    std::fs::canonicalize(&source)
                        .unwrap()
                        .display()
                        .to_string()
                ),
                // The digest is of the tree as installed — the staged copy had its modes
                // canonicalized, so only that tree can later be compared against it.
                sha256: Some(placed),
            }
        );

        // A store install records the store, not the checkout it was copied from — and the digest
        // of what it placed, so both install paths are equally verifiable afterwards.
        let from_store = source_plugin(
            src_root.path(),
            "checkout",
            "name=\"pass\"\ntype=\"resolver\"\nscheme=\"secret-store\"\nexec=\"resolve\"\n",
            0o755,
        );
        install_from_store(
            &layout,
            &from_store,
            resolver_claim(&from_store, "pass", "secret-store"),
            store_origin(),
        )
        .expect("install");
        let recorded = origin::read(&layout, "pass");
        assert!(recorded.is_store("mine"), "{recorded:?}");
        assert_eq!(
            recorded.digest(),
            Some(
                catalogue::to_hex(
                    &catalogue::dir_digest(&layout.plugins_dir().join("pass")).unwrap()
                )
                .as_str()
            )
        );
    }

    /// An install whose record cannot be written says what the listings read instead, and that is
    /// what they read. A first install drops the record its name still holds, of a plugin removed
    /// by hand; a replacement keeps the one of the build it replaced, so the next upgrade still
    /// finds the store the plugin came from.
    #[test]
    fn an_origin_that_cannot_be_recorded_leaves_what_the_warning_says() {
        let data = crate::testutil::TmpDir::new();
        let src_root = crate::testutil::TmpDir::new();
        let layout = crate::store::Layout::under(data.path());
        let manifest = "name=\"kp\"\ntype=\"resolver\"\nscheme=\"kp\"\nexec=\"resolve\"\n";
        let first = source_plugin(src_root.path(), "v1", manifest, 0o755);
        install_from_store(
            &layout,
            &first,
            resolver_claim(&first, "kp", "kp"),
            store_origin(),
        )
        .expect("install");
        let held = origin::read(&layout, "kp");
        assert!(held.is_store("mine"), "{held:?}");

        let record = layout.plugins_dir().join(".origins/kp.toml");
        let no_record_can_be_written = || {
            for at in crate::testutil::next_temp_names(&record, 1024) {
                fs::write(at, "taken").unwrap();
            }
        };
        let second = source_plugin(src_root.path(), "v2", manifest, 0o755);
        fs::write(second.join("resolve"), "#!/bin/sh\necho newer\n").unwrap();
        no_record_can_be_written();
        replace_from_store(
            &layout,
            &second,
            resolver_claim(&second, "kp", "kp"),
            store_origin(),
            &held,
        )
        .expect("a replacement whose record cannot be written is a replacement all the same");
        assert_eq!(
            origin::read(&layout, "kp"),
            held,
            "the replaced build's record"
        );
        assert_eq!(integrity(&layout, "kp"), Integrity::Modified);
        assert_eq!(
            unrecorded(&layout, "kp", "no space"),
            "plugin `kp` is installed, but its origin could not be recorded (no space) — the \
             record that was there stays: `sbx plugins list` will show it from store 'mine', and \
             `sbx plugins verify` will compare it with that record"
        );

        fs::remove_dir_all(layout.plugins_dir().join("kp")).unwrap();
        no_record_can_be_written();
        install(&layout, &second)
            .expect("an install whose record cannot be written is an install all the same");
        assert_eq!(
            origin::read(&layout, "kp"),
            origin::Origin::Unknown,
            "the record of the plugin that is gone"
        );
        assert_eq!(
            unrecorded(&layout, "kp", "no space"),
            "plugin `kp` is installed, but its origin could not be recorded (no space) — \
             `sbx plugins list` will show it as unknown"
        );
    }

    #[test]
    fn a_replacement_swaps_the_tree_and_re_records_its_digest() {
        let data = crate::testutil::TmpDir::new();
        let src_root = crate::testutil::TmpDir::new();
        let layout = crate::store::Layout::under(data.path());
        let manifest = "name=\"kp\"\ntype=\"resolver\"\nscheme=\"kp\"\nexec=\"resolve\"\n";
        let first = source_plugin(src_root.path(), "v1", manifest, 0o755);
        install_from_store(
            &layout,
            &first,
            resolver_claim(&first, "kp", "kp"),
            store_origin(),
        )
        .expect("install");
        assert_eq!(integrity(&layout, "kp"), Integrity::Intact);

        // A second tree under the same name: a fresh install refuses it, a replacement is what the
        // upgrade verb needs.
        let second = source_plugin(src_root.path(), "v2", manifest, 0o755);
        fs::write(second.join("resolve"), "#!/bin/sh\necho newer\n").unwrap();
        let err = install_from_store(
            &layout,
            &second,
            resolver_claim(&second, "kp", "kp"),
            store_origin(),
        )
        .unwrap_err();
        assert!(err.contains("already installed"), "{err}");
        replace_from_store(
            &layout,
            &second,
            resolver_claim(&second, "kp", "kp"),
            store_origin(),
            &origin::read(&layout, "kp"),
        )
        .expect("replace");

        // The placed tree is the new one, and the record follows it — otherwise the next `verify`
        // would call a correctly-upgraded plugin modified.
        let placed = fs::read_to_string(layout.plugins_dir().join("kp/resolve")).unwrap();
        assert!(placed.contains("newer"), "{placed}");
        assert_eq!(integrity(&layout, "kp"), Integrity::Intact);
        // Nothing is left behind in the data dir by the swap.
        let leaked: Vec<_> = fs::read_dir(data.path())
            .unwrap()
            .flatten()
            .filter(|e| {
                let n = e.file_name().to_string_lossy().into_owned();
                n.starts_with(".plugin-old-") || n.starts_with(".plugin-stage-")
            })
            .collect();
        assert!(leaked.is_empty(), "a swap temp leaked: {leaked:?}");
    }

    #[test]
    fn a_refused_replacement_leaves_the_installed_plugin_in_place() {
        // The property the verb exists for: `rm` followed by an install deletes first, so a failure
        // after it leaves nothing. A replacement must be a non-event when it cannot complete.
        let data = crate::testutil::TmpDir::new();
        let src_root = crate::testutil::TmpDir::new();
        let layout = crate::store::Layout::under(data.path());
        let good = source_plugin(
            src_root.path(),
            "v1",
            "name=\"kp\"\ntype=\"resolver\"\nscheme=\"kp\"\nexec=\"resolve\"\n",
            0o755,
        );
        install_from_store(
            &layout,
            &good,
            resolver_claim(&good, "kp", "kp"),
            store_origin(),
        )
        .expect("install");

        // A candidate whose manifest disagrees with the catalogue's advertised identity — the same
        // reconciliation an install runs, refused just as hard.
        let bad = source_plugin(
            src_root.path(),
            "v2",
            "name=\"impostor\"\ntype=\"resolver\"\nscheme=\"kp\"\nexec=\"resolve\"\n",
            0o755,
        );
        let err = replace_from_store(
            &layout,
            &bad,
            resolver_claim(&bad, "kp", "kp"),
            store_origin(),
            &origin::read(&layout, "kp"),
        )
        .unwrap_err();
        assert!(err.contains("refusing the mismatch"), "{err}");

        // Still installed, still the tree that was there, still matching its record.
        let (reg, _w) = load(&layout.plugins_dir());
        assert_eq!(reg.resolver("kp").map(|p| p.name.as_str()), Some("kp"));
        assert_eq!(integrity(&layout, "kp"), Integrity::Intact);
    }

    /// A claim that gives a resolver no scheme describes another plugin than the one it names. No
    /// catalogue that parses makes one, and a claim is a caller's.
    #[test]
    fn a_resolver_claimed_without_its_scheme_is_refused() {
        let data = crate::testutil::TmpDir::new();
        let src_root = crate::testutil::TmpDir::new();
        let layout = crate::store::Layout::under(data.path());
        let manifest = "name=\"kp\"\ntype=\"resolver\"\nscheme=\"kp\"\nexec=\"resolve\"\n";
        let listed = source_plugin(src_root.path(), "v1", manifest, 0o755);
        let whole = resolver_claim(&listed, "kp", "kp");
        as_installed(&layout, &listed, &whole, &mut Vec::new()).expect("the claim holds");
        let claim = StoreClaim {
            scheme: None,
            ..whole
        };
        let err = as_installed(&layout, &listed, &claim, &mut Vec::new()).expect_err("no scheme");
        assert!(err.contains("disagree about a scheme"), "{err}");
    }

    /// The catalogue's digest is checked again on the staged copy, the bytes that get placed. The
    /// caller checks the checkout first, but `sbx plugins store update` swaps the checkout in one
    /// rename and takes no lock an install waits on, so the tree copied afterwards need not be the
    /// tree that was checked. Placed, it would be recorded under its own digest and read as intact
    /// from then on. Both placements are held to it, the install's and the upgrade's.
    #[test]
    fn a_tree_other_than_the_one_the_catalogue_pinned_is_not_placed() {
        let data = crate::testutil::TmpDir::new();
        let src_root = crate::testutil::TmpDir::new();
        let layout = crate::store::Layout::under(data.path());
        let manifest = "name=\"kp\"\ntype=\"resolver\"\nscheme=\"kp\"\nexec=\"resolve\"\n";
        let checked = source_plugin(src_root.path(), "checked", manifest, 0o755);
        let swapped = source_plugin(src_root.path(), "swapped", manifest, 0o755);
        fs::write(swapped.join("extra"), "not in the catalogue\n").unwrap();
        for placement in ["install", "upgrade"] {
            let claim = resolver_claim(&checked, "kp", "kp");
            let err = match placement {
                "install" => install_from_store(&layout, &swapped, claim, store_origin()),
                _ => replace_from_store(&layout, &swapped, claim, store_origin(), &store_origin()),
            }
            .unwrap_err();
            assert!(
                err.contains("does not match the catalogue"),
                "{placement}: {err}"
            );
            assert!(
                !layout.plugins_dir().join("kp").exists(),
                "{placement}: the tree was placed"
            );
        }
        let leaked: Vec<_> = fs::read_dir(data.path())
            .unwrap()
            .flatten()
            .filter(|e| {
                e.file_name()
                    .to_string_lossy()
                    .starts_with(".plugin-stage-")
            })
            .collect();
        assert!(leaked.is_empty(), "a stage leaked: {leaked:?}");
    }

    #[test]
    fn integrity_reports_intact_then_modified_then_intact_again() {
        let data = crate::testutil::TmpDir::new();
        let src_root = crate::testutil::TmpDir::new();
        let layout = crate::store::Layout::under(data.path());
        let source = source_plugin(
            src_root.path(),
            "kp",
            "type=\"resolver\"\nscheme=\"kp\"\nexec=\"resolve\"\n",
            0o755,
        );
        install(&layout, &source).expect("install");
        assert_eq!(integrity(&layout, "kp"), Integrity::Intact);

        // The manifest is the sharpest case: it carries the sandbox grant, so editing it in place
        // is a privilege change the registry would otherwise honor without a word.
        let manifest = layout.plugins_dir().join("kp/plugin.toml");
        fs::write(
            &manifest,
            "type=\"resolver\"\nscheme=\"kp\"\nexec=\"resolve\"\n[sandbox]\nnetwork=true\n",
        )
        .unwrap();
        assert_eq!(integrity(&layout, "kp"), Integrity::Modified);

        // Reinstalling restores a known tree, and with it a matching record.
        remove(&layout, "kp").expect("remove");
        install(&layout, &source).expect("reinstall");
        assert_eq!(integrity(&layout, "kp"), Integrity::Intact);
    }

    #[test]
    fn integrity_separates_unrecorded_and_unhashable_from_modified() {
        let data = crate::testutil::TmpDir::new();
        let layout = crate::store::Layout::under(data.path());
        // Hand-placed: no record, so nothing was ever attested. That is not the same answer as
        // "this changed", and it must not be reported as one.
        let dir = layout.plugins_dir().join("handmade");
        fs::create_dir_all(&dir).unwrap();
        fs::write(
            dir.join("plugin.toml"),
            "type=\"resolver\"\nscheme=\"hm\"\nexec=\"resolve\"\n",
        )
        .unwrap();
        fs::write(dir.join("resolve"), "#!/bin/sh\n").unwrap();
        assert_eq!(integrity(&layout, "handmade"), Integrity::Unrecorded);

        // A tree that cannot be hashed at all is named as such, never silently passed: a symlink
        // appearing inside an installed plugin is itself a change.
        let src_root = crate::testutil::TmpDir::new();
        let source = source_plugin(
            src_root.path(),
            "kp",
            "type=\"resolver\"\nscheme=\"kp\"\nexec=\"resolve\"\n",
            0o755,
        );
        install(&layout, &source).expect("install");
        std::os::unix::fs::symlink("/etc/passwd", layout.plugins_dir().join("kp/leak")).unwrap();
        assert!(matches!(integrity(&layout, "kp"), Integrity::Unreadable(_)));
    }

    #[test]
    fn removing_a_plugin_drops_its_origin_record() {
        let data = crate::testutil::TmpDir::new();
        let src_root = crate::testutil::TmpDir::new();
        let layout = crate::store::Layout::under(data.path());
        let source = source_plugin(
            src_root.path(),
            "pass",
            "type=\"resolver\"\nscheme=\"pass\"\nexec=\"resolve\"\n",
            0o755,
        );
        install(&layout, &source).expect("install");
        assert!(matches!(
            origin::read(&layout, "pass"),
            origin::Origin::Local { .. }
        ));
        remove(&layout, "pass").expect("remove");
        // The record lives outside the tree that was removed, so it has to be dropped explicitly —
        // otherwise a later local install of that name would inherit the stale provenance.
        assert_eq!(origin::read(&layout, "pass"), origin::Origin::Unknown);
    }

    #[test]
    fn the_origin_records_are_invisible_to_discovery() {
        let data = crate::testutil::TmpDir::new();
        let src_root = crate::testutil::TmpDir::new();
        let layout = crate::store::Layout::under(data.path());
        let source = source_plugin(
            src_root.path(),
            "pass",
            "type=\"resolver\"\nscheme=\"pass\"\nexec=\"resolve\"\n",
            0o755,
        );
        install(&layout, &source).expect("install");
        // The records sit in a dot-prefixed directory *under* the plugins directory, which the
        // registry must skip silently — not warn about, and certainly not load.
        let (reg, warnings) = load(&layout.plugins_dir());
        assert_eq!(reg.resolvers().count(), 1);
        assert!(warnings.is_empty(), "{warnings:?}");
    }

    /// A name that would lead out of the plugins directory, or to what sbx keeps there under a dot,
    /// is refused by its shape, with a plugin standing where it leads.
    #[test]
    fn remove_refuses_an_unsafe_name() {
        let data = crate::testutil::TmpDir::new();
        let layout = crate::store::Layout::under(data.path());
        // What the last of the names goes through on its way out.
        fs::create_dir_all(layout.plugins_dir().join("a")).unwrap();
        for (name, reason) in [
            ("../victim", "must not start with a dot"),
            (".hidden", "must not start with a dot"),
            ("a/../../other", "may only contain letters"),
        ] {
            let there = layout.plugins_dir().join(name);
            fs::create_dir_all(&there).unwrap();
            fs::write(there.join("plugin.toml"), "").unwrap();
            let RemoveError::Unknown(why) = remove(&layout, name).unwrap_err() else {
                panic!("{name} is refused by its name");
            };
            assert!(why.contains(reason), "{why}");
            assert!(there.join("plugin.toml").exists(), "{name} is untouched");
        }
    }

    #[test]
    fn remove_errors_on_a_missing_plugin() {
        let data = crate::testutil::TmpDir::new();
        let layout = crate::store::Layout::under(data.path());
        let err = remove(&layout, "ghost").unwrap_err();
        // Unknown, not failed: the caller exits on it as on a mistake in the command line.
        assert!(
            matches!(&err, RemoveError::Unknown(why) if why.contains("no installed plugin named")),
            "{err:?}"
        );
    }

    #[test]
    fn remove_refuses_a_directory_without_a_manifest() {
        let data = crate::testutil::TmpDir::new();
        let layout = crate::store::Layout::under(data.path());
        // a stray, non-plugin directory under plugins/ must survive a `rm <typo>`
        let stray = layout.plugins_dir().join("stray");
        fs::create_dir_all(&stray).unwrap();
        fs::write(stray.join("note.txt"), "not a plugin").unwrap();
        let err = remove(&layout, "stray").unwrap_err();
        // Something is there under the name, so this is a failure rather than an unknown name.
        assert!(
            matches!(&err, RemoveError::Failed(why) if why.contains("no plugin.toml")),
            "{err:?}"
        );
        assert!(stray.exists(), "a non-plugin directory must be left intact");
    }
}

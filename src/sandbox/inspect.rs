//! Read-only introspection of what an app home or project tree has **realized on disk** — the
//! backing data for `sbx app show` / `sbx projects show`. This is the counterpart to the config
//! layer: config says what is *declared*, this reads what is *actually present* (the mise installs,
//! the per-tree package locks), so a user can see declared-vs-installed. Pure host-side filesystem
//! reads — no sandbox, no nix, no network.

#![allow(
    clippy::expect_used,
    reason = "both `expect`s stand inside a loop the depth counter guards: it is entered only while more than one level is held, so the pop and the peek below it both have one"
)]

use std::io;
use std::path::{Path, PathBuf};

/// A mise tool present under a home's `installs/` dir, by its on-disk directory name and the
/// version directories realized for it.
pub(crate) struct InstalledTool {
    /// The directory name mise gives the tool under `installs/`, derived from its declared token by
    /// mise's own rule (see [`mise_key`]), e.g. `aqua-example-demo-tool`. Sanitised on the way in,
    /// because the cage writes this directory itself (see [`mise_installed_in`]).
    ///
    /// For display and for matching only. Sanitising is not reversible — a name carrying a byte the
    /// filter drops or replaces no longer names the directory it came from — so anything that has
    /// to reach the filesystem uses [`InstalledTool::dir_name`] instead.
    pub(crate) name: String,
    /// The directory name exactly as it is on disk, for the one use the sanitised form cannot
    /// serve: naming the path again. `sbx app prune` joins this to delete an undeclared tool, and a
    /// tool whose real name is not sanitise-stable would otherwise be looked for at a path that
    /// does not exist — never removed, and (before the report was corrected) named as pruned
    /// anyway. Never rendered: a terminal only ever sees `name` or `token`.
    pub(crate) dir_name: std::ffi::OsString,
    /// The real backend token mise recorded for this tool (`pipx:demo-agent`, `aqua:example/demo-tool`,
    /// …), read from its `.mise.backend.toml`. `None` when that metadata is absent. Preferred over
    /// the directory name for display *and* for an exact match against a declared token, and
    /// sanitised for the same reason the name is.
    pub(crate) token: Option<String>,
    /// The version subdirectories realized for the tool, sanitised like the name. Includes mise's
    /// `latest` alias directory alongside the concrete version it points at; [`concrete_versions`]
    /// filters the alias out.
    pub(crate) versions: Vec<String>,
}

impl InstalledTool {
    /// The tool's real backend token when known, else its directory name — for display.
    pub(crate) fn label(&self) -> &str {
        self.token.as_deref().unwrap_or(&self.name)
    }

    /// Whether this installed tool is the one a declared mise `token` asks for, whatever version or
    /// `[options]` the token carries: mise records neither with the install. Prefers an exact match
    /// on the recorded backend token, and otherwise compares the directory name with the declared
    /// one by [`mise_key`].
    pub(crate) fn is(&self, token: &str) -> bool {
        let tool = super::packages::mise_tool_key(token);
        self.token.as_ref() == Some(&tool) || mise_key(&self.name) == mise_key(&tool)
    }
}

/// The form a mise tool's directory name and a declared tool's name are compared in when no recorded
/// token settles it: their letters and digits, lowercased. mise names a tool's directory by a rule
/// of its own: `:` and `/` become `-`, `@` is dropped, and a word in capitals is split and
/// lowercased, so `github:vinhnx/VTCode` is installed as `github-vinhnx-vt-code`. The two names
/// reduce to the same key. Two tools whose names differ only by separators and case share one, so a
/// comparison on it can keep a tool it should not, never take for undeclared one that is declared.
///
/// A declared token is first taken to the name mise files it under
/// ([`mise_tool_key`](super::packages::mise_tool_key)), which carries no version nor `[options]`. A
/// directory name is not: the cage writes `installs/`, and a `node@x` there is no `node`.
pub(crate) fn mise_key(name: &str) -> String {
    super::packages::filed_as(name)
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .map(|c| c.to_ascii_lowercase())
        .collect()
}

/// The concrete version(s) of an installed tool for display: the version directories minus mise's
/// `latest` alias, unless `latest` is the only entry (then it is kept, so a tool pinned to `latest`
/// with no resolved concrete dir still shows something honest rather than nothing).
pub(crate) fn concrete_versions(tool: &InstalledTool) -> Vec<String> {
    let concrete: Vec<String> = tool
        .versions
        .iter()
        .filter(|v| v.as_str() != "latest")
        .cloned()
        .collect();
    if concrete.is_empty() {
        tool.versions.clone()
    } else {
        concrete
    }
}

/// The mise tools realized under a home — reads `<home>/.local/share/mise/installs/<tool>/<ver>/`.
/// A thin wrapper over [`mise_installed_in`] for the home layout (mise's data dir is `.local/share/mise`
/// under the home); a global app's per-project pool reads its `installs/` directly instead.
pub(crate) fn mise_installed(home: &Path) -> Vec<InstalledTool> {
    mise_installed_in(&home.join(".local/share/mise/installs"))
}

/// The mise tools realized directly under a mise `installs/` dir — `<installs>/<tool>/<ver>/`,
/// skipping mise's own `.mise-installs.toml` metadata file (filtered out by the directory check) and
/// any non-directory entry. Sorted by name; empty when the dir carries no mise data. Read-only. Used
/// for a home's mise dir (via [`mise_installed`]) and for a global app's per-project pool, whose
/// `installs/` sits directly under the pool dir (the pool *is* mise's data dir).
///
/// What a removal set aside and did not finish with ([`super::gc::is_set_aside`]) is a tool of no
/// version, under the name it was given: it is listed, so that a prune takes it for the undeclared
/// directory it is, and answers for no tool, whatever the metadata left in it says. One among a
/// tool's versions is none of them.
///
/// Every name it returns is run through [`crate::sandbox::sanitize`] first. The `installs/` tree is
/// inside the cage's own writable home, so a hostile payload chooses these directory names — and
/// `sbx app show` prints them to a terminal. Filtering at this entry point (rather than in the
/// renderer) is what keeps a later renderer, `--json` included, from getting the raw form.
pub(crate) fn mise_installed_in(installs: &Path) -> Vec<InstalledTool> {
    let mut tools = Vec::new();
    let Ok(entries) = std::fs::read_dir(installs) else {
        return tools;
    };
    for entry in entries.flatten() {
        if !entry.file_type().map(|t| t.is_dir()).unwrap_or(false) {
            continue;
        }
        // These names come off the cage's own writable home: the payload can `mkdir` whatever it
        // likes under `installs/`, so a directory name is attacker-chosen text, not mise's. Sanitise
        // it here, at the one place it enters the model, rather than at each renderer — the human
        // table and `--json` and anything added later then all get the filtered form, and a name
        // carrying `\r` or an ANSI escape cannot forge a line of `sbx app show`.
        let dir_name = entry.file_name();
        let name = crate::sandbox::sanitize(&dir_name.to_string_lossy());
        if super::gc::is_set_aside(&dir_name) {
            tools.push(InstalledTool {
                name,
                dir_name,
                token: None,
                versions: Vec::new(),
            });
            continue;
        }
        let token = backend_token(&entry.path());
        let mut versions: Vec<String> = match std::fs::read_dir(entry.path()) {
            Ok(vs) => vs
                .flatten()
                .filter(|v| v.file_type().map(|t| t.is_dir()).unwrap_or(false))
                .map(|v| v.file_name())
                .filter(|v| !super::gc::is_set_aside(v))
                .map(|v| crate::sandbox::sanitize(&v.to_string_lossy()))
                .collect(),
            Err(_) => Vec::new(),
        };
        versions.sort();
        tools.push(InstalledTool {
            name,
            dir_name,
            token,
            versions,
        });
    }
    tools.sort_by(|a, b| a.name.cmp(&b.name));
    tools
}

/// The real backend token mise recorded for the tool installed at `tool_dir` — the `short` (or
/// `full`) key of its `.mise.backend.toml` (`short = "pipx:demo-agent"`). This recovers the
/// provider the munged directory name hides. Parsed as the TOML mise writes it in, so a literal
/// string, an escape or a trailing comment reads as mise meant it: a token missed here leaves the
/// directory name, compared by [`mise_key`], as all there is to match a declaration with. `None`
/// when the metadata is absent or does not parse.
fn backend_token(tool_dir: &Path) -> Option<String> {
    let body = read_cage_metadata(&tool_dir.join(".mise.backend.toml"))?;
    let doc = body.parse::<toml::Table>().ok()?;
    let value = |key: &str| {
        // The file sits in the cage's writable home, so its value is payload-chosen; it is
        // displayed in place of the directory name, so it gets the same filter (see
        // [`mise_installed_in`]).
        doc.get(key)
            .and_then(toml::Value::as_str)
            .filter(|token| !token.is_empty())
            .map(crate::sandbox::sanitize)
    };
    value("short").or_else(|| value("full"))
}

/// How much of a cage-written metadata file is read. A `.mise.backend.toml` is a flat table of two
/// or three short lines, so a few KiB is orders of magnitude more than one ever needs — and a
/// ceiling is required, because the size is the payload's to choose.
const CAGE_METADATA_CAP: u64 = 8 * 1024;

/// Read a small metadata file that lives inside the cage's writable home.
///
/// The payload owns every component of these paths, so the **open** is as much its choice as the
/// content is, and it is the half a content filter does not cover. `read_to_string` on such a path
/// follows a symlink the payload planted and blocks in `open(2)` on a FIFO it created: a `/dev/zero`
/// link is read until the host is out of memory (NUL bytes are valid UTF-8, so nothing stops the
/// buffer growing), and a reader-less FIFO wedges the caller — which for `sbx gc --prune`, a
/// scripted `sbx app show`, or `taskpool::bins_for` on the launch path means a host command that
/// never returns and nobody there to interrupt it. A symlink is also a read primitive in its own
/// right: it aims the reader at any file the invoking user can read, and what that file says is then
/// displayed as the tool's backend.
///
/// So: `O_NOFOLLOW` refuses a symlink at the final component outright, `O_NONBLOCK` keeps a FIFO's
/// open from blocking, the file type is checked on the **descriptor** — a check on the path would
/// answer about whatever was there at that instant, and the payload can swap the entry before the
/// open — and the read stops at [`CAGE_METADATA_CAP`]. `None` for anything that is not a readable
/// regular file within it, which reads the same as absent metadata.
///
/// Every future reader of a path under the cage's writable home belongs on this function, or on
/// [`read_cage_file`] beneath it, rather than on `std::fs::read_to_string`.
fn read_cage_metadata(path: &Path) -> Option<String> {
    let body = read_cage_file(path, CAGE_METADATA_CAP).ok()??;
    String::from_utf8(body).ok()
}

/// How much of a cage-written mise config is read: a home's `.config/mise/config.toml`, which
/// `mise use -g` writes, and a task pool's. A few short lines per tool, so a mebibyte is far above
/// any real one; a file past it is refused, never read in part.
pub(crate) const CAGE_MISE_CONFIG_CAP: u64 = 1024 * 1024;

/// Read a file inside the cage's writable home, opened as [`read_cage_metadata`] explains, with
/// each outcome told apart.
///
/// `Ok(None)` when nothing is at `path`, `Ok(Some)` for a regular file of at most `cap` bytes, and
/// `Err` for anything else found there (a symlink, a FIFO, a device, a directory, a larger file)
/// or a read that failed. The distinction is for a caller that decides what to delete from the
/// contents: a file that was there but was not read must not count as an empty one.
pub(crate) fn read_cage_file(path: &Path, cap: u64) -> std::io::Result<Option<Vec<u8>>> {
    use std::io::{Error, ErrorKind, Read as _};
    use std::os::unix::fs::OpenOptionsExt as _;
    // The path sits under a home a cage wrote: a line break in it is written out in each refusal.
    let shown = crate::diag::visible_path(path);
    let refused = |why: &str| Error::new(ErrorKind::InvalidData, format!("`{shown}` {why}"));
    let named = |e: Error| Error::new(e.kind(), format!("`{shown}`: {e}"));
    let file = match std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
    {
        Ok(file) => file,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(e) if e.raw_os_error() == Some(libc::ELOOP) => return Err(refused("is a symlink")),
        Err(e) => return Err(named(e)),
    };
    let meta = file.metadata().map_err(named)?;
    if !meta.is_file() {
        return Err(refused("is not a regular file"));
    }
    if meta.len() > cap {
        return Err(refused(&format!("is larger than {cap} bytes")));
    }
    // One byte past the ceiling, so a file exactly at it and one over it are told apart, should it
    // grow after the check.
    let mut body = Vec::new();
    file.take(cap + 1).read_to_end(&mut body).map_err(named)?;
    if body.len() as u64 > cap {
        return Err(refused(&format!("is larger than {cap} bytes")));
    }
    Ok(Some(body))
}

/// One isolated home an app has on disk. An app's mise-installed tools are per-home, so `sbx app
/// show` reads every home (a `home_scope = "global"` app has one; a `"project"` app has one per
/// project it launched in).
pub(crate) struct AppHome {
    /// The home directory itself (`.../home`), the parent of the mise data dir.
    pub(crate) dir: PathBuf,
    /// The global home `<data>/apps/<name>/home` (shared across projects), versus a per-project home.
    pub(crate) global: bool,
    /// The project tree id for a per-project home; `None` for the global one.
    pub(crate) project_id: Option<String>,
}

/// The isolated home directories app `name` has on disk: the global home `<data>/apps/<name>/home`
/// and each per-project home `<data>/projects/<id>/apps/<name>/home`. Only existing directories are
/// returned, global first then per-project sorted by id. Read-only; a missing tree is simply no
/// homes.
///
/// A global home, the projects directory, or a home in a project tree, that cannot be looked at is
/// an error which names it: the homes there hold the app's tools and login state, and a list
/// without them would say the app has none.
pub(crate) fn app_home_dirs(data_dir: &Path, name: &str) -> io::Result<Vec<AppHome>> {
    let mut homes = Vec::new();
    let global = data_dir.join("apps").join(name).join("home");
    if super::gc::directory_at(&global)? {
        homes.push(AppHome {
            dir: global,
            global: true,
            project_id: None,
        });
    }
    let mut per_project = Vec::new();
    for (id, tree) in project_trees(data_dir)? {
        let dir = tree.join("apps").join(name).join("home");
        if super::gc::directory_at(&dir)? {
            per_project.push(AppHome {
                dir,
                global: false,
                project_id: Some(id),
            });
        }
    }
    per_project.sort_by(|a, b| a.project_id.cmp(&b.project_id));
    homes.extend(per_project);
    Ok(homes)
}

/// The project trees under `<data>/projects/`, as `(id, path)`. None when the directory does not
/// exist yet; an error naming it when it cannot be read or listed whole, and one naming an entry of
/// it whose type cannot be read, since every caller looks for an app's state in those trees and a
/// short list would say the app has none there.
fn project_trees(data_dir: &Path) -> io::Result<Vec<(String, PathBuf)>> {
    project_trees_read_by(data_dir, |dir| std::fs::read_dir(dir))
}

/// [`project_trees`], with `read_dir` listing `projects/`: where a test makes the type of an entry
/// fail to be read, which std reads from the listing itself on every filesystem a test can set up.
pub(super) fn project_trees_read_by<I, E>(
    data_dir: &Path,
    read_dir: impl Fn(&Path) -> io::Result<I>,
) -> io::Result<Vec<(String, PathBuf)>>
where
    I: Iterator<Item = io::Result<E>>,
    E: super::gc::ListedEntry,
{
    let mut trees = Vec::new();
    let Some(entries) = super::gc::listed(&read_dir, data_dir.join("projects"))? else {
        return Ok(trees);
    };
    for entry in entries {
        let entry = entry?;
        if super::gc::entry_is_dir(&entry)? {
            trees.push((
                entry.file_name().to_string_lossy().into_owned(),
                entry.path(),
            ));
        }
    }
    Ok(trees)
}

/// A global app's per-project mise pool on disk — `<data>/projects/<id>/apps/<name>/mise`, where a
/// global app's `nix:`-via-mise self-equips and project `.mise.toml` tools install, kept aligned with
/// each project's `/nix` store. The pool dir *is* mise's data dir, so its tools live directly under
/// `<dir>/installs/` (unlike a home, whose mise data is under `.local/share/mise`). Only a
/// `home_scope = "global"` app has these — a per-project app roots its mise data under its per-project
/// home instead, and so has none.
pub(crate) struct AppMisePool {
    /// The project tree id the pool belongs to.
    pub(crate) project_id: String,
    /// The pool directory `<data>/projects/<id>/apps/<name>/mise` — mise's data dir, `installs/` under it.
    pub(crate) dir: PathBuf,
}

/// The per-project mise pools app `name` has on disk — one per project tree carrying a
/// `projects/<id>/apps/<name>/mise` dir (a global app that self-equipped in that project). Sorted by
/// project id. Read-only; a project without the dir contributes nothing, and a projects directory
/// that cannot be read ([`project_trees`]) or a pool that cannot be looked at is an error.
pub(crate) fn app_per_project_mise_pools(
    data_dir: &Path,
    name: &str,
) -> io::Result<Vec<AppMisePool>> {
    let mut pools = Vec::new();
    for (project_id, tree) in project_trees(data_dir)? {
        let dir = tree.join("apps").join(name).join("mise");
        if super::gc::directory_at(&dir)? {
            pools.push(AppMisePool { project_id, dir });
        }
    }
    pools.sort_by(|a, b| a.project_id.cmp(&b.project_id));
    Ok(pools)
}

/// The other apps' per-project mise install pools in one project tree — the inverse of
/// [`app_per_project_mise_pools`], which walks one app across every project.
///
/// Returns `(app name, <pool>)`, the pool being the app's `mise` directory, for every app of
/// `project_id` except `except`, keeping only the pools that actually hold an `installs/`
/// directory: an app that has run in the project but equipped nothing has a pool with nothing to
/// offer, and naming it would put an empty directory on a fallback list. Sorted by app name, so the
/// order a cage is given is stable across launches rather than following the filesystem's.
///
/// This is the set `[apps] share_install_pools` grants a read of. It is discovered on disk rather
/// than declared, so the grant covers exactly the apps that have run in this project, and it is
/// symmetric by construction: each app sees the others, none sees itself twice.
///
/// Each pool becomes the source of a read-only bind in the asking app's cage. The pool directory
/// is the mount point of the neighbour's own cage, which cannot replace it, and everything below it
/// is that cage's to write, so the bind takes the pool itself and `installs` is resolved inside the
/// reading cage. What is checked here is the shape a launch left: a pool is kept only where
/// `<app>/mise/installs` opens as a real directory at every component, walked from the project's
/// `apps` directory without following a link ([`super::cagedir::open_beneath`]). A pool that is not
/// what a launch left is not shared, and the asking app installs its own copy, as it would with no
/// neighbour at all.
pub(crate) fn project_mise_pools(
    data_dir: &Path,
    project_id: &str,
    except: &str,
) -> Vec<(String, PathBuf)> {
    let apps = data_dir.join("projects").join(project_id).join("apps");
    // A listing that cannot be read shares nothing, and the asking app installs its own copy.
    project_apps(data_dir, project_id, except)
        .unwrap_or_default()
        .into_iter()
        .filter_map(|name| {
            let pool = Path::new(&name).join("mise");
            super::cagedir::open_beneath(&apps, &pool.join("installs")).ok()?;
            Some((name, apps.join(pool)))
        })
        .collect()
}

/// The other apps of `project_id`, one per directory under the project's `apps`, sorted by name:
/// every app that has run in the project, whatever its pool holds. [`project_mise_pools`] keeps
/// those whose pool it can share.
///
/// `sbx app prune --stale` reads each one's activations to keep what it asks for, since
/// `[apps] share_install_pools` lets one app resolve a tool out of another's pool. The app that relies
/// on that most is one that never installed anything itself, and whose pool therefore holds no
/// `installs`, so none is left out for what its pool holds. A listing that cannot be read whole is an
/// error naming the directory rather than a shorter list: a neighbour missing from it is a version
/// the sweep would delete from under it. No `apps` directory is no apps.
///
/// The names here were written by launches, which validate them, so the name check is for the
/// directory nobody's launch created: [`project_mise_pools`]'s list is joined with `:`, and a name
/// carrying one would cut a path in half rather than be rejected.
pub(crate) fn project_apps(
    data_dir: &Path,
    project_id: &str,
    except: &str,
) -> io::Result<Vec<String>> {
    let apps = data_dir.join("projects").join(project_id).join("apps");
    let unread = |e: io::Error| {
        io::Error::new(
            e.kind(),
            format!("cannot read {}: {e}", crate::diag::visible_path(&apps)),
        )
    };
    let entries = match std::fs::read_dir(&apps) {
        Ok(entries) => entries,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(unread(e)),
    };
    let mut names = Vec::new();
    for entry in entries {
        let name = entry.map_err(unread)?.file_name();
        let name = name.to_string_lossy();
        if name != except && crate::config::is_valid_app_name(&name) {
            names.push(name.into_owned());
        }
    }
    names.sort();
    Ok(names)
}

/// Which project trees pin `locator` in `lockfile` — the realized-where signal for a `deb:`,
/// `appimage:`, or `flake:` package, whose build output lives in the **per-project** store (not the
/// app home). Scans every `<data>/projects/<id>/<lockfile>` for a line whose first tab-column is
/// `locator`, returning `(tree_id, short_pin)` per hit (the second column — a content hash or flake
/// revision — shortened). `lockfile` is `deb-packages.lock` / `appimage-packages.lock` /
/// `flake-packages.lock`, which share the `key\tpin[\t…]` line format keyed by the declared locator.
/// Sorted by tree id. Read-only; a projects directory that cannot be read is an error
/// ([`project_trees`]).
pub(crate) fn prebuilt_pin_trees(
    data_dir: &Path,
    lockfile: &str,
    locator: &str,
) -> io::Result<Vec<(String, String)>> {
    let mut hits = Vec::new();
    for (id, tree) in project_trees(data_dir)? {
        if let Some(short) = prebuilt_pin_in(&tree, lockfile, locator) {
            hits.push((id, short));
        }
    }
    hits.sort();
    Ok(hits)
}

/// The pin `locator` has in one project tree's `lockfile`, or `None` if the tree does not pin it.
/// Reads `<tree_dir>/<lockfile>` for a line whose first tab-column is `locator` and returns the
/// second column (hash or flake revision) shortened for display. Read-only.
pub(crate) fn prebuilt_pin_in(tree_dir: &Path, lockfile: &str, locator: &str) -> Option<String> {
    let body = std::fs::read_to_string(tree_dir.join(lockfile)).ok()?;
    for line in body.lines() {
        let mut cols = line.split('\t');
        if cols.next() == Some(locator) {
            let pin = cols.next().unwrap_or("");
            return Some(
                pin.strip_prefix("sha256-")
                    .unwrap_or(pin)
                    .chars()
                    .take(8)
                    .collect(),
            );
        }
    }
    None
}

/// The lock filename a prebuilt backend records its pins in, derived from [`super::prebuilt::Kind`]
/// so this view and the write side cannot name different files. `None` for a backend that is not a
/// per-tree prebuilt: their build output lands in the **per-project
/// store**, so a per-tree lock (and the store gcroot) is their realized signal. `flake:` builds into
/// the cage **home** instead (see [`flake_built`]); mise is per-home; nix has no lock of this shape.
pub(crate) fn prebuilt_lockfile(backend: &crate::config::Backend) -> Option<String> {
    use super::prebuilt::lock_file;
    use crate::config::Backend;
    // Exhaustive, with no catch-all arm: every backend that implements
    // [`super::prebuilt::Kind`] writes a lock this view has to be able to name, and a `_` arm
    // answers `None` for a new one without anything failing to compile. `binary:` was that case —
    // it has had a `Kind` and a `binary-packages.lock` all along, and reached the caller's
    // per-project fallback instead of its own pin.
    match backend {
        Backend::Deb(_) | Backend::DebResolve { .. } => Some(lock_file(&super::deb::Deb)),
        Backend::AppImage(_) | Backend::AppImageResolve { .. } => {
            Some(lock_file(&super::appimage::AppImage))
        }
        Backend::Tarball(_) | Backend::TarballResolve { .. } => {
            Some(lock_file(&super::tarball::Tarball))
        }
        Backend::Binary(_) | Backend::BinaryResolve { .. } => {
            Some(lock_file(&super::binary::Binary))
        }
        // Not per-tree prebuilts: their build output lands in the per-project store, `flake:`
        // inline builds into the cage home, mise is per-home, and nix has no lock of this shape.
        Backend::Nix(_) | Backend::Mise(_) | Backend::Flake(_) | Backend::FlakeInline { .. } => {
            None
        }
    }
}

/// The key a prebuilt package's pin is stored under in its per-tree lock: the declared locator for a
/// direct form (its URL / `github:` / `apt:` locator), or the name and the resolve command of a
/// `*:resolve` package, never the one-line `resolve` sentinel its
/// [`Backend::locator`](crate::config::Backend::locator) is. So a built `deb:resolve` /
/// `appimage:resolve` / `tarball:resolve` / `binary:resolve` package is found in its lock, not
/// reported as un-built.
///
/// Through [`super::prebuilt::resolve_key`], which is what the write side spells the key with, so
/// the two cannot drift. Exhaustive for the same reason
/// [`prebuilt_lockfile`] is: a `*:resolve` variant left out of the list does not fail to compile, it
/// silently looks its pin up under the `resolve` sentinel and finds nothing — which is what
/// `binary:resolve` did.
pub(crate) fn prebuilt_pin_key(backend: &crate::config::Backend, name: &str) -> String {
    use crate::config::Backend;
    match backend {
        Backend::TarballResolve { command }
        | Backend::DebResolve { command }
        | Backend::AppImageResolve { command }
        | Backend::BinaryResolve { command } => super::prebuilt::resolve_key(name, command),
        direct @ (Backend::Nix(_)
        | Backend::Mise(_)
        | Backend::Flake(_)
        | Backend::FlakeInline { .. }
        | Backend::Deb(_)
        | Backend::AppImage(_)
        | Backend::Tarball(_)
        | Backend::Binary(_)) => direct.locator().to_string(),
    }
}

/// The out-link directory a home built before the `ops`→`sbx` rename still carries. A launch now
/// writes the out-link to [`binds::FLAKE_ROOTS_REL`](super::binds::FLAKE_ROOTS_REL) (`.local/state/sbx/flake`), but a home last built
/// under the old name keeps it here until its next relaunch rebuilds into the current dir — so the
/// read side checks both, current first, to report such a home accurately through the transition.
const FLAKE_ROOTS_REL_LEGACY: &str = ".local/state/ops/flake";

/// Whether an inline `[flakes.<name>]` package named `name` (its free label) has a warm build
/// out-link in `home` — `<home>/<FLAKE_ROOTS_REL>/<name>` (the stable PATH entry) or
/// `<name>-<hash>` (one build, keyed by the flake source's content hash), where the
/// out-link's target store path lives in the per-project store the launch bound at `/nix`. The
/// out-link *symlink* is the realized signal a launch leaves in the home (a *floating* flake has an
/// out-link but no lock entry at all, which a lock scan would miss). The current relative path is
/// [`binds::FLAKE_ROOTS_REL`](super::binds::FLAKE_ROOTS_REL) — the same constant the launch writes to, so the read side cannot drift
/// from the write side — with the pre-rename [`FLAKE_ROOTS_REL_LEGACY`] as a fallback for a home built
/// before the rename. Returns the out-link target's store-path label (e.g. `demo-agent-0.18.2`, the
/// basename minus the store hash) for display, or `None` when no out-link exists. Read-only.
pub(crate) fn flake_built(home: &Path, name: &str) -> Option<String> {
    [super::binds::FLAKE_ROOTS_REL, FLAKE_ROOTS_REL_LEGACY]
        .into_iter()
        .find_map(|rel| flake_built_in(&home.join(rel), name))
}

/// The realized label of a `flake:` package's out-link within one out-link directory `dir`, or `None`
/// when `dir` has no matching out-link. Factored out so [`flake_built`] can try the current and legacy
/// directories in turn.
///
/// The stable out-link `<name>` is read first, since it is the one `PATH` resolves through; a build
/// out-link `<name>-<hash>` answers only without it, the first by name where there are several. The
/// hash is matched by its shape ([`super::flake_inline::is_content_hash`]), so the out-link of
/// another flake whose name begins with `<name>-` is not taken for this one.
///
/// The label is run through [`crate::sandbox::sanitize`] for the same reason every name in
/// [`mise_installed_in`] is: the out-link directory sits in the cage's own writable home and the
/// link is written by the in-cage `nix build`, so its target — and therefore this label — is text
/// the payload chooses. A symlink target may hold anything but `/` and NUL, so it can carry the
/// escape sequences that let one line of `sbx app show` erase the lines above it and assert a
/// package is built, trusted, or at a version it is not.
fn flake_built_in(dir: &Path, name: &str) -> Option<String> {
    let mut stable = None;
    let mut builds = Vec::new();
    for entry in std::fs::read_dir(dir).ok()?.flatten() {
        let file_name = entry.file_name();
        let Some(file_name) = file_name.to_str() else {
            continue;
        };
        if file_name == name {
            stable = Some(entry.path());
        } else if file_name
            .strip_prefix(name)
            .and_then(|rest| rest.strip_prefix('-'))
            .is_some_and(super::flake_inline::is_content_hash)
        {
            builds.push(entry.path());
        }
    }
    builds.sort();
    let link = stable.or_else(|| builds.into_iter().next())?;
    // The out-link target's basename, minus the store hash, is a friendly `<pname>-<version>`.
    let detail = std::fs::read_link(link)
        .ok()
        .and_then(|t| t.file_name().map(|f| f.to_string_lossy().into_owned()))
        .and_then(|base| base.split_once('-').map(|(_, rest)| rest.to_string()))
        .map(|detail| crate::sandbox::sanitize(&detail))
        .unwrap_or_else(|| "built".to_string());
    Some(detail)
}

/// The store path names the shared store holds, for [`store_built_here_against`]. Read once by a
/// caller classifying several trees: the shared store is the larger of the two listings, and
/// re-reading it per tree is the only part of this that would not be free.
pub(crate) fn shared_store_names(
    shared_store_dir: &Path,
) -> std::collections::HashSet<std::ffi::OsString> {
    match std::fs::read_dir(shared_store_dir.join("nix/store")) {
        Ok(rd) => rd.flatten().map(|e| e.file_name()).collect(),
        Err(_) => std::collections::HashSet::new(),
    }
}

/// How much of a runtime tree's store the tree holds **on its own**: the bytes under store paths
/// that the shared store does not also have.
///
/// A tree's store is seeded from the shared one, path for path, and on a filesystem that shares
/// blocks the seed shares them rather than copying. So nearly everything a tree's store reads is
/// storage the shared store already holds, and reporting the tree's store as part of what the tree
/// costs overstates it by the whole seed. What a tree really adds is what was built *into it*: a
/// local `flake:`, or an in-cage `sbx mise install nix:` whose output the shared store never had.
///
/// The classification is by **name**, not by extent: a store path is content-addressed, so a name
/// present in both stores is the same closure in both, and a name only the tree has was built
/// there. That is two directory listings and a set difference, where measuring the sharing itself
/// would need the filesystem's extent map. Sizes are still [`tree_usage`](super::gc::tree_usage)
/// figures, so they carry its blindnesses; what this removes is the much larger error of counting
/// the seed.
///
/// `.links`, which `sbx gc --optimise` makes in one store and not in the other, is no store path:
/// it is where nix keeps one more name for each file, the seed's included. Files it made one across
/// several paths built here are counted once.
///
/// Read-only. A tree with no store, or no readable shared store, reports zero: nothing is claimed
/// as built here that cannot be shown to be. The shared store's names arrive already read
/// ([`shared_store_names`]), since a caller sizing a tree reads them once for every figure.
///
/// An empty set means the shared store could not be read, and every path would then look built
/// here. Reporting the whole store as the tree's own on a failed listing would be a far larger
/// error than reporting none of it, so the empty set answers zero.
pub(crate) fn store_built_here_against(
    tree_dir: &Path,
    shared: &std::collections::HashSet<std::ffi::OsString>,
) -> u64 {
    if shared.is_empty() {
        return 0;
    }
    let tree_paths = tree_dir.join("store/nix/store");
    let Ok(mine) = std::fs::read_dir(&tree_paths) else {
        return 0;
    };
    let built = mine
        .flatten()
        .map(|e| e.file_name())
        .filter(|name| name != ".links" && !shared.contains(name))
        .map(|name| tree_paths.join(name));
    super::gc::trees_size(built)
}

/// The out-link names a project tree's launches have rooted ([`gcroot_names`]).
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct TreeRoots {
    /// The launch with no app's: what `sbx run` in the project has built. Sorted.
    pub(crate) project: Vec<String>,
    /// Every launch's, the project's and each app's, sorted and without repeats.
    pub(crate) all: Vec<String>,
}

/// The nix store roots a project tree has realized — the out-link names in each launch's directory
/// ([`crate::sandbox::packages::launch_roots_dir`]): `<data>/gcroots/projects/<id>/` for a launch
/// with no app, `apps/<app>/` in it for each app's. Together they are the project's **shared**
/// store content: the roots accrue from the project baseline *and* every app launched in it (they
/// share one per-project store). A `deb-<name>` / `appimage-<name>` name is a prebuilt build
/// output; every other name is a `nix:` package (or a hole provision).
///
/// A build leaves one out-link for each output it installs, `<name>` for the default one and
/// `<name>-<output>` for any other, and need not install the default one: `util-linux` rooted as
/// `ul` leaves `ul-bin` and `ul-man`. Each counts as the root `ul`, which the build's
/// `<name>.expr` stamp beside them names: a link past a stamped name and a `-` is that build's,
/// unless a stamp of its own says it is another's. A package built without a stamp, which a build
/// leaves out when it cannot write it or its reference is not pinned, is therefore taken for an
/// output of one whose name its own begins with, until it is built again.
///
/// A root is a **leaf** out-link, so a sub-*directory* is not one:
/// [`nixhub::provision`](crate::sandbox::nixhub::provision) roots the tree's `nix:` mise tools one
/// level down, in the `nix-tools/` directory it keeps apart from the native `[packages]` roots so
/// the two tool sources cannot collide on a shared name — and that directory entry was read as a
/// root of its own, so `sbx projects show` listed a `nix:` package literally named `nix-tools` that
/// no project declares. The apps' directory is a directory of launches, read one level down. The
/// `.expr` derivation-source stamp beside a prebuilt root is a plain file and is skipped by name,
/// as before.
///
/// Read-only; an absent gcroot dir is simply no roots. One that cannot be read whole is an error
/// naming it: a short list would report built packages as not built.
pub(crate) fn gcroot_names(data_dir: &Path, tree_id: &str) -> io::Result<TreeRoots> {
    let gcroots = data_dir.join("gcroots");
    let project = launch_root_names(&super::packages::launch_roots_dir(&gcroots, tree_id, None))?;
    let mut all: std::collections::BTreeSet<String> = project.iter().cloned().collect();
    let apps =
        super::packages::project_roots_dir(&gcroots, tree_id).join(super::packages::APP_ROOTS);
    let unread = |dir: &Path, e: io::Error| {
        io::Error::new(
            e.kind(),
            format!("cannot read {}: {e}", crate::diag::visible_path(dir)),
        )
    };
    match std::fs::symlink_metadata(&apps) {
        // A link there is an old package's out-link, listed above as a root like any other.
        Ok(meta) if meta.is_dir() => {
            for entry in std::fs::read_dir(&apps).map_err(|e| unread(&apps, e))? {
                let entry = entry.map_err(|e| unread(&apps, e))?;
                if entry.file_type().map_err(|e| unread(&apps, e))?.is_dir() {
                    all.extend(launch_root_names(&entry.path())?);
                }
            }
        }
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(unread(&apps, e)),
    }
    Ok(TreeRoots {
        project,
        all: all.into_iter().collect(),
    })
}

/// The names rooted in one launch's directory `dir`, sorted, by the rule [`gcroot_names`] states.
fn launch_root_names(dir: &Path) -> io::Result<Vec<String>> {
    use io::ErrorKind::{NotADirectory, NotFound};
    let unread = |e: io::Error| {
        io::Error::new(
            e.kind(),
            format!("cannot read {}: {e}", crate::diag::visible_path(dir)),
        )
    };
    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => entries,
        // No launch rooted anything there. `NotADirectory` is an old package's out-link where the
        // apps' directory goes, a root of no app.
        Err(e) if matches!(e.kind(), NotFound | NotADirectory) => return Ok(Vec::new()),
        Err(e) => return Err(unread(e)),
    };
    let mut links = Vec::new();
    let mut stamped = std::collections::BTreeSet::new();
    for entry in entries {
        let entry = entry.map_err(unread)?;
        let kind = entry.file_type().map_err(unread)?;
        if kind.is_dir() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().into_owned();
        match name.strip_suffix(".expr") {
            Some(build) if kind.is_file() => _ = stamped.insert(build.to_string()),
            Some(_) => {}
            None => links.push(name),
        }
    }
    let build_of = |link: &str| {
        let mut ends = link.rmatch_indices('-').map(|(at, _)| &link[..at]);
        let build = ends.find(|build| stamped.contains(*build));
        build.filter(|_| !stamped.contains(link)).map(String::from)
    };
    let roots = links
        .into_iter()
        .map(|link| build_of(&link).unwrap_or(link));
    let roots: std::collections::BTreeSet<String> = roots.collect();
    Ok(roots.into_iter().collect())
}

/// Which project trees have realized the `nix:` package named `name` for the app `app` — its
/// per-tree "installed" signal, the analogue of [`prebuilt_pin_trees`] for the prebuilt backends. A
/// `nix:` package builds host-side into the shared store and is seeded into each project's own
/// store, gcrooted per tree in the app's directory ([`crate::sandbox::packages::launch_roots_dir`];
/// the launch keys the gcroot on the package's declared name). The app's directory alone is asked:
/// another app, or the project's own launch, may give that name to another program. What it roots
/// is told by the rule [`gcroot_names`] states. Returns the matching tree ids, sorted.
///
/// Read-only; an absent gcroots dir is simply no trees. A gcroots dir, or a tree in it, that cannot
/// be read is an error naming it, as in [`gcroot_names`]: a tree missing from the answer would
/// report a built package as not built.
pub(crate) fn nix_built_trees(data_dir: &Path, app: &str, name: &str) -> io::Result<Vec<String>> {
    // An app's name that is not one path component is never joined to a path.
    if app.is_empty() || app.contains('/') || app == "." || app == ".." {
        return Ok(Vec::new());
    }
    let projects = super::packages::all_project_roots(&data_dir.join("gcroots"));
    let unread = |e: io::Error| {
        io::Error::new(
            e.kind(),
            format!("cannot read {}: {e}", crate::diag::visible_path(&projects)),
        )
    };
    let trees = match std::fs::read_dir(&projects) {
        Ok(trees) => trees,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(unread(e)),
    };
    let mut ids = Vec::new();
    for tree in trees {
        let tree = tree.map_err(unread)?;
        if !tree.file_type().map_err(unread)?.is_dir() {
            continue;
        }
        let roots = tree.path().join(super::packages::APP_ROOTS).join(app);
        if launch_root_names(&roots)?.iter().any(|root| root == name) {
            ids.push(tree.file_name().to_string_lossy().into_owned());
        }
    }
    ids.sort();
    Ok(ids)
}

/// The `nix:` mise tools a project tree has resolved — `<tree_dir>/tools.lock`, mapping each
/// package to the concrete version nixhub locked it to. The lock's line format is
/// `pkg\tversion\tsystem\tcommit\tattr\tresolved-version`, so the package is column 0 and the
/// resolved version column 5. Read-only; an absent lock is empty, and one that cannot be read is an
/// error naming it.
pub(crate) fn nix_tools_locked(
    tree_dir: &Path,
) -> io::Result<std::collections::BTreeMap<String, String>> {
    let mut out = std::collections::BTreeMap::new();
    let Some(body) = lock_text(&tree_dir.join("tools.lock"))? else {
        return Ok(out);
    };
    for line in body.lines() {
        let cols: Vec<&str> = line.split('\t').collect();
        if cols.len() >= 6 && !cols[0].is_empty() {
            out.insert(cols[0].to_string(), cols[5].to_string());
        }
    }
    Ok(out)
}

/// What the lock at `path` holds, `None` when there is none, and an error naming it when it is there
/// and cannot be read.
fn lock_text(path: &Path) -> io::Result<Option<String>> {
    match std::fs::read_to_string(path) {
        Ok(text) => Ok(Some(text)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(super::gc::unreadable(path, e)),
    }
}

/// The nixpkgs channel/revision a project tree resolves against: its own `<tree_dir>/nixpkgs.lock`
/// when it carries a pin (`per_project = true`), else the global `<data>/nixpkgs.lock`. Returns
/// `(source, short_rev, per_project)`. A lock is `<source>\n<rev>` (or a legacy bare `<rev>` on the
/// default channel). `None` when neither lock exists, and an error naming the one that cannot be
/// read: the global pin is not the project's when the project may have its own. Read-only.
pub(crate) fn nixpkgs_pin(
    tree_dir: &Path,
    data_dir: &Path,
) -> io::Result<Option<(String, String, bool)>> {
    for (dir, per_project) in [(tree_dir, true), (data_dir, false)] {
        let body = lock_text(&dir.join("nixpkgs.lock"))?.unwrap_or_default();
        let mut lines = body.lines().map(str::trim);
        let Some(first) = lines.next() else {
            continue;
        };
        let (source, rev) = lines
            .next()
            .map_or(("nixos-unstable", first), |rev| (first, rev));
        let short = rev.chars().take(8).collect();
        return Ok(Some((source.to_string(), short, per_project)));
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An entry of `projects/` whose type cannot be read is named, and one gone since it was
    /// listed is passed over: the homes and pools looked for there may be behind it.
    #[test]
    fn the_project_trees_name_an_entry_whose_type_cannot_be_read() {
        use crate::sandbox::gc::listing_doubles::listing_untyped_at;
        let data = crate::testutil::TmpDir::new();
        let d = data.path();
        for id in ["p1", "p2"] {
            std::fs::create_dir_all(d.join("projects").join(id)).unwrap();
        }
        std::fs::write(d.join("projects/stray"), "").unwrap();
        let p1 = d.join("projects/p1");
        let denied = listing_untyped_at(p1.clone(), io::ErrorKind::PermissionDenied);
        let read = project_trees_read_by(d, denied);
        let place = format!("cannot read {}", crate::diag::visible_path(&p1));
        assert!(
            read.as_ref().is_err_and(|e| e.to_string().contains(&place)),
            "{:?}",
            read.err()
        );
        let gone = listing_untyped_at(p1, io::ErrorKind::NotFound);
        let trees = project_trees_read_by(d, gone).unwrap();
        let ids: Vec<&str> = trees.iter().map(|(id, _)| id.as_str()).collect();
        assert_eq!(ids, ["p2"]);
    }

    /// What an app's on-disk state cannot be read from is named written out: the data directory is
    /// `$XDG_DATA_HOME`'s or `$SBX_DATA_DIR`'s to spell and a home's files are a cage's, so a line
    /// break in a path would start a line of its own that reads as sbx's.
    #[test]
    fn a_path_an_inspection_cannot_read_is_named_written_out() {
        let forged = "sbx: note: forged";
        let tmp = crate::testutil::TmpDir::new();
        let data = |n: &str| {
            let d = tmp.path().join(format!("{n}\n{forged}"));
            std::fs::create_dir_all(&d).unwrap();
            d
        };
        let (homes, trees, apps, roots, built, cage) = (
            data("homes"),
            data("trees"),
            data("apps"),
            data("roots"),
            data("built"),
            data("cage"),
        );
        std::fs::write(homes.join("apps"), b"").unwrap();
        std::fs::write(trees.join("projects"), b"").unwrap();
        std::fs::create_dir_all(apps.join("projects/p1")).unwrap();
        std::fs::write(apps.join("projects/p1/apps"), b"").unwrap();
        std::fs::create_dir_all(roots.join("gcroots/projects")).unwrap();
        std::fs::write(roots.join("gcroots/projects/t1"), b"").unwrap();
        std::fs::create_dir_all(built.join("gcroots")).unwrap();
        std::fs::write(built.join("gcroots/projects"), b"").unwrap();
        std::os::unix::fs::symlink("/etc/passwd", cage.join("link")).unwrap();
        std::fs::write(cage.join("file"), b"").unwrap();
        let err = |r: io::Result<()>| r.err().map(|e| e.to_string()).unwrap_or_default();
        let said = [
            err(app_home_dirs(&homes, "demo").map(|_| ())),
            err(app_home_dirs(&apps, "x").map(|_| ())),
            err(project_trees(&trees).map(|_| ())),
            err(project_apps(&apps, "p1", "x").map(|_| ())),
            err(gcroot_names(&roots, "t1").map(|_| ())),
            err(nix_built_trees(&built, "x", "pkg").map(|_| ())),
            err(read_cage_file(&cage.join("link"), 64).map(|_| ())),
            err(read_cage_file(&cage.join("file/x"), 64).map(|_| ())),
        ];
        let failed: Vec<&String> = said
            .iter()
            .filter(|text| text.is_empty() || text.lines().any(|line| line.starts_with(forged)))
            .collect();
        assert!(failed.is_empty(), "{failed:#?}");
    }

    /// A home in a project tree that cannot be looked at fails the list by name, as the global home
    /// and the projects directory do, rather than leave that tree's home out of it. A tree where
    /// the app never ran, and an entry beside the trees that is not one, hide nothing. The failure
    /// is a file where a tree's `apps` directory belongs, which holds for every uid.
    #[test]
    fn app_home_dirs_is_an_error_over_a_project_tree_it_cannot_read() {
        let tmp = crate::testutil::TmpDir::new();
        let d = tmp.path();
        for home in [
            "apps/demo/home",
            "projects/p1/apps/demo/home",
            "projects/p3/apps/x/home",
        ] {
            std::fs::create_dir_all(d.join(home)).unwrap();
        }
        std::fs::write(d.join("projects/stray"), b"").unwrap();
        let found: Vec<Option<String>> = app_home_dirs(d, "demo")
            .expect("every place is readable")
            .into_iter()
            .map(|h| h.project_id)
            .collect();
        assert_eq!(found, [None, Some("p1".to_string())]);

        std::fs::create_dir_all(d.join("projects/p2")).unwrap();
        std::fs::write(d.join("projects/p2/apps"), b"").unwrap();
        let err = app_home_dirs(d, "demo")
            .err()
            .expect("a project tree's home cannot be looked at");
        let refused = d.join("projects/p2/apps/demo/home").display().to_string();
        assert!(err.to_string().contains(&refused), "{err}");
    }

    /// Write `bytes` bytes at `rel` under `root`, creating the parents.
    fn file_of(root: &Path, rel: &str, bytes: usize) {
        let path = root.join(rel);
        std::fs::create_dir_all(path.parent().expect("a parent")).unwrap();
        std::fs::write(path, vec![b'x'; bytes]).unwrap();
    }

    /// Sizing a home a cage filled with small files costs in proportion to their number: the walk
    /// of the whole leaves out the entries sized already, all of them, and looks each up once. Held
    /// against [`crate::sandbox::tree_usage`], which reads the same entries and leaves none out, so
    /// that the machine's speed counts on both sides.
    #[test]
    fn a_home_of_many_entries_is_composed_in_proportion_to_their_number() {
        const ENTRIES: usize = 20_000;
        let tmp = crate::testutil::TmpDir::new();
        let home = tmp.path().to_path_buf();
        for n in 0..ENTRIES {
            std::fs::write(home.join(format!("f{n}")), b"x").unwrap();
        }
        let timed = |walk: &dyn Fn()| {
            let from = std::time::Instant::now();
            walk();
            from.elapsed()
        };
        let plain = timed(&|| assert_eq!(crate::sandbox::tree_usage(&home).inodes, 20_001));
        let composed = timed(&|| assert_eq!(home_composition(&home).len(), ENTRIES));
        assert!(composed < plain * 40, "{composed:?} for {plain:?}");
    }

    #[test]
    fn a_home_composition_lists_its_children_largest_first() {
        let tmp = crate::testutil::TmpDir::new();
        let home = tmp.join("home");
        file_of(&home, ".small/f", 1024);
        file_of(&home, ".big/f", 64 * 1024);
        file_of(&home, ".mid/f", 16 * 1024);
        let seen: Vec<String> = home_composition(&home).into_iter().map(|e| e.rel).collect();
        assert_eq!(seen, [".big", ".mid", ".small"]);
        assert!(home_composition(&home).iter().all(|e| e.depth == 0));
    }

    #[test]
    fn a_child_holding_its_whole_level_is_opened_under_itself() {
        // The shape half this repository's own app homes have: everything under one entry, which a
        // flat listing would report as a single line saying nothing.
        let tmp = crate::testutil::TmpDir::new();
        let home = tmp.join("home");
        file_of(&home, ".local/share/theirs/f", 200 * 1024);
        file_of(&home, ".local/share/ours/f", 100 * 1024);
        file_of(&home, ".tiny/f", 512);
        let got: Vec<(String, usize)> = home_composition(&home)
            .into_iter()
            .map(|e| (e.rel, e.depth))
            .collect();
        // The expansion sits directly under the line it explains, and `.tiny` stays last.
        assert_eq!(
            got,
            vec![
                (".local".to_string(), 0),
                (".local/share".to_string(), 1),
                (".local/share/theirs".to_string(), 2),
                (".local/share/ours".to_string(), 2),
                (".tiny".to_string(), 0),
            ]
        );
    }

    #[test]
    fn a_level_that_branches_is_not_opened() {
        let tmp = crate::testutil::TmpDir::new();
        let home = tmp.join("home");
        file_of(&home, ".one/f", 100 * 1024);
        file_of(&home, ".two/f", 100 * 1024);
        let seen: Vec<String> = home_composition(&home).into_iter().map(|e| e.rel).collect();
        assert_eq!(seen, [".one", ".two"]);
    }

    /// `sbx app show` prints these names, and the cage chose them: a name carrying a character that
    /// acts on the terminal is shown filtered, at its own level and in the prefix of the level
    /// opened under it.
    #[test]
    fn a_home_entry_the_cage_named_is_shown_filtered_at_every_level() {
        let tmp = crate::testutil::TmpDir::new();
        let home = tmp.join("home");
        file_of(&home, "w\x1b[2Kx/in\ry/f", 64 * 1024);
        let got: Vec<String> = home_composition(&home).into_iter().map(|e| e.rel).collect();
        assert_eq!(got, ["w [2Kx", "w [2Kx/in y", "w [2Kx/in y/f"]);
    }

    #[test]
    fn a_link_is_never_opened() {
        // Opening it would report a tree that is not under this home, named as if it were: the
        // composition answers where this home's space went, and a link holds none of it. So the
        // link is sized as the link it is — its own block at most, whatever it points at — and the
        // descent refuses it as well.
        let tmp = crate::testutil::TmpDir::new();
        let home = tmp.join("home");
        let outside = tmp.join("outside");
        file_of(&outside, "share/f", 100 * 1024);
        file_of(&home, ".real/f", 100 * 1024);
        std::os::unix::fs::symlink(&outside, home.join(".local")).unwrap();
        let seen: Vec<(String, u64)> = home_composition(&home)
            .into_iter()
            .map(|e| (e.rel, e.bytes))
            .collect();
        // Whether the link appears on the level at all is the filesystem's choice, not this
        // module's: a target short enough to be stored inside the inode occupies no block and is
        // dropped by the level's own zero filter, a longer one occupies one. What is asserted is
        // what the sizing decides — the link is worth its own block at most, never the tree it
        // points at, and that tree is never listed under this home's name.
        let link = seen.iter().find(|(rel, _)| rel == ".local");
        assert!(
            link.is_none_or(|(_, bytes)| *bytes < 100 * 1024),
            "the link is not reported at the size of the tree it points at"
        );
        assert!(
            !seen.iter().any(|(rel, _)| rel.starts_with(".local/")),
            "and the tree it points at is never opened"
        );
        assert!(
            seen.iter().any(|(rel, _)| rel == ".real")
                && seen.iter().any(|(rel, _)| rel == ".real/f"),
            "while the real child is listed and opened"
        );

        // The descent is asserted directly rather than through a composition because whether a
        // composition reaches it at all is the filesystem's choice: where a directory occupies a
        // block of its own the link is at most half of its level and never leads it, but on a
        // filesystem that stores a directory in no blocks (tmpfs) a link with a long target is the
        // whole of its level, clears `PASSTHROUGH_PERCENT` and is chosen as the leader. There the
        // check asserted here is the only thing standing between the walk and a tree outside this
        // home — a link pointing at a directory is the one case it answers differently from a
        // metadata read that follows it.
        assert!(
            !descends_into(&home.join(".local")),
            "a link to a directory is not a directory this descent may open"
        );
        assert!(
            descends_into(&home.join(".real")),
            "and a real child is still opened"
        );
    }

    #[test]
    fn the_descent_stops_at_its_limit() {
        let tmp = crate::testutil::TmpDir::new();
        let home = tmp.join("home");
        file_of(&home, "a/b/c/d/e/f", 100 * 1024);
        let deepest = home_composition(&home)
            .into_iter()
            .map(|e| e.depth)
            .max()
            .expect("a composition");
        assert_eq!(deepest, MAX_DESCENT - 1);
    }

    #[test]
    fn concrete_versions_drops_the_latest_alias_but_keeps_it_when_alone() {
        let with_concrete = InstalledTool {
            name: "t".into(),
            dir_name: "t".into(),
            token: None,
            versions: vec!["latest".into(), "2.1.209".into()],
        };
        assert_eq!(concrete_versions(&with_concrete), vec!["2.1.209"]);
        let alias_only = InstalledTool {
            name: "t".into(),
            dir_name: "t".into(),
            token: None,
            versions: vec!["latest".into()],
        };
        assert_eq!(concrete_versions(&alias_only), vec!["latest"]);
    }

    #[test]
    fn mise_installed_reads_tools_and_versions_skipping_metadata() {
        let dir = crate::testutil::TmpDir::new();
        let tmp = dir.path();
        let installs = tmp.join(".local/share/mise/installs");
        std::fs::create_dir_all(installs.join("aqua-example-demo-tool/2.1.209")).unwrap();
        std::fs::create_dir_all(installs.join("aqua-example-demo-tool/latest")).unwrap();
        std::fs::create_dir_all(installs.join("bare-tool/1.17.9")).unwrap();
        // mise's own metadata file must be ignored (it is a file, not a tool dir).
        std::fs::write(installs.join(".mise-installs.toml"), b"x").unwrap();
        // The backend metadata recovers the real token behind the munged directory name.
        std::fs::write(
            installs.join("aqua-example-demo-tool/.mise.backend.toml"),
            "short = \"aqua:example/demo-tool\"\nfull = \"aqua:example/demo-tool\"\n",
        )
        .unwrap();

        let tools = mise_installed(tmp);
        assert_eq!(tools.len(), 2, "two tools, metadata skipped");
        assert_eq!(tools[0].name, "aqua-example-demo-tool");
        assert_eq!(tools[0].token.as_deref(), Some("aqua:example/demo-tool"));
        assert_eq!(tools[0].label(), "aqua:example/demo-tool");
        assert!(tools[0].is("aqua:example/demo-tool"), "exact token match");
        assert_eq!(tools[0].versions, vec!["2.1.209", "latest"]);
        assert_eq!(concrete_versions(&tools[0]), vec!["2.1.209"]);
        // No metadata → token None, label falls back to the munged dir, the two names pair them.
        assert_eq!(tools[1].name, "bare-tool");
        assert_eq!(tools[1].token, None);
        assert_eq!(tools[1].label(), "bare-tool");
        assert!(tools[1].is("bare-tool"));
    }

    #[test]
    fn mise_installed_filters_control_characters_the_cage_chose() {
        // `installs/` is inside the cage's own writable home, so a hostile payload picks these
        // directory names and the `.mise.backend.toml` value beside them. Every one of the three
        // reaches a terminal through `sbx app show`, so a `\r` or an ANSI escape in any of them
        // would let the payload forge a line of the host's own output.
        let dir = crate::testutil::TmpDir::new();
        let tmp = dir.path();
        let installs = tmp.join(".local/share/mise/installs");
        let tool = "evil\u{1b}[2Ktool";
        std::fs::create_dir_all(installs.join(tool).join("1.0\rfake")).unwrap();
        // Written with the escape TOML uses for a control character, the form a TOML writer puts
        // one in: a raw one is not TOML, and the file is then not read at all.
        std::fs::write(
            installs.join(tool).join(".mise.backend.toml"),
            "short = \"npm:evil\\u001b[31mpkg\"\n",
        )
        .unwrap();

        let tools = mise_installed(tmp);
        assert_eq!(tools.len(), 1);
        assert_eq!(
            tools[0].name, "evil [2Ktool",
            "the directory name must arrive with its control bytes replaced"
        );
        assert_eq!(
            tools[0].versions,
            vec!["1.0 fake".to_string()],
            "a version directory name is payload-chosen too"
        );
        assert_eq!(
            tools[0].token.as_deref(),
            Some("npm:evil [31mpkg"),
            "the backend token is read out of a cage-writable file"
        );
        assert_eq!(tools[0].label(), "npm:evil [31mpkg");
        // The filter must not eat ordinary names: a plain install still reads back verbatim.
        std::fs::create_dir_all(installs.join("bare-tool/1.17.9")).unwrap();
        let tools = mise_installed(tmp);
        let bare = tools.iter().find(|t| t.name == "bare-tool").expect("kept");
        assert_eq!(bare.versions, vec!["1.17.9".to_string()]);
        assert!(
            bare.is("bare-tool"),
            "pairing with a declared token survives"
        );
    }

    /// What a prune set aside and did not finish with is no installed tool, whatever metadata is
    /// left in it, and no version of the tool it is in. It is listed all the same, for the next
    /// prune to take.
    #[test]
    fn what_a_removal_set_aside_is_neither_a_tool_nor_a_version() {
        let tmp = crate::testutil::TmpDir::new();
        let installs = tmp.path().join("installs");
        let aside = format!(".sbx-removing-{}", "0a".repeat(16));
        for at in [
            &format!("{aside}/1.7.1"),
            &format!("jq/{aside}"),
            &format!("node/{aside}"),
        ] {
            std::fs::create_dir_all(installs.join(at)).unwrap();
        }
        std::fs::create_dir_all(installs.join("node/22.1.0")).unwrap();
        for tool in [aside.as_str(), "jq"] {
            std::fs::write(
                installs.join(tool).join(".mise.backend.toml"),
                "short = \"jq\"\n",
            )
            .unwrap();
        }
        let tools = mise_installed_in(&installs);
        let seen: Vec<(&str, &[String])> = tools
            .iter()
            .map(|tool| (tool.label(), tool.versions.as_slice()))
            .collect();
        assert_eq!(
            seen,
            [
                (aside.as_str(), &[][..]),
                ("jq", &[][..]),
                ("node", &["22.1.0".to_string()][..]),
            ]
        );
        assert!(!tools[0].is("jq") && tools[1].is("jq"));
    }

    /// A caller that deletes on what a cage-written file says has to tell "nothing there" from
    /// "something there, not read". Each entry the cage could leave is refused as the latter, and
    /// none of them holds the caller: a FIFO in particular returns at once.
    #[test]
    fn a_cage_file_is_absent_read_or_refused_and_never_waited_on() {
        let dir = crate::testutil::TmpDir::new();
        let cap = 64;
        let at = |name: &str| dir.path().join(name);

        assert!(read_cage_file(&at("absent"), cap).unwrap().is_none());

        std::fs::write(at("regular"), b"[tools]\n").unwrap();
        assert_eq!(
            read_cage_file(&at("regular"), cap).unwrap().unwrap(),
            b"[tools]\n"
        );
        std::fs::write(at("at-cap"), vec![b'#'; 64]).unwrap();
        assert_eq!(
            read_cage_file(&at("at-cap"), cap).unwrap().unwrap().len(),
            64
        );

        std::fs::write(at("over-cap"), vec![b'#'; 65]).unwrap();
        std::os::unix::fs::symlink(at("regular"), at("link")).unwrap();
        std::fs::create_dir(at("dir")).unwrap();
        crate::testutil::make_fifo(&at("fifo"));
        for (name, why) in [
            ("over-cap", "is larger than 64 bytes"),
            ("link", "is a symlink"),
            ("dir", "is not a regular file"),
            ("fifo", "is not a regular file"),
        ] {
            let path = at(name);
            let err = crate::testutil::returns_within(
                std::time::Duration::from_secs(10),
                &format!("reading {name}"),
                move || read_cage_file(&path, cap),
            )
            .err()
            .unwrap_or_else(|| panic!("{name} must be refused"));
            assert_eq!(err.kind(), std::io::ErrorKind::InvalidData, "{name}: {err}");
            assert!(err.to_string().contains(why), "{name}: {err}");
        }
    }

    /// The cage's metadata file is opened defensively, not just filtered afterwards.
    ///
    /// `<home>/.local/share/mise/installs/<tool>/.mise.backend.toml` is a path the payload owns
    /// end to end, and `mise_installed_in` is reached by `sbx app show`, `sbx projects show`,
    /// `sbx gc --prune` and `taskpool::bins_for` on the launch path — three of which nobody is
    /// sitting in front of to interrupt. Sanitising the parsed value defends the *content*; this
    /// pins the *open*, which is the half that decides whether the host command returns at all.
    #[test]
    fn a_cage_chosen_backend_file_is_read_only_when_it_is_a_bounded_regular_file() {
        use std::os::unix::ffi::OsStrExt as _;
        let dir = crate::testutil::TmpDir::new();
        let tmp = dir.path();
        let installs = tmp.join(".local/share/mise/installs");

        // A symlink is a read primitive: it aims the reader at any file the invoking user can
        // read, and `sbx app show` then displays what that file said as the tool's backend.
        let bait = tmp.join("elsewhere.toml");
        std::fs::write(&bait, "short = \"npm:read-from-elsewhere\"\n").unwrap();
        std::fs::create_dir_all(installs.join("node")).unwrap();
        std::os::unix::fs::symlink(&bait, installs.join("node/.mise.backend.toml")).unwrap();

        // A FIFO is the variant that never returns: `open(2)` on one with no writer blocks, and an
        // unattended `sbx gc --prune` then hangs with no diagnostic. Reaching the assertion below
        // at all is what this half of the test proves.
        std::fs::create_dir_all(installs.join("python")).unwrap();
        let fifo = installs.join("python/.mise.backend.toml");
        let path = std::ffi::CString::new(fifo.as_os_str().as_bytes()).unwrap();
        // SAFETY: `mkfifo` only creates a FIFO at the given path and touches nothing else.
        assert_eq!(unsafe { libc::mkfifo(path.as_ptr(), 0o600) }, 0);

        // A regular file whose real value sits past the ceiling: the payload cannot make the host
        // read (and hold) a file of its own choosing in size.
        std::fs::create_dir_all(installs.join("ruby")).unwrap();
        let padded = format!(
            "pad = \"{}\"\nshort = \"npm:past-the-ceiling\"\n",
            "A".repeat(2 * CAGE_METADATA_CAP as usize)
        );
        std::fs::write(installs.join("ruby/.mise.backend.toml"), padded).unwrap();

        // The honest case, so the guard is not simply refusing everything.
        std::fs::create_dir_all(installs.join("bare-tool")).unwrap();
        std::fs::write(
            installs.join("bare-tool/.mise.backend.toml"),
            "short = \"npm:bare-tool\"\n",
        )
        .unwrap();

        let tools = mise_installed(tmp);
        let token = |name: &str| {
            tools
                .iter()
                .find(|t| t.name == name)
                .unwrap_or_else(|| panic!("{name} is listed"))
                .token
                .clone()
        };
        assert_eq!(token("node"), None, "a symlinked metadata file is not read");
        assert_eq!(
            token("python"),
            None,
            "a FIFO is neither read nor waited on"
        );
        assert_eq!(
            token("ruby"),
            None,
            "the read stops at the ceiling, so a value buried past it never arrives"
        );
        assert_eq!(
            token("bare-tool").as_deref(),
            Some("npm:bare-tool"),
            "an ordinary metadata file still reads back"
        );
    }

    /// The token behind one tool directory whose `.mise.backend.toml` says `body`.
    fn token_recorded_as(body: &str) -> Option<String> {
        let dir = crate::testutil::TmpDir::new();
        let installs = dir.path().join(".local/share/mise/installs");
        std::fs::create_dir_all(installs.join("aqua-burnt-sushi-ripgrep")).unwrap();
        std::fs::write(
            installs.join("aqua-burnt-sushi-ripgrep/.mise.backend.toml"),
            body,
        )
        .unwrap();
        mise_installed(dir.path()).pop()?.token
    }

    /// A token written as a TOML literal string is read: a missed token leaves the tool shown under
    /// the directory name mise gave it, which does not spell the token.
    #[test]
    fn a_backend_token_in_a_literal_string_is_read() {
        assert_eq!(
            token_recorded_as("short = 'aqua:BurntSushi/ripgrep'\n").as_deref(),
            Some("aqua:BurntSushi/ripgrep")
        );
    }

    /// A token followed by a comment on its line is read without it.
    #[test]
    fn a_backend_token_followed_by_a_comment_is_read() {
        assert_eq!(
            token_recorded_as("short = \"aqua:BurntSushi/ripgrep\" # recorded by mise\n")
                .as_deref(),
            Some("aqua:BurntSushi/ripgrep")
        );
    }

    /// The `full` key stands in for a `short` one that is absent or empty.
    #[test]
    fn a_backend_token_falls_back_to_full() {
        assert_eq!(
            token_recorded_as("full = 'aqua:BurntSushi/ripgrep'\n").as_deref(),
            Some("aqua:BurntSushi/ripgrep"),
            "no `short` key"
        );
        assert_eq!(
            token_recorded_as("short = ''\nfull = 'aqua:BurntSushi/ripgrep'\n").as_deref(),
            Some("aqua:BurntSushi/ripgrep"),
            "an empty `short` key"
        );
    }

    /// Each token and the directory mise installed it under, as found on disk, reduce to one key,
    /// the tokens with capitals included.
    #[test]
    fn a_token_and_the_directory_mise_named_from_it_share_a_key() {
        for (token, dir) in [
            ("github:vinhnx/VTCode", "github-vinhnx-vt-code"),
            (
                "github:CortexLM/cortex-code",
                "github-cortex-lm-cortex-code",
            ),
            ("github:Kilo-Org/kilocode", "github-kilo-org-kilocode"),
            ("aqua:BurntSushi/ripgrep", "aqua-burnt-sushi-ripgrep"),
            ("npm:@example/other-tool", "npm-example-other-tool"),
            ("bare-tool", "bare-tool"),
            ("core:demo-runtime", "demo-runtime"),
        ] {
            assert_eq!(mise_key(token), mise_key(dir), "{token} / {dir}");
        }
        assert_ne!(mise_key("npm:other-tool"), mise_key("npm:other-tools"));
    }

    /// A declaration that carries a version or `[options]` is paired with the install of its tool,
    /// by the token mise recorded or by the directory name, neither of which carries them. The
    /// directory name is compared whole: one that carries a version of its own names another tool.
    #[test]
    fn a_declaration_with_a_version_or_options_pairs_with_the_install_of_its_tool() {
        let tool = |name: &str, token: Option<&str>| InstalledTool {
            name: name.to_string(),
            dir_name: name.into(),
            token: token.map(str::to_string),
            versions: vec!["1.7.1".to_string()],
        };
        let recorded = tool("renamed", Some("github:Example/OptTool"));
        let unrecorded = tool("github-example-opt-tool", None);
        for declared in [
            "github:Example/OptTool",
            "github:Example/OptTool@1.7",
            "github:Example/OptTool[version_prefix=v]",
            "github:Example/OptTool[version_prefix=v]@1.7",
        ] {
            assert!(recorded.is(declared), "{declared}");
            assert!(unrecorded.is(declared), "{declared}");
        }
        assert!(!recorded.is("github:Example/OtherTool[version_prefix=v]"));
        assert!(!tool("demo-runtime@x", None).is("demo-runtime"));
    }

    #[test]
    fn mise_installed_is_empty_without_a_mise_dir() {
        let dir = crate::testutil::TmpDir::new();
        assert!(mise_installed(dir.path()).is_empty());
    }

    #[test]
    fn a_projects_pools_are_every_other_apps_that_holds_a_tool() {
        // `project_mise_pools` answers the question `app_per_project_mise_pools` cannot: within one
        // project, which OTHER apps have a pool worth reading. Three things it must get right, and
        // each is a way the fallback list would otherwise be wrong: the asking app is excluded (its
        // own pool is the writable primary, not a fallback), an app whose pool holds no `installs/`
        // contributes nothing (naming it would put an empty directory on the list), and the order is
        // by app name so a cage is given the same list on every launch.
        let scratch = crate::testutil::TmpDir::new();
        let data = scratch.path();
        let apps = data.join("projects/p1/apps");
        for name in ["zed", "asker", "beta"] {
            std::fs::create_dir_all(apps.join(name).join("mise/installs/nix-jq/1.8.1")).unwrap();
        }
        // ran in the project but equipped nothing: a pool dir with no installs
        std::fs::create_dir_all(apps.join("bare").join("mise")).unwrap();
        // another project's pool must not leak into this one's list
        std::fs::create_dir_all(data.join("projects/p2/apps/other/mise/installs/nix-jq/1.8.1"))
            .unwrap();

        let pools = project_mise_pools(data, "p1", "asker");
        let names: Vec<&str> = pools.iter().map(|(n, _)| n.as_str()).collect();
        assert_eq!(names, ["beta", "zed"]);
        assert_eq!(pools[0].1, apps.join("beta/mise"));

        // and an app alone in its project has nobody to read
        assert!(project_mise_pools(data, "p2", "other").is_empty());
    }

    #[test]
    fn a_neighbour_pool_that_is_not_a_real_directory_is_not_shared() {
        // Everything below a neighbour's `mise` directory is written by that neighbour's cage, and
        // the list this returns becomes bind sources the host resolves for another cage. So a pool
        // is shared only where each component down to `installs` is a real directory: one that is a
        // symlink is left out, wherever it points, and a real one beside it is still shared.
        let scratch = crate::testutil::TmpDir::new();
        let data = scratch.path();
        let apps = data.join("projects/p1/apps");
        std::fs::create_dir_all(apps.join("real/mise/installs/nix-jq/1.8.1")).unwrap();
        let elsewhere = scratch.path().join("elsewhere");
        std::fs::create_dir_all(elsewhere.join("nix-jq/1.8.1")).unwrap();
        std::fs::create_dir_all(apps.join("linked/mise")).unwrap();
        std::os::unix::fs::symlink(&elsewhere, apps.join("linked/mise/installs")).unwrap();
        std::fs::create_dir_all(apps.join("relinked")).unwrap();
        std::os::unix::fs::symlink(apps.join("real/mise"), apps.join("relinked/mise")).unwrap();

        let pools = project_mise_pools(data, "p1", "asker");
        let names: Vec<&str> = pools.iter().map(|(n, _)| n.as_str()).collect();
        assert_eq!(names, ["real"], "only a real pool is shared: {pools:?}");

        // while the sweep, which reads each neighbour's activations and never its pool, still
        // counts every one of them: a pool refused here is not a neighbour that stopped resolving
        assert_eq!(
            project_apps(data, "p1", "asker").unwrap(),
            ["linked", "real", "relinked"]
        );
    }

    /// A directory no launch could have named is not an app of the project: its name carries the
    /// `:` that separates the pools a cage is given, and would cut that list in two.
    #[test]
    fn a_directory_no_launch_named_is_not_an_app() {
        let scratch = crate::testutil::TmpDir::new();
        let data = scratch.path();
        let apps = data.join("projects/p1/apps");
        for name in ["real", "cut:in-two"] {
            std::fs::create_dir_all(apps.join(name).join("mise/installs/nix-jq/1.8.1")).unwrap();
        }
        assert_eq!(project_apps(data, "p1", "asker").unwrap(), ["real"]);
        let pools = project_mise_pools(data, "p1", "asker");
        assert_eq!(
            pools.iter().map(|(n, _)| n.as_str()).collect::<Vec<_>>(),
            ["real"]
        );
    }

    #[test]
    fn app_per_project_mise_pools_reads_a_global_apps_pools_directly() {
        // A global app's per-project pool is `projects/<id>/apps/<name>/mise` — the pool dir *is*
        // mise's data dir, so its tools live directly under `<pool>/installs/` (not `.local/share/mise`,
        // the home layout `mise_installed` assumes). Pin that the enumeration finds only projects with a
        // pool and that `mise_installed_in` reads the pool's `installs/` at the right depth.
        let scratch = crate::testutil::TmpDir::new();
        let data = scratch.path();
        // two projects each with a per-project pool holding one self-equipped tool
        for id in ["p1", "p2"] {
            let installs = data.join(format!("projects/{id}/apps/ag/mise/installs"));
            std::fs::create_dir_all(installs.join("nix-jq/1.8.1")).unwrap();
            std::fs::write(
                installs.join("nix-jq/.mise.backend.toml"),
                "short = \"nix:jq\"\n",
            )
            .unwrap();
        }
        // a project where this app has only a home (a per-project app, or no self-equip) — no pool
        std::fs::create_dir_all(data.join("projects/p3/apps/ag/home")).unwrap();

        let pools = app_per_project_mise_pools(data, "ag").expect("read the fixture's trees");
        assert_eq!(
            pools
                .iter()
                .map(|p| p.project_id.as_str())
                .collect::<Vec<_>>(),
            ["p1", "p2"],
            "only projects with a mise pool, sorted by id (p3 has a home, no pool)"
        );
        // the pool's tools read directly from `<pool>/installs`, not `.local/share/mise`
        let tools = mise_installed_in(&pools[0].dir.join("installs"));
        assert_eq!(tools.len(), 1);
        assert_eq!(tools[0].label(), "nix:jq");
        assert_eq!(concrete_versions(&tools[0]), vec!["1.8.1"]);
    }

    #[test]
    fn prebuilt_pin_trees_finds_the_locator_across_trees() {
        let scratch = crate::testutil::TmpDir::new();
        let data = scratch.path();
        let mk = |id: &str, body: &str| {
            let dir = data.join("projects").join(id);
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(dir.join("deb-packages.lock"), body).unwrap();
        };
        // Two trees pin the URL, one pins something else.
        mk(
            "aaaaaaaaaaaaaaaa",
            "https://example.com/app.deb\tsha256-DEADBEEFcafef00d\n",
        );
        mk(
            "bbbbbbbbbbbbbbbb",
            "https://example.com/app.deb\tsha256-DEADBEEFcafef00d\n",
        );
        mk(
            "cccccccccccccccc",
            "https://other.example/x.deb\tsha256-00\n",
        );

        let hits = prebuilt_pin_trees(data, "deb-packages.lock", "https://example.com/app.deb")
            .expect("read the fixture's trees");
        assert_eq!(hits.len(), 2, "two trees pin it: {hits:?}");
        assert_eq!(hits[0], ("aaaaaaaaaaaaaaaa".into(), "DEADBEEF".into()));
        assert_eq!(hits[1].0, "bbbbbbbbbbbbbbbb");
        // The single-tree lookup the fan-out is built on.
        let one = data.join("projects/aaaaaaaaaaaaaaaa");
        assert_eq!(
            prebuilt_pin_in(&one, "deb-packages.lock", "https://example.com/app.deb"),
            Some("DEADBEEF".to_string())
        );
        assert_eq!(
            prebuilt_pin_in(&one, "deb-packages.lock", "https://nope"),
            None
        );
    }

    #[test]
    fn prebuilt_pin_key_is_the_key_the_lock_holds_for_every_form() {
        use crate::config::Backend;
        // A direct prebuilt looks its pin up by its declared locator (URL / github: / apt:).
        assert_eq!(
            prebuilt_pin_key(&Backend::Deb("https://e/a.deb".into()), "app"),
            "https://e/a.deb"
        );
        assert_eq!(
            prebuilt_pin_key(&Backend::AppImage("github:o/r".into()), "app"),
            "github:o/r"
        );
        // A `*:resolve` package's pin is keyed by its name and command (not the `resolve` sentinel
        // locator), so a built one is found in its lock instead of reported as un-built. What the
        // lock holds is what the backend's own `Kind` answers.
        let command = vec!["print-url".to_string()];
        let kinds: [(&dyn super::super::prebuilt::Kind, Backend); 4] = [
            (
                &super::super::deb::Deb,
                Backend::DebResolve {
                    command: command.clone(),
                },
            ),
            (
                &super::super::appimage::AppImage,
                Backend::AppImageResolve {
                    command: command.clone(),
                },
            ),
            (
                &super::super::tarball::Tarball,
                Backend::TarballResolve {
                    command: command.clone(),
                },
            ),
            (
                &super::super::binary::Binary,
                Backend::BinaryResolve { command },
            ),
        ];
        for (kind, backend) in kinds {
            let key = prebuilt_pin_key(&backend, "cursor");
            let package = crate::config::Package {
                name: "cursor".to_string(),
                backend,
                state: crate::trust::TrustState::Trusted,
                libs: Vec::new(),
                main: String::new(),
            };
            assert_eq!(Some(key), kind.lock_key(&package), "{}", kind.name());
        }
    }

    /// Every backend that writes a per-tree lock can be named by the read side.
    ///
    /// The write side derives the filename from [`super::super::prebuilt::Kind`]; this view has to
    /// answer with the same name for each one, or a package that is pinned reads as un-built. The
    /// list carries `binary:` because it has a `Kind` of its own, and it was the one the catch-all
    /// arm answered `None` for.
    #[test]
    fn every_per_tree_prebuilt_backend_is_named_by_the_read_side() {
        use crate::config::Backend;
        for (backend, expected) in [
            (Backend::Deb("https://e/a.deb".into()), "deb-packages.lock"),
            (
                Backend::AppImage("github:o/r".into()),
                "appimage-packages.lock",
            ),
            (
                Backend::Tarball("https://e/a.tar.gz".into()),
                "tarball-packages.lock",
            ),
            (
                Backend::Binary("https://e/tool".into()),
                "binary-packages.lock",
            ),
            (
                Backend::BinaryResolve { command: vec![] },
                "binary-packages.lock",
            ),
        ] {
            assert_eq!(
                prebuilt_lockfile(&backend).as_deref(),
                Some(expected),
                "{backend:?} writes {expected} but the read side does not name it"
            );
        }
    }

    /// A backend that is not a per-tree prebuilt still answers `None` — the realized signal for
    /// these lives in the per-project store or the cage home, not in a lock.
    #[test]
    fn a_backend_with_no_per_tree_lock_is_still_none() {
        use crate::config::Backend;
        for backend in [
            Backend::Nix("hello".into()),
            Backend::Mise("node".into()),
            Backend::Flake("github:o/r#a".into()),
            Backend::FlakeInline {
                content: String::new(),
                attr: String::new(),
            },
        ] {
            assert_eq!(prebuilt_lockfile(&backend), None, "{backend:?}");
        }
    }

    #[test]
    fn gcroot_names_lists_the_out_links_not_the_nix_tools_directory() {
        let scratch = crate::testutil::TmpDir::new();
        let data = scratch.path();
        let dir = data.join("gcroots/projects/abc123");
        std::fs::create_dir_all(&dir).unwrap();
        // The real directory layout: an out-link symlink per realized package, a plain `.expr`
        // derivation-source stamp beside a prebuilt one, and the `nix-tools/` sub-directory the
        // `nix:` mise tools are rooted under.
        for f in ["chromium", "deb-demo-app", "node"] {
            std::os::unix::fs::symlink(format!("/nix/store/hash-{f}"), dir.join(f)).unwrap();
        }
        std::fs::write(dir.join("deb-demo-app.expr"), b"x").unwrap();
        let nix_tools = dir.join("nix-tools");
        std::fs::create_dir_all(&nix_tools).unwrap();
        std::os::unix::fs::symlink("/nix/store/hash-jq", nix_tools.join("jq")).unwrap();

        let names = gcroot_names(data, "abc123").unwrap();
        assert_eq!(
            names.project,
            vec!["chromium", "deb-demo-app", "node"],
            "the out-links, and only those: no `.expr` stamp and no `nix-tools` directory"
        );
        assert_eq!(names.all, names.project, "no app has rooted anything");
        // The `nix:` tool rooted inside `nix-tools/` is not a project package root either — it must
        // not be pulled up a level and reported as one.
        assert!(!names.all.iter().any(|n| n == "jq"));
        assert_eq!(gcroot_names(data, "absent").unwrap(), TreeRoots::default());
    }

    /// What `sbx gc --optimise` leaves in a project's store is not counted as built there:
    /// `.links`, which the shared store may lack, holds one more name for each file of the seed. A
    /// file it made one across two paths built there is counted once.
    #[test]
    fn what_a_store_deduplicates_is_not_built_there() {
        let scratch = crate::testutil::TmpDir::new();
        let store = scratch.join("store/nix/store");
        let path = |name: &str, bytes: usize| {
            std::fs::create_dir_all(store.join(name)).unwrap();
            std::fs::write(store.join(name).join("file"), vec![7; bytes]).unwrap();
        };
        path("aaa-seeded", 1 << 20);
        path("bbb-local", 1 << 16);
        let shared = [std::ffi::OsString::from("aaa-seeded")].into();
        let built = || store_built_here_against(scratch.path(), &shared);
        let one = built();
        assert_eq!(one, crate::sandbox::gc::tree_size(&store.join("bbb-local")));
        assert_ne!(one, 0);

        std::fs::create_dir(store.join(".links")).unwrap();
        for name in ["aaa-seeded", "bbb-local"] {
            let file = store.join(name).join("file");
            std::fs::hard_link(file, store.join(".links").join(name)).unwrap();
        }
        assert_eq!(built(), one);

        // Its directory is counted, and the file is not again.
        std::fs::create_dir(store.join("ccc-local")).unwrap();
        let alone = crate::sandbox::gc::tree_size(&store.join("ccc-local"));
        let again = store.join("ccc-local/file");
        std::fs::hard_link(store.join("bbb-local/file"), again).unwrap();
        // Nor is one that is a store path itself.
        std::fs::hard_link(store.join("bbb-local/file"), store.join("ddd-local")).unwrap();
        assert_eq!(built(), one + alone);
    }

    /// What a build installs beside its default output, or in its place, is that build's root and
    /// no other's: told by its stamp, for a listing as for a package asked about, and not taken
    /// from a package whose name begins the same way.
    #[test]
    fn the_outputs_of_one_build_are_one_root() {
        let scratch = crate::testutil::TmpDir::new();
        let data = scratch.path();
        let app = data.join("gcroots/projects/t1/apps/demo");
        std::fs::create_dir_all(&app).unwrap();
        for link in [
            "ul-bin",
            "ul-man",
            "gcc",
            "gcc-man",
            "gcc-wrapper-lib",
            "old-tool",
        ] {
            std::os::unix::fs::symlink(format!("/nix/store/hash-{link}"), app.join(link)).unwrap();
        }
        // A stamp is a file: a link of that name is another package's out-link.
        std::os::unix::fs::symlink("/nix/store/hash-old", app.join("old.expr")).unwrap();
        for stamp in ["ul", "gcc", "gcc-wrapper"] {
            std::fs::write(app.join(format!("{stamp}.expr")), b"x").unwrap();
        }
        let roots = ["gcc", "gcc-wrapper", "old-tool", "ul"];
        assert_eq!(gcroot_names(data, "t1").unwrap().all, roots);
        for name in roots {
            assert_eq!(
                nix_built_trees(data, "demo", name).unwrap(),
                ["t1"],
                "{name}"
            );
        }
        for name in ["old", "ul-bin", "gcc-wrapper-lib", "u"] {
            assert!(
                nix_built_trees(data, "demo", name).unwrap().is_empty(),
                "{name}"
            );
        }

        // A build with a name of its own is not another's output, however the names begin, once its
        // stamp says so. Without one it is taken for an output.
        let gcc_man = || nix_built_trees(data, "demo", "gcc-man").unwrap();
        assert!(gcc_man().is_empty());
        std::fs::write(app.join("gcc-man.expr"), b"x").unwrap();
        assert_eq!(gcc_man(), ["t1"]);
    }

    /// Each app's roots are read from its own directory: listed with the project's, and never
    /// taken for what the project's own launch built.
    #[test]
    fn gcroot_names_reads_each_apps_roots_apart_from_the_projects() {
        let scratch = crate::testutil::TmpDir::new();
        let data = scratch.path();
        let dir = data.join("gcroots/projects/abc123");
        let link = |dir: &Path, name: &str| {
            std::fs::create_dir_all(dir).unwrap();
            std::os::unix::fs::symlink(format!("/nix/store/hash-{name}"), dir.join(name)).unwrap();
        };
        link(&dir, "node");
        link(&dir.join("apps/alpha"), "core");
        link(&dir.join("apps/alpha"), "node");
        link(&dir.join("apps/beta"), "core");
        link(&dir.join("apps/beta"), "deb-viewer");
        std::fs::write(dir.join("apps/beta/deb-viewer.expr"), b"x").unwrap();

        let names = gcroot_names(data, "abc123").unwrap();
        assert_eq!(
            names.project,
            vec!["node"],
            "the apps' roots are not the project's"
        );
        assert_eq!(names.all, vec!["core", "deb-viewer", "node"]);

        // The apps' directory that cannot be listed is an error naming it, not a tree whose apps
        // built nothing.
        use std::os::unix::fs::PermissionsExt as _;
        let apps = dir.join("apps");
        let set = |m| std::fs::set_permissions(&apps, std::fs::Permissions::from_mode(m));
        set(0o000).unwrap();
        if std::fs::read_dir(&apps).is_ok() {
            set(0o700).unwrap();
            skip_incapable!("running as root, which reads a directory its mode refuses");
            return;
        }
        let unread = gcroot_names(data, "abc123");
        set(0o700).unwrap();
        let named = format!("cannot read {}: ", apps.display());
        assert!(
            unread
                .as_ref()
                .is_err_and(|e| e.to_string().contains(&named)),
            "{unread:?}"
        );
    }

    #[test]
    fn nix_tools_locked_reads_pkg_and_resolved_version() {
        let scratch = crate::testutil::TmpDir::new();
        let tree = scratch.path();
        std::fs::write(
            tree.join("tools.lock"),
            "jq\tlatest\tx86_64-linux\taaaa\tjq\t1.7.1\nrg\t14\tx86_64-linux\tbbbb\tripgrep\t14.1.0\n",
        )
        .unwrap();
        let locked = nix_tools_locked(tree).unwrap();
        assert_eq!(locked.get("jq"), Some(&"1.7.1".to_string()));
        assert_eq!(locked.get("rg"), Some(&"14.1.0".to_string()));
    }

    #[test]
    fn flake_built_finds_a_warm_out_link_floating_or_pinned() {
        let scratch = crate::testutil::TmpDir::new();
        let home = scratch.path();
        // The read path is the same constant the launch writes to — pinning it here means a rename of
        // the out-link directory cannot silently make `flake_built` miss a warm build (the `ops`→`sbx`
        // drift this constant closed).
        let flake = home.join(crate::sandbox::binds::FLAKE_ROOTS_REL);
        std::fs::create_dir_all(&flake).unwrap();
        // A floating out-link keyed by name, pointing at a store path.
        std::os::unix::fs::symlink(
            "/nix/store/9d2v9068xl6f926gl4hbkyfixh8ar0yw-demo-agent-0.18.2",
            flake.join("demo-app"),
        )
        .unwrap();
        assert_eq!(
            flake_built(home, "demo-app"),
            Some("demo-agent-0.18.2".to_string()),
            "the store-path label, hash stripped"
        );
        // A per-build out-link is keyed `<name>-<hash>`; still matched by the name.
        assert!(flake_built(home, "other").is_none());
        std::os::unix::fs::symlink(
            "/nix/store/abcd1234abcd1234abcd1234abcd1234abcd1234-other-1.0",
            flake.join("other-0123456789abcdef"),
        )
        .unwrap();
        assert!(flake_built(home, "other").is_some());
    }

    /// The out-link label is a value the cage chose, so it is filtered like every other one.
    ///
    /// `<home>/.local/state/sbx/flake/` is inside the cage's writable home and the link is written
    /// by the in-cage `nix build`, so the payload picks its target. A symlink target may hold any
    /// byte but `/` and NUL, and the label is the part of the target's basename after the first
    /// dash — so an unfiltered one carries escape sequences straight into `sbx app show`, the exact
    /// command an operator runs to check declared-versus-built state, where an erase sequence
    /// rewrites the rows above it. This is the same filter `mise_installed_in` applies two hundred
    /// lines up, on the same threat.
    #[test]
    fn flake_built_filters_the_out_link_label_the_cage_chose() {
        let scratch = crate::testutil::TmpDir::new();
        let home = scratch.path();
        let flake = home.join(crate::sandbox::binds::FLAKE_ROOTS_REL);
        std::fs::create_dir_all(&flake).unwrap();
        std::os::unix::fs::symlink(
            "/nix/store/aaaa-x-1.0\u{1b}[2K\rdemo-app  built 2.0  (trusted)",
            flake.join("demo-app"),
        )
        .unwrap();
        let label = flake_built(home, "demo-app").expect("the out-link is found");
        assert!(
            !label.contains('\u{1b}') && !label.contains('\r'),
            "a control character reached `sbx app show`: {label:?}"
        );
        // Filtered, not dropped: the honest part of the label still reads back.
        assert!(label.starts_with("x-1.0 "), "unexpected label: {label:?}");
    }

    /// The out-link directory of a home, with `links` as `(out-link name, store path)`.
    fn flake_home(links: &[(&str, &str)]) -> crate::testutil::TmpDir {
        let scratch = crate::testutil::TmpDir::new();
        let flake = scratch.path().join(crate::sandbox::binds::FLAKE_ROOTS_REL);
        std::fs::create_dir_all(&flake).unwrap();
        for (link, target) in links {
            std::os::unix::fs::symlink(target, flake.join(link)).unwrap();
        }
        scratch
    }

    /// Another flake whose name begins with `<name>-` is not this one: its stable out-link does not
    /// say `<name>` is built.
    #[test]
    fn a_sibling_flakes_stable_out_link_is_not_taken_for_this_one() {
        let home = flake_home(&[(
            "demo-tool",
            "/nix/store/9d2v9068xl6f926gl4hbkyfixh8ar0yw-demo-tool-1.0",
        )]);
        assert_eq!(flake_built(home.path(), "demo"), None);
    }

    /// Nor does its build out-link, whose hash follows its own name rather than `<name>-`.
    #[test]
    fn a_sibling_flakes_build_out_link_is_not_taken_for_this_one() {
        let home = flake_home(&[(
            "demo-tool-0123456789abcdef",
            "/nix/store/9d2v9068xl6f926gl4hbkyfixh8ar0yw-demo-tool-1.0",
        )]);
        assert_eq!(flake_built(home.path(), "demo"), None);
    }

    /// Beside a build out-link, the stable one is what is reported: it is the build `PATH` uses.
    #[test]
    fn the_stable_out_link_is_reported_before_a_build_one() {
        let home = flake_home(&[
            (
                "demo-0123456789abcdef",
                "/nix/store/9d2v9068xl6f926gl4hbkyfixh8ar0yw-demo-1.0",
            ),
            (
                "demo",
                "/nix/store/9d2v9068xl6f926gl4hbkyfixh8ar0yw-demo-2.0",
            ),
        ]);
        assert_eq!(
            flake_built(home.path(), "demo").as_deref(),
            Some("demo-2.0")
        );
    }

    #[test]
    fn flake_built_falls_back_to_the_pre_rename_out_link_dir() {
        let scratch = crate::testutil::TmpDir::new();
        let home = scratch.path();
        // A home built before the ops→sbx rename carries the out-link only at the legacy path; it must
        // still be reported so the fix does not regress an existing home to `not installed`.
        let legacy = home.join(FLAKE_ROOTS_REL_LEGACY);
        std::fs::create_dir_all(&legacy).unwrap();
        std::os::unix::fs::symlink(
            "/nix/store/9d2v9068xl6f926gl4hbkyfixh8ar0yw-demo-desktop-0.17.0",
            legacy.join("demo-desktop"),
        )
        .unwrap();
        assert_eq!(
            flake_built(home, "demo-desktop"),
            Some("demo-desktop-0.17.0".to_string()),
            "a pre-rename home's out-link must still be found via the legacy fallback"
        );
    }

    #[test]
    fn nix_built_trees_finds_the_package_gcroot_across_trees() {
        let scratch = crate::testutil::TmpDir::new();
        let data = scratch.path();
        let app_dir = |id: &str, app: &str| {
            data.join("gcroots/projects")
                .join(id)
                .join("apps")
                .join(app)
        };
        // Two trees where `demo` gcrooted `chromium`; a third where it gcrooted only something
        // else.
        for id in ["t1", "t3"] {
            let g = app_dir(id, "demo");
            std::fs::create_dir_all(&g).unwrap();
            std::os::unix::fs::symlink("/nix/store/hash-chromium", g.join("chromium")).unwrap();
            // A derivation-source sibling is a plain file, not an out-link, and must not count as a
            // build.
            std::fs::write(g.join("chromium.expr"), "").unwrap();
        }
        let t2 = app_dir("t2", "demo");
        std::fs::create_dir_all(&t2).unwrap();
        std::os::unix::fs::symlink("/nix/store/hash-jq", t2.join("jq")).unwrap();

        std::fs::create_dir_all(app_dir("t1", "demo").join("nix-tools")).unwrap();
        assert_eq!(
            nix_built_trees(data, "demo", "chromium").unwrap(),
            vec!["t1".to_string(), "t3".to_string()],
            "the trees that gcrooted the package, sorted"
        );
        assert_eq!(
            nix_built_trees(data, "demo", "jq").unwrap(),
            vec!["t2".to_string()]
        );
        // What `gcroot_names` does not count as a root is not one here either: a directory, and a
        // `.expr` stamp.
        assert!(
            nix_built_trees(data, "demo", "nix-tools")
                .unwrap()
                .is_empty()
        );
        assert!(
            nix_built_trees(data, "demo", "chromium.expr")
                .unwrap()
                .is_empty()
        );
        // Nor is a name no root can carry.
        assert!(
            nix_built_trees(data, "demo", "chromium.expr/bin")
                .unwrap()
                .is_empty()
        );
        // A package no tree built, and an absent gcroots dir, are both empty.
        assert!(nix_built_trees(data, "demo", "ripgrep").unwrap().is_empty());
        assert!(
            nix_built_trees(&data.join("nope"), "demo", "chromium")
                .unwrap()
                .is_empty()
        );
    }

    /// A package is built for the app that rooted it, not for another app, nor for the project's
    /// own launch, that rooted another program under the same name; and an old package's out-link
    /// where the apps' directory goes roots nothing for any app.
    #[test]
    fn nix_built_trees_asks_the_apps_own_directory() {
        let scratch = crate::testutil::TmpDir::new();
        let data = scratch.path();
        let tree = data.join("gcroots/projects/t1");
        std::fs::create_dir_all(tree.join("apps/alpha")).unwrap();
        std::os::unix::fs::symlink("/nix/store/hash-hello", tree.join("apps/alpha/core")).unwrap();
        std::os::unix::fs::symlink("/nix/store/hash-cowsay", tree.join("core")).unwrap();
        assert_eq!(nix_built_trees(data, "alpha", "core").unwrap(), ["t1"]);
        assert!(nix_built_trees(data, "beta", "core").unwrap().is_empty());
        // Nor does a name that is not one path component lead to a directory that is no app's.
        std::os::unix::fs::symlink("/nix/store/hash-hello", tree.join("apps/core")).unwrap();
        for app in ["", ".", "..", "alpha/.."] {
            let built = nix_built_trees(data, app, "core").unwrap();
            assert!(built.is_empty(), "{app:?}: {built:?}");
        }

        let old = data.join("gcroots/projects/t2");
        std::fs::create_dir_all(&old).unwrap();
        let output = scratch.join("single-file-output");
        std::fs::write(&output, b"").unwrap();
        std::os::unix::fs::symlink(&output, old.join("apps")).unwrap();
        assert_eq!(nix_built_trees(data, "alpha", "core").unwrap(), ["t1"]);
    }

    #[test]
    fn nixpkgs_pin_prefers_the_per_project_lock_then_falls_back_to_global() {
        let scratch = crate::testutil::TmpDir::new();
        let data = scratch.path();
        let tree = data.join("projects/t1");
        std::fs::create_dir_all(&tree).unwrap();
        std::fs::write(
            data.join("nixpkgs.lock"),
            "nixos-unstable\n1234567890abcdef\n",
        )
        .unwrap();

        // No per-project lock → the global one, per_project = false.
        let (source, rev, per) = nixpkgs_pin(&tree, data).unwrap().unwrap();
        assert_eq!(
            (source.as_str(), rev.as_str(), per),
            ("nixos-unstable", "12345678", false)
        );

        // A per-project pin wins and is flagged.
        std::fs::write(tree.join("nixpkgs.lock"), "nixos-23.11\nfedcba0987654321\n").unwrap();
        let (source, rev, per) = nixpkgs_pin(&tree, data).unwrap().unwrap();
        assert_eq!(
            (source.as_str(), rev.as_str(), per),
            ("nixos-23.11", "fedcba09", true)
        );
    }

    /// A lock or a pool that is there and cannot be read is named, and never one that is absent: a
    /// tool it holds would read as not built, the project's pin as the global one, and a pool a
    /// sweep was asked to take as nothing to take. What cannot be read is a directory in a lock's
    /// place, and a link that leads to itself in a pool's, which no user reads.
    #[test]
    fn a_lock_or_a_pool_that_cannot_be_read_is_not_an_absent_one() {
        let scratch = crate::testutil::TmpDir::new();
        let data = scratch.path();
        let tree = data.join("projects/t1");
        std::fs::create_dir_all(tree.join("apps/ag")).unwrap();
        std::fs::write(data.join("nixpkgs.lock"), "nixos-unstable\n12345678\n").unwrap();
        assert!(nix_tools_locked(&tree).unwrap().is_empty());
        assert!(matches!(nixpkgs_pin(&tree, data), Ok(Some((_, _, false)))));
        assert!(app_per_project_mise_pools(data, "ag").unwrap().is_empty());

        for lock in ["tools.lock", "nixpkgs.lock"] {
            std::fs::create_dir(tree.join(lock)).unwrap();
        }
        let pool = tree.join("apps/ag/mise");
        std::os::unix::fs::symlink(&pool, &pool).unwrap();
        for (failed, named) in [
            (nix_tools_locked(&tree).err(), "t1/tools.lock"),
            (nixpkgs_pin(&tree, data).err(), "t1/nixpkgs.lock"),
            (
                app_per_project_mise_pools(data, "ag").err(),
                "t1/apps/ag/mise",
            ),
        ] {
            let failed = failed.map(|e| e.to_string());
            assert!(
                failed.as_ref().is_some_and(|e| e.contains(named)),
                "{named}: {failed:?}"
            );
        }
    }
}

/// The share of a level one child has to hold for [`home_composition`] to open it.
const PASSTHROUGH_PERCENT: u64 = 90;

/// How far [`home_composition`] may descend. Three levels is deep enough to pass through two
/// nested wrappers and still report a level rather than a file listing.
const MAX_DESCENT: usize = 3;

/// One line of a home's composition.
#[derive(serde::Serialize)]
pub(crate) struct HomeEntry {
    /// The entry's path relative to the home, each name run through [`crate::sandbox::sanitize`]:
    /// the cage names what its home holds, and `sbx app show` prints this, as text or as JSON.
    pub(crate) rel: String,
    /// On-disk size of the data the entry holds.
    pub(crate) bytes: u64,
    /// The entries under it that could not be read, whose bytes `bytes` lacks.
    pub(crate) unreadable: u64,
    /// How far the view descended to reach it: `0` for a direct child of the home, `1` for a child
    /// of the entry that held its whole level, and so on.
    pub(crate) depth: usize,
}

/// Whether [`home_composition`] may open `next` to list the level below it: a real directory, and
/// never a link, even one pointing at a directory. Opening a link would report a tree that is not
/// under this home at all, while the entry the caller acts on is named relative to the home. The
/// distinction is why the metadata is read without following the link.
fn descends_into(next: &Path) -> bool {
    matches!(std::fs::symlink_metadata(next), Ok(meta) if meta.is_dir())
}

/// What a home is made of: one entry per direct child, descending into a child that holds nearly
/// all of its level.
///
/// Nothing here knows the name of a tool, a package manager or a directory. That is the point: the
/// set of places a program keeps disposable data is open-ended, so a view that recognised them
/// would be a list to maintain and would be wrong about whatever came next. The listing is read
/// from the disk instead, and what an entry means is left to the reader — which is also the only
/// way to tell an app's own data from a download cache, since the two sit side by side under the
/// same parent and differ by nothing a name reveals.
///
/// The descent exists because a flat listing often says nothing: where a single child holds
/// [`PASSTHROUGH_PERCENT`] of its level, the level below is the one carrying the information, so
/// the view opens it and lists that too. A symlink is never opened, and neither is anything past
/// [`MAX_DESCENT`].
///
/// Sizes come from one walk per level ([`super::tree_usage_parts`]), so a file linked into two
/// entries is counted once. They are sizes of data: [`super::SIZE_CAVEAT`] is what qualifies them.
pub(crate) fn home_composition(home: &Path) -> Vec<HomeEntry> {
    let mut levels: Vec<Vec<HomeEntry>> = Vec::new();
    let mut dir = home.to_path_buf();
    let mut prefix = String::new();
    for depth in 0..MAX_DESCENT {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            break;
        };
        let mut names: Vec<std::ffi::OsString> = entries.flatten().map(|e| e.file_name()).collect();
        names.sort();
        let paths: Vec<PathBuf> = names.iter().map(|name| dir.join(name)).collect();
        let (whole, sizes) = super::tree_usage_parts(&dir, &paths);
        let mut level: Vec<(std::ffi::OsString, super::TreeUsage)> = names
            .into_iter()
            .zip(sizes)
            .filter(|(_, usage)| usage.bytes > 0)
            .collect();
        // Largest first, and by name where two are equal, so two runs over one home read alike.
        level.sort_by(|a, b| b.1.bytes.cmp(&a.1.bytes).then_with(|| a.0.cmp(&b.0)));
        let Some((leader, leader_usage)) = level.first().cloned() else {
            break;
        };
        levels.push(
            level
                .into_iter()
                .map(|(name, usage)| HomeEntry {
                    rel: format!(
                        "{prefix}{}",
                        crate::sandbox::sanitize(&name.to_string_lossy())
                    ),
                    bytes: usage.bytes,
                    unreadable: usage.unreadable,
                    depth,
                })
                .collect(),
        );
        if whole.bytes == 0
            || leader_usage.bytes.saturating_mul(100) / whole.bytes < PASSTHROUGH_PERCENT
        {
            break;
        }
        let next = dir.join(&leader);
        if !descends_into(&next) {
            break;
        }
        prefix = format!(
            "{prefix}{}/",
            crate::sandbox::sanitize(&leader.to_string_lossy())
        );
        dir = next;
    }
    // A level opens the entry above it, so it is spliced in directly after that entry rather than
    // appended: read top to bottom, each expansion sits under the line it explains.
    while levels.len() > 1 {
        let deeper = levels.pop().expect("more than one level");
        let above = levels
            .last_mut()
            .expect("a level above the one just popped");
        above.splice(1..1, deeper);
    }
    levels.pop().unwrap_or_default()
}

//! Provisioning and driving the mise engine.
//!
//! A trusted project may declare its tools (and environment) in a mise file. sbx
//! uses mise as a *front-end*: it drives mise as a subprocess to map those into the
//! sandbox. mise itself is provisioned via nix into sbx's own user-owned store —
//! never the host's mise — and run from that store, so the engine is reproducible
//! and independent of whatever the host happens to have installed.
//!
//! Two properties are built in here, where the driver is born:
//!
//! - **It tracks the global channel, not a project's pin.** mise runs in its own
//!   relocated-store view (its own `/nix`), so the one-channel rule that forces a
//!   sandbox's base and tools onto a single glibc does not reach it: the engine is
//!   not loaded next to the project's foreign binaries. Keying mise to the global
//!   channel gives one stable shared engine for every project rather than a fresh
//!   copy per distinctly-pinned project, and a project pinned to an old channel
//!   still gets a current engine to drive its provisioning.
//!
//! - **It never mutates the host.** `HOME` and every `MISE_*_DIR` are redirected
//!   into sbx's data directory, and the run is wrapped in a minimal bubblewrap that
//!   exposes only sbx's store (read-only) and that private home (read-write) — so
//!   mise reads and writes nothing under the user's real `~/.config/mise` or
//!   `~/.local/share/mise`.
//!
//! Running a relocated-store binary: a nix-built binary hard-codes its interpreter
//! and library paths under `/nix/store/…`, which on the host live under sbx's store
//! root instead. Binding sbx's store at `/nix` inside a mount namespace makes those
//! logical paths resolve — the same mechanism the sandbox uses for its userland,
//! applied to a tool sbx runs itself.

use super::spec::{Mount, NetPolicy, SandboxSpec};
use crate::store::{self, Layout};
use std::ffi::OsString;
use std::io;
use std::path::{Path, PathBuf};

/// The nixpkgs attribute providing the mise engine.
const MISE_ATTR: &str = "mise";

/// mise's executable, relative to its store output — also the marker that selects
/// the bin-bearing output of the realised derivation.
const MISE_BIN: &str = "bin/mise";

/// In-sandbox mount point for sbx's private mise home. `HOME` and every
/// `MISE_*_DIR` live under it, so mise's reads and writes are confined to the one
/// directory sbx binds read-write — never the user's real mise state.
const MISE_HOME: &str = "/mise";

/// Where the `nix:` backend plugin is registered, relative to the private home on the **host**.
/// `MISE_DATA_DIR` is this cage's `/mise/data`, and mise looks for its plugins in `plugins/` under
/// that, so the registration symlink belongs here and nowhere else. Written host-side before the
/// cage exists, which is why it is a host-relative path rather than an in-sandbox one.
const MISE_PLUGINS_REL: &str = "data/plugins";

/// In-sandbox directory holding the project's mise file(s) when mise reads a
/// trusted project. Only the *authorized* files are bound here (one read-only bind
/// each), and mise is run from here — so its config discovery, which walks up from
/// the working directory, finds exactly that set and nothing outside it (a
/// parent-directory config, the user-global config, an env-specific `mise.<env>.toml`):
/// the mount layout is what keeps mise's inputs equal to the trust-hashed set.
const MISE_PROJECT: &str = "/project";

/// One project mise file as exposed to mise: a host source (the materialized,
/// already-hashed bytes) bound read-only at an in-sandbox destination under
/// [`MISE_PROJECT`].
pub(super) struct ProjectBind {
    /// Host path of the staged file to bind read-only.
    src: PathBuf,
    /// In-sandbox path it appears at (`/project/<filename>`), also what mise
    /// attributes as the `source` of the variables it sets.
    dest: PathBuf,
}

/// Provision the mise engine into sbx's store against `engine_ref` (the **dedicated
/// engine channel** — see the module note on why mise does not follow a project pin, and
/// [`crate::store::LockTarget::engine`] on why it has its own lock) and return its logical
/// store **root** (`/nix/store/…`, which resolves once the store is bound at `/nix`). The
/// output is rooted per engine revision under `<data>/gcroots/mise/<rev>/`, so every
/// project on that engine revision shares one engine and a rolled engine roots its own
/// beside it. Callers derive the `mise` binary with [`bin`] (to exec) or its `bin`
/// directory (for `PATH`) from this root.
pub(crate) fn provision_engine(
    nix: &Path,
    layout: &Layout,
    engine_ref: &str,
) -> io::Result<PathBuf> {
    // The attribute rides the reference when it is not the one nixpkgs uses: `store::provision`
    // builds `<reference>#<attr>`, so the two are split back apart here rather than handed over
    // joined. `MISE_ATTR` is the default because that is what nixpkgs calls the package; a flake
    // that calls it something else (`#default`, in mise's own) says so in the config.
    let (reference, attr) = engine_ref
        .split_once('#')
        .unwrap_or((engine_ref, MISE_ATTR));
    // Keyed by attribute as well as revision: two attributes of one revision are two builds, and
    // sharing a gcroot between them would let either one's collection take the other's.
    let gcroot = layout
        .data_dir()
        .join("gcroots")
        .join("mise")
        .join(store::revision_of(engine_ref))
        .join(attr);
    store::provision(nix, layout, &gcroot, reference, attr, MISE_BIN)
}

/// The `mise` binary within an engine store root provisioned by [`provision_engine`].
pub(crate) fn bin(root: &Path) -> PathBuf {
    root.join(MISE_BIN)
}

/// A bubblewrap command that runs the provisioned `mise_bin` with `args`, hermetic
/// and offline: sbx's store read-only at `/nix`, a private writable home, an
/// isolated network namespace, and an environment cleared and rebuilt from exactly
/// the keys mise needs. `project_binds` exposes the authorized project mise files
/// (empty for a config-free invocation such as `--version`). Ensures the private
/// home exists (owner-only) before returning the command, which holds the descriptors bwrap reads
/// ([`super::argv::CageCommand`]).
///
/// `limits` and `slug` bound the cage and name it. mise is a program sbx did not write, run over
/// files a project chose, so it is held to the ceilings the launch resolved like every other cage
/// that runs something the project decided; `slug` is the launch's own, marked as this helper's, so
/// the cage reads back to the project it is resolving for.
fn command(
    bwrap: &Path,
    layout: &Layout,
    mise_bin: &Path,
    project_binds: &[ProjectBind],
    args: &[OsString],
    limits: &super::cgroup::Limits,
    slug: &str,
) -> io::Result<super::argv::CageCommand> {
    let home_src = ensure_home(layout)?;
    let store_nix = store::physical_path(layout, Path::new("/nix"));
    // The bundled `nix:` backend plugin, staged and registered for this helper's mise the way a
    // launch does it for the cage's. It is what gives `nix` a meaning here: a project that writes
    // `_.nix` in its `[env]`, or a `nix:` tool in its `[tools]`, is naming this backend, and a mise
    // that has not loaded it reads the word as a version string and fails on it. The registration
    // goes under this cage's own `MISE_DATA_DIR`, which is the private home's `data/`, so the link
    // lives on the one writable surface the helper has.
    let plugin = super::miseplugin::stage(layout.data_dir())?;
    super::miseplugin::register(&home_src, MISE_PLUGINS_REL)?;
    let spec = cage_spec(
        &store_nix,
        &home_src,
        project_binds,
        Some(plugin.as_path()),
        mise_bin,
        args,
    )?;
    // The step every cage goes through: it compiles the mandatory syscall filters and puts the
    // environment on a descriptor. Nothing relaxes the filters here: `[seccomp] allow` is a
    // launch's grant to its own cage, not to a helper.
    // Then the resource scope. The launcher exec-chains into bwrap, so the descriptors the command
    // holds still reach it.
    Ok(super::argv::compose(bwrap, &spec)?
        .wrapped(|bwrap, argv| super::cgroup::wrap(bwrap, argv, limits, slug)))
}

/// Resolve a trusted project's mise `[env]` into sandbox environment variables.
///
/// Binds only the authorized, already-hashed mise files read-only, runs `mise env
/// --json-extended` from that mount, and keeps a variable only when mise attributes
/// it to one of those files. A variable mise merely echoes (notably `PATH`) carries
/// no such source and is dropped, so the sandbox's own `PATH` is never disturbed;
/// the source check also means a value pulled from an unhashed file (say via a
/// dotenv directive) could never ride along.
///
/// `files` are the validated `(filename, bytes)` captured at config load; they are
/// materialized owner-only into a directory of this call's own under `stage_dir` ([`Stage`]) —
/// which must lie outside every writable mount — so mise reads exactly those bytes and cannot
/// rewrite them through a writable alias, nor read another launch's.
pub(crate) fn resolve_env(
    bwrap: &Path,
    layout: &Layout,
    mise_bin: &Path,
    files: &[(String, Vec<u8>)],
    stage_dir: &Path,
    limits: &super::cgroup::Limits,
    slug: &str,
) -> io::Result<Vec<(String, String)>> {
    // Held until mise has run: the binds point into it.
    let stage = Stage::claim(stage_dir)?;
    let binds = stage_files(stage.path(), files)?;
    let args = [OsString::from("env"), OsString::from("--json-extended")];
    let mut cmd = command(
        bwrap,
        layout,
        mise_bin,
        &binds,
        &args,
        limits,
        &format!("{slug}-mise"),
    )?
    .into_command();
    let (status, stdout, stderr) =
        output_capped(&mut cmd, super::resolver::HOST_RESOLUTION_DEADLINE)?;
    if !status.success() {
        return Err(env_failed(&stderr));
    }
    let value: serde_json::Value = serde_json::from_slice(&stdout)
        .map_err(|e| io::Error::other(format!("parsing mise env output: {e}")))?;
    let authorized: Vec<&Path> = binds.iter().map(|b| b.dest.as_path()).collect();
    Ok(project_env_from_json(&value, &authorized))
}

/// The error for a `mise env` that exited non-zero. mise's message spreads over several lines and
/// quotes the project's files, so it goes through [`super::resolver::one_line`], as
/// [`super::flake::metadata_failed`] relays nix's: whole, on the one line it is shown on.
fn env_failed(stderr: &[u8]) -> io::Error {
    io::Error::other(format!(
        "mise env failed: {}",
        super::resolver::one_line(stderr)
    ))
}

/// The most of `mise env`'s standard output sbx holds: far past what any project's `[env]` comes to
/// as JSON, and a bound on the memory the read takes in sbx itself, outside the cgroup that bounds
/// mise's own.
const MISE_STDOUT_MAX: usize = 4 << 20;

/// The most of mise's standard error kept, for the message a failure carries.
const MISE_STDERR_MAX: usize = 64 << 10;

/// How often the wait on `mise env` is asked: it answers in milliseconds, before every launch of a
/// project with a mise file.
const MISE_POLL: std::time::Duration = std::time::Duration::from_millis(5);

/// Run `cmd` to its end with both streams read up to their ceilings ([`super::task::read_capped`],
/// which drains the rest so mise is never blocked on a full pipe): its status, its standard output
/// — an error when that ran past [`MISE_STDOUT_MAX`], since a cut JSON document is no answer — and
/// the head of its standard error.
///
/// A run still going at `deadline` is killed and answers [`io::ErrorKind::TimedOut`]. A project's
/// `[env]` may run a command of its own (a template's `exec`, a `_.source` script), and one that
/// never ends would hold the launch with nothing said.
fn output_capped(
    cmd: &mut std::process::Command,
    deadline: std::time::Duration,
) -> io::Result<(std::process::ExitStatus, Vec<u8>, Vec<u8>)> {
    use std::process::Stdio;
    let mut child = cmd
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let (Some(mut out), Some(mut err)) = (child.stdout.take(), child.stderr.take()) else {
        return Err(io::Error::other("mise's streams were not piped"));
    };
    let out = std::thread::spawn(move || super::task::read_capped(&mut out, MISE_STDOUT_MAX, 0));
    let err = std::thread::spawn(move || super::task::read_capped(&mut err, MISE_STDERR_MAX, 0));
    let until = std::time::Instant::now() + deadline;
    let (status, out_of_time) = super::cagewait::wait_capped(&mut child, until, MISE_POLL)?;
    if out_of_time {
        // The readers are left where they stand: each ends with the pipe it reads.
        return Err(io::Error::new(
            io::ErrorKind::TimedOut,
            format!(
                "mise did not answer within {} seconds and was killed — a command the project's \
                 mise `[env]` runs may be waiting",
                deadline.as_secs()
            ),
        ));
    }
    let joined = |reader: std::thread::JoinHandle<io::Result<(Vec<u8>, bool)>>| {
        reader
            .join()
            .map_err(|_| io::Error::other("a reader of mise's output panicked"))?
    };
    let (stdout, cut) = joined(out)?;
    let (stderr, _) = joined(err)?;
    if cut {
        return Err(io::Error::other(format!(
            "mise env wrote more than {MISE_STDOUT_MAX} bytes"
        )));
    }
    Ok((status, stdout, stderr))
}

/// One call's staging directory, `<root>/<pid>-<n>`, removed when it drops.
///
/// The root is per project, and two launches of one project at once each stage what their own
/// trust check passed: in one shared directory the second's files replaced the first's, which
/// then resolved its `[env]` from bytes it had not hashed. A directory per call keeps them apart,
/// and goes once its mise has run. What a launch killed before that leaves is taken by the next
/// claim under the same root: every entry but a live process's own.
pub(super) struct Stage(PathBuf);

impl Stage {
    /// Create the owner-only `root` if it is not there, sweep what dead launches left in it, and
    /// create this call's own directory in it, exclusively.
    pub(super) fn claim(root: &Path) -> io::Result<Stage> {
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
        use std::sync::atomic::{AtomicU32, Ordering};
        static COUNTER: AtomicU32 = AtomicU32::new(0);
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(root)?;
        std::fs::set_permissions(root, std::fs::Permissions::from_mode(0o700))?;
        if let Ok(entries) = std::fs::read_dir(root) {
            for entry in entries.flatten() {
                let name = entry.file_name();
                let live = name
                    .to_str()
                    .and_then(|n| n.split_once('-'))
                    .and_then(|(pid, _)| pid.parse::<u32>().ok())
                    .is_some_and(crate::session::pid_is_live);
                if !live {
                    let path = entry.path();
                    if std::fs::remove_file(&path).is_err() {
                        let _ = std::fs::remove_dir_all(&path);
                    }
                }
            }
        }
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = root.join(format!("{}-{n}", std::process::id()));
        std::fs::DirBuilder::new().mode(0o700).create(&dir)?;
        Ok(Stage(dir))
    }

    pub(super) fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for Stage {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Materialize each validated mise file into `stage_dir` (created owner-only) and
/// return the read-only binds that expose them under [`MISE_PROJECT`]. Writing the
/// already-hashed bytes here — outside any writable mount — is what lets mise read
/// the authorized content without a path back to the live, possibly-edited file.
///
/// A name is the path **relative to the project**, so four of the nine names mise is discovered
/// under ([`crate::trust::mise_files_for`]) carry a directory: `.config/mise/config.toml` and its
/// siblings. Their parents are created here, owner-only like the stage root, because the name is
/// what the bind's destination must spell — flattening it would hand mise the file at a path it
/// does not read.
fn stage_files(stage_dir: &Path, files: &[(String, Vec<u8>)]) -> io::Result<Vec<ProjectBind>> {
    use std::fs::{DirBuilder, OpenOptions};
    use std::io::Write as _;
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};

    DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(stage_dir)?;
    std::fs::set_permissions(stage_dir, std::fs::Permissions::from_mode(0o700))?;

    let mut binds = Vec::with_capacity(files.len());
    for (name, bytes) in files {
        let src = stage_dir.join(name);
        // A nested name brings its own directories, owner-only like the root above.
        if let Some(parent) = src.parent() {
            DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(parent)?;
        }
        // Write owner-only to a temp sibling, then rename into place. Two concurrent
        // launches staging the same project then race to a whole-file rename, never a
        // half-truncated read (the bytes are identical, so this only rules out a torn
        // mid-write read that would spuriously fail the launch). Owner-only from
        // creation so a loose umask never opens a window. A sibling of the destination
        // rather than of the root, so `rename` stays within one directory whatever the
        // name's depth.
        let tmp = src.with_file_name(format!(
            "{}.{}.tmp",
            src.file_name().unwrap_or(name.as_ref()).to_string_lossy(),
            std::process::id()
        ));
        // `O_NOFOLLOW`: the temp name is sbx's to create, so a symlink already standing there is
        // not a stale file to truncate through — it is a redirection, and the write is refused
        // rather than sent wherever it points.
        OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&tmp)?
            .write_all(bytes)?;
        std::fs::rename(&tmp, &src)?;
        binds.push(ProjectBind {
            src,
            dest: Path::new(MISE_PROJECT).join(name),
        });
    }
    Ok(binds)
}

/// Extract a project's `[env]` from mise's `--json-extended` output: an object of
/// `name -> { "source": <file>, "value": <string> }`. A variable is kept only when
/// it carries a `source` within `authorized` — exactly the bound mise files. mise
/// emits some variables it merely computes (notably `PATH`) with no `source`; those,
/// and any whose source is not authorized, are dropped. Pure, so the filter is
/// testable without running mise.
fn project_env_from_json(value: &serde_json::Value, authorized: &[&Path]) -> Vec<(String, String)> {
    let Some(obj) = value.as_object() else {
        return Vec::new();
    };
    obj.iter()
        .filter_map(|(name, entry)| {
            let source = entry.get("source")?.as_str()?;
            if !authorized.contains(&Path::new(source)) {
                return None;
            }
            let value = entry.get("value")?.as_str()?;
            Some((name.clone(), value.to_string()))
        })
        .collect()
}

/// The host directory backing sbx's private mise home, under the data directory.
fn home_dir(layout: &Layout) -> PathBuf {
    layout.data_dir().join("mise")
}

/// Create the private mise home owner-only and return it. Created from the start
/// with `0o700` so a loose umask never leaves a world-readable window, and tightened
/// if it already existed with looser bits — the same fail-closed stance the store
/// takes.
fn ensure_home(layout: &Layout) -> io::Result<PathBuf> {
    use std::fs::{DirBuilder, Permissions};
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
    let dir = home_dir(layout);
    DirBuilder::new().recursive(true).mode(0o700).create(&dir)?;
    std::fs::set_permissions(&dir, Permissions::from_mode(0o700))?;
    Ok(dir)
}

/// The cage that runs mise hermetically. Pure: the whole invocation is one spec, turned into an
/// argument list by the step every other cage goes through. It binds sbx's store read-only (so the
/// relocated binary's logical paths resolve), binds the private home read-write (the **only**
/// writable mount), isolates every namespace including the network, and sets an environment whose
/// keys all point inside the private home, so the run cannot read or write the user's real mise
/// state, reach the network, or inherit a host variable.
///
/// `project_binds` exposes the authorized project mise files (read-only) under
/// [`MISE_PROJECT`], from where mise is then run so its discovery finds exactly that
/// set; their in-sandbox paths are also named in `MISE_TRUSTED_CONFIG_PATHS` so mise
/// loads them without a trust prompt. Empty for a config-free invocation, which is
/// run from the private home instead and trusts nothing.
fn cage_spec(
    store_nix: &Path,
    home_src: &Path,
    project_binds: &[ProjectBind],
    plugin_dir: Option<&Path>,
    mise_bin: &Path,
    args: &[OsString],
) -> io::Result<SandboxSpec> {
    let home = |sub: &str| format!("{MISE_HOME}{sub}");

    // sbx's store at `/nix` and a minimal root, nothing of it writable.
    let mut mounts = super::spec::store_tool_mounts(store_nix);

    // The private home, bound read-write: the sole writable surface in this cage.
    mounts.push(Mount::Bind {
        src: home_src.to_path_buf(),
        dest: PathBuf::from(MISE_HOME),
    });

    // The authorized project mise files, each read-only under `/project` — the only
    // configs mise can see, so its discovery cannot reach an unhashed sibling.
    for b in project_binds {
        mounts.push(Mount::RoBind {
            src: b.src.clone(),
            dest: b.dest.clone(),
        });
    }

    // The staged `nix:` backend plugin, read-only at the path its registration symlink points at.
    // Read-only because nothing here writes to a plugin, and because the tree is content-keyed and
    // shared with every other cage that mounts it.
    if let Some(dir) = plugin_dir {
        mounts.push(Mount::RoBind {
            src: dir.to_path_buf(),
            dest: PathBuf::from(super::miseplugin::INCAGE_DIR),
        });
    }

    // Confine every mise directory to the private home, auto-confirm so a prompt
    // never blocks a non-interactive run, and force offline so mise never reaches
    // the network for a self-version check.
    let mut env: Vec<(String, String)> = [
        ("HOME", home("")),
        ("MISE_DATA_DIR", home("/data")),
        ("MISE_CACHE_DIR", home("/cache")),
        ("MISE_STATE_DIR", home("/state")),
        ("MISE_CONFIG_DIR", home("/config")),
        ("MISE_YES", "1".to_string()),
        ("MISE_OFFLINE", "1".to_string()),
    ]
    .into_iter()
    .map(|(key, value)| (key.to_string(), value))
    .collect();
    // Name the bound files as trusted, so mise loads them without prompting and
    // never treats one as an untrusted config to ignore. And hold it to their names, the ones a
    // launch's cage reads: a file the project adds is found by no name mise looks for on its own.
    if !project_binds.is_empty() {
        env.push((
            "MISE_TRUSTED_CONFIG_PATHS".to_string(),
            join_paths(project_binds.iter().map(|b| b.dest.as_path()))?,
        ));
        let bound: Vec<(String, Vec<u8>)> = project_binds
            .iter()
            .filter_map(|b| b.dest.strip_prefix(MISE_PROJECT).ok())
            .map(|name| (name.to_string_lossy().into_owned(), Vec::new()))
            .collect();
        env.extend(covered_project_env(&crate::trust::declared_in(&bound)));
    }

    // Pin the working directory: into the project mount when reading a config (so
    // discovery starts there), else the private home. The launching cwd does not
    // exist inside this minimal root, and leaving it unset would make mise's cwd
    // non-deterministic.
    let workdir = if project_binds.is_empty() {
        MISE_HOME
    } else {
        MISE_PROJECT
    };

    let mut cmd = vec![mise_bin.as_os_str().to_os_string()];
    cmd.extend(args.iter().cloned());
    // The network is unshared: provisioning the engine and running it offline needs no
    // connectivity.
    SandboxSpec::new(
        PathBuf::from(workdir),
        mounts,
        env,
        NetPolicy::Isolated,
        cmd,
    )
    .map(|spec| spec.with_cage_slug("mise".to_string()))
    .map_err(|e| io::Error::other(format!("cannot build the mise cage: {e:?}")))
}

/// The file name mise is given in place of its own when a project cannot be named as ignored
/// ([`ignored_project_env`]). Absolute, so mise looks at this one path from whatever directory it
/// walks, and under `/proc`, where no process can create a file: a name the cage could write in the
/// project would be read there.
const NO_MISE_CONFIG: &str = "/proc/sbx-no-mise-config.toml";

/// The variables that keep a cage's own mise off every mise file under `project`, for a cage whose
/// `HOME` is `home`.
///
/// The project is mounted in its cage at its real path and mise walks the working directory on
/// every invocation, so a file sbx does not honour is read there all the same, and its `_.source`
/// and its hooks run. The directory is what is named, not the files found in it: mise reads more
/// names than sbx looks for, and a subdirectory's own file besides.
///
/// Three projects cannot be named that way: one whose path is not UTF-8 text or holds the `:` the
/// list is separated by, and one that holds `home`, whose own mise configuration would be ignored
/// with the rest. For those mise is given a file name that is nowhere ([`NO_MISE_CONFIG`]) in place
/// of the ones it looks for, and none for its `.tool-versions`. Those names do not govern the files
/// of an environment, `mise.<env>.toml`, and a project chooses its environments in a `.miserc.toml`
/// that mise reads before anything else, by `env` or by `auto_env`: both are set here too, since
/// mise takes its environment over that file. The configuration of `home` is not found by those
/// names, so the tools it activates still resolve. The list is used wherever it can be written,
/// because the names reach every directory the cage holds and not the project alone.
pub(super) fn ignored_project_env(project: &Path, home: &Path) -> Vec<(String, String)> {
    let nameable = project
        .to_str()
        .filter(|path| !path.contains(':') && !home.starts_with(project));
    let vars = match nameable {
        Some(path) => vec![("MISE_IGNORED_CONFIG_PATHS", path)],
        None => vec![
            ("MISE_OVERRIDE_CONFIG_FILENAMES", NO_MISE_CONFIG),
            ("MISE_OVERRIDE_TOOL_VERSIONS_FILENAMES", "none"),
            ("MISE_ENV", ""),
            ("MISE_AUTO_ENV", "false"),
        ],
    };
    vars.into_iter()
        .map(|(key, value)| (key.to_string(), value.to_string()))
        .collect()
}

/// The variables that choose which of a project's files a cage's mise reads, which
/// [`covered_project_env`] sets in every cage that does not ignore the project. Its own, so a layer
/// of the configuration that declares one is told it has no effect.
pub(crate) const FILE_ENV_KEYS: [&str; 5] = [
    "MISE_OVERRIDE_CONFIG_FILENAMES",
    "MISE_OVERRIDE_TOOL_VERSIONS_FILENAMES",
    "MISE_ENV",
    "MISE_AUTO_ENV",
    "MISE_DEFAULT_CONFIG_FILENAME",
];

/// The variables that hold a cage's own mise to the project files the trust gate covers
/// ([`crate::trust::MISE_CONFIG_NAMES`], and `declared`, the files the project's config adds that
/// the verdict was computed over), for every cage whose project is not ignored whole
/// ([`ignored_project_env`]): one whose files are approved, and one that has none of those names.
///
/// mise looks for more names than these, and runs what any of them holds, an `_.source` or a hook,
/// as soon as it reads the file: `MISE_YES` answers its own trust question for a project that is
/// nowhere in `MISE_TRUSTED_CONFIG_PATHS`. Such a file is in no trust hash, and the cage can write
/// one for the next launch to run. So mise is given the covered names, lowest precedence first,
/// which is the reverse of the order they are listed in. A file the project adds from a `conf.d`
/// directory ranks below all of them, as mise ranks such a file below the configuration beside it;
/// any other ranks above them, the later of two above the earlier.
///
/// A name is looked for in every directory mise walks, so a `sub/mise.toml` is read by a mise that
/// runs in `sub`. Absolute paths would leave it out and cost more: mise then reads the project's
/// files from any directory, over the tools of the cage's own home.
///
/// The other four keep those two lists from being moved. A project's `.miserc.toml`, which mise
/// reads before anything else, may name environments, whose `mise.<env>.toml` the names do not
/// govern, and may rename either list; mise takes its environment over that file. The last one is
/// the file `mise use` and `mise set` create, which would otherwise be the first name of the list.
/// The configuration of the cage's home is found by none of these, `conf.d` included.
pub(super) fn covered_project_env(declared: &[String]) -> Vec<(String, String)> {
    let in_conf_d = |name: &&String| crate::trust::in_conf_d(name);
    let fixed = crate::trust::MISE_CONFIG_NAMES
        .iter()
        .rev()
        .filter(|name| **name != crate::trust::TOOL_VERSIONS_NAME)
        .copied();
    let names: Vec<&str> = declared
        .iter()
        .filter(in_conf_d)
        .map(String::as_str)
        .chain(fixed)
        .chain(
            declared
                .iter()
                .filter(|name| !in_conf_d(name))
                .map(String::as_str),
        )
        .collect();
    let names = names.join(":");
    let values = [
        names.as_str(),
        crate::trust::TOOL_VERSIONS_NAME,
        "",
        "false",
        "mise.toml",
    ];
    FILE_ENV_KEYS
        .iter()
        .zip(values)
        .map(|(key, value)| (key.to_string(), value.to_string()))
        .collect()
}

/// Join in-sandbox paths into a single `:`-separated value, for `MISE_TRUSTED_CONFIG_PATHS`. The
/// paths are sbx-constructed under [`MISE_PROJECT`] from validated file names, so a colon
/// separator is unambiguous; one that is not UTF-8 refuses the cage rather than crossing altered.
fn join_paths<'a>(paths: impl Iterator<Item = &'a Path>) -> io::Result<String> {
    let mut out = String::new();
    for (i, p) in paths.enumerate() {
        if i > 0 {
            out.push(':');
        }
        out.push_str(p.to_str().ok_or_else(|| {
            io::Error::other(format!(
                "a project mise file's in-cage path is not UTF-8: {}",
                p.display()
            ))
        })?);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::TmpDir;

    /// The project is named where it can be, and where it cannot mise is given names that are
    /// nowhere: a path with the list's separator or that is no text, and a project that holds the
    /// cage's own home, whose configuration has to stay readable. A home beside the project, or one
    /// whose name only starts like it, is not held by it, and nor is one the project is under.
    #[test]
    fn a_project_is_kept_from_mise_by_its_directory_or_by_names_that_are_nowhere() {
        use std::os::unix::ffi::OsStrExt as _;
        let nowhere = [
            (
                "MISE_OVERRIDE_CONFIG_FILENAMES",
                "/proc/sbx-no-mise-config.toml",
            ),
            ("MISE_OVERRIDE_TOOL_VERSIONS_FILENAMES", "none"),
            ("MISE_ENV", ""),
            ("MISE_AUTO_ENV", "false"),
        ];
        let no_text = Path::new(std::ffi::OsStr::from_bytes(b"/srv/p\xff"));
        let cases: &[(&Path, &[(&str, &str)])] = &[
            (
                Path::new("/srv/proj"),
                &[("MISE_IGNORED_CONFIG_PATHS", "/srv/proj")],
            ),
            (
                Path::new("/home/sand"),
                &[("MISE_IGNORED_CONFIG_PATHS", "/home/sand")],
            ),
            (
                Path::new("/home/sandbox/proj"),
                &[("MISE_IGNORED_CONFIG_PATHS", "/home/sandbox/proj")],
            ),
            (Path::new("/srv/a:b"), &nowhere),
            (no_text, &nowhere),
            (Path::new("/home"), &nowhere),
            (Path::new("/home/sandbox"), &nowhere),
        ];
        for (project, want) in cases {
            let got = ignored_project_env(project, Path::new("/home/sandbox"));
            let got: Vec<(&str, &str)> = got
                .iter()
                .map(|(key, value)| (key.as_str(), value.as_str()))
                .collect();
            assert_eq!(got, *want, "{project:?}");
        }
    }

    /// A `mise env` that failed is relayed on one line: mise quotes the project's files, and a line
    /// break in what it says would start a line of its own that reads as sbx's.
    #[test]
    fn a_failed_mise_env_is_relayed_on_one_line() {
        let forged = "sbx: note: forged";
        let said = env_failed(format!("mise ERROR boom\n{forged}").as_bytes()).to_string();
        assert!(
            said.contains("mise env failed: mise ERROR boom") && !said.contains('\n'),
            "{said}"
        );
    }

    /// Positions of `needle` in the argv, for ordering and adjacency asserts.
    fn index_of(argv: &[OsString], needle: &str) -> Option<usize> {
        argv.iter().position(|a| a == needle)
    }

    /// The value bwrap is told to set for `key` (the token after its `--setenv key`), in the
    /// arguments the environment's descriptor carries.
    fn setenv<'a>(env: &'a [OsString], key: &str) -> Option<&'a OsString> {
        env.windows(3)
            .find(|w| w[0] == "--setenv" && w[1] == key)
            .map(|w| &w[2])
    }

    /// The argument list the cage's spec turns into, and the arguments its environment's
    /// descriptor carries, the one read back as bwrap parses it.
    fn argv_and_env(spec: &SandboxSpec) -> (Vec<OsString>, Vec<OsString>) {
        (
            super::super::argv::to_argv(spec),
            super::super::argv::env_args(spec),
        )
    }

    /// The cage carries the mandatory syscall denylist, like every other cage sbx builds.
    ///
    /// Asserted on what [`command`] hands to bwrap, since the filters are descriptors that
    /// `compose` prefixes and are not part of the spec at all.
    #[test]
    fn the_cage_carries_the_mandatory_seccomp_denylist() {
        let dir = crate::testutil::TmpDir::new();
        let layout = Layout::under(&dir.path().join("sbx"));
        let cage = command(
            Path::new("/nix/store/abc-bwrap/bin/bwrap"),
            &layout,
            Path::new("/nix/store/abc-mise/bin/mise"),
            &[],
            &[OsString::from("--version")],
            &crate::sandbox::cgroup::Limits::default(),
            "demo-app-mise",
        )
        .expect("a cage command");
        let keep_open = cage.files();

        let argv: Vec<String> = cage
            .args()
            .iter()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        // Where the host can carry a scope, the launcher's prefix leads and bwrap is spliced in
        // after it; where it cannot, bwrap is the program and the list is its own. Either way the
        // filters lead the arguments bwrap itself receives, which is what has to be asserted.
        let start = argv
            .iter()
            .position(|a| a == "/nix/store/abc-bwrap/bin/bwrap")
            .map_or(0, |i| i + 1);
        let fds: Vec<usize> = argv[start..]
            .iter()
            .enumerate()
            .filter(|(_, a)| *a == "--add-seccomp-fd")
            .map(|(i, _)| i)
            .collect();
        assert_eq!(fds, vec![0, 2], "{argv:?}");
        assert_eq!(
            keep_open.len(),
            3,
            "each filter's descriptor, and the environment's, is held open until bwrap has read it"
        );
        // ...and the hardening this cage already had is still behind them.
        for flag in [
            "--unshare-user",
            "--unshare-net",
            "--cap-drop",
            "--clearenv",
        ] {
            assert!(argv.iter().any(|a| a == flag), "missing {flag}: {argv:?}");
        }
    }

    /// The mise cage runs inside sbx's own resource scope.
    ///
    /// mise is a program sbx did not write, driven over the files a project declared, so a runaway
    /// here is bounded the way a runaway in a session is. Read from inside the cage rather than off
    /// the command line, so what is asserted is the control group the process actually landed in.
    #[test]
    fn the_cage_runs_inside_the_resource_limit_scope() {
        use std::os::unix::fs::PermissionsExt;
        let dir = crate::testutil::TmpDir::new();
        let layout = Layout::under(&dir.path().join("sbx"));
        let seen = dir.path().join("cgroup.txt");
        let fake = dir.path().join("fake-bwrap");
        std::fs::write(
            &fake,
            format!(
                "#!/bin/sh\ncat /proc/self/cgroup > {}\n",
                crate::testutil::sh_word(&seen)
            ),
        )
        .unwrap();
        std::fs::set_permissions(&fake, std::fs::Permissions::from_mode(0o755)).unwrap();

        // Whether this host can carry a scope at all is the launch path's own decision, asked here
        // through the report `doctor` reads: an empty property set is the same verdict the launch
        // takes, and where it applies none there is nothing to assert. Saying so is not the same as
        // passing. Asked this way rather than by composing a wrapper, because the guard that keeps
        // this file honest reads the file for that call, and a test making it would answer for the
        // code under test.
        let limits = super::super::cgroup::Limits::default();
        if super::super::cgroup::probe(&limits, None)
            .properties
            .is_empty()
        {
            skip_incapable!("skipping the mise scope check: this host applies no resource limits");
            return;
        }

        let mut cmd = command(
            &fake,
            &layout,
            Path::new("/nix/store/abc-mise/bin/mise"),
            &[],
            &[OsString::from("--version")],
            &limits,
            "demo-app-mise",
        )
        .expect("a cage command")
        .into_command();
        cmd.status().expect("the recorded cage runs");

        let cgroup = std::fs::read_to_string(&seen).unwrap();
        let unit = format!("-{}.scope", std::process::id());
        assert!(
            cgroup.contains("sbx-demo-app-mise-") && cgroup.contains(&unit),
            "a mise cage runs outside sbx's own resource scope: {cgroup}"
        );
    }

    #[test]
    fn the_argv_is_hermetic_offline_and_writes_only_to_the_private_home() {
        let spec = cage_spec(
            Path::new("/data/store/nix"),
            Path::new("/data/mise"),
            &[],
            None,
            Path::new("/nix/store/abc-mise/bin/mise"),
            &[OsString::from("--version")],
        )
        .expect("a valid spec");
        let (argv, env) = argv_and_env(&spec);

        // every namespace is isolated, including the network (offline by construction)
        for ns in [
            "--unshare-user",
            "--unshare-ipc",
            "--unshare-pid",
            "--unshare-net",
            "--unshare-uts",
            "--unshare-cgroup",
        ] {
            assert!(index_of(&argv, ns).is_some(), "missing {ns}: {argv:?}");
        }
        // a session of its own, so the cage cannot reach the launching terminal, and a hostname
        // of its own, so the fresh UTS namespace does not hand it the host's
        assert!(
            index_of(&argv, "--new-session").is_some(),
            "the mise cage keeps the launching terminal: {argv:?}"
        );
        let host = index_of(&argv, "--hostname").expect("--hostname present");
        assert_eq!(argv[host + 1], OsString::from("sbx-mise"));

        // the environment is cleared before anything is set into it, and what is set travels on a
        // descriptor rather than in this list, which every uid on the machine can read
        let clear = index_of(&argv, "--clearenv").expect("--clearenv present");
        let set = index_of(&argv, "--args").expect("the environment's descriptor is named");
        assert!(
            clear < set,
            "clearenv must precede the environment: {argv:?}"
        );
        assert!(
            index_of(&argv, "--setenv").is_none(),
            "a variable reached the world-readable argument list: {argv:?}"
        );

        // the store is read-only; the private home is the ONLY writable bind — the
        // structural guarantee that mise cannot mutate the host
        let ro = index_of(&argv, "--ro-bind").expect("--ro-bind present");
        assert_eq!(argv[ro + 1], OsString::from("/data/store/nix"));
        assert_eq!(argv[ro + 2], OsString::from("/nix"));
        let writable: Vec<_> = argv
            .windows(3)
            .filter(|w| w[0] == "--bind")
            .map(|w| (w[1].clone(), w[2].clone()))
            .collect();
        assert_eq!(
            writable,
            vec![(OsString::from("/data/mise"), OsString::from("/mise"))],
            "the private mise home must be the only writable mount"
        );

        // every mise directory is confined under that private home, and the run is
        // non-interactive and offline
        assert_eq!(setenv(&env, "HOME"), Some(&OsString::from("/mise")));
        for (key, val) in [
            ("MISE_DATA_DIR", "/mise/data"),
            ("MISE_CACHE_DIR", "/mise/cache"),
            ("MISE_STATE_DIR", "/mise/state"),
            ("MISE_CONFIG_DIR", "/mise/config"),
        ] {
            assert_eq!(setenv(&env, key), Some(&OsString::from(val)), "{key}");
        }
        assert_eq!(setenv(&env, "MISE_YES"), Some(&OsString::from("1")));
        assert_eq!(setenv(&env, "MISE_OFFLINE"), Some(&OsString::from("1")));
        // a config-free invocation trusts nothing — no project file is exposed
        assert_eq!(setenv(&env, "MISE_TRUSTED_CONFIG_PATHS"), None);

        // the working directory is pinned to the private home (deterministic, and
        // not the launching cwd that does not exist inside this root), immediately
        // before the command
        let dashes = index_of(&argv, "--").expect("-- present");
        assert_eq!(argv[dashes - 2], OsString::from("--chdir"));
        assert_eq!(argv[dashes - 1], OsString::from("/mise"));

        // the command is last, after `--`, so mise's flags are not parsed by bwrap
        assert_eq!(
            argv[dashes + 1],
            OsString::from("/nix/store/abc-mise/bin/mise")
        );
        assert_eq!(argv[dashes + 2], OsString::from("--version"));
    }

    #[test]
    fn ensure_home_creates_the_private_home_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let base = TmpDir::new();
        let layout = Layout::under(&base.join("sbx"));

        let home = ensure_home(&layout).unwrap();
        assert_eq!(home, base.join("sbx/mise"));
        let mode = std::fs::metadata(&home).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o700, "the private mise home must be owner-only");
        // idempotent
        ensure_home(&layout).unwrap();
    }

    /// The files a project adds rank as mise ranks them beside the fixed names: one in a `conf.d`
    /// directory below all of these, any other above them in the order listed. Without any, the
    /// list is the fixed names alone.
    #[test]
    fn the_files_a_project_adds_rank_around_the_fixed_names() {
        let names = |declared: &[&str]| {
            let declared: Vec<String> = declared.iter().map(|name| name.to_string()).collect();
            let env = covered_project_env(&declared);
            env.into_iter()
                .find(|(key, _)| key == "MISE_OVERRIDE_CONFIG_FILENAMES")
                .map(|(_, value)| value)
                .expect("the names are given")
        };
        let fixed = ".config/mise/config.toml:.config/mise.toml:.mise/config.toml:\
                     mise/config.toml:mise.toml:.mise.toml:mise.local.toml:.mise.local.toml";
        assert_eq!(names(&[]), fixed);
        assert_eq!(
            names(&["a.toml", "mise/conf.d/x.toml", "b.toml", "conf.d.toml"]),
            format!("mise/conf.d/x.toml:{fixed}:a.toml:b.toml:conf.d.toml")
        );
    }

    #[test]
    fn the_argv_binds_only_authorized_project_files_and_trusts_them() {
        let binds = vec![
            ProjectBind {
                src: PathBuf::from("/stage/.mise.toml"),
                dest: PathBuf::from("/project/.mise.toml"),
            },
            ProjectBind {
                src: PathBuf::from("/stage/mise.toml"),
                dest: PathBuf::from("/project/mise.toml"),
            },
        ];
        let spec = cage_spec(
            Path::new("/data/store/nix"),
            Path::new("/data/mise"),
            &binds,
            Some(Path::new("/data/mise-plugin/abc")),
            Path::new("/nix/store/abc-mise/bin/mise"),
            &[OsString::from("env"), OsString::from("--json-extended")],
        )
        .expect("a valid spec");
        let (argv, env) = argv_and_env(&spec);

        // each authorized file is bound read-only at its /project path — and these
        // are the only configs mise can see
        let ro_project: Vec<(OsString, OsString)> = argv
            .windows(3)
            .filter(|w| w[0] == "--ro-bind" && w[2].to_string_lossy().starts_with("/project/"))
            .map(|w| (w[1].clone(), w[2].clone()))
            .collect();
        assert_eq!(
            ro_project,
            vec![
                (
                    OsString::from("/stage/.mise.toml"),
                    OsString::from("/project/.mise.toml")
                ),
                (
                    OsString::from("/stage/mise.toml"),
                    OsString::from("/project/mise.toml")
                ),
            ]
        );
        // they are read-only; the private home is still the only writable mount
        let writable: Vec<_> = argv
            .windows(3)
            .filter(|w| w[0] == "--bind")
            .map(|w| w[2].clone())
            .collect();
        assert_eq!(writable, vec![OsString::from("/mise")]);

        // mise is held to the names of the bound files, as a launch's cage is: a file the project
        // adds is read under its own name, and nothing else under a name mise finds by itself.
        let added = vec![
            ProjectBind {
                src: PathBuf::from("/stage/.mise.toml"),
                dest: PathBuf::from("/project/.mise.toml"),
            },
            ProjectBind {
                src: PathBuf::from("/stage/mise.dev.toml"),
                dest: PathBuf::from("/project/mise.dev.toml"),
            },
        ];
        let spec = cage_spec(
            Path::new("/data/store/nix"),
            Path::new("/data/mise"),
            &added,
            None,
            Path::new("/nix/store/abc-mise/bin/mise"),
            &[OsString::from("env")],
        )
        .expect("a valid spec");
        let (_, held) = argv_and_env(&spec);
        let names = setenv(&held, "MISE_OVERRIDE_CONFIG_FILENAMES")
            .expect("the names are given")
            .to_string_lossy();
        assert!(
            names.ends_with(":.mise.local.toml:mise.dev.toml"),
            "{names}"
        );
        assert_eq!(setenv(&held, "MISE_ENV"), Some(&OsString::new()));

        // The `nix:` backend plugin rides along read-only, at the path its registration symlink
        // names. Without it this mise does not know the backend, and a project that writes `_.nix`
        // in its `[env]` fails resolution on a word mise reads as a version.
        let plugin: Vec<_> = argv
            .windows(3)
            .filter(|w| w[0] == "--ro-bind" && w[2] == super::super::miseplugin::INCAGE_DIR)
            .map(|w| w[1].clone())
            .collect();
        assert_eq!(
            plugin,
            vec![OsString::from("/data/mise-plugin/abc")],
            "the plugin must be bound read-only at its in-cage path"
        );

        // named trusted (colon-joined) so mise loads them without prompting
        assert_eq!(
            setenv(&env, "MISE_TRUSTED_CONFIG_PATHS"),
            Some(&OsString::from("/project/.mise.toml:/project/mise.toml"))
        );

        // mise runs from the project mount (discovery starts there), then the command
        let dashes = index_of(&argv, "--").expect("-- present");
        assert_eq!(argv[dashes - 2], OsString::from("--chdir"));
        assert_eq!(argv[dashes - 1], OsString::from("/project"));
        assert_eq!(
            argv[dashes + 1],
            OsString::from("/nix/store/abc-mise/bin/mise")
        );
        assert_eq!(argv[dashes + 2], OsString::from("env"));
        assert_eq!(argv[dashes + 3], OsString::from("--json-extended"));
    }

    #[test]
    fn project_env_from_json_keeps_only_authorized_sourced_vars() {
        // FOO/GREETING come from an authorized file; PATH is echoed by mise with no
        // source; SNUCK claims an unauthorized source. Only the first two survive.
        let json = serde_json::json!({
            "FOO": { "source": "/project/.mise.toml", "value": "bar" },
            "GREETING": { "source": "/project/.mise.toml", "value": "hello world" },
            "PATH": { "value": "/usr/bin:/bin" },
            "SNUCK": { "source": "/project/.env", "value": "nope" },
        });
        let authorized = [
            Path::new("/project/.mise.toml"),
            Path::new("/project/mise.toml"),
        ];
        let mut env = project_env_from_json(&json, &authorized);
        env.sort();
        assert_eq!(
            env,
            vec![
                ("FOO".to_string(), "bar".to_string()),
                ("GREETING".to_string(), "hello world".to_string()),
            ]
        );
    }

    /// What `mise env` prints is read into sbx's own memory, outside the cgroup bounding mise, so
    /// it is held to a ceiling: standard output past it is an error rather than a cut document,
    /// and only the head of standard error is kept for the message.
    #[test]
    fn mise_output_is_read_up_to_its_ceilings() {
        let sh = |script: String| {
            let mut cmd = std::process::Command::new("/bin/sh");
            cmd.args(["-c", &script]);
            output_capped(&mut cmd, std::time::Duration::from_secs(60))
        };
        let past = sh(format!("head -c {} /dev/zero", MISE_STDOUT_MAX + 1))
            .expect_err("standard output past the ceiling");
        assert!(past.to_string().contains("more than"), "{past}");

        let (status, stdout, stderr) = sh(format!(
            "printf '{{}}'; head -c {} /dev/zero >&2; exit 3",
            MISE_STDERR_MAX * 2
        ))
        .expect("a run whose output fits");
        assert_eq!(status.code(), Some(3));
        assert_eq!(stdout, b"{}");
        assert_eq!(
            stderr.len(),
            MISE_STDERR_MAX,
            "the head of standard error, no more"
        );
    }

    /// A `mise env` that never ends does not hold the launch: it is killed at the deadline, and the
    /// error says that mise did not answer.
    #[test]
    fn a_mise_that_never_answers_is_ended_at_the_deadline() {
        let started = std::time::Instant::now();
        let mut cmd = std::process::Command::new("/bin/sh");
        cmd.args(["-c", "exec sleep 30"]);
        let err = output_capped(&mut cmd, std::time::Duration::from_secs(1))
            .expect_err("a run past its deadline");
        assert_eq!(err.kind(), io::ErrorKind::TimedOut, "{err}");
        assert!(err.to_string().contains("within 1 seconds"), "{err}");
        assert!(
            started.elapsed() < std::time::Duration::from_secs(15),
            "the wait outlived the deadline: {:?}",
            started.elapsed()
        );
    }

    /// Two launches of one project stage under the same root at once, and each resolves its
    /// `[env]` from the bytes its own trust check passed: the second's files do not replace the
    /// first's. In one shared directory they did, and the first then read bytes it had not hashed.
    #[test]
    fn two_stages_under_one_root_keep_their_own_bytes() {
        let base = TmpDir::new();
        let root = base.join("mise-config");
        let (a, b) = (Stage::claim(&root).unwrap(), Stage::claim(&root).unwrap());
        assert_ne!(a.path(), b.path());
        let first = stage_files(a.path(), &[(".mise.toml".to_string(), b"A".to_vec())]).unwrap();
        let _second = stage_files(b.path(), &[(".mise.toml".to_string(), b"B".to_vec())]).unwrap();
        assert_eq!(std::fs::read(&first[0].src).unwrap(), b"A");
        let gone = a.path().to_path_buf();
        drop(a);
        assert!(!gone.exists(), "a stage goes once its mise has run");
    }

    /// What a launch killed before its stage dropped is taken by the next claim under the same
    /// root, and a live launch's stage is not.
    #[test]
    fn a_claim_sweeps_what_a_dead_launch_left_and_keeps_a_live_ones() {
        use std::os::unix::fs::PermissionsExt as _;
        let base = TmpDir::new();
        let root = base.join("mise-config");
        let mut child = std::process::Command::new("true")
            .spawn()
            .expect("spawn a process");
        let dead = child.id();
        child.wait().expect("reap it");
        let left = root.join(format!("{dead}-0"));
        std::fs::create_dir_all(&left).unwrap();
        std::fs::write(left.join(".mise.toml"), b"old").unwrap();
        let live = root.join(format!("{}-999", std::process::id()));
        std::fs::create_dir_all(&live).unwrap();
        std::fs::write(root.join(".mise.toml"), b"from the shared layout").unwrap();

        let stage = Stage::claim(&root).unwrap();
        assert!(!left.exists(), "a dead launch's stage is swept");
        assert!(
            !root.join(".mise.toml").exists(),
            "so is a file no launch owns"
        );
        assert!(live.exists(), "a live launch's stage is kept");
        assert_eq!(
            std::fs::metadata(stage.path())
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
    }

    /// A file a project adds for mise may sit in a directory of its own: it is staged under that
    /// path inside the stage, and bound at the same path under the project, where its name puts it.
    #[test]
    fn a_nested_mise_file_is_staged_and_bound_at_its_own_path() {
        let base = TmpDir::new();
        let stage = base.join("mise-config");
        let files = vec![("mise/conf.d/x.toml".to_string(), b"[env]\n".to_vec())];
        let binds = stage_files(&stage, &files).unwrap();
        assert_eq!(binds.len(), 1);
        assert_eq!(binds[0].src, stage.join("mise/conf.d/x.toml"));
        assert_eq!(binds[0].dest, PathBuf::from("/project/mise/conf.d/x.toml"));
        assert_eq!(std::fs::read(&binds[0].src).unwrap(), b"[env]\n");
    }

    #[test]
    fn stage_files_writes_owner_only_bytes_and_binds_under_project() {
        use std::os::unix::fs::PermissionsExt;
        let base = TmpDir::new();
        let stage = base.join("mise-config");
        let body = b"[env]\nFOO = \"bar\"\n".to_vec();
        let files = vec![(".mise.toml".to_string(), body.clone())];

        let binds = stage_files(&stage, &files).unwrap();
        assert_eq!(binds.len(), 1);
        assert_eq!(binds[0].dest, PathBuf::from("/project/.mise.toml"));
        assert_eq!(binds[0].src, stage.join(".mise.toml"));
        // exactly the hashed bytes are written, owner-only, in an owner-only dir
        assert_eq!(std::fs::read(&binds[0].src).unwrap(), body);
        assert_eq!(
            std::fs::metadata(&binds[0].src)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        assert_eq!(
            std::fs::metadata(&stage).unwrap().permissions().mode() & 0o777,
            0o700
        );
    }

    /// Four of the nine names mise is discovered under sit in a subdirectory
    /// (`crate::trust::MISE_CONFIG_NAMES`), and the name staged here is the path relative to the
    /// project — `.config/mise/config.toml`, not `config.toml` — because two of those names share
    /// the last component and would otherwise share a trust tag. Staging has to build that shape,
    /// or a trusted project written in the form mise's own documentation leads with fails its
    /// launch outright: `mise_env` treats an unresolvable `[env]` as fatal.
    #[test]
    fn stage_files_builds_the_directories_a_nested_mise_name_needs() {
        use std::os::unix::fs::PermissionsExt;
        let base = TmpDir::new();
        let stage = base.join("mise-config");
        let body = b"[env]\nFOO = \"bar\"\n".to_vec();
        let files = vec![
            (".config/mise/config.toml".to_string(), body.clone()),
            (".mise.toml".to_string(), body.clone()),
        ];

        let binds = stage_files(&stage, &files).unwrap();
        assert_eq!(binds.len(), 2);
        assert_eq!(
            binds[0].dest,
            PathBuf::from("/project/.config/mise/config.toml"),
            "the bind keeps the project-relative shape, or mise reads it at another name"
        );
        assert_eq!(binds[0].src, stage.join(".config/mise/config.toml"));
        assert_eq!(std::fs::read(&binds[0].src).unwrap(), body);
        assert_eq!(
            std::fs::metadata(&binds[0].src)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        // The directories staging had to invent are owner-only too: they hold the same bytes.
        assert_eq!(
            std::fs::metadata(stage.join(".config/mise"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
        // The temp sibling is renamed away, never left beside the file it wrote.
        let leftovers: Vec<_> = std::fs::read_dir(stage.join(".config/mise"))
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.file_name())
            .filter(|n| n.to_string_lossy().contains(".tmp"))
            .collect();
        assert!(
            leftovers.is_empty(),
            "temp files left behind: {leftovers:?}"
        );
    }
}

/// Provisioning and running real mise needs a real nix, a real bwrap, and a
/// capability-bearing user namespace, so this is an integration check: it skips
/// (does not fail) where any is absent, and otherwise proves mise runs from sbx's
/// own store, hermetically, writing only into sbx's data directory.
#[cfg(test)]
mod run_tests {
    use super::*;
    use crate::testutil::TmpDir;

    #[test]
    fn runs_mise_from_sbx_store_hermetically_and_writes_only_into_sbx_data() {
        let Some(nix) = store::resolve_nix(None) else {
            skip_incapable!("skipping mise run: no nix on PATH");
            return;
        };
        let Some(bwrap) = crate::pathfind::find_on_path("bwrap") else {
            skip_incapable!("skipping mise run: no bwrap on PATH");
            return;
        };
        if !matches!(crate::probe_userns(), crate::Userns::Ok) {
            skip_incapable!("skipping mise run: no capability-bearing user namespace");
            return;
        }

        let base = TmpDir::new();
        let layout = Layout::under(&base.join("sbx"));
        let nixpkgs = store::LockTarget::global(&layout, None)
            .resolve(&nix, &layout)
            .expect("resolve the global channel");

        // the engine is provisioned into sbx's own store, never the host's mise
        let mise_bin = bin(&provision_engine(&nix, &layout, &nixpkgs).expect("provision mise"));
        assert!(
            mise_bin.starts_with("/nix/store") && mise_bin.ends_with("bin/mise"),
            "not a logical mise path: {}",
            mise_bin.display()
        );
        assert!(
            store::physical_path(&layout, &mise_bin).exists(),
            "mise missing from sbx's store: {}",
            mise_bin.display()
        );
        // it is rooted per channel revision, so a store GC cannot collect it
        let rev_root = layout
            .data_dir()
            .join("gcroots/mise")
            .join(store::revision_of(&nixpkgs));
        assert!(rev_root.is_dir(), "per-revision mise gcroot missing");

        // run `mise --version` from sbx's store, hermetic and offline
        let mut cmd = command(
            &bwrap,
            &layout,
            &mise_bin,
            &[],
            &[OsString::from("--version")],
            &crate::sandbox::cgroup::Limits::default(),
            "demo-app-mise",
        )
        .expect("build the mise command")
        .into_command();
        let out = cmd.output().expect("run mise");
        assert!(
            out.status.success(),
            "mise --version failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        // mise prints its version (e.g. `2026.6.0 linux-x64 …`); a leading digit is
        // enough to prove the real engine ran without pinning an exact version
        let version = String::from_utf8_lossy(&out.stdout);
        assert!(
            version
                .trim()
                .chars()
                .next()
                .is_some_and(|c| c.is_ascii_digit()),
            "unexpected mise --version output: {version:?}"
        );
        // the driver runs clean: offline (no network self-check warning) and with a
        // valid working directory (no bubblewrap cwd warning)
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            !stderr.contains("VERSION attempt"),
            "mise reached the network despite the offline driver: {stderr}"
        );
        assert!(
            !stderr.contains("current working directory"),
            "the driver left the working directory unpinned: {stderr}"
        );

        // host-write hygiene: mise's writes landed in sbx's private home, and that
        // home is the only writable mount (asserted structurally above), so nothing
        // touched the user's real mise state
        assert!(
            home_dir(&layout).join("data").exists() || home_dir(&layout).join("cache").exists(),
            "mise wrote nothing into sbx's private home"
        );
    }

    #[test]
    fn resolve_env_maps_authorized_env_and_ignores_unauthorized_siblings() {
        let Some(nix) = store::resolve_nix(None) else {
            skip_incapable!("skipping mise resolve_env: no nix on PATH");
            return;
        };
        let Some(bwrap) = crate::pathfind::find_on_path("bwrap") else {
            skip_incapable!("skipping mise resolve_env: no bwrap on PATH");
            return;
        };
        if !matches!(crate::probe_userns(), crate::Userns::Ok) {
            skip_incapable!("skipping mise resolve_env: no capability-bearing user namespace");
            return;
        }

        let base = TmpDir::new();
        let layout = Layout::under(&base.join("sbx"));
        let nixpkgs = store::LockTarget::global(&layout, None)
            .resolve(&nix, &layout)
            .expect("resolve the global channel");
        let mise_bin = bin(&provision_engine(&nix, &layout, &nixpkgs).expect("provision mise"));

        // a project whose authorized same-directory files declare `[env]`: the
        // canonical `.mise.toml` and the local override `mise.local.toml` (both in the
        // trust-hashed set). Beside them, a PARENT-directory `mise.toml` — which mise
        // discovers by walking up from the working directory, but which the trust gate
        // never hashes, anchored as it is on the project root. So it must never reach
        // resolution: the project is nested under a parent that carries one.
        let parent = TmpDir::new();
        let proj = parent.join("project");
        std::fs::create_dir(&proj).unwrap();
        std::fs::write(proj.join(".sbx.toml"), b"").unwrap();
        std::fs::write(
            proj.join(".mise.toml"),
            b"[env]\nFOO = \"bar\"\nGREETING = \"hello world\"\n",
        )
        .unwrap();
        std::fs::write(
            proj.join("mise.local.toml"),
            b"[env]\nLOCAL_VAR = \"from-local\"\n",
        )
        .unwrap();
        std::fs::write(parent.join("mise.toml"), b"[env]\nSNUCK = \"nope\"\n").unwrap();

        // the trust-hashed set is exactly the same-directory files — it includes the
        // local override (now honored) and excludes the parent-directory config
        let files = crate::trust::mise_inputs_for(&proj.join(".sbx.toml"), &[])
            .expect("read the authorized mise files");
        let names: Vec<&str> = files.iter().map(|(n, _)| n.as_str()).collect();
        assert!(
            names.contains(&"mise.local.toml") && names.contains(&".mise.toml"),
            "the local override and canonical config must both be authorized: {names:?}"
        );

        let stage = layout.data_dir().join("mise-stage");
        let env = resolve_env(
            &bwrap,
            &layout,
            &mise_bin,
            &files,
            &stage,
            &crate::sandbox::cgroup::Limits::default(),
            "demo-app",
        )
        .expect("resolve mise [env] (config bound read-only)");

        let get = |k: &str| env.iter().find(|(n, _)| n == k).map(|(_, v)| v.as_str());
        // happy path: the authorized `[env]` entries are mapped, from both the
        // canonical config and the now-honored local override...
        assert_eq!(get("FOO"), Some("bar"));
        assert_eq!(get("GREETING"), Some("hello world"));
        assert_eq!(
            get("LOCAL_VAR"),
            Some("from-local"),
            "the local override is in the widened set, so its [env] is mapped"
        );
        // ...the parent-directory config's var never reached resolution (the mount
        // layout binds only the project's own files, not what mise would walk up to)...
        assert_eq!(
            get("SNUCK"),
            None,
            "a parent-directory mise file must not contribute env"
        );
        // ...and mise's echoed PATH is dropped (it carries no source), so the
        // sandbox's own PATH is left intact.
        assert_eq!(get("PATH"), None, "mise's echoed PATH must not be mapped");
    }
}

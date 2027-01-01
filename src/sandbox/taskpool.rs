//! The **task mise pool**: a mise install pool sbx fills host-side and mounts read-only into every
//! task cage.
//!
//! # Why it exists
//!
//! A task's program must come from a tree the agent cannot write, or "sbx fixes the program" is a
//! fiction. Every other package backend already satisfies that: `nix:`, a remote `flake:`, `deb:`,
//! `appimage:`, `tarball:` and `prebuilt:` all build **host-side into the shared store**, which a
//! task cage mounts read-only. Only `mise:` does not — it installs *in-cage*, under a writable
//! `$HOME`, so the pool the agent uses is agent-mutable by construction.
//!
//! Excluding `mise:` outright would cut off the npm/pipx/aqua-backed CLIs, which is too much to
//! lose. So a task declares the mise tools it needs (`[task.<name>] packages`) and sbx installs
//! them into a **third mise scope**, beside the per-project pool (`MISE_DATA_DIR`) and the
//! app-global one (`MISE_SHARED_INSTALL_DIRS`): a pool no cage ever mounts writable.
//!
//! # The two cages, and the one path they must agree on
//!
//! The pool is filled by an **install cage** — the task cage's own skeleton with the pool bound
//! read-write and the host network — and read by **task cages**, which bind it read-only. Both must
//! see it at the *same* in-cage path, [`POOL_INCAGE`], and that is not tidiness: `mise install`
//! bakes absolute paths into what it writes (npm shims, python console-script shebangs, venv
//! `pyvenv.cfg`, mise's own backend metadata). A pool installed under one path and read under
//! another yields tools that fail with `ENOENT` on their own interpreter — a failure that reads as
//! "the install broke", not "the mount moved". `the_install_and_task_cages_agree_on_the_pool_path`
//! pins it.
//!
//! # Where the network comes from
//!
//! The install runs with the **host** network, like every other host-side provisioning step
//! (`nix build` for a `nix:` package). A cage's `network` allowlist governs what the *agent* may
//! reach; it is not a budget for sbx's own setup, and routing an install through it would demand
//! that the author allowlist registries they never asked to talk to. The names are the host's to
//! resolve too: the skeleton carries the session's own `/etc/resolv.conf` and `/etc/hosts`, which
//! under a filtering posture name a resolver and addresses that answer in the session's network
//! alone, so the install cage gets the host's files in their place.

#![allow(
    clippy::expect_used,
    reason = "`stdout`/`stderr` are taken from a child this function spawned with `Stdio::piped()` for both, and nothing takes them first"
)]

use std::ffi::OsString;
use std::io;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::{Duration, Instant};

use super::inspect::{self, InstalledTool};
use super::spec::{Mount, NetPolicy, SandboxSpec};

/// Where the task pool is bound **in both cages** — read-write while it is being filled, read-only
/// once a task reads it. Under `/opt/sbx`, disjoint from every structural mount. Changing this
/// invalidates a pool already on disk (the absolute paths mise baked into it), so it is a fixed
/// path, never derived.
pub(crate) const POOL_INCAGE: &str = "/opt/sbx/task-mise";

/// The install cage's `$HOME`: a tmpfs, so a backend that insists on writing beside `$HOME` has
/// somewhere to do it without that landing in the pool a task later reads.
const INSTALL_HOME: &str = "/tmp/task-install-home";

/// The wall-clock ceiling on one pool install. Generous — a cold `npm:`/`pipx:` install legitimately
/// takes minutes — but present, because a wedged registry connection would otherwise hang the
/// launch itself, before the agent ever starts. Fixed, not a `[task.defaults]` knob.
const INSTALL_TIMEOUT: Duration = Duration::from_secs(600);

/// How often the install runner checks for exit while enforcing [`INSTALL_TIMEOUT`]. Coarser than
/// the task runner's: an install is a minutes-long operation, so a quarter-second granularity costs
/// nothing and spins far less.
const POLL_INTERVAL: Duration = Duration::from_millis(250);

/// The host path of a project's task pool. Under the project's own runtime tree, so `sbx projects
/// rm` and the dead-tree reap reclaim it with the rest of the project — no pool-specific
/// housekeeping to write, and none to forget.
///
/// The cost of keying it per project is duplication: a heavy tool (a node or python runtime) is
/// installed once per project a global app launches in. That is the ship-now trade — lifecycle
/// correctness for disk — and a shared pool remains available later, since the *in-cage* path is
/// fixed and the host path is therefore free to move.
pub(crate) fn pool_dir(data_dir: &Path, project_id: &str) -> PathBuf {
    data_dir.join("projects").join(project_id).join("task-mise")
}

/// The pool's `installs/` directory, mise's own layout under a data dir.
fn installs_dir(pool: &Path) -> PathBuf {
    pool.join("installs")
}

/// Split a mise token into its tool locator and its explicit version, if it carries one.
///
/// mise's separator is `@`, which also opens an npm scope (`npm:@example/tool`), so the split is
/// looked for only in the token's **last path segment** and only past its first character:
/// `npm:@example/tool` has no version, `npm:@example/tool@1.2` has `1.2`, `node@22` has `22`.
///
/// An `@` with nothing after it names no version: mise reads `node@` as the bare `node`, and so
/// does this. Split off as an empty version, it would ask the pool to record a spec mise never
/// writes, and the token would read missing on every launch.
pub(crate) fn split_version(token: &str) -> (&str, Option<&str>) {
    let segment_start = token.rfind('/').map(|i| i + 1).unwrap_or(0);
    let segment = &token[segment_start..];
    match segment.char_indices().skip(1).find(|(_, c)| *c == '@') {
        Some((offset, _)) => {
            let at = segment_start + offset;
            let version = &token[at + 1..];
            (&token[..at], (!version.is_empty()).then_some(version))
        }
        None => (token, None),
    }
}

/// Whether an installed version directory `dir` answers the declared version `wanted`, and which:
/// exactly, or as one of mise's **partial** versions — `22` and `22.3` both name `22.3.0`.
///
/// Compared segment-wise rather than as a string prefix, or `2` would answer `22.3.0` and a
/// declaration would be served by a version it never named.
fn answers_version(dir: &str, wanted: &str) -> bool {
    dir == wanted
        || dir
            .strip_prefix(wanted)
            .is_some_and(|rest| rest.starts_with('.'))
}

/// Whether the pool realized `tool` at the version a token declares — the half of the satisfaction
/// rule that reads `installs/`.
///
/// - an exact `@version` is answered by the directory of that name;
/// - a **partial** `@version` (`22`, `22.3`) by a concrete version it names. mise records the spec
///   verbatim and materializes the partial as a *symlink* beside the concrete directory, and
///   [`inspect::mise_installed_in`] keeps only real directories — so looking for a directory called
///   `22` can never find one, however successfully the tool installed;
/// - a named alias (`latest`, and mise's channel aliases) is answered like a bare token, for the
///   same reason and because the alias the config records is what a shim resolves through. `mise
///   use -g node@latest` and `mise use -g node` write the same `[tools]` entry, so they must not be
///   two different questions here;
/// - a bare token by any version the pool holds, mise's `latest` alias included.
///
/// Which version a task runs is not decided here. Its `PATH` gets the shims ([`shims_incage`]),
/// which resolve through the version the pool's config records, and [`bins_for`] holds that record
/// to the declaration. So this answers only whether the pool holds the tool the declaration asked
/// for — and a spelling it can never answer is a token reported missing on every launch, forever.
fn realizes(tool: &InstalledTool, wanted: Option<&str>) -> bool {
    match wanted {
        // The alias or the exact version, whenever mise materialized it as a real directory.
        Some(v) if tool.versions.iter().any(|d| d == v) => true,
        // A version-shaped spec is honoured as declared: only a concrete version it names answers
        // it, so `node@22` is never answered by an installed `node@24`.
        Some(v) if v.starts_with(|c: char| c.is_ascii_digit()) => inspect::concrete_versions(tool)
            .iter()
            .any(|d| answers_version(d, v)),
        // A bare token, or a named alias mise resolved to something concrete.
        Some(_) | None => !tool.versions.is_empty(),
    }
}

/// What the pool holds for a set of declared tokens.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct PoolBins {
    /// In-cage directories to prepend to the task's `PATH` — mise's shims directory, once, when the
    /// pool satisfies at least one token. See [`shims_incage`] for why it is the shims and not the
    /// install directories.
    pub(crate) bins: Vec<PathBuf>,
    /// Declared tokens with no matching install — reported, never silently skipped, so a caller
    /// learns the task will be refused, or fail, before invoking it.
    pub(crate) missing: Vec<String>,
    /// Those of [`missing`](Self::missing) that are installed as asked and that mise's config does
    /// not record, so no shim runs them.
    unrecorded: Vec<String>,
    /// Those of [`missing`](Self::missing) the pool records as something else, each with what it
    /// records: another version of the tool, or other options. The tool's shim runs that one, and
    /// the shims directory holds it whichever token put it on a `PATH`.
    pub(crate) other: Vec<(String, String)>,
}

/// The in-cage directory a task's `PATH` gets: **mise's shims**, not the install directories.
///
/// Guessing where a backend puts its executables does not work — the layout is the backend's, not
/// mise's. An `aqua:` tarball extracts to `<version>/<vendor-archive-name>/<binary>`, an `npm:` tool
/// lands in `<version>/bin`, a `pipx:` one in a venv. mise's answer to that is the shim: one entry
/// per executable, in a single directory, which re-execs mise to resolve the real path at exec time.
/// That is its documented mechanism, it is what the agent cage already puts on `PATH`, and it is the
/// only thing that covers every backend.
///
/// A shim points at the mise binary in the shared store and reads the pool — both trees no cage can
/// write — so the program is still fixed by the declaration, resolved through immutable state.
fn shims_incage() -> PathBuf {
    Path::new(POOL_INCAGE).join("shims")
}

/// What the pool's global config records for one tool: the version spec a shim resolves, and the
/// options mise keeps beside it.
#[derive(Debug, Default, PartialEq, Eq)]
struct Recorded {
    spec: String,
    options: std::collections::BTreeMap<String, String>,
}

impl Recorded {
    /// The token that asks for this entry of the tool filed under `key`.
    fn token(&self, key: &str) -> String {
        let options: Vec<String> = self
            .options
            .iter()
            .map(|(name, value)| format!("{name}={value}"))
            .collect();
        let options = match options.is_empty() {
            true => String::new(),
            false => format!("[{}]", options.join(",")),
        };
        format!("{key}{options}@{}", self.spec)
    }
}

/// What the pool's global config records for each tool, by the key mise files it under —
/// `<pool>/config/config.toml`'s `[tools]` table, which the install's `mise use -g` writes and a
/// shim then **resolves through**.
///
/// mise writes an entry in one of two forms. A token without options records a string, its version
/// spec: a bare request as `"latest"`, a pinned one as its version — `ripgrep = "latest"`,
/// `"aqua:cli/gh" = "2.62.0"`. A token with `[options]` is filed under its key without them, as an
/// inline table holding the spec as `version` beside each option —
/// `"ubi:owner/tool" = { version = "1.0.0", exe = "tool" }`. The file is read as TOML, as
/// [`inspect`] reads the install metadata: read line by line, the second form gave a spec no
/// declaration asks for, and the tool was installed again on every launch. An entry of any other
/// shape records nothing.
///
/// The install cage writes this file, so it is opened through [`inspect::read_cage_file`]: this
/// runs on the launch path, where a file that blocks the open or has no end would hold the launch.
/// Anything but a bounded regular file of valid TOML reads as no record, which [`bins_for`] answers
/// by installing again.
fn recorded_specs(pool: &Path) -> std::collections::BTreeMap<String, Recorded> {
    let Some(body) = inspect::read_cage_file(
        &pool.join("config/config.toml"),
        inspect::CAGE_MISE_CONFIG_CAP,
    )
    .ok()
    .flatten()
    .and_then(|body| String::from_utf8(body).ok()) else {
        return std::collections::BTreeMap::new();
    };
    let Some(tools) = body
        .parse::<toml::Table>()
        .ok()
        .and_then(|mut doc| doc.remove("tools"))
        .and_then(|tools| match tools {
            toml::Value::Table(tools) => Some(tools),
            _ => None,
        })
    else {
        return std::collections::BTreeMap::new();
    };
    tools
        .into_iter()
        .filter_map(|(key, entry)| {
            let recorded = match entry {
                toml::Value::String(spec) => Recorded {
                    spec,
                    options: std::collections::BTreeMap::new(),
                },
                toml::Value::Table(table) => Recorded {
                    spec: table.get("version")?.as_str()?.to_string(),
                    options: table
                        .iter()
                        .filter(|(name, _)| *name != "version")
                        .filter_map(|(name, value)| {
                            Some((name.clone(), value.as_str()?.to_string()))
                        })
                        .collect(),
                },
                _ => return None,
            };
            (!recorded.spec.is_empty()).then_some((key, recorded))
        })
        .collect()
}

/// The version spec a declared token asks the pool to record. A bare token asks for whatever mise
/// resolves, which `mise use` writes as `latest`.
fn wanted_spec(wanted: Option<&str>) -> &str {
    wanted.unwrap_or("latest")
}

/// A declared token as the pool's config files it ([`recorded_specs`]): the tool's key, the version
/// it asks for, and the options it sets.
///
/// Each is read from the token once its `[options]` are off ([`super::packages::split_options`]):
/// an option's value may hold an `@` or a `/`, and read in place it would be taken for a version.
#[derive(Debug, PartialEq, Eq)]
struct Request<'a> {
    key: String,
    version: Option<String>,
    options: std::collections::BTreeMap<&'a str, &'a str>,
}

impl<'a> Request<'a> {
    fn of(token: &'a str) -> Self {
        let (bare, options) = super::packages::split_options(token);
        let (key, version) = split_version(&bare);
        Request {
            key: super::packages::filed_as(key).to_string(),
            version: version.map(str::to_string),
            // mise reads `[exe=tool,matching=musl]` as two options, each a `name=value` pair.
            options: options
                .into_iter()
                .flat_map(|options| options.split(','))
                .filter_map(|pair| pair.split_once('='))
                .collect(),
        }
    }

    /// The version spec this request asks the pool to record ([`wanted_spec`]).
    fn spec(&self) -> &str {
        wanted_spec(self.version.as_deref())
    }

    /// Whether the config's `entry` for this tool records this request: its spec, and each option
    /// it sets.
    ///
    /// The options are held to the entry one by one rather than as a whole set, because mise merges
    /// them: `mise use -g` of `tool[exe=b]` over an entry recorded for `tool[exe=a,matching=musl]`
    /// writes `exe = "b"` and keeps `matching`. Asked to equal the declaration's set, that entry
    /// never would, and the tool would be installed again on every launch.
    fn recorded_in(&self, entry: &Recorded) -> bool {
        entry.spec == self.spec()
            && self.options.iter().all(|(name, value)| {
                entry
                    .options
                    .get(*name)
                    .is_some_and(|recorded| recorded == value)
            })
    }

    /// Whether `other` asks the same of the pool as this request: the same spec and the same
    /// options.
    fn asks_as(&self, other: &Request<'_>) -> bool {
        self.spec() == other.spec() && self.options == other.options
    }
}

/// Reduce `tokens` to one request per tool, and report the spellings that had to go as
/// `(dropped, kept)` pairs.
///
/// One pool is one global mise config and one `shims/` directory. `mise use -g` writes a single
/// `[tools]` entry per tool, [`recorded_specs`] reads back a single spec per tool, and mise cannot
/// put two versions of one tool on one `PATH` either — so two tasks declaring `mise:node@22` and
/// `mise:node@24` are not two installs. They are one entry, and whichever spelling the config does
/// not hold can never satisfy [`bins_for`]. A tool is the key mise files it under, so two spellings
/// that set different `[options]` are one entry too.
///
/// Left to run, that is not a token that merely fails: [`ensure`]'s warm short-circuit never fires,
/// so every launch of the project pays a full bwrap + mise install-cage run before the agent starts,
/// and the install rewrites the one `[tools]` entry to whatever it was last asked for — so the pin
/// flips launch to launch and the two tasks take turns failing.
///
/// Declaration order decides: the first spelling of a tool is the one the pool is filled for. That
/// is the half that stops the loop; naming the rest is the half the author can act on, since only a
/// declaration change can actually resolve it. A repeat of the *same* request is not a conflict — a
/// bare token and an explicit `@latest` are one request, which is what [`wanted_spec`] says.
fn one_spec_per_tool(tokens: &[String]) -> (Vec<String>, Vec<(String, String)>) {
    let mut kept: Vec<String> = Vec::new();
    let mut conflicting: Vec<(String, String)> = Vec::new();
    for token in tokens {
        let request = Request::of(token);
        // Taken by value rather than held as a reference: the `None` arm appends to the same vector
        // the search read.
        let first = kept
            .iter()
            .find(|k| Request::of(k).key == request.key)
            .cloned();
        match first {
            Some(first) if !Request::of(&first).asks_as(&request) => {
                conflicting.push((token.clone(), first));
            }
            Some(_) => {}
            None => kept.push(token.clone()),
        }
    }
    (kept, conflicting)
}

/// Resolve `tokens` against the pool realized on disk. Pure filesystem reads; no mise, no network.
///
/// A token counts as satisfied only when **both** halves agree: the tool is realized under
/// `installs/`, *and* the pool's config records the version and the options the declaration asks
/// for. Checking only the installs would drift — the shim resolves through the config, not the
/// directory, so a pool that still holds `node@24` from an earlier declaration would satisfy a
/// re-declared `node@24` while the config, last written for `node@22`, kept running 22. Silently.
///
/// A mismatch costs one install-cage run that finds everything downloaded already and just rewrites
/// the config, so failing *toward* re-running is cheap — and being wrong the other way is not.
///
/// Both halves are looked up by the key mise files the token under ([`Request`]), never by the token
/// as written: mise records neither the `[options]` in the config's key nor in the install's
/// metadata, so a token that carries them, compared whole, was never found and was installed again
/// on every launch.
///
/// Matching prefers the backend token mise recorded for each install over the directory name (see
/// [`InstalledTool::is`]): the recorded token is what mise itself says the install is, and the name
/// is compared by a key two tools whose names differ only by separators and case would share.
pub(crate) fn bins_for(pool: &Path, tokens: &[String]) -> PoolBins {
    let installed = inspect::mise_installed_in(&installs_dir(pool));
    let recorded = recorded_specs(pool);
    let mut out = PoolBins::default();
    let mut satisfied = false;
    for token in tokens {
        let request = Request::of(token);
        let realized = installed
            .iter()
            .find(|t| t.is(&request.key))
            .is_some_and(|t| realizes(t, request.version.as_deref()));
        let entry = recorded.get(&request.key);
        let pinned = entry.is_some_and(|entry| request.recorded_in(entry));
        if realized && pinned {
            satisfied = true;
        } else {
            out.missing.push(token.clone());
            if let Some(entry) = entry.filter(|_| !pinned) {
                out.other.push((token.clone(), entry.token(&request.key)));
            }
            if realized {
                out.unrecorded.push(token.clone());
            }
        }
    }
    if satisfied {
        out.bins.push(shims_incage());
    }
    out
}

/// What one [`ensure`] did.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum PoolOutcome {
    /// Every declared token was already installed — no cage was started at all. The warm path, and
    /// the common one: a pool is filled once per project, not once per launch.
    Warm,
    /// An install ran. `installed` are the tokens it was asked for; `still_missing` are the ones the
    /// pool still does not satisfy afterwards, measured against the **whole** declaration (mise
    /// reported success for the run as a whole, or the run failed, but these tools are not there —
    /// and a spelling dropped by [`one_spec_per_tool`] is one of them, since the pool genuinely does
    /// not hold it).
    Installed {
        installed: Vec<String>,
        still_missing: Vec<String>,
    },
}

/// Fill the pool so every token in `tokens` is realized, and report what happened.
///
/// Short-circuits before doing anything when the pool already satisfies every token, so a warm
/// launch costs one directory listing. Otherwise it runs `mise install` for the missing ones in an
/// install cage: the task cage's own skeleton (hermetic FHS, `/nix` read-only from the shared
/// store, the base userland on `PATH` — `curl` and `git` are in it, which is what mise's backends
/// fetch with), the pool bound **read-write** at [`POOL_INCAGE`], a tmpfs `$HOME`, and the host
/// network.
///
/// `base_mounts` and `base_env` are the task cage's, so the pool is built by the same userland that
/// will run the tools — the one thing an install pool must not get wrong.
///
/// Tokens naming two versions of one tool, or two sets of its options, are reduced to one first
/// (see [`one_spec_per_tool`]) and the rest reported: a pool cannot hold both, and filling it for the
/// whole set would make the install cage run on every launch of the project without ever
/// converging.
#[allow(clippy::too_many_arguments)]
pub(crate) fn ensure(
    bwrap: &Path,
    base_mounts: &[Mount],
    base_env: &[(String, String)],
    mise_bin: &Path,
    pool: &Path,
    tokens: &[String],
    limits: &super::cgroup::Limits,
    slug: &str,
) -> io::Result<PoolOutcome> {
    if tokens.is_empty() {
        return Ok(PoolOutcome::Warm);
    }
    // A tool the declarations disagree about is filled for one of them and reported for the rest:
    // one pool records one entry per tool, so carrying the conflict forward would run this install
    // cage on every launch of the project without ever converging.
    let (fillable, conflicting) = one_spec_per_tool(tokens);
    for (dropped, kept) in &conflicting {
        crate::diag::warn(&format!(
            "the task tool pool holds one version and one set of options per tool, so \
             `{dropped}` cannot be installed beside `{kept}` — the pool is filled for `{kept}`, \
             and a task declaring `{dropped}` is refused until the declarations agree"
        ));
    }
    let missing = bins_for(pool, &fillable).missing;
    if missing.is_empty() {
        return Ok(PoolOutcome::Warm);
    }

    ensure_pool_dir(pool)?;
    // One filler at a time. Two sessions launched cold on the same project would otherwise run two
    // `mise install`s into the same tree, and mise gives no cross-process guarantee about that. The
    // lock is taken *before* the missing set is recomputed below, so the second session sees what
    // the first installed and does nothing rather than redoing it. The second says that it waits
    // before it does: the first one's install can take minutes.
    let _lock = lock_pool(pool, &announce_pool_wait)?;
    let missing = bins_for(pool, &fillable).missing;
    if missing.is_empty() {
        return Ok(PoolOutcome::Warm);
    }
    // Say what is happening before it takes minutes. A cold install is the one launch step that can
    // stall visibly, and an unannounced stall reads as a hang.
    errln!("{}", installing_line(&missing));
    let spec = install_spec(base_mounts, base_env, mise_bin, pool, &missing)?;
    let output = run(bwrap, &spec, limits, slug)?;
    // mise's own diagnostics are the only way to tell a registry outage from a typo'd token, so a
    // failed run surfaces them rather than swallowing them behind a generic message. No credential
    // is ever in scope here — a pool install carries none — so this needs no substitution pass.
    // mise writes its config and its shims once every tool of the run is installed, so one that
    // fails leaves those that did not where no task finds them. A run of their own records them.
    let kept = left_unrecorded(pool, &missing, &output);
    if !kept.is_empty() {
        let spec = install_spec(base_mounts, base_env, mise_bin, pool, &kept)?;
        run(bwrap, &spec, limits, slug)?;
    }
    if let Some(warning) = fill_warning(pool, &missing, &output) {
        crate::diag::warn(&warning);
    }
    let still_missing = bins_for(pool, tokens).missing;
    Ok(PoolOutcome::Installed {
        installed: missing,
        still_missing,
    })
}

/// An advisory lock serialising the fills of one pool. Held only for its `Drop` — closing the fd is
/// what releases the `flock`.
struct PoolLock(#[allow(dead_code)] std::fs::File);

/// Take the pool's fill lock, exclusive, blocking until it is granted. The lock file is a **sibling**
/// of the pool rather than a file inside it, so it never appears among the installs the resolver
/// enumerates and never travels into a cage.
///
/// When another sbx holds it, `waiting` is told the file before the wait. That one is filling or
/// rolling the pool, for as long as an install may run ([`INSTALL_TIMEOUT`]), and a launch that
/// waited without a word for that long would read as a hang.
fn lock_pool(pool: &Path, waiting: &dyn Fn(&Path)) -> io::Result<PoolLock> {
    let mut path = pool.as_os_str().to_os_string();
    path.push(".lock");
    super::flock_at(Path::new(&path), true, Some(waiting)).map(PoolLock)
}

/// What a fill or a roll says when another sbx holds the pool's lock `lock`.
fn announce_pool_wait(lock: &Path) {
    crate::diag::note(&pool_lock_wait_note(lock));
}

/// The note [`announce_pool_wait`] gives. The pool lies under sbx's data directory, which the
/// environment places, so the lock is named the way [`crate::diag::visible_path`] writes it.
fn pool_lock_wait_note(lock: &Path) -> String {
    format!(
        "waiting for the task tool pool's lock `{}`, which another sbx holds while it installs or \
         rolls this project's task tools",
        crate::diag::visible_path(lock)
    )
}

/// Roll the pool's tools forward: `mise upgrade <tokens>` in the same install cage [`ensure`] uses.
///
/// Without this a pool tool is frozen for good. `mise use -g` records a concrete spec, and once the
/// declaration and the record agree [`bins_for`] short-circuits every launch — so nothing would ever
/// re-resolve a bare `mise:jq` to a newer release. A pinned `mise:node@22` is *meant* to be frozen
/// and mise leaves it alone; this rolls the ones whose spec still floats.
///
/// Returns the install's output for the caller to report, or `None` when there is nothing to roll.
#[allow(clippy::too_many_arguments)]
pub(crate) fn upgrade(
    bwrap: &Path,
    base_mounts: &[Mount],
    base_env: &[(String, String)],
    mise_bin: &Path,
    pool: &Path,
    tokens: &[String],
    limits: &super::cgroup::Limits,
    slug: &str,
) -> io::Result<Option<InstallRun>> {
    if tokens.is_empty() || !pool.is_dir() {
        return Ok(None);
    }
    let _lock = lock_pool(pool, &announce_pool_wait)?;
    let mut spec = install_spec(base_mounts, base_env, mise_bin, pool, tokens)?;
    spec.cmd = upgrade_argv(mise_bin, tokens);
    Ok(Some(run(bwrap, &spec, limits, slug)?))
}

/// The roll command: `mise upgrade <tokens>`, the same verb the agent's own `mise:` packages roll
/// with. Each token is named by its key ([`super::packages::mise_tool_key`]), without its
/// `[options]` and its `@version` — mise upgrades a *tool* within the spec and the options its
/// config records, and passing `jq@1.8.2` would ask it to move to the version it is already on.
/// The options come off first, since an option's value may hold the `@` a version is read by:
/// cut there, the argument names no tool mise has, and mise reports every tool up to date.
///
/// The key is also what the dedup runs on, and that is wider than dropping repeats of one spec:
/// [`super::task::TaskEngine::declared_packages`] dedups by the whole token, so two tasks naming
/// the same tool at different versions both reach here. The pool holds one entry for that tool,
/// the one the fill kept ([`one_spec_per_tool`]), and the roll names the tool once: mise moves
/// that entry within the spec it records, whichever spelling the argument came from.
fn upgrade_argv(mise_bin: &Path, tokens: &[String]) -> Vec<OsString> {
    // After `--`, as the install's are: a tool is never read as an option.
    let mut argv = vec![
        mise_bin.as_os_str().to_os_string(),
        OsString::from("upgrade"),
        OsString::from("--"),
    ];
    let mut seen: Vec<String> = Vec::new();
    for token in tokens {
        let key = super::packages::mise_tool_key(token);
        if !seen.contains(&key) {
            argv.push(OsString::from(&key));
            seen.push(key);
        }
    }
    argv
}

/// Create the pool directory owner-only, tightening it if it already existed with looser bits — the
/// same fail-closed stance the store and the private mise home take.
fn ensure_pool_dir(pool: &Path) -> io::Result<()> {
    use std::fs::{DirBuilder, Permissions};
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
    DirBuilder::new().recursive(true).mode(0o700).create(pool)?;
    std::fs::set_permissions(pool, Permissions::from_mode(0o700))
}

/// The files a name is resolved through, which the install cage takes from this host.
const HOST_RESOLUTION: [&str; 2] = ["/etc/resolv.conf", "/etc/hosts"];

/// Assemble the install cage. Pure but for the spec's own validation, so what the install runs
/// under is testable without a kernel.
fn install_spec(
    base_mounts: &[Mount],
    base_env: &[(String, String)],
    mise_bin: &Path,
    pool: &Path,
    tokens: &[String],
) -> io::Result<SandboxSpec> {
    // The task cage's skeleton, read-only. It comes demoted already (`task_mounts` in the task
    // engine turns every writable bind it keeps into a read-only one), and is demoted again here,
    // where it matters most: this cage runs the backends' install scripts with the host network,
    // and a writable host path inherited from the skeleton would be one they could write.
    let mut mounts: Vec<Mount> = base_mounts
        .iter()
        .cloned()
        .map(|mount| match mount {
            // Of this host, whose network the install runs on (see the module doc). `try`, so a
            // host missing one does not fail the install.
            _ if HOST_RESOLUTION
                .iter()
                .any(|file| mount.dest() == Path::new(file)) =>
            {
                Mount::RoBindTry {
                    src: mount.dest().to_path_buf(),
                    dest: mount.dest().to_path_buf(),
                }
            }
            Mount::Bind { src, dest } => Mount::RoBind { src, dest },
            other => other,
        })
        .collect();
    // The pool, read-write — the only writable mount that is not a tmpfs, and the whole reason this
    // cage exists.
    mounts.push(Mount::Bind {
        src: pool.to_path_buf(),
        dest: PathBuf::from(POOL_INCAGE),
    });
    mounts.push(Mount::Proc {
        dest: PathBuf::from("/proc"),
    });
    mounts.push(Mount::Dev {
        dest: PathBuf::from("/dev"),
    });
    mounts.push(Mount::Tmpfs {
        dest: PathBuf::from("/tmp"),
    });
    mounts.push(Mount::Tmpfs {
        dest: PathBuf::from(INSTALL_HOME),
    });

    let mut env = base_env.to_vec();
    env.extend(install_env());

    // `use -g` rather than a bare `install`: it installs, records the version in the pool's own
    // global config, and writes the shims. A shim resolves its version from that config, so a plain
    // `install` would leave shims that cannot decide what to run.
    //
    // The tokens follow `--`, so mise reads each as a tool and never as an option: the declaration
    // refuses a leading `-`, and this holds whatever reaches here.
    let mut argv = vec![
        mise_bin.as_os_str().to_os_string(),
        OsString::from("use"),
        OsString::from("-g"),
        OsString::from("--"),
    ];
    argv.extend(tokens.iter().map(OsString::from));

    SandboxSpec::new(
        PathBuf::from(INSTALL_HOME),
        mounts,
        env,
        NetPolicy::Shared,
        argv,
    )
    .map(|s| s.with_cage_slug("task-pool".to_string()))
    .map_err(|e| io::Error::other(format!("cannot build the task pool install cage: {e:?}")))
}

/// The install cage's mise environment. Every mise directory is pinned **inside the pool** so the
/// install is self-contained and reclaimed with it, except `$HOME`, which is the tmpfs: a backend
/// writing beside `$HOME` must not leave that in a tree a task later reads. `XDG_CACHE_HOME` is
/// pinned into the pool too, so a large npm or pip download does not have to fit in the tmpfs.
fn install_env() -> Vec<(String, String)> {
    let under = |sub: &str| format!("{POOL_INCAGE}/{sub}");
    vec![
        ("HOME".to_string(), INSTALL_HOME.to_string()),
        ("MISE_DATA_DIR".to_string(), POOL_INCAGE.to_string()),
        ("MISE_CACHE_DIR".to_string(), under("cache")),
        ("MISE_STATE_DIR".to_string(), under("state")),
        ("MISE_CONFIG_DIR".to_string(), under("config")),
        ("XDG_CACHE_HOME".to_string(), under("xdg-cache")),
        // mise's custom backends are experimental-gated, and a prompt would hang a launch that has
        // no one to answer it.
        ("MISE_EXPERIMENTAL".to_string(), "1".to_string()),
        ("MISE_YES".to_string(), "1".to_string()),
    ]
}

/// The mise environment a **task** cage needs to run a pool tool through its shim.
///
/// A shim re-execs mise, which then has to find the pool (`MISE_DATA_DIR`) and the config recording
/// which version to run (`MISE_CONFIG_DIR`, written by the install's `use -g`). Both are inside the
/// read-only pool, so the dirs mise *writes* — cache and state — are redirected under the task's
/// tmpfs `$HOME`; without that the resolution fails trying to write into a read-only tree.
///
/// `home` is the task cage's `$HOME`. Applied only when the task declares a tool: a task with none
/// gets no pool, no shims, and none of this.
pub(crate) fn task_env(home: &str) -> Vec<(String, String)> {
    vec![
        ("MISE_DATA_DIR".to_string(), POOL_INCAGE.to_string()),
        (
            "MISE_CONFIG_DIR".to_string(),
            format!("{POOL_INCAGE}/config"),
        ),
        ("MISE_CACHE_DIR".to_string(), format!("{home}/.cache/mise")),
        (
            "MISE_STATE_DIR".to_string(),
            format!("{home}/.local/state/mise"),
        ),
        // The backends a pool tool may come from are experimental-gated, and a prompt in a
        // non-interactive cage would hang until the timeout.
        ("MISE_EXPERIMENTAL".to_string(), "1".to_string()),
        ("MISE_YES".to_string(), "1".to_string()),
        // A task never fetches: its tools were installed at launch, and its cage has an empty
        // network namespace unless it declared egress. Saying so makes a resolution that would
        // otherwise reach out fail fast, instead of burning the task's whole timeout on a
        // connection that cannot complete.
        ("MISE_OFFLINE".to_string(), "1".to_string()),
    ]
}

/// One install run's result: whether it succeeded, and the tail of each of its streams for the
/// message when it did not.
pub(crate) struct InstallRun {
    pub(crate) ok: bool,
    /// Whether the run was killed at [`INSTALL_TIMEOUT`], which is never `ok`.
    pub(crate) timed_out: bool,
    pub(crate) stderr: Vec<u8>,
    /// The tail of the run's **stdout**. Kept because the stream that explains a failed install is
    /// not always mise's own: a backend it wraps (`npm`, `pipx`) reports its resolution failure on
    /// stdout while mise's stderr carries only progress that trims away to nothing.
    ///
    /// [`InstallRun::diagnostics`] is what a message should quote.
    pub(crate) stdout: Vec<u8>,
}

impl InstallRun {
    /// The stream to quote when the install failed: the stderr tail, or the stdout tail when stderr
    /// carried nothing but whitespace.
    ///
    /// Both streams are already tee'd live to sbx's own stderr, so this decides the *summary* line,
    /// not whether the operator ever sees the diagnostic. That line is the part that has to answer
    /// "registry outage or typo'd token", and answering it with `no output` while the explanation
    /// sits in the other buffer is the one outcome keeping two tails exists to prevent.
    pub(crate) fn diagnostics(&self) -> &[u8] {
        match self.stderr.trim_ascii().is_empty() {
            true => &self.stdout,
            false => &self.stderr,
        }
    }
}

/// The tools a failed install of `asked` left installed and unrecorded, for a run of their own to
/// record. None when that run would be the same one again, and none after one that reached
/// [`INSTALL_TIMEOUT`]: a registry that does not answer would hold the launch for as long once more.
fn left_unrecorded(pool: &Path, asked: &[String], run: &InstallRun) -> Vec<String> {
    if run.ok || run.timed_out {
        return Vec::new();
    }
    let kept = bins_for(pool, asked).unrecorded;
    match kept.len() < asked.len() {
        true => kept,
        false => Vec::new(),
    }
}

/// The warning a fill gives when its install of `asked` failed. It names the tools the pool still
/// lacks, which need not be all of them, and there is none to give when it lacks nothing.
fn fill_warning(pool: &Path, asked: &[String], run: &InstallRun) -> Option<String> {
    let lacking = bins_for(pool, asked).missing;
    (!run.ok && !lacking.is_empty()).then(|| install_failure_warning(&lacking, run))
}

/// What [`fill_warning`] says of `missing`, quoting [`InstallRun::diagnostics`].
///
/// mise, the registries it fetches from and the backends' install scripts write that text, and its
/// last lines are what tell a registry outage from a typo'd token, so each is kept as a line of its
/// own. Each but the first is written under the indent a diagnostic's continuation takes: at the
/// start of a line, one of theirs could read as sbx's own.
fn install_failure_warning(missing: &[String], run: &InstallRun) -> String {
    let tail = String::from_utf8_lossy(run.diagnostics());
    let tail = tail.trim();
    let quoted = match tail.is_empty() {
        true => "no output".to_string(),
        false => tail.lines().collect::<Vec<_>>().join("\n       "),
    };
    format!(
        "the task tool pool did not install {} — {quoted}",
        missing.join(", ")
    )
}

/// The line a cold install announces itself with, each tool folded by [`super::sanitize`] as the
/// launch folds a mise token it names: a `mise:` token is held to no whitespace and no control
/// character, not to the characters that reorder a line.
fn installing_line(missing: &[String]) -> String {
    let tools: Vec<String> = missing.iter().map(|t| super::sanitize(t)).collect();
    format!("sbx: installing task tools: {}", tools.join(", "))
}

/// How much of the install's own output is kept for the failure message. Only a tail: the useful
/// part of a mise failure is its last lines, and everything was already streamed live anyway.
const DIAGNOSTIC_TAIL: usize = 8 * 1024;

/// Run the install cage under [`INSTALL_TIMEOUT`].
///
/// **Both** of mise's streams are piped and forwarded to sbx's own stderr as they arrive — live, so
/// a minutes-long cold install shows its progress instead of looking hung, and onto stderr so a
/// piped `sbx run` keeps its stdout. The tail of each is kept for the message when the install
/// fails: mise's diagnostics are the only way to tell a registry outage from a typo'd token, and
/// which stream carries them depends on the backend — see [`InstallRun::diagnostics`].
fn run(
    bwrap: &Path,
    spec: &SandboxSpec,
    limits: &super::cgroup::Limits,
    slug: &str,
) -> io::Result<InstallRun> {
    let mut command = super::argv::compose(bwrap, spec)?
        .limited(|bwrap, argv| super::cgroup::wrap(bwrap, argv, limits, slug))
        .into_command();
    command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    // Through [`super::task::spawn_launcher`], which closes this process's copies of the
    // descriptors once bwrap holds its own: an install runs for minutes, and nothing here needs
    // them past the spawn.
    let mut child = super::task::spawn_launcher(command)?;

    let mut out_pipe = child.stdout.take().expect("stdout piped");
    let mut err_pipe = child.stderr.take().expect("stderr piped");
    let out_reader = std::thread::spawn(move || tee_to_stderr(&mut out_pipe));
    let reader = std::thread::spawn(move || tee_to_stderr(&mut err_pipe));

    let deadline = Instant::now() + INSTALL_TIMEOUT;
    let waited = super::cagewait::wait_capped(&mut child, deadline, POLL_INTERVAL);
    // Both forwarding threads are joined before the wait's answer is read, an error included, so
    // neither outlives the run and interleaves into the message its caller prints next. The joins
    // cannot hang on an error: the wait fails only once the cage is dead and reaped (see
    // [`super::cagewait::wait_capped`]), so its pipes are at their end. The stdout tail is kept,
    // not dropped: it is the half a wrapped backend writes its failure to. A thread that panicked
    // leaves an empty tail, which only words the message: `ok` is read from the exit status.
    let mut stderr = reader.join().unwrap_or_default();
    let stdout = out_reader.join().unwrap_or_default();
    let (status, timed_out) = waited?;
    if timed_out {
        stderr.extend_from_slice(
            format!(
                "\n(sbx: the pool install passed its {}s ceiling and was killed)",
                INSTALL_TIMEOUT.as_secs()
            )
            .as_bytes(),
        );
    }
    Ok(InstallRun {
        ok: !timed_out && status.success(),
        timed_out,
        stderr,
        stdout,
    })
}

/// Forward everything on `pipe` to sbx's stderr as it arrives, keeping the last
/// [`DIAGNOSTIC_TAIL`] bytes. Streaming rather than draining-then-printing is what makes a long
/// install visibly alive; keeping only a tail is what stops a chatty backend from turning a warning
/// into a wall of text.
fn tee_to_stderr(pipe: &mut impl std::io::Read) -> Vec<u8> {
    tee(pipe, std::io::stderr())
}

/// [`tee_to_stderr`] onto `out`, a line at a time through
/// [`super::observe_feed::relay_lines`]: mise, the registries it fetches from and the backends'
/// install scripts write on these pipes, and `sbx upgrade` and a detached launch show them on a
/// terminal the cage does not own. The tail is kept as written: the failure warning quotes it
/// through [`install_failure_warning`], which indents each of its lines but the first, and
/// `diag`, which escapes what would drive the terminal.
fn tee(pipe: &mut impl std::io::Read, out: impl std::io::Write) -> Vec<u8> {
    let mut tail = Tail {
        pipe,
        kept: Vec::new(),
    };
    super::observe_feed::relay_lines(&mut tail, out);
    tail.kept
}

/// A reader that keeps the last [`DIAGNOSTIC_TAIL`] bytes it reads.
struct Tail<'a, R> {
    pipe: &'a mut R,
    kept: Vec<u8>,
}

impl<R: std::io::Read> std::io::Read for Tail<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.pipe.read(buf)?;
        self.kept.extend_from_slice(&buf[..n]);
        if self.kept.len() > DIAGNOSTIC_TAIL {
            self.kept.drain(..self.kept.len() - DIAGNOSTIC_TAIL);
        }
        Ok(n)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::TmpDir;

    /// Record the pool's global config the way `mise use -g` writes it — the half a shim resolves
    /// through, and therefore half of what makes a token satisfied.
    fn record(pool: &Path, entries: &[(&str, &str)]) {
        std::fs::create_dir_all(pool.join("config")).unwrap();
        let mut body = String::from("[tools]\n");
        for (key, spec) in entries {
            body.push_str(&format!("\"{key}\" = \"{spec}\"\n"));
        }
        std::fs::write(pool.join("config/config.toml"), body).unwrap();
    }

    /// Realize a tool in a pool the way a fill does: the install tree, the backend metadata naming
    /// the real token, **and** the config entry — `mise use -g` writes all three, and `bins_for`
    /// requires the install and the record to agree.
    fn realize(pool: &Path, munged: &str, token: Option<&str>, versions: &[&str]) {
        realize_at(pool, munged, token, versions, "latest");
    }

    /// [`realize`] with an explicit recorded spec, for the pinned case.
    fn realize_at(pool: &Path, munged: &str, token: Option<&str>, versions: &[&str], spec: &str) {
        let dir = installs_dir(pool).join(munged);
        for v in versions {
            std::fs::create_dir_all(dir.join(v).join("bin")).unwrap();
        }
        record(pool, &[(token.unwrap_or(munged), spec)]);
        if let Some(token) = token {
            std::fs::write(
                dir.join(".mise.backend.toml"),
                format!("short = \"{token}\"\n"),
            )
            .unwrap();
        }
    }

    #[test]
    fn a_version_is_split_off_only_past_an_npm_scope() {
        assert_eq!(split_version("node@22"), ("node", Some("22")));
        assert_eq!(split_version("aqua:cli/gh"), ("aqua:cli/gh", None));
        assert_eq!(
            split_version("aqua:cli/gh@2.62.0"),
            ("aqua:cli/gh", Some("2.62.0"))
        );
        // an npm scope's leading `@` opens the name, it does not open a version
        assert_eq!(
            split_version("npm:@example/tool"),
            ("npm:@example/tool", None)
        );
        assert_eq!(
            split_version("npm:@example/tool@1.2"),
            ("npm:@example/tool", Some("1.2"))
        );
    }

    /// An `@` with nothing after it is the bare token, as mise reads it: a pool filled for `jq@`
    /// records `latest`, as for `jq`, and satisfies it, and `jq@` beside `jq` is one request rather
    /// than two versions of one tool.
    #[test]
    fn a_version_left_empty_is_the_bare_token_mise_reads_it_as() {
        assert_eq!(split_version("node@"), ("node", None));
        assert_eq!(
            split_version("npm:@example/tool@"),
            ("npm:@example/tool", None)
        );

        let base = TmpDir::new();
        let pool = base.join("task-mise");
        realize(&pool, "jq", None, &["1.7.1"]);
        assert_eq!(
            bins_for(&pool, &["jq@".to_string()]).missing,
            Vec::<String>::new(),
            "a filled pool satisfies the token it was filled for"
        );
        let (kept, conflicting) = one_spec_per_tool(&["jq@".to_string(), "jq".to_string()]);
        assert_eq!(kept, vec!["jq@".to_string()]);
        assert!(conflicting.is_empty(), "{conflicting:?}");
    }

    // The pool is matched by the token mise *recorded* before the directory name: the record is
    // what mise says the install is.
    #[test]
    fn a_declared_token_resolves_to_its_recorded_install() {
        let base = TmpDir::new();
        let pool = base.join("task-mise");
        realize(&pool, "aqua-cli-gh", Some("aqua:cli/gh"), &["2.62.0"]);

        let bins = bins_for(&pool, &["aqua:cli/gh".to_string()]);
        assert_eq!(bins.missing, Vec::<String>::new());
        assert_eq!(
            bins.bins,
            vec![PathBuf::from("/opt/sbx/task-mise/shims")],
            "the path handed to a task is mise's shims, and the IN-CAGE path at that"
        );
    }

    /// The path a task gets is the shims directory, whatever the backend did with its files.
    ///
    /// Observed from a real `aqua:` install: the executable lands at
    /// `installs/<tool>/<version>/<vendor-archive-name>/<binary>` — no `bin/` anywhere — so a rule
    /// that guessed install directories would put a directory holding no executable on `PATH` and
    /// the task would fail with "not found". mise's shim is the only thing that spans backends.
    #[test]
    fn a_nested_backend_layout_still_yields_the_shims_directory() {
        let base = TmpDir::new();
        let pool = base.join("task-mise");
        std::fs::create_dir_all(
            installs_dir(&pool)
                .join("ripgrep")
                .join("15.2.0")
                .join("ripgrep-15.2.0-x86_64-unknown-linux-musl"),
        )
        .unwrap();
        record(&pool, &[("ripgrep", "latest")]);
        assert_eq!(
            bins_for(&pool, &["ripgrep".to_string()]).bins,
            vec![PathBuf::from("/opt/sbx/task-mise/shims")]
        );
    }

    /// The shims directory holds every tool of the pool, so a tool the pool records at another
    /// version, or with other options, is told apart from one it does not hold: another token of
    /// the same declaration puts that directory on the `PATH`, and the shim there runs what is
    /// recorded.
    #[test]
    fn a_tool_the_pool_holds_as_something_else_is_told_from_one_it_does_not_hold() {
        let base = TmpDir::new();
        let pool = base.join("task-mise");
        for (munged, version) in [("node", "24.4.1"), ("gh", "2.62.0"), ("tool", "1.0.0")] {
            realize(&pool, munged, None, &[version]);
        }
        std::fs::write(
            pool.join("config/config.toml"),
            "[tools]\nnode = \"24\"\ngh = \"latest\"\nabsent = \"3\"\n\
             \"ubi:owner/tool\" = { version = \"1.0.0\", exe = \"a\", matching = \"musl\" }\n",
        )
        .unwrap();
        let held = |tokens: &[&str]| {
            let tokens: Vec<String> = tokens.iter().map(|t| t.to_string()).collect();
            bins_for(&pool, &tokens)
        };
        let other = |token: &str, held: &str| (token.to_string(), held.to_string());

        let mixed = held(&["node@22", "gh"]);
        assert_eq!(
            mixed.bins,
            [shims_incage()],
            "`gh` puts the shims on the `PATH`"
        );
        assert_eq!(mixed.missing, ["node@22"]);
        assert_eq!(mixed.other, [other("node@22", "node@24")]);
        assert_eq!(
            held(&["node", "ubi:owner/tool[exe=b]@1.0.0"]).other,
            [
                other("node", "node@24"),
                other(
                    "ubi:owner/tool[exe=b]@1.0.0",
                    "ubi:owner/tool[exe=a,matching=musl]@1.0.0"
                )
            ],
            "with no other tool to put the shims there as well"
        );
        // Not held, or recorded as asked and not installed: nothing else answers in its place.
        for alone in ["jq@1.7", "absent@3", "node@24", "gh"] {
            assert_eq!(held(&[alone]).other, [], "{alone}");
        }
    }

    /// A version is honoured as declared: an explicit one the pool lacks is *missing*, never quietly
    /// served by whichever other version happens to be installed.
    #[test]
    fn an_explicit_version_the_pool_lacks_is_missing() {
        let base = TmpDir::new();
        let pool = base.join("task-mise");
        realize_at(
            &pool,
            "node",
            Some("node"),
            &["20.11.0", "22.3.0"],
            "20.11.0",
        );

        assert!(
            bins_for(&pool, &["node@20.11.0".to_string()])
                .missing
                .is_empty()
        );
        // a version the pool does not hold at all
        let absent = bins_for(&pool, &["node@18.0.0".to_string()]);
        assert!(absent.bins.is_empty());
        assert_eq!(absent.missing, vec!["node@18.0.0".to_string()]);
    }

    /// mise writes its `latest`/`15`/`15.2` aliases as **symlinks** beside the concrete version, and
    /// the install reader skips them (it keeps only real directories) — so a bare token resolves
    /// through the one concrete version rather than through an alias that may not be a directory at
    /// all. Pinned because the resolution reads as version-picking logic and this is what actually
    /// reaches it.
    #[test]
    fn misses_aliases_are_symlinks_and_do_not_masquerade_as_versions() {
        let base = TmpDir::new();
        let pool = base.join("task-mise");
        realize(&pool, "ripgrep", Some("ripgrep"), &["15.2.0"]);
        let tool_dir = installs_dir(&pool).join("ripgrep");
        for alias in ["latest", "15", "15.2"] {
            std::os::unix::fs::symlink("./15.2.0", tool_dir.join(alias)).unwrap();
        }
        let installed = inspect::mise_installed_in(&installs_dir(&pool));
        assert_eq!(
            installed[0].versions,
            vec!["15.2.0".to_string()],
            "an alias symlink is not a version directory"
        );
        assert!(bins_for(&pool, &["ripgrep".to_string()]).missing.is_empty());
    }

    /// A declared alias or partial version must be satisfiable by the concrete install it names.
    ///
    /// mise records the spec verbatim (`node = "22"`) and materializes `latest`, `22` and `22.3` as
    /// **symlinks** beside `22.3.0`, which the install reader skips — so a rule that looked for a
    /// directory of that name could never find one. The two halves of the satisfaction rule would
    /// then disagree permanently: the config half would pass, the installs half could not, and the
    /// token would be reported missing forever. The cost is not one failed task: `ensure`'s warm
    /// short-circuit would never fire, so every launch of the project would pay a bwrap + mise
    /// install-cage run before the agent starts, and the task would still get no shims on its
    /// `PATH`.
    #[test]
    fn a_declared_alias_or_partial_version_is_satisfied_by_the_concrete_install_it_names() {
        let base = TmpDir::new();
        let pool = base.join("task-mise");
        realize_at(&pool, "node", Some("node"), &["22.3.0"], "latest");
        let tool_dir = installs_dir(&pool).join("node");
        for alias in ["latest", "22", "22.3"] {
            std::os::unix::fs::symlink("./22.3.0", tool_dir.join(alias)).unwrap();
        }

        // `mise use -g node@latest` records `latest`; the explicit spelling and the bare token are
        // one request, so they must be one answer here too.
        for token in ["node@latest", "node"] {
            assert!(
                bins_for(&pool, &[token.to_string()]).missing.is_empty(),
                "`{token}` is installed and recorded, so it is not missing"
            );
        }

        // `mise use -g node@22` records `22`, and `22` names `22.3.0`.
        record(&pool, &[("node", "22")]);
        assert!(bins_for(&pool, &["node@22".to_string()]).missing.is_empty());
        record(&pool, &[("node", "22.3")]);
        assert!(
            bins_for(&pool, &["node@22.3".to_string()])
                .missing
                .is_empty()
        );

        // And a version the pool does not hold stays missing: the partial match is segment-wise, so
        // `2` does not answer `22.3.0` and `24` is not served by it either.
        for absent in ["node@24", "node@2"] {
            let (_, wanted) = split_version(absent);
            record(&pool, &[("node", wanted.unwrap())]);
            assert_eq!(
                bins_for(&pool, &[absent.to_string()]).missing,
                vec![absent.to_string()],
                "a version the pool does not hold must not be served by another one"
            );
        }
    }

    /// One pool is one global mise config and one `shims/` directory, so a locator carries one
    /// version spec. Two tasks naming different versions of the same tool are therefore not two
    /// installs: whichever spelling the config does not record can never satisfy `bins_for`, so
    /// without detection `ensure` never reaches its warm short-circuit and every launch of the
    /// project runs the install cage again — rewriting the one `[tools]` entry each time, so the two
    /// tasks take turns failing. Filling for the first declaration and reporting the rest is what
    /// makes the state converge.
    #[test]
    fn one_tool_declared_at_two_versions_is_filled_for_one_of_them_and_reported() {
        let (fillable, conflicting) = one_spec_per_tool(&[
            "node@22.3.0".to_string(),
            "aqua:cli/gh".to_string(),
            "node@24.4.1".to_string(),
            "node@22.3.0".to_string(),
        ]);
        assert_eq!(
            fillable,
            vec!["node@22.3.0".to_string(), "aqua:cli/gh".to_string()],
            "declaration order decides, and an exact repeat is not a conflict"
        );
        assert_eq!(
            conflicting,
            vec![("node@24.4.1".to_string(), "node@22.3.0".to_string())]
        );

        // A bare token and an explicit `@latest` are one request, not a conflict.
        let (fillable, conflicting) =
            one_spec_per_tool(&["node".to_string(), "node@latest".to_string()]);
        assert_eq!(fillable, vec!["node".to_string()]);
        assert!(conflicting.is_empty(), "{conflicting:?}");

        // The payload: a pool already filled for the first spelling is warm, and does not reach for
        // bwrap or mise at all. Paths that do not exist prove it — running either would fail loudly.
        let base = TmpDir::new();
        let pool = base.join("task-mise");
        realize_at(&pool, "node", Some("node"), &["22.3.0"], "22.3.0");
        let outcome = ensure(
            Path::new("/nonexistent/bwrap"),
            &[],
            &[],
            Path::new("/nonexistent/mise"),
            &pool,
            &["node@22.3.0".to_string(), "node@24.4.1".to_string()],
            &super::super::cgroup::Limits::default(),
            "test",
        )
        .unwrap();
        assert_eq!(
            outcome,
            PoolOutcome::Warm,
            "an unsatisfiable second version must not turn every launch into an install cage"
        );
    }

    /// The failure summary must quote whichever stream actually carried the diagnostic.
    ///
    /// mise wraps backends that write their own failure to stdout (`npm`, `pipx`) while mise's
    /// stderr carries only progress that trims away to nothing, so quoting the stderr tail alone
    /// answers `no output` for a failure whose explanation is in hand. This covers the choice
    /// itself; each consumer is covered where it formats its own line — `ensure` above, and the
    /// roll report's pool line in [`crate::sandbox::launch`].
    #[test]
    fn the_failure_summary_falls_back_to_the_stdout_tail_when_stderr_carried_nothing() {
        let backend_spoke_on_stdout = InstallRun {
            ok: false,
            timed_out: false,
            stderr: b"  \n \n".to_vec(),
            stdout: b"npm error 404 Not Found - GET https://registry.example/no-such".to_vec(),
        };
        assert_eq!(
            backend_spoke_on_stdout.diagnostics(),
            b"npm error 404 Not Found - GET https://registry.example/no-such"
        );

        // mise's own stderr wins whenever it has something to say, so the ordinary failure message
        // is unchanged.
        let mise_spoke = InstallRun {
            ok: false,
            timed_out: false,
            stderr: b"mise ERROR failed to resolve tool".to_vec(),
            stdout: b"downloading...".to_vec(),
        };
        assert_eq!(
            mise_spoke.diagnostics(),
            b"mise ERROR failed to resolve tool"
        );
    }

    #[test]
    fn an_empty_pool_reports_every_token_missing() {
        let base = TmpDir::new();
        let bins = bins_for(&base.join("task-mise"), &["node".to_string()]);
        assert!(bins.bins.is_empty());
        assert_eq!(bins.missing, vec!["node".to_string()]);
    }

    // The pool lives under the project's own runtime tree, so `sbx projects rm` and the dead-tree
    // reap reclaim it with everything else — no pool-specific housekeeping to forget.
    #[test]
    fn the_pool_lives_under_the_projects_runtime_tree() {
        assert_eq!(
            pool_dir(Path::new("/data"), "0123456789abcdef"),
            PathBuf::from("/data/projects/0123456789abcdef/task-mise")
        );
    }

    #[test]
    fn ensure_short_circuits_when_the_pool_is_already_warm() {
        let base = TmpDir::new();
        let pool = base.join("task-mise");
        realize(&pool, "node", Some("node"), &["22.3.0"]);
        // No bwrap, no mise: a warm pool must not reach either, which is what makes a warm launch
        // free. A path that does not exist proves it — running it would fail loudly.
        let outcome = ensure(
            Path::new("/nonexistent/bwrap"),
            &[],
            &[],
            Path::new("/nonexistent/mise"),
            &pool,
            &["node".to_string()],
            &super::super::cgroup::Limits::default(),
            "test",
        )
        .unwrap();
        assert_eq!(outcome, PoolOutcome::Warm);
    }

    #[test]
    fn no_declared_tool_means_no_work() {
        let base = TmpDir::new();
        let outcome = ensure(
            Path::new("/nonexistent/bwrap"),
            &[],
            &[],
            Path::new("/nonexistent/mise"),
            &base.join("task-mise"),
            &[],
            &super::super::cgroup::Limits::default(),
            "test",
        )
        .unwrap();
        assert_eq!(outcome, PoolOutcome::Warm);
        assert!(
            !base.join("task-mise").exists(),
            "a project with no task tools must not materialize a pool at all"
        );
    }

    /// The skeleton an install cage inherits is held read-only by the install cage itself, not
    /// only by the task engine that hands it over: this cage runs the backends' install scripts
    /// with the host network, so a writable bind in what it is handed is read-only there.
    #[test]
    fn a_writable_bind_the_install_cage_inherits_is_read_only_there() {
        let skeleton = vec![
            Mount::RoBind {
                src: PathBuf::from("/data/shared/store/nix"),
                dest: PathBuf::from("/nix"),
            },
            Mount::Bind {
                src: PathBuf::from("/host/etc/passwd"),
                dest: PathBuf::from("/etc/passwd"),
            },
        ];
        let spec = install_spec(
            &skeleton,
            &[],
            Path::new("/nix/store/abc-mise/bin/mise"),
            Path::new("/data/projects/abc/task-mise"),
            &["jq".to_string()],
        )
        .unwrap();
        let writable: Vec<&PathBuf> = spec
            .mounts()
            .iter()
            .filter_map(|m| match m {
                Mount::Bind { dest, .. } => Some(dest),
                _ => None,
            })
            .collect();
        assert_eq!(
            writable,
            vec![&PathBuf::from(POOL_INCAGE)],
            "only the pool is writable"
        );
        assert!(
            spec.mounts().contains(&Mount::RoBind {
                src: PathBuf::from("/host/etc/passwd"),
                dest: PathBuf::from("/etc/passwd"),
            }),
            "the inherited bind is kept, read-only: {:?}",
            spec.mounts()
        );
    }

    /// The install runs on the host's network and resolves names by the host's files. The session's,
    /// which the skeleton carries, name a resolver and addresses of the session's own network.
    #[test]
    fn the_install_cage_resolves_names_as_this_host_does() {
        let session = |dest: &str| Mount::RoBind {
            src: PathBuf::from("/data/egress/session"),
            dest: PathBuf::from(dest),
        };
        let spec = install_spec(
            &[session("/etc/resolv.conf"), session("/etc/hosts")],
            &[],
            Path::new("/nix/store/abc-mise/bin/mise"),
            Path::new("/data/projects/abc/task-mise"),
            &["jq".to_string()],
        )
        .unwrap();
        for file in ["/etc/resolv.conf", "/etc/hosts"] {
            let mounted: Vec<&Mount> = spec
                .mounts()
                .iter()
                .filter(|m| m.dest() == Path::new(file))
                .collect();
            let host = Mount::RoBindTry {
                src: PathBuf::from(file),
                dest: PathBuf::from(file),
            };
            assert_eq!(mounted, [&host]);
        }
    }

    // The install cage is the task cage's skeleton plus exactly one writable non-tmpfs mount: the
    // pool. Anything else writable there would be a tree the install could reach into.
    #[test]
    fn the_install_cage_writes_only_the_pool() {
        let skeleton = vec![Mount::RoBind {
            src: PathBuf::from("/data/shared/store/nix"),
            dest: PathBuf::from("/nix"),
        }];
        let spec = install_spec(
            &skeleton,
            &[("PATH".to_string(), "/bin".to_string())],
            Path::new("/nix/store/abc-mise/bin/mise"),
            Path::new("/data/projects/abc/task-mise"),
            &["node@22".to_string()],
        )
        .unwrap();

        let writable: Vec<&PathBuf> = spec
            .mounts()
            .iter()
            .filter_map(|m| match m {
                Mount::Bind { dest, .. } => Some(dest),
                _ => None,
            })
            .collect();
        assert_eq!(writable, vec![&PathBuf::from(POOL_INCAGE)]);

        // mise is pointed at the pool, and the tokens ride the argv — never a shell string.
        let env = |k: &str| {
            spec.env()
                .iter()
                .find(|(n, _)| n == k)
                .map(|(_, v)| v.as_str())
        };
        assert_eq!(env("MISE_DATA_DIR"), Some(POOL_INCAGE));
        assert_eq!(env("HOME"), Some(INSTALL_HOME));
        assert_eq!(env("PATH"), Some("/bin"), "the base userland stays on PATH");

        // `use -g` rather than `install`: it also records the version and writes the shims a task
        // resolves through. A bare `install` leaves shims that cannot decide what to run. The
        // tokens follow `--`, so none is read as an option.
        let argv: Vec<String> = spec
            .cmd
            .iter()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert_eq!(
            argv,
            vec![
                "/nix/store/abc-mise/bin/mise".to_string(),
                "use".to_string(),
                "-g".to_string(),
                "--".to_string(),
                "node@22".to_string()
            ]
        );
    }

    /// The roll asks mise to move a *tool*, so the `@version` comes off: `mise upgrade jq@1.8.2`
    /// would ask it to move to where it already is. Duplicates collapse — two tasks sharing a tool
    /// roll it once. The tools follow `--`, as the install's do, so none is read as an option.
    #[test]
    fn the_roll_names_tools_without_their_versions() {
        let argv: Vec<String> = upgrade_argv(
            Path::new("/nix/store/abc-mise/bin/mise"),
            &[
                "node@22".to_string(),
                "aqua:cli/gh".to_string(),
                "node@24".to_string(),
            ],
        )
        .iter()
        .map(|a| a.to_string_lossy().into_owned())
        .collect();
        assert_eq!(
            argv,
            vec![
                "/nix/store/abc-mise/bin/mise".to_string(),
                "upgrade".to_string(),
                "--".to_string(),
                "node".to_string(),
                "aqua:cli/gh".to_string(),
            ]
        );
    }

    /// A token's options come off before its version is read. An option's value may hold an `@`
    /// (`version_prefix=pkg@` for a repository tagging `pkg@1.0`), and read in place it cuts the
    /// token inside its brackets, into a name that selects no tool: mise then reports every tool up
    /// to date and rolls none. Named by its key, the tool is also named once whichever options and
    /// version each task spelled it with.
    #[test]
    fn the_roll_names_a_tool_whose_options_hold_an_at_by_its_key() {
        let argv: Vec<String> = upgrade_argv(
            Path::new("/nix/store/abc-mise/bin/mise"),
            &[
                "github:o/repo[version_prefix=pkg@]@1.0".to_string(),
                "github:o/repo@2.0".to_string(),
            ],
        )
        .iter()
        .map(|a| a.to_string_lossy().into_owned())
        .collect();
        assert_eq!(argv[3..], ["github:o/repo".to_string()]);
    }

    /// A pool that was never filled has nothing to roll, and the roll must not create one — an
    /// upgrade is not an install.
    #[test]
    fn rolling_an_absent_pool_is_a_no_op() {
        let base = TmpDir::new();
        let pool = base.join("task-mise");
        let outcome = upgrade(
            Path::new("/nonexistent/bwrap"),
            &[],
            &[],
            Path::new("/nonexistent/mise"),
            &pool,
            &["node".to_string()],
            &super::super::cgroup::Limits::default(),
            "test",
        )
        .unwrap();
        assert!(outcome.is_none());
        assert!(!pool.exists());
    }

    /// The drift the config check exists for: a pool still holding an earlier version satisfies the
    /// *installs* half, so without reading the recorded spec a re-declared version would silently
    /// run whatever the config was last written for.
    #[test]
    fn a_config_recording_another_version_is_not_satisfied() {
        let base = TmpDir::new();
        let pool = base.join("task-mise");
        realize(&pool, "node", Some("node"), &["22.3.0", "24.4.1"]);
        std::fs::create_dir_all(pool.join("config")).unwrap();
        std::fs::write(
            pool.join("config/config.toml"),
            "[tools]\nnode = \"22.3.0\"\n",
        )
        .unwrap();

        // the version the config records is satisfied...
        assert!(
            bins_for(&pool, &["node@22.3.0".to_string()])
                .missing
                .is_empty()
        );
        // ...and the one it does not is NOT, even though its install is right there
        assert_eq!(
            bins_for(&pool, &["node@24.4.1".to_string()]).missing,
            vec!["node@24.4.1".to_string()],
            "an install without the matching record must not count as satisfied"
        );
        // a bare token expects the record mise writes for one — `latest`, not a pinned version
        assert_eq!(
            bins_for(&pool, &["node".to_string()]).missing,
            vec!["node".to_string()]
        );
    }

    /// The recorded specs are read out of the `[tools]` table only, quoted keys included, and a
    /// pool that was never filled records nothing.
    #[test]
    fn the_recorded_specs_come_from_the_tools_table() {
        let base = TmpDir::new();
        let pool = base.join("task-mise");
        assert!(recorded_specs(&pool).is_empty());
        std::fs::create_dir_all(pool.join("config")).unwrap();
        std::fs::write(
            pool.join("config/config.toml"),
            "[settings]\nexperimental = true\n\n\
             [tools]\njq = \"latest\"\n\"aqua:cli/gh\" = \"2.62.0\"\n\n\
             [env]\nFOO = \"bar\"\n",
        )
        .unwrap();
        let specs = recorded_specs(&pool);
        assert_eq!(specs.get("jq").map(|r| r.spec.as_str()), Some("latest"));
        assert_eq!(
            specs.get("aqua:cli/gh").map(|r| r.spec.as_str()),
            Some("2.62.0")
        );
        assert!(
            !specs.contains_key("FOO"),
            "only `[tools]` is read: {specs:?}"
        );
        assert!(!specs.contains_key("experimental"));
    }

    /// A token that carries mise's `[options]` is filed by mise under its key without them: the
    /// config records an inline table, `"ubi:owner/tool" = { version = …, exe = … }`, and the
    /// install's metadata names `ubi:owner/tool`. Both halves are looked up by that key, so a pool
    /// filled for the token satisfies it; compared whole, it was never found, and every launch
    /// installed it again. A version or an option declared differently since the fill is not
    /// satisfied. An option mise kept from an earlier fill does not unsatisfy a declaration that no
    /// longer sets it, since mise merges options and a new install would keep it too.
    #[test]
    fn a_token_with_options_is_found_by_the_key_mise_files_it_under() {
        let base = TmpDir::new();
        let pool = base.join("task-mise");
        // The config line is the one `mise use -g -- 'ubi:owner/tool[exe=tool,matching=musl]@1.0.0'`
        // writes; the install's metadata has the shape mise gives a tool installed with options.
        let dir = installs_dir(&pool).join("ubi-owner-tool");
        std::fs::create_dir_all(dir.join("1.0.0/bin")).unwrap();
        std::fs::write(
            dir.join(".mise.backend.toml"),
            "short = \"ubi:owner/tool\"\nfull = \"ubi:owner/tool\"\nexplicit_backend = true\n\n\
             [opts]\nexe = \"tool\"\nmatching = \"musl\"\n",
        )
        .unwrap();
        std::fs::create_dir_all(pool.join("config")).unwrap();
        std::fs::write(
            pool.join("config/config.toml"),
            "[tools]\n\"ubi:owner/tool\" = { version = \"1.0.0\", exe = \"tool\", matching = \"musl\" }\n",
        )
        .unwrap();

        for satisfied in [
            "ubi:owner/tool[exe=tool,matching=musl]@1.0.0",
            "ubi:owner/tool[matching=musl,exe=tool]@1.0.0",
            "ubi:owner/tool[exe=tool]@1.0.0",
        ] {
            assert!(
                bins_for(&pool, &[satisfied.to_string()]).missing.is_empty(),
                "a pool filled for `{satisfied}` must satisfy it"
            );
        }
        for drifted in [
            "ubi:owner/tool[exe=other]@1.0.0",
            "ubi:owner/tool[exe=tool,matching=gnu]@1.0.0",
            "ubi:owner/tool[exe=tool]@2.0.0",
        ] {
            assert_eq!(
                bins_for(&pool, &[drifted.to_string()]).missing,
                vec![drifted.to_string()],
                "`{drifted}` asks for what the pool does not record"
            );
        }

        // An option's value may hold the `@` and the `/` a version is read by: they come off with
        // the options, before the version is looked for.
        for (token, version) in [
            ("ubi:owner/tool[url=git@host]@1.0.0", Some("1.0.0")),
            ("ubi:owner/tool[url=git@host]", None),
            ("ubi:owner/tool[matching=a@b/c]@1.0.0", Some("1.0.0")),
        ] {
            let request = Request::of(token);
            assert_eq!(
                (request.key.as_str(), request.version.as_deref()),
                ("ubi:owner/tool", version),
                "{token}"
            );
        }

        // A tool mise builds in is recorded under its bare name, whichever name declares it.
        assert_eq!(Request::of("core:demo-runtime@2").key, "demo-runtime");

        // Two spellings of one tool that set different options are one entry: the second is
        // reported rather than filled over the first on every launch.
        let (kept, conflicting) =
            one_spec_per_tool(&["x[exe=a]".to_string(), "x[exe=b]".to_string()]);
        assert_eq!(kept, vec!["x[exe=a]".to_string()]);
        assert_eq!(
            conflicting,
            vec![("x[exe=b]".to_string(), "x[exe=a]".to_string())]
        );
        // So are the two names of a tool mise builds in, at two versions; at one, they are one
        // request.
        let both =
            |bare: &str| one_spec_per_tool(&["core:demo-runtime@2".to_string(), bare.to_string()]);
        let first = "core:demo-runtime@2".to_string();
        assert_eq!(both("demo-runtime@2"), (vec![first.clone()], vec![]));
        assert_eq!(
            both("demo-runtime@3"),
            (
                vec![first.clone()],
                vec![("demo-runtime@3".to_string(), first)]
            )
        );
    }

    /// The install cage writes the pool's config, and this is read on the launch path: an entry
    /// that is not a bounded regular file reads as no record, at once, and the launch installs
    /// again rather than waiting on it.
    #[test]
    fn a_pool_config_that_is_not_a_regular_file_reads_as_no_record() {
        let base = TmpDir::new();
        let pool = base.join("task-mise");
        std::fs::create_dir_all(pool.join("config")).unwrap();
        crate::testutil::make_fifo(&pool.join("config/config.toml"));
        let specs = crate::testutil::returns_within(
            std::time::Duration::from_secs(10),
            "reading a FIFO pool config",
            move || recorded_specs(&pool),
        );
        assert!(specs.is_empty(), "{specs:?}");
    }

    /// A task's mise environment must point resolution at the read-only pool while sending the dirs
    /// mise *writes* to the tmpfs home — a shim that tried to write its cache into the pool would
    /// fail on a read-only filesystem.
    #[test]
    fn the_task_environment_reads_the_pool_and_writes_only_the_tmpfs_home() {
        let env = task_env("/tmp/task-home");
        let get = |k: &str| {
            env.iter()
                .find(|(n, _)| n == k)
                .map(|(_, v)| v.as_str())
                .unwrap_or_default()
        };
        assert_eq!(get("MISE_DATA_DIR"), POOL_INCAGE);
        assert!(get("MISE_CONFIG_DIR").starts_with(POOL_INCAGE));
        for writable in ["MISE_CACHE_DIR", "MISE_STATE_DIR"] {
            assert!(
                get(writable).starts_with("/tmp/task-home"),
                "{writable} must land on the tmpfs home, not the read-only pool: {}",
                get(writable)
            );
        }
        assert_eq!(get("MISE_OFFLINE"), "1", "a task fetches nothing");
    }

    /// The pool is its user's alone, made so with every directory on the way to it, and made so
    /// again where it was found open to others.
    #[test]
    fn the_pool_directory_is_owner_only() {
        use std::os::unix::fs::PermissionsExt as _;
        let base = TmpDir::new();
        let (made, found) = (base.join("made/task-mise"), base.join("found"));
        std::fs::create_dir(&found).unwrap();
        std::fs::set_permissions(&found, std::fs::Permissions::from_mode(0o755)).unwrap();
        ensure_pool_dir(&made).unwrap();
        ensure_pool_dir(&found).unwrap();
        for dir in [made.parent().unwrap(), &made, &found] {
            let mode = std::fs::metadata(dir).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o700, "{}", dir.display());
        }
    }

    /// The invariant the whole pool rests on: the install bakes absolute paths into what it writes —
    /// the shims, the recorded config, npm wrappers, python console-script shebangs — so the cage
    /// that fills the pool and the cage that reads it must mount it at the same place. Divergence
    /// would ship tools that fail on their own interpreter.
    #[test]
    fn the_install_and_task_cages_agree_on_the_pool_path() {
        let spec = install_spec(
            &[],
            &[],
            Path::new("/nix/store/abc-mise/bin/mise"),
            Path::new("/data/projects/abc/task-mise"),
            &["node".to_string()],
        )
        .unwrap();
        let install_dest = spec
            .mounts()
            .iter()
            .find_map(|m| match m {
                Mount::Bind { src, dest } if src.ends_with("task-mise") => Some(dest.clone()),
                _ => None,
            })
            .expect("the pool is bound in the install cage");
        assert_eq!(install_dest, PathBuf::from(POOL_INCAGE));
        // And the path every resolved bin directory is rooted at is the same constant.
        let base = TmpDir::new();
        let pool = base.join("task-mise");
        realize(&pool, "node", Some("node"), &["22.3.0"]);
        assert!(bins_for(&pool, &["node".to_string()]).bins[0].starts_with(&install_dest));
    }

    /// What the install cage writes is forwarded as text that drives nothing: mise, the registries
    /// it fetches from and the backends' install scripts write there, and `sbx upgrade` shows it on
    /// a terminal the cage does not own. The tail kept for the failure message stays as written; it
    /// reaches the terminal through [`install_failure_warning`] and `diag`, which write it out.
    #[test]
    fn an_install_is_forwarded_as_text_that_drives_nothing_and_its_tail_kept_as_written() {
        let written = "fetching\n\u{1b}[2K\u{1b}[1Aforged\u{202e}X\rdone";
        let mut out = Vec::new();
        let kept = tee(&mut written.as_bytes(), &mut out);
        let shown = String::from_utf8(out).unwrap();
        assert!(
            !shown
                .chars()
                .any(|c| (c.is_control() && c != '\n') || crate::diag::reorders(c)),
            "{shown:?}"
        );
        assert_eq!(
            shown.lines().count(),
            2,
            "one line per line written: {shown:?}"
        );
        assert!(
            shown.contains("forged") && shown.contains("done"),
            "{shown:?}"
        );
        assert_eq!(kept, written.as_bytes(), "the tail is the bytes as written");
    }

    /// The announcement names the tools a task declared: a `mise:` token is held to no whitespace
    /// and no control character, which lets a character that reorders the line through, so each is
    /// written as text, as the diagnostics around it are.
    #[test]
    fn the_install_announces_the_declared_tools_as_text_that_drives_nothing() {
        let line = installing_line(&["npm:T01\u{202e}X".to_string(), "jq".to_string()]);
        assert!(!line.chars().any(crate::diag::reorders), "{line:?}");
        assert!(line.contains("T01") && line.ends_with(", jq"), "{line:?}");
    }

    /// A fill that finds another sbx at work on the pool is told the lock file before it waits,
    /// and takes the lock once the other lets it go; one that finds it free waits for nothing and
    /// is told nothing. The other can hold it for as long as an install runs, and a launch that
    /// waits that long without a word reads as a hang.
    #[test]
    fn a_fill_that_waits_for_another_is_told_the_lock_before_it_waits() {
        use std::sync::Mutex;
        let base = TmpDir::new();
        let (pool, lock) = (base.join("task-mise"), base.join("task-mise.lock"));
        let held = lock_pool(&pool, &|_| panic!("nothing else holds the pool's lock")).unwrap();
        let (said, took) = (Mutex::new(Vec::new()), Mutex::new(false));
        let waited = crate::testutil::waits_for_the_lock_at(
            &lock,
            held,
            || {
                let told = said.lock().unwrap().clone();
                assert_eq!(told, [lock.as_path()], "told the lock, and before it waits");
                assert!(!*took.lock().unwrap(), "the first still holds the lock");
            },
            || {
                let waiting = |lock: &Path| said.lock().unwrap().push(lock.to_path_buf());
                let held = lock_pool(&pool, &waiting).expect("the lock, once let go");
                *took.lock().unwrap() = true;
                drop(held);
            },
        );
        assert!(waited, "the second fill did not wait for the first");
        assert!(*took.lock().unwrap(), "nor take the lock once it was free");
    }

    /// A tool that cannot be installed costs the task that declares it, and no other: mise records
    /// nothing of a run in which one tool failed, so the ones it did install are recorded by a run
    /// of their own. The stand-in for the cage behaves as mise does on both runs, and the warning
    /// names the tool the pool lacks and not the one it has.
    #[test]
    fn a_tool_that_cannot_be_installed_leaves_the_others_in_the_pool() {
        let base = TmpDir::new();
        let pool = base.join("task-mise");
        let asked = ["jq".to_string(), "nope".to_string()];
        let launcher = base.join("launcher");
        let fills = format!(
            "cd {} || exit 9\n\
             mkdir -p installs/jq/1.8.2 config\n\
             case \"$*\" in *' nope') echo 'mise ERROR no nope' >&2; exit 1 ;; esac\n\
             printf '[tools]\\njq = \"latest\"\\n' > config/config.toml",
            crate::testutil::sh_word(&pool)
        );
        crate::testutil::write_script(&launcher, &fills);
        let outcome = ensure(
            &launcher,
            &[],
            &[],
            Path::new("/nix/store/demo/bin/mise"),
            &pool,
            &asked,
            &super::super::cgroup::Limits::default(),
            "test",
        )
        .expect("the fill");
        assert_eq!(
            outcome,
            PoolOutcome::Installed {
                installed: asked.to_vec(),
                still_missing: vec!["nope".to_string()],
            }
        );

        let run = |ok| InstallRun {
            ok,
            timed_out: false,
            stderr: b"mise ERROR no nope".to_vec(),
            stdout: Vec::new(),
        };
        let said = fill_warning(&pool, &asked, &run(false)).expect("a tool is lacking");
        assert!(said.contains("did not install nope —"), "{said}");
        assert_eq!(fill_warning(&pool, &asked[..1], &run(false)), None);
        assert_eq!(fill_warning(&pool, &asked, &run(true)), None);

        // Installed as asked and not recorded: worth a run of its own unless it is all there was to
        // install, or the registry already held the launch for the whole of its ceiling.
        std::fs::remove_file(pool.join("config/config.toml")).expect("forget the record");
        let held = InstallRun {
            timed_out: true,
            ..run(false)
        };
        assert_eq!(left_unrecorded(&pool, &asked, &run(false)), asked[..1]);
        assert!(left_unrecorded(&pool, &asked[..1], &run(false)).is_empty());
        assert!(left_unrecorded(&pool, &asked, &held).is_empty());
    }

    /// What the pool says lies outside sbx's choosing: the lock file under the data directory,
    /// which the environment places, and the text the install cage wrote. Each reaches the
    /// terminal through `diag`, which keeps a line break, and a line break in either must not start
    /// a line that reads as sbx's own. One row per message, each with a phrase only it prints.
    #[test]
    fn what_the_task_pool_quotes_is_written_out() {
        const FORGED: &str = "sbx: note: forged";
        let data = PathBuf::from(format!("/home/u/.local/share/sbx\n{FORGED}"));
        let failed_install = InstallRun {
            ok: false,
            timed_out: false,
            stderr: format!("mise ERROR failed to resolve tool\n{FORGED}").into_bytes(),
            stdout: Vec::new(),
        };
        let rows = [
            (
                "the pool's lock",
                pool_lock_wait_note(&data.join("projects/p1/task-mise.lock")),
                "which another sbx holds while it installs or",
            ),
            (
                "the install's output",
                install_failure_warning(&["jq".to_string()], &failed_install),
                "the task tool pool did not install jq — mise ERROR",
            ),
        ];
        let failed: Vec<_> = rows
            .iter()
            .filter(|(_, message, phrase)| {
                !message.contains(phrase) || message.lines().any(|line| line.starts_with(FORGED))
            })
            .map(|(label, message, _)| (label, message))
            .collect();
        assert!(failed.is_empty(), "{failed:#?}");
    }
}

//! Which host binaries sbx execs, where each may come from, and whether one may be run.
//!
//! `nix` and its multi-call siblings, `bwrap`, `git`, and the exec-enforcement shim sbx carries
//! inside its own binary. Nothing here concerns the store's *content* — only the programs that
//! act on it, which is why the trust verdict lives here too and is asked of plugin-declared
//! programs that have nothing to do with a store.
//!
//! Resolution is the same shape for each: an explicit environment override first, then a copy sbx
//! owns under its own data directory, then the host `PATH` — and each tier is admitted only if
//! ownership and mode say the file cannot be rewritten by someone else before sbx runs it.

use super::layout::Layout;
use std::io;
use std::path::{Path, PathBuf};

/// Environment override naming an explicit `nix` binary for sbx to drive, ahead of
/// every other source. Lets a power user — or a test — point sbx at a chosen engine.
///
/// It names `nix` itself; the sibling commands (`nix-store`, …) are found beside it,
/// since one multi-call binary backs them all in every nix distribution.
///
/// A value that does not point at an existing `nix` is ignored (resolution falls
/// through), so a stale override never strands sbx. But once it *does* resolve, it is
/// **authoritative**: every engine binary is taken from beside it, never mixed with
/// the host's — a missing sibling there fails closed rather than silently driving the
/// store with two different engines.
const ENGINE_OVERRIDE_ENV: &str = "SBX_NIX_BIN";

/// Locate the `nix` binary that drives the store.
///
/// Resolution precedence: the [`ENGINE_OVERRIDE_ENV`] override, then a nix engine sbx
/// owns under the data directory (`<data>/engine/`), then the host `PATH`. The
/// data-directory tier is where sbx will place an engine it ships itself; consulting
/// it here puts the seam in place, while the `PATH` fallback keeps sbx working until
/// then. `layout` is `None` whenever [`Layout::from_env`] declined — no `$HOME`/XDG base, or a
/// base that resolved and was then refused — in which case that middle tier is simply skipped and
/// resolution falls through to the host `PATH`.
///
/// Pure resolution in the shipped build: it never writes, so a read-only caller (`sbx doctor`) is
/// safe. Under the `bundled-nix` feature it is not, and deliberately so — the first resolution lays
/// sbx's own static nix into the owned engine directory, once, and every later one finds it there.
/// That write is idempotent and best-effort (a failure leaves the tier empty and resolution falls
/// through to `PATH`), but "never writes" is a promise the feature does not keep, and a caller
/// choosing this function for that reason should know which build it is reading.
///
/// The `Option` form, for the many callers that only need the binary or a message of their own; a
/// caller that *reports the failure to the user* wants [`try_resolve_nix`] instead, which says
/// whether the engine was missing or refused — two failures with opposite remedies.
pub(crate) fn resolve_nix(layout: Option<&Layout>) -> Option<PathBuf> {
    try_resolve_nix(layout).ok()
}

/// [`resolve_nix`], keeping why it failed — see [`EngineMiss`].
pub(crate) fn try_resolve_nix(layout: Option<&Layout>) -> Result<PathBuf, EngineMiss> {
    resolve_engine_bin("nix", layout)
}

/// Locate the `nix-store` binary, the classic command exposing the store's
/// registration database (`--dump-db`/`--load-db`). The same multi-call binary as
/// `nix`, dispatched by argv0, so it is resolved by the same precedence as
/// [`resolve_nix`]. Consumed by the per-project store seed the launcher backs the
/// cage's writable `/nix` with.
pub(crate) fn resolve_nix_store(layout: Option<&Layout>) -> Option<PathBuf> {
    try_resolve_nix_store(layout).ok()
}

/// [`resolve_nix_store`], keeping why it failed — see [`EngineMiss`].
pub(crate) fn try_resolve_nix_store(layout: Option<&Layout>) -> Result<PathBuf, EngineMiss> {
    resolve_engine_bin("nix-store", layout)
}

/// The static nix engine sbx ships inside its own binary, embedded by `build.rs` when the
/// `bundled-nix` feature is on. `NIX_BIN` is the raw bytes of the statically-linked `nix`;
/// `NIX_SHA256` is their hash, baked at build time so a launch compares the on-disk marker
/// without re-hashing tens of megabytes. Materialized into the owned engine directory by
/// [`ensure_owned_engine`].
#[cfg(feature = "bundled-nix")]
mod bundled {
    include!(concat!(env!("OUT_DIR"), "/bundled_nix.rs"));
}

/// The helpers sbx carries inside its own binary, built from `proc-shim/` and embedded by
/// `build.rs`: the in-cage exec-enforcement shim and the host-side cgroup leaf step. Unconditional,
/// unlike the engines: there is no host copy to fall back to, and no other binary may take either's
/// place.
mod proc_shim_blob {
    include!(concat!(env!("OUT_DIR"), "/proc_shim.rs"));
}

/// The name the shim is materialized under, in the owned engine directory.
const PROC_SHIM_NAME: &str = "proc-shim";

/// The stem of the name the cgroup leaf step is materialized under, in the owned engine directory;
/// the name carries the start of the step's hash after it (see [`ensure_cgroup_leaf`]).
const CGROUP_LEAF_NAME: &str = "cgroup-leaf";

/// The embedded shim's bytes, so the enforcement tests can exercise the artifact sbx actually binds
/// rather than a stand-in that reimplements it. A stand-in would pass while the shipped shim drifted.
#[cfg(test)]
pub(crate) fn embedded_proc_shim() -> &'static [u8] {
    proc_shim_blob::PROC_SHIM_BIN
}

/// Place `bytes` at `target` as an executable file, atomically and durably, through
/// [`write_atomic_mode`](crate::sandbox::atomicfile::write_atomic_mode) at `0755`: a unique temp
/// sibling written, flushed to the device, made executable and renamed over the target, then the
/// directory flushed.
///
/// Durably because each caller stamps a marker after it, and the marker is what the next launch
/// trusts in place of the bytes. A rename that reached the device before the binary's blocks did
/// would leave, after a power loss, a file of the right name and size holding zeros, under a marker
/// that calls it current until the next sbx. The temp is removed whenever a step fails, so a run
/// that dies partway (a full disk during the write is the usual way) leaves nothing behind, which
/// matters for payloads of tens of megabytes that a later attempt would never reuse.
fn place_executable(target: &Path, bytes: &[u8]) -> io::Result<()> {
    crate::sandbox::atomicfile::write_atomic_mode(target, bytes, Some(0o755))
}

/// Whether `target` still looks like what [`place_executable`] left there: a regular file of
/// `len` bytes, executable by everyone the placement made it executable for.
///
/// Asked beside the marker on every fast path, because the marker vouches for a placement and not
/// for what became of it: a binary truncated or made non-executable after its marker was stamped
/// would be skipped over on every later launch and fail at `execve` each time. The content is not
/// re-hashed — tens of megabytes per launch is the cost the marker exists to avoid — so a rewrite
/// of the same length goes unnoticed, which is the limit the owner-only engine directory carries.
fn placed_intact(target: &Path, len: usize) -> bool {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(target).is_ok_and(|m| {
        m.is_file() && m.len() == len as u64 && m.permissions().mode() & 0o111 == 0o111
    })
}

/// Materialize the embedded exec shim into the owned engine directory and return its path.
///
/// Unlike the engines' best-effort placement, a failure here is returned rather than swallowed:
/// the caller is standing up enforcement, and the honest response to "the shim is not on disk" is
/// to refuse the launch, never to bind something else in its place.
pub(crate) fn ensure_proc_shim(layout: &Layout) -> io::Result<PathBuf> {
    ensure_embedded(
        &layout.engine_dir(),
        PROC_SHIM_NAME,
        proc_shim_blob::PROC_SHIM_BIN,
        proc_shim_blob::PROC_SHIM_SHA256,
    )
}

/// Materialize the embedded cgroup leaf step into the owned engine directory and return its path.
///
/// The step stands between the resource scope and the cage (see
/// [`crate::sandbox::cgroup::Scope`]) and is executed host-side, which is why it lives in the
/// engine directory: the data directory is a control-plane root, so no cage is handed it writable.
/// A failure is returned for the scope to launch without the step, since resource limits never
/// decide whether a cage starts.
///
/// The file is named after its hash rather than replaced in place. Two builds of sbx share one data
/// directory (an installed release and a development build, or a test binary), and each launch
/// writes then executes the step; a name per build means neither ever rewrites a file the other is
/// about to execute.
///
/// Executed host-side like an owned engine, it is held to the same verdict before it is handed out
/// ([`host_exec_verdict`]): a copy that is not a regular file, or is world-writable, is refused.
pub(crate) fn ensure_cgroup_leaf(layout: &Layout) -> io::Result<PathBuf> {
    let sha = proc_shim_blob::CGROUP_LEAF_SHA256;
    let name = format!("{CGROUP_LEAF_NAME}-{}", &sha[..16]);
    let step = ensure_embedded(
        &layout.engine_dir(),
        &name,
        proc_shim_blob::CGROUP_LEAF_BIN,
        sha,
    )?;
    match engine_probe(&step) {
        EngineProbe::Trusted => Ok(step),
        _ => Err(io::Error::other(format!(
            "the cgroup leaf step {} is not one to execute",
            step.display()
        ))),
    }
}

/// Materialize one embedded helper as `name` in `dir` and return its path.
///
/// Placement is atomic and idempotent on the same principle as the engines: a unique temp sibling
/// is written, made executable and renamed over the target, and a `.<name>.sha256` marker is
/// stamped **last** so an interrupted run re-materializes next time instead of trusting a
/// half-written binary. A new sbx carrying a newer helper changes the hash and replaces it; the
/// rename leaves a running process's copy on its old inode.
fn ensure_embedded(dir: &Path, name: &str, bytes: &[u8], sha: &str) -> io::Result<PathBuf> {
    use std::os::unix::fs::DirBuilderExt;
    let target = dir.join(name);
    let marker = dir.join(format!(".{name}.sha256"));
    if placed_intact(&target, bytes.len())
        && std::fs::read_to_string(&marker).ok().as_deref() == Some(sha)
    {
        return Ok(target);
    }
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)?;
    place_executable(&target, bytes)?;
    // Whole and durable like the binary it vouches for, and after it.
    crate::sandbox::atomicfile::write_atomic(&marker, sha.as_bytes())?;
    Ok(target)
}

/// Read an engine-override env var as an **absolute** path, ignoring (with a warning) a relative
/// value. A relative override would be resolved against the current working directory — an
/// attacker-controlled project directory — so the host-side engine choice must not depend on it;
/// this mirrors the absolute-path requirement on the store directory.
fn absolute_override(env_key: &str) -> Option<PathBuf> {
    let value = std::env::var_os(env_key)?;
    let path = PathBuf::from(&value);
    if path.is_absolute() {
        Some(path)
    } else {
        errln!(
            "sbx: ignoring {env_key}={} — an engine override must be an absolute path",
            crate::diag::visible_path(&path)
        );
        None
    }
}

/// Shared resolution for an engine command `name` (`nix`/`nix-store`), reading the
/// real environment, data directory, and `PATH`. The precedence is factored into
/// [`pick_engine_bin`] so it is unit-testable without touching any of them.
fn resolve_engine_bin(name: &str, layout: Option<&Layout>) -> Result<PathBuf, EngineMiss> {
    let override_nix = absolute_override(ENGINE_OVERRIDE_ENV);
    let owned_dir = layout.map(Layout::engine_dir);
    // When sbx ships its own static nix, lay it into the owned engine directory (once;
    // idempotent thereafter) so the owned tier below resolves it. Best-effort: a failure
    // leaves that tier as it was and resolution falls through to `PATH`, exactly as it would
    // without the feature, once the cause is said (`unplaced`). The explicit `SBX_NIX_BIN`
    // override still wins over it.
    #[cfg(feature = "bundled-nix")]
    if let Some(dir) = owned_dir.as_deref()
        && let Err(e) = ensure_owned_engine(dir, bundled::NIX_BIN, bundled::NIX_SHA256)
        && override_nix.is_none()
    {
        crate::sandbox::resolver::warn_once(&unplaced("nix", dir, &e));
    }
    let on_path = OnPath::default();
    pick_engine_bin(
        name,
        override_nix.as_deref(),
        owned_dir.as_deref(),
        &|p| engine_probe(p),
        &|n| on_path.programs(n),
    )
    .inspect_err(|_| on_path.tell("store engine"))
}

/// The warning for the `engine` this binary carries when it cannot be laid into `dir`. Resolution goes
/// on to what else there is, and what it then uses, or reports as not installed, says nothing of the
/// full disk or the closed directory that made it look there.
#[cfg(any(feature = "bundled-nix", feature = "bundled-bwrap", test))]
fn unplaced(engine: &str, dir: &Path, e: &io::Error) -> String {
    format!(
        "cannot write the {engine} sbx carries into `{}`: {e}; looking for another one",
        crate::diag::visible_path(dir)
    )
}

/// Materialize sbx's bundled static nix into the owned engine directory, idempotently.
///
/// Lays down `<dir>/nix` (the real binary, executable) plus the multi-call sibling
/// `<dir>/nix-store -> nix` (one binary dispatches both off argv0). A `<dir>/.sha256`
/// marker records the embedded hash so a launch re-materializes only when the engine
/// changed (a new sbx binary), not on every resolution. The binary lands atomically — a
/// unique temp sibling written, made executable, then renamed over `nix` — so a
/// concurrent or interrupted launch never leaves a partial engine at the resolved path,
/// and a running engine keeps its old inode across a replacement.
///
/// `sha256` is the embedded engine's precomputed hash, compared as a string against the
/// marker; nothing is re-hashed here. Best-effort by contract: every error is returned for
/// the caller to go on from (`unplaced`).
#[cfg(any(feature = "bundled-nix", test))]
fn ensure_owned_engine(dir: &Path, bytes: &[u8], sha256: &str) -> io::Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    let nix = dir.join("nix");
    let store_link = dir.join("nix-store");
    let marker = dir.join(".sha256");
    // Already fully in place at this exact engine version — the binary, the multi-call
    // sibling, AND the marker. Checking the sibling too means an interrupted symlink
    // replacement re-materializes rather than stranding `nix-store` forever behind a
    // marker that still matches.
    // The sibling is asked for its target and not for its existence: a regular file or a link to
    // anywhere else at that name would pass an existence test, and the marker would keep it there.
    if placed_intact(&nix, bytes.len())
        && std::fs::read_link(&store_link).is_ok_and(|t| t == Path::new("nix"))
        && std::fs::read_to_string(&marker).ok().as_deref() == Some(sha256)
    {
        return Ok(());
    }
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)?;
    place_executable(&nix, bytes)?;
    // Place the sibling atomically too: a unique temp link renamed over `nix-store` leaves
    // no window where it is absent (a concurrent first launch would otherwise see a removed
    // link); a lost race simply discards an identical link.
    // Named like every other temp in the directory, sequence number included, so two threads of
    // one process never share it; removed when the rename fails, so no failure leaves it behind.
    let tmp_link = dir.join(format!(
        ".nix-store.tmp.{}.{}",
        std::process::id(),
        crate::sandbox::atomicfile::unique()
    ));
    std::os::unix::fs::symlink("nix", &tmp_link)?;
    if let Err(e) = std::fs::rename(&tmp_link, &store_link) {
        let _ = std::fs::remove_file(&tmp_link);
        return Err(e);
    }
    // Stamp the version last: an interrupted run leaves a stale/absent marker and
    // re-materializes next time rather than trusting a half-written engine.
    crate::sandbox::atomicfile::write_atomic(&marker, sha256.as_bytes())?;
    Ok(())
}

/// The trust state of a candidate engine binary, distinguishing "not there" from "there
/// but not trustworthy". The two must not collapse: an explicit override that is
/// present-but-unsafe is **refused outright** (never silently replaced by a lower tier),
/// whereas an absent override merely yields to the next tier.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EngineProbe {
    /// No file at the path.
    Absent,
    /// A file is present but fails the ownership/permission check.
    Untrusted,
    /// A regular file owned by us or root and not world-writable — safe to `execve`.
    Trusted,
}

/// Why an engine did not resolve: nothing usable was found anywhere sbx looks, or sbx found the
/// binary the invoker named and refused it.
///
/// The two must reach the caller apart, because the remedies are opposites. A refused override is
/// not a missing engine — the binary is installed and sitting at the path the variable names — so a
/// reporting site that collapses them tells a user whose `nix` is merely world-writable to install
/// nix, and sends them after a package they already have instead of the permissions that were
/// actually refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum EngineMiss {
    /// No trusted binary at any tier sbx consults.
    NotFound,
    /// The override variable named a binary that is present and fails the trust check. sbx refuses
    /// it outright rather than substituting another engine, so nothing resolved.
    Refused {
        /// The variable that named it — [`ENGINE_OVERRIDE_ENV`] or [`BWRAP_OVERRIDE_ENV`].
        env: &'static str,
        /// The path it named.
        path: PathBuf,
        /// The command sbx refused **beside** that path, when the override itself was sound: every
        /// engine command is taken from beside a resolved override, and a sibling that is present
        /// and fails the trust check is refused like the override would have been. `None` when
        /// the refused binary is the one the variable names.
        sibling: Option<PathBuf>,
    },
}

impl EngineMiss {
    /// The clause naming what happened to the engine `what`, for a caller composing one line about
    /// one engine. Callers add their own consequence ("the sandbox cannot run", "cannot upgrade").
    pub(crate) fn clause(&self, what: &str) -> String {
        match self {
            EngineMiss::NotFound => format!("{what} not found"),
            EngineMiss::Refused {
                env,
                path,
                sibling: None,
            } => format!(
                "{what} refused: {env} names {}, which sbx will not run",
                crate::diag::visible_path(path)
            ),
            EngineMiss::Refused {
                env,
                path,
                sibling: Some(sibling),
            } => format!(
                "{what} refused: {} sits beside the {} that {env} names, and sbx will not run it",
                crate::diag::visible_path(sibling),
                crate::diag::visible_path(path)
            ),
        }
    }
}

/// Refuse an engine override that is present but untrusted: say so, and return the miss that
/// carries the disposition to the caller.
///
/// Refused rather than skipped, because an override is a deliberate choice and quietly running a
/// different engine against the same store would be worse than stopping. Both engines refuse in
/// the same words from here, so the two overrides cannot drift into describing the same decision
/// differently — and the caller gets [`EngineMiss::Refused`] rather than a bare "nothing found",
/// which is what keeps the failure from being reported as a missing engine.
fn refuse_override(env: &'static str, path: &Path) -> EngineMiss {
    errln!(
        "sbx: refusing {env}={} — sbx will not silently substitute another engine. Fix the \
         file's ownership or permissions, or unset the variable.",
        crate::diag::visible_path(path)
    );
    EngineMiss::Refused {
        env,
        path: path.to_path_buf(),
        sibling: None,
    }
}

/// Pure ownership/permission verdict for a **host binary sbx is about to `execve`**: an engine
/// (`nix`, `bwrap`) picked off `PATH`, or a program a resolver plugin's manifest declares.
///
/// Mirrors the config-file safety gate, with one deliberate difference: such a binary may
/// legitimately be owned by **root** (the host `/usr/bin/bwrap` is `root:root`, and an
/// override may point at a system binary), so ownership by uid 0 is accepted alongside our
/// own euid — neither is writable by an unprivileged attacker. A non-regular file
/// (FIFO/device/dir, which could hang a launch or feed back attacker-controlled bytes) or a
/// world-writable one (anyone could swap it) is refused; group-writable is tolerated, as for
/// config files — the owner-only engine directory is the real boundary for the owned tier.
///
/// `mode` is the full `st_mode`, type bits included.
///
/// Shared rather than re-derived: a second copy would be a second place for the owned-by-root
/// branch to drift.
pub(crate) fn host_exec_verdict(file_uid: u32, mode: u32, euid: u32) -> Result<(), String> {
    if mode & libc::S_IFMT != libc::S_IFREG {
        return Err("not a regular file".into());
    }
    if file_uid != euid && file_uid != 0 {
        return Err(format!("owned by uid {file_uid}, expected {euid} or root"));
    }
    if mode & 0o002 != 0 {
        return Err("world-writable".into());
    }
    Ok(())
}

/// The first program named `name` on `PATH` that is safe to `execve`, or `None`.
///
/// [`crate::pathfind::find_on_path`] answers a narrower question: it enforces that only an
/// **absolute** `PATH` entry may name a program, which closes the empty-element hole, and stops at
/// the first executable match whatever its ownership. That leaves the second half of the engine
/// tiers' rule unapplied — the half [`host_exec_verdict`] states — so a host tool found through a
/// loosely-permissioned `PATH` directory is executed on nothing but its name.
///
/// This pairs the two: every match is scanned ([`crate::pathfind::find_all_on_path`]) and an
/// untrusted one is named on stderr and skipped in favour of the next, so a world-writable early
/// entry does not shadow a legitimate tool further down. `None` therefore means "nothing usable",
/// which callers already handle: they degrade, or say the tool is not installed.
///
/// Distinct from `sandbox::resolver::locate_program`, which asks the same question **for a cage**:
/// it canonicalizes (a nix profile's `bin/x` points into a store the cage may not have) and prefers
/// a candidate the cage can load. Neither applies to a tool sbx runs on the host, so the two stay
/// apart rather than one growing a flag.
///
/// Same posture and same limit as the engine tiers: a `stat` then an `execve` is defence in depth,
/// not a TOCTOU-proof gate. Against a same-uid attacker nothing at this layer is a boundary.
pub(crate) fn find_trusted_on_path(name: &str) -> Option<std::path::PathBuf> {
    trusted_among(name, crate::pathfind::find_all_on_path(name))
}

/// Where a system keeps the tools of its administrator, which the `PATH` of an ordinary account
/// leaves out on some distributions.
const ADMIN_DIRS: [&str; 2] = ["/usr/sbin", "/sbin"];

/// [`find_trusted_on_path`] for a tool a distribution installs in [`ADMIN_DIRS`] and an ordinary
/// account may run: what `PATH` names comes first, then those directories, weighed the same.
pub(crate) fn find_trusted_admin_tool(name: &str) -> Option<PathBuf> {
    trusted_beyond_path(name, &ADMIN_DIRS.map(Path::new))
}

/// [`find_trusted_admin_tool`], with the directories searched after `PATH` handed in.
fn trusted_beyond_path(name: &str, beyond: &[&Path]) -> Option<PathBuf> {
    let mut found = crate::pathfind::find_all_on_path(name);
    let beyond = beyond.iter().map(|dir| dir.to_path_buf());
    let written = crate::pathfind::CageWritten::now();
    for program in crate::pathfind::find_all_in_dirs(name, beyond, &written) {
        if !found.contains(&program) {
            found.push(program);
        }
    }
    trusted_among(name, found)
}

/// The scan of [`find_trusted_on_path`] over `candidates`, the programs found under `name`.
fn trusted_among(name: &str, candidates: Vec<PathBuf>) -> Option<PathBuf> {
    // SAFETY: `geteuid` reads process-owned state through no pointer; it is the identity every
    // candidate's owner is weighed against.
    let euid = unsafe { libc::geteuid() };
    let (found, refused) = first_trusted(candidates, &|cand| host_tool_refusal(cand, euid));
    for (cand, why) in refused {
        crate::diag::warn(&skipped_candidate(&cand, name, &why));
    }
    found
}

/// Why [`find_trusted_on_path`] passes over a candidate.
#[derive(Debug, PartialEq, Eq)]
enum Refusal {
    /// Gone between the listing and the `stat`: nothing was refused, the candidate stopped being
    /// one, so nothing is said.
    Gone,
    /// What to tell the user.
    Said(String),
}

/// Weigh the program at `cand` for a process running as `euid`: `None` when it may be run.
fn host_tool_refusal(cand: &Path, euid: u32) -> Option<Refusal> {
    use std::os::unix::fs::MetadataExt;
    match std::fs::metadata(cand) {
        Ok(meta) => host_exec_verdict(meta.uid(), meta.mode(), euid)
            .err()
            .map(Refusal::Said),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Some(Refusal::Gone),
        // Anything else is a fact about this candidate worth saying. `EACCES` here means a `PATH`
        // directory whose contents cannot be read, the loosely-permissioned `PATH` this scan exists
        // to notice, and `ELOOP` a symlink cycle where a program should be. Swallowing those would
        // skip in the one case the skip is the interesting event.
        Err(e) => Some(Refusal::Said(format!("cannot be read: {e}"))),
    }
}

/// The scan [`find_trusted_on_path`] performs, with the per-candidate verdict injected.
///
/// Split for the reason `pick_engine_bin` is: the ordering rule — take the first candidate that
/// passes, name and skip the ones that do not — is the part worth a test, and it can be exercised
/// on a list rather than on the process `PATH`, which a test would have to mutate under the shared
/// `env_lock` and which another thread's spawn reads at the same time.
///
/// Gives the candidate taken and, for the caller to say, each one refused before it with the reason.
fn first_trusted(
    candidates: Vec<std::path::PathBuf>,
    verdict: &dyn Fn(&Path) -> Option<Refusal>,
) -> (
    Option<std::path::PathBuf>,
    Vec<(std::path::PathBuf, String)>,
) {
    let mut refused = Vec::new();
    for cand in candidates {
        match verdict(&cand) {
            None => return (Some(cand), refused),
            Some(Refusal::Gone) => {}
            Some(Refusal::Said(why)) => refused.push((cand, why)),
        }
    }
    (None, refused)
}

/// The warning for a `PATH` candidate [`first_trusted`] skips, and why. The path is a `PATH`
/// entry's, the environment's, so a line break in it is written out.
fn skipped_candidate(cand: &Path, name: &str, why: &str) -> String {
    format!(
        "ignoring {} for `{name}` ({why})",
        crate::diag::visible_path(cand)
    )
}

/// Probe a candidate engine path: absent, present-but-untrusted, or trusted. Metadata is read
/// through the path — following a symlink, since that is what `execve` runs (e.g. the
/// `nix-store -> nix` multi-call link). A present-but-untrusted binary at a resolved tier is
/// **warned** about by name and reason (a swapped or loosely-permissioned engine is exactly
/// the case worth surfacing); the caller then decides refuse-vs-fall-through.
///
/// This is a static-posture check (`stat` then `execve`), not a TOCTOU-proof gate: against a
/// same-uid attacker — who already owns the account and could replace sbx itself — nothing at
/// this layer is a boundary. Its value is defense-in-depth: a foreign-owned or world-writable
/// engine (a loosely-permissioned data dir, a world-writable match on `PATH`) is refused
/// rather than run. The `PATH` tier scans every match (`find_all_on_path`) and skips an
/// untrusted one in favour of the next, so a world-writable early entry does not shadow a
/// legitimate engine further down `PATH` — short of the same-uid attacker above, a poisoned
/// early match is a non-event rather than a denial.
fn engine_probe(path: &Path) -> EngineProbe {
    use std::os::unix::fs::MetadataExt;
    let meta = match std::fs::metadata(path) {
        Ok(m) => m,
        // Nothing at the name, or a component of it that is not a directory: either way no binary
        // is there, which is what lets a stale override yield to the next tier.
        Err(e)
            if e.kind() == io::ErrorKind::NotFound || e.raw_os_error() == Some(libc::ENOTDIR) =>
        {
            return EngineProbe::Absent;
        }
        // Anything else is a binary this probe could not look at, which is not an absence: read as
        // one, an override behind a directory sbx may not search would be replaced by the next tier
        // in silence, the substitution an override is refused to prevent.
        Err(e) => {
            errln!(
                "sbx: engine binary {} cannot be read: {e}",
                crate::diag::visible_path(path)
            );
            return EngineProbe::Untrusted;
        }
    };
    // SAFETY: `geteuid` reads process-owned state and takes no pointer; it supplies the identity
    // `host_exec_verdict` compares the engine binary's owner to.
    let euid = unsafe { libc::geteuid() };
    match host_exec_verdict(meta.uid(), meta.mode(), euid) {
        Ok(()) => EngineProbe::Trusted,
        Err(why) => {
            // States the fact, not the disposition: this probe serves all three tiers, and they
            // dispose of an untrusted binary differently — the override is refused outright, a
            // lower tier is skipped in favour of the next. Each tier says which below, so neither
            // has to be implied by a word chosen here.
            errln!(
                "sbx: untrusted engine binary {}: {why}",
                crate::diag::visible_path(path)
            );
            EngineProbe::Untrusted
        }
    }
}

/// Pick the engine binary `name` from the three sources, in precedence order: the override,
/// then an sbx-owned engine directory, then `PATH`. The trust probe and the `PATH` lookup are
/// injected so the precedence — including the untrusted branches — is testable in isolation.
///
/// A *resolved* override (one whose `nix` is present and trusted) is authoritative: `name` is
/// taken from beside it and a missing or untrusted sibling fails closed, never a fall-back to the
/// host's `PATH` — which would drive one store with two different engines. An override whose `nix`
/// is **absent** is treated as unset and the next tier applies; one that is **present but
/// untrusted** is refused outright, since it is a deliberate choice and silently substituting
/// another engine would be worse — and that refusal reaches the caller as
/// [`EngineMiss::Refused`], not as "nothing found". A lower tier (owned, then `PATH`) that is
/// untrusted is skipped — with a warning — in favour of the next; on `PATH` that means scanning
/// past an untrusted match to a later trusted one, so a world-writable early entry does not shadow
/// the legitimate engine.
fn pick_engine_bin(
    name: &str,
    override_nix: Option<&Path>,
    owned_dir: Option<&Path>,
    probe: &dyn Fn(&Path) -> EngineProbe,
    on_path: &dyn Fn(&str) -> Vec<PathBuf>,
) -> Result<PathBuf, EngineMiss> {
    if let Some(nix) = override_nix {
        match probe(nix) {
            EngineProbe::Absent => {}
            EngineProbe::Untrusted => return Err(refuse_override(ENGINE_OVERRIDE_ENV, nix)),
            EngineProbe::Trusted => {
                let bin = engine_sibling(nix, name);
                return match probe(bin.as_path()) {
                    EngineProbe::Trusted => Ok(bin),
                    EngineProbe::Absent => Err(EngineMiss::NotFound),
                    // Present and refused, which "not found" would misreport: the engine the
                    // variable names is installed, and the remedy is this file's permissions.
                    EngineProbe::Untrusted => Err(EngineMiss::Refused {
                        env: ENGINE_OVERRIDE_ENV,
                        path: nix.to_path_buf(),
                        sibling: Some(bin),
                    }),
                };
            }
        }
    }
    if let Some(dir) = owned_dir {
        // Sibling-paired like the override, anchored on the owned `nix`: only when that anchor is
        // trusted does the owned tier apply, and then `name` is taken from beside it (a missing or
        // untrusted sibling yields None, fail-closed). Resolving `name` independently here would let
        // a trusted owned `nix` pair with a `nix-store` from `PATH` — one store driven by two
        // different engines. An absent/untrusted anchor skips the owned tier for every name alike,
        // so nix and nix-store fall through together.
        let anchor = dir.join("nix");
        if matches!(probe(anchor.as_path()), EngineProbe::Trusted) {
            let bin = dir.join(name);
            return match probe(bin.as_path()) {
                EngineProbe::Trusted => Ok(bin),
                _ => Err(EngineMiss::NotFound),
            };
        }
    }
    on_path(name)
        .into_iter()
        .find(|p| matches!(probe(p.as_path()), EngineProbe::Trusted))
        .ok_or(EngineMiss::NotFound)
}

/// Given the path of the `nix` binary, the path of its sibling command `name` in the
/// same directory; `name == "nix"` is the binary itself.
fn engine_sibling(nix: &Path, name: &str) -> PathBuf {
    if name == "nix" {
        return nix.to_path_buf();
    }
    match nix.parent() {
        Some(dir) => dir.join(name),
        None => PathBuf::from(name),
    }
}

/// Environment override naming an explicit `bwrap` binary, ahead of every other source —
/// the testing/escape-hatch tier, mirroring [`ENGINE_OVERRIDE_ENV`] for the sandbox engine.
///
/// A value that does not point at an existing file is ignored. Once it resolves it wins
/// unconditionally: the user (or a test) has taken responsibility for the chosen engine,
/// including that it is AppArmor-profiled where that matters (see [`resolve_bwrap`]).
const BWRAP_OVERRIDE_ENV: &str = "SBX_BWRAP_BIN";

/// The kernel sysctl that, when non-zero, restricts unprivileged user-namespace creation to
/// binaries carrying an AppArmor profile that grants `userns` (Ubuntu 24.04+). The shipped
/// profile attaches that grant **by path** to `/usr/bin/bwrap`, so a bwrap materialized
/// elsewhere cannot create a namespace under this restriction — which is why
/// [`resolve_bwrap`] prefers the host engine when it is in force.
const APPARMOR_USERNS_RESTRICT: &str = "/proc/sys/kernel/apparmor_restrict_unprivileged_userns";

/// The static bwrap (bubblewrap) engine sbx ships inside its own binary, embedded by
/// `build.rs` when the `bundled-bwrap` feature is on. `BWRAP_BIN` is the raw bytes of the
/// statically-linked `bwrap`; `BWRAP_SHA256` is their hash, baked at build time so a launch
/// compares the on-disk marker without re-hashing. Materialized by [`ensure_owned_bwrap`].
#[cfg(feature = "bundled-bwrap")]
mod bundled_bwrap {
    include!(concat!(env!("OUT_DIR"), "/bundled_bwrap.rs"));
}

/// Which source supplied the resolved `bwrap`, for an honest `sbx doctor` line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum BwrapSource {
    /// The [`BWRAP_OVERRIDE_ENV`] override.
    Override,
    /// A bwrap sbx owns under `<data>/engine/` (the embedded static engine).
    Bundled,
    /// The host's bwrap on `PATH`.
    HostPath,
}

impl BwrapSource {
    /// A short label naming the source.
    pub(crate) fn label(self) -> &'static str {
        match self {
            BwrapSource::Override => "override (SBX_BWRAP_BIN)",
            BwrapSource::Bundled => "bundled engine",
            BwrapSource::HostPath => "host PATH",
        }
    }
}

/// A resolved sandbox engine: its path, where it came from, and whether the host is
/// enforcing the AppArmor unprivileged-userns restriction (which is *why* the host engine
/// may have been chosen over the bundled one). Callers that only launch use [`Self::path`];
/// `sbx doctor` reports all three so the user is never surprised which `bwrap` ran.
#[derive(Debug, Clone)]
pub(crate) struct BwrapChoice {
    pub(crate) path: PathBuf,
    pub(crate) source: BwrapSource,
    pub(crate) apparmor_restricted: bool,
}

/// Locate the `bwrap` binary that launches the sandbox.
///
/// Resolution precedence: the [`BWRAP_OVERRIDE_ENV`] override always wins; otherwise the
/// order depends on the host. Where unprivileged user namespaces are **not** AppArmor-path-
/// restricted (the common case, and every non-Ubuntu distro), the bundled engine sbx owns
/// under `<data>/engine/` leads — self-contained and a known-good pinned version — falling
/// back to the host `PATH`. Where the restriction **is** in force, only the path-profiled
/// `/usr/bin/bwrap` can create a namespace, so the host engine leads and the bundled one is
/// the fallback; sbx is **non-regressive by construction** there — it uses exactly the host
/// bwrap it always has. A mise shim on `PATH` is passed over in either order ([`is_mise_shim`]).
/// `layout` is `None` whenever [`Layout::from_env`] declined — no `$HOME`/XDG
/// base, or a base that resolved and was then refused — in which case the owned tier is skipped.
///
/// Under the `bundled-bwrap` feature this materializes the embedded engine into the owned
/// directory (once; idempotent) before resolving; best-effort, so a failure leaves that tier as it
/// was and resolution falls through, once the cause is said (`unplaced`).
pub(crate) fn resolve_bwrap(layout: Option<&Layout>) -> Option<BwrapChoice> {
    try_resolve_bwrap(layout).ok()
}

/// [`resolve_bwrap`], keeping why it failed — see [`EngineMiss`].
pub(crate) fn try_resolve_bwrap(layout: Option<&Layout>) -> Result<BwrapChoice, EngineMiss> {
    let override_bin = absolute_override(BWRAP_OVERRIDE_ENV);
    let owned_dir = layout.map(Layout::engine_dir);
    #[cfg(feature = "bundled-bwrap")]
    if let Some(dir) = owned_dir.as_deref()
        && let Err(e) =
            ensure_owned_bwrap(dir, bundled_bwrap::BWRAP_BIN, bundled_bwrap::BWRAP_SHA256)
        && override_bin.is_none()
    {
        crate::sandbox::resolver::warn_once(&unplaced("bwrap", dir, &e));
    }
    let apparmor_restricted = apparmor_userns_restricted();
    let on_path = OnPath::default();
    let (path, source) = pick_bwrap(
        apparmor_restricted,
        override_bin.as_deref(),
        owned_dir.as_deref(),
        &|p| engine_probe(p),
        &|n| on_path.programs(n),
    )
    .inspect_err(|_| on_path.tell("sandbox engine"))?;
    Ok(BwrapChoice {
        path,
        source,
        apparmor_restricted,
    })
}

/// A look for an engine on `PATH`, and the mise shims it passed over ([`is_mise_shim`]).
#[derive(Default)]
struct OnPath {
    shims: std::cell::RefCell<Vec<PathBuf>>,
}

impl OnPath {
    /// The programs `name` on `PATH`, in its order, without the shims.
    fn programs(&self, name: &str) -> Vec<PathBuf> {
        let (programs, shims) = apart_from_shims(crate::pathfind::find_all_on_path(name));
        self.shims.borrow_mut().extend(shims);
        programs
    }

    /// Name the shims, once the look has come to nothing for the engine `what`: with a program
    /// found, nothing is missing. An override that is refused ends the search ahead of `PATH`, and
    /// leaves none to name.
    fn tell(&self, what: &str) {
        for shim in self.shims.borrow().iter() {
            crate::sandbox::resolver::warn_once(&format!(
                "`{}` is a mise shim, which is not used as the {what}: mise would run on the host \
                 before each cage, and pick the engine from the mise files of the current \
                 directory",
                crate::diag::visible_path(shim)
            ));
        }
    }
}

/// The `candidates` that are programs, then those that are mise shims ([`is_mise_shim`]), each in
/// the order they came.
fn apart_from_shims(candidates: Vec<PathBuf>) -> (Vec<PathBuf>, Vec<PathBuf>) {
    candidates
        .into_iter()
        .partition(|candidate| !is_mise_shim(candidate))
}

/// Whether `candidate` is a mise shim: a link to the `mise` program under another program's name.
///
/// Run as an engine, it would start mise on the host ahead of every cage, in the directory the
/// launch runs from: mise reads that directory's files to choose which version it runs, a project's
/// `.tool-versions` without asking, and refuses to run one at all over a `mise.toml` it does not
/// trust.
fn is_mise_shim(candidate: &Path) -> bool {
    let is_mise = |path: &Path| path.file_name().is_some_and(|name| name == "mise");
    !is_mise(candidate) && std::fs::canonicalize(candidate).is_ok_and(|real| is_mise(&real))
}

/// Whether the host enforces the AppArmor unprivileged-userns restriction: the sysctl
/// reads a non-zero value. Absent, unreadable, or zero ⇒ not restricted (prefer the bundled
/// engine).
fn apparmor_userns_restricted() -> bool {
    std::fs::read_to_string(APPARMOR_USERNS_RESTRICT).is_ok_and(|v| apparmor_restricts(&v))
}

/// Whether `value`, the AppArmor sysctl's, enforces the restriction. A non-numeric one is treated
/// as not restricted — the sysctl is a 0/1 boolean.
pub(crate) fn apparmor_restricts(value: &str) -> bool {
    value.trim().parse::<i64>().is_ok_and(|v| v != 0)
}

/// Materialize sbx's bundled static bwrap into the owned engine directory, idempotently.
///
/// Lays down `<dir>/bwrap` (the real binary, executable) atomically — a unique temp sibling
/// written, made executable, then renamed over `bwrap` — so a concurrent or interrupted
/// launch never leaves a partial engine at the resolved path, and a running engine keeps its
/// old inode across a replacement. A `<dir>/.bwrap.sha256` marker records the embedded hash
/// so a launch re-materializes only when the engine changed, not on every resolution.
///
/// The marker is named distinctly from the nix engine's `.sha256` because both engines share
/// `<data>/engine/`; the two never clobber each other's markers. `sha256` is the embedded
/// engine's precomputed hash, compared as a string; nothing is re-hashed here. Best-effort by
/// contract: every error is returned for the caller to go on from (`unplaced`).
#[cfg(any(feature = "bundled-bwrap", test))]
fn ensure_owned_bwrap(dir: &Path, bytes: &[u8], sha256: &str) -> io::Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    let bwrap = dir.join("bwrap");
    let marker = dir.join(".bwrap.sha256");
    if placed_intact(&bwrap, bytes.len())
        && std::fs::read_to_string(&marker).ok().as_deref() == Some(sha256)
    {
        return Ok(());
    }
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)?;
    place_executable(&bwrap, bytes)?;
    // Stamp the version last: an interrupted run leaves a stale/absent marker and
    // re-materializes next time rather than trusting a half-written engine.
    crate::sandbox::atomicfile::write_atomic(&marker, sha256.as_bytes())?;
    Ok(())
}

/// Pick the `bwrap` binary and its source from the override, the sbx-owned engine directory,
/// and `PATH`, in an order that depends on `restricted` (the AppArmor userns restriction). The
/// trust probe and the `PATH` lookup are injected so the precedence — including the AppArmor
/// branch (which a host without the restriction cannot exercise live) and the untrusted
/// branches — is unit-testable in isolation.
///
/// The override, when present and trusted, is authoritative; present-but-untrusted is refused
/// outright — reaching the caller as [`EngineMiss::Refused`], not as "nothing found" — while an
/// absent one yields to the host-dependent order. Otherwise: not restricted ⇒
/// the owned engine leads, then `PATH`; restricted ⇒ the host `PATH` engine leads (the same
/// bwrap sbx uses today — on a standard host the path-profiled `/usr/bin/bwrap`, the only one
/// able to create a namespace under the restriction), then the owned engine as a last resort.
///
/// An untrusted owned or `PATH` engine is skipped (with a warning) in favour of the next tier.
fn pick_bwrap(
    restricted: bool,
    override_bin: Option<&Path>,
    owned_dir: Option<&Path>,
    probe: &dyn Fn(&Path) -> EngineProbe,
    on_path: &dyn Fn(&str) -> Vec<PathBuf>,
) -> Result<(PathBuf, BwrapSource), EngineMiss> {
    if let Some(bin) = override_bin {
        match probe(bin) {
            EngineProbe::Absent => {}
            EngineProbe::Untrusted => return Err(refuse_override(BWRAP_OVERRIDE_ENV, bin)),
            EngineProbe::Trusted => return Ok((bin.to_path_buf(), BwrapSource::Override)),
        }
    }
    // Probe each tier lazily so only the tier actually consulted is examined — probing eagerly
    // would warn (via `probe`) about an untrusted candidate in the fallback tier even when the
    // leading tier resolves and the fallback is never used.
    let owned = || {
        owned_dir
            .map(|d| d.join("bwrap"))
            .filter(|p| matches!(probe(p.as_path()), EngineProbe::Trusted))
            .map(|p| (p, BwrapSource::Bundled))
    };
    let host = || {
        on_path("bwrap")
            .into_iter()
            .find(|p| matches!(probe(p.as_path()), EngineProbe::Trusted))
            .map(|p| (p, BwrapSource::HostPath))
    };
    if restricted {
        host().or_else(owned).ok_or(EngineMiss::NotFound)
    } else {
        owned().or_else(host).ok_or(EngineMiss::NotFound)
    }
}

/// Locate the host's `git`, on `PATH`. `sbx plugins store` needs it, a remote store being a git
/// repository, and a launch asks it what it reads in the project's repositories. A launch runs
/// without one, so its absence is a feature gap, never a boundary failure.
///
/// Trusted rather than merely found ([`find_trusted_on_path`]): this binary is handed a remote URL
/// and writes the tree the plugin loader then reads, so an untrusted early match is named and
/// skipped in favour of a later sound one. `None` keeps the meaning its caller already handles —
/// no remote store can be fetched — and `sbx doctor` names the same three causes.
///
/// A mise shim comes after every program of the name, and is taken where there is no other, unlike
/// for the engines ([`is_mise_shim`]): a launch asks git which files the host's git reads in a
/// repository the cage writes, and with no git to ask it would take the host to have none and
/// protect none of them.
pub(crate) fn resolve_git() -> Option<PathBuf> {
    let (mut candidates, shims) = apart_from_shims(crate::pathfind::find_all_on_path("git"));
    candidates.extend(shims);
    trusted_among("git", candidates)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A tool `PATH` does not name is found in the directories searched after it, held to the same
    /// owner and mode, and one `PATH` names is taken before them.
    #[test]
    fn a_tool_outside_path_is_looked_for_beyond_it() {
        use std::os::unix::fs::PermissionsExt as _;
        const TOOL: &str = "sbx-test-no-such-admin-tool";
        let tmp = crate::testutil::TmpDir::new();
        let dirs = ["open", "sound"].map(|dir| tmp.path().join(dir));
        for dir in &dirs {
            std::fs::create_dir(dir).unwrap();
            crate::testutil::write_script(&dir.join(TOOL), "exit 0");
            crate::testutil::write_script(&dir.join("sh"), "exit 0");
        }
        let anyones = std::fs::Permissions::from_mode(0o777);
        std::fs::set_permissions(dirs[0].join(TOOL), anyones).unwrap();
        let beyond = dirs.each_ref().map(|dir| dir.as_path());
        assert_eq!(trusted_beyond_path(TOOL, &[]), None);
        assert_eq!(trusted_beyond_path(TOOL, &beyond[..1]), None);
        assert_eq!(trusted_beyond_path(TOOL, &beyond), Some(dirs[1].join(TOOL)));
        let on_path = find_trusted_on_path("sh");
        assert!(on_path.is_some());
        assert_eq!(trusted_beyond_path("sh", &beyond), on_path);
    }

    /// Every path an engine message names is written out, so a line feed in it cannot start a line
    /// that reads as sbx's: an override's path and the sibling refused beside it, which the
    /// invoker's variable names, and a `PATH` candidate the trusted scan skips, which the
    /// environment's `PATH` names. One row per site, every row judged before failing.
    #[test]
    fn every_path_an_engine_message_names_is_written_out() {
        const FORGED: &str = "sbx: note: forged";
        let path = PathBuf::from(format!("/opt/nix\n{FORGED}/bin/nix"));
        let said = [
            (
                "an override refused",
                "which sbx will not run",
                EngineMiss::Refused {
                    env: ENGINE_OVERRIDE_ENV,
                    path: path.clone(),
                    sibling: None,
                }
                .clause("nix"),
            ),
            (
                "a sibling refused",
                "sits beside the",
                EngineMiss::Refused {
                    env: ENGINE_OVERRIDE_ENV,
                    path: PathBuf::from("/opt/nix/bin/nix"),
                    sibling: Some(PathBuf::from(format!("/opt/nix/bin\n{FORGED}/nix-store"))),
                }
                .clause("nix"),
            ),
            (
                "the override a refused sibling sits beside",
                "sits beside the",
                EngineMiss::Refused {
                    env: ENGINE_OVERRIDE_ENV,
                    path,
                    sibling: Some(PathBuf::from("/opt/nix/bin/nix-store")),
                }
                .clause("nix"),
            ),
            (
                "a PATH candidate skipped",
                "for `nft` (world-writable)",
                skipped_candidate(
                    Path::new(&format!("/opt/bin\n{FORGED}/nft")),
                    "nft",
                    "world-writable",
                ),
            ),
        ];
        let mut failures = Vec::new();
        for (site, phrase, message) in &said {
            if !message.contains(phrase) {
                failures.push(format!("{site}: not reached, got {message:?}"));
            } else if message.lines().any(|line| line.starts_with(FORGED)) {
                failures.push(format!("{site}: starts a line of its own: {message:?}"));
            }
        }
        assert!(failures.is_empty(), "{}", failures.join("\n"));
    }
    use crate::testutil::TmpDir;

    /// The exec shim keeps its own exit code when stderr cannot take its message. The code is what
    /// the launcher reads (126 a refused payload, 127 one that could not run, 96 and 97 a filter
    /// that never stood up), and a panic on the write replaced every one of them with an abort, the
    /// release profile's answer to a panic. Driven through the binary sbx embeds, on its usage
    /// refusal: that comes before any filter is installed, so nothing here needs a cage.
    #[test]
    fn the_exec_shim_keeps_its_code_when_stderr_cannot_take_its_message() {
        use std::os::fd::FromRawFd;
        use std::process::{Command, Stdio};
        let Ok(full) = std::fs::OpenOptions::new().write(true).open("/dev/full") else {
            skip_incapable!(
                "skipping the_exec_shim_keeps_its_code_when_stderr_cannot_take_its_message: no /dev/full here"
            );
            return;
        };
        let data = TmpDir::new();
        let shim = ensure_proc_shim(&Layout::under(data.path())).expect("place the shim");
        let said = crate::testutil::output_past_etxtbsy(&mut Command::new(&shim));
        assert_eq!(said.status.code(), Some(2), "the usage refusal answers 2");
        assert!(
            String::from_utf8_lossy(&said.stderr).starts_with("sbx-proc-shim: usage:"),
            "and says so: {}",
            String::from_utf8_lossy(&said.stderr)
        );
        let mut ends = [0; 2];
        // SAFETY: `pipe2` fills the two-element array it is handed.
        assert_eq!(
            unsafe { libc::pipe2(ends.as_mut_ptr(), libc::O_CLOEXEC) },
            0
        );
        // SAFETY: the reading end was just opened here and nothing else holds it.
        unsafe { libc::close(ends[0]) };
        // SAFETY: the writing end was just opened here, and the `Stdio` takes it over.
        let closed = unsafe { Stdio::from_raw_fd(ends[1]) };
        for (stream, stderr) in [("/dev/full", Stdio::from(full)), ("a closed pipe", closed)] {
            let out = crate::testutil::output_past_etxtbsy(Command::new(&shim).stderr(stderr));
            assert_eq!(
                out.status.code(),
                Some(2),
                "with stderr on {stream}, the shim must still answer 2"
            );
        }
    }

    /// Whether `dir` holds no entry named like a temp of a placement. Every temp here carries
    /// `.tmp.` — the binary's and the multi-call link's alike — so one fragment covers both, where a
    /// per-binary prefix missed the link's.
    fn no_temp_left(dir: &Path) -> bool {
        std::fs::read_dir(dir)
            .unwrap()
            .flatten()
            .all(|e| !e.file_name().to_string_lossy().contains(".tmp."))
    }
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn engine_sibling_resolves_nix_and_its_neighbours() {
        let nix = Path::new("/opt/engine/bin/nix");
        // `nix` itself is the override path verbatim.
        assert_eq!(
            engine_sibling(nix, "nix"),
            PathBuf::from("/opt/engine/bin/nix")
        );
        // a sibling command shares the directory.
        assert_eq!(
            engine_sibling(nix, "nix-store"),
            PathBuf::from("/opt/engine/bin/nix-store")
        );
        // no parent → the bare command name.
        assert_eq!(
            engine_sibling(Path::new("nix"), "nix-store"),
            PathBuf::from("nix-store")
        );
    }

    #[test]
    fn engine_verdict_accepts_us_or_root_and_refuses_the_rest() {
        let reg = |perm: u32| perm | libc::S_IFREG;
        // owned by us, not world-writable → trusted (group-writable is tolerated)
        assert!(host_exec_verdict(1000, reg(0o755), 1000).is_ok());
        assert!(host_exec_verdict(1000, reg(0o775), 1000).is_ok());
        // root-owned is accepted — the host /usr/bin/bwrap is root:root and an override may be a
        // system binary; neither is writable by an unprivileged attacker.
        assert!(host_exec_verdict(0, reg(0o755), 1000).is_ok());
        // a foreign, non-root owner is refused, naming the uid
        let e = host_exec_verdict(1234, reg(0o755), 1000).unwrap_err();
        assert!(e.contains("owned by uid 1234"), "got: {e}");
        // world-writable is refused even when owned by us
        assert!(
            host_exec_verdict(1000, reg(0o757), 1000)
                .unwrap_err()
                .contains("world-writable")
        );
        // a non-regular file (here a directory) is refused
        assert!(
            host_exec_verdict(1000, libc::S_IFDIR | 0o755, 1000)
                .unwrap_err()
                .contains("not a regular file")
        );
    }

    /// Every site that reports an unresolved engine composes its line from this clause, so the
    /// word "found" must never appear for a binary that is present and was refused: that is the
    /// sentence which sends a user to install an engine they already have.
    #[test]
    fn the_miss_clause_never_calls_a_refused_override_missing() {
        assert_eq!(
            EngineMiss::NotFound.clause("nix (the store engine)"),
            "nix (the store engine) not found"
        );
        let refused = EngineMiss::Refused {
            env: ENGINE_OVERRIDE_ENV,
            path: PathBuf::from("/over/nix"),
            sibling: None,
        };
        assert_eq!(
            refused.clause("nix (the store engine)"),
            "nix (the store engine) refused: SBX_NIX_BIN names /over/nix, which sbx will not run"
        );
        assert!(!refused.clause("nix").contains("not found"));
    }

    #[test]
    fn pick_engine_bin_follows_override_then_owned_then_path() {
        let over = Path::new("/over/nix");
        let owned = Path::new("/data/engine");
        let on_path = |n: &str| vec![PathBuf::from(format!("/usr/bin/{n}"))];

        // The override wins when its file is present and trusted; nix-store derives as a sibling.
        let all = |_: &Path| EngineProbe::Trusted;
        assert_eq!(
            pick_engine_bin("nix", Some(over), Some(owned), &all, &on_path),
            Ok(PathBuf::from("/over/nix"))
        );
        assert_eq!(
            pick_engine_bin("nix-store", Some(over), Some(owned), &all, &on_path),
            Ok(PathBuf::from("/over/nix-store"))
        );

        // A resolved override is authoritative: a missing sibling fails closed rather
        // than mixing in the host's nix-store, while `nix` itself still resolves.
        let only_override_nix = |p: &Path| {
            if p == Path::new("/over/nix") {
                EngineProbe::Trusted
            } else {
                EngineProbe::Absent
            }
        };
        assert_eq!(
            pick_engine_bin("nix", Some(over), Some(owned), &only_override_nix, &on_path),
            Ok(PathBuf::from("/over/nix"))
        );
        assert_eq!(
            pick_engine_bin(
                "nix-store",
                Some(over),
                Some(owned),
                &only_override_nix,
                &on_path
            ),
            Err(EngineMiss::NotFound),
            "an authoritative override with no sibling is a miss, not a refusal"
        );

        // A sibling that is there and fails the trust check is a refusal, named as the file beside
        // the override, and never reported as missing.
        let sibling_untrusted = |p: &Path| {
            if p == Path::new("/over/nix") {
                EngineProbe::Trusted
            } else {
                EngineProbe::Untrusted
            }
        };
        let refused = pick_engine_bin(
            "nix-store",
            Some(over),
            Some(owned),
            &sibling_untrusted,
            &on_path,
        );
        assert_eq!(
            refused,
            Err(EngineMiss::Refused {
                env: ENGINE_OVERRIDE_ENV,
                path: PathBuf::from("/over/nix"),
                sibling: Some(PathBuf::from("/over/nix-store")),
            })
        );
        assert_eq!(
            refused.unwrap_err().clause("nix-store"),
            "nix-store refused: /over/nix-store sits beside the /over/nix that SBX_NIX_BIN names, \
             and sbx will not run it"
        );

        // An override whose `nix` is absent is treated as unset: the next tier (here
        // the sbx-owned engine directory) applies.
        let only_owned = |p: &Path| {
            if p.starts_with("/data/engine") {
                EngineProbe::Trusted
            } else {
                EngineProbe::Absent
            }
        };
        assert_eq!(
            pick_engine_bin("nix", Some(over), Some(owned), &only_owned, &on_path),
            Ok(PathBuf::from("/data/engine/nix"))
        );

        // With neither override nor owned engine present, it falls to the (trusted) host `PATH`.
        let host_only = |p: &Path| {
            if p.starts_with("/usr/bin") {
                EngineProbe::Trusted
            } else {
                EngineProbe::Absent
            }
        };
        assert_eq!(
            pick_engine_bin("nix", Some(over), Some(owned), &host_only, &on_path),
            Ok(PathBuf::from("/usr/bin/nix"))
        );

        // No layout (no owned dir) simply skips that tier.
        assert_eq!(
            pick_engine_bin("nix-store", None, None, &host_only, &on_path),
            Ok(PathBuf::from("/usr/bin/nix-store"))
        );

        // Nothing anywhere → the caller turns it into a pointed error, and this is the one case
        // where "not found" is the honest word for it.
        let no_path = |_: &str| Vec::<PathBuf>::new();
        assert_eq!(
            pick_engine_bin("nix", None, None, &host_only, &no_path),
            Err(EngineMiss::NotFound)
        );

        // An override present but UNtrusted is refused outright — never silently replaced by
        // the (here trusted) owned tier; the deliberate choice fails closed. The refusal is what
        // the caller receives, distinct from "not found": the binary is installed, and reporting
        // it as absent would send its owner to install an engine they already have.
        let over_untrusted = |p: &Path| {
            if p.starts_with("/over") {
                EngineProbe::Untrusted
            } else {
                EngineProbe::Trusted
            }
        };
        assert_eq!(
            pick_engine_bin("nix", Some(over), Some(owned), &over_untrusted, &on_path),
            Err(EngineMiss::Refused {
                env: ENGINE_OVERRIDE_ENV,
                path: over.to_path_buf(),
                sibling: None,
            })
        );

        // An untrusted owned engine is skipped (warned) and resolution falls through to `PATH`.
        let owned_untrusted = |p: &Path| {
            if p.starts_with("/data/engine") {
                EngineProbe::Untrusted
            } else {
                EngineProbe::Trusted
            }
        };
        assert_eq!(
            pick_engine_bin("nix", None, Some(owned), &owned_untrusted, &on_path),
            Ok(PathBuf::from("/usr/bin/nix"))
        );

        // An untrusted engine resolved from `PATH` (e.g. a poisoned entry) is not used. No
        // override was named, so nothing was refused on the invoker's behalf: this is a miss.
        let path_untrusted = |_: &Path| EngineProbe::Untrusted;
        assert_eq!(
            pick_engine_bin("nix", None, None, &path_untrusted, &on_path),
            Err(EngineMiss::NotFound)
        );
    }

    #[test]
    fn pick_engine_bin_pairs_the_owned_tier_and_never_mixes_with_path() {
        let owned = Path::new("/data/engine");
        let on_path = |n: &str| vec![PathBuf::from(format!("/usr/bin/{n}"))];
        // The owned `nix` is trusted, but its `nix-store` sibling is absent. `nix-store` must NOT
        // fall through to the host `PATH` — driving one store with an owned nix and a PATH
        // nix-store is the mix this pairing forbids; it fails closed instead.
        // Trusted: the owned `nix` and everything on the host `PATH`. The owned `nix-store` sibling
        // is absent, so the pairing must refuse rather than borrow the host's.
        let owned_nix_only = |p: &Path| {
            if p == Path::new("/data/engine/nix") || p.starts_with("/usr/bin") {
                EngineProbe::Trusted
            } else {
                EngineProbe::Absent
            }
        };
        assert_eq!(
            pick_engine_bin("nix", None, Some(owned), &owned_nix_only, &on_path),
            Ok(PathBuf::from("/data/engine/nix"))
        );
        assert_eq!(
            pick_engine_bin("nix-store", None, Some(owned), &owned_nix_only, &on_path),
            Err(EngineMiss::NotFound),
            "owned nix-store missing must fail closed, not borrow the host's"
        );
    }

    #[test]
    fn pick_engine_bin_skips_an_untrusted_path_match_for_a_later_trusted_one() {
        // `PATH` yields two `nix` candidates in order; the early one is world-writable
        // (untrusted), the later one is fine. Resolution must scan past the bad match rather
        // than stop at it — a poisoned early `PATH` entry does not shadow the real engine.
        let early = PathBuf::from("/early/nix");
        let late = PathBuf::from("/late/nix");
        let two = {
            let early = early.clone();
            let late = late.clone();
            move |_: &str| vec![early.clone(), late.clone()]
        };
        let early_untrusted = {
            let early = early.clone();
            move |p: &Path| {
                if p == early {
                    EngineProbe::Untrusted
                } else {
                    EngineProbe::Trusted
                }
            }
        };
        assert_eq!(
            pick_engine_bin("nix", None, None, &early_untrusted, &two),
            Ok(late)
        );

        // Every match untrusted → nothing resolves (the skip exhausts the list, fail-closed).
        let all_untrusted = |_: &Path| EngineProbe::Untrusted;
        assert_eq!(
            pick_engine_bin("nix", None, None, &all_untrusted, &two),
            Err(EngineMiss::NotFound)
        );
    }

    /// The verdict on a program found on `PATH`, read from the file: its owner and its mode, and a
    /// `stat` that fails for a reason other than absence, which is said rather than swallowed.
    #[test]
    fn a_host_tool_is_weighed_by_its_file() {
        let dir = TmpDir::new();
        // SAFETY: `geteuid` reads process-owned state through no pointer.
        let euid = unsafe { libc::geteuid() };
        let tool = dir.join("nft");
        std::fs::write(&tool, b"#!/bin/sh\n").unwrap();
        let said = |mode: u32, euid: u32| {
            std::fs::set_permissions(&tool, std::fs::Permissions::from_mode(mode)).unwrap();
            host_tool_refusal(&tool, euid)
        };
        assert_eq!(said(0o755, euid), None);
        assert_eq!(
            said(0o757, euid),
            Some(Refusal::Said("world-writable".into()))
        );
        if euid != 0 {
            assert_eq!(
                said(0o755, euid + 1),
                Some(Refusal::Said(format!(
                    "owned by uid {euid}, expected {} or root",
                    euid + 1
                )))
            );
        }

        assert_eq!(
            host_tool_refusal(&dir.join("absent"), euid),
            Some(Refusal::Gone),
            "a candidate that is simply absent was never refused"
        );
        let cycle = dir.join("cycle");
        std::os::unix::fs::symlink(&cycle, &cycle).unwrap();
        assert!(
            matches!(
                host_tool_refusal(&cycle, euid),
                Some(Refusal::Said(why)) if why.starts_with("cannot be read: ")
            ),
            "a candidate that cannot be read is named"
        );
    }

    /// The trusted `PATH` scan takes the first candidate that passes and skips the rest.
    ///
    /// The same ordering `pick_engine_bin` applies to an engine, on the host tools: a
    /// world-writable early match must not shadow a sound later one, and a list with nothing sound
    /// must resolve to nothing rather than to its first entry. The verdict is injected, so the
    /// process `PATH` is never touched.
    #[test]
    fn the_trusted_path_scan_skips_an_untrusted_match_for_a_later_sound_one() {
        let early = PathBuf::from("/early/nft");
        let late = PathBuf::from("/late/nft");
        let two = vec![early.clone(), late.clone()];

        let bad = || Some(Refusal::Said("world-writable".to_string()));
        let named = |p: &Path| (p.to_path_buf(), "world-writable".to_string());
        assert_eq!(
            first_trusted(two.clone(), &|p| if p == early { bad() } else { None }),
            (Some(late.clone()), vec![named(&early)]),
            "a poisoned early entry must not shadow a sound later one, and is named"
        );
        assert_eq!(
            first_trusted(two.clone(), &|_| bad()),
            (None, vec![named(&early), named(&late)]),
            "every candidate refused must resolve to nothing, not to the first"
        );
        assert_eq!(
            first_trusted(two.clone(), &|_| None),
            (Some(early.clone()), Vec::new()),
            "with nothing to skip, the first candidate wins"
        );
        // A candidate that vanished between the listing and the check was never refused.
        assert_eq!(
            first_trusted(two, &|p| (p == early).then_some(Refusal::Gone)),
            (Some(late), Vec::new()),
            "a candidate that disappeared is skipped, and nothing is said of it"
        );
    }

    #[test]
    fn ensure_owned_engine_lays_down_an_executable_nix_with_a_multicall_symlink() {
        let base = TmpDir::new();
        let dir = base.join("engine");
        let bytes = b"static-nix-binary-bytes";
        let sha = "deadbeef";

        ensure_owned_engine(&dir, bytes, sha).expect("materialize the engine");

        // the real binary lands with its bytes and an executable bit
        let nix = dir.join("nix");
        assert_eq!(std::fs::read(&nix).unwrap(), bytes);
        assert!(
            std::fs::metadata(&nix).unwrap().permissions().mode() & 0o111 != 0,
            "nix is not executable"
        );
        // the sibling command is a relative symlink onto the one multi-call binary
        assert_eq!(
            std::fs::read_link(dir.join("nix-store")).unwrap(),
            PathBuf::from("nix")
        );
        // the version marker records the embedded hash
        assert_eq!(std::fs::read_to_string(dir.join(".sha256")).unwrap(), sha);
        // no temp artifact is left behind
        assert!(no_temp_left(&dir), "a temp of the engine was left");
    }

    /// The step an earlier launch placed is held to an engine's verdict each time it is asked for:
    /// one opened to every user since is not handed out to be executed, though its length and its
    /// marker still say that it is the one sbx placed.
    #[test]
    fn a_cgroup_leaf_step_opened_to_every_user_is_not_handed_out() {
        let base = TmpDir::new();
        let layout = Layout::under(&base.join("sbx"));
        let step = ensure_cgroup_leaf(&layout).expect("the step is placed");
        std::fs::set_permissions(&step, std::fs::Permissions::from_mode(0o777)).unwrap();
        assert!(placed_intact(&step, proc_shim_blob::CGROUP_LEAF_BIN.len()));
        let refused = ensure_cgroup_leaf(&layout).expect_err("open to every user");
        assert!(
            refused.to_string().contains("is not one to execute"),
            "{refused}"
        );
    }

    /// A binary the probe cannot look at is not an absent one.
    ///
    /// Read as absent, an override behind a directory sbx may not search would yield to the next
    /// tier in silence, which is the substitution a present override is refused to prevent. A name
    /// with nothing there, or behind a component that is not a directory, does read as absent: that
    /// is what lets a stale override fall through.
    #[test]
    fn an_engine_the_probe_cannot_read_is_untrusted_and_a_missing_one_is_absent() {
        let base = TmpDir::new();
        assert_eq!(engine_probe(&base.join("nix")), EngineProbe::Absent);
        let file = base.join("file");
        std::fs::write(&file, b"x").unwrap();
        assert_eq!(engine_probe(&file.join("nix")), EngineProbe::Absent);

        // SAFETY: `geteuid` reads process-owned state through no pointer.
        if unsafe { libc::geteuid() } == 0 {
            skip_incapable!("skipping the unreadable arm: root searches a mode-0 directory");
            return;
        }
        let shut = base.join("shut");
        std::fs::create_dir(&shut).unwrap();
        std::fs::write(shut.join("nix"), b"x").unwrap();
        std::fs::set_permissions(&shut, std::fs::Permissions::from_mode(0o000)).unwrap();
        let probed = engine_probe(&shut.join("nix"));
        std::fs::set_permissions(&shut, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert_eq!(probed, EngineProbe::Untrusted);
    }

    /// The fast path skips a placement only while it still looks like one: a binary of another
    /// length, one that lost its execute bits, or a multi-call sibling that no longer points at
    /// `nix` is laid down again under a marker that still matches.
    #[test]
    fn a_placement_damaged_under_a_matching_marker_is_laid_down_again() {
        let base = TmpDir::new();
        let dir = base.join("engine");
        ensure_owned_engine(&dir, b"v1-bytes", "hash-v1").expect("first materialize");
        let nix = dir.join("nix");

        std::fs::write(&nix, b"short").unwrap();
        ensure_owned_engine(&dir, b"v1-bytes", "hash-v1").expect("re-call");
        assert_eq!(
            std::fs::read(&nix).unwrap(),
            b"v1-bytes",
            "a length change is repaired"
        );

        std::fs::set_permissions(&nix, std::fs::Permissions::from_mode(0o644)).unwrap();
        ensure_owned_engine(&dir, b"v1-bytes", "hash-v1").expect("re-call");
        assert_eq!(
            std::fs::metadata(&nix).unwrap().permissions().mode() & 0o777,
            0o755,
            "lost execute bits are repaired"
        );

        let link = dir.join("nix-store");
        std::fs::remove_file(&link).unwrap();
        std::fs::write(&link, b"not a link").unwrap();
        ensure_owned_engine(&dir, b"v1-bytes", "hash-v1").expect("re-call");
        assert_eq!(
            std::fs::read_link(&link).unwrap(),
            PathBuf::from("nix"),
            "a sibling that is not the link to `nix` is replaced"
        );

        let bwrap_dir = base.join("bwrap-engine");
        ensure_owned_bwrap(&bwrap_dir, b"bwrap-v1", "b1").expect("first materialize");
        let bwrap = bwrap_dir.join("bwrap");
        std::fs::set_permissions(&bwrap, std::fs::Permissions::from_mode(0o644)).unwrap();
        ensure_owned_bwrap(&bwrap_dir, b"bwrap-v1", "b1").expect("re-call");
        assert_eq!(
            std::fs::metadata(&bwrap).unwrap().permissions().mode() & 0o777,
            0o755,
            "the bundled bwrap is held to the same test"
        );
    }

    /// The exec shim is held to the same test as the engines: it is what a launch binds into the
    /// cage, and a copy that lost its execute bits under a matching marker refused every
    /// enforcing launch after it.
    #[test]
    fn a_shim_damaged_under_a_matching_marker_is_laid_down_again() {
        let data = TmpDir::new();
        let layout = Layout::under(data.path());
        let shim = ensure_proc_shim(&layout).expect("place the shim");
        std::fs::set_permissions(&shim, std::fs::Permissions::from_mode(0o644)).unwrap();
        ensure_proc_shim(&layout).expect("re-call");
        assert_eq!(
            std::fs::metadata(&shim).unwrap().permissions().mode() & 0o777,
            0o755
        );
    }

    /// A multi-call link that cannot be renamed into place leaves no temp behind.
    #[test]
    fn a_failed_sibling_rename_leaves_no_temp() {
        let base = TmpDir::new();
        let dir = base.join("engine");
        // A non-empty directory at the sibling's name: no rename replaces it.
        std::fs::create_dir_all(dir.join("nix-store/held")).unwrap();
        let failed = ensure_owned_engine(&dir, b"v1-bytes", "hash-v1")
            .expect_err("a directory is in the way of the sibling");
        // What resolution says of it before it looks for another engine: which one, where, and why.
        let said = unplaced("nix", &dir, &failed);
        assert!(
            said.contains(&format!("the nix sbx carries into `{}`", dir.display()))
                && said.contains(&failed.to_string()),
            "{said}"
        );
        assert!(no_temp_left(&dir), "the temp link was left behind");
    }

    #[test]
    fn ensure_owned_engine_is_idempotent_until_the_engine_hash_changes() {
        let base = TmpDir::new();
        let dir = base.join("engine");
        ensure_owned_engine(&dir, b"v1-bytes", "hash-v1").expect("first materialize");

        // Overwrite the placed binary, then call again at the SAME hash: the marker matches
        // and the sibling is present, so nothing is rewritten and our sentinel survives —
        // proving the cheap skip path. The sentinel is the placed length on purpose: the fast
        // path also compares lengths, and a sentinel of another length would be repaired.
        std::fs::write(dir.join("nix"), b"sentinel").unwrap();
        ensure_owned_engine(&dir, b"v1-bytes", "hash-v1").expect("idempotent re-call");
        assert_eq!(std::fs::read(dir.join("nix")).unwrap(), b"sentinel");

        // A missing multi-call sibling heals on the next call even at the same hash: the
        // fast-path also checks the symlink, so an interrupted replacement cannot strand
        // `nix-store` behind a still-matching marker.
        std::fs::remove_file(dir.join("nix-store")).unwrap();
        ensure_owned_engine(&dir, b"v1-bytes", "hash-v1").expect("heal the missing sibling");
        assert_eq!(
            std::fs::read_link(dir.join("nix-store")).unwrap(),
            PathBuf::from("nix")
        );

        // A different hash (a new sbx binary carrying a newer engine) re-materializes.
        ensure_owned_engine(&dir, b"v2-bytes", "hash-v2").expect("re-materialize on change");
        assert_eq!(std::fs::read(dir.join("nix")).unwrap(), b"v2-bytes");
        assert_eq!(
            std::fs::read_to_string(dir.join(".sha256")).unwrap(),
            "hash-v2"
        );
    }

    #[test]
    fn pick_bwrap_prefers_bundled_unless_apparmor_restricted() {
        let over = Path::new("/over/bwrap");
        let owned = Path::new("/data/engine");
        let host = |n: &str| vec![PathBuf::from(format!("/usr/bin/{n}"))];
        let owned_bwrap = PathBuf::from("/data/engine/bwrap");
        let host_bwrap = PathBuf::from("/usr/bin/bwrap");

        // Not restricted, both present and trusted: the bundled engine leads (self-contained).
        let all = |_: &Path| EngineProbe::Trusted;
        assert_eq!(
            pick_bwrap(false, None, Some(owned), &all, &host),
            Ok((owned_bwrap.clone(), BwrapSource::Bundled))
        );
        // Restricted, both present: the path-profiled host engine leads — the only one able
        // to create a namespace under the AppArmor restriction. This is the branch a host
        // without the restriction cannot exercise live, so the unit test is the proof.
        assert_eq!(
            pick_bwrap(true, None, Some(owned), &all, &host),
            Ok((host_bwrap.clone(), BwrapSource::HostPath))
        );

        // The override wins regardless of the restriction — the user owns that choice.
        assert_eq!(
            pick_bwrap(false, Some(over), Some(owned), &all, &host),
            Ok((over.to_path_buf(), BwrapSource::Override))
        );
        assert_eq!(
            pick_bwrap(true, Some(over), Some(owned), &all, &host),
            Ok((over.to_path_buf(), BwrapSource::Override))
        );
        // An override whose file is absent is treated as unset: the next tier applies.
        let only_owned = |p: &Path| {
            if p.starts_with("/data/engine") {
                EngineProbe::Trusted
            } else {
                EngineProbe::Absent
            }
        };
        assert_eq!(
            pick_bwrap(false, Some(over), Some(owned), &only_owned, &host),
            Ok((owned_bwrap.clone(), BwrapSource::Bundled))
        );

        // Not restricted but no bundled engine present → fall back to the (trusted) host.
        let host_only = |p: &Path| {
            if p.starts_with("/usr/bin") {
                EngineProbe::Trusted
            } else {
                EngineProbe::Absent
            }
        };
        assert_eq!(
            pick_bwrap(false, None, Some(owned), &host_only, &host),
            Ok((host_bwrap.clone(), BwrapSource::HostPath))
        );
        // Restricted with no host engine → the bundled one is the last resort (it will fail
        // at userns creation, but that is a separate, already-reported failure, not a reason
        // to resolve nothing).
        let no_host = |_: &str| Vec::<PathBuf>::new();
        assert_eq!(
            pick_bwrap(true, None, Some(owned), &all, &no_host),
            Ok((owned_bwrap.clone(), BwrapSource::Bundled))
        );
        // No layout (no owned dir) simply skips that tier.
        assert_eq!(
            pick_bwrap(false, None, None, &host_only, &host),
            Ok((host_bwrap.clone(), BwrapSource::HostPath))
        );
        // Nothing anywhere → the caller turns it into a pointed error, and "not found" is the
        // honest word for it here.
        assert_eq!(
            pick_bwrap(false, None, None, &host_only, &no_host),
            Err(EngineMiss::NotFound)
        );

        // An override present but UNtrusted is refused outright, regardless of the restriction —
        // never silently replaced by a lower (here trusted) tier. The caller receives the refusal
        // rather than "not found": bubblewrap is installed, and reporting it as absent would send
        // its owner to install an engine they already have.
        let over_untrusted = |p: &Path| {
            if p.starts_with("/over") {
                EngineProbe::Untrusted
            } else {
                EngineProbe::Trusted
            }
        };
        assert_eq!(
            pick_bwrap(false, Some(over), Some(owned), &over_untrusted, &host),
            Err(EngineMiss::Refused {
                env: BWRAP_OVERRIDE_ENV,
                path: over.to_path_buf(),
                sibling: None,
            })
        );
        assert_eq!(
            pick_bwrap(true, Some(over), Some(owned), &over_untrusted, &host),
            Err(EngineMiss::Refused {
                env: BWRAP_OVERRIDE_ENV,
                path: over.to_path_buf(),
                sibling: None,
            })
        );

        // An untrusted owned engine is skipped (warned) and resolution falls through to the host.
        let owned_untrusted = |p: &Path| {
            if p.starts_with("/data/engine") {
                EngineProbe::Untrusted
            } else {
                EngineProbe::Trusted
            }
        };
        assert_eq!(
            pick_bwrap(false, None, Some(owned), &owned_untrusted, &host),
            Ok((host_bwrap, BwrapSource::HostPath))
        );

        // An untrusted host engine on `PATH` (a poisoned entry) is not used; with no owned
        // engine, nothing resolves. No override was named, so nothing was refused on the
        // invoker's behalf: this is a miss.
        let host_untrusted = |_: &Path| EngineProbe::Untrusted;
        assert_eq!(
            pick_bwrap(false, None, None, &host_untrusted, &host),
            Err(EngineMiss::NotFound)
        );

        // Skip-and-continue on the host `PATH`: an untrusted early `bwrap` does not shadow a
        // later trusted one. This matters most under the AppArmor restriction, where the host
        // tier leads — a poisoned early entry must not deny resolution of the real engine.
        let early = PathBuf::from("/early/bwrap");
        let late = PathBuf::from("/late/bwrap");
        let two_hosts = {
            let early = early.clone();
            let late = late.clone();
            move |_: &str| vec![early.clone(), late.clone()]
        };
        let early_host_untrusted = {
            let early = early.clone();
            move |p: &Path| {
                if p == early {
                    EngineProbe::Untrusted
                } else {
                    EngineProbe::Trusted
                }
            }
        };
        assert_eq!(
            pick_bwrap(true, None, None, &early_host_untrusted, &two_hosts),
            Ok((late, BwrapSource::HostPath))
        );
    }

    #[test]
    fn ensure_owned_bwrap_lays_down_an_executable_bwrap_beside_an_independent_nix_marker() {
        let base = TmpDir::new();
        let dir = base.join("engine");

        ensure_owned_bwrap(&dir, b"static-bwrap-bytes", "bw-hash").expect("materialize bwrap");
        let bwrap = dir.join("bwrap");
        assert_eq!(std::fs::read(&bwrap).unwrap(), b"static-bwrap-bytes");
        assert!(
            std::fs::metadata(&bwrap).unwrap().permissions().mode() & 0o111 != 0,
            "bwrap is not executable"
        );
        // The marker is the bwrap-specific one, distinct from the nix engine's `.sha256`.
        assert_eq!(
            std::fs::read_to_string(dir.join(".bwrap.sha256")).unwrap(),
            "bw-hash"
        );
        assert!(
            !dir.join(".sha256").exists(),
            "bwrap must not write nix's marker"
        );
        assert!(no_temp_left(&dir), "a temp of bwrap was left");

        // Idempotent at the same hash: a sentinel overwrite survives a re-call. Of the placed
        // length on purpose, since the fast path also compares lengths.
        std::fs::write(&bwrap, b"sentinel-of-length").unwrap();
        ensure_owned_bwrap(&dir, b"static-bwrap-bytes", "bw-hash").expect("idempotent re-call");
        assert_eq!(std::fs::read(&bwrap).unwrap(), b"sentinel-of-length");
        // A new hash re-materializes.
        ensure_owned_bwrap(&dir, b"v2-bwrap", "bw-hash-2").expect("re-materialize on change");
        assert_eq!(std::fs::read(&bwrap).unwrap(), b"v2-bwrap");

        // Both engines coexist in the one owned directory with independent markers: laying
        // nix down does not disturb bwrap's binary or marker, and vice versa.
        ensure_owned_engine(&dir, b"static-nix", "nix-hash").expect("materialize nix beside it");
        assert_eq!(std::fs::read(dir.join("nix")).unwrap(), b"static-nix");
        assert_eq!(std::fs::read(&bwrap).unwrap(), b"v2-bwrap");
        assert_eq!(
            std::fs::read_to_string(dir.join(".sha256")).unwrap(),
            "nix-hash"
        );
        assert_eq!(
            std::fs::read_to_string(dir.join(".bwrap.sha256")).unwrap(),
            "bw-hash-2"
        );
    }
}

//! Turning a pinned reference into a built store path.
//!
//! The daemonless nix invocation every build runs under, the four provision entry points (free and
//! unfree, flake and expression), the expression-stamp short-circuit that lets a repeat build
//! answer without spawning nix, and the selection of the output that actually carries what the
//! caller asked for.
//!
//! Named `provisioning` rather than `provision` on purpose: [`provision`] is a function of this
//! module and the docs link to it repeatedly, and a module sharing that name would make every one
//! of those links ambiguous under rustdoc's `-D warnings`.

use super::engine::resolve_nix_store;
use super::layout::{Layout, ensure, physical_path};
use sha2::{Digest, Sha256};
use std::io;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

/// Build a daemonless nix invocation against the user-owned store: the daemon is
/// disabled (`NIX_REMOTE` empty), so nix runs as the invoking user with no
/// privileged helper, and `--store` points at the user-owned tree. Callers
/// append the subcommand. A store on btrfs additionally carries
/// [`btrfs_nix_config`]'s setting, so a compressed volume stays buildable.
pub(crate) fn nix_command(nix: &Path, layout: &Layout) -> Command {
    let mut cmd = Command::new(nix);
    cmd.env("NIX_REMOTE", "");
    let store_dir = layout.store_dir();
    if crate::storage::on_btrfs(&store_dir) {
        cmd.env(
            "NIX_CONFIG",
            btrfs_nix_config(std::env::var("NIX_CONFIG").ok().as_deref()),
        );
    }
    cmd.arg("--store").arg(store_dir);
    cmd
}

/// [`nix_command`], run in `/`, for a command handed a flake reference a config declared.
///
/// nix reads a reference it cannot take as a remote one as a path relative to the directory it
/// runs in, and evaluates the flake it finds there: `github:o/r/x.lock`, whose ref git refuses, is
/// read as the directory `github:o/r/x.lock` under it. sbx runs where it was invoked, most often a
/// project's tree, which the repository and the cage both write. A declaration is admitted only
/// with its scheme leading and no `.` or `..` segment, so such a fallback can only name
/// `<scheme>:…` under this directory, and under `/` only root can create one.
pub(crate) fn flake_ref_command(nix: &Path, layout: &Layout) -> Command {
    let mut cmd = nix_command(nix, layout);
    cmd.current_dir("/");
    cmd
}

/// How nix ends a warning when it could not fetch something and handed back what an earlier fetch
/// left in its cache instead, exiting 0 as if it had fetched it. A file and a forge's API
/// (`builtins.fetchurl`, `github:`, `sourcehut:`) end on the first clause; a git repository on the
/// other two, for the branch it could not look up and for the clone it could not update. Measured
/// with nix 2.34.9.
const CACHED_ANSWER: [&str; 3] = [
    "; using cached version",
    "; using expired cached ref",
    "; continuing with the most recent version",
];

/// nix's warnings for a fetch it answered from its cache, on one line ([`crate::diag::one_line`]),
/// or `None` when it reports none.
///
/// nix serves a cached answer whenever the network fails it, and says so only on stderr, so a
/// caller that asked for the current answer reads this to know it did not get one. Only the
/// clause that says the cache answered counts: a `retrying in` warning comes before a fetch that
/// may still succeed.
pub(crate) fn cached_answer(stderr: &[u8]) -> Option<String> {
    let stderr = String::from_utf8_lossy(stderr);
    let warnings: Vec<&str> = stderr
        .lines()
        .filter(|line| CACHED_ANSWER.iter().any(|clause| line.contains(clause)))
        .collect();
    (!warnings.is_empty()).then(|| crate::diag::one_line(&warnings.join("\n")))
}

/// The error for `subject`, a current answer asked of the network that nix gave from its cache:
/// `warnings` is what [`cached_answer`] read.
pub(crate) fn unchecked(subject: &str, warnings: &str) -> io::Error {
    io::Error::other(format!(
        "{subject} could not be checked: nix could not reach the source and answered from its \
         cache ({warnings})"
    ))
}

/// The nix setting a btrfs-backed store needs, appended to whatever `NIX_CONFIG`
/// the environment already carries (never replacing it — the caller's own
/// settings stay in force, ours only extends the list).
///
/// `extra-ignored-acls = btrfs.compression`: on a compressed btrfs volume the
/// mount root carries the `btrfs.compression` attribute, which every file
/// created beneath inherits. Nix strips extended attributes while canonicalising
/// a store path, and removing that attribute from a file a builder already made
/// read-only fails with `Permission denied`, aborting the build (substitutions
/// survive only because their files are still writable at that instant).
///
/// Ignoring the attribute costs nothing: compression is decided when the data is
/// written, so the store stays compressed either way. `extra-` appends to nix's
/// compiled default set rather than replacing it.
fn btrfs_nix_config(inherited: Option<&str>) -> String {
    const OURS: &str = "extra-ignored-acls = btrfs.compression";
    match inherited {
        Some(base) if !base.trim().is_empty() => format!("{base}\n{OURS}"),
        _ => OURS.to_string(),
    }
}

/// Provision `<flake_ref>#<attr>` into the user-owned store and return its
/// *logical* store path, rooting it against garbage collection with an out-link
/// at `gcroot`. `flake_ref` is the pinned reference from [`super::channel::LockTarget::resolve`].
///
/// The build runs daemonless with the build sandbox on (safe here, in plain host
/// context outside the agent's cap-dropped cage). A derivation can have several
/// outputs (e.g. a `-man` beside the binary), so the output is selected by which
/// one actually contains `marker` — by content, not by order. nix's progress (the
/// first-run cache fetch) streams to the user; only the out-paths are captured.
///
/// This is the path for sbx's **own furniture** — the portal, the font layer, the storage
/// helpers — where the attribute is one sbx names itself and is free by construction. What the
/// *user* declares goes through [`provision_unfree`] instead; the split is by who chose the
/// attribute, not by what the licence turned out to be.
pub(crate) fn provision(
    nix: &Path,
    layout: &Layout,
    gcroot: &Path,
    flake_ref: &str,
    attr: &str,
    marker: &str,
) -> io::Result<PathBuf> {
    provision_licensed(nix, layout, gcroot, flake_ref, attr, marker, false)
}

/// Provision a **user-declared** attribute, permitting an **unfree** licence.
///
/// Despite the name this is not a special case taken for known-proprietary packages: it is the
/// single path every `nix:` entry in `[packages]` takes (`sandbox::packages`), free or
/// not. sbx cannot know a licence before evaluating, and an attribute is not asked twice, so the
/// allowance is decided by *who named the attribute* rather than by what its licence turns out to
/// be. A free package builds through here byte for byte as it would through [`provision`]; the
/// difference shows only on an attribute nixpkgs would otherwise refuse.
///
/// The consequence to be honest about: declaring `nix:<attr>` accepts that attribute's licence
/// terms on the user's behalf, and some are proprietary (a vendor agent CLI whose upstream ships
/// closed-source releases; a BUSL-licensed server tool). sbx neither asks nor reports which of a
/// project's packages were unfree, so the guide shows how to ask nixpkgs directly.
///
/// nixpkgs refuses to evaluate an unfree package unless allowed, so this builds it
/// through a **pure** expression that re-imports the pinned nixpkgs with a scoped
/// `config.allowUnfree = true` (see [`provision_command`]) — *not* `--impure`. Evaluation
/// therefore stays pure (`builtins.getEnv` reads nothing, no impure paths are touched) and the
/// unfree allowance is confined to this one import rather than being a global switch. The
/// resulting derivation is byte-identical to the `flake_ref#attr` build (same `.drv`), so the
/// output is as reproducible as the free path — only the licence gate changes.
///
/// Reachable **only** from the trusted-only `[packages]` `nix:` provisioning path (an
/// untrusted project's `[packages]` are dropped before provisioning), never from the
/// in-cage `sbx mise install nix:` self-equip path (a different builder that does not go
/// through here). So no untrusted input can trigger an unfree build, and — unfree being a
/// *licensing* gate, orthogonal to sbx's code-trust boundary — permitting it here changes
/// no security property.
pub(crate) fn provision_unfree(
    nix: &Path,
    layout: &Layout,
    gcroot: &Path,
    flake_ref: &str,
    attr: &str,
    marker: &str,
) -> io::Result<PathBuf> {
    // The licensed path is the one that *interpolates* the attribute into an expression rather than
    // handing it to nix positionally, so it answers to the same rule as a prebuilt package's
    // library list. Refused here rather than left to fail as a syntax error from inside the
    // derivation, which names neither the attribute nor the field that carried it.
    if !crate::config::is_written_nix_attr(attr) {
        return Err(io::Error::other(format!(
            "cannot build `{attr}` with its licence allowed: this attribute is written into a nix \
             expression, where a `+` reads as the addition operator rather than as part of a name"
        )));
    }
    provision_licensed(nix, layout, gcroot, flake_ref, attr, marker, true)
}

/// Refuse a `marker` that is not a relative path inside an output: empty, absolute, or stepping out
/// with `.` or `..`.
///
/// A marker is joined onto an output's tree to probe it, and `Path::join` replaces the whole path
/// with an absolute one, so `/etc/passwd` would have probed the host's own file and selected any
/// output for it, and `..` a sibling's tree. Every marker sbx passes is a constant relative path;
/// this keeps the probe inside the output whatever a later caller passes.
fn check_marker(marker: &str) -> io::Result<()> {
    use std::path::Component;
    let path = Path::new(marker);
    let inside = path.components().next().is_some()
        && path
            .components()
            .all(|part| matches!(part, Component::Normal(_)));
    if inside {
        Ok(())
    } else {
        Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("the marker `{marker}` is not a relative path inside an output"),
        ))
    }
}

/// Create the directory a gcroot lives in, owner-only from the start, so a loose umask never leaves
/// a window in which another user can read it — the mode [`ensure`] gives the data directory and
/// the store, which this sits under.
fn ensure_gcroot_parent(gcroot: &Path) -> io::Result<()> {
    use std::fs::DirBuilder;
    use std::os::unix::fs::DirBuilderExt;
    match gcroot.parent() {
        Some(parent) => DirBuilder::new().recursive(true).mode(0o700).create(parent),
        None => Ok(()),
    }
}

/// Assemble (without spawning) the `nix build` invocation [`provision_licensed`] runs, so its
/// argv is unit-testable without a real nix. A free build selects `<flake_ref>#<attr>`
/// positionally; an unfree build instead evaluates a **pure** `--expr` that re-imports the pinned
/// nixpkgs with a scoped `config.allowUnfree = true` — no `--impure`. Only stdout/stderr wiring is
/// left to the caller.
fn provision_command(
    nix: &Path,
    layout: &Layout,
    gcroot: &Path,
    flake_ref: &str,
    attr: &str,
    allow_unfree: bool,
) -> Command {
    let mut cmd = nix_command(nix, layout);
    cmd.args(["--extra-experimental-features", "nix-command flakes"])
        .arg("build")
        .args(["--option", "sandbox", "true"])
        .arg("--out-link")
        .arg(gcroot)
        .arg("--print-out-paths");
    if allow_unfree {
        // Permit an unfree attribute by re-importing the PINNED nixpkgs with a scoped
        // `config.allowUnfree = true`, evaluated purely — never `--impure`. `builtins.getFlake` on
        // a locked ref (a rev) is pure; the system is passed explicitly, so no impure
        // `builtins.currentSystem` is consulted; and the allowance is confined to this one import,
        // not a global eval switch. The derivation is byte-identical to the `flake_ref#attr` build
        // (same `.drv`), so nothing is unpinned — only the licence gate opens. `attr` is a dotted
        // attr-path (`python3Packages.foo` → nested access, matching the flakeref `#attr` form),
        // whose names are quoted where nix would not read one, and it has passed
        // `is_written_nix_attr` at the entry point: one that carries the `+` `is_valid_attr` admits
        // is refused where the caller can be told why.
        let system = format!("{}-linux", std::env::consts::ARCH);
        let selected = crate::config::nix_attr_path(attr);
        cmd.arg("--expr").arg(format!(
            "(import (builtins.getFlake \"{flake_ref}\").outPath \
             {{ config.allowUnfree = true; system = \"{system}\"; }}).{selected}"
        ));
    } else {
        cmd.arg(format!("{flake_ref}#{attr}"));
    }
    cmd
}

/// Shared body of [`provision`] / [`provision_unfree`]: build `<flake_ref>#<attr>` into the
/// user-owned store, rooted at `gcroot`, selecting the output that contains `marker`.
///
/// `allow_unfree` opts the one build into the unfree-permitting invocation described on
/// [`provision_unfree`].
///
/// A build from a pinned reference is stamped like the other provisioners' ([`reuse_built_expr`]),
/// and a later call whose stamp, out-link and marked output all still hold returns without running
/// nix. Even an evaluation-cache hit costs a process and an evaluation, and a launch provisions its
/// whole base userland through here, so the short-circuit is what keeps a warm launch from paying
/// for every package it already holds. The stamp records its target because the out-link is not
/// this provisioner's alone: `[packages]` roots every entry at `<gcroots>/<name>` whatever backend
/// declared it.
fn provision_licensed(
    nix: &Path,
    layout: &Layout,
    gcroot: &Path,
    flake_ref: &str,
    attr: &str,
    marker: &str,
    allow_unfree: bool,
) -> io::Result<PathBuf> {
    check_marker(marker)?;
    ensure(layout)?;
    ensure_gcroot_parent(gcroot)?;

    // A pinned reference names one derivation for good, so the output a previous build selected
    // is the output this one would select. An unpinned one (a local path, a branch) may move under
    // an unchanged spelling, and always rebuilds.
    let stamp = expr_stamp_path(gcroot);
    let digest = expr_digest(&attr_build_key(flake_ref, attr, marker, allow_unfree));
    let pinned = super::channel::is_pinned_revision(flake_ref);
    if pinned && let Some(path) = reuse_built_expr(layout, gcroot, marker, &stamp, &digest) {
        return Ok(path);
    }

    let mut cmd = provision_command(nix, layout, gcroot, flake_ref, attr, allow_unfree);
    cmd.stdout(Stdio::piped())
        // Nix's own progress is left visible on purpose. On a TTY it prints an `evaluating
        // derivation` line per flake-attr build (cheap eval-cache hits) and, on a cold launch, the
        // `copying path …` download progress — both worth seeing. An earlier `--log-format raw` hid
        // the eval chatter but also silenced the cold download (a first launch looked hung); the real
        // per-launch cost it papered over was the `--expr` re-evaluation, since removed by
        // [`provision_expr`]'s short-circuit, so there is nothing worth hiding here.
        .stderr(Stdio::inherit());

    let out = cmd.spawn()?.wait_with_output()?;
    if !out.status.success() {
        return Err(io::Error::other(format!(
            "nix build {flake_ref}#{attr} failed"
        )));
    }

    let stdout = String::from_utf8_lossy(&out.stdout);
    let resolved = select_marked_output(layout, &stdout, attr, marker)?;
    if pinned {
        write_expr_stamp(&stamp, &digest, &resolved);
    }
    Ok(resolved)
}

/// What [`provision_licensed`] stamps a build with: every input that decides which output it
/// selects. The leading tag keeps it apart from the expressions and flake targets the other
/// provisioners stamp the same `<gcroot>.expr` with, so a gcroot that changes backend never matches
/// a stamp the other backend wrote.
fn attr_build_key(flake_ref: &str, attr: &str, marker: &str, allow_unfree: bool) -> String {
    format!("nix-attr\n{flake_ref}\n{attr}\n{marker}\nunfree={allow_unfree}")
}

/// The out-link rooting the pinned channel's own flake **source**, placed beside the base
/// userland's out-links (see [`root_channel_source`]).
const CHANNEL_SOURCE_ROOT: &str = "channel-source";

/// Root the pinned channel's flake **source** against the shared store's collector.
///
/// Evaluating `<flake_ref>#<attr>` materializes nixpkgs' own source tree — a few hundred MiB — in
/// the store, and nothing rooted it: the out-links [`provision`] leaves point at build *outputs*,
/// never at the source they were evaluated from. So every shared-store collection reclaimed it and
/// the very next command that resolved the channel wrote it straight back: the collection reported
/// bytes it never durably freed, and a data directory that only grows paid the rewrite each time
/// (short of the filesystem's own trim, freed blocks are not returned to the host).
///
/// The root goes beside the base userland's, in the same `gcroots/base/<rev>/` directory, because
/// the source belongs to exactly that revision: the revision's own lifecycle then keeps it while
/// the channel is in use and prunes it when the channel moves on — no new root family for the
/// collector to learn, and no source outliving its revision.
///
/// **Cheap when warm, and best-effort.** A link that still resolves short-circuits before any nix
/// runs, so `nix flake metadata` is paid once per revision rather than once per launch. Every
/// failure path leaves the source unrooted — precisely the previous behaviour — and never fails a
/// launch: this reclaims churn, it is not a correctness control. Nor does it hold one for long
/// ([`CHANNEL_SOURCE_DEADLINE`]).
pub(crate) fn root_channel_source(nix: &Path, layout: &Layout, roots: &Path, flake_ref: &str) {
    root_channel_source_within(CHANNEL_SOURCE_DEADLINE, nix, layout, roots, flake_ref);
}

/// How long [`root_channel_source`] waits for nix to say where the source is. The base was built
/// from it, so nix has it and answers at once. Where it has lost it, it downloads it again, and a
/// launch does not wait on a server for a step it can do without.
const CHANNEL_SOURCE_DEADLINE: Duration = Duration::from_secs(60);

/// [`root_channel_source`] with its deadline passed in, so a test need not wait for the real one.
fn root_channel_source_within(
    deadline: Duration,
    nix: &Path,
    layout: &Layout,
    roots: &Path,
    flake_ref: &str,
) {
    let link = roots.join(CHANNEL_SOURCE_ROOT);
    // The link points at the *logical* `/nix/store/...` path, which does not exist on the host, so
    // its target is probed through `physical_path` — never followed — exactly as the marked-output
    // reuse does. A dangling link (its revision collected) falls through and is re-rooted.
    if let Ok(logical) = std::fs::read_link(&link)
        && physical_path(layout, &logical).symlink_metadata().is_ok()
    {
        return;
    }

    let Some(source) = channel_source_path(deadline, nix, layout, flake_ref) else {
        return;
    };
    let Some(nix_store) = resolve_nix_store(Some(layout)) else {
        return;
    };
    if ensure_gcroot_parent(&link).is_err() {
        return;
    }
    // `--indirect` registers the link in the store's own `gcroots/auto/`, which is what makes it a
    // root the collector honours; `--realise` is how `nix-store` names the path to root.
    let _ = Command::new(nix_store)
        .env("NIX_REMOTE", "")
        .arg("--store")
        .arg(layout.store_dir())
        .arg("--add-root")
        .arg(&link)
        .arg("--indirect")
        .arg("--realise")
        .arg(&source)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
}

/// The store path of `flake_ref`'s source tree, read from `nix flake metadata`. `None` when nix
/// fails or reports no usable path — the caller then simply leaves the source unrooted. So it does
/// when nix has not answered by `deadline`, which is said: the launch stood still for that long.
fn channel_source_path(
    deadline: Duration,
    nix: &Path,
    layout: &Layout,
    flake_ref: &str,
) -> Option<PathBuf> {
    let mut cmd = nix_command(nix, layout);
    cmd.env("NO_COLOR", "1")
        .args(["--extra-experimental-features", "nix-command flakes"])
        .args(["flake", "metadata", flake_ref]);
    let subject = format!("`nix flake metadata {flake_ref}`");
    let out = crate::sandbox::resolver::output_within(&mut cmd, deadline, &subject)
        .inspect_err(|e| {
            if e.kind() == io::ErrorKind::TimedOut {
                crate::diag::warn(&format!(
                    "{e}; the launch goes on, and `sbx gc` may collect the channel's source"
                ));
            }
        })
        .ok()?;
    out.status
        .success()
        .then(|| source_path_from_metadata(&String::from_utf8_lossy(&out.stdout)))?
}

/// Extract the source path from `nix flake metadata` text output: the first token on its `Path:`
/// line that is a logical store path. Scanning by token (not a prefix strip) tolerates the ANSI
/// codes nix wraps the label in, mirroring [`super::channel::revision_from_metadata`]. Requiring
/// the `/nix/store/` prefix is what keeps a surprising line from turning into an arbitrary path in
/// a command. Pure, so it is testable without invoking nix.
fn source_path_from_metadata(stdout: &str) -> Option<PathBuf> {
    stdout
        .lines()
        .filter(|l| l.contains("Path:"))
        .flat_map(str::split_whitespace)
        .find(|t| is_store_path(t))
        .map(PathBuf::from)
}

/// Whether `s` names one logical store path, `/nix/store/<name>` and nothing below it: the only
/// shape a line nix prints may take before it becomes a path sbx probes or roots.
fn is_store_path(s: &str) -> bool {
    s.strip_prefix("/nix/store/")
        .is_some_and(|rest| !rest.is_empty() && !rest.contains('/'))
}

/// Provision a `flake:` package from a full flake build *target* into the user-owned store,
/// gcrooted at `gcroot` — the same store setup, sandboxed build, and marked-output selection as
/// [`provision`], only the target is passed verbatim rather than assembled from `<flake_ref>#<attr>`.
/// The target is what a `flake:` package resolves to: a declared `github:owner/repo#attr`, a locked
/// `github:owner/repo/<rev>#attr`, or a bare `github:owner/repo` (the flake's default package). So a
/// `flake:` package builds host-side exactly like a `nix:` one — into the shared store, seeded per
/// project — instead of in-cage per project. The build sandbox is on (safe in plain host context);
/// build-time fetches use the host network, so a flake whose build self-fetches is unaffected by the
/// cage's egress allowlist. `--no-write-lock-file` leaves the flake's own lock untouched (the source
/// is a remote, read-only ref). `label` names the build in an error and drives the output selection.
///
/// Short-circuits on the target like [`provision_expr`], for a reason that does not apply to a `nix:`
/// attribute: a `nix:` target names the *pinned* channel revision, so `nix build` is a fast eval-cache
/// hit that never re-resolves; but a **floating** `flake:` target (no revision — e.g. `…#default`) would
/// re-resolve the flake's latest revision after nix's `tarball-ttl` and silently roll the tool. Keying a
/// `<gcroot>.expr` stamp on the *target string* and reusing the built output when the target is unchanged
/// **freezes a floating flake at its first build** until `sbx upgrade` pins it (which changes the
/// target to a locked ref → a rebuild), and makes a pinned flake a warm no-op until a roll changes its
/// locked ref. The reuse also lets a warm launch — and a fresh project seeding the shared build — skip
/// nix entirely, so it works offline.
///
/// The stamp records the out-link's target beside the digest, and [`reuse_built_expr`] requires both:
/// this gcroot is shared with the `nix:` path, which writes the out-link too and stamps a pinned
/// build under a key of its own ([`attr_build_key`]).
pub(crate) fn provision_flake(
    nix: &Path,
    layout: &Layout,
    gcroot: &Path,
    target: &str,
    label: &str,
    marker: &str,
) -> io::Result<PathBuf> {
    check_marker(marker)?;
    ensure(layout)?;
    ensure_gcroot_parent(gcroot)?;

    let stamp = expr_stamp_path(gcroot);
    let digest = expr_digest(target);
    if let Some(path) = reuse_built_expr(layout, gcroot, marker, &stamp, &digest) {
        return Ok(path);
    }

    let mut cmd = flake_ref_command(nix, layout);
    cmd.args(["--extra-experimental-features", "nix-command flakes"])
        // Nix's own progress (the first-run cache fetch / build) streams to the user, as in
        // [`provision`]. This build runs only when the short-circuit above misses — a cold or
        // retargeted (rolled/pinned) flake.
        .arg("build")
        .args(["--option", "sandbox", "true"])
        .arg("--no-write-lock-file")
        .arg("--out-link")
        .arg(gcroot)
        .arg("--print-out-paths")
        // The target follows a `--`, so one that reads as an option, such as a lock line rewritten
        // to one, is built as a reference or refused, never obeyed as a flag.
        .arg("--")
        .arg(target)
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit());

    let out = cmd.spawn()?.wait_with_output()?;
    if !out.status.success() {
        return Err(io::Error::other(format!("nix build {target} failed")));
    }

    let stdout = String::from_utf8_lossy(&out.stdout);
    let resolved = select_marked_output(layout, &stdout, label, marker)?;
    // Stamp only after a successful, marked build, so a failed build never leaves a stamp that would
    // short-circuit to a nonexistent output next launch.
    write_expr_stamp(&stamp, &digest, &resolved);
    Ok(resolved)
}

/// Provision a package built from a Nix *expression* into the user-owned store, gcrooted at
/// `gcroot`. The same store setup, gcroot, sandboxed build, and marked-output selection as
/// [`provision`], only the build target differs: `--expr <expr>` instead of `<flake_ref>#<attr>`.
/// It is for a package that cannot be named by a flake attribute path — an `.override { … }`,
/// notably — so the expression must reference nixpkgs itself; a `builtins.getFlake` on a
/// rev-pinned `github:NixOS/nixpkgs/<rev>` reference is a *locked* flake, so it evaluates purely
/// (no `--impure`). `label` names the build in an error and drives the marked-output selection.
///
/// Unlike a flake-attr build, an `--expr` build is **not** covered by nix's flake eval-cache, so
/// `nix build` re-evaluates the whole `getFlake` expression (~1s) on every launch even when the
/// output is fully built. To avoid that, this short-circuits: a sibling stamp (`<gcroot>.expr`)
/// records the SHA-256 of the expression that produced the current out-link *and the store path it
/// produced*, and when a launch's expression hashes the same, the out-link still points at that
/// path, and it still carries `marker`, the built output is returned without spawning nix. Keying on the expression (not just the gcroot path) is
/// load-bearing: the expression is sbx-controlled and changes across sbx releases — a rev/system
/// change is in it too — so a changed expression mismatches and falls through to a rebuild, which
/// re-points the same out-link (no stale-serve, no accumulation). The one residual is that skipping
/// nix forfeits its self-heal of an out-of-band-corrupted store closure; that degrades to a loud
/// failure downstream (the per-project seed's `nix-store -qR`/copy aborts), never a silent bad cage.
pub(crate) fn provision_expr(
    nix: &Path,
    layout: &Layout,
    gcroot: &Path,
    expr: &str,
    label: &str,
    marker: &str,
) -> io::Result<PathBuf> {
    check_marker(marker)?;
    ensure(layout)?;
    ensure_gcroot_parent(gcroot)?;

    let stamp = expr_stamp_path(gcroot);
    let digest = expr_digest(expr);
    if let Some(path) = reuse_built_expr(layout, gcroot, marker, &stamp, &digest) {
        return Ok(path);
    }

    let mut cmd = nix_command(nix, layout);
    cmd.args(["--extra-experimental-features", "nix-command flakes"])
        .arg("build")
        // Nix's own progress is left visible (see [`provision`]). This build now runs only when the
        // short-circuit above misses — a cold or changed expression — exactly when the evaluation and
        // download progress is worth showing.
        .args(["--option", "sandbox", "true"])
        .arg("--out-link")
        .arg(gcroot)
        .arg("--print-out-paths")
        .arg("--expr")
        .arg(expr)
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit());

    let out = cmd.spawn()?.wait_with_output()?;
    if !out.status.success() {
        return Err(io::Error::other(format!(
            "nix build --expr ({label}) failed"
        )));
    }

    let stdout = String::from_utf8_lossy(&out.stdout);
    let resolved = select_marked_output(layout, &stdout, label, marker)?;
    // Stamp only after a successful, marked build, so a failed or partial build never leaves a stamp
    // that would short-circuit to a nonexistent output on the next launch.
    write_expr_stamp(&stamp, &digest, &resolved);
    Ok(resolved)
}

/// The sibling stamp recording which expression built a gcroot's output, and which output that
/// was: `<gcroot>.expr`. Appended
/// (not `with_extension`, which would eat a `.` in the gcroot name) so it never collides with the
/// out-link itself. It is a plain file, so it is inert to the gcroot symlink walks.
fn expr_stamp_path(gcroot: &Path) -> PathBuf {
    let mut s = gcroot.as_os_str().to_owned();
    s.push(".expr");
    PathBuf::from(s)
}

/// The SHA-256 (hex) of a provisioning expression — the key deciding whether a prior build can be
/// reused. The expression carries the nixpkgs revision, system, and every sbx-controlled input
/// verbatim, so an equal hash means an identical derivation and output.
fn expr_digest(expr: &str) -> String {
    crate::plugins::catalogue::to_hex(&Sha256::digest(expr.as_bytes()))
}

/// The already-built output for an expression, when it can be reused without rebuilding: the stamp
/// records this exact expression's digest **and the out-link it was written for**, the out-link (or,
/// for an output other than the default one, its `<gcroot>-<output>` sibling: [`out_links`]) still
/// points there, and its output still carries `marker`. `None` (⇒ rebuild) on any miss —
/// absent/stale stamp, an out-link that has moved, a dangling or garbage-collected out-link, or a
/// missing marker — so a changed expression or a vanished output always rebuilds. The out-link
/// points at the logical `/nix/store/<hash>` path (mapped through [`physical_path`] for the marker
/// probe, never followed, exactly as [`select_marked_output`] does).
///
/// Recording the target is what keeps the stamp honest about a gcroot it does not own alone. The
/// same out-link is written by every provisioner ([`provision_flake`], [`provision_expr`],
/// [`provision_licensed`]) — `[packages]` roots every entry at `<gcroots>/<name>` whatever backend
/// it declares — and not every one of them stamps: a `nix:` build of a reference that is not pinned
/// leaves the stamp it finds. So a package moved from `flake:` to such a `nix:` and back would find
/// its own digest still stamped over an out-link the nix build had repointed, and serve nixpkgs'
/// output under the flake package's name without ever building the flake. A digest alone cannot see
/// that: it describes the expression, and the expression did not change. Binding it to the target
/// it described makes the reuse answer for the whole claim, and it holds against any future writer
/// of a gcroot rather than against the ones known today.
///
/// A stamp from before this shape carries the digest alone, mismatches, and rebuilds once. That is
/// the only direction this can fail in: it forfeits a short-circuit, never serves a wrong output.
fn reuse_built_expr(
    layout: &Layout,
    gcroot: &Path,
    marker: &str,
    stamp: &Path,
    digest: &str,
) -> Option<PathBuf> {
    let recorded = std::fs::read_to_string(stamp).ok()?;
    let (recorded_digest, recorded_target) = recorded.split_once('\n')?;
    if recorded_digest.trim() != digest {
        return None;
    }
    let logical = PathBuf::from(recorded_target.trim());
    if !out_links(gcroot).any(|link| std::fs::read_link(link).is_ok_and(|t| t == logical)) {
        return None;
    }
    physical_path(layout, &logical)
        .join(marker)
        .symlink_metadata()
        .ok()?;
    Some(logical)
}

/// The out-links one `nix build --out-link <gcroot>` can leave: `gcroot` itself for the default
/// output, and `<gcroot>-<output>` beside it for every other (`jq-bin`, `curl-bin`). The output the
/// build selected may be any of them, so a stamp holds when one of them still points at it.
fn out_links(gcroot: &Path) -> impl Iterator<Item = PathBuf> + '_ {
    let prefix = gcroot.file_name().map(|name| {
        let mut prefix = name.to_owned();
        prefix.push("-");
        prefix
    });
    let siblings = gcroot
        .parent()
        .zip(prefix)
        .and_then(|(dir, prefix)| {
            let entries = std::fs::read_dir(dir).ok()?;
            Some(entries.flatten().map(|e| e.path()).filter(move |path| {
                path.file_name().is_some_and(|name| {
                    name.as_encoded_bytes()
                        .starts_with(prefix.as_encoded_bytes())
                })
            }))
        })
        .into_iter()
        .flatten();
    std::iter::once(gcroot.to_path_buf()).chain(siblings)
}

/// Write the expression stamp: the digest, then the logical out-link target it describes, one per
/// line. Best-effort: a write failure just makes the next launch rebuild instead of
/// short-circuiting — slower, never incorrect. A target that is not UTF-8 writes no stamp at all,
/// for the same reason and with the same consequence; a store path is ASCII, so this is a shape
/// that does not arise rather than a case being handled.
///
/// Through [`crate::sandbox::atomicfile::write_atomic`] rather than a temp-and-rename written out
/// here, which is what this was, and for the reasons that one states: its temp name carries a
/// sequence number as well as the pid, so two stamps written in one process cannot collide on it —
/// a roll walks every declared package — it opens `create_new` with `O_NOFOLLOW`, and it syncs the
/// bytes and the directory entry before returning. What that last one buys is narrow but real: a
/// stamp is read back to *skip* a build, so a present, right-sized file of zeros after a power cut
/// is the one content it must never come back holding.
fn write_expr_stamp(stamp: &Path, digest: &str, target: &Path) {
    let Some(target) = target.to_str() else {
        return;
    };
    let _ =
        crate::sandbox::atomicfile::write_atomic(stamp, format!("{digest}\n{target}\n").as_bytes());
}

/// Pick, among the logical store paths a build printed (`--print-out-paths` may list several —
/// e.g. a `-man` beside the binary), the one whose tree carries `marker`.
///
/// The entry is probed with `symlink_metadata` (lstat), not `Path::exists` (which follows
/// symlinks): a marker can be an *absolute in-store symlink* into a sibling output — for instance
/// nixpkgs' wrapped `nix`, whose installed `bin/nix` points at `/nix/store/<unwrapped>/bin/nix`.
/// That absolute path resolves *inside the cage* (where `/nix` IS this store) but not on the host
/// (where `/nix` is the host's own store), so following it would wrongly reject the bin-bearing
/// output and abort provisioning. The symlink target is in the output's closure, so the per-project
/// seed copies it and it resolves in-cage — selecting the output is correct; only the host-side
/// probe must not chase the link.
fn select_marked_output(
    layout: &Layout,
    stdout: &str,
    attr: &str,
    marker: &str,
) -> io::Result<PathBuf> {
    stdout
        .lines()
        .filter(|line| is_store_path(line))
        .map(PathBuf::from)
        .find(|logical| {
            physical_path(layout, logical)
                .join(marker)
                .symlink_metadata()
                .is_ok()
        })
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                format!("no provisioned output of {attr} contains {marker}"),
            )
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::TmpDir;
    use std::ffi::OsStr;

    /// nix's cached answer is read from the clause that says its cache answered, in each of the
    /// three forms it takes, and a warning that only announces a retry is none.
    #[test]
    fn a_cached_answer_is_read_from_the_clause_that_says_so() {
        use crate::testutil::{CACHED_ANSWER_SHOWN, CACHED_ANSWER_STDERR, RETRIED_STDERR};
        let head = "warning: could not get HEAD ref for repository 'https://h/r'; using expired \
                    cached ref 'refs/heads/main'";
        let clone = "warning: could not update local clone of Git repository 'https://h/r'; \
                     continuing with the most recent version";
        let read = |stderr: &str| cached_answer(stderr.as_bytes());
        assert_eq!(
            read(CACHED_ANSWER_STDERR).as_deref(),
            Some(CACHED_ANSWER_SHOWN)
        );
        assert_eq!(read(head).as_deref(), Some(head));
        assert_eq!(read(clone).as_deref(), Some(clone));
        let git = format!(
            "fatal: unable to access 'https://h/r/': Could not connect to server\n{head}\n\
             error: Failed to fetch git repository 'https://h/r'\n{clone}\n"
        );
        assert_eq!(read(&git), Some(format!("{head} {clone}")));
        assert_eq!(read(RETRIED_STDERR), None);
        assert_eq!(read(""), None);
    }

    /// The target a flake package builds follows a `--`, so a target that reads as an option is
    /// never obeyed as a flag. The stand-in records its arguments and fails, which is all the
    /// question needs.
    #[test]
    fn a_flake_target_follows_a_double_dash() {
        let data = TmpDir::new();
        let nix = data.path().join("nix");
        crate::testutil::write_script(
            &nix,
            "printf '%s\\n' \"$@\" > \"$(dirname \"$0\")/argv\"\nexit 1",
        );
        let layout = Layout::under(data.path());
        let gcroot = data.path().join("roots").join("pkg");
        let built = crate::testutil::result_past_etxtbsy("nix", || {
            provision_flake(&nix, &layout, &gcroot, "--impure", "pkg", "bin")
        });
        assert!(built.is_err(), "the stand-in fails the build: {built:?}");
        let argv = std::fs::read_to_string(data.path().join("argv")).unwrap();
        let argv: Vec<&str> = argv.lines().collect();
        assert_eq!(
            argv[argv.len().saturating_sub(2)..],
            ["--", "--impure"],
            "the target is last, behind a `--`: {argv:?}"
        );
    }

    /// A flake package builds in `/` ([`flake_ref_command`]): nix reads a reference it cannot take
    /// as a remote one as a path under the directory it runs in, and the directory sbx was invoked
    /// in is most often a project's tree. The stand-in records where it ran and fails.
    #[test]
    fn a_flake_build_runs_in_the_root_directory() {
        let data = TmpDir::new();
        let nix = data.path().join("nix");
        crate::testutil::write_script(&nix, "pwd > \"$(dirname \"$0\")/cwd\"\nexit 1");
        let layout = Layout::under(data.path());
        let gcroot = data.path().join("roots").join("pkg");
        let built = crate::testutil::result_past_etxtbsy("nix", || {
            provision_flake(&nix, &layout, &gcroot, "github:o/r/x.lock", "pkg", "bin")
        });
        assert!(built.is_err(), "the stand-in fails the build: {built:?}");
        let cwd = std::fs::read_to_string(data.path().join("cwd")).unwrap();
        assert_eq!(cwd.trim_end(), "/");
    }

    #[test]
    fn an_unfree_attribute_nix_would_read_as_an_operator_is_refused_before_the_build() {
        // The free path hands `<flakeref>#<attr>` to nix positionally, where a `+` is just a
        // character. The licensed path interpolates the same attribute into an expression, where it
        // is the addition operator, so the two do not accept the same names.
        let data = TmpDir::new();
        let layout = Layout::under(data.path());
        let e = provision_unfree(
            Path::new("/nonexistent-nix"),
            &layout,
            &data.path().join("root"),
            "github:NixOS/nixpkgs/abc",
            "demoPackages.libstdc++",
            "marker",
        )
        .expect_err("an attribute that cannot be interpolated must not reach nix");
        assert!(
            e.to_string().contains("addition operator"),
            "the refusal says why: {e}"
        );
    }

    #[test]
    fn nix_command_is_daemonless_and_targets_the_store() {
        let layout = Layout::under(Path::new("/data/sbx"));
        let cmd = nix_command(Path::new("/usr/bin/nix"), &layout);

        // the daemon is disabled
        let remote = cmd
            .get_envs()
            .find(|(k, _)| *k == OsStr::new("NIX_REMOTE"))
            .map(|(_, v)| v);
        assert_eq!(remote, Some(Some(OsStr::new(""))));

        // the user-owned store is targeted
        let args: Vec<_> = cmd.get_args().collect();
        assert_eq!(
            args,
            vec![OsStr::new("--store"), OsStr::new("/data/sbx/store")]
        );
    }

    /// The `NIX_CONFIG` a [`nix_command`] carries, if any.
    fn nix_config_of(cmd: &Command) -> Option<String> {
        cmd.get_envs()
            .find(|(k, _)| *k == OsStr::new("NIX_CONFIG"))
            .and_then(|(_, v)| v)
            .and_then(|v| v.to_str())
            .map(str::to_string)
    }

    #[test]
    fn nix_command_leaves_nix_config_alone_off_btrfs() {
        // `/proc` is never btrfs, so the nearest-ancestor filesystem probe is
        // deterministic here: no accommodation is injected, and whatever
        // `NIX_CONFIG` the environment carries reaches nix untouched.
        let layout = Layout::under(Path::new("/proc/sbx-absent-by-construction"));
        let cmd = nix_command(Path::new("/usr/bin/nix"), &layout);
        assert_eq!(nix_config_of(&cmd), None);
    }

    #[test]
    fn nix_command_ignores_the_compression_attribute_on_a_btrfs_store() {
        // Needs a real btrfs mount to point the store at; skip where the host has none.
        let mounts = std::fs::read_to_string("/proc/mounts").unwrap_or_default();
        let Some(btrfs_mount) = mounts.lines().find_map(|l| {
            let mut f = l.split_whitespace();
            let (_, mnt, kind) = (f.next()?, f.next()?, f.next()?);
            (kind == "btrfs").then(|| PathBuf::from(mnt))
        }) else {
            skip_incapable!("skipping: no btrfs mount on this host");
            return;
        };
        let layout = Layout::under(&btrfs_mount);
        let cmd = nix_command(Path::new("/usr/bin/nix"), &layout);
        let cfg = nix_config_of(&cmd).expect("a btrfs store must carry NIX_CONFIG");
        assert!(
            cfg.contains("extra-ignored-acls = btrfs.compression"),
            "{cfg}"
        );
    }

    #[test]
    fn btrfs_nix_config_appends_to_an_inherited_value_and_stands_alone_without_one() {
        assert_eq!(
            btrfs_nix_config(None),
            "extra-ignored-acls = btrfs.compression"
        );
        assert_eq!(
            btrfs_nix_config(Some("")),
            "extra-ignored-acls = btrfs.compression"
        );
        // the environment's own settings stay in force, first
        assert_eq!(
            btrfs_nix_config(Some("substituters = https://example.org")),
            "substituters = https://example.org\nextra-ignored-acls = btrfs.compression"
        );
    }

    /// The single argument following `--expr`, if any. Shared by the two tests that examine the
    /// unfree path: one asserts what the expression says, the other hands it to nix.
    fn expr_arg(cmd: &Command) -> Option<String> {
        let args: Vec<_> = cmd.get_args().collect();
        let i = args.iter().position(|a| *a == OsStr::new("--expr"))?;
        args.get(i + 1).map(|a| a.to_string_lossy().into_owned())
    }

    #[test]
    fn provision_command_permits_unfree_via_a_pure_expr_only_when_asked() {
        let layout = Layout::under(Path::new("/data/sbx"));
        let has_env = |cmd: &Command| {
            cmd.get_envs()
                .any(|(k, _)| k == OsStr::new("NIXPKGS_ALLOW_UNFREE"))
        };
        let has_impure = |cmd: &Command| cmd.get_args().any(|a| a == OsStr::new("--impure"));

        // The unfree path evaluates a PURE `--expr` that re-imports the pinned nixpkgs with a scoped
        // `config.allowUnfree = true` — so a proprietary attribute evaluates instead of being
        // refused — while carrying NEITHER `--impure` NOR the allow-env, so evaluation stays pure.
        let unfree = provision_command(
            Path::new("/nix"),
            &layout,
            Path::new("/g"),
            "nixpkgs",
            "kiro-cli",
            true,
        );
        assert!(
            !has_env(&unfree),
            "unfree build must not set NIXPKGS_ALLOW_UNFREE"
        );
        assert!(
            !has_impure(&unfree),
            "unfree build must stay pure (no --impure)"
        );
        let expr = expr_arg(&unfree).expect("unfree build must select via --expr");
        assert!(
            expr.contains("config.allowUnfree = true")
                && expr.contains("builtins.getFlake")
                && expr.contains(").kiro-cli"),
            "the expr must scope allowUnfree over the pinned flake's attr:\n{expr}"
        );
        // The positional `flake_ref#attr` installable must be absent — the expr is the installable.
        assert!(
            !unfree
                .get_args()
                .any(|a| a == OsStr::new("nixpkgs#kiro-cli")),
            "unfree build must not also pass the positional installable"
        );

        // The free path (every base-userland / fonts / gpu provision) selects the positional
        // `flake_ref#attr` with no `--expr`, no `--impure`, and no allow-env — nothing silently
        // loosens the licence gate for sbx's own components.
        let free = provision_command(
            Path::new("/nix"),
            &layout,
            Path::new("/g"),
            "nixpkgs",
            "hello",
            false,
        );
        assert!(
            !has_env(&free),
            "free build must not set NIXPKGS_ALLOW_UNFREE"
        );
        assert!(
            !has_impure(&free),
            "free build must stay pure (no --impure)"
        );
        assert!(expr_arg(&free).is_none(), "free build must not use --expr");
        assert!(
            free.get_args().any(|a| a == OsStr::new("nixpkgs#hello")),
            "free build must select the positional installable"
        );
    }

    /// The test above asserts what the unfree expression says; this asks nix whether it is an
    /// expression. See [`crate::testutil::assert_nix_parses`]: the `contains` above survives a
    /// brace left open, and the failure would then land on a user installing a proprietary package,
    /// at the one moment sbx claims to have re-scoped `allowUnfree` for them.
    #[test]
    fn the_unfree_expr_is_one_nix_accepts() {
        let Some(instantiate) = crate::testutil::nix_instantiate() else {
            skip_incapable!("skipping unfree expr parse: no nix-instantiate on this host");
            return;
        };
        let layout = Layout::under(Path::new("/data/sbx"));
        let unfree = provision_command(
            Path::new("/nix"),
            &layout,
            Path::new("/g"),
            "nixpkgs",
            "kiro-cli",
            true,
        );
        let expr = expr_arg(&unfree).expect("unfree build must select via --expr");
        crate::testutil::assert_nix_parses(&instantiate, "store: the unfree build --expr", &expr);
    }

    /// The licensed path selects the attribute it is given, whatever its names: one nix would not
    /// read as a name is quoted, and any other is written as it stands.
    #[test]
    fn the_unfree_expr_selects_the_attribute_it_is_given() {
        let layout = Layout::under(Path::new("/data/sbx"));
        let expr = |attr: &str| {
            let nix = Path::new("/nix");
            let cmd = provision_command(nix, &layout, Path::new("/g"), "nixpkgs", attr, true);
            expr_arg(&cmd).expect("an unfree build selects via --expr")
        };
        let set = |of: &str| {
            of.rsplit_once("})")
                .expect("the set selected from")
                .1
                .to_string()
        };
        for attr in ["kiro-cli", "python3Packages.requests", "_a.b-1.or-x"] {
            assert_eq!(set(&expr(attr)), format!(".{attr}"));
        }
        let nested = |name: &str| expr(&format!("somePackages.{name}.x"));
        for name in crate::testutil::NAMES_NIX_DOES_NOT_READ_BARE {
            assert_eq!(set(&expr(name)), format!(".\"{name}\""));
            assert_eq!(set(&nested(name)), format!(".somePackages.\"{name}\".x"));
        }
        let Some(instantiate) = crate::testutil::nix_instantiate() else {
            skip_incapable!("skipping unfree expr parse: no nix-instantiate on this host");
            return;
        };
        for name in crate::testutil::NAMES_NIX_DOES_NOT_READ_BARE {
            let read = crate::testutil::assert_nix_parses(&instantiate, name, &nested(name));
            // nix prints a name it could read bare without its quotes.
            let read = read.trim_end().replace('"', "");
            assert!(
                read.ends_with(&format!(").somePackages.{name}.x")),
                "{read}"
            );
        }
    }

    #[test]
    fn select_marked_output_accepts_a_marker_that_is_an_absolute_in_store_symlink() {
        // A wrapped output (nixpkgs' `nix`) carries its marker as an absolute in-store symlink
        // into a sibling output. That target only resolves inside the cage (`/nix` == the store),
        // not on the host, so the selection must probe with lstat, never follow the link.
        use std::os::unix::fs::symlink;
        let data = TmpDir::new();
        let layout = Layout::under(data.path());

        // `<store>/nix/store/out-man` — no marker.
        let man = physical_path(&layout, Path::new("/nix/store/out-man"));
        std::fs::create_dir_all(&man).unwrap();
        // `<store>/nix/store/out/bin/nix` — a symlink to an absolute /nix path absent on the host.
        let out_bin = physical_path(&layout, Path::new("/nix/store/out")).join("bin");
        std::fs::create_dir_all(&out_bin).unwrap();
        symlink("/nix/store/unwrapped/bin/nix", out_bin.join("nix")).unwrap();
        assert!(
            !out_bin.join("nix").exists(),
            "the absolute symlink must be unresolvable on the host (the bug's precondition)"
        );

        let stdout = "/nix/store/out-man\n/nix/store/out\n";
        assert_eq!(
            select_marked_output(&layout, stdout, "nix", "bin/nix").unwrap(),
            PathBuf::from("/nix/store/out"),
            "the bin-bearing output is selected by the symlink entry, not by following it"
        );

        // and a genuinely-absent marker still errors (no false positive).
        assert!(select_marked_output(&layout, stdout, "nix", "bin/absent").is_err());
    }

    /// The channel source is what the collector kept reclaiming and the next command kept writing
    /// back, so reading its path out of the metadata is what makes rooting it possible at all.
    #[test]
    fn source_path_parsing_takes_the_metadata_path_line() {
        // The real shape, ANSI-bold labels included: `Path:` is not the only line, and `Locked URL`
        // sits right above it.
        let meta = "\u{1b}[1mResolved URL:\u{1b}[0m  github:NixOS/nixpkgs/nixos-unstable\n\
                    \u{1b}[1mLocked URL:\u{1b}[0m    github:NixOS/nixpkgs/9ae611a4?narHash=sha256-x\n\
                    \u{1b}[1mPath:\u{1b}[0m          /nix/store/llgwlxshmy0ifvxh7f8wq53vk5x7vd13-source\n\
                    \u{1b}[1mRevision:\u{1b}[0m      9ae611a455b90cf061d8f332b977e387bda8e1ca\n";
        assert_eq!(
            source_path_from_metadata(meta),
            Some(PathBuf::from(
                "/nix/store/llgwlxshmy0ifvxh7f8wq53vk5x7vd13-source"
            ))
        );

        // No `Path:` line at all — the caller then leaves the source unrooted rather than guessing.
        assert_eq!(source_path_from_metadata("Revision: abc\n"), None);

        // The prefix requirement is a guard, not decoration: only a logical store path may reach
        // the command that roots it, so a `Path:` naming anything else yields nothing.
        assert_eq!(source_path_from_metadata("Path:  /etc/passwd\n"), None);
        assert_eq!(source_path_from_metadata("Path:  relative/thing\n"), None);
        // A *sub*-path is not a store path either: rooting `…-source/pkgs` would root nothing.
        assert_eq!(
            source_path_from_metadata("Path:  /nix/store/abc-source/pkgs\n"),
            None
        );
        assert_eq!(source_path_from_metadata("Path:  /nix/store/\n"), None);
    }

    #[test]
    fn expr_stamp_path_and_digest_are_well_formed() {
        // The stamp is a sibling of the out-link, appended (not extension-replaced) so a dotted
        // gcroot name keeps all of it.
        assert_eq!(
            expr_stamp_path(Path::new("/g/guidata")),
            PathBuf::from("/g/guidata.expr")
        );
        assert_eq!(
            expr_stamp_path(Path::new("/g/deb-a.b")),
            PathBuf::from("/g/deb-a.b.expr")
        );
        // The digest is a stable 64-hex SHA-256 that distinguishes expressions.
        assert_eq!(expr_digest("x").len(), 64);
        assert_eq!(expr_digest("x"), expr_digest("x"));
        assert_ne!(expr_digest("x"), expr_digest("y"));
    }

    #[test]
    fn reuse_built_expr_reuses_only_the_same_expression_and_a_live_marked_output() {
        // The correctness spine of the `provision_expr` short-circuit, without a real nix: it must
        // reuse a build only when the expression is unchanged, the out-link still points where the
        // stamp says, and the marked output is still there — and must fall through to a rebuild
        // (None) on any change, above all a changed expression or a repointed out-link.
        let base = TmpDir::new();
        let layout = Layout::under(&base.join("sbx"));

        // A fabricated built output: a logical /nix/store path whose physical copy carries the marker.
        let logical = PathBuf::from("/nix/store/00000000000000000000000000000000-probe");
        let physical = physical_path(&layout, &logical);
        std::fs::create_dir_all(physical.join("bin")).unwrap();
        std::fs::write(physical.join("bin").join("tool"), b"x").unwrap();

        // The out-link points at the logical path, exactly as `nix build --out-link` leaves it.
        let gcroot = base.join("roots").join("probe");
        std::fs::create_dir_all(gcroot.parent().unwrap()).unwrap();
        std::os::unix::fs::symlink(&logical, &gcroot).unwrap();

        let marker = "bin/tool";
        let stamp = expr_stamp_path(&gcroot);
        let da = expr_digest("EXPR-A");
        let db = expr_digest("EXPR-B");

        // No stamp yet (a first provision) → rebuild.
        assert!(reuse_built_expr(&layout, &gcroot, marker, &stamp, &da).is_none());

        // Stamp records EXPR-A and the marked out-link is live → reuse, returning the logical path.
        write_expr_stamp(&stamp, &da, &logical);
        assert_eq!(
            reuse_built_expr(&layout, &gcroot, marker, &stamp, &da),
            Some(logical.clone())
        );

        // THE headline: a changed expression (EXPR-B) over the SAME stamp/out-link must rebuild
        // (None), never serve the stale EXPR-A output. A naive rev-only key would fail here.
        assert!(reuse_built_expr(&layout, &gcroot, marker, &stamp, &db).is_none());

        // The second headline, and the one a digest alone cannot answer: the out-link repointed
        // under a stamp nobody updated. That is what a `[packages]` entry moved from `flake:` to
        // `nix:` and back leaves behind when the `nix:` reference is not pinned — both root at
        // `<gcroots>/<name>`, and that build stamps nothing — and reusing here would serve nixpkgs'
        // output under the flake package's name without ever building the flake.
        let other = PathBuf::from("/nix/store/11111111111111111111111111111111-other");
        let other_physical = physical_path(&layout, &other);
        std::fs::create_dir_all(other_physical.join("bin")).unwrap();
        std::fs::write(other_physical.join("bin").join("tool"), b"x").unwrap();
        std::fs::remove_file(&gcroot).unwrap();
        std::os::unix::fs::symlink(&other, &gcroot).unwrap();
        assert!(
            reuse_built_expr(&layout, &gcroot, marker, &stamp, &da).is_none(),
            "the expression is unchanged, but the out-link it was stamped for has moved"
        );
        std::fs::remove_file(&gcroot).unwrap();
        std::os::unix::fs::symlink(&logical, &gcroot).unwrap();

        // A stamp written before the target was recorded carries the digest alone: it rebuilds
        // once rather than short-circuiting on a claim it cannot support.
        std::fs::write(&stamp, &da).unwrap();
        assert!(reuse_built_expr(&layout, &gcroot, marker, &stamp, &da).is_none());
        write_expr_stamp(&stamp, &da, &logical);
        assert!(reuse_built_expr(&layout, &gcroot, marker, &stamp, &da).is_some());

        // A missing marker → rebuild, even though the stamp matches (the output is not the one wanted).
        assert!(reuse_built_expr(&layout, &gcroot, "bin/gone", &stamp, &da).is_none());

        // A garbage-collected output (the out-link's target is gone) → rebuild rather than reuse.
        std::fs::remove_dir_all(&physical).unwrap();
        assert!(reuse_built_expr(&layout, &gcroot, marker, &stamp, &da).is_none());
    }

    /// A stand-in `nix build` that counts its runs, leaves its out-links the way nix names them
    /// (`<link>` for the default output, `<link>-<output>` for the others) and prints the outputs.
    /// Each entry of `outputs` is `(link suffix, logical store path)`, `""` for the default output.
    fn counting_nix(dir: &Path, outputs: &[(&str, &str)]) -> PathBuf {
        let nix = dir.join("nix");
        let mut body = String::from(
            "d=\"$(dirname \"$0\")\"\n\
             echo x >> \"$d/runs\"\n\
             while [ $# -gt 0 ]; do [ \"$1\" = --out-link ] && link=\"$2\"; shift; done\n",
        );
        for (suffix, logical) in outputs {
            body.push_str(&format!(
                "ln -sfn {logical} \"$link{suffix}\"\necho {logical}\n"
            ));
        }
        crate::testutil::write_script(&nix, &body);
        nix
    }

    fn runs(dir: &Path) -> usize {
        std::fs::read_to_string(dir.join("runs")).map_or(0, |r| r.lines().count())
    }

    /// A built output, as the store holds it: a logical path whose physical copy carries `marker`.
    fn built_output(layout: &Layout, logical: &str, marker: &str) {
        let physical = physical_path(layout, Path::new(logical)).join(marker);
        std::fs::create_dir_all(physical.parent().unwrap()).unwrap();
        std::fs::write(physical, b"x").unwrap();
    }

    const PINNED: &str = "github:NixOS/nixpkgs/0123456789abcdef0123456789abcdef01234567";
    const OUT: &str = "/nix/store/00000000000000000000000000000000-tool";

    /// A launch provisions its whole base userland through `provision`, and every call ran
    /// `nix build` even when the output was already built and rooted: a warm launch paid a process
    /// and an evaluation for each package it already held. A second call with the same inputs must
    /// not run nix, and returns the same output.
    #[test]
    fn a_built_attribute_is_served_again_without_running_nix() {
        let data = TmpDir::new();
        let layout = Layout::under(&data.join("sbx"));
        built_output(&layout, OUT, "bin/tool");
        let nix = counting_nix(data.path(), &[("", OUT)]);
        let gcroot = data.path().join("roots").join("tool");
        let provision_once = || {
            crate::testutil::result_past_etxtbsy("nix", || {
                provision(&nix, &layout, &gcroot, PINNED, "tool", "bin/tool")
            })
            .unwrap()
        };

        assert_eq!(provision_once(), PathBuf::from(OUT));
        assert_eq!(runs(data.path()), 1, "a first provision builds");
        assert_eq!(provision_once(), PathBuf::from(OUT));
        assert_eq!(runs(data.path()), 1, "a warm provision must not run nix");
    }

    /// The output a build selects is often not the default one (`jq`'s binaries are in `jq.bin`),
    /// and nix then roots it at `<gcroot>-bin`, never at `<gcroot>`. The reuse must find it there,
    /// or every such package rebuilds on every launch.
    #[test]
    fn a_built_attribute_whose_output_is_not_the_default_one_is_served_again() {
        let data = TmpDir::new();
        let layout = Layout::under(&data.join("sbx"));
        let bin = "/nix/store/11111111111111111111111111111111-jq-bin";
        let man = "/nix/store/22222222222222222222222222222222-jq-man";
        built_output(&layout, bin, "bin/jq");
        built_output(&layout, man, "share/man/jq.1");
        let nix = counting_nix(data.path(), &[("-bin", bin), ("-man", man)]);
        let gcroot = data.path().join("roots").join("jq");
        for _ in 0..2 {
            let got = crate::testutil::result_past_etxtbsy("nix", || {
                provision(&nix, &layout, &gcroot, PINNED, "jq", "bin/jq")
            })
            .unwrap();
            assert_eq!(got, PathBuf::from(bin));
        }
        assert_eq!(
            runs(data.path()),
            1,
            "the `-bin` out-link roots the stamped output"
        );
    }

    /// Every input that decides the output must send the call back to nix when it changes: the
    /// revision, the licence allowance, the marker, an out-link no longer pointing at the stamped
    /// output, a collected output, and a reference that is not pinned to a revision at all.
    #[test]
    fn a_changed_input_or_a_lost_output_runs_nix_again() {
        let data = TmpDir::new();
        let layout = Layout::under(&data.join("sbx"));
        built_output(&layout, OUT, "bin/tool");
        built_output(&layout, OUT, "bin/other");
        let nix = counting_nix(data.path(), &[("", OUT)]);
        let gcroot = data.path().join("roots").join("tool");
        let call = |flake_ref: &str, marker: &str, unfree: bool| {
            crate::testutil::result_past_etxtbsy("nix", || {
                if unfree {
                    provision_unfree(&nix, &layout, &gcroot, flake_ref, "tool", marker)
                } else {
                    provision(&nix, &layout, &gcroot, flake_ref, "tool", marker)
                }
            })
            .unwrap();
        };
        let expected = std::cell::Cell::new(0);
        let check = |what: &str, flake_ref: &str, marker: &str, unfree: bool| {
            call(flake_ref, marker, unfree);
            expected.set(expected.get() + 1);
            assert_eq!(runs(data.path()), expected.get(), "{what} must run nix");
        };

        check("a first provision", PINNED, "bin/tool", false);
        let rolled = "github:NixOS/nixpkgs/89abcdef0123456789abcdef0123456789abcdef";
        check("another revision", rolled, "bin/tool", false);
        check("the licence allowance", rolled, "bin/tool", true);
        check("another marker", rolled, "bin/other", true);
        check(
            "an unpinned reference",
            "github:NixOS/nixpkgs/nixos-unstable",
            "bin/tool",
            false,
        );
        check(
            "the same unpinned reference",
            "github:NixOS/nixpkgs/nixos-unstable",
            "bin/tool",
            false,
        );

        // Warm again, then lose what the stamp vouches for.
        check(
            "a return to the pinned reference",
            PINNED,
            "bin/tool",
            false,
        );
        call(PINNED, "bin/tool", false);
        assert_eq!(runs(data.path()), expected.get(), "warm again");
        std::fs::remove_file(&gcroot).unwrap();
        std::os::unix::fs::symlink("/nix/store/33333333333333333333333333333333-x", &gcroot)
            .unwrap();
        check("an out-link that moved", PINNED, "bin/tool", false);
        std::fs::remove_dir_all(physical_path(&layout, Path::new(OUT))).unwrap();
        built_output(&layout, OUT, "share/doc");
        let e = crate::testutil::result_past_etxtbsy("nix", || {
            provision(&nix, &layout, &gcroot, PINNED, "tool", "bin/tool")
        });
        assert!(
            e.is_err(),
            "a collected output is rebuilt, and this one lacks its marker"
        );
        assert_eq!(
            runs(data.path()),
            expected.get() + 1,
            "a collected output must run nix"
        );
    }

    /// A marker that is not a relative path inside an output is refused by every provisioner before
    /// nix runs: joined onto an output's tree, an absolute one would probe a host file and `..` a
    /// sibling's tree.
    #[test]
    fn a_marker_outside_the_output_is_refused_before_nix_runs() {
        let data = TmpDir::new();
        let nix = data.path().join("nix");
        let ran = data.path().join("ran");
        crate::testutil::write_script(
            &nix,
            &format!("echo x >> {}", crate::testutil::sh_word(&ran)),
        );
        let layout = Layout::under(data.path());
        let gcroot = data.path().join("roots").join("pkg");
        for marker in ["", "/etc/passwd", "../x", "bin/../../x", "./bin"] {
            let refusals = [
                provision(
                    &nix,
                    &layout,
                    &gcroot,
                    "github:NixOS/nixpkgs/x",
                    "hello",
                    marker,
                ),
                provision_flake(&nix, &layout, &gcroot, "github:o/r", "pkg", marker),
                provision_expr(&nix, &layout, &gcroot, "{ }", "pkg", marker),
            ];
            for (i, refused) in refusals.into_iter().enumerate() {
                let e = refused.expect_err(marker);
                assert_eq!(
                    e.kind(),
                    io::ErrorKind::InvalidInput,
                    "provisioner {i}, `{marker}`: {e}"
                );
            }
        }
        assert!(!ran.exists(), "nix ran for a refused marker");
        assert!(check_marker("bin").is_ok() && check_marker("lib/locale/locale-archive").is_ok());
    }

    /// Only a line naming a store path is probed for the marker. Every line is mapped under the
    /// store root, so a line nix did not mean as an output, such as nix's own `/nix/var` state,
    /// would otherwise be selected wherever that tree happens to carry the marker.
    #[test]
    fn only_a_store_path_line_is_selected_as_an_output() {
        let data = TmpDir::new();
        let layout = Layout::under(data.path());
        let state = physical_path(&layout, Path::new("/nix/var/nix/profiles"));
        std::fs::create_dir_all(state.join("bin")).unwrap();
        let out = physical_path(&layout, Path::new("/nix/store/aaaa-pkg"));
        std::fs::create_dir_all(out.join("bin")).unwrap();

        let refused = select_marked_output(&layout, "/nix/var/nix/profiles\n", "pkg", "bin");
        assert_eq!(refused.unwrap_err().kind(), io::ErrorKind::NotFound);
        let chosen = select_marked_output(
            &layout,
            "/nix/var/nix/profiles\n/nix/store/aaaa-pkg\n",
            "pkg",
            "bin",
        )
        .unwrap();
        assert_eq!(chosen, Path::new("/nix/store/aaaa-pkg"));
    }

    /// A nix that does not answer holds a launch no longer than the deadline, and leaves the source
    /// unrooted.
    #[test]
    fn a_nix_that_does_not_answer_does_not_hold_the_channel_source_root() {
        let tmp = TmpDir::new();
        let layout = Layout::under(&tmp.path().join("data"));
        std::fs::create_dir_all(layout.data_dir()).unwrap();
        let nix = tmp.join("nix");
        let asked = tmp.join("asked");
        crate::testutil::write_script(
            &nix,
            &format!("echo asked > '{}'; exec sleep 600", asked.display()),
        );
        let roots = layout.data_dir().join("gcroots");
        let at = roots.clone();
        // A stand-in just written can meet `ETXTBSY` while a forking thread holds it open, which this
        // function swallows with every other failure, so the call is repeated until nix was asked.
        crate::testutil::returns_within(
            Duration::from_secs(60),
            "a launch rooting its channel's source",
            move || {
                while !asked.exists() {
                    let short = Duration::from_millis(500);
                    root_channel_source_within(short, &nix, &layout, &at, "github:NixOS/nixpkgs/x");
                }
            },
        );
        assert!(!roots.exists(), "a source nobody named was rooted");
    }

    /// The directory the channel source is rooted in is created owner-only, as every other gcroot
    /// directory is, whatever the umask: it sits in the data directory, which is kept to its owner.
    /// The engine is a pair of stand-ins in the layout's own engine directory, so nothing is
    /// downloaded and the nix the host carries is never asked.
    #[test]
    fn the_channel_source_is_rooted_in_an_owner_only_directory() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = TmpDir::new();
        let layout = Layout::under(&tmp.path().join("data"));
        let engine = layout.engine_dir();
        std::fs::create_dir_all(&engine).unwrap();
        let nix = engine.join("nix");
        crate::testutil::write_script(
            &nix,
            "echo 'Path: /nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-source'",
        );
        crate::testutil::write_script(&engine.join("nix-store"), "exit 0");
        let roots = layout.data_dir().join("gcroots").join("channel");

        // A stand-in just written can meet `ETXTBSY` while a forking thread holds it open, and this
        // function swallows every failure, so the call is repeated until the directory is there.
        for _ in 0..50 {
            root_channel_source(&nix, &layout, &roots, "github:NixOS/nixpkgs/x");
            if roots.is_dir() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }

        for dir in [roots.parent().unwrap(), roots.as_path()] {
            let mode = std::fs::metadata(dir).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o700, "{}", dir.display());
        }
    }
}

/// Provisioning a real package needs a real nix, so this is an integration check:
/// it skips where nix is absent, and otherwise asserts that `provision` realises a
/// pinned package into the user-owned store, rooted by a gcroot.
#[cfg(test)]
mod provision_tests {
    use super::*;
    use crate::store::channel::NIXPKGS_LOCK;
    use crate::store::{LockTarget, resolve_nix};

    use crate::testutil::TmpDir;

    #[test]
    fn provision_realises_a_pinned_package_into_the_user_store_with_a_gcroot() {
        let Some(nix) = resolve_nix(None) else {
            skip_incapable!("skipping provision: no nix on PATH");
            return;
        };
        let base = TmpDir::new();
        let layout = Layout::under(&base.join("sbx"));
        let nixpkgs = LockTarget::global(&layout, None)
            .resolve(&nix, &layout)
            .expect("resolve pinned nixpkgs");
        let gcroot = base.join("roots").join("hello");

        let logical = provision(&nix, &layout, &gcroot, &nixpkgs, "hello", "bin/hello")
            .expect("provision hello");

        // the reported path is the in-sandbox logical form
        assert!(
            logical.starts_with("/nix/store"),
            "not logical: {}",
            logical.display()
        );
        // it physically exists in sbx's store, never the host
        assert!(
            physical_path(&layout, &logical).join("bin/hello").exists(),
            "hello missing from sbx's store"
        );
        // a gcroot symlink was created to keep it alive across GC
        assert!(
            std::fs::symlink_metadata(&gcroot).is_ok(),
            "no gcroot created at {}",
            gcroot.display()
        );
        // the channel revision was recorded so it stays fixed across sbx updates
        assert!(
            layout.data_dir().join(NIXPKGS_LOCK).is_file(),
            "channel lock not seeded"
        );
    }

    #[test]
    fn provision_expr_short_circuits_a_repeat_and_rebuilds_a_changed_expression() {
        let Some(nix) = resolve_nix(None) else {
            skip_incapable!("skipping provision_expr: no nix on PATH");
            return;
        };
        // What this builds is in no cache, and nix builds into a store that is not the host's only
        // in its sandbox, which takes a user namespace. A download needs none.
        if !matches!(crate::probe_userns(), crate::Userns::Ok) {
            skip_incapable!(
                "skipping provision_expr: no capable user namespace, which nix builds in"
            );
            return;
        }
        let base = TmpDir::new();
        let layout = Layout::under(&base.join("sbx"));
        let Ok(nixpkgs) = LockTarget::global(&layout, None).resolve(&nix, &layout) else {
            skip_incapable!("skipping provision_expr: cannot resolve nixpkgs (offline?)");
            return;
        };
        let system = format!("{}-linux", std::env::consts::ARCH);
        let gcroot = base.join("roots").join("probe");
        // A trivial `getFlake` runCommand whose output differs by `tag`; `--expr` is pure (the rev is
        // locked), so no `--impure` is needed.
        let expr = |tag: &str| {
            format!(
                "let pkgs = (builtins.getFlake \"{nixpkgs}\").legacyPackages.{system}; \
                 in pkgs.runCommand \"sbx-scprobe\" {{}} ''mkdir -p $out; echo {tag} > $out/tag''"
            )
        };
        let read_tag = |p: &Path| {
            std::fs::read_to_string(physical_path(&layout, p).join("tag"))
                .unwrap()
                .trim()
                .to_string()
        };

        // First build (real nix): produces the AAA output and writes the expr stamp.
        let Some(out_a) = crate::testutil::provisioned("provision_expr", || {
            provision_expr(&nix, &layout, &gcroot, &expr("AAA"), "probe", "tag")
        }) else {
            return;
        };
        assert_eq!(read_tag(&out_a), "AAA");
        assert!(
            expr_stamp_path(&gcroot).exists(),
            "a successful build stamps the expression"
        );

        // The same expression again short-circuits WITHOUT spawning nix — proven by passing a
        // nonexistent nix binary: reaching the build would error, so returning the same output is
        // proof the reuse path was taken.
        let out_a2 = provision_expr(
            Path::new("/nonexistent/sbx-nix"),
            &layout,
            &gcroot,
            &expr("AAA"),
            "probe",
            "tag",
        )
        .expect("an unchanged expression must reuse the build without spawning nix");
        assert_eq!(out_a2, out_a);

        // A changed expression MUST rebuild through real nix (not serve the stale AAA out-link).
        let out_b = provision_expr(&nix, &layout, &gcroot, &expr("BBB"), "probe", "tag")
            .expect("a changed expression rebuilds");
        assert_ne!(
            out_b, out_a,
            "a changed expression must produce a new output"
        );
        assert_eq!(read_tag(&out_b), "BBB");
    }
}

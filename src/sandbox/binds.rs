//! Building a concrete [`SandboxSpec`] for a project: the zones (hidden /
//! read-only / writable), a synthetic identity, and the hermetic-FHS userland
//! resolved elsewhere.
//!
//! The assembly itself ([`assemble`]) is pure — it turns already-resolved paths
//! into mounts and environment — so it is unit-testable without touching nix or
//! the filesystem. The surrounding I/O (canonicalising the project root,
//! materialising the synthetic `/etc` files, reading the host uid) is kept in
//! thin wrappers around it.
//!
//! Integrity note: the synthetic `/etc/passwd`/`/etc/group` are bound read-only,
//! but a read-only bind only freezes the *mountpoint*, not the *inode*. So the
//! files must live **outside** every read-write bind — otherwise a same-uid
//! process could rewrite the inode through that read-write alias and the change
//! would surface at the read-only `/etc/passwd`. [`launch_etc`] puts them
//! in a directory of the launch's own, beside everything a cage writes, for exactly this reason.

mod held;
mod nesting;
mod runtime;
mod synthetic;

use super::spec::{Mount, NetPolicy, SandboxSpec, SpecError};
use std::ffi::OsString;
use std::io;
use std::path::{Path, PathBuf};

use self::held::hold_parents;
pub(crate) use self::held::{held_source_check, hold_bind_sources};
pub(crate) use self::nesting::{
    bind_reaches_the_cage, launch_mount_over, launch_unestablishable_bind_warning,
    structural_nesting_warning, unestablishable_bind_warning,
};
pub(crate) use self::runtime::{
    Runtime, dir_as_entered, home_src, project_id, project_identity, project_lane_pool,
    project_runtime_id,
};
use self::runtime::{canonicalize_project, project_runtime};
pub(super) use self::synthetic::hosts_contents;
use self::synthetic::{
    SHELL_RC_CONTENTS, current_identity, launch_etc, machine_id_contents, materialize_etc, stage,
    stage_executable,
};

/// The sandbox's `$HOME` inside the sandbox. Distinct from the host's, and the
/// passwd entry and the writable home bind all agree on it.
const SANDBOX_HOME: &str = "/home/sandbox";

/// The in-sandbox shell path. A hermetic sandbox has no host `/usr`, so `/bin/sh`
/// is synthesised as a symlink to the nix shell; scripts and `system(3)` resolve
/// here, and the synthetic passwd points its shell field at the same path.
pub(super) const SANDBOX_SHELL: &str = "/bin/sh";

/// Where the **nix-ld** shim is bound: the standard interpreter path a *foreign* (non-nix) binary
/// hard-codes, which each architecture's ABI sets for itself, down to the directory. A nix-built
/// binary finds its loader by absolute RPATH and never comes here; an npm or pip artefact does,
/// and the shim then re-execs it against the base loader named by `NIX_LD`. This is the value
/// `resolve_userland` produces as `interp_dest`, named here so a cage assembled from another
/// cage's mounts can recognise it without carrying the userland along.
pub(super) const LOADER_DEST: &str = if cfg!(target_arch = "aarch64") {
    "/lib/ld-linux-aarch64.so.1"
} else {
    "/lib64/ld-linux-x86-64.so.2"
};

/// The in-sandbox `/bin/bash`, synthesised as a symlink to the same nix shell as
/// `/bin/sh`. A great many upstream scripts carry a `#!/bin/bash` shebang (a host
/// path a hermetic cage lacks), so the kernel cannot exec them without this name.
///
/// It is the *same* binary `/bin/sh` already exposes — a second name for an
/// interpreter already present, not a new mount — so it adds no exposure, only the
/// name a `#!/bin/bash` shebang assumes. Also the shell `sbx session attach` execs inside a
/// running cage (an absolute path that resolves in the cage's own mount namespace).
pub(crate) const SANDBOX_BASH: &str = "/bin/bash";

/// The line a cage wrapper ends on: it runs the command riding `"$@"` in place of the wrapper's
/// shell, so the command keeps the pid, the signals and the exit status.
///
/// The `--` ends `exec`'s own options. Without it, bash reads a command whose first word starts
/// with a dash as options of `exec`: `-c` empties the command's environment, `-l` and `-a`
/// change its `argv[0]`, and any other dash-led word is refused as an invalid option, exit 2. With
/// it, that word is looked up as a program like any other, which is what `sbx run --` promises;
/// every wrapper runs under bash, as the `exec` of dash does not take the `--`.
pub(crate) const EXEC_COMMAND: &str = "exec -- \"$@\"";

/// The argument list of a step sbx runs in the cage ahead of the command: `script` under `shell`,
/// with `label` its `$0`, ending on [`EXEC_COMMAND`]. The caller appends what the script reads as
/// arguments, then the command, so neither is ever interpolated into the script.
///
/// Such a step starts in the cage's environment, where a configuration may set `BASH_ENV`, export a
/// shell function or have `SHELLOPTS` trace with a `PS4` that runs a command, and it can run ahead
/// of the filter `[proc]` and `[fs] scan` put on the command. `-p` has the shell take none of them.
/// They still reach the command, whose own shells honor them, but for `SHELLOPTS` and `BASHOPTS`:
/// bash hands those on as the options it runs with, which is why `set +p` gives that one back first.
pub(crate) fn step_ahead(shell: &Path, script: &str, label: &str) -> Vec<OsString> {
    vec![
        shell.as_os_str().to_owned(),
        OsString::from("-pc"),
        OsString::from(format!("{script}set +p; {EXEC_COMMAND}")),
        OsString::from(label),
    ]
}

/// The in-sandbox `/usr/bin/env`, synthesised as a symlink to coreutils' `env`. An
/// interpreted tool's `#!/usr/bin/env <interp>` shebang resolves through it (a hermetic
/// cage has no host `/usr`). With `/bin/sh` and `/bin/bash` these are the three FHS
/// paths nix's own ecosystem standardises, so synthesising it follows nix convention
/// rather than working around it.
pub(super) const SANDBOX_ENV: &str = "/usr/bin/env";

/// The in-sandbox `/usr/bin/ldd`, synthesised as a symlink to glibc's own `ldd`. A hermetic cage
/// has no host `/usr`, and the absence is not merely a missing convenience: a program that asks
/// which C library it is running on reads this **literal path** rather than searching `PATH`, so
/// it gets neither an answer nor an error it can act on. That was measured, on an Electron
/// application whose bundled `detect-libc` opens exactly this path: without it the application
/// took `SIGILL` seconds after start, and with it the same launch runs.
///
/// Like the other synthetic FHS names it adds no exposure — the answer it gives is which libc the
/// cage already runs, and the file it links to is in the base closure the cage already carries.
pub(super) const SANDBOX_LDD: &str = "/usr/bin/ldd";

/// The in-sandbox `/usr/bin/xdg-open`, synthesised as a tiny shell script. A
/// hermetic cage has no host display, no browser, and no file manager, so a tool
/// that calls `xdg-open <file|url>` (an OAuth device-auth flow that auto-opens the
/// verification URL, a "open the docs" link, an image viewer) would otherwise fail
/// with `Executable not found in $PATH: "xdg-open"` and abort the flow. The stub
/// surfaces the argument on stderr so the user can act on it (open the URL in their
/// host browser, view the file), and exits 0 so the caller treats the open as
/// non-fatal and continues — a device-auth flow then proceeds while the user
/// completes auth. Like the other synthetic FHS affordances it adds no exposure:
/// it owns no data, opens nothing.
const XDG_OPEN_INCAGE: &str = "/usr/bin/xdg-open";

/// The directory holding sbx's URL router, placed **first** on `PATH` — and the one place the
/// cage's `PATH` order is sbx's rather than the project's.
///
/// Everything else on `PATH` follows the rule stated where it is built: a declared tool wins over
/// an agent-activated one, which wins over the base userland, and the synthetic `/usr/bin` comes
/// last so it shadows nothing. That order leaves `xdg-open` resolvable from a directory the cage
/// can write: the mise shims directory lives in the writable home and precedes `/usr/bin`, so a
/// process inside the cage can drop its own `xdg-open` there and every later caller resolves it
/// — the read-only bind at [`XDG_OPEN_INCAGE`] is simply never reached.
///
/// What that substitution buys is narrow but real, and it is worth naming precisely. The cage is
/// one trust domain: a process inside it can already execute whatever it likes, so this is not an
/// escape and not a privilege boundary. What it buys is the ability to **substitute the page the
/// user asked for** — the user clicks "sign in", the application hands the URL to the router, and
/// a look-alike opens in the in-cage browser instead of the provider. Credentials the user types
/// there are for a third-party service the cage otherwise never sees. Displaying a page is
/// something anything in the cage can do unaided; intercepting a URL the *user* initiated is not.
///
/// So this directory is first, and it holds exactly one name — the router. The inversion is
/// bounded to that name deliberately: it is the name no project can usefully own (a hermetic cage
/// has no desktop, so a real `xdg-utils` here would open nothing), and the one profiles already
/// rewrite by hand for want of a way to declare it.
///
/// Both halves of that are enforced by the mount plan rather than merely arranged: every component
/// of this path is a mountpoint, so no ancestor can be renamed aside and rebuilt around a forged
/// router, and the directory itself is a read-only bind, so nothing in the cage can drop a second
/// name into the directory that leads `PATH`. See [`cage_mounts`] for the chain.
const OPEN_ROUTER_DIR: &str = "/opt/sbx/open";

/// Where the router is bound inside [`OPEN_ROUTER_DIR`]. The same file as [`XDG_OPEN_INCAGE`],
/// exposed under a second name: the FHS path stays for anything that calls it absolutely, and this
/// one is what `PATH` resolves.
const OPEN_ROUTER_INCAGE: &str = "/opt/sbx/open/xdg-open";

/// sbx's own directory inside the cage: the parent of [`OPEN_ROUTER_DIR`] and of everything else
/// the launcher mounts for its own plumbing (the egress CA, the task client, the mise pools).
const SBX_INCAGE_DIR: &str = "/opt/sbx";

/// The FHS parent of [`SBX_INCAGE_DIR`]. Named because the cage mounts it: it is the first link of
/// the router's mountpoint chain (see [`cage_mounts`]), not a path anything is bound *at*.
const OPT_DIR: &str = "/opt";

/// Where sbx's IANA zone database appears in the cage: the FHS path glibc, `iana-time-zone` and
/// every language runtime look under, so `TZDIR` names it and [`CAGE_LOCALTIME`] points into it.
pub(super) const CAGE_ZONEINFO: &str = "/usr/share/zoneinfo";

/// The cage's local-zone pointer. A **symlink** into [`CAGE_ZONEINFO`], never a copy of the zone
/// file: an FHS resolver reads the zone *name* by resolving this link and stripping the database
/// prefix, so a regular file here answers "what offset" but not "which zone" — the very question
/// the resolvers that failed without it are asking.
pub(super) const CAGE_LOCALTIME: &str = "/etc/localtime";

/// The zone a cage runs in when no config named one. UTC, not "absent": a cage with no
/// `/etc/localtime` fails an FHS zone resolver outright, and this is the one zone that is a real,
/// resolvable answer while disclosing nothing about where the host is. Naming a different zone is
/// the user's call ([`crate::config::Resolved::timezone`]), because *which* zone is a location
/// signal.
pub(crate) const DEFAULT_ZONE: &str = "UTC";

/// Where the synthetic ssh client config is bound read-only. This is OpenSSH's compiled-in
/// **system-wide** path (verified against the binary the cage actually runs), which is the last file
/// an ssh client reads: since the first value obtained for a keyword wins, a `~/.ssh/config` block
/// of the cage's own overrides everything written here. A hermetic cage carries no `/etc/ssh`, so
/// this shadows nothing.
pub(crate) const SSH_CONFIG_INCAGE: &str = "/etc/ssh/ssh_config";

/// The resolved hermetic userland (provided by the nix resolver). A nix binary
/// finds its own libraries by absolute RPATH, so a read-only `/nix` suffices for
/// it and it is never steered by the sandbox's library search. *Foreign* binaries
/// (npm/pip artefacts) instead hard-code the standard interpreter ([`LOADER_DEST`]);
/// the sandbox binds a small **nix-ld** shim there, which reads `NIX_LD` (the real
/// base loader) and `NIX_LD_LIBRARY_PATH` (the base libraries) and re-execs the
/// real loader for them. Crucially the base libraries are exposed *only* this way,
/// not on `LD_LIBRARY_PATH`: that keeps a nix tool pinned to a different glibc on
/// its own libc (via RPATH) instead of being forced onto the base one, which would
/// skew its ABI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Userland {
    /// The logical store roots of the base userland (glibc, the gcc runtime, the
    /// shell, coreutils, the nix-ld shim) — the closures a project's own store must
    /// carry to run the base. Surfaced explicitly by the resolver rather than
    /// reconstructed from the scattered sub-paths below, so none is forgotten.
    pub(crate) base_roots: Vec<PathBuf>,
    /// The nix-ld shim file, bound at the standard interpreter path so a foreign
    /// binary that hard-codes it is intercepted by it.
    pub(crate) interp_src: PathBuf,
    /// sbx's own CA bundle (`cacert`'s `ca-bundle.crt`), bound read-only at the standard
    /// certificate paths so the cage's TLS trusts a known set of roots without depending on
    /// the host. A physical bind source (it backs a mount), unlike the logical store paths
    /// elsewhere on this type.
    pub(crate) ca_bundle_src: PathBuf,
    /// Where the interpreter shim is exposed ([`LOADER_DEST`]).
    pub(crate) interp_dest: PathBuf,
    /// The real base loader the shim re-execs for a foreign binary, as the in-sandbox
    /// logical path it carries in `NIX_LD`.
    pub(crate) base_loader: PathBuf,
    /// Base library directories the shim exposes to foreign binaries via
    /// `NIX_LD_LIBRARY_PATH` — never `LD_LIBRARY_PATH` (see the type note).
    pub(crate) foreign_lib_paths: Vec<PathBuf>,
    /// Directories joined into `PATH`.
    pub(crate) bin_paths: Vec<PathBuf>,
    /// Host path of the provisioned distribution root filesystem the cage runs on, when a config
    /// declared one. `None` is the hermetic userland every other field on this type describes, and
    /// the two are exclusive: a declared distribution supplies the shell, the loader and the FHS
    /// paths listed in [`DISTRO_SUPPLIED`], which are then not emitted.
    ///
    /// Bound **read-only** at the cage root. Read-only is the shape, not a precaution: with a
    /// read-write bind bubblewrap creates a missing mountpoint *inside the artefact itself*, so one
    /// cage would alter the tree every other cage on the same image reads. It is also what makes
    /// the substrate's rule hold in the filesystem rather than by convention, since nothing in the
    /// cage can then change the userland it runs on.
    pub(crate) distro: Option<PathBuf>,
    /// The shell binary `/bin/sh` links to and the default command runs.
    pub(crate) shell_bin: PathBuf,
    /// The coreutils `env` binary `/usr/bin/env` links to, so an interpreted tool's
    /// `#!/usr/bin/env <interp>` shebang resolves. A hermetic cage has no host `/usr`;
    /// `/bin/sh`, `/bin/bash` and `/usr/bin/env` are the FHS paths nix's own ecosystem
    /// standardizes, so synthesising it follows nix convention. An in-sandbox logical
    /// path (it resolves through the store bound at `/nix`).
    pub(crate) env_bin: PathBuf,
    /// The glibc `ldd` `/usr/bin/ldd` links to. A hermetic cage has no host `/usr`, and a
    /// packaged application that asks which libc it is running on reads **that literal path**
    /// rather than searching `PATH` — `detect-libc`, bundled in a great many Node applications,
    /// is the one this was measured on. An in-sandbox logical path (it resolves through the store
    /// bound at `/nix`), and glibc's own `bin` output rather than the `out` the loader comes from,
    /// because `ldd` ships only in `bin`.
    pub(crate) ldd_bin: PathBuf,
    /// The in-cage egress forwarder (`socat`), as an in-sandbox logical path. Invoked
    /// by absolute path from the allowlist-posture wrapper; off `PATH` and untouched by
    /// other postures.
    pub(crate) socat_bin: PathBuf,
    /// The in-cage mise engine, as an in-sandbox logical path. On `PATH` so an agent drives
    /// it directly, but invoked by *absolute* path from the auto-equip wrapper so a persisted
    /// shim named `mise` cannot shadow it.
    pub(crate) mise_bin: PathBuf,
    /// The in-cage nix, as an in-sandbox logical path. On `PATH` (the agent self-equips with
    /// it), but invoked by *absolute* path from the `flake:` build wrapper so a persisted shim
    /// cannot shadow it.
    pub(crate) nix_bin: PathBuf,
    /// sbx's own compiled UTF-8 locale archive, as an in-sandbox logical path. Named in
    /// `LOCALE_ARCHIVE` so the cage's glibc can load a UTF-8 `LANG` without a host
    /// `/usr/lib/locale`; ships no binary, so it is off `PATH`.
    pub(crate) locale_archive: PathBuf,
    /// The locales that archive carries, as [`super::fhs::loads_locale`] looks one up.
    pub(crate) locale_names: Vec<String>,
    /// sbx's own IANA zone database (tzdata's `share/zoneinfo`), bound read-only at
    /// [`CAGE_ZONEINFO`] so a cage can resolve a zone name at all. A physical bind source (it
    /// backs a mount), like `ca_bundle_src` and unlike the locale archive, which is named by
    /// store path rather than bound. Ships only data, so it is off `PATH`.
    pub(crate) zoneinfo_src: PathBuf,
}
/// What a mountpoint has to be for the mount that lands on it: bubblewrap binds a file over a file
/// and a directory over a directory, and refuses the mismatch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Mountpoint {
    Dir,
    File,
}

/// The mountpoints a provisioned root filesystem has to carry, and what each has to be.
///
/// A distribution image carries the paths *it* needs, which is not the same set: a Debian image has
/// no `/nix`, an Alpine one no `/usr/share/zoneinfo`, and neither has `/etc/machine-id`. Under a
/// read-only root bubblewrap cannot create a missing one — it refuses with `Read-only file system`
/// and the launch stops — so they are created in the tree, for every project that will ever run on
/// that image.
///
/// Empty directories and empty files: a mountpoint is a name to mount over, and what the cage sees
/// at each of these paths is the mount sbx puts there. The last four are mounted by some launches
/// only, and read as empty in the others: the ssh client configuration, and three of
/// [`LAUNCHER_DESTS`] that sit directly in `/etc` or in `/run`, which an image populates, so that
/// [`distro_writable`] has no directory to cover for them.
///
/// Three of them are also tmpfs destinations ([`DISTRO_TMPFS`]), which is what covers everything
/// *under* them without naming it: `/opt/sbx/…` and `/home/sandbox` need no entry of their own.
/// `distro_mountpoints_cover_every_structural_destination` fails when a structural mount is added
/// that this list, [`DISTRO_SUPPLIED`] and those tmpfs between them do not account for.
pub(super) const DISTRO_MOUNTPOINTS: &[(&str, Mountpoint)] = &[
    ("/nix", Mountpoint::Dir),
    ("/proc", Mountpoint::Dir),
    ("/dev", Mountpoint::Dir),
    ("/tmp", Mountpoint::Dir),
    ("/home", Mountpoint::Dir),
    (OPT_DIR, Mountpoint::Dir),
    ("/etc/passwd", Mountpoint::File),
    ("/etc/group", Mountpoint::File),
    ("/etc/hosts", Mountpoint::File),
    ("/etc/machine-id", Mountpoint::File),
    ("/var/lib/dbus/machine-id", Mountpoint::File),
    (CAGE_ZONEINFO, Mountpoint::Dir),
    ("/etc/resolv.conf", Mountpoint::File),
    ("/etc/ssl/certs/ca-certificates.crt", Mountpoint::File),
    (CAGE_CA_BUNDLE, Mountpoint::File),
    (XDG_OPEN_INCAGE, Mountpoint::File),
    (SSH_CONFIG_INCAGE, Mountpoint::File),
    (super::audio::ASOUND_CONF_INCAGE, Mountpoint::File),
    (super::audio::CAGE_SOCK, Mountpoint::File),
    (super::portal::CAGE_DIR, Mountpoint::Dir),
];

/// The binary directories a distribution userland contributes to `PATH`, in the order a
/// distribution's own default `PATH` lists them.
///
/// A fixed FHS list rather than the image's declared `PATH`: an image carries one in its config
/// blob, but that is a hint for whoever runs the image and every mainstream distribution's is this
/// list. Naming it here keeps the cage's `PATH` a property a reader can see rather than one that
/// changes with the image, and a project that needs something else sets `PATH` through `[env]`,
/// which is upserted over this and wins.
pub(super) const DISTRO_BIN_DIRS: &[&str] = &[
    "/usr/local/sbin",
    "/usr/local/bin",
    "/usr/sbin",
    "/usr/bin",
    "/sbin",
    "/bin",
];

/// The cage directories a distribution root filesystem is always given a tmpfs over.
///
/// `/opt` is sbx's own tree and is a tmpfs in every cage anyway. `/home` is the one an image leaves
/// empty and sbx fills: the sandbox home, and — for most installations — the project at its real
/// path. Covering the directory rather than each path under it is what keeps a shared tree free of
/// project-specific names: no other project's cage can enumerate what this one mounted.
///
/// `/tmp` is a tmpfs in every cage too, but one the plan mounts after the config binds, and covering
/// a bind declared there. The cover given here comes before them: bubblewrap makes every mount of
/// the plan, one it covers later included, and on an image whose own `/tmp` is not empty that bind
/// would have no mountpoint. It is also what lets a socket of sbx's go there on such an image.
pub(super) const DISTRO_TMPFS: &[&str] = &["/home", OPT_DIR, "/tmp"];

/// The synthetic-FHS mounts a distribution userland supplies itself, and which are therefore not
/// emitted over one.
///
/// Each is a path every distribution already occupies, so emitting sbx's own would not shadow the
/// image's: bubblewrap refuses outright (`destination exists and is not a symlink`, or
/// `Can't create file …`) and the launch never starts. The loader is the sharpest of them: routing
/// a distribution's binaries through the nix-ld shim would hand them the base glibc under their own
/// interpreter, which is the ABI skew [`Userland`] exists to avoid.
///
/// Every entry is also in [`STRUCTURAL_DESTS`], whose own guard fails when a structural mount is
/// added without being listed, so this list cannot silently fall behind the mount plan.
pub(super) const DISTRO_SUPPLIED: &[&str] = &[
    LOADER_DEST,
    SANDBOX_SHELL,
    SANDBOX_BASH,
    SANDBOX_ENV,
    SANDBOX_LDD,
    CAGE_LOCALTIME,
];

/// Create in `rootfs` every mountpoint of [`DISTRO_MOUNTPOINTS`] the image does not already carry.
///
/// Called before the cage exists, since a launch binds the tree read-only and a read-only root is
/// precisely what cannot be given a mountpoint: when the tree is unpacked, and by each launch on
/// one already there. Idempotent, so over a tree an earlier version of sbx unpacked it adds what
/// that version did not know to need, and changes nothing afterwards. The caller keeps two of them
/// apart ([`crate::sandbox::distro::store::provision`]).
///
/// A file or a directory the image already carries is left exactly as it is. A symlink is replaced
/// by an empty mountpoint ([`clear_mountpoint`]).
///
/// Above that last component, a symlink is refused rather than followed, and the walk comes first.
/// The image's layers and its `[distro] run` steps both write this tree, and `layers.rs` refuses
/// exactly this for their own members: a first layer shipping `etc` as a link and a second writing
/// `etc/passwd` would otherwise land on the host's. The same holds for the paths *this* function
/// writes, which are not the image's, and the walk has to precede the "does the image carry it?"
/// question because `symlink_metadata` on the destination answers about wherever the link points.
///
/// The directory the walk checked is held by its descriptor, and the question and the creation are
/// both put to it: a name above the destination exchanged in between reaches neither. The leaf is
/// created without following a link, `O_EXCL` for a file, so one appearing between the question
/// and the creation is an existing entry left alone rather than a path written through.
pub(super) fn create_distro_mountpoints(rootfs: &Path) -> io::Result<()> {
    for (path, kind) in DISTRO_MOUNTPOINTS {
        let rel = path.trim_start_matches('/');
        let (parent_rel, name) = rel.rsplit_once('/').map_or(("", rel), |(p, n)| (p, n));
        let parent = crate::sandbox::cagedir::hold_under(rootfs, parent_rel, 0o755)
            .map_err(|e| no_mountpoint(path, e))?;
        let name = std::ffi::OsStr::new(name);
        if clear_mountpoint(&parent, name)? {
            continue;
        }
        let dest = crate::sandbox::cagedir::entry(&parent, name)?;
        let created = match kind {
            Mountpoint::Dir => {
                use std::os::unix::fs::DirBuilderExt as _;
                std::fs::DirBuilder::new().mode(0o755).create(&dest)
            }
            Mountpoint::File => std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&dest)
                .map(drop),
        };
        match created {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

/// Whether the directory `dir` of an image's tree has something at `name` for a mount to stand on,
/// once a symlink there is removed.
///
/// A symlink is what a distribution often makes of `/etc/resolv.conf`, and no mount can stand on
/// one: bubblewrap 0.12.0 refuses to, and an earlier one follows the link and makes the mountpoint
/// where it leads, outside the tree for one with an absolute target.
pub(super) fn clear_mountpoint(
    dir: &std::os::fd::OwnedFd,
    name: &std::ffi::OsStr,
) -> io::Result<bool> {
    match crate::sandbox::attach::lstat_at(dir, name) {
        Ok(stat) if stat.st_mode & libc::S_IFMT == libc::S_IFLNK => {
            std::fs::remove_file(crate::sandbox::cagedir::entry(dir, name)?).map(|()| false)
        }
        Ok(_) => Ok(true),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e),
    }
}

/// The failure `e` to reach the directory of an image's tree that holds the mountpoint `path`.
pub(super) fn no_mountpoint(path: &str, e: io::Error) -> io::Error {
    let e = put_by_the_image(e);
    io::Error::new(
        e.kind(),
        format!("cannot make the mountpoint `{path}`: {e}"),
    )
}

/// The cage directories to cover with a tmpfs, so that every mount this launch makes has somewhere
/// to land on a read-only root.
///
/// [`DISTRO_TMPFS`] covers what sbx's own mount plan needs. What is left are the destinations this
/// launch alone knows: the project at its real path, and every bind it makes — the launcher's own
/// (the egress socket, the CA) and whatever `[[binds]]` declared, both carried in `binds`. Each is
/// resolved by one rule, and the rule is what the three outcomes below have in common — a mount
/// needs a writable ancestor, and only the image can say where one may be put:
///
/// * the image **carries the destination**: nothing to do, bubblewrap mounts over it;
/// * the deepest ancestor the image carries is an **empty directory**: a tmpfs there, which hides
///   nothing and writes nothing into a tree other projects share;
/// * the image carries **nothing above it but the root**: the one missing top-level directory is
///   created in the tree, then covered. That is one directory name in a shared artefact, which is
///   the price of running a project from a path the image's distribution never imagined;
/// * the deepest ancestor the image carries is a **populated** directory, and the destination lies
///   **below a directory the image lacks** inside it: that one missing directory is created, then
///   covered, by the same licence. The populated one keeps every entry, and what lands below is
///   made in the tmpfs, so the tree learns one name and never the rest of the path. This is where
///   the host's runtime directory goes: `/run/user/<uid>` (a brokered socket, the Wayland socket,
///   the ssh agent) under an image `/run` that carries only `lock`, which creates `/run/user` and
///   never the uid.
///
/// The remaining case is refused by name: a destination that sits **directly** in a populated
/// directory. Covering `/etc` to reach `/etc/myapp.conf` would empty the distribution's `/etc`, and
/// creating the file would write a project's mountpoint into a tree other projects share, so the
/// launch stops and says which directory it will not hide.
///
/// So is a destination the image carries as a symlink, which a mount cannot stand on
/// ([`create_distro_mountpoints`]), and one that is not an absolute path, or that climbs with `..`:
/// the rules above read a destination's ancestors and its first component, which for such a path
/// name another one.
pub(super) fn distro_writable(
    rootfs: &Path,
    project: &Path,
    binds: &[ExtraBind],
) -> io::Result<Vec<PathBuf>> {
    let mut out: Vec<PathBuf> = DISTRO_TMPFS.iter().map(PathBuf::from).collect();
    for dest in std::iter::once(project).chain(binds.iter().map(|b| b.dest.as_path())) {
        // Every rule below reads a destination as a path from the cage's root: its ancestors, its
        // first component. A relative one, or one climbing with `..`, would be answered about some
        // other path, and the directory created for it would be named after neither.
        if !dest.is_absolute()
            || dest
                .components()
                .any(|c| matches!(c, std::path::Component::ParentDir))
        {
            return Err(not_a_mount_destination(dest));
        }
        if out.iter().any(|t| dest.starts_with(t)) {
            continue;
        }
        match kind_in_image(rootfs, dest) {
            Some(libc::S_IFLNK) => {
                return Err(io::Error::other(format!(
                    "the image carries `{}` as a link, and a mount cannot stand on one",
                    crate::diag::visible_path(dest)
                )));
            }
            Some(_) => continue,
            None => {}
        }
        let anchor = writable_anchor(rootfs, dest)?;
        if !out.contains(&anchor) {
            out.push(anchor);
        }
    }
    Ok(out)
}

/// The file type (`S_IFMT`) of what the image itself carries at `dest`, or `None` when it carries
/// nothing there. The last component is not followed, so a symlink is reported as one. Anything that
/// cannot be read as the image reads it counts as not carried, and [`writable_anchor`] then says
/// why.
fn kind_in_image(rootfs: &Path, dest: &Path) -> Option<libc::mode_t> {
    crate::sandbox::attach::open_dir_path(rootfs)
        .and_then(|root| image_entry(&root, dest))
        .ok()
        .flatten()
        .map(|stat| stat.st_mode & libc::S_IFMT)
}

/// What the image at `root` carries at `dest`, looked at as the cage will see it: every component
/// but the last resolved beneath the image's root ([`crate::sandbox::attach::open_in_root`]), so a
/// link the image carries reads `..` and an absolute target as the image's own, and the last one
/// looked at without following it. `None` when nothing is there.
///
/// Read by path joined onto the root, an absolute link the image carries — Debian's
/// `var/run -> /run` is one — was followed on the host: a destination below it read as carried when the host had it, and a
/// host directory decided whether a tmpfs went over the image's.
fn image_entry(root: &std::os::fd::OwnedFd, dest: &Path) -> io::Result<Option<libc::stat>> {
    const DIR: libc::c_int = libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC;
    let relative = dest.strip_prefix("/").unwrap_or(dest);
    let Some(name) = relative.file_name() else {
        return Ok(None);
    };
    let parent = relative
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    match crate::sandbox::attach::open_in_root(root, parent, DIR)
        .and_then(|dir| crate::sandbox::attach::lstat_at(&dir, name))
    {
        Ok(stat) => Ok(Some(stat)),
        Err(e)
            if matches!(
                e.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
            ) =>
        {
            Ok(None)
        }
        Err(e) => Err(e),
    }
}

/// Whether the directory at `dest` holds nothing of the image's, read beneath the image's root as
/// [`image_entry`] reads it. A mountpoint sbx has there ([`DISTRO_MOUNTPOINTS`]) does not count: what
/// is mounted on it is mounted after the cover, so a `/run` the image leaves empty stays one a
/// mount of any name can go in. It is told by its being empty: an `/etc/passwd` with something in it
/// is the image's, and so is the directory it sits in.
fn image_dir_is_empty(root: &std::os::fd::OwnedFd, dest: &Path) -> io::Result<bool> {
    use std::os::fd::AsRawFd as _;
    const LISTED: libc::c_int =
        libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
    let relative = dest.strip_prefix("/").unwrap_or(dest);
    let dir = crate::sandbox::attach::open_in_root(root, relative, LISTED)?;
    for entry in std::fs::read_dir(format!("/proc/self/fd/{}", dir.as_raw_fd()))? {
        let entry = entry?;
        let at = dest.join(entry.file_name());
        let listed = DISTRO_MOUNTPOINTS.iter().any(|(p, _)| at == Path::new(p));
        let meta = entry.metadata()?;
        let blank = if meta.is_dir() {
            std::fs::read_dir(entry.path())?.next().is_none()
        } else {
            meta.is_file() && meta.len() == 0
        };
        if !(listed && blank) {
            return Ok(false);
        }
    }
    Ok(true)
}

/// The refusal of a mount destination the rules that place a mount cannot read: one that is not an
/// absolute path, one that climbs with `..`, or the root itself. The destination is written the way
/// [`crate::diag::visible_path`] writes it, as is every path the refusals of a mount name: a config
/// or the launch chose it, and a line break in it must not start a line that reads as sbx's own.
fn not_a_mount_destination(dest: &Path) -> io::Error {
    io::Error::other(format!(
        "`{}` is not a path a mount can be given inside the cage",
        crate::diag::visible_path(dest)
    ))
}

/// The refusal of a directory sbx would create in the image, whose name it cannot spell without
/// replacing a byte. The path is written the way [`crate::diag::visible_path`] writes it.
fn not_creatable_in_the_image(path: &Path) -> io::Error {
    io::Error::other(format!(
        "`{}` is not a path sbx can create in the image",
        crate::diag::visible_path(path)
    ))
}

/// The directory to cover with a tmpfs so `dest` can be created under it. See [`distro_writable`]
/// for the rule; this is where it is applied to one destination.
fn writable_anchor(rootfs: &Path, dest: &Path) -> io::Result<PathBuf> {
    // Deepest first: the shallowest tmpfs that works hides the most, so the deepest one that works
    // is the one to take. `below` is the ancestor visited just before, the one the image lacks.
    let root = crate::sandbox::attach::open_dir_path(rootfs)?;
    let mut below: Option<&Path> = None;
    for ancestor in dest.ancestors().skip(1) {
        if ancestor == Path::new("/") {
            break;
        }
        let Some(stat) = image_entry(&root, ancestor)? else {
            below = Some(ancestor);
            continue;
        };
        let is_dir = stat.st_mode & libc::S_IFMT == libc::S_IFDIR;
        if is_dir && image_dir_is_empty(&root, ancestor)? {
            return Ok(ancestor.to_path_buf());
        }
        // A populated directory, with a directory the image lacks between it and the destination:
        // create that one, refusing a link on the way, and cover it. A symlink the image placed is
        // not a directory here, and is refused below rather than followed.
        if let Some(missing) = below
            && is_dir
        {
            // Refused rather than converted lossily: a replaced byte would name another directory.
            let Some(rel) = missing.strip_prefix("/").unwrap_or(missing).to_str() else {
                return Err(not_creatable_in_the_image(missing));
            };
            crate::sandbox::cagedir::ensure_under(rootfs, rel, 0o755).map_err(put_by_the_image)?;
            return Ok(missing.to_path_buf());
        }
        let above = crate::diag::visible_path(ancestor);
        let why = match stat.st_mode & libc::S_IFMT {
            libc::S_IFDIR => format!(
                "sbx will not cover `{above}` to make room for it: that directory is the \
                 distribution's own"
            ),
            libc::S_IFLNK => format!(
                "`{above}` is a link in the image, which sbx does not follow to make room for it"
            ),
            _ => format!("`{above}` is not a directory in the image, so it cannot hold it"),
        };
        return Err(io::Error::other(format!(
            "the image carries no `{}`, and {why}",
            crate::diag::visible_path(dest)
        )));
    }
    // Nothing above it exists at all. Create the single top-level directory, and cover that.
    let Some(first) = dest.components().nth(1) else {
        return Err(not_a_mount_destination(dest));
    };
    let top = Path::new("/").join(first);
    // Through the same walk as the populated case above, so the one directory created in the tree
    // is made with its mode and never through a link, and refused as that case refuses a name sbx
    // cannot spell.
    let Some(name) = first.as_os_str().to_str() else {
        return Err(not_creatable_in_the_image(&top));
    };
    crate::sandbox::cagedir::ensure_under(rootfs, name, 0o755).map_err(put_by_the_image)?;
    Ok(top)
}

/// The refusal `e` of a walk down an image's tree, saying where the entry it met comes from: no cage
/// writes that tree, so neither the suspicion nor the remedy the walk gives with it applies.
fn put_by_the_image(e: io::Error) -> io::Error {
    match crate::sandbox::cagedir::wrong_kind_found(&e) {
        Some(found) => io::Error::new(
            e.kind(),
            format!(
                "{found}, and it comes from the image: sbx makes a mountpoint there only under a \
                 real directory"
            ),
        ),
        None => e,
    }
}

/// The mounts a cage's **userland** is made of, read off a plan [`cage_mounts`] produced.
///
/// Under a declared distribution: the image root, read-only at `/`, and every tmpfs the plan
/// mounts. On a read-only root those tmpfs are what the rest of the plan lands inside, since a
/// mountpoint can only be made where something is writable. With the hermetic userland: nothing at
/// all, because there the cage root is bubblewrap's own writable tmpfs and every mount makes its
/// own mountpoint, which is why the root is what this keys on.
///
/// This is the one definition of which mounts are the substrate, and it exists because a cage
/// derived from another one has to stand on the same ground. A sibling built from an allowlist of
/// destinations keeps the skeleton and loses the floor under it: with no root there is no userland,
/// so a command naming a program of the declared distribution finds nothing to run, and one naming
/// a program of the hermetic base runs on a substrate the session never declared.
///
/// Stated as a rule over the plan's contents rather than as a count of its leading entries: the
/// number of covers depends on where the project sits, and a claim about how the list is written is
/// not a claim about what it contains.
pub(super) fn substrate(mounts: &[Mount]) -> Vec<Mount> {
    let root = mounts
        .iter()
        .find(|m| matches!(m, Mount::RoBind { dest, .. } if dest == Path::new("/")));
    let Some(root) = root else {
        return Vec::new();
    };
    std::iter::once(root)
        .chain(mounts.iter().filter(|m| matches!(m, Mount::Tmpfs { .. })))
        .cloned()
        .collect()
}

/// One explicit bind injected by the launcher after the structural mounts, so no structural mount
/// shadows it. Most land on sbx's own destinations (the bound egress socket, the proxy's CA
/// certificate); the `[fs]` masks, with the directories holding those in place, land on a host path
/// on purpose, as [`cage_mounts`] records where it emits them. The control-plane pins share the
/// shape and are laid apart, by [`lay_pins`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ExtraBind {
    /// Host path bound into the cage.
    pub(crate) src: PathBuf,
    /// Cage path it appears at.
    pub(crate) dest: PathBuf,
    /// Read-write when true, read-only otherwise.
    pub(crate) writable: bool,
}

impl ExtraBind {
    /// The mount this bind is emitted as.
    pub(in crate::sandbox) fn mount(&self) -> Mount {
        if self.writable {
            Mount::Bind {
                src: self.src.clone(),
                dest: self.dest.clone(),
            }
        } else {
            Mount::RoBind {
                src: self.src.clone(),
                dest: self.dest.clone(),
            }
        }
    }
}

/// Lay the control-plane pins into a cage's finished mount plan, each right after the last mount
/// at or above its path.
///
/// A pin is a host directory bound over itself, or a root bound from the empty decoy, and
/// bubblewrap binds the host's view of a directory, which carries none of the cage's own mounts
/// below it. Appended at the end of the plan, a read-write pin would cover whatever is mounted
/// beneath it: a read-only bind there would take writes again, and a file bound there from
/// elsewhere (a broker's socket at its host path) would give way to the host's own. Laid right
/// after the mount that covers its path, it binds the view that mount already shows and adds only
/// the mountpoint, and what was mounted beneath it afterwards stays on top. A covered mountpoint
/// still refuses a rename, so the holds are not what that order would lose.
///
/// Three rules hold whatever the pins' producer decided:
/// - **A pin lands only on a host bind of its own path**, and a read-write pin only on a read-write
///   one. Over a tmpfs, a decoy or a read-only bind it would show the cage host content or a mode
///   nothing there grants, so it is not laid, and is returned: a pin left out is a root left open,
///   which the caller refuses to launch with.
/// - **Beneath a root bound from the decoy, nothing laid after it is kept**: the decoy closes the
///   path already, and bubblewrap could not make a mountpoint inside the empty directory. A pin
///   bound from the decoy is the one whose source is not its own path.
/// - **Beneath a root bound from itself, nothing read-write laid after it is kept**: it is sbx's own
///   tree, shown read-only.
///
/// Pure, so the arrangement is asserted without a launch.
#[must_use = "a pin that was not laid leaves its root open"]
pub(crate) fn lay_pins(mounts: &mut Vec<Mount>, pins: &[ExtraBind]) -> Vec<ExtraBind> {
    let mut unlaid = Vec::new();
    for pin in pins {
        let Some(at) = mounts.iter().rposition(|m| pin.dest.starts_with(m.dest())) else {
            unlaid.push(pin.clone());
            continue;
        };
        let lands = match &mounts[at] {
            Mount::Bind { src, dest } => src == dest,
            Mount::RoBind { src, dest } | Mount::RoBindTry { src, dest } => {
                src == dest && !pin.writable
            }
            _ => false,
        };
        if !lands {
            unlaid.push(pin.clone());
            continue;
        }
        mounts.insert(at + 1, pin.mount());
        if pin.writable {
            continue;
        }
        let from_decoy = pin.src != pin.dest;
        let mut i = at + 2;
        while i < mounts.len() {
            let dest = mounts[i].dest();
            let beneath = dest != pin.dest && dest.starts_with(&pin.dest);
            if beneath && (from_decoy || matches!(mounts[i], Mount::Bind { .. })) {
                mounts.remove(i);
            } else {
                i += 1;
            }
        }
    }
    unlaid
}

/// The host `nix/` tree to expose at `/nix`, and whether the cage may write to it.
///
/// A read-only mount of the shared store protects its integrity by freezing the
/// mountpoint. A *writable* mount is a per-project store seeded from the shared one:
/// the cage may write into `/nix` (an agent self-equipping its toolchain), and those
/// writes land only in that project's own physical copy — the shared store is never
/// in the cage, so its integrity is protected by physical separation rather than by
/// the read-only bind. Which store backs the cage is sbx's decision, never a
/// configurable field, so an untrusted project cannot widen its own access.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct NixMount {
    /// The host `nix/` directory bound at `/nix`.
    pub(crate) src: PathBuf,
    /// Whether `/nix` is bound read-write (a per-project store) or read-only (the
    /// shared store).
    pub(crate) writable: bool,
    /// Whether the backing tree sits on btrfs, where files can inherit the
    /// `btrfs.compression` attribute that in-cage nix must then leave in place
    /// (see [`mise_env`]). Probed by the launcher, carried as data so assembly
    /// stays pure.
    pub(crate) on_btrfs: bool,
}

/// The project's overlay onto the base sandbox: the configuration-supplied extra
/// environment, read-only host binds, and tool `bin` directories to prepend to
/// `PATH`. Grouped so the assembler and its constructor take one overlay rather
/// than three parallel slices.
pub(crate) struct Overlay<'a> {
    /// Extra environment, upserted over the structural defaults.
    pub(crate) env: &'a [(String, String)],
    /// Extra host paths to bind, each read-only or read-write (emitted before the structural
    /// mounts, so a colliding structural mount shadows them — a config bind can never displace
    /// `/nix`, the identity files, or the loader, whatever its mode).
    pub(crate) binds: &'a [crate::config::Bind],
    /// Tool `bin` directories, prepended to `PATH` ahead of the base userland.
    pub(crate) bin_paths: &'a [PathBuf],
    /// The IANA zone the cage runs in — [`DEFAULT_ZONE`] unless a config named one, already
    /// validated against the provisioned database by the launcher (assembly stays pure, so a name
    /// reaching here is one the database carries). It is interpolated into the [`CAGE_LOCALTIME`]
    /// link target and into `TZ`.
    pub(crate) timezone: &'a str,
    /// The keys ([`crate::sandbox::packages::mise_tool_key`]) of the `mise:` packages whose vendor a
    /// trusted layer declared as publishing continuously, so the cage's mise accepts a release with
    /// no cooling-off period for them. Empty for almost every cage; when it is empty no variable is
    /// set at all, so mise keeps its own default.
    pub(crate) fresh_release_tokens: &'a [String],
    /// Whether the project has mise files sbx does not honour, which the cage's own mise is then
    /// kept off too ([`super::mise::ignored_project_env`]). `false` when it has none, or when they
    /// are honoured.
    pub(crate) ignore_project_mise: bool,
    /// The project's mise files its config adds to the fixed names, of those the trust verdict was
    /// computed over ([`crate::trust::declared_in`]): its cage's mise reads them too. Empty for a
    /// project that adds none, and for one whose files are ignored.
    pub(crate) mise_files: &'a [String],
    /// Whether this project's apps may read each other's per-project mise install pools
    /// (`[apps] share_install_pools`, a trusted project's grant). Only a global app has such a pool,
    /// so it changes nothing for the other runtimes.
    pub(crate) share_install_pools: bool,
    /// Whether a global app may read the pool `sbx run` fills ([`PROJECT_POOL`];
    /// `[apps] read_project_pool`, a trusted project's grant). It takes a bubblewrap that mounts a
    /// source from its descriptor, since that pool, unlike an app's, lies inside a home its cage can
    /// write: by path, a parent swapped for a link between the plan and the mount would choose what
    /// the reading cage sees.
    pub(crate) share_project_pool: bool,
    /// Whether the cage cannot write the configuration the project's git reads, `.git/config` or
    /// the one a `.git` file leads to (sbx's own read-only default, or a declared mask). Then git
    /// cannot record the upstream a `push -u` sets, and the cage's git is told to push a branch to
    /// its namesake instead ([`git_config_env`]), so a bare `git push` keeps working without
    /// anything written to the repository.
    pub(crate) git_config_read_only: bool,
}

/// Host-side locations of one sandbox's mount sources, passed to [`assemble`].
struct SandboxPaths<'a> {
    /// Canonical project root; bound at the same absolute path, read-write unless it is sbx's own
    /// control plane (see `project_writable`).
    project: &'a Path,
    /// Whether the project mount is read-write. False when the project root is at or under one of
    /// sbx's control-plane roots, where a writable mount would be host-side code execution or a
    /// forged trust/config rather than the single-project self-harm the project mount accepts.
    ///
    /// Decided by [`build_spec`], which is where the roots can be read.
    project_writable: bool,
    /// Cage directories to cover with a tmpfs before anything else, under a declared distribution
    /// only: a mount whose destination the image lacks needs a writable ancestor to be created in.
    /// Computed by [`distro_writable`] from this launch's own paths, which is why it lives here and
    /// not on [`Userland`] — the set depends on where the project is, not on which image it is.
    /// Empty for a hermetic cage, whose root is writable already.
    distro_writable: &'a [PathBuf],
    /// Host sandbox home; bound read-write at [`SANDBOX_HOME`].
    home_src: &'a Path,
    /// For a global app only: the host per-project mise data pool, bound writable at
    /// [`MISE_PROJECT_INCAGE`] (mise's primary for the split). `None` keeps the single app-global
    /// pool ([`mise_env`] then reads its whole install/shim set from the home).
    mise_project_src: Option<&'a Path>,
    /// The other apps' per-project mise pools this cage may read, as `(app name, host pool dir)`.
    /// Each is bound read-only at `<MISE_SHARED_INCAGE>/<app>` ([`shared_pool_mounts`]), and the
    /// `installs` inside it is named to mise as a fallback after the app's own. Empty unless a
    /// trusted project granted `[apps] share_install_pools`, and empty for every runtime but a
    /// global app.
    mise_shared_pools: &'a [(String, PathBuf)],
    /// Synthetic identity files; bound read-only at `/etc/passwd`/`/etc/group`.
    passwd_src: &'a Path,
    group_src: &'a Path,
    /// Staged mise `nix:` backend plugin; bound read-only at the in-cage plugin dir.
    mise_plugin_src: &'a Path,
    /// Synthetic interactive-shell rc; bound read-only at [`SHELL_RC_INCAGE`].
    shell_rc_src: &'a Path,
    /// Generated in-cage contract; bound read-only at [`super::contract::CONTRACT_INCAGE`].
    contract_src: &'a Path,
    /// Its summary; bound read-only at [`super::contract::CONTRACT_SUMMARY_INCAGE`].
    contract_summary_src: &'a Path,
    /// Synthetic `xdg-open` script; bound read-only at [`XDG_OPEN_INCAGE`]. It is the single file
    /// inside [`Self::open_router_src`], so both in-cage names serve one staged source.
    xdg_open_src: &'a Path,
    /// The directory holding exactly that script and nothing else; bound read-only at
    /// [`OPEN_ROUTER_DIR`], the directory that leads the cage's `PATH`. Bound as a *directory* on
    /// purpose — see the mount in [`cage_mounts`] for the rename it is what refuses.
    open_router_src: &'a Path,
    /// Synthetic `/etc/hosts`; bound read-only at `/etc/hosts`.
    hosts_src: &'a Path,
    /// Synthetic system-wide ssh client config; bound read-only at `/etc/ssh/ssh_config`. `None`
    /// when no declared destination needs one, so no cage carries a file with nothing in it.
    ssh_config_src: Option<&'a Path>,
    /// Synthetic `/etc/machine-id`; bound read-only at `/etc/machine-id` and
    /// `/var/lib/dbus/machine-id`.
    machine_id_src: &'a Path,
    /// Synthetic `/etc/resolv.conf` naming the transparent-capture tap, bound read-only in place of
    /// the host's. `None` whenever no tap is wired, which leaves the host's file bound as before.
    resolv_conf_src: Option<&'a Path>,
    /// The generated desktop-entry directory and mime defaults, present only when `[open]` declares
    /// a handler. Bound read-only *inside the writable home*, at the locations the XDG lookup
    /// prefers: `$XDG_DATA_HOME` and `$XDG_CONFIG_HOME` are unset in the cage, so their defaults
    /// under `$HOME` are the highest-priority ones, and a copy anywhere else would be shadowed by
    /// one written there. Freezing the mountpoint is enough for exactly that reason — the lookup
    /// asks for these paths by name, and a read-only bind refuses both the write and the unlink
    /// that would replace them. Freezing the leaf alone was *not* enough: the directories above it
    /// were writable and renaming one carries the mount along, so [`cage_mounts`] pins every
    /// component of the path as a mountpoint too.
    ///
    /// The entry is bound as its whole *directory* rather than as one file, which is what makes the
    /// portal answer at all rather than only what makes it answer correctly — see
    /// [`super::openuri::APPLICATIONS_REL`].
    open_apps_src: Option<&'a Path>,
    /// The generated mime defaults; see [`Self::open_apps_src`]. Always set together with it.
    open_mimeapps_src: Option<&'a Path>,
}

/// Assemble a [`SandboxSpec`] from already-resolved host paths. Pure: no I/O, no
/// ambient state — every mount and variable derives from the arguments. This is
/// the audited core; [`build_spec`] feeds it real paths.
#[allow(clippy::too_many_arguments)]
fn assemble(
    paths: &SandboxPaths,
    userland: &Userland,
    nix: &NixMount,
    overlay: &Overlay,
    extra_binds: &[ExtraBind],
    devices: &[PathBuf],
    net: NetPolicy,
    cmd: Vec<OsString>,
) -> Result<SandboxSpec, SpecError> {
    let mounts = cage_mounts(paths, userland, nix, overlay, extra_binds, devices);
    let env = cage_env(paths, userland, nix, overlay);
    SandboxSpec::new(paths.project.to_path_buf(), mounts, env, net, cmd)
}

/// The cage's mount plan, in the order bubblewrap will apply it.
///
/// **Order is the invariant.** bwrap acts on its argv in sequence, so a later mount shadows an
/// earlier one at the same target; the config-declared binds are therefore laid down first and every
/// structural mount below may shadow a colliding one. Nothing here reorders, and the comments at the
/// individual mounts record which of them depend on that.
///
/// What is emitted *before* the config binds is placed there precisely so it shadows nothing. With
/// the hermetic userland it is the [`OPT_DIR`] pin alone, which exists to make the path a
/// mountpoint, not to own what is under it. Under a declared distribution it is the image's root and
/// the tmpfs that make room on it ([`distro_writable`]), [`OPT_DIR`] among them.
fn cage_mounts(
    paths: &SandboxPaths,
    userland: &Userland,
    nix: &NixMount,
    overlay: &Overlay,
    extra_binds: &[ExtraBind],
    devices: &[PathBuf],
) -> Vec<Mount> {
    // The first link of the router's mountpoint chain, and the one mount that precedes the config
    // binds. Without it `/opt` is an ordinary directory on the cage's writable root, and an ordinary
    // directory can be renamed even while it holds mountpoints: the kernel refuses the rename of a
    // mountpoint itself with `EBUSY`, but nothing stops `mv /opt /opt.bak` followed by recreating
    // `/opt/sbx/open/xdg-open` as the cage's own script — which every later `xdg-open` then
    // resolves, since that directory leads `PATH` ([`OPEN_ROUTER_DIR`]). A tmpfs here is a
    // mountpoint, so the rename fails. It is emitted before the config binds rather than with the
    // structural block because it must shadow nothing: a `[[binds]]` under `/opt` still lands inside
    // this tmpfs, and one *at* `/opt` replaces it with a mount of its own, which keeps the property
    // the pin is here for.
    let mut mounts: Vec<Mount> = Vec::new();

    // Layer 0, and only under a declared distribution: the provisioned root filesystem, read-only,
    // before every other mount. bubblewrap applies its argv in sequence and a mount lands *inside*
    // the root current at that point, so the userland has to be the first thing there is. This is
    // also why it cannot be expressed as a config bind, which is emitted after this point and
    // shadowed by every structural mount below.
    //
    // The tmpfs that follow give the mounts sbx owns a writable ancestor to be created in; see
    // [`distro_writable`] for why a read-only root makes that necessary.
    if let Some(root) = &userland.distro {
        mounts.push(Mount::RoBind {
            src: root.clone(),
            dest: PathBuf::from("/"),
        });
        mounts.extend(
            paths
                .distro_writable
                .iter()
                .map(|dest| Mount::Tmpfs { dest: dest.clone() }),
        );
    }

    if userland.distro.is_none() {
        mounts.push(Mount::Tmpfs {
            dest: PathBuf::from(OPT_DIR),
        });
    }

    // Config-declared binds come next, so any structural mount below shadows a colliding one —
    // a config bind can never displace `/nix`, the synthetic `/etc/passwd`/`group`, the loader,
    // or the project itself, whether it is read-only or read-write. A `mode = "rw"` bind is a
    // read-write mount (the cage writes through to the host path); the default is read-only.
    mounts.extend(overlay.binds.iter().map(|b| {
        let (src, dest) = (b.path.clone(), b.path.clone());
        if b.writable {
            Mount::Bind { src, dest }
        } else {
            Mount::RoBind { src, dest }
        }
    }));

    // Zone 1 — the store at `/nix`, read-write for a per-project store the cage may
    // write into, read-only for the shared store. It precedes every other structural
    // mount, so a config bind (emitted above) can never displace it.
    let nix_dest = PathBuf::from("/nix");
    mounts.push(if nix.writable {
        Mount::Bind {
            src: nix.src.clone(),
            dest: nix_dest,
        }
    } else {
        Mount::RoBind {
            src: nix.src.clone(),
            dest: nix_dest,
        }
    });

    mounts.extend([
        // Zone 1 — read-only userland: the nix-ld interpreter shim a foreign binary
        // is routed through (binaries otherwise resolve their libraries from `/nix`
        // by RPATH), then the synthetic `/bin/sh`.
        Mount::RoBind {
            src: userland.interp_src.clone(),
            dest: userland.interp_dest.clone(),
        },
        Mount::Symlink {
            target: userland.shell_bin.clone(),
            dest: PathBuf::from(SANDBOX_SHELL),
        },
        // Zone 1 — the synthetic `/bin/bash`: a second name for the same shell, so a
        // `#!/bin/bash` shebang (extremely common in upstream scripts) resolves. A
        // hermetic cage has no host `/bin/bash`; without this name the kernel refuses
        // such scripts with "bad interpreter: No such file or directory".
        Mount::Symlink {
            target: userland.shell_bin.clone(),
            dest: PathBuf::from(SANDBOX_BASH),
        },
        // Zone 1 — the synthetic `/usr/bin/env`: an interpreted tool's
        // `#!/usr/bin/env <interp>` shebang resolves here to coreutils' `env`. The cage
        // carries no host `/usr`; this is the third FHS path (beside `/bin/sh` and
        // `/bin/bash`) that nix's own ecosystem standardises, the affordance every
        // shebang-based CLI assumes.
        Mount::Symlink {
            target: userland.env_bin.clone(),
            dest: PathBuf::from(SANDBOX_ENV),
        },
        // Zone 1 — the synthetic `/usr/bin/ldd`: what a program consults to learn whether it runs
        // on glibc or on musl. It reads this exact path instead of searching `PATH`, so a cage
        // without it leaves the question unanswered rather than failing in a way the caller can
        // handle — see [`SANDBOX_LDD`] for the failure that was measured. glibc is already in the
        // base closure; only its `bin` output, which is where `ldd` lives, joins it for this.
        Mount::Symlink {
            target: userland.ldd_bin.clone(),
            dest: PathBuf::from(SANDBOX_LDD),
        },
        // Zone 1 — the second link of the router's mountpoint chain: sbx's own in-cage directory,
        // a mountpoint so it cannot be renamed aside either (pinning only the leaf is useless —
        // renaming any ancestor moves the whole subtree, mounts included). A tmpfs rather than a
        // bind because everything else sbx mounts under it — the egress CA, the task client, the
        // mise pools — needs bwrap to create a mountpoint here, which a read-only bind refuses.
        // Structural, so a config bind inside sbx's own directory is shadowed by it.
        Mount::Tmpfs {
            dest: PathBuf::from(SBX_INCAGE_DIR),
        },
        // Zone 1 — the synthetic `/usr/bin/xdg-open`: a stub that prints its
        // argument and exits 0. A tool that auto-opens a browser or file (an OAuth
        // device-auth flow, a docs link) calls `xdg-open <file|url>`; the hermetic
        // cage has no display, browser, or file manager, so without this stub the
        // call fails with "xdg-open not found" and aborts the flow. The stub surfaces
        // the argument for the user to act on (open the URL in their host browser,
        // view the file) and signals success, so the flow continues. bwrap
        // auto-creates the `/usr/bin` parent (already created for `/usr/bin/env`
        // above); like it, this adds only the name a tool assumes.
        Mount::RoBind {
            src: paths.xdg_open_src.to_path_buf(),
            dest: PathBuf::from(XDG_OPEN_INCAGE),
        },
        // Zone 1 — the third and last link of the chain: the staged directory holding that same
        // script, read-only, so the cage reaches it at [`OPEN_ROUTER_INCAGE`] — the copy `PATH`
        // actually resolves. Two names for one source rather than a move: the FHS path is what a
        // tool calling `/usr/bin/xdg-open` absolutely expects to find.
        //
        // The *directory* is bound, not the file, and that is what makes the two claims at
        // [`OPEN_ROUTER_DIR`] true. Binding only the file left the directory around it a writable
        // directory on the cage's root: it could be renamed aside and rebuilt with a forged router
        // in it, and it could be given a second name — which matters because this directory leads
        // `PATH`, so any name dropped in it shadows every declared tool. A read-only bind refuses
        // both (`EBUSY` on the rename, `EROFS` on the create).
        Mount::RoBind {
            src: paths.open_router_src.to_path_buf(),
            dest: PathBuf::from(OPEN_ROUTER_DIR),
        },
        // Zone 1 — the embedded mise "nix" backend plugin, read-only: an agent's
        // in-cage mise resolves it (via a symlink in the writable mise data dir) to
        // self-equip the project's `nix:` tools. Read-only so the agent cannot rewrite
        // sbx's own plugin code.
        Mount::RoBind {
            src: paths.mise_plugin_src.to_path_buf(),
            dest: PathBuf::from(super::miseplugin::INCAGE_DIR),
        },
        // Zone 1 — the synthetic interactive-shell rc, read-only: an interactive `sbx run` points
        // bash's `--rcfile` at it to activate mise. Sourced from outside every writable
        // mount, so the agent cannot rewrite its own shell init.
        Mount::RoBind {
            src: paths.shell_rc_src.to_path_buf(),
            dest: PathBuf::from(SHELL_RC_INCAGE),
        },
        // Zone 1 — the generated in-cage contract, read-only: a description of what the
        // cage permits (reachable hosts, why a direct connection or `ping` fails, what is
        // masked, refused or capped). Informational only — it enforces nothing; the empty
        // netns, the host proxy and the other layers are the boundary. Bound from outside
        // every writable mount so the agent cannot rewrite the contract it is told to read.
        Mount::RoBind {
            src: paths.contract_src.to_path_buf(),
            dest: PathBuf::from(super::contract::CONTRACT_INCAGE),
        },
        // Zone 1 — its summary, read-only and from the same place, for the same reason: an app
        // profile hands this path to the agent as an instruction, so the agent must not be able
        // to rewrite what it will be told at its next launch.
        Mount::RoBind {
            src: paths.contract_summary_src.to_path_buf(),
            dest: PathBuf::from(super::contract::CONTRACT_SUMMARY_INCAGE),
        },
        // Zone 1 — synthetic identity (no host accounts leaked).
        Mount::RoBind {
            src: paths.passwd_src.to_path_buf(),
            dest: PathBuf::from("/etc/passwd"),
        },
        Mount::RoBind {
            src: paths.group_src.to_path_buf(),
            dest: PathBuf::from("/etc/group"),
        },
        // Zone 1 — a synthetic `/etc/hosts` mapping `localhost` (and the cage's own
        // hostname) to loopback. A hermetic cage carries no `/etc/hosts`, so a tool that
        // resolves the *name* `localhost` — e.g. to bind an internal server on it — falls
        // through the file lookup to DNS, which the empty netns has no resolver for, and
        // fails hard. The loopback interface itself is already up (the egress forwarder binds
        // `127.0.0.1`); this only adds the name resolution. Synthetic, like the identity files
        // — it exposes no host data (never the host's own `/etc/hosts`), so it is bound
        // read-only from outside every writable mount.
        Mount::RoBind {
            src: paths.hosts_src.to_path_buf(),
            dest: PathBuf::from("/etc/hosts"),
        },
        // Zone 1 — a synthetic `/etc/machine-id` (and its dbus alias), stable per app-home and
        // unique per home, never the host's. A hermetic cage carries neither file nor a MAC, so a
        // desktop app that derives a device id from them (some editors run
        // `cat /var/lib/dbus/machine-id /etc/machine-id || hostname`) otherwise hashes an empty
        // string — the same id in every cage, which the app's anti-abuse reads as one machine
        // running countless accounts. A distinct per-home id gives each app its own persistent
        // machine identity. Synthetic and bound read-only from outside every writable mount, like
        // the identity files — it leaks no host data (never the host's real machine-id).
        Mount::RoBind {
            src: paths.machine_id_src.to_path_buf(),
            dest: PathBuf::from("/etc/machine-id"),
        },
        Mount::RoBind {
            src: paths.machine_id_src.to_path_buf(),
            dest: PathBuf::from("/var/lib/dbus/machine-id"),
        },
        // Zone 1 — the IANA zone database from sbx's own store, at the FHS path every resolver
        // looks under, and the `/etc/localtime` link into it. A hermetic cage carries neither, and
        // a tool that resolves the local zone the FHS way then does not fall back to UTC: it fails
        // (a Rust agent's scheduler reports "local timezone could not be determined" and gives up).
        // The link is what carries the answer — a resolver reads the zone *name* from its target,
        // which is why it points at the in-cage database path rather than at the store — and it
        // exists in every cage, naming [`DEFAULT_ZONE`] unless a config chose otherwise. Both are
        // read-only from outside every writable mount, like the identity files: the database is
        // sbx's, and the link is the answer to a question the cage should not be able to rewrite
        // under a tool that already read it. The database discloses nothing about the host (it is
        // the same file everywhere); *which* zone the link names is the config's decision.
        Mount::RoBind {
            src: userland.zoneinfo_src.clone(),
            dest: PathBuf::from(CAGE_ZONEINFO),
        },
        Mount::Symlink {
            target: PathBuf::from(format!("{CAGE_ZONEINFO}/{}", overlay.timezone)),
            dest: PathBuf::from(CAGE_LOCALTIME),
        },
        // Zone 1 — TLS: sbx's own CA bundle from its store rather than the host, so HTTPS
        // trust is hermetic. Bound at the two standard certificate paths a Linux toolchain
        // looks for by default — the NixOS `ca-bundle.crt` (nix's own libcurl) and the
        // Debian/OpenSSL `ca-certificates.crt` (a tool that reads the system store and does
        // not honor the CA-bundle env variables, e.g. mise's HTTP client) — both naming the same
        // bundle. The host's `/etc/ssl` is not bound, so the cage neither depends on the host's
        // certificates nor sees them. DNS stays host-provided for a network-sharing shell (absent
        // is fine; an isolated posture ignores it).
        Mount::RoBind {
            src: userland.ca_bundle_src.clone(),
            dest: PathBuf::from(CAGE_CA_BUNDLE),
        },
        Mount::RoBind {
            src: userland.ca_bundle_src.clone(),
            dest: PathBuf::from("/etc/ssl/certs/ca-certificates.crt"),
        },
        // The cage's resolver: sbx's own file when the tap answers DNS, the host's otherwise. Both
        // land at the same destination, so exactly one `/etc/resolv.conf` mount exists either way —
        // never one shadowing the other, whose order would then decide which resolver the cage got.
        match paths.resolv_conf_src {
            Some(src) => Mount::RoBind {
                src: src.to_path_buf(),
                dest: PathBuf::from("/etc/resolv.conf"),
            },
            None => Mount::RoBindTry {
                src: PathBuf::from("/etc/resolv.conf"),
                dest: PathBuf::from("/etc/resolv.conf"),
            },
        },
        // Fresh kernel views and a private tmp.
        Mount::Proc {
            dest: PathBuf::from("/proc"),
        },
        Mount::Dev {
            dest: PathBuf::from("/dev"),
        },
        Mount::Tmpfs {
            dest: PathBuf::from("/tmp"),
        },
        // Zone 2 — the work surface: a private home, and the project at its own absolute path
        // (tool compatibility; code is not a secret). The project is writable for every project but
        // sbx's own control plane, which is read-only for the reason a declared bind there is.
        Mount::Bind {
            src: paths.home_src.to_path_buf(),
            dest: PathBuf::from(SANDBOX_HOME),
        },
        match paths.project_writable {
            true => Mount::Bind {
                src: paths.project.to_path_buf(),
                dest: paths.project.to_path_buf(),
            },
            false => Mount::RoBind {
                src: paths.project.to_path_buf(),
                dest: paths.project.to_path_buf(),
            },
        },
    ]);

    // Zone 2 — a global app's per-project mise data pool, bound writable. A global app's home
    // (and its default mise pool) is shared across projects, but mise's *primary* data dir must be
    // per-project so a `nix:` self-equip's install record aligns with the per-project `/nix` store
    // rather than trusting a stale app-global record that points at another project's store; the
    // app-global pool's installs stay reachable as a read-only fallback (see [`mise_env`]). Only a
    // global app supplies this (`sbx run` and a per-project app already root their home
    // per-project). Its dest ([`MISE_PROJECT_INCAGE`]) is under `/opt/sbx`, disjoint from every
    // structural mount and from the config binds/devices/launcher binds.
    if let Some(src) = paths.mise_project_src {
        mounts.push(Mount::Bind {
            src: src.to_path_buf(),
            dest: PathBuf::from(MISE_PROJECT_INCAGE),
        });
    }

    // Zone 2 — the other apps' install pools, bound READ-ONLY, one per app under
    // [`MISE_SHARED_INCAGE`]. Present only when a trusted project granted
    // `[apps] share_install_pools`; empty otherwise, which is every launch that did not ask. mise
    // treats its fallback list as a search path and never writes to one, so the read-only mode
    // states the same thing the tool already does rather than relying on it. An app name is a
    // validated single path component (the config app-name check), so joining it cannot traverse
    // out of the root.
    //
    // A `-try` mount, for the reason the other ones are: the source belongs to another app's
    // lifecycle, not to this launch. `sbx app prune <neighbour> --reset` between the plan and the
    // spawn removes a directory this cage was about to bind, and a hard mount would fail the
    // launch of an app that merely had a neighbour tidied. Skipped, the app installs its own copy,
    // which is what it would have done had the neighbour never run.
    mounts.extend(shared_pool_mounts(paths.mise_shared_pools));

    // Zone 1 — the synthetic system-wide ssh client config, present only when a declared `tcp://`
    // destination needs one: a privileged port gets no in-cage listener, so ssh has to ask the
    // cage's CONNECT proxy for it, and this is where that instruction is written. Read-only and
    // sourced from outside every writable mount, like the other synthetic `/etc` files. It is the
    // *system-wide* path on purpose — the last file ssh consults — so the cage's own
    // `~/.ssh/config` still wins, which keeps this an affordance rather than a constraint.
    if let Some(src) = paths.ssh_config_src {
        mounts.push(Mount::RoBind {
            src: src.to_path_buf(),
            dest: PathBuf::from(SSH_CONFIG_INCAGE),
        });
    }

    // What the in-cage portal reads to reach the router. Emitted *after* the writable home above,
    // so they layer over it rather than being shadowed by it — the whole point is that these paths
    // inside a writable directory are the ones the cage cannot rewrite.
    //
    // Both are preceded by a pin of every directory between the home and them, because a read-only
    // bind is unmovable only at its own path: `$HOME/.local` and `$HOME/.config` were ordinary
    // writable directories, and renaming one takes the mountpoint under it along, after which the
    // cage recreates the path with a desktop entry of its own and the XDG lookup — which asks for
    // these paths by name — reads that instead. The pins re-mount each intermediate on itself,
    // read-write, so the tree stays as writable as it was while every component of the path is a
    // mountpoint the kernel refuses to rename (`EBUSY`). Same shape, and the same reason, as the
    // control-plane pins the config loader emits around sbx's own roots.
    let open_rels: Vec<&str> = paths
        .open_apps_src
        .map(|_| super::openuri::APPLICATIONS_REL)
        .into_iter()
        .chain(
            paths
                .open_mimeapps_src
                .map(|_| super::openuri::MIMEAPPS_REL),
        )
        .collect();
    mounts.extend(home_mountpoint_pins(paths.home_src, &open_rels));
    if let Some(src) = paths.open_apps_src {
        mounts.push(Mount::RoBind {
            src: src.to_path_buf(),
            dest: PathBuf::from(format!(
                "{SANDBOX_HOME}/{}",
                super::openuri::APPLICATIONS_REL
            )),
        });
    }
    if let Some(src) = paths.open_mimeapps_src {
        mounts.push(Mount::RoBind {
            src: src.to_path_buf(),
            dest: PathBuf::from(format!("{SANDBOX_HOME}/{}", super::openuri::MIMEAPPS_REL)),
        });
    }

    // Host device nodes from a trusted `[devices]` grant, bound at their own `/dev/*` paths with
    // device access. Emitted *after* the `Mount::Dev` above (part of the structural block), so each
    // real device layers over the minimal, hostless `/dev` rather than being shadowed by it. A `-try`
    // bind (see `Mount::DevBind`) skips a device absent on this host, so a portable profile still
    // launches everywhere. Their destinations are `/dev/*`, disjoint from the config binds, every
    // structural mount, and the launcher's extra binds below.
    mounts.extend(devices.iter().map(|d| Mount::DevBind {
        src: d.clone(),
        dest: d.clone(),
    }));

    // Launcher-injected binds, emitted last so they neither shadow a structural mount nor
    // are shadowed by one. Most are sbx's own destinations (the egress socket under the tmpfs,
    // the proxy CA under `/opt/sbx`), whose parents are already mounted above (the tmpfs for the
    // socket, the userland binds' `/opt/sbx`).
    //
    // One kind deliberately lands *on* a host path the structural block already mounted, and
    // depends on arriving after it: the `[fs]` masks, which close a project path by mounting a decoy
    // over it, after the directories above them are held in place. For those, "emitted last" is not
    // tidiness but the mechanism. The control-plane pins land on host paths too, and are laid into
    // the finished plan by [`lay_pins`], each right after the mount that covers it.
    mounts.extend(extra_binds.iter().map(ExtraBind::mount));

    // Under a declared distribution, drop the synthetic FHS the image supplies itself. Emitting one
    // over the image's own would not shadow it: bubblewrap refuses the mount and the launch never
    // starts. Filtering by destination rather than skipping at each emission site keeps the mount
    // plan one list read in one order, which is the property every comment above depends on.
    if userland.distro.is_some() {
        mounts.retain(|m| !DISTRO_SUPPLIED.iter().any(|d| m.dest() == Path::new(d)));
    }
    mounts
}

/// Make every directory between the writable home and each of `rels` a mountpoint of its own, so a
/// read-only bind at one of those paths cannot be moved out of the way by renaming a parent.
///
/// Read-write binds of the **cage** home's own subdirectories: same source, same content, same mode —
/// all they change is that the kernel now refuses to rename or remove those components.
///
/// Returned shallow-to-deep, so a parent is mounted before its child: a child mounted first would be
/// shadowed when the parent landed on top of it, silently undoing the pin. A prefix two `rels`
/// share is pinned once — mounting it twice would work, but the second mount would hide the first
/// and leave the plan reading as though one of them were redundant.
///
/// The last component of each `rel` is deliberately not pinned: that is the path the caller binds.
///
/// The sources are the home's own subdirectories, which the caller has created (see `build_spec`) —
/// bwrap fails a bind whose source does not exist. Those subdirectories sit below a cage-writable
/// bind, so the caller creates them through [`super::cagedir::ensure_under`] anchored on the home's
/// mount point; a component the cage replaced with a symlink fails the launch there rather than
/// becoming the source of a read-write bind here. This function is pure and cannot check that
/// itself: it joins the paths the caller has already confined. A component replaced after that
/// walk, by a cage of the same home that is still running, is caught when the launch holds each
/// source ([`hold_home_pins`]): bubblewrap mounts the held directory, not the path joined here.
fn home_mountpoint_pins(home_src: &Path, rels: &[&str]) -> Vec<Mount> {
    let mut pinned: Vec<PathBuf> = Vec::new();
    for rel in rels {
        let mut relative = PathBuf::new();
        let components: Vec<&str> = rel.split('/').collect();
        for component in &components[..components.len().saturating_sub(1)] {
            relative.push(component);
            if !pinned.contains(&relative) {
                pinned.push(relative.clone());
            }
        }
    }
    pinned
        .into_iter()
        .map(|rel| Mount::Bind {
            src: home_src.join(&rel),
            dest: PathBuf::from(format!("{SANDBOX_HOME}/{}", rel.display())),
        })
        .collect()
}

/// The cage's environment: the sandbox `PATH` and the variables that describe the userland to what
/// runs inside it. Independent of the mount plan — it reads the same resolved paths but none of
/// [`cage_mounts`]'s output — which is why the two are assembled separately and joined only in
/// [`assemble`].
fn cage_env(
    paths: &SandboxPaths,
    userland: &Userland,
    nix: &NixMount,
    overlay: &Overlay,
) -> Vec<(String, String)> {
    // The sandbox PATH: sbx's URL router first, then the project's declared tools, then mise's
    // shims, then the base userland, so a declared tool wins over an agent-activated one, which
    // wins over the base. A tool the in-cage mise has activated (`mise use`) gets a shim in the
    // shims dir, so a later `sbx run -- <tool>` resolves it. `/bin/sh` and the loader are wired by
    // absolute path, not PATH, so prepending here never weakens them.
    //
    // The router leads, and it is the single exception to "a declared tool wins": the shims
    // directory sits in the writable home, so any other order lets the cage substitute its own
    // `xdg-open` for every later caller. The directory holds that one name and nothing else, which
    // is what keeps the exception from being a general inversion — see [`OPEN_ROUTER_DIR`] for what
    // the substitution would buy and why it is worth one name.
    let mut path_dirs = vec![PathBuf::from(OPEN_ROUTER_DIR)];
    path_dirs.extend(overlay.bin_paths.iter().cloned());
    // For a global app, the per-project primary's shims come first (project + `nix:` tools the agent
    // self-equips), then the app-global pool's shims (the agent's own `mise:` tools reached through
    // the shared-install fallback). A shim only re-resolves from the ambient `MISE_DATA_DIR` at exec,
    // so both dirs must be on PATH for the shim *files* to exist; the pool a tool resolves from is
    // still chosen by the ambient env, not by PATH order.
    if paths.mise_project_src.is_some() {
        path_dirs.push(PathBuf::from(format!("{MISE_PROJECT_INCAGE}/shims")));
    }
    path_dirs.push(PathBuf::from(format!("{SANDBOX_HOME}/{MISE_SHIMS_REL}")));
    // A declared distribution's own binary directories come *before* the base userland's, which is
    // what declaring one means: the distribution owns the userland and sbx adds what is missing
    // rather than replacing what is there. It is also what a build expects, since a release's own
    // tools are part of what the release was named for. Declared tools and mise shims still lead,
    // so a project's own pin is never displaced by the image.
    if userland.distro.is_some() {
        path_dirs.extend(DISTRO_BIN_DIRS.iter().map(PathBuf::from));
    }
    path_dirs.extend(userland.bin_paths.iter().cloned());
    // The synthetic `/usr/bin` (`env`, `ldd` and `xdg-open`, all of them sbx's — no host
    // leak) is on PATH last, so declared tools, mise shims, and the base userland all win on a
    // name collision; `/usr/bin/env` is the same coreutils `env` already on PATH. It is no longer
    // how a bare `xdg-open` resolves — the router directory at the head is — so this entry now
    // serves only a caller that names `/usr/bin` explicitly.
    if userland.distro.is_none() {
        path_dirs.push(PathBuf::from("/usr/bin"));
    }

    // Where the declared-operations client is bound, when the session offers any. On PATH because
    // the contract the cage reads tells an agent to run `sbx task run <name>` — an instruction that
    // resolves to nothing is worse than no instruction, since the agent concludes the operation is
    // unavailable and reaches for the underlying tool instead. Absent from a session that declares
    // no operation, and a PATH entry that does not exist costs nothing. Last, like the stub above,
    // so it can shadow nothing a project declared.
    path_dirs.push(PathBuf::from("/opt/sbx/bin"));

    // Structural environment first, then the extra (passthrough + config) entries
    // upserted over it: a config's override wins, and an untrusted project has none —
    // its `[env]` is held back whole upstream.
    //
    // The base glibc is offered to foreign binaries through the nix-ld shim
    // (`NIX_LD`/`NIX_LD_LIBRARY_PATH`), deliberately *not* on `LD_LIBRARY_PATH`: a
    // global `LD_LIBRARY_PATH` is searched ahead of a nix binary's own RPATH, so it
    // would force a tool pinned to another glibc onto the base one and skew its ABI.
    let mut env = vec![
        ("HOME".to_string(), SANDBOX_HOME.to_string()),
        ("PATH".to_string(), join_paths(&path_dirs)),
        (
            "NIX_LD".to_string(),
            userland.base_loader.to_string_lossy().into_owned(),
        ),
        (
            "NIX_LD_LIBRARY_PATH".to_string(),
            join_paths(&userland.foreign_lib_paths),
        ),
        // The sandbox-awareness handle: `SBX_SANDBOX=1` lets a process tell it is running
        // inside an sbx cage, `SBX_CONTRACT` points it at the read-only contract describing
        // what the cage permits, and `SBX_CONTRACT_SUMMARY` at that contract's summary. All three
        // are structural (lowest precedence): a trusted `[env]` could override them, but that
        // only mispoints the project's own tools at its own value — self-sabotage of an
        // informational handle, not an escape (the same class as
        // `FONTCONFIG_FILE`/`WAYLAND_DISPLAY`) — so none needs a denylist entry.
        ("SBX_SANDBOX".to_string(), "1".to_string()),
        (
            "SBX_CONTRACT".to_string(),
            super::contract::CONTRACT_INCAGE.to_string(),
        ),
        (
            "SBX_CONTRACT_SUMMARY".to_string(),
            super::contract::CONTRACT_SUMMARY_INCAGE.to_string(),
        ),
        // Locale. `LOCALE_ARCHIVE` names sbx's own UTF-8 locale archive so the cage's glibc
        // can load a UTF-8 `LANG` — a hermetic cage has no host `/usr/lib/locale`, so without
        // it glibc falls back to the C locale and byte-escapes accented text and filenames.
        // `LANG` defaults to the always-available compiled `C.UTF-8` so a cage with no host
        // locale is still UTF-8-clean; the host's `LANG` passes through the overlay and
        // upserts over this floor when it names a locale the archive carries. Both are
        // structural (lowest precedence): a trusted `[env]` may
        // override them, which only mis-sets the project's own cage locale (self-sabotage,
        // the same class as `FONTCONFIG_FILE`), so neither needs a denylist entry.
        (
            "LOCALE_ARCHIVE".to_string(),
            userland.locale_archive.to_string_lossy().into_owned(),
        ),
        ("LANG".to_string(), "C.UTF-8".to_string()),
        // Timezone. `TZDIR` names the bound database so a runtime that resolves a zone by name
        // (glibc, and every language runtime that defers to it) finds one, and `TZ` states the
        // cage's zone outright so a tool that reads the variable agrees with the `/etc/localtime`
        // link rather than falling back to UTC beside it. The two are set *together*, never `TZ`
        // alone: with no database to resolve it against, glibc reads a zone name as a POSIX
        // abbreviation at offset zero, so a lone `TZ=Europe/Paris` leaves the cage printing
        // "Europe" as its zone at UTC — worse than unset. Structural (lowest precedence), like the
        // locale pair above: a trusted `[env]` may override them, which only mis-sets the
        // project's own cage clock.
        ("TZDIR".to_string(), CAGE_ZONEINFO.to_string()),
        ("TZ".to_string(), overlay.timezone.to_string()),
    ];
    // Under a declared distribution the nix-ld shim is not mounted: the image's own loader is at
    // the interpreter path, and it is what a foreign binary gets — which is the whole point of
    // declaring one. Nothing then reads either variable, so carrying them would leave the cage
    // describing a substitution that is not happening.
    //
    // Nor is `/etc/localtime` sbx's there: the image supplies it, and a `TZ` beside it would give
    // the programs that read the variable another zone than those that read the file. `TZDIR`
    // stays, naming the database, which is mounted all the same, for a `TZ` a trusted `[env]` sets.
    if userland.distro.is_some() {
        let hermetic_only = ["NIX_LD", "NIX_LD_LIBRARY_PATH", "TZ"];
        env.retain(|(key, _)| !hermetic_only.contains(&key.as_str()));
    }
    env.extend(mise_env(
        paths.mise_project_src.is_some(),
        nix.on_btrfs,
        overlay.fresh_release_tokens,
        paths.mise_shared_pools,
    ));
    for (key, val) in overlay.env {
        upsert_env(&mut env, key, val);
    }
    // After the configured entries, so a trusted `[env]` that already passes git configuration
    // keeps its pairs and this one is counted after them rather than overwriting their count.
    if overlay.git_config_read_only {
        git_config_env(&mut env, "push.autoSetupRemote", "true");
    }
    // After the configured entries too: a trusted `[env]` may set any of these keys for a reason of
    // its own, and the project it runs on is no more approved for it.
    if overlay.ignore_project_mise {
        keep_mise_off(&mut env, paths.project);
    } else {
        for (key, value) in super::mise::covered_project_env(overlay.mise_files) {
            upsert_env(&mut env, &key, &value);
        }
    }
    env
}

/// Keep the cage's own mise off `project`, whose mise files sbx does not honour, whatever `env`
/// already says ([`super::mise::ignored_project_env`]). Without this the verdict holds on one side
/// of the cage wall only: sbx refuses to fold the files into the resolved configuration and says
/// so, while mise, which walks the working directory where the project is bound at its real path,
/// reads them anyway, runs what they name and fetches the tools they declare.
///
/// These are read while mise is still discovering its configuration files, before any of them is
/// parsed, so they are environment variables or nothing: set inside a file they would arrive after
/// the decision they govern.
///
/// A list of ignored paths the configuration wrote is kept, with the project after it. The other
/// keys hold one value, and it is the one set here.
fn keep_mise_off(env: &mut Vec<(String, String)>, project: &Path) {
    for (key, ours) in super::mise::ignored_project_env(project, Path::new(SANDBOX_HOME)) {
        let listed = env
            .iter()
            .find(|(k, theirs)| {
                k == &key && key == "MISE_IGNORED_CONFIG_PATHS" && !theirs.is_empty()
            })
            .map(|(_, theirs)| format!("{theirs}:{ours}"));
        upsert_env(env, &key, &listed.unwrap_or(ours));
    }
}

/// Add one git configuration setting to a cage's environment through git's indexed channel
/// (`GIT_CONFIG_COUNT`, `GIT_CONFIG_KEY_<n>`, `GIT_CONFIG_VALUE_<n>`), which overrides every
/// configuration file and writes nothing to one.
///
/// The pair is appended after whatever the environment already counts, since a trusted `[env]` may
/// pass settings of its own this way. Two cases leave the environment as it is: a count that is not
/// a number, because extending a list sbx cannot read would renumber someone else's pairs; and a
/// key the environment already sets, compared as git compares it (section and name ignore case),
/// because the setting a user wrote wins over the one sbx supplies.
fn git_config_env(env: &mut Vec<(String, String)>, key: &str, value: &str) {
    let count = match env.iter().find(|(k, _)| k == "GIT_CONFIG_COUNT") {
        None => 0,
        Some((_, n)) => match n.trim().parse::<usize>() {
            Ok(n) => n,
            Err(_) => return,
        },
    };
    let already = (0..count).any(|i| {
        let name = format!("GIT_CONFIG_KEY_{i}");
        env.iter()
            .any(|(k, v)| *k == name && v.eq_ignore_ascii_case(key))
    });
    if already {
        return;
    }
    upsert_env(env, &format!("GIT_CONFIG_KEY_{count}"), key);
    upsert_env(env, &format!("GIT_CONFIG_VALUE_{count}"), value);
    upsert_env(env, "GIT_CONFIG_COUNT", &(count + 1).to_string());
}

/// The fixed in-cage destinations the structural mounts in [`assemble`] occupy — every mount
/// destination that does not depend on the specific project or app. The runtime-derived paths are
/// deliberately excluded (the project is mounted at its own absolute path, and a config bind that
/// overlaps the project tree is normal; the launcher's extra binds live at sbx's own paths), while
/// the fixed `SANDBOX_HOME` is listed. [`OPT_DIR`] is excluded for a different reason: it is the one
/// structural mount emitted *before* the config binds, so it shadows nothing and there is nothing to
/// warn about. A config bind whose canonical destination *nests* with one
/// of these is not reconciled by the exact-destination shadowing `assemble` relies on, so
/// [`structural_nesting_warning`] surfaces it. Kept in lockstep with `assemble` by
/// `structural_dests_lists_every_fixed_mount_assemble_emits`, which fails if a new structural mount
/// is added without being listed here, or in [`LAUNCHER_DESTS`] when only some launches make it.
pub(super) const STRUCTURAL_DESTS: &[&str] = &[
    "/nix",
    "/proc",
    "/dev",
    "/tmp",
    "/etc/passwd",
    "/etc/group",
    "/etc/hosts",
    "/etc/machine-id",
    "/var/lib/dbus/machine-id",
    CAGE_ZONEINFO,
    CAGE_LOCALTIME,
    "/etc/resolv.conf",
    "/etc/ssl/certs/ca-certificates.crt",
    LOADER_DEST,
    SANDBOX_HOME,
    SANDBOX_SHELL,
    SANDBOX_BASH,
    SANDBOX_ENV,
    SANDBOX_LDD,
    XDG_OPEN_INCAGE,
    SBX_INCAGE_DIR,
    OPEN_ROUTER_DIR,
    OPEN_ROUTER_INCAGE,
    CAGE_CA_BUNDLE,
    SHELL_RC_INCAGE,
    super::miseplugin::INCAGE_DIR,
    MISE_PROJECT_INCAGE,
    MISE_SHARED_INCAGE,
    super::contract::CONTRACT_INCAGE,
    super::contract::CONTRACT_SUMMARY_INCAGE,
];

/// The entries of [`STRUCTURAL_DESTS`] that [`assemble`] lays down as a symlink rather than a mount.
///
/// bwrap cannot place one inside a config bind whatever the host holds there: an absent entry has
/// to be created, which a read-only bind refuses, and an existing one is refused outright
/// ("existing destination"). So a config bind that contains one cannot be established at all —
/// see [`nesting::unestablishable_bind_warning`]. Kept in lockstep with `assemble` by
/// `structural_symlinks_lists_every_link_assemble_emits`.
pub(super) const STRUCTURAL_SYMLINKS: &[&str] = &[
    SANDBOX_SHELL,
    SANDBOX_BASH,
    SANDBOX_ENV,
    SANDBOX_LDD,
    CAGE_LOCALTIME,
];

/// The destinations only some launches mount: what the **launcher** binds into a cage, as opposed to
/// the structural mounts [`assemble`] emits, and the one of those it emits for a launch that needs
/// it, the ssh client configuration. Kept apart from [`STRUCTURAL_DESTS`] because that list carries a second
/// contract — every entry has to be a mountpoint a provisioned distribution tree already has
/// (`distro_mountpoints_cover_every_structural_destination`) — and a launcher bind's destination
/// need not be: it is made writable at launch by `distro_writable`, which walks the extra binds and
/// puts a tmpfs above whatever the image lacks. One that sits directly in a directory images
/// populate is in [`DISTRO_MOUNTPOINTS`] as well, there being no directory to cover for it.
///
/// What they share is the *shadowing*: the launcher's binds are appended after the config's, so a
/// `[[binds]]` aimed at one of them is replaced on a launch that mounts it. Most of what the
/// launcher binds sits under `/tmp` or `/opt/sbx`, both structural and therefore already covered;
/// these are the ones no covered root contains. The direction is safe either way — the launcher's
/// mount is the later one and wins — but a bind that quietly does nothing is exactly what
/// [`nesting::structural_nesting_warning`] exists to name. Whether a given launch makes one is asked
/// of that launch's own list ([`nesting::launch_mount_over`],
/// [`nesting::launch_unestablishable_bind_warning`]).
pub(super) const LAUNCHER_DESTS: &[&str] = &[
    SSH_CONFIG_INCAGE,
    super::audio::ASOUND_CONF_INCAGE,
    super::audio::CAGE_SOCK,
    super::portal::CAGE_DIR,
    super::gpu::CAGE_NVIDIA,
    // `resolver`'s two, whose constants are private to it.
    "/run/sbx-programs",
    "/run/sbx-state",
];

/// mise's data directory inside the cage, relative to the sandbox `$HOME`. The
/// in-cage mise keeps its plugins, installs and state here — under the writable
/// per-project home, so they persist across launches and never touch the host's
/// real mise state. Also where the plugin registration symlink is placed.
const MISE_DATA_REL: &str = ".local/share/mise";

/// mise's shims directory inside the cage, relative to the sandbox `$HOME`. mise
/// writes a shim here for every tool it has *activated* (`mise use`); putting this
/// directory on PATH is mise's documented mechanism for making those tools available
/// without a shell hook — exactly `sbx run -- <cmd>`, which execs the command directly
/// with no shell to activate. The dir need not exist yet (an empty project has none);
/// a missing PATH entry is simply ignored.
const MISE_SHIMS_REL: &str = ".local/share/mise/shims";

/// Where a global app's per-project mise data pool is bound writable inside the cage — mise's
/// *primary* `MISE_DATA_DIR` for a global app. A global app's home (and thus its app-global mise
/// pool: installs, shims, global config) is shared across every project, but mise's install pool
/// must be per-project so a `nix:`-via-mise self-equip's install record aligns with the per-project
/// `/nix` store rather than trusting a stale app-global record that points at another project's
/// store. The app-global pool's installs stay reachable as a read-only shared fallback
/// (`MISE_SHARED_INSTALL_DIRS`), preserving cross-project reuse of the agent's own tools. mise
/// derives its config/state/cache dirs from `$HOME` (XDG), so those stay app-global untouched — only
/// the data dir (installs, shims, plugins, downloads) moves. Under `/opt/sbx`, disjoint from every
/// structural mount. Only a global app supplies it; `sbx run` and a per-project app already root
/// their home — and therefore mise's data dir — per-project, so they keep the single-pool wiring.
const MISE_PROJECT_INCAGE: &str = "/opt/sbx/mise-project";

/// Where the *other* apps' per-project install pools are bound read-only inside the cage, one
/// directory per app under this root (`<this>/<app>`). Only a global app in a project whose trusted
/// config sets `[apps] share_install_pools` gets any, and each is a read of a pool another app owns:
/// the bind is read-only, and mise treats the whole fallback list as a search path it never writes.
/// Under `/opt/sbx`, disjoint from every structural mount; the root is the destination
/// [`STRUCTURAL_DESTS`] carries, its per-app children being derived the way the home's are.
const MISE_SHARED_INCAGE: &str = "/opt/sbx/mise-shared";

/// The name the project's own mise pool, the one `sbx run` fills, goes by among the shared pools:
/// its directory under [`MISE_SHARED_INCAGE`] and its place in `MISE_SHARED_INSTALL_DIRS`. An app
/// name may not start with `-`, so it never meets one.
pub(crate) const PROJECT_POOL: &str = "-project";

/// Where a cage finds the project's own mise pool when it is shared: the one destination a spec may
/// mount only from a held source ([`super::spec::SandboxSpec::unheld_project_pool`]).
pub(crate) fn project_pool_dest() -> PathBuf {
    Path::new(MISE_SHARED_INCAGE).join(PROJECT_POOL)
}

/// The project's own mise pool, as a shared pool: `(PROJECT_POOL, <host pool>)`, or `None` when the
/// project's home holds no `installs` reached through real directories alone.
///
/// The pool sits inside the home `sbx run`'s cage writes, so it is never mounted by path: the
/// launch holds it with [`hold_project_pool`] and bubblewrap mounts the held object.
fn project_pool(data_dir: &Path, project: &Path) -> Option<(String, PathBuf)> {
    let base = data_dir.join("projects").join(project_id(project));
    let pool = Path::new("home").join(MISE_DATA_REL);
    super::cagedir::open_beneath(&base, &pool.join("installs")).ok()?;
    Some((PROJECT_POOL.to_string(), base.join(pool)))
}

/// Whether the project at `cwd` has a mise pool of its own that a cage of `runtime` would be shown
/// if the launch shared it ([`Overlay::share_project_pool`]): only a global app has a pool apart
/// from it, and there is one only once `sbx run` has filled it.
pub(crate) fn has_project_pool(data_dir: &Path, cwd: &Path, runtime: Runtime) -> bool {
    let Ok(project) = canonicalize_project(cwd) else {
        return false;
    };
    project_runtime(data_dir, &project, runtime)
        .mise_project_src
        .is_some()
        && project_pool(data_dir, &project).is_some()
}

/// Hold the project's own mise pool open, every link on its path refused, as the source bubblewrap
/// mounts at its shared destination, when `spec` mounts it there. `None` when it does not.
///
/// An error is a pool the plan found and the launch can no longer hold: a component replaced since,
/// which the launch is refused over rather than mounting what the path names now.
pub(crate) fn hold_project_pool(
    data_dir: &Path,
    cwd: &Path,
    spec: &super::spec::SandboxSpec,
) -> Result<Option<super::spec::HeldSource>, String> {
    let dest = project_pool_dest();
    if !spec.mounts.iter().any(|m| m.dest() == dest) {
        return Ok(None);
    }
    let project = canonicalize_project(cwd).map_err(|e| format!("cannot read the project: {e}"))?;
    let base = data_dir.join("projects").join(project_id(&project));
    let rel = Path::new("home").join(MISE_DATA_REL);
    super::cagedir::hold_entry_beneath(&base, &rel)
        .map(|fd| {
            Some(super::spec::HeldSource::mounted_at(
                base.join(&rel),
                dest,
                fd,
            ))
        })
        .map_err(|e| {
            format!(
                "cannot hold the project's mise pool {}: {e}. It was found when the launch was \
                 planned, so a component of its path has been replaced or removed since",
                crate::diag::visible_path(&base.join(&rel))
            )
        })
}

/// The mountpoint pins [`home_mountpoint_pins`] lays over the cage's writable home: each a
/// read-write bind of a directory of the home onto its own place in the cage. For each, the home's
/// source, the pin's source and destination, and the source's path below the home.
fn pins_over_home(spec: &super::spec::SandboxSpec) -> Vec<(&Path, &Path, &Path, &Path)> {
    let Some(home) = spec.mounts.iter().find_map(|m| match m {
        Mount::Bind { src, dest } if dest == Path::new(SANDBOX_HOME) => Some(src.as_path()),
        _ => None,
    }) else {
        return Vec::new();
    };
    spec.mounts
        .iter()
        .filter_map(|m| match m {
            Mount::Bind { src, dest } => {
                let rel = src.strip_prefix(home).ok()?;
                (!rel.as_os_str().is_empty() && *dest == Path::new(SANDBOX_HOME).join(rel))
                    .then_some((home, src.as_path(), dest.as_path(), rel))
            }
            _ => None,
        })
        .collect()
}

/// Whether the plan lays a mountpoint pin over the cage's home ([`home_mountpoint_pins`]).
pub(crate) fn pins_the_home(spec: &super::spec::SandboxSpec) -> bool {
    !pins_over_home(spec).is_empty()
}

/// Hold the source of each mountpoint pin laid over the cage's writable home, every link on its
/// path from the home refused, for bubblewrap to mount from the descriptor.
///
/// The plan made those directories through [`super::cagedir::ensure_under`], which refuses a link a
/// cage left behind, and then hands on their paths. A cage of the same home that is running while
/// this launch is set up can replace one of them with a link after that walk, and bubblewrap, handed
/// the path, mounts what the link names, read-write, in the cage it is setting up. Held here, the
/// mount is the directory this walk reached, and the cage compares it before it runs anything
/// ([`held_source_check`]). An error is a component replaced since the plan, which the launch is
/// refused over, as for the project's pool.
pub(crate) fn hold_home_pins(
    spec: &super::spec::SandboxSpec,
) -> Result<Vec<super::spec::HeldSource>, String> {
    pins_over_home(spec)
        .into_iter()
        .map(|(home, src, dest, rel)| {
            super::cagedir::hold_entry_beneath(home, rel)
                .map(|fd| {
                    super::spec::HeldSource::mounted_at(src.to_path_buf(), dest.to_path_buf(), fd)
                })
                .map_err(|e| {
                    format!(
                        "cannot hold {}, which the launch mounts over the cage's home: {e}. It was \
                         made when the launch was planned, so a component of its path has been \
                         replaced since",
                        crate::diag::visible_path(src)
                    )
                })
        })
        .collect()
}

/// The bind sources a launch holds open for bubblewrap to mount from their descriptors, rather than
/// by paths a cage could repoint before the mount: the config binds' ([`hold_bind_sources`]), the
/// `parents` held above them and above the project ([`hold_parents`]), the project's own mise pool
/// when the plan shares it ([`hold_project_pool`]), and the mountpoint pins laid over the home
/// ([`hold_home_pins`]), in that order. There are parents to hold only where a config bind contains
/// the project or another bind.
///
/// `descriptors` answers whether the bubblewrap that runs takes `--bind-fd`, and is asked only when
/// there is a config bind or a pin to hold. Without it those go by path, and the race a held source
/// closes stays open for them. The pool never goes by path: the plan shares it only
/// where bubblewrap takes a descriptor.
pub(crate) fn held_sources(
    data_dir: &Path,
    cwd: &Path,
    spec: &super::spec::SandboxSpec,
    config_binds: &[crate::config::Bind],
    parents: &[crate::config::Bind],
    descriptors: impl FnOnce() -> bool,
) -> Result<Vec<super::spec::HeldSource>, String> {
    let by_descriptor = (!config_binds.is_empty() || pins_the_home(spec)) && descriptors();
    let mut held = Vec::new();
    if by_descriptor {
        held.extend(hold_bind_sources(config_binds)?);
        held.extend(hold_parents(parents)?);
    }
    held.extend(hold_project_pool(data_dir, cwd, spec)?);
    if by_descriptor {
        held.extend(hold_home_pins(spec)?);
    }
    Ok(held)
}

/// mise's app-global data dir inside the cage — the sandbox `$HOME`'s mise dir. For a global app,
/// Lane-1 `mise use -g` of an app `[packages] mise:` tool must run pinned here (not the per-project
/// primary [`MISE_PROJECT_INCAGE`]) so the tool is installed once and shared across every project,
/// and so the housekeeping read-path (`sbx app show`/`list`/`gc`, which enumerate the home's mise
/// installs) sees it. For `sbx run`/a per-project app this is already mise's ambient primary, so the
/// pin is a no-op. A fixed cage path (no per-launch data), returned as an owned `String` for the
/// launch's equip wrap.
pub(crate) fn mise_app_global_data_dir() -> String {
    format!("{SANDBOX_HOME}/{MISE_DATA_REL}")
}

/// The `MISE_DATA_DIR` the app-package equip must run under when it differs from the cage's
/// ambient primary: [`mise_app_global_data_dir`] for a global app, whose ambient primary is the
/// per-project pool, and `None` for every other runtime, whose ambient primary already is the
/// app's own home. One definition, because the same rule is read twice — by the launch, which
/// pins the equip step with it, and by the layout tests, which assert the host directory each
/// origin's install lands in.
pub(crate) fn app_equip_data_dir(runtime: Runtime) -> Option<String> {
    matches!(runtime, Runtime::GlobalApp(_)).then(mise_app_global_data_dir)
}

/// Where a `flake:` package's `nix build --out-link` gcroot lives inside the cage,
/// relative to the sandbox `$HOME`. Each package gets `<this>/<name>`, a symlink into
/// `/nix` (the per-project store); its `<name>/bin` joins PATH. Under the persistent home,
/// so the out-link survives across launches (the warm-launch short-circuit reuses it).
pub(crate) const FLAKE_ROOTS_REL: &str = ".local/state/sbx/flake";

/// The directory holding every `flake:` package's out-link inside the cage (the parent the
/// build wrapper creates before `nix build`). A fixed, sbx-owned path under the home.
pub(crate) fn flake_roots_dir() -> PathBuf {
    PathBuf::from(format!("{SANDBOX_HOME}/{FLAKE_ROOTS_REL}"))
}

/// The in-cage out-link path for the `flake:` package named `name` — the gcroot `nix build
/// --out-link` writes, and the symlink whose `/bin` joins PATH. The name is a validated
/// package name (no path separators), so this never escapes [`flake_roots_dir`].
pub(crate) fn flake_out_link(name: &str) -> PathBuf {
    flake_roots_dir().join(name)
}

/// The content-hash-keyed in-cage out-link for the inline flake `name` whose source hashes to
/// `hash` — an inline `[flakes.<name>]` has no revision to key by, so its source content hash
/// distinguishes builds. Editing the flake changes the hash, so the out-link path is absent and the
/// warm short-circuit rebuilds (the stale build is left unrooted, so `sbx gc` reclaims it). `name`
/// is a validated package name and `hash` is hex, so neither escapes [`flake_roots_dir`].
///
/// Residual, and this form is the only one that has it: a remote `flake:` package is built
/// host-side under one project gcroot that moves with the lock, while each edit here leaves the old
/// `<name>-<oldhash>` symlink dangling in the home. The
/// store path it pointed at is reclaimed (its `sbx-flake-<name>` gcroot was re-pointed to the new
/// build), so only the dead symlink lingers; re-editing back to a prior source reuses its surviving
/// out-link. Cleaning the dead symlinks is an `sbx gc` concern, not a per-launch one.
pub(crate) fn flake_out_link_hash(name: &str, hash: &str) -> PathBuf {
    flake_roots_dir().join(format!("{name}-{hash}"))
}

/// Where an inline `[flakes.<name>]` flake's staged directory is bound read-only inside the cage,
/// so the in-cage `nix build path:<this>#<attr>` reads exactly the trusted source. Under `/opt/sbx`,
/// beside the mise plugin and synthetic rc, colliding with no structural mount. `name` is a
/// validated package name (no path separators), so this never escapes `/opt/sbx/flakes`.
pub(crate) fn flake_inline_incage(name: &str) -> PathBuf {
    PathBuf::from(format!("/opt/sbx/flakes/{name}"))
}

/// Where the synthetic interactive-shell rc is bound read-only. an interactive `sbx run` starts
/// bash with `--rcfile` pointing here, so mise is activated in the interactive shell —
/// mise's documented interactive mechanism (a prompt hook that manages PATH/env for the
/// project's activated tools). `sbx run` does not use it; its tools come from the shims
/// dir on PATH. Under `/opt/sbx`, beside the mise plugin, colliding with no structural
/// mount.
pub(crate) const SHELL_RC_INCAGE: &str = "/opt/sbx/bashrc";

/// The read-only binds that give a cage its neighbours' pools, one per app at
/// `<MISE_SHARED_INCAGE>/<app>`.
///
/// The source is the neighbour's pool directory itself, never a path below it. That directory is
/// the mount point of the neighbour's own cage, which therefore cannot rename or replace it, while
/// everything inside it is that cage's to write. So the host resolves only names no cage can
/// change, and `installs`, the one mise reads, is resolved inside the reading cage
/// ([`shared_installs_incage`]), where a link names nothing that cage does not already see. A
/// check made when the launch is planned could not give this on its own: bwrap resolves a source
/// again when it mounts it, and a neighbour's cage running between the two would choose what that
/// resolution finds.
///
/// What it costs is the rest of the pool: the reading cage also sees, read-only, whatever mise
/// keeps in its data directory beside the installs, such as its shims, plugins and downloads.
fn shared_pool_mounts(pools: &[(String, PathBuf)]) -> impl Iterator<Item = Mount> + '_ {
    pools.iter().map(|(app, pool)| Mount::RoBindTry {
        src: pool.clone(),
        dest: Path::new(MISE_SHARED_INCAGE).join(app),
    })
}

/// Where mise finds `app`'s installs inside the cage: below the bind [`shared_pool_mounts`] makes
/// of its pool, so that name is resolved in the cage that reads it.
fn shared_installs_incage(app: &str) -> String {
    format!("{MISE_SHARED_INCAGE}/{app}/installs")
}

/// The structural environment that turns the cage's mise into a working
/// self-equip front-end. Lowest precedence (a trusted config may still override
/// it, which only harms that project's own in-cage builds):
/// - `MISE_DATA_DIR` anchors mise's install/shim/plugin pool, where sbx has placed
///   the `nix:` backend plugin registration. It is the app-global home's mise dir
///   for `sbx run` and a per-project app (whose home is already per-project), but the
///   dedicated per-project pool ([`MISE_PROJECT_INCAGE`]) for a **global app**, whose
///   home — and therefore whose default mise dir — is shared across every project;
/// - `MISE_SHARED_INSTALL_DIRS` (global app only) points mise at the app-global pool's
///   installs as a **read-only fallback**, searched only when the per-project primary
///   lacks a tool. This preserves cross-project reuse of the agent's own tools after the
///   primary moves per-project. mise derives its config/state/cache dirs from `$HOME`
///   (XDG), so a global app's activation records and caches stay app-global untouched —
///   only the data dir moves;
/// - `MISE_EXPERIMENTAL` enables mise's custom backends, the gate on `nix:`;
/// - `MISE_YES` auto-confirms prompts so a non-interactive `mise install` never
///   blocks;
/// - `NIX_CONFIG` carries three settings (newline-separated): it *appends* the
///   experimental features the plugin's `nix build` (a flake reference) needs —
///   `extra-`, so it adds to nix's compiled defaults rather than replacing them —
///   and it forces `sandbox = false` + `filter-syscalls = false`. The cage's
///   seccomp filter denies the mount/namespace syscalls nix's *inner* build
///   sandbox would use, so an in-cage build must run without it (the cage is the
///   boundary, not nix's inner sandbox); setting it here makes that deterministic
///   rather than relying on nix's silent fallback. A btrfs-backed store
///   (`store_on_btrfs`, probed by the launcher off the `/nix` mount source) adds a
///   fourth line, `extra-ignored-acls = btrfs.compression`, mirroring the
///   host-side invocations: on a compressed btrfs volume every file created under
///   the per-project store inherits that attribute, and nix's store
///   canonicalisation — which strips extended attributes — fails with
///   `Permission denied` on a file the builder already made read-only; ignoring
///   the attribute keeps in-cage builds working there. A trusted `[env]` may overwrite what
///   is set here, `NIX_CONFIG` and the `MISE_` names alike; an untrusted project's applies
///   nowhere.
///
/// `per_project_primary` selects the split: `true` for a global app (primary moves
/// per-project, app-global installs become the read-only fallback), `false` otherwise
/// (single app-global-home pool, the historical wiring).
fn mise_env(
    per_project_primary: bool,
    store_on_btrfs: bool,
    fresh_release_tokens: &[String],
    shared_pools: &[(String, PathBuf)],
) -> Vec<(String, String)> {
    let mut nix_config = "extra-experimental-features = nix-command flakes\n\
                          sandbox = false\n\
                          filter-syscalls = false"
        .to_string();
    if store_on_btrfs {
        nix_config.push_str("\nextra-ignored-acls = btrfs.compression");
    }
    let mut env = vec![
        (
            "MISE_DATA_DIR".to_string(),
            if per_project_primary {
                MISE_PROJECT_INCAGE.to_string()
            } else {
                format!("{SANDBOX_HOME}/{MISE_DATA_REL}")
            },
        ),
        ("MISE_EXPERIMENTAL".to_string(), "1".to_string()),
        ("MISE_YES".to_string(), "1".to_string()),
        ("NIX_CONFIG".to_string(), nix_config),
    ];
    if per_project_primary {
        // The app's own app-global installs come first and the neighbours after, because mise
        // searches the list in order and a version an app holds itself must be the one it
        // resolves: a neighbour supplies only what this app has nowhere else. The separator is
        // the PATH one (`:`) — mise reads this list with `split_paths`, unlike
        // `MISE_MINIMUM_RELEASE_AGE_EXCLUDES` below, which is comma-joined. Two lists, two
        // separators, and neither forgives the other's.
        let mut dirs = vec![format!("{SANDBOX_HOME}/{MISE_DATA_REL}/installs")];
        dirs.extend(
            shared_pools
                .iter()
                .map(|(app, _)| shared_installs_incage(app)),
        );
        env.push(("MISE_SHARED_INSTALL_DIRS".to_string(), dirs.join(":")));
    }
    // Set here, in the cage's ambient environment, rather than in either of the two scripts that
    // invoke mise: the delay governs the **equip** (`mise use -g --pin`, at first launch) as much as
    // the roll (`mise upgrade --bump`), and those are built by different functions. One definition
    // is what makes a package that needs the exemption get it on both paths; putting it beside the
    // roll's own `MISE_DATA_DIR` prefix would have fixed the upgrade and left the launch failing.
    //
    // The separator is a comma, which mise is specific about: a space-, colon- or semicolon-joined
    // list is read as one unmatchable entry, so a cage exempting two packages would exempt neither.
    //
    // Absent rather than empty when nothing is named, so mise applies its own default instead of
    // being handed a list that excludes nothing.
    if !fresh_release_tokens.is_empty() {
        env.push((
            "MISE_MINIMUM_RELEASE_AGE_EXCLUDES".to_string(),
            fresh_release_tokens.join(","),
        ));
    }
    env
}

/// Where sbx's CA bundle appears in the cage: the path nix and OpenSSL look for by default. The
/// file alone is mounted, here and at the name Debian gives it beside this one.
pub(super) const CAGE_CA_BUNDLE: &str = "/etc/ssl/certs/ca-bundle.crt";

/// The CA-bundle environment, naming sbx's own bundle so the cage's toolchains trust it
/// without depending on the host having certificates. It uses the exact key set the egress
/// proxy injects ([`super::egress::CA_FILE_ENV_KEYS`]) — one source of truth — so under a
/// network allowlist the proxy's per-session CA, layered *after* this by the launcher,
/// overrides every key (there the cage must trust the MITM leaf, not these roots). For the
/// shared and isolated postures this is the trust anchor. Carried in the overlay rather than
/// the structural defaults so it sits above host passthrough (which is not denylist-filtered)
/// yet below the egress wiring.
pub(crate) fn cacert_env() -> Vec<(String, String)> {
    super::egress::CA_FILE_ENV_KEYS
        .iter()
        .map(|k| ((*k).to_string(), CAGE_CA_BUNDLE.to_string()))
        .collect()
}

/// Set `key` to `val`, overriding an existing entry so a config-supplied value
/// wins over the structural default at the same key.
fn upsert_env(env: &mut Vec<(String, String)>, key: &str, val: &str) {
    match env.iter_mut().find(|(k, _)| k == key) {
        Some(slot) => slot.1 = val.to_string(),
        None => env.push((key.to_string(), val.to_string())),
    }
}

/// Join store directories into a `:`-separated search path. The inputs are nix
/// store paths (ASCII), so the lossy conversion is exact.
fn join_paths(dirs: &[PathBuf]) -> String {
    dirs.iter()
        .map(|p| p.to_string_lossy())
        .collect::<Vec<_>>()
        .join(":")
}

/// The warning [`build_spec`] gives when the project root `project` is at or under `root`, one of
/// sbx's own control-plane roots, and the project is therefore mounted read-only. Both paths are
/// written the way [`crate::diag::visible_path`] writes them: the project is wherever the launch
/// stands, and the root is a directory the environment places.
fn control_plane_project_warning(project: &Path, root: &Path) -> String {
    format!(
        "the project root `{}` is sbx's own control plane `{}` — mounting it read-only (a \
         writable mount there could alter what sbx runs or trusts on the host); run from \
         somewhere else to write in it",
        crate::diag::visible_path(project),
        crate::diag::visible_path(root)
    )
}

/// Build a launch-ready [`SandboxSpec`] for `cwd` under sbx's `data_dir`. This is
/// the I/O orchestration around the pure [`assemble`]: it canonicalises the
/// project root (pinning the bind source — see the module integrity note),
/// materialises the per-project writable home and read-only synthetic identity,
/// and hands resolved paths to `assemble`. The persistent runtime directories
/// are created owner-only; they outlive the process by design (later housekeeping
/// reclaims them).
///
/// `cwd` is bound **at its own path** as the work surface, read-write — correct
/// when the user chose the directory. This is the shared chokepoint where that
/// surface is granted, so a caller launching an *untrusted* actor must first
/// confine the project root (e.g. refuse `$HOME` or `/`); otherwise `cd ~` would
/// expose the whole home read-write.
///
/// The one confinement this chokepoint applies itself is sbx's own control plane: a project root at
/// or under one of those directories is mounted **read-only**, with a warning, because what a write
/// there reaches is the host rather than the project. It is applied here rather than left to the
/// caller for the reason the rest of this contract is not: there is exactly one project mount, and
/// the launcher's control-plane pins cannot cover it — a pin freezes the path *between* a bind and a
/// root, and here there is none.
///
/// It carries one argument more than clippy's threshold, deliberately: the grouping discipline
/// (`SandboxPaths`) keeps the *audited* core — the pure [`assemble`] — at the limit, so the I/O
/// wrapper around it is the right place to absorb the extra resolved slice rather than widening
/// the surface a security review reads.
#[allow(clippy::too_many_arguments)]
pub(crate) fn build_spec(
    data_dir: &Path,
    cwd: &Path,
    runtime: Runtime,
    userland: &Userland,
    nix: &NixMount,
    overlay: &Overlay,
    extra_binds: &[ExtraBind],
    net: NetPolicy,
    documents: &super::contract::Documents,
    tcp: &super::egress::TcpPlan,
    seccomp: super::seccomp::SeccompPolicy,
    devices: &[PathBuf],
    open: &std::collections::BTreeMap<String, crate::config::OpenHandler>,
    // Whether the launch stands the transparent-capture tap up. When it does, the cage resolves
    // through the tap rather than through the host's resolver, so `/etc/resolv.conf` is sbx's own
    // file instead of a bind of the host's.
    capture_resolver: bool,
    cmd: Vec<OsString>,
) -> io::Result<SandboxSpec> {
    use std::fs::DirBuilder;
    use std::os::unix::fs::DirBuilderExt;

    let project = canonicalize_project(cwd)?;
    // The project mount is the one read-write mount nobody declares: it is chosen by where the
    // caller stands. It therefore takes the same control-plane rule a declared bind takes — at or
    // under one of sbx's own roots it is mounted read-only — because the reason is the mount's, not
    // the declaration's: writing there alters what sbx runs or trusts on the *host*, which is
    // outside the single-project self-harm the project mount accepts. The launcher's pins close the
    // neighbouring case (a project that merely *contains* a root, `$HOME` being the everyday one);
    // this closes the case where the two are the same directory, which no pin can cover because
    // there is no path between them to make a mountpoint of.
    let project_writable = match crate::config::control_plane_root_of(&project) {
        Some(root) => {
            crate::diag::warn(&control_plane_project_warning(&project, &root));
            false
        }
        None => true,
    };
    let rt = project_runtime(data_dir, &project, runtime);

    DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&rt.home_src)?;
    // Everything staged below goes in a directory of this launch's own, so what this cage reads is
    // what this launch wrote, whatever another launch of the same project or app writes later.
    let etc = launch_etc(data_dir)?;
    let (passwd, group) = materialize_etc(&etc, &current_identity())?;

    // Materialize the synthetic interactive-shell rc beside the synthetic identity
    // (outside every writable mount, so it has no writable alias the agent could use to
    // rewrite it); an interactive `sbx run` binds it read-only and points bash's `--rcfile` at it.
    let shell_rc = etc.join("bashrc");
    stage(&shell_rc, SHELL_RC_CONTENTS)?;

    // Materialize the generated in-cage contract beside the rc (same outside-every-writable-
    // mount placement, for the same reason: the agent must not be able to rewrite the
    // contract it is told to read).
    let contract = etc.join("contract.md");
    stage(&contract, &documents.contract)?;
    let contract_summary = etc.join("contract-summary.md");
    stage(&contract_summary, &documents.summary)?;

    // Materialize the URL router beside the other synthetic files (outside every writable mount, so
    // it has no writable alias the agent could rewrite), executable so a tool calling `xdg-open`
    // runs it. Undeclared, it is the printing stub; with `[open]` it routes by scheme.
    //
    // In a directory of its own, holding nothing else: that directory is what the cage binds at
    // [`OPEN_ROUTER_DIR`], and it leads the cage's `PATH`, so every name in it is a name the cage
    // resolves ahead of the project's tools.
    let open_router = etc.join("open");
    DirBuilder::new().mode(0o700).create(&open_router)?;
    let xdg_open = open_router.join("xdg-open");

    // The portal's route to the same router: a desktop-entry directory and the mime defaults naming
    // it, staged here (outside every writable mount, like the router) and bound read-only at the
    // `$HOME` paths the XDG lookup prefers. Written only when a handler is declared — with none,
    // there is nothing to route and no reason to freeze a directory the cage did not ask for.
    let (open_apps, open_mimeapps) = (etc.join("applications"), etc.join("mimeapps.list"));
    let (open_apps_src, open_mimeapps_src) = if open.is_empty() {
        (None, None)
    } else {
        DirBuilder::new().mode(0o700).create(&open_apps)?;
        stage(
            &open_apps.join(super::openuri::DESKTOP_FILE),
            super::openuri::desktop_entry(open, OPEN_ROUTER_INCAGE),
        )?;
        // The index the portal reads to find the claimants of a scheme. Generated because the
        // directory carrying it is read-only in the cage, so `update-desktop-database` cannot
        // produce it there.
        stage(
            &open_apps.join("mimeinfo.cache"),
            super::openuri::mimeinfo_cache(open),
        )?;
        stage(&open_mimeapps, super::openuri::mimeapps(open))?;
        // bwrap creates a missing mountpoint, but it would create it in the *host* home this bind
        // exposes — leaving a stray empty file or directory behind after the cage is gone. Creating
        // the directories here (owner-only, like the mise pool) keeps that placement sbx's decision
        // rather than a side effect. The parents are also the *sources* of the mountpoint pins the cage
        // lays over them (see `home_mountpoint_pins`), and bwrap fails a bind whose source is
        // missing, so this loop is what makes those pins bindable at all.
        //
        // Anchored on `rt.home_src` through `cagedir`, not `create_dir_all`, because they sit
        // *below* a bind the cage owns: `.config` and `.local/share` are entries in-cage code
        // can replace with a symlink and leave behind for the next launch. `create_dir_all` stats
        // through such a link, finds a directory and reports the parents made; the pin then binds
        // whatever the link named — read-write, since these pins are read-write — into the next
        // cage. `ensure_under` refuses a component that is not a real directory, and the home's
        // mount point is the one component the cage cannot exchange, so it is the anchor. The two
        // destinations are held to the same rule, a mount not standing on a link either.
        super::cagedir::ensure_under(&rt.home_src, super::openuri::APPLICATIONS_REL, 0o700)?;
        super::cagedir::ensure_file_place(&rt.home_src, super::openuri::MIMEAPPS_REL, 0o700)?;
        (Some(open_apps.as_path()), Some(open_mimeapps.as_path()))
    };

    // Materialize the embedded mise `nix:` backend plugin (read-only, content-keyed,
    // shared across projects) and register it for this cage's mise: a symlink in the
    // writable mise data dir pointing at the read-only in-cage plugin. Both run on
    // every launch so an sbx upgrade (a changed embedded tree) re-stages and re-points.
    //
    // The registration goes under mise's *primary* data dir, which `MISE_PLUGINS_DIR`
    // follows. The app-global home's mise dir is always a primary: it is the sole pool for
    // `sbx run`/a per-project app, and for a global app it is where Lane-1 `mise use -g` of
    // an app `[packages] mise:` tool runs (pinned there so the tool is shared across projects).
    // A global app *additionally* has the per-project pool ([`MISE_PROJECT_INCAGE`]) as the
    // ambient primary for a project `.mise.toml`/`nix:` self-equip, so the plugin is registered
    // there too (and the pool created owner-only, so the writable bind has an existing source) —
    // otherwise that mise would find no `nix:` backend and self-equip would break.
    let mise_plugin = super::miseplugin::stage(data_dir)?;
    // Each registration is given its **anchor** and the path below it, rather than one joined path:
    // everything under a bind's mount point is cage-writable, so `register` has to know where the
    // trusted prefix ends in order to refuse a component the cage repointed.
    let mut mise_plugin_dirs = vec![(rt.home_src.clone(), format!("{MISE_DATA_REL}/plugins"))];
    if let Some(pool) = &rt.mise_project_src {
        DirBuilder::new().recursive(true).mode(0o700).create(pool)?;
        mise_plugin_dirs.push((pool.clone(), "plugins".to_string()));
    }
    for (root, rel) in &mise_plugin_dirs {
        super::miseplugin::register(root, rel)?;
    }

    // The cage's readable name: the app name for `sbx app <name>`, else the project's own
    // directory name. Carried on the spec so the scope, hostname, and session listing all
    // read the same slug. Computed here (not only at the end) because the synthetic
    // `/etc/hosts` maps the cage hostname derived from it.
    let slug = super::naming::cage_slug(runtime.app(), &project);

    // Materialize the synthetic `/etc/hosts` beside the other synthetic files (outside every
    // writable mount, so the agent has no writable alias to rewrite the name resolution it
    // relies on). It maps `localhost` and the cage's own `sbx-<slug>` hostname to loopback;
    // the hostname matches the `--hostname` the launch sets, both from this same slug.
    let hosts = etc.join("hosts");
    stage(
        &hosts,
        hosts_contents(&super::naming::cage_hostname(&slug), &tcp.destinations),
    )?;

    // The synthetic ssh client config, materialized beside the other synthetic `/etc` files (and,
    // like them, outside every writable mount — the agent may override it from its own home, but
    // not rewrite the file the cage is handed). Written only when a declared destination needs one;
    // otherwise no such mount exists at all.
    let ssh_config = etc.join("ssh_config");
    let ssh_config_src =
        match super::egress::ssh_config_contents(&userland.socat_bin, &tcp.connect_only) {
            Some(contents) => {
                stage(&ssh_config, contents)?;
                Some(ssh_config.as_path())
            }
            None => None,
        };

    // A synthetic `/etc/machine-id`, stable per app-home and unique per home, materialized beside
    // the other synthetic `/etc` files (outside every writable mount, so the agent has no writable
    // alias to forge its own machine identity). Bound read-only at both conventional paths so a
    // desktop app's fingerprinting reads a distinct, persistent id instead of hashing an empty
    // string (identical in every hermetic cage).
    let machine_id = etc.join("machine-id");
    stage(&machine_id, machine_id_contents(&rt.home_src))?;

    // The resolver the cage is pointed at, when the transparent-capture tap is standing: every
    // query goes to the tap, which answers it itself. Materialized beside the other synthetic
    // `/etc` files and, like them, outside every writable mount — a cage that could rewrite this
    // file could point itself at nothing and turn its own capture off. Without the tap there is no
    // such file and the mount below stays the host's resolv.conf, exactly as before.
    let tap_resolv = etc.join("resolv.conf");
    let tap_resolv_src = if capture_resolver {
        stage(&tap_resolv, super::nettap::resolv_conf())?;
        Some(tap_resolv.as_path())
    } else {
        None
    };

    // Under a declared distribution the cage root is read-only, so every mount this launch makes
    // needs a writable ancestor already there. Computed before the plan rather than from it: the
    // destinations that are not sbx's own are exactly the ones known here, the project and the
    // binds, so one pass answers it and [`assemble`] stays pure.
    //
    // The config's `[[binds]]` are part of that set, not only the launcher's: `cage_mounts` emits
    // each of them at its own absolute path, so a destination the image does not carry needs a
    // cover for the same reason, and without one bubblewrap refuses the mount on the read-only
    // root. They are passed in the shape `distro_writable` reads — source, destination, mode —
    // which for a config bind is the same path on both sides.
    let distro_writable = match &userland.distro {
        Some(root) => {
            let binds: Vec<ExtraBind> = overlay
                .binds
                .iter()
                .map(|b| ExtraBind {
                    src: b.path.clone(),
                    dest: b.path.clone(),
                    writable: b.writable,
                })
                .chain(extra_binds.iter().cloned())
                .collect();
            distro_writable(root, &project, &binds)?
        }
        None => Vec::new(),
    };

    // The other apps' pools this cage may read. Only a global app has a per-project pool of its
    // own, so only a global app has neighbours to read; `project_mise_pools` discovers them on
    // disk, so the set is exactly the apps that have run in this project and equipped something.
    // The app's own pool is excluded by name — it is the writable primary, not a fallback.
    let mut mise_shared_pools: Vec<(String, PathBuf)> =
        match (overlay.share_install_pools, runtime.app()) {
            (true, Some(app)) if rt.mise_project_src.is_some() => {
                super::inspect::project_mise_pools(data_dir, &project_id(&project), app)
            }
            _ => Vec::new(),
        };
    // And the pool `sbx run` fills, which holds what the project's own mise file declares: an app
    // whose egress refuses those tools' hosts finds them there instead of failing to fetch them.
    // Last, so a neighbour app's copy and the app's own come first.
    if overlay.share_project_pool && rt.mise_project_src.is_some() {
        mise_shared_pools.extend(project_pool(data_dir, &project));
    }

    let paths = SandboxPaths {
        project: &project,
        project_writable,
        distro_writable: &distro_writable,
        home_src: &rt.home_src,
        mise_project_src: rt.mise_project_src.as_deref(),
        mise_shared_pools: &mise_shared_pools,
        passwd_src: &passwd,
        group_src: &group,
        mise_plugin_src: &mise_plugin,
        shell_rc_src: &shell_rc,
        contract_src: &contract,
        contract_summary_src: &contract_summary,
        xdg_open_src: &xdg_open,
        open_router_src: &open_router,
        hosts_src: &hosts,
        ssh_config_src,
        machine_id_src: &machine_id,
        resolv_conf_src: tap_resolv_src,
        open_apps_src,
        open_mimeapps_src,
    };
    assemble(
        &paths,
        userland,
        nix,
        overlay,
        extra_binds,
        devices,
        net,
        cmd,
    )
    .map(|spec| spec.with_cage_slug(slug).with_seccomp(seccomp))
    .map_err(|e| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid sandbox spec: {e:?}"),
        )
    })
    .and_then(|spec| {
        // Written once the spec is final, because the router carries the cage's `PATH`
        // ([`super::openuri::router`]) and that is settled only by the assembly. The bind already
        // names this file, and nothing runs in the cage before the spec is launched.
        let path = spec
            .env
            .iter()
            .rev()
            .find(|(key, _)| key == "PATH")
            .map_or("", |(_, value)| value.as_str());
        stage_executable(&xdg_open, super::openuri::router(open, path))?;
        Ok(spec)
    })
}

#[cfg(test)]
mod tests;

/// The whole constructor chain — resolve the real userland, materialise the
/// synthetic identity, assemble, and feed the *generated* argv to real bwrap —
/// must launch a working hermetic shell. The unit tests above check the argv
/// *structure*; only this proves the code's argv (not a hand-written one) runs:
/// the sandbox shell resolves the synthetic user, has no host `/usr`, and runs
/// nix coreutils. Skipped, not failed, where the prerequisites are absent.
#[cfg(test)]
mod smoke_tests;

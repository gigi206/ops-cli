//! The bytes of the synthetic files the cage is handed read-only, and the helpers that stage
//! them.
//!
//! Each producer is a pure function of the launch's own inputs, so what the cage reads as its
//! identity, its hosts table and its machine id is decided here and nowhere else: no host file is
//! copied through, and beyond the uid and gid the same-uid model reflects deliberately, no host
//! account, name or address appears in what they return. Staging is kept beside the bytes because
//! the parent's integrity note constrains both halves together: these files are bound read-only, a
//! read-only bind freezes the mountpoint rather than the inode, and only writing them outside every
//! read-write bind, in a directory no other launch writes, keeps them what this launch made them
//! for as long as its cage runs.

use super::{SANDBOX_HOME, SANDBOX_SHELL};
use std::io::{self, Write as _};
use std::os::unix::fs::{DirBuilderExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};

/// The synthetic sandbox identity. Same uid/gid as the host (the same-uid model),
/// but a synthetic name and no other host accounts — uid resolution works
/// without leaking `/etc/passwd`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Identity {
    pub(crate) uid: u32,
    pub(crate) gid: u32,
    pub(crate) user: String,
}

/// The synthetic interactive-shell rc: set a default prompt that names the cage, show the
/// in-cage contract once (to stderr, so a captured stdout stays clean), source the home's own
/// `.bashrc` if the agent has written one, then activate mise so its activated tools manage
/// PATH/env. Static (no per-project data, so the same bytes back every cage), bound read-only
/// from outside every writable mount, so the agent cannot rewrite what its own shell sources.
///
/// The prompt uses `\h`, which resolves to the cage's `sbx-<slug>` hostname, so an interactive `sbx run`
/// reads `(sbx-<slug>) <cwd>$` instead of the bare `bash-<v>$` default — set *before* the
/// `.bashrc` source so a home's own `PS1` still wins. The contract `cat` is guarded on the
/// variable being set and readable, so it is a no-op where the handle is absent.
pub(super) const SHELL_RC_CONTENTS: &str = "\
PS1='(\\h) \\w\\$ '\n\
[ -r \"$SBX_CONTRACT\" ] && cat \"$SBX_CONTRACT\" >&2\n\
[ -r \"$HOME/.bashrc\" ] && . \"$HOME/.bashrc\"\n\
command -v mise >/dev/null 2>&1 && eval \"$(mise activate bash)\"\n";

/// The synthetic `/etc/passwd`: the sandbox user (same uid/gid as the host) plus
/// `nobody`. No other host account appears.
pub(super) fn passwd_contents(id: &Identity, home: &str, shell: &str) -> String {
    format!(
        "{user}:x:{uid}:{gid}:{user}:{home}:{shell}\n\
         nobody:x:65534:65534:nobody:/:/sbin/nologin\n",
        user = id.user,
        uid = id.uid,
        gid = id.gid,
    )
}

/// The synthetic `/etc/group`: the sandbox group plus `nogroup`.
pub(super) fn group_contents(id: &Identity) -> String {
    format!(
        "{user}:x:{gid}:\nnogroup:x:65534:\n",
        user = id.user,
        gid = id.gid,
    )
}

/// The synthetic `/etc/hosts`: `localhost` (and the cage's own `sbx-<slug>` hostname) mapped to
/// loopback, so a name lookup of either resolves via the file without reaching DNS — which the
/// cage's empty netns has no resolver for. Only loopback mappings appear; no host entry is
/// leaked. The hostname is placed on the `localhost` lines so a tool that resolves its own
/// hostname (`gethostname` → `getaddrinfo`) also gets a loopback answer instead of a DNS failure.
///
/// Each `tcp://` destination is added on its own loopback address, where the cage's forwarder
/// listens for it. That is what lets a declaration name the real host (`psql -h db.internal`) and
/// have it work: the name resolves inside the cage to somewhere the cage can actually reach, while
/// the request that leaves still carries the name, so the egress policy matches on what the author
/// wrote. These are still loopback addresses — nothing here reveals where the destination really is.
pub(crate) fn hosts_contents(
    hostname: &str,
    tcp: &[crate::sandbox::egress::TcpDestination],
) -> String {
    let mut out = format!(
        "127.0.0.1\tlocalhost {hostname}\n\
         ::1\tlocalhost ip6-localhost ip6-loopback {hostname}\n"
    );
    // `map_name` is already false for a destination this file maps itself; the hostname check is the
    // belt to that suspenders, since a second line for a name written above would never be read.
    for dest in tcp
        .iter()
        .filter(|d| d.map_name && d.host != hostname && d.host != "localhost")
    {
        out.push_str(&format!("{}\t{}\n", dest.cage_addr, dest.host));
    }
    out
}

/// A synthetic `/etc/machine-id` (systemd format: 32 lowercase hex digits, newline-terminated),
/// deterministically derived from the cage's own home path so it is **stable across launches of the
/// same app-home and unique per home** — never the host's real machine-id (which the hermetic cage
/// does not carry, and which would leak a host identifier). A hermetic cage otherwise has no
/// `/etc/machine-id`, `/var/lib/dbus/machine-id`, or MAC, so a desktop app that fingerprints the
/// machine (some editors read `cat /var/lib/dbus/machine-id /etc/machine-id || hostname` to build
/// a device id) falls back to hashing an empty string — producing the *same* id in every such cage,
/// which the app's server-side abuse detection then reads as one machine running countless
/// accounts. A per-home synthetic id gives each app a distinct, persistent machine identity
/// instead. The input is domain-separated so the raw home path is not recoverable from the id.
///
/// The path is hashed as sbx holds it and not resolved: the data directory as `$SBX_DATA_DIR` or
/// `$XDG_DATA_HOME` spells it, or the mount point of the storage volume it was moved to. The same
/// directory reached under another spelling (through a link, or with a doubled `/`) gives another
/// id, as a data directory moved elsewhere, onto a volume included, does.
pub(super) fn machine_id_contents(home_src: &Path) -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(b"sbx-cage-machine-id\0");
    h.update(home_src.as_os_str().as_encoded_bytes());
    let digest = h.finalize();
    let mut id = String::with_capacity(33);
    for byte in &digest[..16] {
        id.push_str(&format!("{byte:02x}"));
    }
    id.push('\n');
    id
}

/// The host identity to reflect into the sandbox (same-uid model). Reads ambient
/// process state, so it is kept out of the pure assembly.
pub(super) fn current_identity() -> Identity {
    // SAFETY: `getuid`/`getgid` always succeed and only read the caller's ids.
    let (uid, gid) = unsafe { (libc::getuid(), libc::getgid()) };
    Identity {
        uid,
        gid,
        user: "sandbox".to_string(),
    }
}

/// Make the directory one launch stages its cage's own files in, empty and owner-only, and return
/// its path: `<data>/etc/<pid>.<n>`, for this process and a number no other launch it makes has.
///
/// One directory per launch, because a cage goes on reading it for as long as it runs. The URL
/// router's directory and the desktop entries' are bound as directories, so a file replaced or
/// removed in one is replaced or removed in every cage it is bound in. And bubblewrap finds a
/// bind's source by its path and mounts it a moment later, so a source another launch replaced in
/// between is refused as missing. Launches of one project, or of one app from several projects,
/// differ in what they write there as soon as their configuration does.
///
/// Nothing removes it as the launch ends: `sbx gc` and every later launch read the pid off its name
/// and remove those of processes that are gone ([`crate::sandbox::gc::sweep_runtime_dirs`]). That
/// pid is the cage's own `bwrap` where the launch replaces itself with it, and otherwise a
/// supervisor the cage does not outlive.
pub(super) fn launch_etc(data_dir: &Path) -> io::Result<PathBuf> {
    launch_etc_numbered(data_dir, crate::sandbox::atomicfile::unique())
}

/// [`launch_etc`], for the launch numbered `n`. A directory already at the name was left by a
/// process that had this pid and is gone.
pub(super) fn launch_etc_numbered(data_dir: &Path, n: u64) -> io::Result<PathBuf> {
    let every = data_dir.join("etc");
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&every)?;
    let own = every.join(format!("{}.{n}", std::process::id()));
    crate::sandbox::launchdir::fresh_dir(&own)?;
    Ok(own)
}

/// Write the synthetic `passwd`/`group` in `etc_dir` and return their paths, ready to bind
/// read-only. The shell field matches the in-sandbox `/bin/sh`, and `$HOME` matches the writable
/// home bind.
pub(super) fn materialize_etc(etc_dir: &Path, id: &Identity) -> io::Result<(PathBuf, PathBuf)> {
    let passwd = etc_dir.join("passwd");
    let group = etc_dir.join("group");
    stage(&passwd, passwd_contents(id, SANDBOX_HOME, SANDBOX_SHELL))?;
    stage(&group, group_contents(id))?;
    Ok((passwd, group))
}

/// Write one of the files a launch stages for its cage to bind, in the launch's own directory
/// ([`launch_etc`]).
///
/// In place and unflushed, unlike the files several launches share
/// ([`crate::sandbox::atomicfile`]): the cage that reads it is not started yet and no other one
/// does, so there is no reader to see half of it, and no launch reads it after a power cut. A name
/// already taken in that directory is an error rather than a file to write over.
pub(super) fn stage(path: &Path, contents: impl AsRef<[u8]>) -> io::Result<()> {
    std::fs::File::create_new(path)?.write_all(contents.as_ref())
}

/// [`stage`], for a file the cage runs.
pub(super) fn stage_executable(path: &Path, contents: impl AsRef<[u8]>) -> io::Result<()> {
    let mut file = std::fs::File::create_new(path)?;
    file.set_permissions(std::fs::Permissions::from_mode(0o755))?;
    file.write_all(contents.as_ref())
}

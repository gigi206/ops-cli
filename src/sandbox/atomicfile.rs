//! Installing a file so no reader ever sees half of it.
//!
//! Write a temp sibling, then rename it over the target. The rename is the atomic step: a concurrent
//! cage that binds the file read-only sees either the complete old content or the complete new one,
//! and because the rename installs a fresh inode, a cage already bound to the prior inode keeps its
//! own view rather than observing a later launch's overwrite.
//!
//! A leaf on purpose. Every file sbx stages this way answers the same three questions — where the
//! temp goes, what happens to it on failure, and whether an unchanged file is rewritten — and they
//! are answered once, here. The callers are the per-project pin locks ([`super::flake`],
//! [`super::nixhub`], [`super::prebuilt`]), the staged audio shim ([`super::audio`]), the desktop
//! mark ([`super::notify_sink`]), the record of where a plugin came from
//! ([`crate::plugins::origin`]), the mise config `sbx app prune` rewrites in a cage's home, through
//! the descriptor of its directory ([`super::gc`](mod@super::gc)), the snapshot an overwrite keeps
//! ([`crate::cli::keep_replaced_file`]), the profile an import writes ([`crate::cli::app`]) and the
//! pointer to a storage volume ([`crate::storage::write_pointer`]). The layer fetch of a distro
//! image ([`super::distro`]) takes its temp from here ([`create_temp_sibling`]) and nothing else:
//! it streams the body and checks it as it lands, and the blob does not outlive the provision that
//! fetched it, which removes it once it is applied, so the flush is no use to it. A store's
//! configuration, rewritten when its key is confirmed ([`crate::plugins::stores`]), is written into
//! a directory that must already be there ([`write_atomic_into_existing_dir`]).

use std::io;
use std::path::{Path, PathBuf};

/// Write `bytes` to `path` atomically: a temp sibling written, then renamed over `path`.
///
/// The temp's name carries the target's own name, the pid **and** [`unique()`]. The first two
/// separate stagings of different files and of different processes; the third separates two
/// stagings of the *same* file inside one process, and that is not the cosmetic case. Two writers
/// sharing a temp do not merely lose one update: the second truncates the inode the first is still
/// writing into, so the rename publishes one writer's head followed by the other's tail — a file
/// that is present, is the right name, and is not the TOML it promises to be. With the temps
/// separate, the loser of the race is a whole body that a later rename replaces.
///
/// The temp is a **hidden** sibling, so a glob or a plain `ls` of the directory does not show it as
/// one more file of the kind it replaces for as long as the write lasts.
///
/// The owner-only parent is created if it is missing, and **on either failure — the write (ENOSPC)
/// or the rename — the temp is removed**, so a failed write leaves nothing behind. A name something
/// already sits at is neither opened nor removed: the staging steps over it
/// ([`create_temp_sibling`]).
pub(crate) fn write_atomic(path: &Path, bytes: &[u8]) -> io::Result<()> {
    write_atomic_mode(path, bytes, None)
}

/// [`write_atomic`], with `mode` applied to the temp file **before** the rename.
///
/// The mode belongs on the temp name, not on the published one. A caller that writes atomically and
/// *then* calls `set_permissions` has already put the file at its final path with whatever mode the
/// write gave it, and only afterwards makes it what it has to be — so between the two there is a
/// file that is there and is not right: an engine's binary without its executable bit, which a
/// launch racing that window finds and cannot run. Setting the mode before the rename closes the
/// window by construction, because the rename is the only thing that appears at the final path and
/// it appears finished.
pub(crate) fn write_atomic_mode(path: &Path, bytes: &[u8], mode: Option<u32>) -> io::Result<()> {
    write_atomic_checked(path, bytes, mode, |_| Ok(()))
}

/// [`write_atomic_mode`], with `check` run on the finished temp **before** the rename: an error from
/// it removes the temp and leaves `path` as it was.
///
/// For a file whose fitness the bytes alone do not prove. `sbx upgrade self` installs a binary over
/// the one running, and a binary that does not run on this machine is caught only by running it,
/// which the temp allows and the final path would allow too late.
pub(crate) fn write_atomic_checked(
    path: &Path,
    bytes: &[u8],
    mode: Option<u32>,
    check: impl FnOnce(&Path) -> io::Result<()>,
) -> io::Result<()> {
    use std::fs::DirBuilder;
    use std::os::unix::fs::DirBuilderExt;
    let dir = path.parent().unwrap_or_else(|| Path::new("."));
    DirBuilder::new().recursive(true).mode(0o700).create(dir)?;
    publish(path, bytes, mode, check)
}

/// [`write_atomic_mode`] for a file whose directory must already be there: a missing one fails the
/// write rather than being created. For a file that is one part of a directory another verb may
/// remove whole, a store's configuration among them: a write that raced that removal would bring
/// the directory back holding that one file.
pub(crate) fn write_atomic_into_existing_dir(
    path: &Path,
    bytes: &[u8],
    mode: Option<u32>,
) -> io::Result<()> {
    publish(path, bytes, mode, |_| Ok(()))
}

/// The staging every write here shares once the directory is there: the temp
/// ([`create_temp_sibling`]), the bytes made durable, `check` on the finished temp, the rename,
/// and the directory's entry flushed. Any failure once the temp exists removes it.
fn publish(
    path: &Path,
    bytes: &[u8],
    mode: Option<u32>,
    check: impl FnOnce(&Path) -> io::Result<()>,
) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let dir = path.parent().unwrap_or_else(|| Path::new("."));
    let (tmp, file) = create_temp_sibling(path, mode)?;
    let staged = (|| -> io::Result<()> {
        // Written and flushed to the device before the rename, rather than through `fs::write`.
        // The rename orders itself against the data only if the data is already durable: without
        // this, a machine that loses power just after the rename can come back with the new name
        // pointing at an inode whose blocks were never written — a file that is present, is the
        // right size, and holds zeros. `write_atomic` publishes the pointer to a storage volume and
        // the pin locks a launch resolves against, so an empty-but-present one is the shape that
        // costs most.
        //
        // The `set_permissions` after the open is not redundant with the mode the open carries:
        // `open` masks its mode with the umask, so a `0755` binary under a strict umask still has
        // to be made what it must be, and doing it before the rename keeps the published path
        // finished from its first instant.
        {
            use io::Write as _;
            let mut file = &file;
            file.write_all(bytes)?;
            file.flush()?;
        }
        if let Some(mode) = mode {
            std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(mode))?;
        }
        file.sync_all()
    })();
    // Closed before `check` sees the temp: a file still open for writing cannot be executed
    // (`ETXTBSY`), and `sbx upgrade self` checks a binary by running it.
    drop(file);
    staged.and_then(|()| check(&tmp)).inspect_err(|_| {
        let _ = std::fs::remove_file(&tmp);
    })?;
    std::fs::rename(&tmp, path).inspect_err(|_| {
        let _ = std::fs::remove_file(&tmp);
    })?;
    sync_dir(dir);
    Ok(())
}

/// The temp a staging of `path` writes before renaming it over `path`: a hidden sibling named for
/// the target, this process and this staging ([`unique()`]). [`write_atomic`] says why each part is
/// there. A long target name is cut to [`TARGET_PART`], so the temp's fits where the target's does.
pub(crate) fn temp_sibling(path: &Path) -> PathBuf {
    let dir = path.parent().unwrap_or_else(|| Path::new("."));
    let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("file");
    let name = &name[..name.floor_char_boundary(TARGET_PART)];
    dir.join(format!(".{name}.tmp.{}.{}", std::process::id(), unique()))
}

/// The most of a target's name its temp carries, in bytes. The rest of the temp's name (the dots,
/// `tmp`, a pid and a sequence number) takes at most 37 of the 255 a file name may hold.
const TARGET_PART: usize = 200;

/// Create the temp `tmp` and open it for writing, with `mode` when one is given.
///
/// The mode rides the `open`. Set only after it, the temp would sit at the umask's mode for the
/// whole write, and a caller asking for `0600` is asking that the bytes never exist more readable
/// than that: a profile carrying `[secret]` locators is staged in a directory that is not always
/// owner-only.
///
/// The open is `create_new` and `O_NOFOLLOW`. The temp name is this process's to make, so whatever
/// else may be sitting there is not this write's business to open: a symlink left at the name would
/// otherwise be followed, and the bytes would land wherever it points, with `mode` set on that file
/// instead. Planting one takes a process of the same uid, which is inside sbx's trust domain and
/// outside the callers' assumptions, and the two flags cost nothing to hold, because a temp name is
/// disposable: a staging steps over a name that is taken to the next sequence number
/// ([`create_temp_sibling`]).
pub(crate) fn create_temp(tmp: &Path, mode: Option<u32>) -> io::Result<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true)
        .create_new(true)
        .custom_flags(libc::O_NOFOLLOW);
    match mode {
        Some(mode) => opts.mode(mode).open(tmp),
        None => opts.open(tmp),
    }
}

/// The most names a staging tries for its temp before it reports the collision
/// ([`create_temp_sibling`]).
pub(crate) const TEMP_ATTEMPTS: u64 = 16;

/// Create a temp sibling of `path` ([`temp_sibling`], [`create_temp`]) and return its name with
/// the open file. Only a name returned here is the staging's own, and only that one is a name its
/// failure may remove.
///
/// A name something already sits at is not this staging's to open, nor to remove: it may be a temp
/// another staging is still writing, from a process in another pid namespace with the same pid and
/// the same sequence number, whose rename would then find nothing. So a taken name is stepped over
/// to the next sequence number, and the collision is reported only once [`TEMP_ATTEMPTS`] names in
/// a row are taken. What a killed process left at a name is stepped over the same way, rather than
/// blocking for good a staging that takes that name again, as a container's pid 1 does on every
/// run.
pub(crate) fn create_temp_sibling(
    path: &Path,
    mode: Option<u32>,
) -> io::Result<(PathBuf, std::fs::File)> {
    let mut attempts = 1;
    loop {
        let tmp = temp_sibling(path);
        match create_temp(&tmp, mode) {
            Ok(file) => return Ok((tmp, file)),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists && attempts < TEMP_ATTEMPTS => {
                attempts += 1;
            }
            Err(e) => return Err(e),
        }
    }
}

/// Exchange what `a` and `b` name in one `renameat2(RENAME_EXCHANGE)`: each name holds one of the
/// two at every instant, and neither is ever absent or half-built.
///
/// Issued through the raw syscall rather than a libc wrapper, because the wrapper is not exposed on
/// every target this binary is built for (the syscall number is).
pub(crate) fn exchange(a: &Path, b: &Path) -> io::Result<()> {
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
        Err(io::Error::last_os_error())
    }
}

/// Whether [`exchange`] failed because the filesystem, or the kernel, has no such operation.
pub(crate) fn cannot_exchange(e: &io::Error) -> bool {
    matches!(
        e.raw_os_error(),
        Some(libc::ENOSYS | libc::EINVAL | libc::ENOTSUP)
    )
}

/// Flush a directory's own entries to the device, after a `rename` published one of them.
///
/// The directory entry is a second piece of metadata beside the file's contents: the rename is
/// atomic against a concurrent reader either way, but only this makes it survive a crash.
///
/// Best-effort, and deliberately so at every call site: a filesystem that will not open its own
/// directory has already published the file, and failing the write here would report a failure that
/// did not happen.
///
/// Shared rather than written twice — [`crate::config::manage::write_text`] publishes config the
/// same way, through a temp of its own whose creation it cannot delegate, and the durability half
/// of the two is the same half.
pub(crate) fn sync_dir(dir: &Path) {
    if let Ok(dir) = open_dir(dir) {
        let _ = dir.sync_all();
    }
}

/// Open the directory `dir`, the current one for the empty path: that is what [`Path::parent`]
/// gives for a bare file name, and no directory opens under it.
fn open_dir(dir: &Path) -> io::Result<std::fs::File> {
    let here = dir.as_os_str().is_empty();
    std::fs::File::open(if here { Path::new(".") } else { dir })
}

/// Flush every write pending on the filesystem that holds `path` to its device.
///
/// For a tree about to be renamed into place: the rename is atomic against a concurrent reader, but
/// a filesystem may commit it before the contents of the files under it, and a power cut then
/// leaves a tree that is there with files that are empty. One `syncfs` covers them all, where a
/// walk would `fsync` each file.
pub(crate) fn sync_filesystem_of(path: &Path) -> io::Result<()> {
    use std::os::fd::AsRawFd as _;
    let dir = std::fs::File::open(path)?;
    // SAFETY: `syncfs` takes a descriptor this function holds open for the length of the call.
    if unsafe { libc::syncfs(dir.as_raw_fd()) } == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// A number no other staging in this process will use, for the temp name a content-keyed
/// materialization renames from.
///
/// The pid alone is not enough: one launch stages several trees (an inline flake, the mise plugin),
/// and two of them entering their staging at once would otherwise pick the
/// same temp path and have one `rename` pull the ground from under the other. Across processes the
/// pid separates them; within one, this does.
///
/// One definition rather than byte-identical copies, which is what
/// [`super::flake_inline`] and [`super::miseplugin`] each carried.
pub(crate) fn unique() -> u64 {
    use std::sync::atomic::{AtomicU64, Ordering};
    static SEQ: AtomicU64 = AtomicU64::new(0);
    SEQ.fetch_add(1, Ordering::Relaxed)
}

/// A name for a temp this process stages: `<prefix>-<pid>-<n>`, with [`unique`]'s `n`. What a
/// process that dies leaves under it is told from a live one's by the pid ([`temp_pid`]).
pub(crate) fn temp_name(prefix: &str) -> String {
    format!("{prefix}-{}-{}", std::process::id(), unique())
}

/// The pid in the name [`temp_name`] gives under `prefix`, and `None` for any other name, one that
/// merely begins the same way included: what this names is what [`sweep_dead_temps`] removes.
pub(crate) fn temp_pid(name: &str, prefix: &str) -> Option<u32> {
    let (pid, n) = name
        .strip_prefix(prefix)?
        .strip_prefix('-')?
        .split_once('-')?;
    decimal::<u64>(n)?;
    decimal(pid)
}

/// `digits` read as a number written in digits alone, where a parse would take a sign too.
pub(crate) fn decimal<N: std::str::FromStr>(digits: &str) -> Option<N> {
    let alone = digits.bytes().all(|b| b.is_ascii_digit());
    alone.then(|| digits.parse().ok()).flatten()
}

/// Remove, through `remove`, each entry of `dir` that `pid_of` reads as a temp of a process that is
/// gone. A live pid's temp is left alone, as this process's own are: it may be another's, mid-rename.
/// A pid reused since the crash keeps its orphan until that process exits too, which costs one stray
/// entry, never a live one. Pids are read in this process's namespace, so the temp of a process
/// alive in another one reads as an orphan: `remove` is called on what a caller can lose.
pub(crate) fn sweep_dead_temps(
    dir: &Path,
    pid_of: impl Fn(&str) -> Option<u32>,
    mut remove: impl FnMut(&std::ffi::OsStr),
) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        if let Some(pid) = name.to_str().and_then(&pid_of)
            && pid != std::process::id()
            && !crate::session::pid_is_live(pid)
        {
            remove(&name);
        }
    }
}

/// [`write_atomic`], skipped when the file already holds exactly `bytes`: the ordinary case for
/// content that changes only across sbx releases (the staged audio shim, the desktop mark).
pub(crate) fn write_atomic_if_changed(path: &Path, bytes: &[u8]) -> io::Result<()> {
    if std::fs::read(path).is_ok_and(|on_disk| on_disk == bytes) {
        return Ok(());
    }
    write_atomic(path, bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::TmpDir;
    use std::os::unix::fs::PermissionsExt;

    /// The directory of a file named alone is the current one, so its entry is flushed as that of a
    /// file in any other directory is.
    #[test]
    fn the_directory_of_a_bare_name_opens() {
        let dir = Path::new("sbx.toml").parent().expect("the empty path");
        assert!(dir.as_os_str().is_empty() && std::fs::File::open(dir).is_err());
        assert!(open_dir(dir).is_ok());
    }

    /// A symlink sitting at the temp's name is not followed, and the write says so instead.
    ///
    /// A temp opened with `create` would follow the link and truncate whatever is on the other end
    /// — so a file outside the directory would be written with the bytes, and given `mode` on top.
    /// Planting the link takes a process of the same uid, which sbx already treats as inside its
    /// trust domain; the point is that this function does not *assume* it, at the cost of two open
    /// flags.
    ///
    /// The names are planted over a span ([`crate::testutil::next_temp_names`]) longer than a
    /// staging tries ([`TEMP_ATTEMPTS`]). The refusal has to be the collision itself, which is
    /// what says a planted name was reached rather than one nobody tried, and every planted name
    /// is still there after it: a name this write did not create is not one it removes.
    #[test]
    fn a_symlink_left_at_the_temps_name_is_refused_rather_than_written_through() {
        let dir = TmpDir::new();
        let target = dir.join("elsewhere");
        std::fs::write(&target, b"untouched").unwrap();

        let staged = dir.join("pointer.toml");
        let planted: Vec<std::path::PathBuf> =
            crate::testutil::next_temp_names(&staged, TEMP_ATTEMPTS + 64).collect();
        for tmp in &planted {
            std::os::unix::fs::symlink(&target, tmp).unwrap();
        }

        let e = write_atomic_mode(&staged, b"volume = \"/dev/sdb1\"\n", Some(0o600))
            .expect_err("a name this write did not create is not a name it may open");
        assert_eq!(
            e.kind(),
            io::ErrorKind::AlreadyExists,
            "the refusal must be the collision itself: {e}"
        );
        assert_eq!(
            std::fs::read(&target).unwrap(),
            b"untouched",
            "the link's target must not have been written through"
        );
        assert!(
            !staged.exists(),
            "and nothing was published at the destination either"
        );
        assert!(
            planted.iter().all(|p| p
                .symlink_metadata()
                .is_ok_and(|m| m.file_type().is_symlink())),
            "a planted name was removed by a write that did not create it"
        );
    }

    /// A name another staging holds is stepped over rather than refused, and is still there, as it
    /// was, after the write: it may be a temp another process is still writing, under the same pid
    /// and sequence number in another pid namespace, or what a killed one left, and neither is this
    /// write's to remove. Fewer names are planted than a staging tries ([`TEMP_ATTEMPTS`]), so the
    /// write lands on the first one free.
    #[test]
    fn a_name_another_staging_holds_is_stepped_over_and_left_as_it_was() {
        let dir = TmpDir::new();
        let staged = dir.join("pointer.toml");
        let planted: Vec<std::path::PathBuf> =
            crate::testutil::next_temp_names(&staged, TEMP_ATTEMPTS - 1).collect();
        for tmp in &planted {
            std::fs::write(tmp, b"another's").unwrap();
        }

        write_atomic(&staged, b"mine").expect("a taken name is stepped over");
        assert_eq!(std::fs::read(&staged).unwrap(), b"mine");
        for tmp in &planted {
            assert_eq!(
                std::fs::read(tmp).ok().as_deref(),
                Some(&b"another's"[..]),
                "{} was not this write's to touch",
                tmp.display()
            );
        }
    }

    /// A staging that fails once its temp exists removes that temp and leaves the target as it
    /// was: a check that refuses the finished temp is the last failure before the rename, and the
    /// temp it refused is this staging's own.
    #[test]
    fn a_temp_a_failed_check_refused_is_removed_and_the_target_kept() {
        let dir = TmpDir::new();
        let staged = dir.join("pointer.toml");
        std::fs::write(&staged, b"old").unwrap();

        let e = write_atomic_checked(&staged, b"new", None, |_| Err(io::Error::other("refused")))
            .expect_err("the check refuses the temp");
        assert_eq!(e.to_string(), "refused");
        assert_eq!(std::fs::read(&staged).unwrap(), b"old");
        let left: Vec<String> = std::fs::read_dir(dir.path())
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .filter(|n| n.contains(".tmp."))
            .collect();
        assert!(
            left.is_empty(),
            "the refused temp was left behind: {left:?}"
        );
    }

    /// The check sees a temp that nothing here holds open for writing, so it can run it: `sbx
    /// upgrade self` proves a binary by running it, and a file still open for writing cannot be
    /// executed (`ETXTBSY`). A child another test forks may hold it for the moment before its own
    /// `exec`, which the run waits out as `sbx upgrade self` does.
    #[test]
    fn a_check_can_run_the_finished_temp() {
        let dir = TmpDir::new();
        let staged = dir.join("tool");
        write_atomic_checked(&staged, b"#!/bin/sh\nexit 0\n", Some(0o755), |tmp| {
            let mut tries = 0;
            loop {
                match std::process::Command::new(tmp).status() {
                    Err(e) if e.raw_os_error() == Some(libc::ETXTBSY) && tries < 100 => {
                        tries += 1;
                        std::thread::sleep(std::time::Duration::from_millis(20));
                    }
                    Err(e) => return Err(e),
                    Ok(status) if status.success() => return Ok(()),
                    Ok(status) => return Err(io::Error::other(format!("the temp ran: {status}"))),
                }
            }
        })
        .expect("the check runs the finished temp");
        assert_eq!(std::fs::read(&staged).unwrap(), b"#!/bin/sh\nexit 0\n");
    }

    /// A target whose name is as long as a name may be is staged all the same. The name is cut
    /// inside a character of two bytes, which the temp leaves out whole.
    #[test]
    fn a_target_with_the_longest_name_there_is_is_written() {
        let dir = TmpDir::new();
        let name = format!("a{}", "é".repeat(127));
        assert_eq!(
            (name.len(), name.is_char_boundary(TARGET_PART)),
            (255, false)
        );
        let target = dir.join(&name);
        std::fs::write(&target, b"old").expect("a file system that holds a name of 255 bytes");
        write_atomic(&target, b"new").unwrap();
        assert_eq!(std::fs::read(&target).unwrap(), b"new");
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
    }

    /// The published file carries its mode, so a caller that needs one does not have to set it
    /// after the rename.
    #[test]
    fn write_atomic_mode_publishes_the_file_with_the_mode_it_was_given() {
        let dir = TmpDir::new();
        let exe = dir.join("router");
        write_atomic_mode(&exe, b"#!/bin/sh\n", Some(0o755)).unwrap();
        assert_eq!(
            std::fs::metadata(&exe).unwrap().permissions().mode() & 0o777,
            0o755
        );

        // And the plain form still writes without opinion about the mode.
        let plain = dir.join("plain");
        write_atomic(&plain, b"x").unwrap();
        assert_eq!(std::fs::read(&plain).unwrap(), b"x");
    }

    /// The temp is never, at any instant, more readable than the mode the caller asked for.
    ///
    /// A mode applied after the `open` leaves the bytes at the umask's mode for the whole write and
    /// flush. The window is not theoretical for what goes through here: an app profile carries
    /// `[secret]` locators, and it is staged beside its destination, which is not always an
    /// owner-only directory. So the mode rides the `open`, and this watches the directory while a
    /// write fills the temp.
    ///
    /// The write is repeated until a look has fallen on a temp still short of its bytes. On a busy
    /// host the watcher may get no turn at all during one write, and a look at a temp that is whole
    /// proves nothing: a mode applied after the bytes is in place by then.
    #[test]
    fn a_staged_file_is_never_readable_beyond_the_mode_it_was_asked_for() {
        use std::os::unix::fs::PermissionsExt as _;
        let base = crate::testutil::TmpDir::new();
        let dir = base.path().join("stage");
        std::fs::create_dir_all(&dir).unwrap();
        // A permissive umask, so a temp created without a mode of its own is visibly wider than
        // what was asked for rather than accidentally equal to it.
        let previous = unsafe { libc::umask(0o022) };

        let target = dir.join("profile.toml");
        let body = vec![b'x'; 8 * 1024 * 1024];
        let size = body.len() as u64;
        // The mode and the length each look found.
        let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::<(u32, u64)>::new()));
        let watching = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true));
        let (w, d, s) = (watching.clone(), dir.clone(), seen.clone());
        let watcher = std::thread::spawn(move || {
            while w.load(std::sync::atomic::Ordering::Relaxed) {
                if let Ok(entries) = std::fs::read_dir(&d) {
                    for e in entries.flatten() {
                        if e.file_name().to_string_lossy().contains(".tmp.")
                            && let Ok(m) = e.metadata()
                        {
                            s.lock()
                                .unwrap()
                                .push((m.permissions().mode() & 0o777, m.len()));
                        }
                    }
                }
            }
        });
        let filling = || seen.lock().unwrap().iter().any(|(_, len)| *len < size);
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
        while !filling() && std::time::Instant::now() < deadline {
            write_atomic_mode(&target, &body, Some(0o600)).unwrap();
        }
        watching.store(false, std::sync::atomic::Ordering::Relaxed);
        watcher.join().unwrap();
        unsafe { libc::umask(previous) };

        assert!(
            filling(),
            "the watcher never saw the temp being filled, so it asserts nothing about it"
        );
        let mut modes: Vec<u32> = seen.lock().unwrap().iter().map(|(mode, _)| *mode).collect();
        modes.sort_unstable();
        modes.dedup();
        assert!(
            modes.iter().all(|m| *m & 0o077 == 0),
            "the temp existed readable beyond its owner: {:?}",
            modes.iter().map(|m| format!("{m:o}")).collect::<Vec<_>>()
        );
        assert_eq!(
            std::fs::metadata(&target).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }

    /// Two stagings running at once publish two whole files, never one file made of both.
    ///
    /// The failure this holds off is not the lost update — one of two writers to the same name
    /// always loses — but the torn publish: with a shared temp, the second writer truncates the
    /// inode the first is still filling, and the rename installs a head from one body and a tail
    /// from the other. So the assertion is on the *content*: whichever body wins, the file holds
    /// that one entire and nothing of the other. Bodies large enough that a write is not one
    /// syscall, because a torn file needs the two writes to interleave.
    #[test]
    fn two_concurrent_stagings_publish_a_whole_body_and_never_a_mixture() {
        let base = crate::testutil::TmpDir::new();
        let dir = base.path().join("stage");
        std::fs::create_dir_all(&dir).unwrap();
        let target = dir.join("contended");
        let a = vec![b'a'; 512 * 1024];
        let b = vec![b'b'; 512 * 1024];

        for round in 0..16 {
            std::thread::scope(|s| {
                let one = s.spawn(|| write_atomic(&target, &a));
                let two = s.spawn(|| write_atomic(&target, &b));
                // Both report success: a writer whose temp another one renamed away fails its own
                // rename with ENOENT, which is the same defect seen from the other end.
                for (which, r) in [("a", one.join()), ("b", two.join())] {
                    let r = r.expect("staging thread");
                    assert!(r.is_ok(), "round {round}, writer {which}: {r:?}");
                }
            });
            let published = std::fs::read(&target).unwrap();
            assert!(
                published == a || published == b,
                "the published file is neither whole body: {} bytes, {} of them 'a'",
                published.len(),
                published.iter().filter(|&&c| c == b'a').count()
            );
            // And the staging leaves nothing behind under either name.
            let leftovers: Vec<_> = std::fs::read_dir(&dir)
                .unwrap()
                .filter_map(|e| e.ok())
                .map(|e| e.file_name().to_string_lossy().into_owned())
                .filter(|n| n.contains(".tmp."))
                .collect();
            assert!(leftovers.is_empty(), "temps left behind: {leftovers:?}");
        }
    }

    /// Nothing in `binds` publishes a file and *then* makes it what it has to be.
    ///
    /// The cage's `xdg-open` router leads the cage's `PATH`, and without its executable bit it is a
    /// name that resolves and does not run. The one function that stages it gives it its mode
    /// through the file it holds, and this counts a mode set on a path.
    #[test]
    fn binds_publishes_no_file_it_has_to_chmod_afterwards() {
        let binds = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/sandbox/binds");
        let mut read = 0;
        for path in crate::testutil::crate_sources() {
            let tests = path.ends_with("tests.rs") || path.ends_with("smoke_tests.rs");
            if tests || !(path.starts_with(&binds) || path == binds.with_extension("rs")) {
                continue;
            }
            read += 1;
            let source = std::fs::read_to_string(&path).expect("a source file");
            let shipped = crate::testutil::production_half(&source);
            assert_eq!(
                shipped.matches("fs::set_permissions").count(),
                0,
                "{}: a file's mode is given by what stages it, not set on its path afterwards",
                path.display()
            );
        }
        assert!(read > 3, "{read} file(s) read");
    }
}

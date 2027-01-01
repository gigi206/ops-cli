//! A launch's own directory on the host, bound into its cage.
//!
//! The port forwarder ([`super::forward`]) and the in-cage portal ([`super::portal`]) each give
//! their launch a host directory under the data directory, keyed by the launcher pid, and bind it
//! into the cage read-write so that sockets made on one side are reached from the other. The
//! synthetic `/etc` of a launch takes its directory from here as well, for files the cage only
//! reads.
//!
//! A directory is one launch's alone in one of two ways. A name that carries the pid alone would be
//! shared by two launches of one process, so [`LiveDir`] refuses the second while the first holds
//! it. The `/etc` directory adds a number unique in the process to its name, and takes no such
//! hold.
//!
//! Either way, the directory a launch is handed may be a dead predecessor's, left by a process
//! whose pid this one has been given and, where it is bound read-write, whose cage could write
//! anything into it: [`fresh_dir`] hands it back empty and `0700`.

use std::io;
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};

use super::locks::locked;

/// The launch directories a launch of this process holds, so a second launch running at the same
/// time is refused its directory rather than emptying it under the first.
///
/// Taken through [`locked`], which recovers from a panic that poisoned it, though what it guards
/// decides a refusal rather than being kept for a reader: each mutation is one call, an insert or
/// a remove, so a panic leaves the set valid. At worst an entry outlives its launch, and that
/// directory is refused, the safe side; a set that refused itself would panic every later launch
/// of this process.
static LIVE_DIRS: std::sync::Mutex<std::collections::BTreeSet<PathBuf>> =
    std::sync::Mutex::new(std::collections::BTreeSet::new());

/// One launch's hold on its directory in [`LIVE_DIRS`], released on drop.
pub(crate) struct LiveDir(PathBuf);

impl LiveDir {
    /// Hold `dir`, or refuse when a launch of this process already does.
    ///
    /// The name carries the pid alone, so two launches of one process name one directory, and the
    /// second's [`fresh_dir`] would empty the first's sockets. sbx launches one cage at a time per
    /// process — `sbx upgrade` drops each launch's guard before the next — so this is the shape a
    /// future caller could reach rather than one that runs today.
    pub(crate) fn take(dir: &Path) -> io::Result<Self> {
        let mut live = locked(&LIVE_DIRS);
        if !live.insert(dir.to_path_buf()) {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                // Under the data directory the environment places, so its name is written out.
                format!(
                    "another launch of this process holds {}; one launch at a time per process \
                     uses it",
                    crate::diag::visible_path(dir)
                ),
            ));
        }
        Ok(LiveDir(dir.to_path_buf()))
    }
}

impl Drop for LiveDir {
    fn drop(&mut self) {
        locked(&LIVE_DIRS).remove(&self.0);
    }
}

/// Make `dir`, one launch's directory, empty and `0700`, whatever was at that name.
///
/// A directory bound into the cage read-write is one whose mode the cage can widen, and where it
/// can leave a socket, a fifo or a directory at any name. Keyed by pid, it is the directory a later
/// process inherits when its pid is that of a `SIGKILL`ed predecessor whose teardown never
/// ran. Reused as found, it would keep the mode that cage left (`DirBuilder::mode` applies only to
/// a directory it creates), and a leftover at a socket's name would make the in-cage listener that
/// binds it fail.
///
/// A directory already at the name is a dead predecessor's — a live launch of this process holds it
/// in [`LIVE_DIRS`] first, or has a number of its own in the name — so it is removed, without
/// following any link inside it, and made again. The removal is
/// [`super::gc::force_remove_dir_all`], which widens each directory before emptying it: the cage
/// can leave one read-only with entries inside, which a plain `remove_dir_all` cannot empty, and
/// the launch would then fail on its own directory. One a killed process left behind is also reaped
/// by `sbx gc`, which reads the pid off its name and removes the entries of launches no longer
/// running.
pub(crate) fn fresh_dir(dir: &Path) -> io::Result<()> {
    let make = || std::fs::DirBuilder::new().mode(0o700).create(dir);
    match make() {
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
            super::gc::force_remove_dir_all(dir)?;
            make()
        }
        made => made,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::TmpDir;

    /// A predecessor's cage can leave a directory it made read-only, holding an entry, which no
    /// `unlink` reaches until its mode is widened again. The launch still gets its directory back
    /// empty, rather than failing on what that cage left.
    #[test]
    fn a_directory_the_cage_made_read_only_inside_it_is_emptied_too() {
        // SAFETY: `geteuid` reads this process's credentials and cannot fail.
        if unsafe { libc::geteuid() } == 0 {
            skip_incapable!("running as root, which empties a directory whatever its mode");
            return;
        }
        use std::os::unix::fs::PermissionsExt as _;

        let tmp = TmpDir::new();
        let dir = tmp.path().join("fwd-1");
        let locked = dir.join("p-9119.sock");
        std::fs::create_dir_all(&locked).unwrap();
        std::fs::write(locked.join("held"), b"").unwrap();
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o555)).unwrap();

        let made = fresh_dir(&dir);
        // Widened again whatever happened, so the fixture can be removed after a red run.
        let _ = std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o700));
        made.expect("make the directory again");
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 0);
    }

    /// A launch directory already at its name is a dead predecessor's, and the launch gets it back
    /// empty and `0700` whatever the predecessor's cage left: a widened mode, a stale socket, a
    /// directory at a socket's name, a link out of it. The link's target is left alone.
    #[test]
    fn a_directory_left_by_a_dead_predecessor_is_made_again_empty_and_private() {
        use std::os::unix::fs::PermissionsExt as _;

        let tmp = TmpDir::new();
        let outside = tmp.path().join("outside");
        std::fs::create_dir(&outside).unwrap();
        std::fs::write(outside.join("kept"), b"").unwrap();
        let dir = tmp.path().join("fwd-1");
        std::fs::create_dir(&dir).unwrap();
        std::fs::write(dir.join("p-9119.sock"), b"").unwrap();
        std::fs::create_dir(dir.join("p-9120.sock")).unwrap();
        std::os::unix::fs::symlink(&outside, dir.join("p-9121.sock")).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o777)).unwrap();

        fresh_dir(&dir).expect("make the directory again");
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 0);
        assert_eq!(
            std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777,
            0o700
        );
        assert!(
            outside.join("kept").exists(),
            "a link inside is not followed"
        );
    }

    /// The directory a second launch of this process is refused sits under the data directory,
    /// which the environment places, so its name is written out: a line break in it would start a
    /// line that reads as sbx's own.
    #[test]
    fn the_directory_a_second_launch_is_refused_is_written_out() {
        let forged = "sbx: note: forged";
        let tmp = TmpDir::new();
        let dir = tmp.path().join(format!("o\n{forged}")).join("fwd-1");
        let first = LiveDir::take(&dir).expect("the first launch holds the directory");
        let shown = LiveDir::take(&dir)
            .err()
            .expect("a second launch is refused")
            .to_string();
        drop(first);
        assert!(
            shown.contains("another launch of this process holds")
                && !shown.lines().any(|line| line.starts_with(forged)),
            "{shown}"
        );
    }
}

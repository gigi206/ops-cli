//! Whether a mount placed on a path is gone round by writing the path another way.
//!
//! A mount covers one directory entry, as the kernel holds it. A file system that folds letter case
//! itself (a `casefold` directory, vfat) has one entry whatever the spelling asked for, and a mount
//! on it is met under all of them. On a disk whose server folds case without this kernel knowing it
//! (a folder a Mac or Windows shares, through virtiofs, 9p, SMB, NFS or FUSE), the kernel asks the
//! server for each spelling and may keep an entry for each: the file a mount covers as `config` is
//! opened, with nothing on it, as `CONFIG`.
//!
//! Which of the two a disk does is asked of the kernel, and never told from the type of the file
//! system. The name and the same name in the other case are opened and held together, and
//! `/proc/self/fd` names the entry behind each: the same for both where there is one, each its own
//! where there are two. Inode numbers do not tell, since a server may number a file once per
//! spelling. Neither does the kind of the path: the kernel keeps one entry per directory while the
//! server gives both spellings the same identity, and one per spelling when it does not.
//!
//! What this does not find is a disk that respects case and has other names for a file all the
//! same, such as two Unicode spellings of an accented letter, or the short name Windows gives a
//! long one.

use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::ffi::{OsStr, OsString};
use std::io;
use std::os::fd::{AsRawFd as _, OwnedFd};
use std::os::unix::ffi::{OsStrExt as _, OsStringExt as _};
use std::path::{Path, PathBuf};

/// The disks this is about, as a message describes one after saying that it finds a file under its
/// name in another case.
pub(crate) const RESPELLED_DISK: &str = "as a folder shared by a Mac or Windows does";

/// What a mount on a path covers of what the path names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Spelled {
    /// All of it: no other case of the name leads there, or each leads to the entry the mount is on.
    Once,
    /// The path is also reached as this one, by an entry a mount on the first does not cover.
    Also(PathBuf),
    /// It could not be told.
    Unsure,
}

/// What a mount on each of a set of paths covers, each asked once.
pub(crate) struct Spellings(HashMap<PathBuf, Spelled>);

impl Spellings {
    /// Ask this kernel about each of `paths`.
    pub(crate) fn of(paths: Vec<PathBuf>) -> Self {
        Self::asked_of(&Kernel::default(), paths)
    }

    /// Paths of one directory are asked together, so that a disk that keeps the last listing it read
    /// reads each directory once: the cage fills them, and can put a file of the other case beside
    /// each of many masks.
    fn asked_of(disk: &impl Disk, mut paths: Vec<PathBuf>) -> Self {
        paths.sort_by(|a, b| (a.parent(), a.file_name()).cmp(&(b.parent(), b.file_name())));
        paths.dedup();
        let mut compared = HashMap::new();
        Spellings(
            paths
                .into_iter()
                .map(|path| {
                    let told = ask(disk, &path, &mut compared);
                    (path, told)
                })
                .collect(),
        )
    }

    /// Answers given rather than asked for.
    #[cfg(test)]
    pub(crate) fn told(answers: impl IntoIterator<Item = (PathBuf, Spelled)>) -> Self {
        Spellings(answers.into_iter().collect())
    }

    /// What a mount on `path` covers, given the directories that are `held` in place by a mount of
    /// their own: one of those above `path` that is reached under another spelling leads to it
    /// around both. A path that was not asked about is one it cannot tell of.
    pub(crate) fn around<'a>(
        &self,
        path: &Path,
        held: impl IntoIterator<Item = &'a Path>,
    ) -> Spelled {
        let of = |path: &Path| self.0.get(path).cloned().unwrap_or(Spelled::Unsure);
        let mut told = of(path);
        for dir in held {
            let Ok(below) = path.strip_prefix(dir) else {
                continue;
            };
            if matches!(told, Spelled::Also(_)) || below.as_os_str().is_empty() {
                continue;
            }
            match of(dir) {
                Spelled::Once => {}
                Spelled::Also(other) => told = Spelled::Also(other.join(below)),
                Spelled::Unsure => told = Spelled::Unsure,
            }
        }
        told
    }
}

/// Have the disk `path` is on say again what stands there, a link at its end not followed.
///
/// The kernel keeps what a server said of a file for a time, a second as a rule, and apart for each
/// name it has an entry for: a file written under one is still read as it was under the other. So
/// a file compared with what it was is asked about anew first. A disk of this host's answers as it
/// does to any other question, and one that does not answer leaves what is known of the file.
pub(crate) fn asked_again(path: &Path) {
    let Ok(path) = std::ffi::CString::new(path.as_os_str().as_bytes()) else {
        return;
    };
    let mut stat = std::mem::MaybeUninit::<libc::statx>::uninit();
    // SAFETY: the path is NUL-terminated and `stat` a buffer of the structure's size, which nothing
    // reads.
    let _ = unsafe {
        libc::statx(
            libc::AT_FDCWD,
            path.as_ptr(),
            libc::AT_SYMLINK_NOFOLLOW | libc::AT_STATX_FORCE_SYNC,
            libc::STATX_BASIC_STATS,
            stat.as_mut_ptr(),
        )
    };
}

/// The questions [`ask`] puts to a disk.
trait Disk {
    /// An entry, kept for as long as this is held.
    type Held;
    /// Hold the entry `path` names, a symbolic link at its end being the entry.
    fn hold(&self, path: &Path) -> io::Result<Self::Held>;
    /// Where the entry is, as the kernel names it now.
    fn named(&self, held: &Self::Held) -> io::Result<PathBuf>;
    /// Whether the directory `path` is in lists the name of `path`.
    fn lists(&self, path: &Path) -> io::Result<bool>;
}

/// What one path and the same path in the other case turned out to be.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Pair {
    /// Two names of the directory, or one and nothing under the other.
    Apart,
    /// One entry.
    Same,
    /// Two entries, of which the directory lists one name at most: the other is a second way in.
    Alias,
    /// Nothing under the first.
    Absent,
    /// The disk did not answer.
    Unsure,
}

/// What a mount on `path` covers, asked of `disk`. `compared` holds what was found of each path
/// compared before.
///
/// A name without a letter has no other case, and a path that is not there yet cannot be opened:
/// both are answered from the nearest path above that can be asked. What it says of the disk settles
/// the first only when the disk tells the two cases apart, and the second whenever a mount above it
/// is not gone round, since what is made there later is a directory too. A path with no letter in
/// any of its names comes down to the root of this host, whose disk tells them apart.
fn ask(disk: &impl Disk, path: &Path, compared: &mut HashMap<PathBuf, Pair>) -> Spelled {
    let mut absent = false;
    for at in path.ancestors() {
        let Some(other) = other_case(at) else {
            continue;
        };
        let pair = match compared.get(at) {
            Some(pair) => *pair,
            None => {
                let pair = compare(disk, at, &other);
                compared.insert(at.to_path_buf(), pair);
                pair
            }
        };
        return match pair {
            Pair::Absent => {
                absent = true;
                continue;
            }
            Pair::Apart => Spelled::Once,
            Pair::Same if at == path || absent => Spelled::Once,
            Pair::Alias if at == path => Spelled::Also(other),
            Pair::Same | Pair::Alias | Pair::Unsure => Spelled::Unsure,
        };
    }
    if absent {
        Spelled::Unsure
    } else {
        Spelled::Once
    }
}

/// Compare what `at` names with what `other` does.
fn compare(disk: &impl Disk, at: &Path, other: &Path) -> Pair {
    let absent = |e: &io::Error| e.kind() == io::ErrorKind::NotFound;
    let first = match disk.hold(at) {
        Ok(held) => held,
        Err(e) if absent(&e) => return Pair::Absent,
        Err(_) => return Pair::Unsure,
    };
    let second = match disk.hold(other) {
        Ok(held) => held,
        Err(e) if absent(&e) => return Pair::Apart,
        Err(_) => return Pair::Unsure,
    };
    let (Ok(first), Ok(second)) = (disk.named(&first), disk.named(&second)) else {
        return Pair::Unsure;
    };
    // An entry both spellings share takes the name it was last asked by, which is what a shell
    // standing in that directory shows for it.
    let _ = disk.hold(at);
    if first == second {
        return Pair::Same;
    }
    // Two files whose names differ by their case alone, or one file with a name of each: the
    // directory lists both. A name that opens and is not listed is an answer of the server's. It is
    // the one the path was written with as often as the other, since a configuration may spell it
    // in a case of its own.
    match (disk.lists(at), disk.lists(other)) {
        (Ok(true), Ok(true)) => Pair::Apart,
        (Ok(_), Ok(_)) => Pair::Alias,
        _ => Pair::Unsure,
    }
}

/// `path` with the case of its last component's letters turned over, or `None` when it has none.
///
/// The ASCII letters alone where there are some: every disk that folds case folds those, and one
/// that folds no others would not know a name whose accented letters were turned over with them.
fn other_case(path: &Path) -> Option<PathBuf> {
    let name = path.file_name()?;
    let turned = turned_ascii(name).or_else(|| turned_letters(name))?;
    Some(path.with_file_name(turned))
}

/// `name` with the case of each of its ASCII letters turned over, or `None` when it has none.
fn turned_ascii(name: &OsStr) -> Option<OsString> {
    let turn = |b: &u8| match b {
        b'a'..=b'z' => b.to_ascii_uppercase(),
        _ => b.to_ascii_lowercase(),
    };
    let turned: Vec<u8> = name.as_bytes().iter().map(turn).collect();
    (turned != name.as_bytes()).then(|| OsString::from_vec(turned))
}

/// `name` with the case of each of its letters turned over, or `None` when none has another case or
/// the name is no text.
fn turned_letters(name: &OsStr) -> Option<OsString> {
    let name = name.to_str()?;
    let turned: String = name
        .chars()
        .flat_map(|c| {
            let (upper, lower): (Vec<char>, Vec<char>) =
                (c.to_uppercase().collect(), c.to_lowercase().collect());
            if lower == [c] { upper } else { lower }
        })
        .collect();
    (turned != name).then(|| OsString::from(turned))
}

/// The disks of this host, as the running kernel answers for them.
#[derive(Default)]
struct Kernel {
    /// The names of the directory last read.
    listed: RefCell<Option<(PathBuf, HashSet<OsString>)>>,
}

impl Disk for Kernel {
    type Held = OwnedFd;

    fn hold(&self, path: &Path) -> io::Result<OwnedFd> {
        super::attach::hold_entry(path)
    }

    fn named(&self, held: &OwnedFd) -> io::Result<PathBuf> {
        std::fs::read_link(format!("/proc/self/fd/{}", held.as_raw_fd()))
    }

    fn lists(&self, path: &Path) -> io::Result<bool> {
        let (Some(dir), Some(name)) = (path.parent(), path.file_name()) else {
            return Ok(false);
        };
        let mut listed = self.listed.borrow_mut();
        let names = match listed.take() {
            Some((read, names)) if read == dir => names,
            _ => std::fs::read_dir(dir)?
                .map(|entry| entry.map(|entry| entry.file_name()))
                .collect::<io::Result<_>>()?,
        };
        let there = names.contains(name);
        *listed = Some((dir.to_path_buf(), names));
        Ok(there)
    }
}

#[cfg(test)]
mod tests;

//! Where a path a cage's syscall carries leads, walked for the caller from outside its cage.
//!
//! The kernel gives an outsider no way to ask it. `/proc/<pid>/root` puts a walk on the cage's
//! mounts, until a link whose target begins with `/` restarts it at the root of whoever is walking.
//! `RESOLVE_IN_ROOT` confines such a link, and refuses the kernel's own (`/proc/self/fd/0`). And
//! `self` names whoever looks it up. So the path is walked here one component at a time, from
//! descriptors on the caller's own root and directory: the kernel answers what each name is in the
//! directory held, and what a link means to the caller is decided here.
//!
//! What a walk ends on is therefore what the caller's kernel finds, and the errno it fails with the
//! one that kernel gives, never one that describes this host.

use std::collections::BTreeSet;
use std::ffi::{CStr, CString};
use std::fs::File;
use std::os::fd::{AsFd as _, AsRawFd as _, FromRawFd as _};
use std::os::unix::fs::MetadataExt as _;
use std::path::Path;
use std::sync::OnceLock;

use super::cagepath::{PROC_SUPER_MAGIC, Shown, caller_ids_in_cage, link_text, on_this_mount};
use super::open_lens::{mount_id, open_probe, openat2};
use super::target::ask_of_held;

/// How many links one walk follows, the kernel's own count (`MAXSYMLINKS`).
const LINKS_MAX: usize = 40;

/// The mount flag that refuses to follow the links of a filesystem, as `statvfs` reports it.
const ST_NOSYMFOLLOW: libc::c_ulong = 0x2000;

/// What a walk makes of a link its path ends on.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Last {
    /// Followed, as an open follows it.
    Followed,
    /// Reached itself, which is what `O_NOFOLLOW` asks about. A path that goes on past the name,
    /// if only with a `/`, follows it all the same.
    AsIs,
}

/// Walk `path` against `dirfd` for the parked caller `pid`, to an `O_PATH` descriptor of what it
/// leads to, or the errno the caller's own walk ends with.
///
/// `EACCES`, whatever is there, where what the path means to the caller cannot be told from here:
/// one of the kernel's links the cage mounted over another name of its `/proc`, a caller whose
/// number in that `/proc` cannot be established, an object another process holds on no mount of the
/// cage.
pub(super) fn walk(
    pid: u32,
    dirfd: libc::c_int,
    path: &[u8],
    last: Last,
) -> Result<File, libc::c_int> {
    let root = open_probe(Path::new(&format!("/proc/{pid}/root")))?;
    let start = if path.starts_with(b"/") {
        None
    } else if dirfd == libc::AT_FDCWD {
        Some(open_probe(Path::new(&format!("/proc/{pid}/cwd")))?)
    } else {
        // A number the caller holds nothing under is no directory, whatever the path.
        Some(held_descriptor(pid, dirfd)?.ok_or(libc::EBADF)?)
    };
    // SAFETY: `geteuid` takes nothing and cannot fail.
    let me = unsafe { libc::geteuid() };
    walk_from(
        (pid, me),
        &root,
        start.as_ref().unwrap_or(&root),
        path,
        last,
    )
}

/// [`walk`] from the directories themselves, for the caller `pid` that runs as the user `me`: an
/// absolute path, and a link to one, starts at `root`, any other at `start`, and `..` climbs no
/// higher than `root`.
pub(super) fn walk_from(
    (pid, me): (u32, u32),
    root: &File,
    start: &File,
    path: &[u8],
    last: Last,
) -> Result<File, libc::c_int> {
    if let Some(answer) = walked_without_a_link(root, start, path, last) {
        return answer;
    }
    let mut here = match path.first() {
        None => return Err(libc::ENOENT),
        Some(b'/') => again(root)?,
        Some(_) => again(start)?,
    };
    let mut links = 0;
    let mut within = Within::Elsewhere;
    // What is left to walk. A link's text takes the place of its name at the head of it.
    let mut ahead = path.to_vec();
    let mut at = 0;
    loop {
        let from = at + ahead[at..].iter().take_while(|&&byte| byte == b'/').count();
        if from == ahead.len() {
            // A path that ends with a `/` names a directory.
            return match from == at || is_dir(&here)? {
                true => Ok(here),
                false => Err(libc::ENOTDIR),
            };
        }
        let end = ahead[from..]
            .iter()
            .position(|&byte| byte == b'/')
            .map_or(ahead.len(), |cut| from + cut);
        let name = &ahead[from..end];
        at = end;
        if name == b"." || name == b".." {
            // Both are looked up, which asks what the kernel asks of the directory stood in.
            let climbs = name == b".." && !is_the_same_place(&here, root)?;
            let step = if climbs { c".." } else { c"." };
            here = opened(&here, step, libc::O_PATH | libc::O_DIRECTORY)?;
            if climbs {
                within = Within::Elsewhere;
            }
            continue;
        }
        let named = CString::new(name).map_err(|_| libc::EINVAL)?;
        let (more, trailing) = (
            end < ahead.len(),
            ahead[end..].iter().all(|&byte| byte == b'/'),
        );
        let entry = match entry(&here, &named, more) {
            // The kernel lets a process into its own `fd` whoever owns it, and lets no one else into
            // that of a process it marked as not to be looked into.
            Err(libc::EACCES) if within == Within::Descriptors => {
                here = numbered(pid, &named)?.ok_or(libc::ENOENT)?;
                if !more && last == Last::AsIs {
                    // A link, whatever it holds, and not one this process can hand over.
                    return Err(libc::ELOOP);
                }
                within = Within::Elsewhere;
                continue;
            }
            entry => entry?,
        };
        let meta = entry.metadata().map_err(errno_of)?;
        if !meta.file_type().is_symlink() {
            // What the cage mounted over a name of its `/proc` is not the caller's entry.
            within = match within != Within::Elsewhere && on_one_mount(&here, &entry) {
                true => within.after(name),
                false => Within::Elsewhere,
            };
            here = entry;
            continue;
        }
        if !more && last == Last::AsIs {
            return Ok(entry);
        }
        links += 1;
        if links > LINKS_MAX {
            return Err(libc::ELOOP);
        }
        if trailing && !may_follow(&here, &meta, me)? {
            return Err(libc::EACCES);
        }
        within = Within::Elsewhere;
        let text = match followed(pid, &here, &named, entry)? {
            Followed::To(object) => {
                here = object;
                continue;
            }
            // Walked as names, like any other text: a cage may have put something of its own over
            // any of them, which its kernel then walks through.
            Followed::TheCaller(text) => {
                within = Within::Numbers;
                text.into_bytes()
            }
            Followed::Reads(text) => text,
        };
        if text.starts_with(b"/") {
            here = again(root)?;
        }
        ahead.splice(..end, text);
        at = 0;
    }
}

/// The whole of a path with no link on it, in one call: the kernel's own walk, which is the
/// caller's where there is no link to read and no `..` to stop at its root. `None` for any other
/// path, and for an answer that is not about the path: a kernel, or a filter this process runs
/// under, that does not offer the call.
fn walked_without_a_link(
    root: &File,
    start: &File,
    path: &[u8],
    last: Last,
) -> Option<Result<File, libc::c_int>> {
    if path.split(|&byte| byte == b'/').any(|name| name == b"..") {
        return None;
    }
    let base = if path.starts_with(b"/") { root } else { start };
    let rest = &path[path.iter().take_while(|&&byte| byte == b'/').count()..];
    let named = match rest {
        // The root itself, or nothing at all.
        b"" if path.is_empty() => return None,
        b"" => CString::from(c"."),
        rest => CString::new(rest).ok()?,
    };
    let flags = match last {
        Last::Followed => libc::O_PATH,
        Last::AsIs => libc::O_PATH | libc::O_NOFOLLOW,
    };
    match openat2(base.as_fd(), &named, flags, libc::RESOLVE_NO_SYMLINKS) {
        Ok(reached) => Some(Ok(reached)),
        Err(e @ (libc::ENOENT | libc::ENOTDIR | libc::EACCES | libc::ENAMETOOLONG)) => Some(Err(e)),
        Err(_) => None,
    }
}

/// Where a walk stands since `self` led it to the caller, for the one lookup the caller makes there
/// and this process may be refused ([`held_descriptor`]).
#[derive(Clone, Copy, PartialEq, Eq)]
enum Within {
    Elsewhere,
    /// Where a number names the caller or one of its threads.
    Numbers,
    /// In the entry of one of them.
    Entry,
    /// Among its descriptors.
    Descriptors,
}

impl Within {
    fn after(self, name: &[u8]) -> Within {
        match self {
            Within::Entry if name == b"fd" => Within::Descriptors,
            Within::Entry if name == b"task" => Within::Numbers,
            Within::Numbers if name.iter().all(u8::is_ascii_digit) => Within::Entry,
            _ => Within::Elsewhere,
        }
    }
}

/// What following a link comes to.
enum Followed {
    /// The object the kernel's own link holds.
    To(File),
    /// The text to walk in its place.
    Reads(Vec<u8>),
    /// The path that names the caller's entry in the directory the link stands in.
    TheCaller(String),
}

/// Follow `link`, which `name` is in `dir`.
///
/// Off a procfs a link is its text. On one there are three kinds. `self` and `thread-self` name the
/// caller, by its number in that procfs. The kernel's own links (`fd/<n>`, `cwd`, `root`, `ns/net`)
/// are jumped through and their text only describes where they lead ([`jump`]). The others
/// (`mounts`, `net`) are text.
///
/// Only a link that stands on its procfs's own mount says any of this. One the cage mounted over
/// another name is refused.
fn followed(pid: u32, dir: &File, name: &CStr, link: File) -> Result<Followed, libc::c_int> {
    // SAFETY: `statvfs` is integers, for which all-zero is a valid value.
    let mut fs: libc::statvfs = unsafe { std::mem::zeroed() };
    // SAFETY: a live descriptor and a live struct the call fills in.
    if unsafe { libc::fstatvfs(link.as_raw_fd(), &mut fs) } != 0 {
        return Err(errno_of(std::io::Error::last_os_error()));
    }
    if fs.f_flag & ST_NOSYMFOLLOW != 0 {
        return Err(libc::ELOOP);
    }
    let magic = crate::storage::fs_magic_of(link.as_fd()).ok_or(libc::EACCES)?;
    if magic != PROC_SUPER_MAGIC {
        return link_text(link.as_fd()).map(Followed::Reads);
    }
    let link = on_this_mount(dir.as_fd(), name, libc::O_PATH | libc::O_NOFOLLOW)
        .map_err(|_| libc::EACCES)?;
    let thread = name.to_bytes() == b"thread-self";
    if thread || name.to_bytes() == b"self" {
        return match caller_ids_in_cage(pid, dir.as_fd()) {
            Shown::At(tgid, tid) => Ok(Followed::TheCaller(match thread {
                true => format!("{tgid}/task/{tid}"),
                false => tgid.to_string(),
            })),
            Shown::Nowhere => Err(libc::ENOENT),
            Shown::Undecided => Err(libc::EACCES),
        };
    }
    // Asked without leaving this mount, so that what the cage put over a name a text goes through
    // does not answer for the link: `ELOOP` is then this link's own.
    let alone = libc::RESOLVE_NO_MAGICLINKS | libc::RESOLVE_NO_XDEV;
    match openat2(dir.as_fd(), name, libc::O_PATH, alone) {
        Err(libc::ELOOP) => jump(pid, dir, name).map(Followed::To),
        _ => link_text(link.as_fd()).map(Followed::Reads),
    }
}

/// The object the kernel's own link `name` in `dir` holds.
///
/// The kernel lets a process through such a link by what it may look into, and this one, which
/// stands outside the cage and started it, may look into more than the caller. So what is reached
/// has to be the cage's already: an object the caller holds under that very name, whatever it sits
/// on, or one on a mount of the cage. A pipe is on no mount a table lists, and a file the launch was
/// handed as its standard input is on the host's.
///
/// What the caller holds is asked of this process's own `/proc`, which nothing in the cage covers.
/// It is the same object on the same mount or it is another: a directory mounted twice is one
/// inode, and what the cage put over a name of one mount is not on the other. It is asked first,
/// the table of the mounts being the longer read of the two.
fn jump(pid: u32, dir: &File, name: &CStr) -> Result<File, libc::c_int> {
    let reached = opened(dir, name, libc::O_PATH)?;
    let theirs = numbered(pid, name).ok().flatten().or_else(|| {
        let entry = match name.to_str().ok()? {
            entry @ ("exe" | "cwd" | "root") => entry.to_string(),
            namespace => format!("ns/{namespace}"),
        };
        open_probe(Path::new(&format!("/proc/{pid}/{entry}"))).ok()
    });
    let held = match theirs {
        Some(theirs) => is_the_same_place(&theirs, &reached)?,
        None => false,
    };
    match held || is_on_a_mount_of(pid, &reached) {
        true => Ok(reached),
        false => Err(libc::EACCES),
    }
}

/// What the caller holds under the number `name` writes, `None` for a name that is no number or a
/// number it holds nothing under.
fn numbered(pid: u32, name: &CStr) -> Result<Option<File>, libc::c_int> {
    match name.to_str().ok().and_then(|name| name.parse().ok()) {
        Some(number) => held_descriptor(pid, number),
        None => Ok(None),
    }
}

/// What the caller holds as descriptor `fd`, `None` where it holds nothing.
fn held_descriptor(pid: u32, fd: libc::c_int) -> Result<Option<File>, libc::c_int> {
    match ask_of_held(pid, fd, open_probe) {
        Ok(held) => Ok(Some(held)),
        Err(libc::ENOENT) => Ok(None),
        Err(errno) => Err(errno),
    }
}

/// Whether `file` sits on a mount the namespace of `pid` lists.
///
/// The table is read while `file` is held, and a mount that is held keeps its number: the kernel
/// gives a number to another mount only once the first is gone. So the table is read for each
/// question, and never remembered.
fn is_on_a_mount_of(pid: u32, file: &File) -> bool {
    let Some(id) = mount_id(file.as_raw_fd()) else {
        return false;
    };
    std::fs::read(format!("/proc/{pid}/mountinfo"))
        .is_ok_and(|table| mount_ids(&table).contains(&id))
}

/// The mount ids a `mountinfo` table lists, the first field of each line.
///
/// Read from the bytes: a mount point further along a line is a path, written as the bytes it is,
/// and one that is no text would leave the whole table unread.
pub(super) fn mount_ids(table: &[u8]) -> BTreeSet<u64> {
    table
        .split(|&b| b == b'\n')
        .filter_map(|line| {
            line.split(u8::is_ascii_whitespace)
                .find(|field| !field.is_empty())
        })
        .filter_map(|id| std::str::from_utf8(id).ok()?.parse().ok())
        .collect()
}

/// Whether two files are one place of one mount, `EACCES` where that cannot be told.
fn is_the_same_place(one: &File, other: &File) -> Result<bool, libc::c_int> {
    let (a, b) = (
        one.metadata().map_err(errno_of)?,
        other.metadata().map_err(errno_of)?,
    );
    if (a.dev(), a.ino()) != (b.dev(), b.ino()) {
        return Ok(false);
    }
    match (mount_id(one.as_raw_fd()), mount_id(other.as_raw_fd())) {
        (Some(a), Some(b)) => Ok(a == b),
        _ => Err(libc::EACCES),
    }
}

/// Whether two files are known to sit on one mount.
fn on_one_mount(one: &File, other: &File) -> bool {
    mount_id(one.as_raw_fd()).is_some_and(|id| mount_id(other.as_raw_fd()) == Some(id))
}

/// Whether the kernel lets `me` follow `link`, which a path ends on, from `dir`.
///
/// Under `fs.protected_symlinks` it follows none in a sticky directory anyone may write to, but
/// those of the process itself and of the directory's owner. The kernel applies that where it
/// follows the link, so it is applied here, where the link is read.
fn may_follow(dir: &File, link: &std::fs::Metadata, me: u32) -> Result<bool, libc::c_int> {
    static PROTECTED: OnceLock<bool> = OnceLock::new();
    let protected = *PROTECTED.get_or_init(|| {
        std::fs::read_to_string("/proc/sys/fs/protected_symlinks")
            .map_or(true, |value| value.trim() != "0")
    });
    if !protected {
        return Ok(true);
    }
    let dir = dir.metadata().map_err(errno_of)?;
    let shared = libc::S_ISVTX | libc::S_IWOTH;
    Ok(dir.mode() & shared != shared || link.uid() == me || link.uid() == dir.uid())
}

/// What `name` is in `dir`, a link as itself. `more` says the path goes on past it.
///
/// The kernel mounts what an automount point stands for when a path goes through one, and not for
/// an `O_PATH` open that ends there unless it asks for a directory. So a name with more after it is
/// asked for as one, and again as whatever it is where it is none.
fn entry(dir: &File, name: &CStr, more: bool) -> Result<File, libc::c_int> {
    let flags = libc::O_PATH | libc::O_NOFOLLOW;
    match opened(dir, name, flags | if more { libc::O_DIRECTORY } else { 0 }) {
        Err(libc::ENOTDIR) if more => opened(dir, name, flags),
        answer => answer,
    }
}

/// `name` in `dir`, opened by the syscall itself, as [`open_probe`] says why.
fn opened(dir: &File, name: &CStr, flags: libc::c_int) -> Result<File, libc::c_int> {
    // SAFETY: `dir` is a live descriptor and `name` a live NUL-terminated name.
    let fd = unsafe { libc::openat(dir.as_raw_fd(), name.as_ptr(), flags | libc::O_CLOEXEC) };
    if fd < 0 {
        return Err(errno_of(std::io::Error::last_os_error()));
    }
    // SAFETY: `fd` is a fresh descriptor the `File` takes sole ownership of.
    Ok(unsafe { File::from_raw_fd(fd) })
}

/// Another descriptor of `file`.
fn again(file: &File) -> Result<File, libc::c_int> {
    file.try_clone().map_err(errno_of)
}

/// Whether `file` is a directory.
fn is_dir(file: &File) -> Result<bool, libc::c_int> {
    file.metadata().map(|meta| meta.is_dir()).map_err(errno_of)
}

/// The errno `e` carries, `EACCES` for one that carries none.
fn errno_of(e: std::io::Error) -> libc::c_int {
    e.raw_os_error().unwrap_or(libc::EACCES)
}

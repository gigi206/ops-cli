//! What a cage's `/proc` shows of the process whose call is being answered.
//!
//! Its numbers there, which are what `self` and `thread-self` name, the parsers of
//! `/proc/<pid>/status` they and the umask are read with, and the two reads of a `/proc` that
//! nothing the cage mounted answers in place of.

/// The superblock magic of a procfs.
pub(super) const PROC_SUPER_MAGIC: u32 = 0x9fa0;

/// The superblock magics of a cgroup hierarchy, v1 then v2.
pub(super) const CGROUP_SUPER_MAGIC: u32 = 0x0027_e0eb;
pub(super) const CGROUP2_SUPER_MAGIC: u32 = 0x6367_7270;

/// The text of the link a descriptor holds itself (`O_PATH | O_NOFOLLOW`), read off that
/// descriptor.
pub(super) fn link_text(link: std::os::fd::BorrowedFd<'_>) -> Result<Vec<u8>, libc::c_int> {
    use std::os::fd::AsRawFd as _;
    let mut text = vec![0u8; libc::PATH_MAX as usize];
    // SAFETY: an empty path reads the link `link` holds, into `text`, live for its whole length.
    let len = unsafe {
        libc::readlinkat(
            link.as_raw_fd(),
            c"".as_ptr(),
            text.as_mut_ptr().cast(),
            text.len(),
        )
    };
    let len = usize::try_from(len).map_err(|_| {
        std::io::Error::last_os_error()
            .raw_os_error()
            .unwrap_or(libc::EACCES)
    })?;
    match len {
        0 => Err(libc::ENOENT),
        len if len == text.len() => Err(libc::ENAMETOOLONG),
        len => {
            text.truncate(len);
            Ok(text)
        }
    }
}

/// What the cage's `/proc` shows of the caller ([`caller_ids_in_cage`]).
pub(super) enum Shown {
    /// Its thread group's number and its thread's there. Both are needed: `self` names the thread
    /// group and `thread-self` names the thread inside it.
    At(u32, u32),
    /// Nothing: none of its numbers names it there, so `self` names nothing for its kernel either.
    Nowhere,
    /// More than one of its numbers names an entry the cage covered, and the one its kernel walks
    /// cannot be told from the others; or its numbers could not be read from here ([`Unread`]).
    Undecided,
}

/// What the cage's `/proc` shows of the caller: its numbers in the pid namespace that `/proc` was
/// mounted for.
///
/// `status` lists a task's id in each pid namespace it belongs to, outermost first. The cage's
/// `/proc` is mounted for one of them, the innermost as a rule; but a caller allowed to enter one
/// of its own below it, with `/proc` left as it was, has its innermost number nowhere in that
/// `/proc`, where the same number names another process altogether — the cage's first one, its
/// pid 1. So the level is read, not assumed: each of the caller's numbers is asked what it names
/// there ([`names`]), and the one that names the caller is the answer.
///
/// An entry the cage covered says nothing either way, and its number is kept as a candidate: the
/// caller's own entry is one that names it or one that is covered, never one that names another
/// process. A single candidate is therefore the caller's, which its kernel walks through whatever
/// the cage put there; more than one leaves the choice open ([`Shown::Undecided`]).
///
/// Numbers this process could not read leave it open too. The caller is parked in its call, and a
/// read that failed for want of a descriptor has not shown it gone: taken for an absence, `self`
/// was decided as a name that reaches nothing, while the caller's kernel walks it to its own entry.
pub(super) fn caller_ids_in_cage(pid: u32, proc: std::os::fd::BorrowedFd<'_>) -> Shown {
    let (tgids, tids) = match caller_ns_ids(pid) {
        Ok(Some(ids)) => ids,
        Ok(None) => return Shown::Nowhere,
        Err(Unread) => return Shown::Undecided,
    };
    let Some(innermost) = std::fs::read_link(format!("/proc/{pid}/ns/pid"))
        .ok()
        .and_then(|link| link.into_os_string().into_string().ok())
    else {
        return Shown::Undecided;
    };
    let mut covered = Vec::new();
    for level in (0..tgids.len()).rev() {
        match names(proc, tgids[level], &innermost, tgids.len() - level) {
            Named::Caller => return Shown::At(tgids[level], tids[level]),
            Named::Covered => covered.push(level),
            Named::Other => {}
        }
    }
    match covered[..] {
        [] => Shown::Nowhere,
        [level] => Shown::At(tgids[level], tids[level]),
        _ => Shown::Undecided,
    }
}

/// What one of the caller's numbers names in the cage's `/proc` ([`names`]).
pub(super) enum Named {
    /// The caller.
    Caller,
    /// Another process, or nothing.
    Other,
    /// An entry that cannot be read as the procfs's own: the cage put a filesystem over it, over
    /// something in it, or what it holds could not be read.
    Covered,
}

/// [`ns_ids`] of the caller's own `status`, read from this process's `/proc`: `None` where the
/// caller is not there, and [`Unread`] where this process could not read it or read no `status`
/// the kernel writes.
pub(super) fn caller_ns_ids(pid: u32) -> Result<Option<NsIds>, Unread> {
    match crate::session::proc_text(format!("/proc/{pid}/status")) {
        Ok(status) => ns_ids(&status).map(Some).ok_or(Unread),
        Err(e) if e.raw_os_error().is_some_and(|e| !unread(e)) => Ok(None),
        Err(_) => Err(Unread),
    }
}

/// A read of the caller's or of the cage's that failed for a reason about this process or the
/// moment, out of descriptors or memory above all, rather than about what was read. It says nothing
/// of what is there, so it is never taken for an absence: what it leaves is undecided.
pub(super) struct Unread;

/// Whether `e`, the errno such a read failed with, makes it [`Unread`]: one that does not describe
/// the file ([`errno_describes_the_file`](super::open_lens::errno_describes_the_file)). `ESRCH` is
/// apart: the caller gone between the open and the read, which leaves nothing to decide.
pub(super) fn unread(e: libc::c_int) -> bool {
    !(super::open_lens::errno_describes_the_file(e) || e == libc::ESRCH)
}

/// The umask the caller creates files under, as its own `status` reports it.
pub(super) fn caller_umask(pid: u32) -> Option<u32> {
    umask_of(&crate::session::proc_text(format!("/proc/{pid}/status")).ok()?)
}

/// The `Umask` line of a `status` file, read as the octal it is written in.
///
/// Apart from the read so the parse can be pinned on a literal, like [`ns_ids`] next door. A value
/// outside the permission bits is no umask the kernel writes, and answers nothing.
pub(super) fn umask_of(status: &str) -> Option<u32> {
    u32::from_str_radix(
        status
            .lines()
            .find_map(|line| line.strip_prefix("Umask:"))?
            .trim(),
        8,
    )
    .ok()
    .filter(|mask| *mask <= 0o777)
}

/// A task's thread-group ids and its thread ids, one of each per pid namespace it belongs to,
/// outermost first ([`ns_ids`]).
type NsIds = (Vec<u32>, Vec<u32>);

/// The `NStgid` and `NSpid` lines of a `status` file: a task's thread-group id and its thread id
/// in each pid namespace it belongs to, outermost first.
///
/// Apart from the read so that the shape it parses can be pinned on a literal. The line a cage
/// produces carries two numbers and the file this process reads carries one, so the case that
/// matters here is the one a host cannot show by reading its own. Both lines or nothing, with as
/// many fields in each, a thread being in its group's namespaces.
pub(super) fn ns_ids(status: &str) -> Option<NsIds> {
    let field = |name: &str| -> Option<Vec<u32>> {
        status
            .lines()
            .find_map(|line| line.strip_prefix(name))?
            .split_whitespace()
            .map(|n| n.parse().ok())
            .collect()
    };
    let (tgids, tids) = (field("NStgid:")?, field("NSpid:")?);
    (!tgids.is_empty() && tgids.len() == tids.len()).then_some((tgids, tids))
}

/// What `n` names in the procfs `proc` is the root of, for a caller whose innermost pid namespace's
/// link reads `innermost` and that has `depth` numbers from that procfs's namespace down.
///
/// The entry names the caller where it is in the caller's innermost namespace, and this procfs lists
/// it in as many namespaces as the caller has from there down: the first makes that entry's
/// namespaces the caller's, the second puts this procfs at the level `n` is the caller's number at,
/// where a number names one process alone.
///
/// Read only off the procfs itself. The cage can put a filesystem of its own over an entry, or over
/// something in it, and plant there a `status` of its choosing, a namespace bound from the caller's
/// own, or a FIFO that parks this read: so nothing is followed across a mount or through a link, and
/// an entry where that leaves something unread is [`Named::Covered`].
pub(super) fn names(
    proc: std::os::fd::BorrowedFd<'_>,
    n: u32,
    innermost: &str,
    depth: usize,
) -> Named {
    use std::io::Read as _;
    use std::os::fd::AsFd as _;
    let Ok(number) = std::ffi::CString::new(n.to_string()) else {
        return Named::Covered;
    };
    let entry = match on_this_mount(proc, &number, libc::O_PATH) {
        Ok(entry) => entry,
        Err(libc::ENOENT) => return Named::Other,
        Err(_) => return Named::Covered,
    };
    let ns = on_this_mount(entry.as_fd(), c"ns/pid", libc::O_PATH | libc::O_NOFOLLOW)
        .and_then(|link| link_text(link.as_fd()));
    let mut status = Vec::new();
    let shown = on_this_mount(entry.as_fd(), c"status", libc::O_RDONLY)
        .ok()
        .filter(|mut file| file.read_to_end(&mut status).is_ok())
        // As `crate::session::proc_text` reads one, for a file already open: the name in it is
        // bytes the process chose.
        .and_then(|_| ns_ids(&String::from_utf8_lossy(&status)));
    match (ns, shown) {
        (Ok(ns), Some((shown, _))) if ns == innermost.as_bytes() && shown.len() == depth => {
            Named::Caller
        }
        (Ok(_), Some(_)) => Named::Other,
        _ => Named::Covered,
    }
}

/// `name` under `dir`, opened with `flags` by a walk that crosses no mount and follows no link: on
/// the filesystem `dir` is on, as that filesystem holds it. A link at the end is opened as itself
/// where `flags` ask for that (`O_PATH | O_NOFOLLOW`), and refused otherwise.
pub(super) fn on_this_mount(
    dir: std::os::fd::BorrowedFd<'_>,
    name: &std::ffi::CStr,
    flags: libc::c_int,
) -> Result<std::fs::File, libc::c_int> {
    let alone = libc::RESOLVE_NO_XDEV | libc::RESOLVE_NO_SYMLINKS;
    super::open_lens::openat2(dir, name, flags, alone)
}

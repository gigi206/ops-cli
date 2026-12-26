//! What host path names the object a cage's syscall named.
//!
//! Resolution through `/proc/<pid>/root`, `/cwd` and `/fd/<n>`; the `self` / `thread-self`
//! rewrite; the `/dev/stdout`-class link chase; and the two `/proc/<pid>/status` parsers those
//! need. One question answered in one place, touching neither policy nor the content lens.

use std::borrow::Cow;
use std::path::{Path, PathBuf};

use super::target::{ask_of_held, link_of_held};

/// Replace the shortest prefix of `path` that is a symlink with what it points at.
///
/// Left to right rather than whole-path, because the link is not always the last component:
/// `/dev/fd/1` is not one, `/dev/fd` is. Reading the whole path would leave that intermediate link
/// to the kernel, which resolves what it points at against *this* process.
///
/// An absolute target ends the search with an answer. A relative one names something the ordinary
/// walk already reaches correctly, and stopping there keeps this from turning into a resolution of
/// its own — except where it passes through `self` or `thread-self`, which that walk resolves for
/// this process. The kernel keeps such links at the `/proc` root (`mounts` is `self/mounts`,
/// `net` is `self/net`), and a distribution's `/etc/mtab` is `../proc/self/mounts`. Those are
/// spliced in where the link stood, after the directory that holds it, as the kernel splices them.
///
/// A link with an absolute target is spliced only off a procfs ([`link_text_off_procfs`]). A procfs
/// link jumps to the object it holds, which its text only describes, so the search steps over it to
/// the components after it, read where the jump lands: `/proc/self/root` is stepped over, and
/// `/dev/fd` after it is a link of its own.
///
/// `None` where nothing is spliced, a link that could not be read as text among the reasons
/// ([`stopped_at_a_link_of_no_text`]).
pub(super) fn splice_first_link(pid: u32, dirfd: libc::c_int, path: &str) -> Option<String> {
    match spliced(pid, dirfd, path) {
        Spliced::Path(path) => Some(path),
        Spliced::Nothing | Spliced::NoText => None,
    }
}

/// What [`splice_first_link`] makes of a path.
enum Spliced {
    /// The path, with its first link replaced by what it points at.
    Path(String),
    /// No link the ordinary walk does not follow as the cage does.
    Nothing,
    /// A link whose target is not UTF-8, or one that could not be read a second time: what it
    /// leads to is not known.
    NoText,
}

/// [`splice_first_link`], telling a path with nothing to splice from one with a link it could not
/// read.
fn spliced(pid: u32, dirfd: libc::c_int, path: &str) -> Spliced {
    let cuts = path
        .match_indices('/')
        .map(|(at, _)| at)
        .filter(|&at| at > 0)
        .chain(std::iter::once(path.len()));
    for cut in cuts {
        let spelled = open_target_path(pid, dirfd, &path[..cut]);
        let Ok(target) = std::fs::read_link(&spelled) else {
            continue;
        };
        let Ok(mut target) = target.into_os_string().into_string() else {
            return Spliced::NoText;
        };
        if target.starts_with('/') {
            // A link that read a moment ago and not now is one the search cannot vouch for, so it
            // gives up rather than step over a link it knows nothing about.
            match link_text_off_procfs(&spelled) {
                None => return Spliced::NoText,
                Some(LinkText::Procfs) => continue,
                Some(LinkText::Text(text)) => target = text,
            }
        }
        if target.starts_with('/') {
            return Spliced::Path(format!("{target}{}", &path[cut..]));
        }
        if !target
            .split('/')
            .any(|component| matches!(component, "self" | "thread-self"))
        {
            return Spliced::Nothing;
        }
        let holder = &path[..path[..cut].rfind('/').map_or(0, |at| at + 1)];
        return Spliced::Path(format!("{holder}{target}{}", &path[cut..]));
    }
    Spliced::Nothing
}

/// Whether the search for the caller's `/proc` entry behind a link ([`proc_self_behind_a_link`])
/// ends at a link it could not read as text.
///
/// Such a link may lead into that entry, or to another that does, and an absence measured from here
/// then says nothing about what the cage finds there: asked where one would be believed.
pub(super) fn stopped_at_a_link_of_no_text(pid: u32, dirfd: libc::c_int, path: &str) -> bool {
    let mut here = Cow::Borrowed(path);
    for _ in 0..40 {
        match spliced(pid, dirfd, &here) {
            Spliced::Path(path) => here = Cow::Owned(path),
            Spliced::Nothing => return false,
            Spliced::NoText => return true,
        }
    }
    false
}

/// The superblock magic of a procfs.
pub(super) const PROC_SUPER_MAGIC: u32 = 0x9fa0;

/// The superblock magics of a cgroup hierarchy, v1 then v2.
pub(super) const CGROUP_SUPER_MAGIC: u32 = 0x0027_e0eb;
pub(super) const CGROUP2_SUPER_MAGIC: u32 = 0x6367_7270;

/// What the link `spelled` names reads as, from a descriptor that holds the link itself.
enum LinkText {
    /// The link's target, off a procfs.
    Text(String),
    /// A procfs link, which the walk takes to its object rather than to its text.
    Procfs,
}

/// The text of the link `spelled` names, read from a descriptor that holds the link itself, or
/// [`LinkText::Procfs`] when that link belongs to a procfs; `None` when it cannot be read.
///
/// A procfs link to a descriptor, a mapping or an executable is no text the kernel follows: it
/// jumps to the object, and its text only renders where that object was found — `<name> (deleted)`
/// once the name is gone, a name the cage is free to create and point anywhere. The filesystem is
/// asked of the descriptor the text is then read from, so the answer and the text are about one
/// inode.
fn link_text_off_procfs(spelled: &Path) -> Option<LinkText> {
    use std::os::fd::{AsFd as _, FromRawFd as _, OwnedFd};
    let cpath = std::ffi::CString::new(spelled.as_os_str().as_encoded_bytes()).ok()?;
    // SAFETY: `cpath` is a live NUL-terminated path for the duration of the call.
    let raw = unsafe {
        libc::open(
            cpath.as_ptr(),
            libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if raw < 0 {
        return None;
    }
    // SAFETY: `raw` is a fresh descriptor owned by nothing else; `link` closes it.
    let link = unsafe { OwnedFd::from_raw_fd(raw) };
    if crate::storage::fs_magic_of(link.as_fd())? == PROC_SUPER_MAGIC {
        return Some(LinkText::Procfs);
    }
    link_text(link.as_fd()).map(LinkText::Text)
}

/// The text of the link a descriptor holds itself (`O_PATH | O_NOFOLLOW`), read off that
/// descriptor; `None` when it cannot be read.
fn link_text(link: std::os::fd::BorrowedFd<'_>) -> Option<String> {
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
    text.truncate(usize::try_from(len).ok().filter(|&len| len < text.len())?);
    String::from_utf8(text).ok()
}

/// The caller's own `/proc` entry, when a path arrives there through a link rather than naming it.
///
/// `/dev/stdout`, `/dev/stderr`, `/dev/stdin` and `/dev/fd` are links into `/proc/self/fd`. Nothing
/// in the name the cage wrote says `self`, so the rewriting that handles the spelled-out form cannot
/// act on them, and a kernel asked to follow them resolves `self` against whoever is asking — this
/// process. The links are therefore read here rather than followed.
///
/// The hop count is the kernel's own (`MAXSYMLINKS`), so a chain the cage's open would follow to
/// the end is followed to the end here too.
///
/// Returned as the [`CageTarget`] of the path the chase arrived at, from the rewrite that found
/// the caller's entry in it: the spelling a walk takes without passing through the text the cage
/// chose a second time, and the facts that rewrite established about it, which the rewritten path
/// no longer carries in its text. A path whose `self` cannot be told for the caller ends the chase
/// too ([`CageTarget::undecided`]): the link led there, and what it names is to be refused.
pub(super) fn proc_self_behind_a_link(
    pid: u32,
    dirfd: libc::c_int,
    path: &str,
) -> Option<CageTarget> {
    let mut here = splice_first_link(pid, dirfd, path)?;
    for _ in 0..40 {
        let target = cage_target(pid, dirfd, &here);
        if target.own || target.undecided {
            return Some(target);
        }
        here = splice_first_link(pid, dirfd, &here)?;
    }
    None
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
/// there ([`ProcDir::names`]), and the one that names the caller is the answer.
///
/// An entry the cage covered says nothing either way, and its number is kept as a candidate: the
/// caller's own entry is one that names it or one that is covered, never one that names another
/// process. A single candidate is therefore the caller's, which its kernel walks through whatever
/// the cage put there; more than one leaves the choice open ([`Shown::Undecided`]).
///
/// Numbers this process could not read leave it open too. The caller is parked in its call, and a
/// read that failed for want of a descriptor has not shown it gone: taken for an absence, `self`
/// was decided as a name that reaches nothing, while the caller's kernel walks it to its own entry.
pub(super) fn caller_ids_in_cage(pid: u32, proc: &ProcDir) -> Shown {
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
        match proc.names(tgids[level], &innermost, tgids.len() - level) {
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

/// What one of the caller's numbers names in the cage's `/proc` ([`ProcDir::names`]).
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
/// the file ([`errno_describes_the_file`](super::open_lens::errno_describes_the_file)). Two are
/// apart. `ESRCH` is the caller gone between the open and the read, which leaves nothing to decide.
/// `ENOSYS` is the answer of a kernel without `openat2`, which asks nothing of any path and which
/// every walk here answers as an absence.
pub(super) fn unread(e: libc::c_int) -> bool {
    !(super::open_lens::errno_describes_the_file(e) || matches!(e, libc::ESRCH | libc::ENOSYS))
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

/// `path` as an absolute path in the cage's own view: itself where it is absolute, and otherwise
/// joined to the directory it is walked from — the caller's working directory, or the directory
/// `dirfd` holds — as the kernel renders that directory's link.
///
/// That rendering is the cage's own: read from outside a cage that pivoted into a root of its own,
/// the link of its working directory names the directory as the cage names it. `None` for a base
/// that is no directory the cage can name: one the kernel marks `(deleted)`, or a rendering that
/// is not absolute.
pub(super) fn cage_absolute(pid: u32, dirfd: libc::c_int, path: &str) -> Option<Cow<'_, str>> {
    if path.starts_with('/') {
        return Some(Cow::Borrowed(path));
    }
    let base = if dirfd == libc::AT_FDCWD {
        std::fs::read_link(format!("/proc/{pid}/cwd")).ok()?
    } else {
        link_of_held(pid, dirfd).ok()?
    };
    let base = base.into_os_string().into_string().ok()?;
    if !base.starts_with('/') || base.ends_with(" (deleted)") {
        return None;
    }
    Some(Cow::Owned(format!("{}/{path}", base.trim_end_matches('/'))))
}

/// `path` against `dirfd`, as this supervisor can walk it: the pair as given, unless the path is
/// walked from a descriptor whose `/proc` entry this supervisor may not enter ([`ask_of_held`]).
///
/// Every walk made here is spelled through that entry, so the path is then joined to the name of
/// the directory the descriptor holds, as the cage names it ([`cage_absolute`]). `EACCES` where that
/// directory has no such name: the call is refused, as one whose target cannot be read.
pub(super) fn walkable(
    pid: u32,
    dirfd: libc::c_int,
    path: &str,
) -> Result<(libc::c_int, Cow<'_, str>), libc::c_int> {
    let entered = path.starts_with('/')
        || dirfd == libc::AT_FDCWD
        || !matches!(
            std::fs::read_link(format!("/proc/{pid}/fd/{dirfd}")).map_err(|e| e.raw_os_error()),
            Err(Some(libc::EACCES | libc::EPERM))
        );
    if entered {
        return Ok((dirfd, Cow::Borrowed(path)));
    }
    let named = cage_absolute(pid, dirfd, path).ok_or(libc::EACCES)?;
    Ok((libc::AT_FDCWD, named))
}

/// Rewrite a path that names `self` or `thread-self` into one that names the caller.
///
/// Those two are not ordinary entries: the kernel answers them with the number of whoever is
/// performing the lookup, in the pid namespace the `/proc` being walked belongs to. A supervisor
/// walking the cage's `/proc` is in neither, so it finds nothing — and the cage, whose open would
/// have succeeded, is told the file is not there.
///
/// The caller is who the path means, and it can be named outright. The result is spelled the way the
/// **cage** spells it, so the walk stays on the cage's own `/proc` mount and the descriptor handed
/// over is one the cage could have opened itself.
///
/// The component names the caller wherever the walk stands at the cage's `/proc` when it meets
/// it, which the text alone does not always say: `cd /proc; cat self/comm` names the entry with a
/// relative path, and `/proc/sys/../self` with an absolute one that does not lead with it. So each
/// such component is asked where it stands ([`standing`]), and names the caller only where that
/// `/proc` is a procfs.
///
/// Only a path that names them is rewritten. A link to one of them is not: the kernel follows it
/// against this process's root, where [`super::open_lens::vouched_probe`] refuses what it reaches,
/// and the open lens then reads the link itself instead ([`proc_self_behind_a_link`]).
///
/// `dirfd` is the base a relative path is walked from, as in [`open_target_path`]. The path itself
/// comes back where it names neither. Where it names one of them for a caller with no number to
/// name it with, it comes back `ENOENT`: left as written, such a path would be resolved against
/// whoever walks it — the supervisor — so it names nothing instead, as it does for the cage's
/// kernel. `EACCES` where the number cannot be told ([`Spelled::Undecided`]): a name the cage's
/// kernel walks to something this process cannot establish, refused like a file it cannot read.
/// It comes back as written, too, where the `/proc` it names one in is not a procfs: the walk it
/// is spelled for is confined to the cage's root, which resolves whatever the cage put there as its
/// own kernel does.
pub(super) fn cage_spelling(
    pid: u32,
    dirfd: libc::c_int,
    path: &str,
) -> Result<Cow<'_, str>, libc::c_int> {
    match spelled(pid, dirfd, path) {
        Spelled::Untouched => Ok(Cow::Borrowed(path)),
        Spelled::Caller { path, .. } => Ok(Cow::Owned(path)),
        Spelled::Unnamed => Err(libc::ENOENT),
        Spelled::Undecided => Err(libc::EACCES),
        // As written: the walk this spelling is for is confined to the cage's root, which resolves
        // whatever the cage put at `/proc` as its own kernel does.
        Spelled::Covered => Ok(Cow::Borrowed(path)),
    }
}

/// What [`spelled`] made of a path.
enum Spelled {
    /// No component of it names the caller's entry.
    Untouched,
    /// One does: the path with the caller named outright, and where what follows the last entry
    /// named begins in it.
    Caller { path: String, rest: usize },
    /// One does, and the caller has no number to name it with: it is not there, or none of its
    /// numbers names it in the cage's `/proc` — where `self` names nothing for its kernel either.
    Unnamed,
    /// One does, and which of the caller's numbers the cage's kernel takes for it cannot be told
    /// ([`Shown::Undecided`]), or what was to be read to tell could not be read ([`Unread`]).
    Undecided,
    /// One stands where the cage's `/proc` is, and that `/proc` is not a procfs: the component is
    /// whatever the cage put there under that name, which only a walk confined to the cage's root
    /// resolves as its own kernel does.
    Covered,
}

/// The rewrite [`cage_spelling`] and [`cage_target`] share: each `self` or `thread-self`
/// component that stands at the cage's `/proc` replaced by the caller's own entry.
///
/// A replacement restarts the path at `/proc/<tgid>`, and the text before it is dropped. That text
/// was walked once, to find out where it stands; walked again as part of the path handed back, a
/// component of it the cage re-pointed in between would take the walk somewhere else, with the
/// caller's number then read in whatever `/proc` it led to — where that number is not the caller's.
fn spelled(pid: u32, dirfd: libc::c_int, path: &str) -> Spelled {
    let mut here = Cow::Borrowed(path);
    let (mut from, mut rest_at) = (0, 0);
    let mut ids = None;
    // The cage's `/proc`, read at most once per path.
    let mut proc_dir: Option<Result<Option<ProcDir>, Unread>> = None;
    while let Some((start, end, thread)) = next_entry_component(&here, from) {
        let cage = match proc_dir.get_or_insert_with(|| cage_proc(pid)) {
            Ok(cage) => cage.as_ref(),
            Err(Unread) => return Spelled::Undecided,
        };
        match standing(pid, dirfd, &here[..start], &here[start..end], cage) {
            Standing::Elsewhere => {
                from = end;
                continue;
            }
            // Left to the cage's own walk, while there is a caller to walk it.
            Standing::Covered => {
                return match caller_ns_ids(pid) {
                    Ok(Some(_)) => Spelled::Covered,
                    Ok(None) => Spelled::Unnamed,
                    Err(Unread) => Spelled::Undecided,
                };
            }
            Standing::Mounted | Standing::Unwalked => return Spelled::Undecided,
            Standing::Entry => {}
        }
        let (tgid, tid) = match ids {
            Some(ids) => ids,
            None => match cage.map(|cage| caller_ids_in_cage(pid, cage)) {
                Some(Shown::At(tgid, tid)) => (tgid, tid),
                Some(Shown::Undecided) => return Spelled::Undecided,
                Some(Shown::Nowhere) | None => return Spelled::Unnamed,
            },
        };
        ids = Some((tgid, tid));
        let rest = &here[end..];
        let named = if thread {
            format!("/proc/{tgid}/task/{tid}{rest}")
        } else {
            format!("/proc/{tgid}{rest}")
        };
        (from, rest_at) = (named.len() - rest.len(), named.len() - rest.len());
        here = Cow::Owned(named);
    }
    match here {
        Cow::Borrowed(_) => Spelled::Untouched,
        Cow::Owned(path) => Spelled::Caller {
            path,
            rest: rest_at,
        },
    }
}

/// The first `self` or `thread-self` component of `path` at or after byte `from`, which is where
/// a component begins or the `/` before one: where it starts, where it ends, and whether it is
/// `thread-self`. Whole components, so `/proc/selfish` has none.
fn next_entry_component(path: &str, from: usize) -> Option<(usize, usize, bool)> {
    let mut start = from;
    for component in path[from..].split('/') {
        let end = start + component.len();
        match component {
            "self" => return Some((start, end, false)),
            "thread-self" => return Some((start, end, true)),
            _ => start = end + 1,
        }
    }
    None
}

/// Where a walk of `before`, from the base its path is walked from, stands when it meets a `self`
/// or `thread-self` component.
pub(super) enum Standing {
    /// Anywhere but the cage's `/proc`: the component is an ordinary name.
    Elsewhere,
    /// At the cage's `/proc`, a procfs, where the component names the caller's entry.
    Entry,
    /// At the cage's `/proc`, which is not a procfs ([`Spelled::Covered`]).
    Covered,
    /// At the cage's `/proc`, a procfs, where something the cage mounted stands on the component:
    /// its kernel follows that, which nothing read from here vouches for ([`Spelled::Undecided`]).
    Mounted,
    /// Where this process could not walk to ([`Unread`]), so where the cage's own walk stands is
    /// not known ([`Spelled::Undecided`]).
    Unwalked,
}

/// The cage's `/proc` as a walk confined to its root reaches it: the directory, its device and
/// inode, and whether it is a procfs.
pub(super) struct ProcDir {
    /// Held so that what is read under it is read from the directory that walk reached.
    dir: std::fs::File,
    dev: u64,
    ino: u64,
    procfs: bool,
}

impl ProcDir {
    /// What `n` names in this `/proc`, for a caller whose innermost pid namespace's link reads
    /// `innermost` and that has `depth` numbers from this `/proc`'s namespace down.
    ///
    /// The entry names the caller where it is in the caller's innermost namespace, and this
    /// `/proc` lists it in as many namespaces as the caller has from there down: the first makes
    /// that entry's namespaces the caller's, the second puts this `/proc` at the level `n` is the
    /// caller's number at, where a number names one process alone.
    ///
    /// Read only off the procfs itself. The cage can put a filesystem of its own over an entry, or
    /// over something in it, and plant there a `status` of its choosing, a namespace bound from
    /// the caller's own, or a FIFO that parks this read: so nothing is followed across a mount or
    /// through a link, and an entry where that leaves something unread is [`Named::Covered`].
    pub(super) fn names(&self, n: u32, innermost: &str, depth: usize) -> Named {
        use std::io::Read as _;
        use std::os::fd::AsFd as _;
        let entry = match on_this_mount(self.dir.as_fd(), &n.to_string(), libc::O_PATH) {
            Ok(entry) => entry,
            Err(libc::ENOENT) => return Named::Other,
            Err(_) => return Named::Covered,
        };
        let ns = on_this_mount(entry.as_fd(), "ns/pid", libc::O_PATH | libc::O_NOFOLLOW)
            .ok()
            .and_then(|link| link_text(link.as_fd()));
        let mut status = Vec::new();
        let shown = on_this_mount(entry.as_fd(), "status", libc::O_RDONLY)
            .ok()
            .filter(|mut file| file.read_to_end(&mut status).is_ok())
            // As `crate::session::proc_text` reads one, for a file already open: the name in it is
            // bytes the process chose.
            .and_then(|_| ns_ids(&String::from_utf8_lossy(&status)));
        match (ns, shown) {
            (Some(ns), Some((shown, _))) if ns == innermost && shown.len() == depth => {
                Named::Caller
            }
            (Some(_), Some(_)) => Named::Other,
            _ => Named::Covered,
        }
    }
}

/// `name` under `dir`, opened with `flags` by a walk that crosses no mount and follows no link: on
/// the filesystem `dir` is on, as that filesystem holds it. A link at the end is opened as itself
/// where `flags` ask for that (`O_PATH | O_NOFOLLOW`), and refused otherwise.
fn on_this_mount(
    dir: std::os::fd::BorrowedFd<'_>,
    name: &str,
    flags: libc::c_int,
) -> Result<std::fs::File, libc::c_int> {
    use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd};
    let name = std::ffi::CString::new(name).map_err(|_| libc::EINVAL)?;
    // SAFETY: `open_how` is three `u64`s, so all-zero is a valid value, and the one the kernel
    // reads as "unset" for the field this call leaves alone.
    let mut how: libc::open_how = unsafe { std::mem::zeroed() };
    how.flags = (flags | libc::O_CLOEXEC) as u64;
    how.resolve = libc::RESOLVE_NO_XDEV | libc::RESOLVE_NO_SYMLINKS;
    // SAFETY: dir is a live descriptor, name a live NUL-terminated path, and how a live
    // `open_how` of the size passed.
    let fd = unsafe {
        libc::syscall(
            libc::SYS_openat2,
            dir.as_raw_fd(),
            name.as_ptr(),
            std::ptr::addr_of!(how),
            std::mem::size_of::<libc::open_how>(),
        )
    };
    if fd < 0 {
        return Err(std::io::Error::last_os_error()
            .raw_os_error()
            .unwrap_or(libc::ENOENT));
    }
    // SAFETY: fd is a fresh descriptor the OwnedFd takes sole ownership of.
    Ok(std::fs::File::from(unsafe {
        OwnedFd::from_raw_fd(fd as libc::c_int)
    }))
}

/// [`ProcDir`] for the caller, `None` where its root holds no `/proc` that walk reaches, and
/// [`Unread`] where this process could not tell.
///
/// Confined to the cage's root, because a `/proc` that is a link with an absolute target would take
/// this process's own walk to the host's `/proc` — a procfs, which the cage's own walk of the same
/// name never reaches. Asked of one descriptor, so the identity and the kind are of one directory.
pub(super) fn cage_proc(pid: u32) -> Result<Option<ProcDir>, Unread> {
    use std::os::fd::{AsFd, FromRawFd, OwnedFd};
    use std::os::unix::fs::MetadataExt;
    let fd = match super::open_lens::probe_in_cage_root(pid, Path::new("/proc")) {
        Ok(fd) => fd,
        Err(e) if unread(e) => return Err(Unread),
        Err(_) => return Ok(None),
    };
    // SAFETY: fd is a fresh owned descriptor; the OwnedFd takes sole ownership and closes it.
    let dir = std::fs::File::from(unsafe { OwnedFd::from_raw_fd(fd) });
    let meta = dir.metadata().map_err(|_| Unread)?;
    let procfs = crate::storage::fs_magic_of(dir.as_fd()).ok_or(Unread)? == PROC_SUPER_MAGIC;
    Ok(Some(ProcDir {
        dir,
        dev: meta.dev(),
        ino: meta.ino(),
        procfs,
    }))
}

/// Where a walk of `before` stands ([`Standing`]) when it meets `component`, `proc_dir` being
/// the cage's `/proc`.
///
/// At the cage's `/proc` where the text says it: an absolute path whose components up to there are
/// `proc` alone, read the way the kernel walks them ([`next_component`]). Otherwise asked of the
/// walk: the directory `before` reaches has to be the cage's `/proc`, by device and inode. That
/// directory rather than any root of a procfs, because a component the cage chose can be a link
/// with an absolute target, which takes this process's walk to its own root, and from there to the
/// host's `/proc` — a place the cage's own walk of the same text does not reach.
///
/// Either way the component names the caller only where that `/proc` is a procfs. A cage able to
/// mount can cover it with a filesystem of its own, where `self` is any name the cage chose and
/// `<pid>/fd/<n>` any link: read as the caller's entry, the path would be walked by this process
/// through links the cage planted, while the cage's own kernel walks the text as written. A
/// `/proc` its root does not reach answers the same: `self` names nothing there either.
///
/// And only where the component, looked up in the directory the walk stands in, is the procfs's
/// own link. A mount can stand on a link (`open_tree` and `move_mount` put one there), and the
/// cage's kernel then follows what the cage mounted, not the link that names the caller.
///
/// A walk of `before` that failed for a reason about this process ([`Unread`]) has not found the
/// cage's `/proc` absent there, and leaves the component undecided.
pub(super) fn standing(
    pid: u32,
    dirfd: libc::c_int,
    before: &str,
    component: &str,
    proc_dir: Option<&ProcDir>,
) -> Standing {
    use std::os::fd::AsFd as _;
    use std::os::unix::fs::MetadataExt;
    let spelled_at_proc = before.starts_with('/') && {
        let (first, after) = next_component(before);
        first == "proc" && next_component(after).0.is_empty()
    };
    // The directory the walk stands in, held, so the component is looked up where it was found.
    let walked = match (!spelled_at_proc)
        .then(|| super::open_lens::open_probe(&walked_from(pid, dirfd, before)))
    {
        Some(Err(e)) if unread(e) => return Standing::Unwalked,
        walked => walked.and_then(Result::ok),
    };
    let walked = walked.filter(|dir| {
        proc_dir.is_some_and(|proc_dir| {
            dir.metadata()
                .is_ok_and(|m| (m.dev(), m.ino()) == (proc_dir.dev, proc_dir.ino))
        })
    });
    if !spelled_at_proc && walked.is_none() {
        return Standing::Elsewhere;
    }
    let Some(proc_dir) = proc_dir.filter(|proc_dir| proc_dir.procfs) else {
        return Standing::Covered;
    };
    let dir = walked
        .as_ref()
        .map_or(proc_dir.dir.as_fd(), |dir| dir.as_fd());
    match on_this_mount(dir, component, libc::O_PATH | libc::O_NOFOLLOW) {
        Ok(_) => Standing::Entry,
        Err(_) => Standing::Mounted,
    }
}

/// The first component of `path` and what follows it, past any empty or `.` components ahead of it.
fn next_component(mut path: &str) -> (&str, &str) {
    loop {
        path = path.trim_start_matches('/');
        match path.strip_prefix('.') {
            Some(rest) if rest.is_empty() || rest.starts_with('/') => path = rest,
            _ => break,
        }
    }
    path.split_at(path.find('/').unwrap_or(path.len()))
}

/// What a cage's path names as this process has to walk it, and what the one rewrite that spelled
/// it found out about it.
///
/// One value rather than separate questions put to the path, because each question walks the text
/// ahead of a `self` component, which the cage can re-point between two walks. Facts read from one
/// walk and a path built by another could disagree: the waiver kept for the caller's own entry
/// would then apply to a path left as written — whose `self` is this process's own.
pub(super) struct CageTarget {
    /// The host-side path; see [`open_target_path`].
    pub(super) path: PathBuf,
    /// The path the caller's entry was spelled out in, as the cage's root names it: what a walk
    /// confined to that root takes. Empty where no entry was spelled out.
    in_cage: String,
    /// Whether it names the caller's own `/proc` entry, rewritten by [`cage_spelling`] — or names
    /// a `self` in a `/proc` that is not a procfs ([`Spelled::Covered`]), which this process has no
    /// walk for: `path` is then empty, and only a walk confined to the cage's root reaches it.
    pub(super) own: bool,
    /// Whether it reaches an object the caller holds through the kernel's own links alone: one of
    /// its descriptors (`fd/<n>`) or namespaces (`ns/<name>`), of the caller or of one of its
    /// threads (`task/<tid>/…`).
    ///
    /// What lets an object no mount holds — a pipe, a socket, a namespace — be served with no mount
    /// asked to vouch for it ([`super::open_lens::vouched_probe`]): the caller holds it already.
    /// Narrower than [`Self::own`] on purpose. Every other remainder behind the entry (`root/…`,
    /// `cwd/…`, `fd/<n>/…`) carries names the cage chose, and one of them that is a symlink with an
    /// absolute target takes this process's walk to its own root — `/proc/self/root/dev/fd/<n>`
    /// reaches this process's descriptor `n` through `/dev/fd`, which is `/proc/self/fd`.
    ///
    /// Read off the text, it is the shape a waiver needs, never the waiver itself: [`open_held`]
    /// has to find the kernel's own link where the text says one is.
    pub(super) held: bool,
    /// Whether it names a descriptor in the caller's **own** table: `/proc/self/fd/<n>`, the
    /// `thread-self` spelling of it, or any path [`cage_spelling`] rewrites to one of those.
    ///
    /// The one shape whose object the caller holds already, which is what lets it be opened with no
    /// mount asked to vouch for it — see [`super::exec_head`]. Every *other* remainder behind the
    /// entry (`/root/…`, `/cwd/…`, `/fd/<n>/…`) is ordinary path text the cage chose, walked like
    /// any other: a component of it that is a symlink with an absolute target re-roots the walk at
    /// the resolving process's root, and what it lands on there is not what the cage named.
    pub(super) descriptor: bool,
    /// Whether it names a `self` or `thread-self` for which the caller's number cannot be told
    /// ([`Spelled::Undecided`]): `path` is then empty, and nothing walks it — it is refused, by
    /// every reader, whether it was named outright or reached through a link.
    pub(super) undecided: bool,
}

/// [`CageTarget`] for a cage's `openat(dirfd, path, …)`.
pub(super) fn cage_target(pid: u32, dirfd: libc::c_int, path: &str) -> CageTarget {
    let nothing = |own: bool, undecided: bool| CageTarget {
        path: PathBuf::new(),
        in_cage: String::new(),
        own,
        held: false,
        descriptor: false,
        undecided,
    };
    match spelled(pid, dirfd, path) {
        Spelled::Untouched => CageTarget {
            path: walked_from(pid, dirfd, path),
            ..nothing(false, false)
        },
        Spelled::Caller { path: named, rest } => CageTarget {
            descriptor: named[rest..]
                .strip_prefix("/fd/")
                .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit())),
            held: names_a_held_object(&named[rest..]),
            path: walked_from(pid, dirfd, &named),
            in_cage: named,
            own: true,
            undecided: false,
        },
        Spelled::Unnamed => nothing(false, false),
        Spelled::Undecided => nothing(false, true),
        Spelled::Covered => nothing(true, false),
    }
}

/// The object a [`CageTarget::held`] target names, opened through the cage's own walk, or `None`
/// where that walk does not end on one of the kernel's own links.
///
/// The text says `fd/<n>`; what stands there is the cage's to choose wherever a filesystem of its
/// own covers the entry or its `fd` directory, and a link it planted there with an absolute target
/// would take this process's walk to its own root — to one of this process's descriptors, handed
/// over as if the caller held it. So the directory holding the last component is reached by the
/// walk confined to the cage's root, the link in it has to be an inode of a procfs, and it is
/// followed from that directory, never walked again from the top. Where `openat2` is missing the
/// walk cannot be confined, and no waiver is given.
///
/// The directory of a caller that is not dumpable is one this supervisor reaches and may not enter.
/// Where it is a procfs's and the target is one of the caller's own descriptors, a copy of that
/// descriptor answers in place of the link ([`ask_of_held`]): it is what the caller holds.
pub(super) fn open_held(pid: u32, target: &CageTarget) -> Option<std::fs::File> {
    use std::os::fd::{AsFd, AsRawFd, FromRawFd, OwnedFd};
    if !target.held {
        return None;
    }
    let named = target.in_cage.as_str();
    let at = named.trim_end_matches('/').rfind('/')?;
    let (parent, last) = (&named[..at.max(1)], &named[at + 1..]);
    let fd = super::open_lens::probe_in_cage_root(pid, Path::new(parent)).ok()?;
    // SAFETY: fd is a fresh owned descriptor; the OwnedFd takes sole ownership and closes it.
    let dir = unsafe { OwnedFd::from_raw_fd(fd) };
    let number: Option<libc::c_int> = last.parse().ok();
    let last = std::ffi::CString::new(last).ok()?;
    let open = |flags: libc::c_int| {
        // SAFETY: dir is a live descriptor and last a live NUL-terminated name.
        let fd = unsafe { libc::openat(dir.as_raw_fd(), last.as_ptr(), flags | libc::O_CLOEXEC) };
        // SAFETY: fd, when not negative, is a fresh descriptor the OwnedFd takes sole ownership of.
        (fd >= 0).then(|| unsafe { OwnedFd::from_raw_fd(fd) })
    };
    let Some(link) = open(libc::O_PATH | libc::O_NOFOLLOW) else {
        let refused = std::io::Error::last_os_error().raw_os_error() == Some(libc::EACCES);
        let own = target.descriptor
            && refused
            && crate::storage::fs_magic_of(dir.as_fd()) == Some(PROC_SUPER_MAGIC);
        return number
            .filter(|_| own)
            .and_then(|n| ask_of_held(pid, n, super::open_lens::open_probe).ok());
    };
    if crate::storage::fs_magic_of(link.as_fd())? != PROC_SUPER_MAGIC {
        return None;
    }
    open(libc::O_PATH).map(std::fs::File::from)
}

/// Whether `rest`, what follows the caller's entry, is one of the kernel's own links to an object
/// the caller holds and nothing more: `fd/<n>` or `ns/<name>`, optionally under `task/<tid>`.
///
/// Read component by component ([`next_component`]), as the kernel walks it, so `fd//0` is `fd/0`.
/// `ns/..` fits the shape and names the entry itself, a directory on the cage's own `/proc`
/// mount, which the waiver changes nothing for.
fn names_a_held_object(rest: &str) -> bool {
    let numbered = |n: &str| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit());
    let (mut first, mut after) = next_component(rest);
    if first == "task" {
        let (tid, past) = next_component(after);
        if !numbered(tid) {
            return false;
        }
        (first, after) = next_component(past);
    }
    let (name, past) = next_component(after);
    let fits = match first {
        "fd" => numbered(name),
        "ns" => !name.is_empty(),
        _ => false,
    };
    fits && next_component(past).0.is_empty()
}

/// The host-side path naming what a cage's `openat(dirfd, path, …)` is about to open.
///
/// The supervisor runs outside the cage's mount namespace, so a path the cage wrote means something
/// else — or nothing — applied to the host root. Every form is therefore resolved through the
/// target's own `/proc` links, which the kernel resolves in *the target's* namespace:
///
/// - an absolute path, through `/proc/<pid>/root`;
/// - a relative path against `AT_FDCWD`, through `/proc/<pid>/cwd`;
/// - a relative path against a directory descriptor, through `/proc/<pid>/fd/<dirfd>`.
///
/// Concatenated rather than [`PathBuf::push`]ed, because pushing an absolute path *replaces* the
/// prefix — which would silently turn a cage path into the supervisor's own view of it.
///
/// `self` and `thread-self` are named outright first ([`cage_spelling`]): they mean the caller,
/// and mean it only to whoever resolves them, so a walk from here would resolve them to this
/// process. A path naming one for a caller whose ids cannot be read yields an empty path, which
/// opens nothing.
///
/// A construction, not a resolution: the one question it puts to the filesystem is where the walk
/// stands when it meets one of those two components. Whether the result resolves, and to what, is
/// what the caller's `open` finds out. Like [`super::target::read_exec_path`], nothing here closes
/// the TOCTOU window on an *allow* — the path can be re-pointed after it is read, which is why only
/// a refusal is sound (module header).
pub(super) fn open_target_path(pid: u32, dirfd: libc::c_int, path: &str) -> PathBuf {
    cage_target(pid, dirfd, path).path
}

/// `path` as written, prefixed with the `/proc` link of the base it is walked from.
fn walked_from(pid: u32, dirfd: libc::c_int, path: &str) -> PathBuf {
    if path.starts_with('/') {
        return PathBuf::from(format!("/proc/{pid}/root{path}"));
    }
    let base = if dirfd == libc::AT_FDCWD {
        format!("/proc/{pid}/cwd")
    } else {
        format!("/proc/{pid}/fd/{dirfd}")
    };
    // A relative path is joined normally: it cannot take over the prefix.
    PathBuf::from(base).join(path)
}

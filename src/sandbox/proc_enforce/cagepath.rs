//! What host path names the object a cage's syscall named.
//!
//! Resolution through `/proc/<pid>/root`, `/cwd` and `/fd/<n>`; the `self` / `thread-self`
//! rewrite; the `/dev/stdout`-class link chase; and the two `/proc/<pid>/status` parsers those
//! need. One question answered in one place, touching neither policy nor the content lens.

use std::borrow::Cow;
use std::path::{Path, PathBuf};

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
pub(super) fn splice_first_link(pid: u32, dirfd: libc::c_int, path: &str) -> Option<String> {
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
        let mut target = target.into_os_string().into_string().ok()?;
        if target.starts_with('/') {
            // A link that read a moment ago and not now is one the search cannot vouch for, so it
            // gives up rather than step over a link it knows nothing about.
            match link_text_off_procfs(&spelled)? {
                LinkText::Procfs => continue,
                LinkText::Text(text) => target = text,
            }
        }
        if target.starts_with('/') {
            return Some(format!("{target}{}", &path[cut..]));
        }
        if !target
            .split('/')
            .any(|component| matches!(component, "self" | "thread-self"))
        {
            return None;
        }
        let holder = &path[..path[..cut].rfind('/').map_or(0, |at| at + 1)];
        return Some(format!("{holder}{target}{}", &path[cut..]));
    }
    None
}

/// The superblock magic of a procfs.
const PROC_SUPER_MAGIC: u32 = 0x9fa0;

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
    use std::os::fd::{AsFd as _, AsRawFd as _, FromRawFd as _, OwnedFd};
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
    String::from_utf8(text).ok().map(LinkText::Text)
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
/// no longer carries in its text.
pub(super) fn proc_self_behind_a_link(
    pid: u32,
    dirfd: libc::c_int,
    path: &str,
) -> Option<CageTarget> {
    let mut here = splice_first_link(pid, dirfd, path)?;
    for _ in 0..40 {
        let target = cage_target(pid, dirfd, &here);
        if target.own {
            return Some(target);
        }
        here = splice_first_link(pid, dirfd, &here)?;
    }
    None
}

/// The caller's own numbers as its **cage** spells them.
///
/// `status` lists a task's id in each pid namespace it belongs to, outermost first, so the last
/// field is the one the cage's own `/proc` uses. Both are needed: `self` names the thread group and
/// `thread-self` names the thread inside it.
pub(super) fn caller_ids_in_cage(pid: u32) -> Option<(u32, u32)> {
    innermost_ids(&std::fs::read_to_string(format!("/proc/{pid}/status")).ok()?)
}

/// The umask the caller creates files under, as its own `status` reports it.
pub(super) fn caller_umask(pid: u32) -> Option<u32> {
    umask_of(&std::fs::read_to_string(format!("/proc/{pid}/status")).ok()?)
}

/// The `Umask` line of a `status` file, read as the octal it is written in.
///
/// Apart from the read so the parse can be pinned on a literal, like [`innermost_ids`] next door.
/// A value outside the permission bits is no umask the kernel writes, and answers nothing.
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

/// The innermost `NStgid`/`NSpid` a `status` file carries.
///
/// Apart from the read so that the shape it parses can be pinned on a literal. The line a cage
/// produces carries two numbers and the file this process reads carries one, so the case that
/// matters here is the one a host cannot show by reading its own.
pub(super) fn innermost_ids(status: &str) -> Option<(u32, u32)> {
    let innermost = |field: &str| -> Option<u32> {
        status
            .lines()
            .find_map(|line| line.strip_prefix(field))?
            .split_whitespace()
            .next_back()?
            .parse()
            .ok()
    };
    Some((innermost("NStgid:")?, innermost("NSpid:")?))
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
        format!("/proc/{pid}/cwd")
    } else {
        format!("/proc/{pid}/fd/{dirfd}")
    };
    let base = std::fs::read_link(base)
        .ok()?
        .into_os_string()
        .into_string()
        .ok()?;
    if !base.starts_with('/') || base.ends_with(" (deleted)") {
        return None;
    }
    Some(Cow::Owned(format!("{}/{path}", base.trim_end_matches('/'))))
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
/// comes back where it names neither, and `None` where it names one of them but the caller's ids
/// cannot be read: left as written, such a path would be resolved against whoever walks it — the
/// supervisor — so it names nothing instead. It comes back as written, too, where the `/proc` it
/// names one in is not a procfs: the walk it is spelled for is confined to the cage's root, which
/// resolves whatever the cage put there as its own kernel does.
pub(super) fn cage_spelling(pid: u32, dirfd: libc::c_int, path: &str) -> Option<Cow<'_, str>> {
    match spelled(pid, dirfd, path) {
        Spelled::Untouched => Some(Cow::Borrowed(path)),
        Spelled::Caller { path, .. } => Some(Cow::Owned(path)),
        Spelled::Unnamed => None,
        // As written: the walk this spelling is for is confined to the cage's root, which resolves
        // whatever the cage put at `/proc` as its own kernel does.
        Spelled::Covered => Some(Cow::Borrowed(path)),
    }
}

/// What [`spelled`] made of a path.
enum Spelled {
    /// No component of it names the caller's entry.
    Untouched,
    /// One does: the path with the caller named outright, and where what follows the last entry
    /// named begins in it.
    Caller { path: String, rest: usize },
    /// One does, and the caller's ids could not be read to name it with.
    Unnamed,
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
    let mut proc_dir = None;
    while let Some((start, end, thread)) = next_entry_component(&here, from) {
        let standing = standing(pid, dirfd, &here[..start], &mut proc_dir);
        if matches!(standing, Standing::Elsewhere) {
            from = end;
            continue;
        }
        let Some((tgid, tid)) = ids.or_else(|| caller_ids_in_cage(pid)) else {
            return Spelled::Unnamed;
        };
        if matches!(standing, Standing::Covered) {
            return Spelled::Covered;
        }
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
enum Standing {
    /// Anywhere but the cage's `/proc`: the component is an ordinary name.
    Elsewhere,
    /// At the cage's `/proc`, a procfs, where the component names the caller's entry.
    Entry,
    /// At the cage's `/proc`, which is not a procfs ([`Spelled::Covered`]).
    Covered,
}

/// The cage's `/proc` as a walk confined to its root reaches it: device, inode, and whether it is
/// a procfs.
#[derive(Clone, Copy)]
struct ProcDir {
    dev: u64,
    ino: u64,
    procfs: bool,
}

/// [`ProcDir`] for the caller, or `None` where its root holds no `/proc` that walk reaches.
///
/// Confined to the cage's root, because a `/proc` that is a link with an absolute target would take
/// this process's own walk to the host's `/proc` — a procfs, which the cage's own walk of the same
/// name never reaches. Asked of one descriptor, so the identity and the kind are of one directory.
fn cage_proc(pid: u32) -> Option<ProcDir> {
    use std::os::fd::{AsFd, FromRawFd, OwnedFd};
    use std::os::unix::fs::MetadataExt;
    let fd = super::open_lens::probe_in_cage_root(pid, Path::new("/proc")).ok()?;
    // SAFETY: fd is a fresh owned descriptor; the OwnedFd takes sole ownership and closes it.
    let dir = std::fs::File::from(unsafe { OwnedFd::from_raw_fd(fd) });
    let meta = dir.metadata().ok()?;
    Some(ProcDir {
        dev: meta.dev(),
        ino: meta.ino(),
        procfs: crate::storage::fs_magic_of(dir.as_fd())? == PROC_SUPER_MAGIC,
    })
}

/// Where a walk of `before` stands ([`Standing`]), with the cage's `/proc` read at most once per
/// path into `proc_dir`.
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
fn standing(
    pid: u32,
    dirfd: libc::c_int,
    before: &str,
    proc_dir: &mut Option<Option<ProcDir>>,
) -> Standing {
    use std::os::unix::fs::MetadataExt;
    let proc_dir = *proc_dir.get_or_insert_with(|| cage_proc(pid));
    let spelled_at_proc = before.starts_with('/') && {
        let (first, after) = next_component(before);
        first == "proc" && next_component(after).0.is_empty()
    };
    let at_proc = spelled_at_proc
        || proc_dir.is_some_and(|proc_dir| {
            std::fs::metadata(walked_from(pid, dirfd, before))
                .is_ok_and(|m| (m.dev(), m.ino()) == (proc_dir.dev, proc_dir.ino))
        });
    match proc_dir {
        _ if !at_proc => Standing::Elsewhere,
        Some(ProcDir { procfs: true, .. }) => Standing::Entry,
        _ => Standing::Covered,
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
}

/// [`CageTarget`] for a cage's `openat(dirfd, path, …)`.
pub(super) fn cage_target(pid: u32, dirfd: libc::c_int, path: &str) -> CageTarget {
    match spelled(pid, dirfd, path) {
        Spelled::Untouched => CageTarget {
            path: walked_from(pid, dirfd, path),
            in_cage: String::new(),
            own: false,
            held: false,
            descriptor: false,
        },
        Spelled::Caller { path: named, rest } => CageTarget {
            descriptor: named[rest..]
                .strip_prefix("/fd/")
                .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit())),
            held: names_a_held_object(&named[rest..]),
            path: walked_from(pid, dirfd, &named),
            in_cage: named,
            own: true,
        },
        Spelled::Unnamed => CageTarget {
            path: PathBuf::new(),
            in_cage: String::new(),
            own: false,
            held: false,
            descriptor: false,
        },
        Spelled::Covered => CageTarget {
            path: PathBuf::new(),
            in_cage: String::new(),
            own: true,
            held: false,
            descriptor: false,
        },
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
    let last = std::ffi::CString::new(last).ok()?;
    let open = |flags: libc::c_int| {
        // SAFETY: dir is a live descriptor and last a live NUL-terminated name.
        let fd = unsafe { libc::openat(dir.as_raw_fd(), last.as_ptr(), flags | libc::O_CLOEXEC) };
        // SAFETY: fd, when not negative, is a fresh descriptor the OwnedFd takes sole ownership of.
        (fd >= 0).then(|| unsafe { OwnedFd::from_raw_fd(fd) })
    };
    let link = open(libc::O_PATH | libc::O_NOFOLLOW)?;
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

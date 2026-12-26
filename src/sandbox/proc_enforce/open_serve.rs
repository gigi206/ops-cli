//! Answer an open the lens permitted — from the supervisor's own descriptor rather than by
//! letting the syscall re-resolve the path.
//!
//! This is the half that makes an allow sound, and it is mechanism rather than policy: it decides
//! nothing about content, only how a verdict already formed is delivered to the cage.

use std::io;
use std::os::fd::{AsFd as _, AsRawFd as _};
use std::time::Duration;

use super::cagepath::{
    CGROUP_SUPER_MAGIC, CGROUP2_SUPER_MAGIC, PROC_SUPER_MAGIC, caller_umask, open_target_path,
};
use super::notify::{notif_id_valid, notif_of, respond_errno, respond_with_fd};
use super::open_lens::{OpenLens, ends_on_a_link, errno_describes_the_file, vouched_probe};
use super::target::{open_flags, open_mode, open_resolve};

/// The character devices whose descriptor belongs to whichever process opened them, by number:
///
/// - `/dev/tty`, the opener's own terminal (`tty(4)`);
/// - `/dev/net/tun`, bound to the opener's network: a descriptor opened on the host attaches to a
///   tunnel of the host's that belongs to the user, which the cage's network does not have;
/// - `/dev/fuse`, which mounts in the opener's user namespace and in no other.
const OPENERS_DEVICES: [u64; 3] = [
    libc::makedev(5, 0),
    libc::makedev(10, 200),
    libc::makedev(10, 229),
];

/// Whether `meta` is of a device in [`OPENERS_DEVICES`].
pub(super) fn is_the_openers_device(meta: &std::fs::Metadata) -> bool {
    use std::os::unix::fs::{FileTypeExt as _, MetadataExt as _};
    meta.file_type().is_char_device() && OPENERS_DEVICES.contains(&meta.rdev())
}

/// Serve one allowed open from the descriptor the supervisor already holds, rather than letting the
/// syscall run again.
///
/// This is the whole point of the lens being sound on an *allow*. The verdict was formed against the
/// inode behind `probe`; reopening through `/proc/self/fd/<probe>` reaches that same inode without
/// walking a path, so the descriptor the cage receives is definitionally the one that was examined.
/// A `CONTINUE` answer would instead re-run the syscall from its arguments, and a sibling thread is
/// free to have rewritten them meanwhile.
///
/// Serving carries no authority the cage did not have: the probe was taken through
/// `/proc/<pid>/root` and then vouched for by [`vouched_probe`], so it sits on the cage's own
/// mounts, and a read-only bind refuses a write reopen with `EROFS` exactly as it would have refused
/// the cage. The prefix alone does not carry that far — a symlink target beginning with `/` restarts
/// the walk at this process's root — which is what the vouching is for.
///
/// That holds for an object whose open gives the same thing to everyone the permissions let through.
/// Three kinds answer for whoever opens them, whatever mount they sit on, and are not served: the
/// files of a procfs, those of a cgroup hierarchy, and the devices of [`OPENERS_DEVICES`].
///
/// Returns `false` when the call cannot be served this way, leaving the caller to answer `CONTINUE`
/// — which is the pre-existing behaviour, and with it the pre-existing race.
pub(super) fn serve_open(
    notif_fd: libc::c_int,
    req: &libc::seccomp_notif,
    dirfd: libc::c_int,
    path: &str,
    probe: Option<std::fs::File>,
) -> bool {
    let Some(probe) = probe else { return false };
    // What stands under `/proc` is answered for whoever opens it. A process's memory is given to
    // one the kernel lets trace it, and this supervisor, an ancestor of the whole cage, is let
    // where the process's neighbour is not; `/proc/sys/net` holds the settings of the opener's own
    // network, which here is the host's; and `uid_map` is written from the opener's own user
    // namespace. Served from here, the cage would be handed an access it was refused, or read the
    // host's answer in place of its own. So the call runs in the cage.
    //
    // Told by the filesystem the probe landed on and never by the name, which can be a link of the
    // project's or be walked from a directory already held. A link of the kernel's own there
    // (`/proc/self/fd/<n>`, `cwd`, `root`) lands on what it leads to, off a procfs, and is served
    // like any other. Whatever the flags ask: a directory lists what its opener may see, and one
    // held through `O_PATH` is where the next walk starts.
    //
    // A file of a cgroup hierarchy is the same: the kernel moves a process, or refuses to, by the
    // identity and the cgroup namespace its `cgroup.procs` was opened under.
    //
    // The answer is `CONTINUE`, with the second walk of the path that comes with it: the window a
    // caller already opens by setting a `resolve` bit on an `openat2`, below, and no wider.
    if matches!(
        crate::storage::fs_magic_of(probe.as_fd()),
        Some(PROC_SUPER_MAGIC | CGROUP_SUPER_MAGIC | CGROUP2_SUPER_MAGIC)
    ) {
        return false;
    }
    let Some(flags) = open_flags(
        req.pid,
        req.data.nr,
        &req.data.args,
        notif_of(notif_fd, req.id),
    ) else {
        return false;
    };
    let flags = flags as libc::c_int;
    // `O_TMPFILE` names a directory and asks for a new unnamed inode under it. There is no existing
    // file to serve, and the probe is not it.
    if flags & libc::O_TMPFILE == libc::O_TMPFILE {
        return false;
    }
    // Asked to create and to open a directory at once, the kernel opens nothing, whatever is there,
    // and the errno it says so with is its own.
    let created_directory = libc::O_CREAT | libc::O_DIRECTORY;
    if flags & (created_directory | libc::O_PATH) == created_directory {
        return false;
    }
    // An `openat2` may ask for a stricter walk than the one this supervisor performed: the probe
    // follows symlinks on purpose (a scan that stopped at a link would be walked around with one
    // `ln -s`), so serving from it would hand a caller that asked for `RESOLVE_NO_SYMLINKS` the
    // descriptor its own restriction was meant to refuse. The verdict is unaffected — the lens
    // judged the resolved target either way, and this is only reached for an open it permitted —
    // but a program inside the cage that hardened its own path walk must not have that hardening
    // quietly removed by being supervised. So the call is declined here and answered `CONTINUE`,
    // which runs the real `openat2` with the real `resolve` semantics; it joins the other flags
    // that cannot be carried onto a descriptor.
    //
    // What that costs, stated because the caller chooses it rather than merely encountering it: any
    // non-zero `resolve` word takes this branch, so a program in the cage that sets a bit costing it
    // nothing -- `RESOLVE_NO_MAGICLINKS` on a program that opens no magic link -- routes every one
    // of its opens back to `CONTINUE`, and with them back to the re-resolution that serving exists
    // to remove. The verdict still holds: a denied path is denied here, and only a permitted one
    // reaches this line. What is reachable is the window after an allow, where the path the lens
    // judged is walked a second time by the kernel and a sibling thread may have moved it.
    //
    // Left as it is, with the two alternatives named because neither is free. Refusing instead of
    // continuing would deny the hardened program the call it was entitled to, punishing the defence
    // this branch exists to preserve. Serving it properly means re-taking the probe with the
    // caller's own `resolve` word -- an `openat2` anchored by `RESOLVE_IN_ROOT` on a dirfd for
    // `/proc/<pid>/root`, which would also subsume what [`vouched_probe`] checks by hand -- and that
    // is a rewrite of the probe on the enforcement path, verifiable only where a cage can actually
    // run. The trigger to do it is a launch that needs `openat2` opens served rather than continued,
    // measured on a host that can run the cage: until then this is a window the supervisor narrows
    // for `open`/`openat` and does not narrow for a caller that asks the kernel for a stricter walk.
    //
    // `creat(path, mode)` is the third form with no `resolve` word of its own -- it is `open` with
    // its flags fixed -- and [`open_resolve`] answers `Some(0)` for it alongside the other two.
    // Without that arm, every `creat` of a file the lens had already examined read as a call whose
    // restrictions could not be established, fell back to `CONTINUE` and re-ran from its arguments,
    // which is the window serving exists to close.
    if open_resolve(
        req.pid,
        req.data.nr,
        &req.data.args,
        notif_of(notif_fd, req.id),
    ) != Some(0)
    {
        return false;
    }
    // The file exists — holding a descriptor on it is the proof — so `O_CREAT|O_EXCL` is precisely
    // the case the caller asked to be told about, and the errno it expects is the sound answer.
    if flags & libc::O_CREAT != 0 && flags & libc::O_EXCL != 0 {
        respond_errno(notif_fd, req.id, libc::EEXIST);
        return true;
    }
    // `O_NOFOLLOW` asks to fail when the final component is a symlink. The probe followed links on
    // purpose (a scan that stopped at the link would be walked around with one `ln -s`), and
    // `/proc/self/fd/<n>` is itself a link, so the flag cannot ride into the reopen. It is decided
    // here instead, against the same path, and answered the way the kernel would have.
    //
    // The final component's **type** is what settles it ([`ends_on_a_link`]). Asking instead whether
    // an `O_PATH | O_NOFOLLOW` open fails answers nothing: `open(2)` is explicit that the pair
    // *succeeds* on a symlink and hands back a descriptor referring to the link itself, so the one
    // case this guard exists to catch took the success path and the cage was served the probe —
    // which names the link's target. A program that opened its own log with `O_NOFOLLOW`, the
    // standard defence against having a file swapped for a link, had that defence removed by being
    // supervised. It is the same rule the `openat2` `resolve` check above states: a program that
    // hardened its own path walk must not have the hardening quietly dropped.
    //
    // Re-walking the path is a second resolution, and the cage may have moved it since. The two
    // outcomes of losing that race are a spurious `ELOOP` and serving the inode that was scanned —
    // never an open the lens did not examine, which is the property being defended.
    if flags & libc::O_NOFOLLOW != 0 {
        // Except with `O_PATH`, where the pair is not a refusal at all: the kernel answers it with a
        // descriptor for the link itself, which is neither `ELOOP` nor the inode the probe holds. It
        // joins the flags that cannot be carried onto a descriptor, and the real call runs.
        if flags & libc::O_PATH != 0 {
            return false;
        }
        match ends_on_a_link(req.pid, dirfd, path) {
            Ok(true) => {
                respond_errno(notif_fd, req.id, libc::ELOOP);
                return true;
            }
            Ok(false) => {}
            // The path no longer resolves from here — the race above, when the cage moved it since
            // the probe. An errno about the file (`ENOENT`, `EACCES`) is then the one the cage's own
            // walk would meet; anything else is answered `ELOOP`, the stricter of the two. Neither
            // serves an inode this call did not establish.
            Err(e) => {
                let errno = if errno_describes_the_file(e) {
                    e
                } else {
                    libc::ELOOP
                };
                respond_errno(notif_fd, req.id, errno);
                return true;
            }
        }
    }
    // `O_CREAT` on a file that exists is a no-op, and `O_NOFOLLOW` has just been answered. Our own
    // descriptor is always close-on-exec; what the *cage's* copy carries is set on the response.
    let reopen = (flags & !libc::O_CREAT & !libc::O_NOFOLLOW) | libc::O_CLOEXEC;
    let cloexec = flags & libc::O_CLOEXEC != 0;

    use std::os::unix::fs::FileTypeExt;
    let Ok(meta) = probe.metadata() else {
        return false;
    };
    let kind = meta.file_type();

    // `O_PATH` opens nothing: it hands back a descriptor naming the inode, whatever its type, and
    // never waits. So none of the type-specific answers below applies to it, and the reopen carries
    // the flag as the cage asked.
    let o_path = flags & libc::O_PATH != 0;

    // The kernel creates no directory by this flag, and says so of one that is there.
    if meta.is_dir() && !o_path && flags & libc::O_CREAT != 0 {
        respond_errno(notif_fd, req.id, libc::EISDIR);
        return true;
    }

    // `/dev/tty` is no file of its own: opening it reaches the controlling terminal of whoever
    // opens it. Reopened here, that is the terminal sbx was launched from, which the cage runs in a
    // session of its own to be kept away from: the descriptor handed over would let it read what is
    // typed there and write to it. So the call runs in the cage, where the kernel answers it with
    // the cage's own terminal, or with `ENXIO` where it has none. The others of its kind are the
    // opener's for reasons of their own ([`OPENERS_DEVICES`]).
    //
    // Told by the device number, so the name it was reached under does not matter. The answer is
    // `CONTINUE`, with the second walk of the path that comes with it: the window a caller already
    // opens by setting a `resolve` bit on an `openat2`, above, and no wider than that one.
    if !o_path && is_the_openers_device(&meta) {
        return false;
    }

    // A socket inode cannot be opened at all: measured, `open` on one returns `ENXIO` whatever the
    // access mode. Answering it here is both the truthful reply and one less door, since no reopen
    // has to be attempted to know it.
    if kind.is_socket() && !o_path {
        respond_errno(notif_fd, req.id, libc::ENXIO);
        return true;
    }

    // A FIFO is the one type whose open blocks by design, and the direction decides how. Measured
    // on a pipe with no peer at all, which is what the first reading of it got wrong: a probe left
    // waiting in one direction counts as a peer for the other, and made the write side look
    // instantaneous.
    //
    // - `O_RDWR` never blocks, so it is served here like any other.
    // - `O_WRONLY` blocks for a reader — so a retry loop is *faithful* (the caller does wait for a
    //   reader) and bounded (it gives up when the notification stops being valid, which is when the
    //   target is gone).
    // - `O_RDONLY` blocks for a writer, and only a blocking open is faithful there: a retry loop
    //   would drift, letting the caller past and turning its first `read` into an EOF where the
    //   open should still have been waiting.
    //
    // A caller that passed `O_NONBLOCK` asked for none of that waiting and is served below like any
    // other open: the reopen carries the flag, so the kernel gives the same immediate answer the
    // cage would have had — `ENXIO` on the write side with no reader, which
    // [`errno_describes_the_file`] reports, and success on the read side. Parking such a call
    // instead held a non-blocking probe in `open` until a reader happened to arrive, and then
    // handed over a description with the flag cleared.
    if kind.is_fifo()
        && !o_path
        && flags & libc::O_ACCMODE != libc::O_RDWR
        && flags & libc::O_NONBLOCK == 0
    {
        return park_open(notif_fd, req.id, probe, reopen, cloexec);
    }

    // A character or block device may wait on the hardware behind it (a serial line waiting for
    // carrier). `O_NONBLOCK` is the standard way to open one without hanging on that, and clearing
    // it afterwards restores what the caller asked for on the description it receives.
    let nonblock_dance = (kind.is_char_device() || kind.is_block_device())
        && !o_path
        && flags & libc::O_NONBLOCK == 0;
    let attempt = if nonblock_dance {
        reopen | libc::O_NONBLOCK
    } else {
        reopen
    };
    let served = reopen_probe(&probe, attempt);
    if served < 0 {
        // Whose failure is it? An errno about the *file* is one the cage would have met itself,
        // reopening the same inode on the same mounts under the same identity, so it is the answer
        // and the path is not walked again. An errno about the *opener* — this process out of
        // descriptors, the machine out of memory — says nothing about the cage, and inventing it
        // would fail an open that had every right to succeed. Only those fall back, and with them
        // the race, for a window the cage cannot arrange from inside.
        let e = io::Error::last_os_error().raw_os_error().unwrap_or(0);
        if errno_describes_the_file(e) {
            respond_errno(notif_fd, req.id, e);
            return true;
        }
        return false;
    }
    // A description left non-blocking is not what the caller asked for, so one whose flag cannot
    // be cleared is not served.
    if nonblock_dance && !clear_nonblock(served) {
        // SAFETY: served is this call's own descriptor, closed exactly once.
        unsafe { libc::close(served) };
        return false;
    }
    let ok = respond_with_fd(notif_fd, req.id, served, cloexec);
    // SAFETY: served is a fresh owned descriptor; the kernel copied it into the target if it took
    // it at all, and either way this side is done with it.
    unsafe { libc::close(served) };
    ok
}

/// What came of trying to make the file an open named and the probe could not find.
pub(super) enum Creation {
    /// The file was made and its descriptor handed over; the notification is answered.
    Served,
    /// The name is there after all — put there by someone else while this was being decided — so
    /// the ordinary decision applies to it.
    Exists,
    /// The file was made, could not be handed over, and has been taken away again, leaving the
    /// name as the open found it. Nothing was answered, and the real syscall has to run.
    Unmade,
    /// The open asked for a stricter path walk than this supervisor performs. Nothing was made and
    /// nothing was answered, and the real syscall has to run.
    Restricted,
    /// Nothing was made, for a reason that is the file's own and not this supervisor's: the errno the
    /// kernel would have given the cage. Nothing was answered.
    Refused(libc::c_int),
    /// Nothing was made, and nothing was answered.
    Declined,
}

/// Make, on the cage's behalf, the file its open named and the supervisor's probe could not find.
///
/// The probe that examines a path opens it `O_PATH`, which creates nothing — so a name that is not
/// there yet makes it fail, and the `ENOENT` it met is not the answer to an open carrying `O_CREAT`.
/// Measured against a control arm, that left a cage under `[fs] scan` unable to write a single new
/// file, which is most of what a build does.
///
/// Answering `CONTINUE` would be worse than the failure it fixes. Naming a file that is not there is
/// something a cage can do whenever it likes, so that answer would be a trigger in its hands — and
/// behind the answer sits the re-resolution a re-pointed path walks through. One open gets it all
/// the same ([`Creation::Restricted`]): an `openat2` that restricts its own path walk, which only
/// the kernel performs as asked, and which is left to it when the file is there too.
///
/// So the file is made here, inside a directory this supervisor has vouched for by the same walk a
/// read goes through, and the descriptor is handed over. `O_EXCL` is added whether or not the cage
/// asked for it: it is what makes the served descriptor certainly empty, and an empty file certainly
/// carries no content a scan has not examined. Its `EEXIST` says the name appeared while this was
/// being decided, and such a file belongs to the ordinary decision rather than to this path.
///
/// A name that is a dangling symlink also answers `EEXIST`, so it takes the ordinary decision too
/// and is reported absent. The cage's own open would have created the link's target instead; making
/// it here would mean resolving that target on the cage's behalf, which is the walk this module
/// declines to make on anything it has not vouched for.
pub(super) fn serve_creation(
    notif_fd: libc::c_int,
    req: &libc::seccomp_notif,
    lens: &OpenLens,
    dirfd: libc::c_int,
    path: &str,
) -> Creation {
    use std::os::unix::io::FromRawFd;
    let (Some(flags), Some(mode)) = (
        open_flags(
            req.pid,
            req.data.nr,
            &req.data.args,
            notif_of(notif_fd, req.id),
        ),
        open_mode(
            req.pid,
            req.data.nr,
            &req.data.args,
            notif_of(notif_fd, req.id),
        ),
    ) else {
        return Creation::Declined;
    };
    let flags = flags as libc::c_int;
    // The kernel ignores `O_CREAT` under `O_PATH`: measured, such an open of a missing name fails
    // with `ENOENT` and makes nothing. Declined, so the probe's `ENOENT` is the answer here too.
    if flags & libc::O_CREAT == 0 || flags & libc::O_PATH != 0 {
        return Creation::Declined;
    }
    // The rule [`serve_open`] states for a file that is there, and it holds as much for one that is
    // not: the directory below is reached by a walk that follows links and climbs through `..`, so
    // an `openat2` that forbade either would have its file made exactly where it asked not to go.
    if open_resolve(
        req.pid,
        req.data.nr,
        &req.data.args,
        notif_of(notif_fd, req.id),
    ) != Some(0)
    {
        return Creation::Restricted;
    }
    // The directory that will hold the name, and the name itself. The separator stays with the
    // directory so that `/x` asks for `/` rather than for the empty string.
    let (dir, base) = match path.rfind('/') {
        Some(cut) => (&path[..=cut], &path[cut + 1..]),
        None => (".", path),
    };
    if base.is_empty() || base == "." || base == ".." {
        return Creation::Declined;
    }
    let target = open_target_path(req.pid, dirfd, dir);
    let Ok(cdir) = std::ffi::CString::new(target.as_os_str().as_encoded_bytes()) else {
        return Creation::Declined;
    };
    // SAFETY: cdir is a live NUL-terminated path for the duration of the call.
    let parent = unsafe {
        libc::open(
            cdir.as_ptr(),
            libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    if parent < 0 {
        return Creation::Declined;
    }
    // SAFETY: parent is a fresh owned descriptor; the File takes sole ownership and closes it.
    let parent = unsafe { std::fs::File::from_raw_fd(parent) };
    // The same vouching a read gets: a directory reached through a walk that left the cage's mounts
    // is not one to create in, whatever it holds.
    // Never `own`: a file is created in a directory a mount vouches for, and no anonymous inode is
    // a directory to create in.
    let Ok(parent) = vouched_probe(lens.mounts(), req.pid, parent, false) else {
        return Creation::Declined;
    };
    let Ok(cbase) = std::ffi::CString::new(base) else {
        return Creation::Declined;
    };
    // The kernel subtracts the *creating* process's umask from the mode, and the creating process
    // here is the supervisor rather than the cage. The two part company the moment the cage sets its
    // own — which is what a script writing a key does — so the caller's is applied here instead.
    // Measured under `[fs] scan` before this: a cage asking for `0600` under `umask 077` received
    // `0664`, group-readable and group-writable.
    let Some(umask) = caller_umask(req.pid) else {
        return Creation::Declined;
    };
    // In a directory with a default ACL the kernel takes the file's permissions from the ACL and the
    // mode asked for, and no umask counts, the cage's or this process's.
    let by_acl = has_default_acl(&parent);
    let wanted = if by_acl {
        mode as libc::c_uint
    } else {
        mode as libc::c_uint & !umask
    };
    // Ours is always close-on-exec; what the cage's copy carries is set on the response.
    let asked = flags | libc::O_CREAT | libc::O_EXCL | libc::O_CLOEXEC;
    // SAFETY: parent is a live directory descriptor and cbase a live NUL-terminated name.
    let made = unsafe { libc::openat(parent.as_raw_fd(), cbase.as_ptr(), asked, wanted) };
    if made < 0 {
        let e = last_errno();
        return if e == libc::EEXIST {
            Creation::Exists
        } else {
            creation_refused(e)
        };
    }
    // The supervisor's own umask was subtracted by the kernel a moment ago, so the file may have
    // landed narrower than the cage asked. `fchmod` is not umask-governed and settles it exactly.
    // Widening rather than narrowing, and only after `O_EXCL` proved the file is this call's, so the
    // window before it is the narrower mode and never a wider one. Under a default ACL the kernel
    // has settled it already, and setting it again would undo what the ACL took away or gave.
    // A file left narrower than asked is not handed over: it is undone below like one the kernel
    // would not take.
    // SAFETY: made is a fresh owned descriptor; the File takes sole ownership and closes it.
    let made = unsafe { std::fs::File::from_raw_fd(made) };
    // SAFETY: made is this call's live descriptor, and fchmod only alters its mode bits.
    let ok = (by_acl || unsafe { libc::fchmod(made.as_raw_fd(), wanted as libc::mode_t) } == 0)
        && respond_with_fd(
            notif_fd,
            req.id,
            made.as_raw_fd(),
            flags & libc::O_CLOEXEC != 0,
        );
    if ok {
        return Creation::Served;
    }
    // The file was made but could not be handed over — the kernel has no `ADDFD_SEND`, or this one
    // notification could not take it. Leaving it there and falling into the ordinary decision was
    // the shape this had, and it answered `EEXIST` to an `O_CREAT|O_EXCL` open: the second pass
    // finds a file that is there, and `serve_open` reports the exclusivity failure the caller asked
    // to be told about — for a file the supervisor itself had just created a line earlier. The cage
    // is then told a name it holds exclusively is taken, which is the one answer it acts on.
    //
    // So the creation is undone and the syscall left to run for real. `O_EXCL` proved the file was
    // this call's when it was made, but a sibling thread of the cage may have renamed it away and
    // put something of its own under the name since, so the name is removed only while it still
    // holds the inode made here. Otherwise, or when the removal fails, the name is there and the
    // ordinary decision applies to it.
    if unlink_if_still(parent.as_raw_fd(), &cbase, &made) {
        Creation::Unmade
    } else {
        Creation::Exists
    }
}

/// What a creation that failed with `errno` comes to. The cage is told a reason that is the file's
/// own ([`errno_describes_the_file`]), that the name or the flags are ones no file is made with, or
/// that the file system or the user's quota is full, which this supervisor shares with the cage. One
/// that is this process's own is not passed on.
pub(super) fn creation_refused(errno: libc::c_int) -> Creation {
    let asked = matches!(errno, libc::EINVAL | libc::ENAMETOOLONG);
    let full = matches!(errno, libc::ENOSPC | libc::EDQUOT);
    if asked || full || errno_describes_the_file(errno) {
        Creation::Refused(errno)
    } else {
        Creation::Declined
    }
}

/// Whether the directory `dir` is held on has a default ACL, which decides the permissions of what
/// is made in it (`acl(5)`). Read by its `/proc` link: the descriptor is an `O_PATH` one, which
/// `fgetxattr` does not take.
fn has_default_acl(dir: &std::fs::File) -> bool {
    let Ok(by_fd) = std::ffi::CString::new(format!("/proc/self/fd/{}", dir.as_raw_fd())) else {
        return false;
    };
    // SAFETY: both names are live and NUL-terminated; a zero length asks for the size alone and
    // writes nothing.
    unsafe {
        libc::getxattr(
            by_fd.as_ptr(),
            c"system.posix_acl_default".as_ptr(),
            std::ptr::null_mut(),
            0,
        ) > 0
    }
}

/// Remove `name` under `parent` only while it still names the inode `made` holds, reporting whether
/// it was removed.
pub(super) fn unlink_if_still(
    parent: libc::c_int,
    name: &std::ffi::CStr,
    made: &std::fs::File,
) -> bool {
    use std::os::unix::fs::MetadataExt;
    let Ok(ours) = made.metadata() else {
        return false;
    };
    // SAFETY: an all-zero `stat` is a valid buffer for fstatat to fill.
    let mut there: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: parent is a live directory descriptor, name a live NUL-terminated name, and there a
    // live buffer of the size fstatat writes.
    let named =
        unsafe { libc::fstatat(parent, name.as_ptr(), &mut there, libc::AT_SYMLINK_NOFOLLOW) } == 0;
    named
        && (ours.dev(), ours.ino()) == (there.st_dev, there.st_ino)
        // SAFETY: parent is a live directory descriptor and name a live NUL-terminated name.
        && unsafe { libc::unlinkat(parent, name.as_ptr(), 0) } == 0
}

/// Reopen the inode behind `probe` with `flags`, without walking a path.
///
/// `/proc/self/fd/<n>` names the descriptor's inode, not the name it was reached by, so this reaches
/// exactly what was examined however the cage has since rearranged its tree. Returns a raw
/// descriptor, or a negative value with `errno` set.
///
/// `O_NOCTTY` is always added. A terminal opened without it becomes the controlling terminal of a
/// session leader that has none, and the process opening it here is this supervisor, which leads a
/// session of its own under `--detach`: the cage would hold the other end of its terminal, and the
/// supervisor would be ended by the `SIGHUP` that closing it sends. The kernel keeps the flag on no
/// description, so the descriptor the cage receives is the same either way.
fn reopen_probe(probe: &std::fs::File, flags: libc::c_int) -> libc::c_int {
    let by_fd = format!("/proc/self/fd/{}", probe.as_raw_fd());
    let Ok(c) = std::ffi::CString::new(by_fd) else {
        return -1;
    };
    // SAFETY: c is a live NUL-terminated path for the duration of the call. The mode is passed
    // explicitly; it is read only alongside `O_CREAT` or `O_TMPFILE`, which no caller sets.
    unsafe { libc::open(c.as_ptr(), flags | libc::O_NOCTTY, 0 as libc::c_uint) }
}

/// Clear `O_NONBLOCK` on `fd`, reporting whether it was cleared.
fn clear_nonblock(fd: libc::c_int) -> bool {
    // SAFETY: fd is the caller's live descriptor; F_GETFL/F_SETFL only read and alter its status
    // flags.
    unsafe {
        let cur = libc::fcntl(fd, libc::F_GETFL);
        cur >= 0 && libc::fcntl(fd, libc::F_SETFL, cur & !libc::O_NONBLOCK) == 0
    }
}

/// The errno the last failed call left, for an answer to carry.
fn last_errno() -> libc::c_int {
    io::Error::last_os_error()
        .raw_os_error()
        .unwrap_or(libc::EACCES)
}

/// Open a FIFO for reading through `probe`, waiting for a writer as the cage's open would — for as
/// long as `wanted` says the caller is still there.
///
/// The read direction has no faithful poll: a non-blocking read open succeeds at once, writer or
/// not. So the blocking open runs on a thread of its own while this one checks on the caller, and a
/// caller that is gone has its open released by this side becoming the writer it was waiting for.
/// Without that, a pipe no writer ever joins holds the thread, and its slot under
/// [`PARKED_OPEN_CAP`], for as long as the supervisor lives. Another reader waiting on the same
/// FIFO at that moment is released too, and its first read meets the end of the stream.
///
/// A FIFO this process may not open for writing cannot be released that way, and the open is then
/// left to block as it did before.
pub(super) fn open_for_reading_while(
    probe: &std::fs::File,
    reopen: libc::c_int,
    wanted: impl Fn() -> bool,
) -> Result<libc::c_int, libc::c_int> {
    let open = || match reopen_probe(probe, reopen) {
        fd if fd >= 0 => Ok(fd),
        _ => Err(last_errno()),
    };
    std::thread::scope(|scope| {
        let Ok(opener) = std::thread::Builder::new().spawn_scoped(scope, open) else {
            // No thread to watch from, so the open blocks here as the cage's would have.
            return open();
        };
        let mut releaser = -1;
        while !opener.is_finished() {
            if releaser < 0 && !wanted() {
                releaser = reopen_probe(probe, libc::O_WRONLY | libc::O_NONBLOCK | libc::O_CLOEXEC);
                // `ENXIO` is the opener not yet inside the open it would release, and is retried;
                // any other refusal will not change, and the open is left to its writer.
                if releaser < 0 && last_errno() != libc::ENXIO {
                    break;
                }
            }
            std::thread::sleep(FIFO_CALLER_CHECK);
        }
        let opened = opener.join().unwrap_or(Err(libc::EACCES));
        if releaser < 0 {
            return opened;
        }
        // SAFETY: releaser, and the descriptor the released open returned, are this call's own,
        // each closed exactly once.
        unsafe {
            libc::close(releaser);
            if let Ok(fd) = opened {
                libc::close(fd);
            }
        }
        Err(libc::EACCES)
    })
}

/// How many notified opens may be waiting on a blocking reopen at once.
///
/// The same shape as the `ask` registry's cap and for the same reason: a cage that can create pipes
/// can create them faster than anyone drains them, and a registry that grows with what the cage asks
/// for is a registry the cage sizes.
const PARKED_OPEN_CAP: usize = 64;

/// Opens currently parked on a thread of their own.
static PARKED_OPENS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// How often a write-direction FIFO open asks again while it waits for a reader.
const FIFO_RETRY: Duration = Duration::from_millis(10);

/// How often a parked read-direction FIFO open checks that its caller is still there. Slower than
/// [`FIFO_RETRY`]: the open itself is blocked and costs nothing, and only its release waits on this.
pub(super) const FIFO_CALLER_CHECK: Duration = Duration::from_millis(250);

/// Serve an open whose reopen may block, on a thread of its own.
///
/// The thread that decides is the one every other open in the cage is queued behind, so it must
/// never be the thread that waits. Answering from elsewhere is not new here: the `ask` registry
/// already has the control plane answer parked `execve`s while the receive loop keeps draining, and
/// the kernel serialises the ioctls that do it.
///
/// Over the cap the answer is `EACCES`, never `CONTINUE`. Falling back to `CONTINUE` under pressure
/// would hand the cage the door back by the simple act of asking for too much at once, which is a
/// door that opens *wider* the harder it is pushed.
///
/// The notification descriptor is duplicated for the thread rather than shared. A parked open can
/// outlive the supervisor's own descriptor, and answering through a number that has since been
/// closed and handed to something else would send an ioctl to whatever now holds it.
pub(super) fn park_open(
    notif_fd: libc::c_int,
    id: u64,
    probe: std::fs::File,
    reopen: libc::c_int,
    cloexec: bool,
) -> bool {
    use std::sync::atomic::Ordering;
    if PARKED_OPENS.fetch_add(1, Ordering::SeqCst) >= PARKED_OPEN_CAP {
        PARKED_OPENS.fetch_sub(1, Ordering::SeqCst);
        respond_errno(notif_fd, id, libc::EACCES);
        return true;
    }
    // SAFETY: notif_fd is the supervisor's live notification descriptor; the copy is owned by the
    // thread below, which closes it.
    //
    // `F_DUPFD_CLOEXEC` and not a bare `dup`, for the reason [`super::notify::recv_fd_raw`] gives
    // about receiving the listener in the first place: a copy without `FD_CLOEXEC` is inherited by
    // every process the supervisor forks and execs while the open is parked, and what leaks is the
    // seccomp notification listener itself, which its holder can answer the cage's notifications
    // through. A park can last for as long as no peer joins the FIFO, so that window is the cage's
    // to choose.
    let own_fd = unsafe { libc::fcntl(notif_fd, libc::F_DUPFD_CLOEXEC, 0) };
    if own_fd < 0 {
        PARKED_OPENS.fetch_sub(1, Ordering::SeqCst);
        return false;
    }
    let write_side = reopen & libc::O_ACCMODE == libc::O_WRONLY;
    let parked = std::thread::Builder::new().spawn(move || {
        let served = if write_side {
            // Faithful *and* bounded: `ENXIO` means no reader yet, and the wait ends either when one
            // arrives or when the notification stops being valid, which is when the caller is gone.
            loop {
                let fd = reopen_probe(&probe, reopen | libc::O_NONBLOCK);
                if fd >= 0 {
                    if clear_nonblock(fd) {
                        break Ok(fd);
                    }
                    // SAFETY: fd is this thread's own descriptor, closed exactly once.
                    unsafe { libc::close(fd) };
                    break Err(libc::EACCES);
                }
                let e = last_errno();
                if e != libc::ENXIO || !notif_id_valid(own_fd, id) {
                    break Err(e);
                }
                std::thread::sleep(FIFO_RETRY);
            }
        } else {
            // Blocks exactly as the cage would have, which is the price of not lying to the caller
            // about whether its open completed — but only while the caller is there to be lied to.
            open_for_reading_while(&probe, reopen, || notif_id_valid(own_fd, id))
        };
        match served {
            Ok(fd) => {
                respond_with_fd(own_fd, id, fd, cloexec);
                // SAFETY: fd is this thread's owned descriptor, closed exactly once.
                unsafe { libc::close(fd) };
            }
            // An errno about the file is the one the cage would have met; any other is this side's,
            // and the cage is refused rather than told something about a file that is not so.
            Err(e) => {
                let errno = if errno_describes_the_file(e) {
                    e
                } else {
                    libc::EACCES
                };
                respond_errno(own_fd, id, errno);
            }
        }
        // SAFETY: own_fd is this thread's duplicate, closed exactly once.
        unsafe { libc::close(own_fd) };
        PARKED_OPENS.fetch_sub(1, Ordering::SeqCst);
    });
    // No thread to park on: the same answer as over the cap, for the same reason. The closure, and
    // the probe with it, was dropped by the failed spawn; the duplicate is closed here.
    if parked.is_err() {
        // SAFETY: own_fd is this call's duplicate, never handed to a thread, closed exactly once.
        unsafe { libc::close(own_fd) };
        PARKED_OPENS.fetch_sub(1, Ordering::SeqCst);
        respond_errno(notif_fd, id, libc::EACCES);
    }
    true
}

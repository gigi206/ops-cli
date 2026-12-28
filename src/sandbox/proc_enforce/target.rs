//! Reading a parked target: its memory, under the open-then-validate ordering the module header
//! proves, the descriptors it holds, and its syscall arguments, decoded per syscall number.
//!
//! Pure ABI knowledge — where each of the five notified calls keeps its dirfd, path pointer,
//! flags, mode and resolve word — with no opinion about what any of it means. A sixth notified
//! syscall is a change to this file and to nothing else.

use super::notify::notif_id_valid;

/// A parked target's memory, as this supervisor reaches it ([`open_target_mem`]).
pub(super) enum TargetMem {
    /// `/proc/<pid>/mem`, held open.
    Held(std::fs::File),
    /// `process_vm_readv`, which names the target by its number at every read.
    ///
    /// The kernel gives `/proc/<pid>/mem` to root, in mode `0600`, for a process that is not
    /// dumpable: one that ran a file it may execute and not read, or that cleared the flag with
    /// `prctl(PR_SET_DUMPABLE)`. Those permissions are the file's own, and refuse an open this
    /// supervisor is otherwise allowed to make: it owns the cage's user namespace, which is what the
    /// kernel asks of a reader of such a process, and `process_vm_readv` asks that alone.
    ByNumber(u32, Option<(libc::c_int, u64)>),
}

impl TargetMem {
    /// Read at `addr` into `buf`, and say how much came: up to the first byte that could not be
    /// read, or an error where that is the first one.
    pub(super) fn read_at(&self, buf: &mut [u8], addr: u64) -> std::io::Result<usize> {
        match self {
            TargetMem::Held(file) => std::os::unix::fs::FileExt::read_at(file, buf, addr),
            TargetMem::ByNumber(pid, notif) => {
                let read = read_by_number(*pid, buf, addr);
                // Asked after each read and not once ahead of them: no descriptor holds the target
                // here, so what a read brought is the target's only if it is still parked now.
                if !still_parked(*notif) {
                    return Err(std::io::Error::from_raw_os_error(libc::ESRCH));
                }
                read
            }
        }
    }

    /// One `u64` at `addr`, or `None` where its eight bytes did not all come.
    pub(super) fn word_at(&self, addr: u64) -> Option<u64> {
        let mut word = [0u8; 8];
        (self.read_at(&mut word, addr).ok()? == word.len()).then(|| u64::from_ne_bytes(word))
    }
}

/// Read `pid`'s memory at `addr` into `buf` with `process_vm_readv`, up to the first page that is not
/// there.
fn read_by_number(pid: u32, buf: &mut [u8], addr: u64) -> std::io::Result<usize> {
    let into = libc::iovec {
        iov_base: buf.as_mut_ptr().cast(),
        iov_len: buf.len(),
    };
    let from = libc::iovec {
        iov_base: addr as *mut libc::c_void,
        iov_len: buf.len(),
    };
    // SAFETY: `into` describes `buf`, live and writable for its whole length; the address in `from` is
    // the target's, and the kernel alone reads it.
    let read = unsafe { libc::process_vm_readv(pid as libc::pid_t, &into, 1, &from, 1, 0) };
    usize::try_from(read).map_err(|_| std::io::Error::last_os_error())
}

/// Open a target's memory, and confirm afterwards that it is still the target's.
///
/// The order is the point, and it is what `seccomp_unotify(2)` prescribes: open first, then re-check
/// the notification id. A pid is only free to be reused once its process is gone, and a notification
/// id stays valid only while its target is parked in the syscall — so an id still valid *after* the
/// open proves the target never left, which proves the number was never free, which proves this
/// descriptor is the target's memory and not a stranger's.
///
/// Checking before the open cannot give that: the two are separate steps, and a target killed in
/// between can have its number reissued under the read. Nothing catastrophic followed (the kernel
/// refuses every answer to a gone target's id, so a verdict formed on a stranger's memory reaches no
/// process) — but a refusal line naming another process's path is still a wrong record, and reading
/// an unrelated process's memory at all is worth not doing.
///
/// `notif` is `None` for a caller with no notification in hand — the unit tests, which read this
/// process's own memory.
pub(super) fn open_target_mem(
    pid: u32,
    notif: Option<(libc::c_int, u64)>,
) -> Result<TargetMem, Unopened> {
    let opened = match std::fs::File::open(format!("/proc/{pid}/mem")) {
        Ok(file) => Ok(TargetMem::Held(file)),
        Err(e) if e.raw_os_error().is_some_and(out_of_means) => Err(e),
        // A read of nothing the target holds, for its errno: `EFAULT` where this supervisor is let
        // read the target, and `EPERM` where it is not.
        Err(_) => match read_by_number(pid, &mut [0], 0) {
            Err(e) if e.raw_os_error() != Some(libc::EFAULT) => Err(e),
            _ => Ok(TargetMem::ByNumber(pid, notif)),
        },
    };
    if !still_parked(notif) {
        return Err(Unopened::Gone);
    }
    opened.map_err(|e| match e.raw_os_error() {
        Some(errno) if out_of_means(errno) => Unopened::Refused(errno),
        // Of a caller with no notification in hand, whose target nothing says is still there.
        Some(libc::ESRCH) if notif.is_none() => Unopened::Gone,
        _ => Unopened::Refused(libc::EACCES),
    })
}

/// Whether `errno` says that this process has no descriptor or no memory left, rather than
/// anything of what it asked for. No read of a target's memory answers with one of the three.
pub(super) fn out_of_means(errno: libc::c_int) -> bool {
    matches!(errno, libc::EMFILE | libc::ENFILE | libc::ENOMEM)
}

/// Why a target's memory was not opened ([`open_target_mem`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Unopened {
    /// The target left its call, so no answer reaches a process.
    Gone,
    /// The target is still parked and this supervisor cannot read it, and the errno its call is to
    /// be refused with. Either this process has no descriptor or no memory left to read it with, or
    /// the kernel lets it read that process neither way ([`TargetMem`]), which is `EACCES`. Read as
    /// a target that left, it would let the call through unexamined, for as long as the supervisor
    /// is short or whenever a process of the cage makes itself unreadable.
    Refused(libc::c_int),
}

/// Whether `errno`, one a call is refused with, says that this supervisor could not read the name
/// the call carries ([`Unopened::Refused`]), rather than anything of that name.
pub(super) fn name_not_read(errno: libc::c_int) -> bool {
    out_of_means(errno) || errno == libc::EACCES
}

/// What `ask` says of descriptor `fd` of the parked caller `pid`, given the `/proc` path that names
/// it, or the errno it met.
///
/// That path runs through `/proc/<pid>/fd`, which the kernel gives to root, in mode `0500`, for a
/// process that is not dumpable ([`TargetMem::ByNumber`]). Where this supervisor may not enter it,
/// `ask` is put to a copy of the descriptor, which names the same open file: what the copy is asked
/// is its link or its place in the tree, and neither moves the offset the two share.
///
/// `EACCES` for a caller that will not give the copy, never the errno of the attempt: an `ENOENT` or
/// an `ENOSYS` would read as an answer about what the descriptor holds.
pub(super) fn ask_of_held<T>(
    pid: u32,
    fd: libc::c_int,
    ask: impl Fn(&std::path::Path) -> Result<T, libc::c_int>,
) -> Result<T, libc::c_int> {
    use std::os::fd::AsRawFd as _;
    match ask(format!("/proc/{pid}/fd/{fd}").as_ref()) {
        Err(libc::EACCES | libc::EPERM) => {
            let copy = copy_of_held(pid, fd).map_err(|e| match e.raw_os_error() {
                Some(errno) if out_of_means(errno) => errno,
                _ => libc::EACCES,
            })?;
            ask(format!("/proc/self/fd/{}", copy.as_raw_fd()).as_ref())
        }
        answer => answer,
    }
}

/// The text of the link that names descriptor `fd` of the parked caller `pid` ([`ask_of_held`]).
pub(super) fn link_of_held(pid: u32, fd: libc::c_int) -> Result<std::path::PathBuf, libc::c_int> {
    ask_of_held(pid, fd, |link| {
        std::fs::read_link(link).map_err(|e| e.raw_os_error().unwrap_or(libc::EACCES))
    })
}

/// A copy of descriptor `fd` of the parked caller `pid`, taken with `pidfd_getfd`.
///
/// A notification names the thread that made the call, and a kernel that opens a pidfd on a thread
/// alone (`PIDFD_THREAD`) is asked for that one. An older kernel opens one on the leader of a thread
/// group only, and refuses any other thread.
fn copy_of_held(pid: u32, fd: libc::c_int) -> std::io::Result<std::os::fd::OwnedFd> {
    use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd};
    /// `PIDFD_THREAD`, which the kernel defines as `O_EXCL`.
    const THREAD: libc::c_int = libc::O_EXCL;
    let owned = |raw: libc::c_long| match libc::c_int::try_from(raw) {
        // SAFETY: `raw` is a fresh descriptor the call returned, owned by nothing else.
        Ok(raw) if raw >= 0 => Ok(unsafe { OwnedFd::from_raw_fd(raw) }),
        _ => Err(std::io::Error::last_os_error()),
    };
    let open = |flags: libc::c_int| {
        // SAFETY: `pidfd_open` takes a number and flags, and returns a new descriptor or -1.
        owned(unsafe { libc::syscall(libc::SYS_pidfd_open, pid as libc::pid_t, flags) })
    };
    let caller = open(THREAD).or_else(|_| open(0))?;
    // SAFETY: `caller` is a live descriptor; `pidfd_getfd` returns a new one, close-on-exec, or -1.
    owned(unsafe { libc::syscall(libc::SYS_pidfd_getfd, caller.as_raw_fd(), fd, 0) })
}

/// Whether the target of `notif` is still parked in its call, which a caller with no notification
/// in hand takes as given ([`open_target_mem`]).
fn still_parked(notif: Option<(libc::c_int, u64)>) -> bool {
    notif.is_none_or(|(notif_fd, id)| notif_id_valid(notif_fd, id))
}

/// Read one `u64` from a target's memory. `openat2` passes its flags behind a pointer rather than in
/// a register, and that word has to be read the same careful way the path is.
pub(super) fn read_u64(pid: u32, addr: u64, notif: Option<(libc::c_int, u64)>) -> Option<u64> {
    open_target_mem(pid, notif).ok()?.word_at(addr)
}

/// The smallest `struct open_how` the kernel will accept from an `openat2` caller.
///
/// `openat2(dirfd, path, how, size)` refuses a `size` below this outright — `EINVAL`, before the
/// path is looked at — because the struct's first version is already three words long and there is
/// no shorter one to read. The readers below therefore treat a short `size` as a call they
/// cannot establish anything about, rather than reading the words that *are* there: what they would
/// establish belongs to a syscall that never runs.
///
/// This is the ABI's own number and not a guess at it. `size_of::<libc::open_how>()` agrees today
/// and is asserted to, but the constant is the contract: a later kernel that grows the struct grows
/// the type with it, while the minimum the kernel accepts stays where it is.
pub(super) const OPEN_HOW_VER0: u64 = 24;

/// The flags a notified open was called with, by syscall number.
///
/// The four forms do not agree on where they keep them, exactly as they disagree on the path (see
/// [`open_args`]): `open(path, flags, …)` and `openat(dirfd, path, flags, …)` pass a register, while
/// `openat2(dirfd, path, how, size)` passes a pointer to a `struct open_how` whose first field is the
/// flag word. Reading the wrong register would serve a descriptor opened for something other than
/// what the cage asked for, so the mapping is explicit and unit-tested rather than inferred.
///
/// `creat(path, mode)` carries no flag word at all: the form *is* its flags, fixed by the ABI at
/// `O_WRONLY|O_CREAT|O_TRUNC`. They are spelled out here rather than read, which is the only shape
/// in this mapping whose answer comes from the syscall's definition instead of the caller's
/// registers — and the reason a `creat` is served exactly like the `open` glibc would have issued
/// in its place.
///
/// `None` means the flags could not be established, and a caller that cannot establish them must not
/// serve the open from a descriptor.
pub(super) fn open_flags(
    pid: u32,
    nr: libc::c_int,
    args: &[u64; 6],
    notif: Option<(libc::c_int, u64)>,
) -> Option<u64> {
    // `open` exists on x86_64 and not on aarch64, where the kernel offers only `openat`, so
    // naming it unconditionally does not compile there. The same guard [`open_args`] carries.
    #[cfg(target_arch = "x86_64")]
    if nr as libc::c_long == libc::SYS_open {
        return Some(args[1]);
    }
    #[cfg(target_arch = "x86_64")]
    if nr as libc::c_long == libc::SYS_creat {
        return Some((libc::O_WRONLY | libc::O_CREAT | libc::O_TRUNC) as u64);
    }
    if nr as libc::c_long == libc::SYS_openat {
        return Some(args[2]);
    }
    if nr as libc::c_long == libc::SYS_openat2 {
        // `struct open_how { __u64 flags; __u64 mode; __u64 resolve; }`. Only the first word is
        // wanted, but a call whose `size` is short of the whole struct is one the kernel refuses
        // ([`OPEN_HOW_VER0`]) — so there are no flags to establish, whatever sits at that address.
        if args[3] < OPEN_HOW_VER0 {
            return None;
        }
        return read_u64(pid, args[2], notif);
    }
    None
}

/// The mode a creating open asks its file to land with, read from wherever its own ABI puts it.
///
/// The mirror of [`open_flags`], and needed for the same reason: a file made on the cage's behalf
/// has to arrive with the permissions the cage asked for rather than with a guess.
pub(super) fn open_mode(
    pid: u32,
    nr: libc::c_int,
    args: &[u64; 6],
    notif: Option<(libc::c_int, u64)>,
) -> Option<u64> {
    // `open` exists on x86_64 and not on aarch64, where the kernel offers only `openat`, so
    // naming it unconditionally does not compile there. The same guard [`open_args`] carries.
    #[cfg(target_arch = "x86_64")]
    if nr as libc::c_long == libc::SYS_open {
        return Some(args[2]);
    }
    // `creat(path, mode)` puts the mode where the other forms put their flags: it is the second
    // argument, not the third, because there is no flag word in front of it.
    #[cfg(target_arch = "x86_64")]
    if nr as libc::c_long == libc::SYS_creat {
        return Some(args[1]);
    }
    if nr as libc::c_long == libc::SYS_openat {
        return Some(args[3]);
    }
    if nr as libc::c_long == libc::SYS_openat2 {
        // `struct open_how { __u64 flags; __u64 mode; __u64 resolve; }`. The mode is the second
        // word — and, as for the flags, a `size` short of the whole struct describes a call the
        // kernel refuses before it reads any of it ([`OPEN_HOW_VER0`]).
        if args[3] < OPEN_HOW_VER0 {
            return None;
        }
        return read_u64(pid, args[2].wrapping_add(8), notif);
    }
    None
}

/// The flags of an `openat2` that an open made in its place carries as they are, or answers for.
///
/// `O_TMPFILE` is not one of them, an open that asks for it being the kernel's in every form.
const CARRIED_FLAGS: libc::c_int = libc::O_ACCMODE
    | libc::O_CREAT
    | libc::O_EXCL
    | libc::O_NOCTTY
    | libc::O_TRUNC
    | libc::O_APPEND
    | libc::O_NONBLOCK
    | libc::O_SYNC
    | libc::O_ASYNC
    | libc::O_DIRECT
    | libc::O_DIRECTORY
    | libc::O_NOFOLLOW
    | libc::O_NOATIME
    | libc::O_CLOEXEC
    | libc::O_PATH;

/// The flags an `openat2` may give beside `O_PATH`.
const WITH_O_PATH: libc::c_int =
    libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;

/// Whether an open made in place of this one would leave out nothing it asks for.
///
/// The older forms always qualify: the kernel drops from them what it does not know. An `openat2`
/// is refused for it, and may ask for what no flag of the older forms says: a stricter walk
/// (`resolve`), a regular file or nothing (`OPENAT2_REGULAR`), and whatever a later kernel adds,
/// past the three words of the struct as well. So one qualifies when each of its words is known
/// here, with a mode where a file may be made and nowhere else, and when it gives no more than
/// those three words. The rest is for the kernel to carry out, or to refuse: which of the two is
/// not decided here, where a list of what is valid would be the one of a single version.
pub(super) fn open_is_understood(
    pid: u32,
    nr: libc::c_int,
    args: &[u64; 6],
    notif: Option<(libc::c_int, u64)>,
) -> bool {
    if nr as libc::c_long != libc::SYS_openat2 {
        return true;
    }
    if args[3] != OPEN_HOW_VER0 {
        return false;
    }
    let Ok(mem) = open_target_mem(pid, notif) else {
        return false;
    };
    let [flags, mode, resolve] = [0, 8, 16].map(|at| mem.word_at(args[2].wrapping_add(at)));
    let (Some(flags), Some(mode), Some(0)) = (flags, mode, resolve) else {
        return false;
    };
    let only = |known: libc::c_int| flags & !(known as u64) == 0;
    let has = |flag: libc::c_int| flags & flag as u64 != 0;
    let modes = if has(libc::O_CREAT) { 0o7777 } else { 0 };
    only(CARRIED_FLAGS) && (!has(libc::O_PATH) || only(WITH_O_PATH)) && mode & !modes == 0
}

/// Read a NUL-terminated path from a parked target's memory at `addr`, as the bytes it is. The
/// notified *thread* is blocked in the `execve`, so the pointer is valid to read — but only that
/// thread is stopped: a sibling in the cage can rewrite the buffer between this read and the
/// `CONTINUE`, which is why allowing a named path is TOCTOU-racy while refusing one is not (module
/// header). Nothing here closes that window.
///
/// `None` is a target that left its call. `Some(Err(errno))` is a call whose pathname the kernel's
/// own copy fails, one this supervisor cannot tell from such a call, or one whose pathname it cannot
/// read at all ([`Unopened::Refused`]). Bytes read with no NUL among them are not a
/// path, failed with `ENAMETOOLONG` where the read filled the `PATH_MAX` window and with `EFAULT`
/// where it stopped short; memory opened and not read at all is answered `EFAULT` too, while the
/// target is still parked. A caller answers such a call with that errno: deciding it under the
/// bytes read would act on a name the cage never finished writing, and allowing it unexamined would
/// leave a sibling the time to write the NUL before the kernel's own read, or let a cage hide a
/// name in memory only the kernel's copy reads.
///
/// The read goes through `/proc/<pid>/mem`, which reads past the target's page protections on a
/// kernel built with the default `CONFIG_PROC_MEM_ALWAYS_FORCE`, and so reads more than the
/// kernel's copy before a page the target cannot read, `PROT_NONE` for one: a name is then read for
/// a call the kernel refuses with `EFAULT`, which gives the cage nothing. It reads less where it
/// cannot reach memory the kernel's copy reads, a `memfd_secret` page for one: such a call is
/// refused with `EFAULT`, which costs the cage a call the kernel would have run and gives it
/// nothing either. `process_vm_readv` honours the protections, so it refuses that way every name
/// held in a page the target can write but not read, which is why it is asked only of a process
/// whose memory this supervisor may not open ([`TargetMem::ByNumber`]).
///
/// A supervisor that cannot read a target still parked refuses the call with an errno both `open`
/// and `execve` answer on their own account, and says so once.
pub(super) fn read_path_bytes(
    pid: u32,
    addr: u64,
    notif: Option<(libc::c_int, u64)>,
) -> Option<Result<Vec<u8>, libc::c_int>> {
    let memory = match open_target_mem(pid, notif) {
        Ok(memory) => memory,
        Err(Unopened::Gone) => return None,
        Err(Unopened::Refused(errno)) => {
            say_once_that_reads_are_refused(errno);
            return Some(Err(errno));
        }
    };
    let mut buf = [0u8; libc::PATH_MAX as usize];
    let n = match memory.read_at(&mut buf, addr) {
        Ok(n) if n > 0 => n,
        // Memory this supervisor may read and could not read here. A target still parked will have
        // the kernel copy this pathname, from memory that copy reaches and this read may not, so
        // the call is answered as a pathname the kernel faults on rather than read as no name at
        // all. A target that left its call is the case the fallback exists for.
        _ => return still_parked(notif).then_some(Err(libc::EFAULT)),
    };
    Some(match buf[..n].iter().position(|&b| b == 0) {
        Some(end) => Ok(buf[..end].to_vec()),
        None if n == buf.len() => Err(libc::ENAMETOOLONG),
        None => Err(libc::EFAULT),
    })
}

/// Say, the first time, that this supervisor is refusing the calls whose path it cannot read: the
/// cage sees an errno of its own, and nothing there points at the supervisor.
fn say_once_that_reads_are_refused(errno: libc::c_int) {
    static SAID: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
    if !SAID.swap(true, std::sync::atomic::Ordering::Relaxed) {
        crate::diag::warn(&format!(
            "the supervisor of this session cannot read what a process of the cage opens or runs \
             ({}), so each such call a rule could speak about is refused with that error until it \
             can",
            std::io::Error::from_raw_os_error(errno)
        ));
    }
}

/// What a supervisor could make of the path a notified exec carries ([`read_exec_path`]).
///
/// The failures are answered differently, which is why they are told apart, as
/// [`super::open_lens::OpenName`] tells them apart for an open.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum ExecName {
    /// A name this supervisor can carry, and so can match against the policy. Empty where the
    /// target is named by its descriptor.
    Named(String),
    /// The path was read and is no UTF-8 text, so it is a name no rule can be matched against.
    Unnameable(Vec<u8>),
    /// Bytes with no NUL in reach, or memory opened and not read at all, and the errno the kernel
    /// fails such a call with; or memory this supervisor cannot read, and the errno to refuse the
    /// call with ([`read_path_bytes`]).
    Unterminated(libc::c_int),
    /// The target left its call.
    Unreadable,
}

/// The same read, as a name this supervisor can carry where there is one.
///
/// `from_utf8` and not `from_utf8_lossy`, for the reason [`super::caller_chain`] gives about the
/// program that issued the call: a Linux path is bytes and every byte the encoding cannot carry
/// becomes the same replacement character, which makes a **different name** of the one the cage
/// wrote, for the policy to match and the ring to record.
///
/// Such a name is told from a read that did not work, because unlike one it is the cage's own
/// choosing: a directory whose name carries one such byte costs it a `mkdir`, and
/// `<that directory>/../bin/sh` then names the shell the kernel runs. Carrying the bytes end to end
/// would have it decided like any other, and takes the `String` keys
/// [`crate::proc_policy::ProcPolicy`] matches on: the walk itself ([`super::walk::walk`]) takes
/// bytes.
pub(super) fn read_exec_path(pid: u32, addr: u64, notif: Option<(libc::c_int, u64)>) -> ExecName {
    match read_path_bytes(pid, addr, notif) {
        Some(Ok(bytes)) => match String::from_utf8(bytes) {
            Ok(name) => ExecName::Named(name),
            Err(not_text) => ExecName::Unnameable(not_text.into_bytes()),
        },
        Some(Err(errno)) => ExecName::Unterminated(errno),
        None => ExecName::Unreadable,
    }
}

/// How many `argv` elements one notified exec is read for.
///
/// The walk in [`crate::proc_policy::loader_targets`] only ever needs the loader's own options and
/// the program after them, which is a handful of words; a whole `argv` can be megabytes, and this
/// read is on the one thread every other notification in the cage queues behind. So the read is
/// bounded and the bound is reported: a list longer than this comes back marked incomplete, and a
/// walk that had not concluded inside it refuses rather than answers from a prefix.
pub(super) const ARGV_WORDS_READ: usize = 64;

/// Read a parked target's argument list as the byte strings it holds, up to [`ARGV_WORDS_READ`]
/// elements.
///
/// Returns `(words, complete)`, where `complete` says the list's terminating null was reached
/// inside the bound, or `None` where the list or one of its words could not be read to its end. The
/// strings are bytes and not names: a Linux `argv` element is bytes like a path is, and deciding
/// which of them can be carried as a name belongs to whoever reads one (see [`read_exec_path`] for
/// the same rule on the path beside it).
///
/// One handle for the whole list rather than one per element: the ordering that makes the read
/// safe is [`open_target_mem`]'s, taken once, and reopening `/proc/<pid>/mem` per word would pay
/// that cost per word as well. Nothing here closes the TOCTOU window either -- a sibling thread can
/// rewrite the vector between this read and a `CONTINUE`, which is why a verdict formed from it is
/// only ever used to make a decision *stricter*.
pub(super) fn read_argv(
    pid: u32,
    addr: u64,
    notif: Option<(libc::c_int, u64)>,
) -> Option<(Vec<Vec<u8>>, bool)> {
    if addr == 0 {
        return None;
    }
    let memory = open_target_mem(pid, notif).ok()?;
    let mut pointers: Vec<u64> = Vec::new();
    let mut complete = false;
    for i in 0..ARGV_WORDS_READ {
        let at = addr.checked_add((i as u64).checked_mul(8)?)?;
        let p = memory.word_at(at)?;
        if p == 0 {
            complete = true;
            break;
        }
        pointers.push(p);
    }
    let mut words = Vec::with_capacity(pointers.len());
    for p in pointers {
        let mut buf = [0u8; 4096];
        let n = memory.read_at(&mut buf, p).ok()?;
        // A word the read stopped short of its NUL is not the word the kernel passes on: the
        // kernel copies the whole string from the target's own memory, which reaches pages this
        // read may not. Deciding on the prefix would judge a program the loader is not given, so
        // the list is left unestablished. A full window is a word longer than it, kept as read.
        let end = match buf[..n].iter().position(|&b| b == 0) {
            Some(end) => end,
            None if n == buf.len() => n,
            None => return None,
        };
        words.push(buf[..end].to_vec());
    }
    Some((words, complete))
}

/// Where a notified exec keeps its argument vector, by syscall number -- the third of the mappings
/// [`open_args`] and [`exec_args`] state, and read for the reason
/// [`crate::proc_policy::loader_targets`] gives.
///
/// `execve(path, argv, envp)` puts it second and `execveat(dirfd, path, argv, envp, flags)` third,
/// the same one-register shift that separates their paths. `None` for any other syscall.
pub(super) fn exec_argv_arg(nr: libc::c_int, args: &[u64; 6]) -> Option<u64> {
    if nr as libc::c_long == libc::SYS_execve {
        return Some(args[1]);
    }
    if nr as libc::c_long == libc::SYS_execveat {
        return Some(args[2]);
    }
    None
}

/// Where a notified open keeps its directory descriptor and its path pointer, by syscall number.
///
/// The four forms do not agree on argument order: `open(path, …)` and `creat(path, mode)` have no
/// descriptor at all and are implicitly relative to the working directory, while
/// `openat(dirfd, path, …)` and `openat2(dirfd, path, …)` lead with one. Reading the path from the
/// wrong register would scan an unrelated address, so the mapping is explicit and unit-tested
/// rather than inferred at the call site.
///
/// `None` for any other syscall: the same receive loop also carries `execve`, which is decided
/// elsewhere.
pub(super) fn open_args(nr: libc::c_int, args: &[u64; 6]) -> Option<(libc::c_int, u64)> {
    #[cfg(target_arch = "x86_64")]
    if nr as libc::c_long == libc::SYS_open || nr as libc::c_long == libc::SYS_creat {
        return Some((libc::AT_FDCWD, args[0]));
    }
    if nr as libc::c_long == libc::SYS_openat || nr as libc::c_long == libc::SYS_openat2 {
        return Some((args[0] as libc::c_int, args[1]));
    }
    None
}

/// Where a notified exec keeps its directory descriptor and its path pointer, by syscall number —
/// the exec half of the mapping [`open_args`] states for the open family, and for the same reason.
///
/// The shim notifies on **both** exec forms (`proc-shim`'s filter names `execve` and `execveat`),
/// and they do not agree on argument order: `execve(path, argv, envp)` leads with the path, while
/// `execveat(dirfd, path, argv, envp, flags)` leads with a descriptor. Reading the path from the
/// wrong register does not merely scan an unrelated address here — it leaves the target unread,
/// and an unread target is decided by [`crate::proc_policy::ProcPolicy::unmatched`], which
/// under the shipped `enforce` denylist is `Allow`. Every `execveat` therefore used to walk past a
/// `deny` rule that named it. The mapping is explicit and unit-tested rather than inferred at the
/// call site.
///
/// `None` for any other syscall: the receive loop answers such a notification fail-closed rather
/// than judging it as an exec against a register that means something else.
pub(super) fn exec_args(nr: libc::c_int, args: &[u64; 6]) -> Option<(libc::c_int, u64)> {
    if nr as libc::c_long == libc::SYS_execve {
        return Some((libc::AT_FDCWD, args[0]));
    }
    if nr as libc::c_long == libc::SYS_execveat {
        return Some((args[0] as libc::c_int, args[1]));
    }
    None
}

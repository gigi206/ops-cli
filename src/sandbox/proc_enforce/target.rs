//! Reading a parked target: its memory, under the open-then-validate ordering the module header
//! proves, and its syscall arguments, decoded per syscall number.
//!
//! Pure ABI knowledge — where each of the five notified calls keeps its dirfd, path pointer,
//! flags, mode and resolve word — with no opinion about what any of it means. A sixth notified
//! syscall is a change to this file and to nothing else.

use super::notify::notif_id_valid;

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
) -> Result<std::fs::File, Unopened> {
    let opened = std::fs::File::open(format!("/proc/{pid}/mem"));
    if !still_parked(notif) {
        return Err(Unopened::OutOfReach);
    }
    opened.map_err(|e| match e.raw_os_error() {
        Some(errno) if out_of_means(errno) => Unopened::Short(errno),
        _ => Unopened::OutOfReach,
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
    /// This supervisor may not read it, or the target left its call.
    OutOfReach,
    /// This process has no descriptor or no memory left to open it with, and the errno it met. It
    /// says nothing of the target, which is still parked: read as out of reach, it would let a
    /// call through unexamined for as long as the supervisor is short.
    Short(libc::c_int),
}

/// Whether the target of `notif` is still parked in its call, which a caller with no notification
/// in hand takes as given ([`open_target_mem`]).
fn still_parked(notif: Option<(libc::c_int, u64)>) -> bool {
    notif.is_none_or(|(notif_fd, id)| notif_id_valid(notif_fd, id))
}

/// Read one `u64` from a target's memory. `openat2` passes its flags behind a pointer rather than in
/// a register, and that word has to be read the same careful way the path is.
pub(super) fn read_u64(pid: u32, addr: u64, notif: Option<(libc::c_int, u64)>) -> Option<u64> {
    use std::io::{Read, Seek, SeekFrom};
    let mut file = open_target_mem(pid, notif).ok()?;
    file.seek(SeekFrom::Start(addr)).ok()?;
    let mut buf = [0u8; 8];
    file.read_exact(&mut buf).ok()?;
    Some(u64::from_ne_bytes(buf))
}

/// The smallest `struct open_how` the kernel will accept from an `openat2` caller.
///
/// `openat2(dirfd, path, how, size)` refuses a `size` below this outright — `EINVAL`, before the
/// path is looked at — because the struct's first version is already three words long and there is
/// no shorter one to read. The three readers below therefore treat a short `size` as a call they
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

/// The `resolve` word of an `openat2`, which names path-walk restrictions the caller wants the
/// kernel to enforce (`RESOLVE_NO_SYMLINKS`, `RESOLVE_BENEATH`, `RESOLVE_IN_ROOT`,
/// `RESOLVE_NO_MAGICLINKS`, `RESOLVE_NO_XDEV`). `Some(0)` for the older forms, which have no such
/// word and therefore ask for no restriction.
///
/// The third word of `struct open_how`, and read for the same reason its siblings are: a caller
/// that asked for a stricter walk than the supervisor performed must not be handed the result of
/// the looser one.
///
/// `None` means it could not be established, which — like an unreadable flag word — is a call that
/// must not be served from a descriptor.
pub(super) fn open_resolve(
    pid: u32,
    nr: libc::c_int,
    args: &[u64; 6],
    notif: Option<(libc::c_int, u64)>,
) -> Option<u64> {
    // Split rather than joined by `||`, because only one half exists on every architecture: see
    // [`open_flags`]. Both mean the same thing here -- neither call carries a `resolve` word, so
    // the walk the supervisor performed is the walk the caller asked for.
    #[cfg(target_arch = "x86_64")]
    if nr as libc::c_long == libc::SYS_open {
        return Some(0);
    }
    #[cfg(target_arch = "x86_64")]
    if nr as libc::c_long == libc::SYS_creat {
        return Some(0);
    }
    if nr as libc::c_long == libc::SYS_openat {
        return Some(0);
    }
    if nr as libc::c_long == libc::SYS_openat2 {
        // `struct open_how { __u64 flags; __u64 mode; __u64 resolve; }`. A `size` short of the
        // third word was read here as a call asking for no restriction, on the reasoning that the
        // kernel reads a missing tail as zero. It does not: `copy_struct_from_user` zero-fills a
        // struct the *caller* is older than, but `openat2` refuses anything shorter than the first
        // version outright ([`OPEN_HOW_VER0`]). Answering `Some(0)` therefore served a descriptor
        // for a syscall that was never going to run, from a `resolve` word nobody had established.
        if args[3] < OPEN_HOW_VER0 {
            return None;
        }
        return read_u64(pid, args[2].wrapping_add(16), notif);
    }
    None
}

/// Read a NUL-terminated path from a parked target's memory at `addr`, as the bytes it is. The
/// notified *thread* is blocked in the `execve`, so the pointer is valid to read — but only that
/// thread is stopped: a sibling in the cage can rewrite the buffer between this read and the
/// `CONTINUE`, which is why allowing a named path is TOCTOU-racy while refusing one is not (module
/// header). Nothing here closes that window.
///
/// `None` is a read that did not work: this supervisor may not open the target's memory, or the
/// target left its call. `Some(Err(errno))` is a call whose pathname the kernel's own copy fails,
/// or one this supervisor cannot tell from such a call. Bytes read with no NUL among them are not a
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
/// nothing either. `process_vm_readv` honours the protections, so it would refuse that way every
/// name held in a page the target can write but not read.
///
/// A supervisor with no descriptor or no memory left to open that memory with refuses the call with
/// the errno it met, one both `open` and `execve` answer on their own account, and says so once.
pub(super) fn read_path_bytes(
    pid: u32,
    addr: u64,
    notif: Option<(libc::c_int, u64)>,
) -> Option<Result<Vec<u8>, libc::c_int>> {
    use std::io::{Read, Seek, SeekFrom};
    let mut file = match open_target_mem(pid, notif) {
        Ok(file) => file,
        Err(Unopened::OutOfReach) => return None,
        Err(Unopened::Short(errno)) => {
            say_once_that_reads_are_refused(errno);
            return Some(Err(errno));
        }
    };
    let mut buf = [0u8; libc::PATH_MAX as usize];
    let n = match file
        .seek(SeekFrom::Start(addr))
        .and_then(|_| file.read(&mut buf))
    {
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

/// Say, the first time, that this supervisor is refusing the calls whose path it has nothing left to
/// read with: the cage sees an errno of its own, and nothing there points at the supervisor.
fn say_once_that_reads_are_refused(errno: libc::c_int) {
    static SAID: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
    if !SAID.swap(true, std::sync::atomic::Ordering::Relaxed) {
        crate::diag::warn(&format!(
            "the supervisor of this session cannot read what the cage opens or runs ({}), so each \
             such call a rule could speak about is refused with that error until it can",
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
    /// fails such a call with; or nothing left to open that memory with, and the errno met
    /// ([`read_path_bytes`]).
    Unterminated(libc::c_int),
    /// This supervisor may not read the target's memory, or the target left its call.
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
/// would have it decided like any other, and takes the whole resolution chain (`open_target_path`,
/// `cage_spelling`, `splice_first_link`) plus the `String` keys
/// [`crate::proc_policy::ProcPolicy`] matches on.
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
    use std::io::{Read, Seek, SeekFrom};
    if addr == 0 {
        return None;
    }
    let mut file = open_target_mem(pid, notif).ok()?;
    let mut pointers: Vec<u64> = Vec::new();
    let mut complete = false;
    for i in 0..ARGV_WORDS_READ {
        let at = addr.checked_add((i as u64).checked_mul(8)?)?;
        file.seek(SeekFrom::Start(at)).ok()?;
        let mut word = [0u8; 8];
        file.read_exact(&mut word).ok()?;
        let p = u64::from_ne_bytes(word);
        if p == 0 {
            complete = true;
            break;
        }
        pointers.push(p);
    }
    let mut words = Vec::with_capacity(pointers.len());
    for p in pointers {
        file.seek(SeekFrom::Start(p)).ok()?;
        let mut buf = [0u8; 4096];
        let n = file.read(&mut buf).ok()?;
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

//! Hand bytes to bubblewrap through a descriptor instead of through its argument list.
//!
//! A process's argument list is **world-readable** (`/proc/<pid>/cmdline` is mode `444`) while its
//! environment is not (`/proc/<pid>/environ` is `400`). So anything sensitive that reaches bwrap as
//! an argument is readable by every uid on the machine for as long as the cage runs — measured, not
//! assumed. An anonymous in-memory file has neither a name on any filesystem nor a place in the
//! argument list: only its descriptor number appears there.
//!
//! bwrap reads two kinds of input this way — a compiled seccomp filter
//! (`--add-seccomp-fd`) and a further slice of its own arguments (`--args`) — and both want the same
//! thing from this side: a descriptor that survives the `exec`, positioned at offset zero.

use std::ffi::CStr;
use std::fs::File;
use std::io::{self, Seek, SeekFrom, Write};
use std::os::unix::io::FromRawFd;
use std::process::Command;

/// Write `bytes` into an anonymous in-memory file, rewound and ready for bwrap to read.
///
/// The descriptor is **close-on-exec**, and stays so in this process. bwrap receives it through
/// [`inherit_across_exec`], which clears the flag on the child's own copy between the fork and the
/// exec, so exactly one exec inherits it.
///
/// Creating it inheritable instead is what a single reader of this function would expect, and it is
/// the thing that cannot be done: a descriptor without the flag is handed to **every** process this
/// one spawns while it is open, not only to the bwrap it was made for. One process stands up several
/// cages at once — a task engine runs up to `MAX_LIVE` invocations concurrently — and an `--args`
/// file holds that invocation's resolved credentials. So one invocation's secret was readable from
/// a sibling cage's `/proc/<pid>/fd`, walking around the pid namespace that keeps a task's
/// environment out of reach.
///
/// The caller must keep the returned `File` alive until bwrap has read it. No seal is applied or
/// needed — the file is written, rewound, and read once.
pub(super) fn write(name: &CStr, bytes: &[u8]) -> io::Result<File> {
    let mut file = empty(name)?;
    file.write_all(bytes)?;
    file.seek(SeekFrom::Start(0))?;
    Ok(file)
}

/// An anonymous in-memory file that holds nothing yet, for a command sbx runs to write what it says
/// in. Unlike a pipe, it has no reader whose end stops the writer, and none the writer waits for.
pub(crate) fn empty(name: &CStr) -> io::Result<File> {
    // SAFETY: the name is a valid NUL-terminated C string. `MFD_CLOEXEC` keeps the descriptor out
    // of every exec it is not prepared for.
    let fd = unsafe { libc::memfd_create(name.as_ptr(), libc::MFD_CLOEXEC) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: memfd_create returned an owned descriptor we wrap exactly once.
    Ok(unsafe { File::from_raw_fd(fd) })
}

/// Write `bytes` into an anonymous in-memory file, rewound, to be handed to another process over a
/// socket rather than to an exec.
///
/// The same file as [`write()`], under a name of its own because the guard over [`write()`] admits
/// only the composition of a cage among its callers, and a file handed over a socket has no exec to
/// prepare: the receiver gets its own copy with the message that carries it. It stays
/// close-on-exec here, and the caller drops it once it is sent, since it may hold a credential set.
/// No seal: the receiver trusts the writer and copies the file once.
pub(super) fn handed(name: &CStr, bytes: &[u8]) -> io::Result<std::os::fd::OwnedFd> {
    write(name, bytes).map(Into::into)
}

/// The limit on open descriptors this process was started under, once [`raise_descriptor_limit`]
/// has raised it, or nothing where it was left as it was.
static STARTED_UNDER: std::sync::OnceLock<Option<libc::rlimit>> = std::sync::OnceLock::new();

/// How many descriptors [`raise_descriptor_limit`] asks for: far above what a session's servers hold
/// at once, each of which caps its connections, and far below a hard limit some hosts put at a
/// thousand million, which a program that walks every number up to its limit would walk.
const DESCRIPTORS_WANTED: libc::rlim_t = 65_536;

/// Raise this process's soft limit on open descriptors toward its hard one, for a process that
/// answers for a whole cage: the supervisor of its calls, which short of a descriptor refuses each
/// call it cannot read, and the egress proxy, which refuses a connection. A login shell often leaves
/// the soft limit at 1024.
///
/// Called by the supervisor once the supervised cage has started, and undone in every cage started
/// after it ([`inherit_across_exec`]): the limit is part of what a program is given, and one written
/// for `select` misbehaves on a descriptor numbered past 1023. A program of the host this process
/// starts keeps the raised one.
pub(super) fn raise_descriptor_limit() {
    STARTED_UNDER.get_or_init(|| {
        let mut limit = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        // SAFETY: `getrlimit` writes the one `rlimit` it is handed.
        if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) } != 0 {
            return None;
        }
        let raised = libc::rlimit {
            rlim_cur: limit.rlim_max.min(DESCRIPTORS_WANTED),
            ..limit
        };
        // SAFETY: `setrlimit` reads the one `rlimit` it is handed.
        let taken = raised.rlim_cur > limit.rlim_cur
            && unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &raised) } == 0;
        taken.then_some(limit)
    });
}

/// Let the exec `command` performs inherit `files`, and only that one.
///
/// Registered as a `pre_exec` closure, which `std` runs in the child between the fork and the
/// `execvp` — on `Command::spawn` and on `CommandExt::exec` alike, since both reach the same
/// `do_exec`. The parent's copies keep the flag, so a cage standing up while this one spawns
/// inherits nothing.
///
/// `files` are **taken**: the closure owns them, so they stay open exactly as long as `command`
/// does. The child clears the flag by descriptor number, and a file dropped before the fork would
/// leave it clearing the flag on whatever took that number; owned by the command, none can be, and
/// `std` never drops the closure in the child, which either execs or exits. Dropping `command` once
/// it has spawned is what closes this process's copies.
pub(crate) fn inherit_across_exec(command: &mut Command, files: Vec<File>) {
    use std::os::unix::io::AsRawFd;
    use std::os::unix::process::CommandExt as _;

    let fds: Vec<libc::c_int> = files.iter().map(|f| f.as_raw_fd()).collect();
    // SAFETY: the closure runs in the child between fork and exec, where only async-signal-safe
    // calls are allowed. It reads a cell set before the fork, calls `setrlimit` and `fcntl` and, on
    // failure, `Error::last_os_error`, which reads `errno` and allocates nothing. Naming `files`
    // only moves them into the closure.
    unsafe {
        command.pre_exec(move || {
            let _owned = &files;
            if let Some(Some(limit)) = STARTED_UNDER.get() {
                libc::setrlimit(libc::RLIMIT_NOFILE, limit);
            }
            match clear_cloexec(&fds) {
                true => Ok(()),
                false => Err(io::Error::last_os_error()),
            }
        });
    }
}

/// Let the exec `command` performs inherit `files` and nothing else of what this process holds.
///
/// [`inherit_across_exec`] is enough where the spawning process opened nothing it did not mean to
/// hand on. One that holds descriptors another exec of its own needs, without the flag, would pass
/// them to this one too: every descriptor past the standard three is marked close-on-exec in the
/// child first, then the flag is cleared on `files`. Registered before, so it runs before. The
/// parent's copies are its own, and keep what they had. `files` are taken, as there.
pub(crate) fn inherit_only(command: &mut Command, files: Vec<File>) {
    use std::os::unix::process::CommandExt as _;
    // SAFETY: the closure runs in the child between fork and exec, where only async-signal-safe
    // calls are allowed. `close_range`, `getrlimit` and `fcntl` are system calls that take no lock
    // and allocate nothing.
    unsafe {
        command.pre_exec(|| {
            mark_close_on_exec_past_the_standard_three();
            Ok(())
        });
    }
    inherit_across_exec(command, files);
}

/// The socket this process was started holding as descriptor `fd`, the other side of
/// [`inherit_across_exec`], which it now owns: refused unless `fd` is a socket of type `kind`, so a
/// number that names anything else (closed, a file, another kind of socket) is never adopted, and
/// `what` names the socket in the refusal. Made close-on-exec, so no program this process runs
/// inherits it.
pub(crate) fn adopt_socket(
    fd: std::os::fd::RawFd,
    kind: libc::c_int,
    what: &str,
) -> io::Result<std::os::fd::OwnedFd> {
    let mut found: libc::c_int = 0;
    let mut len = size_of_val(&found) as libc::socklen_t;
    // SAFETY: `SO_TYPE` writes one `c_int` into what is passed, with its size; a number that is no
    // open descriptor fails with `EBADF` and writes nothing.
    let read = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_TYPE,
            std::ptr::from_mut(&mut found).cast(),
            &mut len,
        )
    };
    if read < 0 {
        return Err(io::Error::last_os_error());
    }
    if found != kind {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("a descriptor that is not {what}"),
        ));
    }
    // SAFETY: `fd` is an open socket this process was started with and nothing else owns;
    // `F_SETFD` changes only its close-on-exec flag.
    unsafe {
        if libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(std::os::fd::OwnedFd::from_raw_fd(fd))
    }
}

/// Mark every descriptor past the standard three close-on-exec, in one call where the kernel has
/// it (5.11), and one at a time where it does not ([`mark_one_at_a_time`]). Called between a fork
/// and an exec.
fn mark_close_on_exec_past_the_standard_three() {
    // SAFETY: with `CLOSE_RANGE_CLOEXEC` the call closes nothing, it only sets the flag.
    if !unsafe { close_range(3, u32::MAX, libc::CLOSE_RANGE_CLOEXEC) } {
        mark_one_at_a_time();
    }
}

/// Mark every descriptor past the standard three, and below the descriptor limit, close-on-exec,
/// one call each. Called between a fork and an exec, so it reads no directory and allocates
/// nothing: a number that is not open answers `EBADF`.
fn mark_one_at_a_time() {
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `getrlimit` writes the one `rlimit` it is handed.
    let top = match unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) } {
        0 => limit.rlim_cur.min(1 << 20),
        _ => 1 << 20,
    };
    for fd in 3..top as libc::c_int {
        // SAFETY: `fcntl` with `F_SETFD` on a number this child holds, or `EBADF`.
        unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) };
    }
}

/// `close_range(first, last, flags)`, answering whether the kernel took it: a kernel older than
/// 5.9, or 5.11 for `CLOSE_RANGE_CLOEXEC`, refuses it, and so may a filter.
///
/// Each argument is widened to the `long` the variadic `syscall` reads, rather than handed over as
/// a 32-bit value whose upper half the calling convention leaves unspecified; the kernel narrows
/// them back to `unsigned int`. A system call that takes no lock and allocates nothing, so a child
/// may make it between a fork and an exec.
///
/// # Safety
///
/// Without `CLOSE_RANGE_CLOEXEC` it closes every descriptor numbered `first..=last`, so none of them
/// may be one that something in this process still owns.
pub(crate) unsafe fn close_range(first: u32, last: u32, flags: u32) -> bool {
    use libc::c_long;
    // SAFETY: `close_range` takes no pointer; what it closes is the caller's to answer for.
    unsafe {
        libc::syscall(
            libc::SYS_close_range,
            c_long::from(first),
            c_long::from(last),
            c_long::from(flags),
        ) == 0
    }
}

/// Clear `FD_CLOEXEC` on each of `fds`, reporting whether all of them took it.
///
/// Answers with a `bool` rather than a `Result` because both callers are on the child side of a
/// fork: the `pre_exec` closure above, and the hand-written fork in [`super::launch`]'s pty
/// supervisor, which may call nothing that allocates. `fcntl` is async-signal-safe.
pub(super) fn clear_cloexec(fds: &[libc::c_int]) -> bool {
    // SAFETY: `fcntl` with `F_SETFD` on descriptors the caller owns; the child holds the same
    // numbers the parent did.
    fds.iter()
        .all(|&fd| unsafe { libc::fcntl(fd, libc::F_SETFD, 0) } >= 0)
}

/// Give the program about to be exec'd the signal state a program starts from: `SIGPIPE` back at
/// its default, and nothing blocked.
///
/// Both cross an `exec`. The Rust runtime ignores `SIGPIPE` in every sbx process, and a raw `fork`
/// copies the calling thread's mask. `Command` resets both in its child, and the three execs sbx
/// writes by hand did not: the pty supervisor's child, the netns holder becoming bubblewrap, and
/// the attached command. bubblewrap and `systemd-run --scope` pass both on as they find them, so a
/// cage started through any of the three ran with `SIGPIPE` ignored, which a
/// program cannot take back once it starts (POSIX lets an inherited ignore stand), and `yes | head
/// -1` answered `EPIPE` in a loop where it would have died. Called on the child side of a fork:
/// `signal`, `sigemptyset` and `sigprocmask` are async-signal-safe. Best effort, since a failure
/// leaves the state as it was, which is no worse than before.
pub(crate) fn default_signals_across_exec() {
    // SAFETY: `signal` with `SIG_DFL` installs no handler; the set is a local, emptied before
    // `sigprocmask` reads it.
    unsafe {
        libc::signal(libc::SIGPIPE, libc::SIG_DFL);
        let mut none: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut none);
        libc::sigprocmask(libc::SIG_SETMASK, &none, std::ptr::null_mut());
    }
}

#[cfg(test)]
mod tests {
    use std::io::Read;
    use std::process::Command;

    /// The raised limit on descriptors is this process's own: a cage it starts afterwards is given
    /// the limit this process was started under, and one started where nothing was raised keeps it.
    ///
    /// Run in a process of its own, since the limit is the whole process's.
    #[test]
    fn a_raised_descriptor_limit_is_not_handed_to_the_next_cage() {
        let ran = crate::testutil::run_alone(concat!(
            module_path!(),
            "::the_limits_read_around_the_raise"
        ));
        assert!(
            ran.ended_well(),
            "the process ended with {}: {}{}",
            ran.status,
            ran.stdout,
            ran.stderr
        );
    }

    /// The limits read by [`a_raised_descriptor_limit_is_not_handed_to_the_next_cage`]; anywhere
    /// else it does nothing.
    #[test]
    #[ignore = "run alone, since it changes the limit of its process"]
    fn the_limits_read_around_the_raise() {
        crate::testutil::when_run_alone(|_| {
            let mut limit = libc::rlimit {
                rlim_cur: 0,
                rlim_max: 0,
            };
            // SAFETY: `getrlimit` writes the one `rlimit` it is handed, `setrlimit` reads it.
            unsafe {
                assert_eq!(libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit), 0);
                limit.rlim_cur = 256;
                assert_eq!(libc::setrlimit(libc::RLIMIT_NOFILE, &limit), 0);
            }
            let given = |cage: bool| {
                let mut command = Command::new("/bin/sh");
                command.args(["-c", "ulimit -n"]);
                if cage {
                    super::inherit_across_exec(&mut command, Vec::new());
                }
                let out = command.output().expect("the shell runs");
                String::from_utf8_lossy(&out.stdout).trim().to_string()
            };
            assert_eq!((given(true), given(false)), ("256".into(), "256".into()));
            super::raise_descriptor_limit();
            let own = given(false).parse::<u64>().expect("a number");
            assert!(own > 256, "the limit was not raised: {own}");
            assert_eq!(given(true), "256");
            Ok(())
        });
    }

    /// Each exec sbx writes by hand calls [`super::default_signals_across_exec`] first. The sites
    /// are looked for in every source and counted: an exec that skipped the call fails nothing
    /// else, since the cage still starts, with `SIGPIPE` ignored.
    #[test]
    fn every_hand_written_exec_resets_the_signal_state() {
        let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let tests = crate::testutil::test_only_sources();
        let mut by_hand = Vec::new();
        for path in crate::testutil::crate_sources() {
            if crate::testutil::is_test_only_source(&path) || tests.contains(&path) {
                continue;
            }
            let Some(source) = crate::testutil::read_listed(&path) else {
                continue;
            };
            let shipped = crate::testutil::production_half(&source);
            let execs = shipped.matches("libc::exec").count();
            if execs == 0 {
                continue;
            }
            let file = path.strip_prefix(&src).unwrap().display().to_string();
            assert_eq!(
                shipped.matches("default_signals_across_exec();").count(),
                execs,
                "`{file}` execs by hand and must reset the signal state before each exec"
            );
            by_hand.push(file);
        }
        assert_eq!(
            by_hand,
            [
                "sandbox/attach.rs",
                "sandbox/launch/cage.rs",
                "sandbox/netns.rs"
            ]
        );
    }

    /// A program exec'd by hand starts from the default signal state: `SIGPIPE` no longer ignored,
    /// nothing blocked. The child starts from what sbx has, which the Rust runtime set and a
    /// forking thread may add to, and answers by its exit code which part did not reset.
    #[test]
    fn a_hand_written_exec_hands_on_the_default_signal_state() {
        // SAFETY: the child runs `signal`, the `sigset_t` calls, `sigprocmask`, `sigaction` and
        // `_exit`, all async-signal-safe, on locals.
        let child = unsafe { libc::fork() };
        assert!(child >= 0, "fork failed");
        if child == 0 {
            unsafe {
                libc::signal(libc::SIGPIPE, libc::SIG_IGN);
                let mut term: libc::sigset_t = std::mem::zeroed();
                libc::sigemptyset(&mut term);
                libc::sigaddset(&mut term, libc::SIGTERM);
                libc::sigprocmask(libc::SIG_BLOCK, &term, std::ptr::null_mut());

                super::default_signals_across_exec();

                let mut pipe: libc::sigaction = std::mem::zeroed();
                libc::sigaction(libc::SIGPIPE, std::ptr::null(), &mut pipe);
                let mut blocked: libc::sigset_t = std::mem::zeroed();
                libc::sigprocmask(libc::SIG_BLOCK, std::ptr::null(), &mut blocked);
                let code = i32::from(pipe.sa_sigaction != libc::SIG_DFL)
                    | (i32::from(libc::sigismember(&blocked, libc::SIGTERM) == 1) << 1);
                libc::_exit(code);
            }
        }
        let status = crate::testutil::reap(child);
        assert!(libc::WIFEXITED(status), "the child did not exit normally");
        assert_eq!(
            libc::WEXITSTATUS(status),
            0,
            "1: SIGPIPE still ignored, 2: SIGTERM still blocked, 3: both"
        );
    }

    /// Only the composition stages a descriptor for bwrap: every file [`super::write`] makes for
    /// an exec is made by [`crate::sandbox::argv::compose`]'s own steps, the environment's in
    /// `argv.rs` and the filters' in `seccomp.rs`, and leaves inside a
    /// [`crate::sandbox::argv::CageCommand`], whose only ways out hand it to the exec.
    ///
    /// The other question, whether every file that stages one also prepares the exec that inherits
    /// it, would need a list of the ways to stage one, and such a list is easily short. The type
    /// answers that question for every caller of `compose`, at compile time. What it cannot see is
    /// a descriptor made outside it: [`super::write`] and the filters' own entry points are visible
    /// to the whole of `sandbox`, and a file made there and handed to a `Command` by hand is the
    /// mistake the type exists to rule out, back by another door.
    ///
    /// Read on each file's production half, since a test that makes one to probe with starts
    /// nothing a binary ships. The limit, since a text scan has one: a caller that imports
    /// `write` under its bare name, or the module under another, is not seen.
    #[test]
    fn only_the_composition_stages_a_descriptor_for_bwrap() {
        const STAGES: &[&str] = &["src/sandbox/argv.rs", "src/sandbox/seccomp.rs"];
        let stages_one = |text: &str| {
            ["memfd::write(", "seccomp::memfds(", "ownership_noop_memfd("]
                .iter()
                .any(|needle| crate::testutil::calls_function(text, needle))
        };
        let root = format!("{}/", env!("CARGO_MANIFEST_DIR"));
        let declared_test_only = crate::testutil::test_only_sources();
        let mut staging: Vec<String> = crate::testutil::crate_sources()
            .into_iter()
            .filter(|file| {
                !crate::testutil::is_test_only_source(file) && !declared_test_only.contains(file)
            })
            .filter(|file| {
                crate::testutil::read_listed(file)
                    .is_some_and(|text| stages_one(&crate::testutil::production_half(&text)))
            })
            .map(|file| file.display().to_string().replacen(&root, "", 1))
            .collect();
        staging.sort();
        assert_eq!(
            staging, STAGES,
            "a descriptor for bwrap is made outside `compose`, where nothing hands it to the exec \
             that must inherit it; build the command with `argv::compose` instead"
        );
    }

    /// What bwrap will find: the bytes, from the start.
    #[test]
    fn the_bytes_are_readable_from_the_start() {
        let mut file = super::write(c"sbx-test", b"--setenv\0NAME\0value\0").expect("memfd");
        let mut read = Vec::new();
        file.read_to_end(&mut read).expect("read");
        assert_eq!(read, b"--setenv\0NAME\0value\0");
    }

    /// The descriptor this process holds is close-on-exec, so a cage standing up while another
    /// spawns inherits nothing of its `--args` file.
    ///
    /// This is the half that is about *other* processes, and it is the half a flag read can answer.
    /// The half about bwrap is below, where the descriptor has to arrive despite this.
    #[test]
    fn the_parents_own_copy_is_close_on_exec() {
        let file = super::write(c"sbx-test", b"secret").expect("memfd");
        // SAFETY: querying the descriptor flags of a descriptor we own.
        let flags =
            unsafe { libc::fcntl(std::os::unix::io::AsRawFd::as_raw_fd(&file), libc::F_GETFD) };
        assert_ne!(
            flags & libc::FD_CLOEXEC,
            0,
            "an inheritable descriptor reaches every process spawned while it is open, not only \
             the bwrap it was made for"
        );
    }

    /// And the child of a prepared spawn reads it anyway — the whole point, and the thing a flag
    /// read cannot answer.
    ///
    /// Asked of a real exec rather than of the flag, because what has to hold is that bwrap finds
    /// the descriptor its own argument list names by number. The control arm is the same spawn
    /// without the preparation, which must find nothing: without it this test would pass on a build
    /// that never clears the flag *and* on one that never sets it.
    #[test]
    fn a_prepared_spawn_hands_the_descriptor_to_its_child_and_a_bare_one_does_not() {
        use std::os::unix::io::AsRawFd;

        let file = super::write(c"sbx-test", b"the-bytes").expect("memfd");
        let fd = file.as_raw_fd();
        let read_it = format!("cat /proc/self/fd/{fd}");

        let mut prepared = Command::new("/bin/sh");
        prepared.arg("-c").arg(&read_it);
        super::inherit_across_exec(&mut prepared, vec![file]);
        let out = prepared.output().expect("the prepared child runs");
        assert_eq!(
            out.stdout, b"the-bytes",
            "bwrap reads this descriptor by number; the child must find it"
        );

        let bare = Command::new("/bin/sh")
            .arg("-c")
            .arg(&read_it)
            .output()
            .expect("the bare child runs");
        assert!(
            bare.stdout.is_empty(),
            "an unprepared spawn must inherit nothing: {:?}",
            String::from_utf8_lossy(&bare.stdout)
        );
    }

    /// The files a command is prepared with are the command's: open for as long as it is, and
    /// closed with it. That is what lets no caller drop one before the spawn, and what closes this
    /// process's copies once the command that spawned is gone.
    #[test]
    fn a_prepared_command_holds_its_files_open_until_it_is_dropped() {
        use std::os::unix::fs::MetadataExt;
        // Asked by identity rather than by number: a number freed by a close is reused at once,
        // and other tests open descriptors on other threads.
        let open = |dev: u64, ino: u64| {
            std::fs::read_dir("/proc/self/fd")
                .expect("/proc/self/fd")
                .flatten()
                .any(|entry| {
                    std::fs::metadata(entry.path()).is_ok_and(|m| m.dev() == dev && m.ino() == ino)
                })
        };
        let file = super::write(c"sbx-test", b"held").expect("memfd");
        let meta = file.metadata().expect("the anonymous file's identity");
        let (dev, ino) = (meta.dev(), meta.ino());

        let mut command = Command::new("/bin/true");
        super::inherit_across_exec(&mut command, vec![file]);
        assert!(open(dev, ino), "the command holds the file it was handed");
        drop(command);
        assert!(!open(dev, ino), "and closes it when it goes");
    }

    /// A spawn prepared with `inherit_only` hands on the files it names and nothing else the
    /// spawning process holds without the flag, which `inherit_across_exec` alone lets through:
    /// the tap is started from a process holding the cage's descriptors for another exec.
    #[test]
    fn a_spawn_prepared_with_inherit_only_hands_on_its_files_and_no_other() {
        use std::os::unix::io::AsRawFd;

        use std::os::unix::process::CommandExt as _;

        let stray = super::write(c"sbx-stray", b"stray").expect("memfd");
        let raw = stray.as_raw_fd();
        // Held for another exec, the way a holder keeps the cage's descriptors: a copy without the
        // flag, made in the child alone so no other test's spawn inherits it, and made first. Its
        // number is one past both files', so the copy never lands on the handed file, which a
        // fixed number does whenever this process, its other tests included, holds enough
        // descriptors for the handed one to be given that number.
        let hold_and_read = |command: &mut Command, handed: &std::fs::File| {
            let held = raw.max(handed.as_raw_fd()) + 1;
            command.arg("-c").arg(format!(
                "cat /proc/self/fd/{}; cat /proc/self/fd/{held}",
                handed.as_raw_fd()
            ));
            // SAFETY: `dup2` is async-signal-safe, and `raw` is open for the whole spawn.
            unsafe {
                command.pre_exec(move || {
                    if libc::dup2(raw, held) == held {
                        Ok(())
                    } else {
                        Err(std::io::Error::last_os_error())
                    }
                });
            }
        };
        // One handed file per command, since each command takes the one it hands on.
        let handed = || super::write(c"sbx-handed", b"handed").expect("memfd");

        let handed_across = handed();
        let mut across = Command::new("/bin/sh");
        hold_and_read(&mut across, &handed_across);
        super::inherit_across_exec(&mut across, vec![handed_across]);
        let out = across.output().expect("the child runs");
        assert_eq!(
            out.stdout, b"handedstray",
            "the control: the stray one crosses"
        );

        let handed_only = handed();
        let mut only = Command::new("/bin/sh");
        hold_and_read(&mut only, &handed_only);
        super::inherit_only(&mut only, vec![handed_only]);
        let out = only.output().expect("the child runs");
        assert_eq!(out.stdout, b"handed");
    }

    /// Where the kernel lacks the one call, every descriptor below the limit is marked, the last
    /// one included, and the standard three are left to the program that is started.
    ///
    /// Run in a process of its own, since it marks what the whole process holds.
    #[test]
    fn each_descriptor_is_marked_where_the_kernel_lacks_the_one_call() {
        let ran = crate::testutil::run_alone(concat!(
            module_path!(),
            "::the_flags_read_around_the_marking"
        ));
        assert!(
            ran.ended_well(),
            "the process ended with {}: {}{}",
            ran.status,
            ran.stdout,
            ran.stderr
        );
    }

    /// The flags read by [`each_descriptor_is_marked_where_the_kernel_lacks_the_one_call`];
    /// anywhere else it does nothing.
    #[test]
    #[ignore = "run alone, since it marks the descriptors of its process"]
    fn the_flags_read_around_the_marking() {
        use std::os::fd::AsRawFd as _;
        crate::testutil::when_run_alone(|_| {
            let held = std::fs::File::open("/dev/null").expect("a file");
            let mut limit = libc::rlimit {
                rlim_cur: 0,
                rlim_max: 0,
            };
            let last = 255;
            // SAFETY: `getrlimit` writes the one `rlimit` it is handed, `setrlimit` reads it, and
            // `dup2` gives a free number below it a copy of a descriptor this test holds.
            unsafe {
                assert_eq!(libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit), 0);
                limit.rlim_cur = 256;
                assert_eq!(libc::setrlimit(libc::RLIMIT_NOFILE, &limit), 0);
                assert_eq!(libc::dup2(held.as_raw_fd(), last), last);
            }
            // SAFETY: `F_GETFD` and `F_SETFD` take a number and read no memory.
            let flags = |fd| unsafe { libc::fcntl(fd, libc::F_GETFD) };
            let all = [0, 1, 2, held.as_raw_fd(), last];
            for fd in all {
                // SAFETY: as above.
                assert_eq!(unsafe { libc::fcntl(fd, libc::F_SETFD, 0) }, 0, "{fd}");
            }
            super::mark_one_at_a_time();
            assert_eq!(
                all.map(flags),
                [0, 0, 0, libc::FD_CLOEXEC, libc::FD_CLOEXEC]
            );
            Ok(())
        });
    }

    /// [`super::close_range`] marks the range it is given and nothing past it: the descriptor in the
    /// range comes out close-on-exec and still open, and the one above it keeps its flag clear.
    #[test]
    fn close_range_marks_the_range_it_is_given_and_nothing_past_it() {
        use std::os::fd::AsRawFd;
        let files = [
            std::fs::File::open("/dev/null").expect("a file"),
            std::fs::File::open("/dev/null").expect("a file"),
        ];
        let (one, two) = (files[0].as_raw_fd(), files[1].as_raw_fd());
        let (low, high) = (one.min(two), one.max(two));
        // SAFETY: `F_GETFD` and `F_SETFD` on descriptors this test owns.
        let flags = |fd| unsafe { libc::fcntl(fd, libc::F_GETFD) };
        for fd in [low, high] {
            // SAFETY: as above.
            assert_eq!(unsafe { libc::fcntl(fd, libc::F_SETFD, 0) }, 0);
        }
        let first = u32::try_from(low).expect("a descriptor number");
        // SAFETY: with `CLOSE_RANGE_CLOEXEC` nothing is closed.
        let took = unsafe { super::close_range(first, first, libc::CLOSE_RANGE_CLOEXEC) };
        assert!(took, "the kernel took the call");
        assert!(flags(low) >= 0, "the descriptor in the range is still open");
        assert_eq!(
            flags(low) & libc::FD_CLOEXEC,
            libc::FD_CLOEXEC,
            "the descriptor in the range is close-on-exec"
        );
        assert_eq!(flags(high), 0, "the one above it is left as it was");
    }
}

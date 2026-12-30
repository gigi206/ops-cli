use super::cagepath::{Shown, caller_ids_in_cage, unread};
use super::*;
use std::os::fd::{AsRawFd as _, FromRawFd as _, IntoRawFd as _, OwnedFd};

/// A pipe whose ends close with the test however it ends, and which no child of a neighbouring
/// test inherits: the test binary runs its cases on parallel threads, and an end opened without
/// `O_CLOEXEC` lives on in such a child past its `exec`, for as long as that child runs.
fn pipe() -> (OwnedFd, OwnedFd) {
    let mut fds = [0 as libc::c_int; 2];
    // SAFETY: `fds` is a live two-element array, which is what `pipe2` fills.
    assert_eq!(
        unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) },
        0,
        "the pipe opens"
    );
    // SAFETY: both descriptors were just created by `pipe2` and are owned by nothing else.
    unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) }
}

#[test]
fn each_open_form_is_read_from_its_own_registers() {
    // Distinctive values so a wrong register is visible rather than plausible.
    let args: [u64; 6] = [11, 22, 33, 44, 55, 66];

    #[cfg(target_arch = "x86_64")]
    assert_eq!(
        open_args(libc::SYS_open as libc::c_int, &args),
        Some((libc::AT_FDCWD, 11)),
        "`open(path, …)` carries no descriptor: the path is the first argument, and the \
         form is implicitly relative to the working directory"
    );
    #[cfg(target_arch = "x86_64")]
    assert_eq!(
        open_args(libc::SYS_creat as libc::c_int, &args),
        Some((libc::AT_FDCWD, 11)),
        "`creat(path, mode)` is `open` with its flags fixed: no descriptor, path first"
    );
    assert_eq!(
        open_args(libc::SYS_openat as libc::c_int, &args),
        Some((11, 22)),
        "`openat(dirfd, path, …)` leads with the descriptor, so the path is the second argument"
    );
    assert_eq!(
        open_args(libc::SYS_openat2 as libc::c_int, &args),
        Some((11, 22)),
        "`openat2` agrees with `openat` on the first two arguments"
    );
}

#[test]
fn a_syscall_that_is_not_an_open_is_left_to_the_exec_path() {
    let args: [u64; 6] = [11, 22, 33, 44, 55, 66];
    assert_eq!(
        open_args(libc::SYS_execve as libc::c_int, &args),
        None,
        "the same receive loop carries `execve`, which must fall through to the exec \
         policy rather than be read as a path to scan"
    );
    assert_eq!(open_args(libc::SYS_read as libc::c_int, &args), None);
}

#[test]
fn ending_supervision_denies_what_is_still_parked_before_closing_their_descriptor() {
    // A parked entry holds the descriptor it will be answered through, and the receive loop can
    // return with entries still registered — on stop, or when the cage's filter goes away with
    // a decision outstanding. Closing first left those entries pointing at a number the process
    // may since have reissued, and left a target parked at teardown with no verdict from sbx at
    // all. Draining first is the fail-closed order.
    let (read_end, write_end) = pipe();

    let pending = PendingExec::new();
    pending.park(read_end.as_raw_fd(), 1, 4242, "/bin/ls");
    pending.park(read_end.as_raw_fd(), 2, 4243, "/bin/cat");
    assert_eq!(pending.list().len(), 2, "both parks are registered");

    // Answering a pipe is not answering a seccomp listener: `notif_id_valid` refuses it, so no
    // response is written. What is under test is the registry being emptied, and the descriptor
    // being closed only after it is.
    close_supervision(read_end.into_raw_fd(), &pending);
    assert!(
        pending.list().is_empty(),
        "nothing may outlive the descriptor it answers through: {:?}",
        pending.list()
    );

    // The pipe itself carries the proof, rather than a second close of the number: the test binary
    // runs its cases on parallel threads, so by now that number may have been reissued to another
    // one, and closing it again would take a descriptor this test does not own. What is asked
    // instead is whether the pipe still has a reader — the dup each park held and the number
    // `close_supervision` closed are all of them — which Linux reports on the write end as
    // `POLLERR`, and which no descriptor reuse elsewhere can forge.
    //
    // Waited for rather than read once: a neighbouring test's fork may still hold a copy of the
    // read end ([`crate::testutil::FORK_WINDOW`]). The teardown closes synchronously, so a reader
    // it left open is still there when the wait ends, and fails the test.
    let mut revents = 0;
    crate::testutil::once_forks_let_go(|| {
        let mut pfd = libc::pollfd {
            fd: write_end.as_raw_fd(),
            events: libc::POLLOUT,
            revents: 0,
        };
        // SAFETY: `pfd` is a live single-element array, and `write_end` is this test's own
        // descriptor.
        assert!(
            unsafe { libc::poll(&mut pfd, 1, 0) } >= 0,
            "the write end polls"
        );
        revents = pfd.revents;
        revents & libc::POLLERR != 0
    });
    assert!(
        revents & libc::POLLERR != 0,
        "the teardown closed every reader of the pipe, so the write end has no peer: revents \
         {revents:#x} after {:?}",
        crate::testutil::FORK_WINDOW
    );
}

/// The parked registry is the third producer on the line-based control wire that
/// `ExecRing::push_verdict` guards, and it was the one written apart. `dispatch_enforced` renders
/// a park as `pending id=… pid=… path={path}` and the client reads the reply with `.lines()`,
/// stopping at the first bare `ok` — so a newline in a target the cage named would end the row
/// and let what follows read as another park that never happened, or hide a real one behind it.
#[test]
fn a_parked_path_carries_no_byte_that_could_forge_a_row_on_the_wire() {
    let pending = PendingExec::new();
    // A path may legally carry a newline on Linux, and this one is read out of the cage's own
    // memory — so this is a name a hostile cage can simply give itself.
    let forged = "/tmp/a\npending id=99 pid=1 waiting=0 path=/bin/ls\nok";
    // A real descriptor, because a park now takes a `dup` of the one it is answered through and
    // an entry it cannot duplicate is refused rather than registered. Nothing is ever answered
    // here: the registry is under its cap, so `park` only inserts.
    let (read_end, _write_end) = pipe();
    pending.park(read_end.as_raw_fd(), 1, 4242, forged);

    let listed = pending.list();
    assert_eq!(listed.len(), 1, "the park is registered");
    let path = &listed[0].2;
    assert!(
        !path.chars().any(char::is_control),
        "a parked path reached the wire with a control byte: {path:?}"
    );
    assert_eq!(
        path, "/tmp/a pending id=99 pid=1 waiting=0 path=/bin/ls ok",
        "replaced rather than dropped, so what the cage asked to run is still legible"
    );
}

/// What the operator reads is what [`crate::sandbox::sanitize`] makes of the name, not only the
/// name without its newlines. `sbx proc pending` prints the path as the row carries it, so an
/// escape sequence, a character that reorders the line or one that breaks it for a reader that
/// lays text out would show another name than the one the operator is asked to decide on. And the
/// reader holds a row to the length the sanitiser cuts at, so a longer name would read as an
/// answer cut short.
#[test]
fn a_parked_path_is_cleaned_of_what_rewrites_its_line_and_cut_where_the_reader_stops() {
    let pending = PendingExec::new();
    let forged = format!(
        "/tmp/\u{1b}[2J\u{202e}fdp.exe\u{2028}{}",
        "a".repeat(crate::sandbox::SANITIZED_CHARS)
    );
    let (read_end, _write_end) = pipe();
    pending.park(read_end.as_raw_fd(), 1, 4242, &forged);

    let listed = pending.list();
    assert_eq!(listed.len(), 1, "the park is registered");
    let path = &listed[0].2;
    assert!(
        !path
            .chars()
            .any(|c| c.is_control() || crate::diag::reorders(c) || crate::diag::separates_lines(c)),
        "a parked path reached the operator with a character that rewrites its line: {path:?}"
    );
    assert!(
        path.chars().count() <= crate::sandbox::SANITIZED_CHARS,
        "a parked path outran the length a reader holds a row to: {} characters",
        path.chars().count()
    );
}

#[test]
fn each_exec_form_is_read_from_its_own_registers() {
    // The shim notifies on both forms, and they disagree on argument order. Reading `execveat`'s
    // first register as a path address makes every `execveat` unnameable, and an unnameable
    // target takes the mode's unmatched default — `Allow` under the shipped denylist. So this is
    // the mapping a `deny` rests on, not a detail of it.
    let args: [u64; 6] = [11, 22, 33, 44, 55, 66];
    assert_eq!(
        exec_args(libc::SYS_execve as libc::c_int, &args),
        Some((libc::AT_FDCWD, 11)),
        "`execve(path, …)` carries no descriptor: the path is the first argument"
    );
    assert_eq!(
        exec_args(libc::SYS_execveat as libc::c_int, &args),
        Some((11, 22)),
        "`execveat(dirfd, path, …)` leads with the descriptor, so the path is the second \
         argument — reading the first would hand the policy a file descriptor as an address"
    );
}

/// The argument vector rides one register behind the path, on both forms, and the shift is the
/// same one that separates their paths.
///
/// Read for the loader case: `ld.so /usr/bin/curl` is one `execve` whose path is the loader's, so
/// the name a rule speaks about is in the vector. Reading the wrong register there would hand the
/// walk an integer as an address, the argument list would not be established, and such an exec is
/// refused -- so a wrong mapping here does not open a hole, it closes every loader invocation.
#[test]
fn each_exec_form_keeps_its_argument_vector_one_register_behind_its_path() {
    let args: [u64; 6] = [11, 22, 33, 44, 55, 66];
    assert_eq!(
        exec_argv_arg(libc::SYS_execve as libc::c_int, &args),
        Some(22),
        "`execve(path, argv, envp)` puts the vector second"
    );
    assert_eq!(
        exec_argv_arg(libc::SYS_execveat as libc::c_int, &args),
        Some(33),
        "`execveat(dirfd, path, argv, envp, flags)` puts it third"
    );
    for nr in [libc::SYS_openat, libc::SYS_read] {
        assert_eq!(
            exec_argv_arg(nr as libc::c_int, &args),
            None,
            "syscall {nr} carries no argument vector"
        );
    }
}

#[test]
fn a_syscall_that_is_neither_an_open_nor_an_exec_is_decided_by_neither() {
    // The two mappings partition the numbers the shim's filter notifies on, and agree that
    // anything else belongs to neither: the receive loop refuses such a notification instead of
    // judging it as an exec against a register that means something else.
    let args: [u64; 6] = [11, 22, 33, 44, 55, 66];
    for nr in [libc::SYS_read, libc::SYS_write, libc::SYS_ioctl] {
        assert_eq!(open_args(nr as libc::c_int, &args), None, "syscall {nr}");
        assert_eq!(exec_args(nr as libc::c_int, &args), None, "syscall {nr}");
    }
    // And the two families do not overlap: an open is never read as an exec, nor the reverse.
    assert_eq!(exec_args(libc::SYS_openat as libc::c_int, &args), None);
    assert_eq!(open_args(libc::SYS_execveat as libc::c_int, &args), None);
}

/// What makes a failed read of the caller's or of the cage's say nothing of what is there: the
/// errnos about this process, its kernel or the moment, never those about the path nor a caller
/// gone, which are absences.
#[test]
fn a_read_failed_for_a_reason_of_this_process_is_unread_and_no_other_is() {
    for e in [
        libc::EMFILE,
        libc::ENFILE,
        libc::ENOMEM,
        libc::ENAMETOOLONG,
        libc::EAGAIN,
        libc::ENOSYS,
    ] {
        assert!(unread(e), "errno {e} says nothing of what is there");
    }
    for e in [
        libc::ENOENT,
        libc::ENOTDIR,
        libc::EACCES,
        libc::ELOOP,
        libc::ESRCH,
    ] {
        assert!(!unread(e), "errno {e} is an absence");
    }
}

/// A read this process could not make is not taken for an absence.
///
/// The caller is parked in its call, so a read of its numbers or of the cage's `/proc` that failed
/// for want of a descriptor has not shown either gone. Taken for an absence, `/proc/self/fd/<n>`
/// was decided as a name that reaches nothing, and an interpreter the policy denies ran behind it
/// while the caller's kernel walked `self` to its own entry: a supervisor short of descriptors is
/// all it takes.
///
/// Run in a process of its own, whose descriptor table is filled and then given one number back:
/// one is enough for the read of the caller's `status`, not for a walk, which holds two at once.
/// Each read is first made with the table free, where it finds what is
/// there. And the open of a plain file, made with the table full, is refused with the supervisor's
/// own `EACCES`, never with the `EMFILE` it met.
#[test]
fn a_read_this_process_could_not_make_is_not_taken_for_an_absence() {
    let ran = crate::testutil::run_alone(concat!(
        module_path!(),
        "::the_reads_made_with_no_descriptor_left"
    ));
    assert!(
        ran.ended_well(),
        "the process ended with {}: {}{}",
        ran.status,
        ran.stdout,
        ran.stderr
    );
}

/// The reads run by [`a_read_this_process_could_not_make_is_not_taken_for_an_absence`];
/// anywhere else it does nothing.
#[test]
#[ignore = "run alone, with its descriptor table filled"]
fn the_reads_made_with_no_descriptor_left() {
    crate::testutil::when_run_alone(|dir| {
        let file = Path::new(dir).join("plain");
        std::fs::write(&file, "nothing a pattern matches\n")?;
        let file = file.to_str().expect("a UTF-8 path").to_string();
        let lens = OpenLens::new(
            ContentScan::new(
                crate::open_policy::OpenPolicy::compile(
                    &[r"sk-[A-Za-z0-9]{12,}".to_string()],
                    crate::open_policy::MAX_SCAN_DEFAULT,
                )
                .expect("the test pattern compiles")
                .expect("a non-empty list yields a policy"),
                std::fs::canonicalize(dir)?,
            ),
            Arc::default(),
        );
        // Standing in `/proc`, so a relative `self` stands at the cage's `/proc` too.
        let mut caller = std::process::Command::new("sleep")
            .arg("30")
            .current_dir("/proc")
            .spawn()?;
        let wrong = wrong_reads(caller.id(), &lens, &file);
        let _ = caller.kill();
        let _ = caller.wait();
        match wrong.is_empty() {
            true => Ok(()),
            false => panic!("{}", wrong.join("; ")),
        }
    });
}

/// What the reads of [`the_reads_made_with_no_descriptor_left`] answered that they should not have,
/// for a caller `pid` whose root is this process's.
fn wrong_reads(pid: u32, lens: &OpenLens, file: &str) -> Vec<String> {
    let mut wrong = Vec::new();
    let mut expect = |what: &str, right: bool| {
        if !right {
            wrong.push(what.to_string());
        }
    };
    let Ok(proc_dir) = open_probe(Path::new("/proc")) else {
        return vec!["the cage's /proc is not reached with the table free".to_string()];
    };
    let shown = || caller_ids_in_cage(pid, std::os::fd::AsFd::as_fd(&proc_dir));
    // Outright, and relative to the `/proc` the caller stands in.
    let walked = || {
        ["/proc/self/fd/0", "self/fd/0"]
            .map(|path| walk(pid, libc::AT_FDCWD, path.as_bytes(), Last::Followed).err())
    };
    // The arms `exec_verdict` takes on the head read: an absence, or a caller gone, leaves the
    // path's own verdict standing, and every other answer refuses the exec.
    let refused = || {
        let head = exec_head(pid, libc::AT_FDCWD, "/proc/self/fd/0", false, None);
        matches!(head, Err(e) if !nothing_reached(e))
    };
    let errno = || {
        let carried = (libc::AT_FDCWD, b"/proc/self/fd/0".to_vec());
        refusal_errno(pid, Some(&carried))
    };

    expect(
        "free: the caller is shown",
        matches!(shown(), Shown::At(..)),
    );
    expect("free: self is walked", walked() == [None, None]);

    let written = std::ffi::CString::new(file).expect("a path with no NUL");
    let at = written.as_ptr() as u64;
    // An exec of `file`, under a policy that has a rule and under one with nothing on it.
    let (overlay, ring) = (ProcOverlay::new(), ExecRing::new(8));
    let (pending, undecidable) = (PendingExec::new(), Undecidable::default());
    let notifier = crate::sandbox::notify_sink::Notifier::disabled();
    let run_under = |deny: &[&str]| {
        let deny: Vec<String> = deny.iter().map(|rule| rule.to_string()).collect();
        let policy = ProcPolicy::new(crate::proc_policy::ProcMode::Enforce, &[], &deny);
        let cx = Deciding {
            policy: &policy,
            overlay: &overlay,
            ring: &ring,
            pending: &pending,
            notifier: &notifier,
            open: None,
            binfmt: &[],
            undecidable: &undecidable,
            learn: None,
        };
        let me = std::process::id();
        exec_verdict(&cx, &[], me, libc::AT_FDCWD, at, 0, None).verdict
    };
    expect(
        "free: an exec no rule names is allowed",
        run_under(&["other"]) == Verdict::Allow && run_under(&[]) == Verdict::Allow,
    );

    let mut held = match fill_the_descriptor_table() {
        Ok(held) => held,
        Err(e) => return vec![format!("the table is not filled: {e}")],
    };
    let full = std::fs::File::open("/proc/self/status").map_err(|e| e.raw_os_error());
    expect(
        "full: no descriptor is left",
        full.err() == Some(Some(libc::EMFILE)),
    );
    expect(
        "full: the caller is undecided",
        matches!(shown(), Shown::Undecided),
    );
    expect(
        "full: a walk is not made",
        !walked().iter().any(|e| e.is_none_or(nothing_reached)),
    );
    expect("full: a refusal is no absence", errno() == libc::EPERM);
    expect("full: an exec through self is refused", refused());
    expect(
        "full: an exec a rule could speak about is refused",
        run_under(&["other"]) == Verdict::Deny,
    );
    expect(
        "full: an exec no rule could refuse is allowed",
        run_under(&[]) == Verdict::Allow,
    );
    expect(
        "full: the name of an exec is refused with the errno met",
        read_exec_path(std::process::id(), at, None) == ExecName::Unterminated(libc::EMFILE),
    );
    let named =
        super::open_lens::open_name(true, &Undecidable::default(), std::process::id(), at, None);
    expect(
        "full: the name of an open is refused with the errno met",
        matches!(
            named,
            super::open_lens::OpenName::Unterminated(libc::EMFILE)
        ),
    );
    let outcome = super::open_lens::open_is_refused(lens, pid, libc::AT_FDCWD, file);
    expect(
        "full: an open is answered EACCES",
        !outcome.refused && outcome.errno == Some(libc::EACCES),
    );

    drop(held.pop());
    let one = std::fs::File::open("/proc/self/status");
    expect("one back: a descriptor is left", one.is_ok());
    drop(one);
    expect(
        "one back: a walk is not made",
        !walked().iter().any(|e| e.is_none_or(nothing_reached)),
    );
    expect("one back: a refusal is no absence", errno() == libc::EPERM);
    expect("one back: an exec through self is refused", refused());
    drop(held);
    wrong
}

/// Every descriptor number below a lowered limit taken, so the next open this process makes fails
/// with `EMFILE`; the numbers are given back when the list is dropped.
fn fill_the_descriptor_table() -> std::io::Result<Vec<OwnedFd>> {
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `getrlimit` writes the one `rlimit` it is handed.
    if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    limit.rlim_cur = limit.rlim_cur.min(64);
    // SAFETY: `setrlimit` reads the one `rlimit` it is handed.
    if unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &limit) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    let mut held = Vec::new();
    loop {
        // SAFETY: `dup` of the standard input, a descriptor this process holds, returns a fresh
        // one or -1.
        let fd = unsafe { libc::dup(0) };
        if fd < 0 {
            return Ok(held);
        }
        // SAFETY: `fd` was just returned by `dup` and is owned by nothing else.
        held.push(unsafe { OwnedFd::from_raw_fd(fd) });
    }
}

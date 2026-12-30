//! Processes that end with the one that started them.

use std::io;
use std::process::Command;

/// Have the calling process killed when its parent ends, and report whether that parent, whose pid
/// was `parent`, is still there: one that ended before the call sends nothing. A change of
/// credentials clears what this sets, so it is called after the last one.
///
/// # Safety
///
/// Async-signal-safe: raw syscalls only.
pub(super) unsafe fn dies_with(parent: libc::pid_t) -> bool {
    // SAFETY: two raw syscalls with integer arguments.
    unsafe {
        libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0) == 0
            && libc::getppid() == parent
    }
}

/// Have what `command` starts killed when this process ends, however it does.
///
/// The kernel sends the signal when the *thread* that started it ends, so that thread has to wait
/// for it. What the started program starts in turn is not reached.
pub(super) fn ends_with_this_process(command: &mut Command) -> &mut Command {
    tied_to(command, std::process::id() as libc::pid_t)
}

/// [`ends_with_this_process`], for a process whose pid is `parent`. Nothing is started for one that
/// is not the parent, or no longer.
fn tied_to(command: &mut Command, parent: libc::pid_t) -> &mut Command {
    use std::os::unix::process::CommandExt as _;
    // SAFETY: the closure runs in the forked child before `execve`, where only async-signal-safe
    // calls are allowed: `dies_with` makes no other, and the error holds a number alone.
    unsafe {
        command.pre_exec(move || match dies_with(parent) {
            true => Ok(()),
            false => Err(io::Error::from_raw_os_error(libc::ESRCH)),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The signal is armed against the parent there is, which is another one for a process whose own
    /// has just ended: it would wait for the end of that one.
    #[test]
    fn nothing_is_started_for_a_parent_that_is_gone() {
        let started = |parent| tied_to(Command::new("sh").args(["-c", "exit 7"]), parent).status();
        let own = std::process::id() as libc::pid_t;
        assert_eq!(started(own).expect("the shell starts").code(), Some(7));
        let refused = started(1).expect_err("this process is not its parent");
        assert_eq!(refused.raw_os_error(), Some(libc::ESRCH));
    }
}

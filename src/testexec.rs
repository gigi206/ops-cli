// An executable a test writes for another program to start, one definition shared by the unit tests
// and the integration tests.
//
// This file is **included**, not linked, for the reason `testroot.rs` gives: the integration tests
// are separate crates and cannot see into the binary, so `src/testutil.rs` and `tests/common`
// `include!` this text.

/// Write `text` as the executable at `path`, for a shell, a cage or sbx itself to start next: none
/// of them retries the exec [`wait_out_writers`] describes. It is not run here, since it is made to
/// do its work, or to record its calls, where the test has it started.
pub fn write_executable(path: &std::path::Path, text: &str) {
    use std::os::unix::fs::PermissionsExt as _;
    std::fs::write(path, text).expect("write an executable");
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).expect("its mode");
    wait_out_writers(path);
}

/// Wait until nothing holds the file at `path` open for writing.
///
/// A suite's cases are threads of one process. While the descriptor a program is written through is
/// open, whatever another thread forks inherits it, and the kernel refuses to execute (`ETXTBSY`) a
/// file some process holds open for writing, until that child executes a program of its own.
///
/// The kernel refuses a read lease with `EAGAIN` while a file is open for writing anywhere, which
/// is what it refuses an exec for. The lease is given back before the descriptor is closed, since a
/// copy of it in another test's fork would hold the lease past the close. A filesystem that grants
/// no lease cannot be asked, and the exec is left to meet the race.
pub fn wait_out_writers(path: &std::path::Path) {
    use std::os::fd::AsRawFd as _;
    let file = std::fs::File::open(path).expect("open what was just written");
    // SAFETY: `file` owns the descriptor for both calls, and neither touches memory.
    let lease =
        |kind: libc::c_int| unsafe { libc::fcntl(file.as_raw_fd(), libc::F_SETLEASE, kind) };
    for _ in 0..100 {
        if lease(libc::F_RDLCK) == 0 {
            lease(libc::F_UNLCK);
            return;
        }
        if std::io::Error::last_os_error().raw_os_error() != Some(libc::EAGAIN) {
            return;
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    panic!("{} stayed held open for writing", path.display());
}

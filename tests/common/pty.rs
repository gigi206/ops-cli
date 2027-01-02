//! A pseudo-terminal for the suites that drive an interactive launch through its master end.
//!
//! Both ends are close-on-exec from the moment they exist. The suites run their tests side by side:
//! a launch another test spawned while they were open without the flag would carry a copy of the
//! slave through its exec, and a master whose slave some other process still holds never reports
//! the session's end. A read that waits for that end then waits out its whole deadline. `openpty`
//! opens them without the flag, and setting it afterwards leaves a window, so they are opened one
//! at a time, as sbx opens its own.

use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::process::CommandExt;
use std::process::{Command, Stdio};
use std::time::Instant;

/// A pseudo-terminal: the master this process drives, and the slave a launch is handed until
/// [`Pty::release_slave`].
pub struct Pty {
    master: OwnedFd,
    slave: Option<OwnedFd>,
}

impl Pty {
    /// Open a terminal, sized `rows` by `cols` when a size is given.
    pub fn open(size: Option<(u16, u16)>) -> Self {
        let ws = size.map(|(rows, cols)| libc::winsize {
            ws_row: rows,
            ws_col: cols,
            ws_xpixel: 0,
            ws_ypixel: 0,
        });
        const FLAGS: libc::c_int = libc::O_RDWR | libc::O_NOCTTY | libc::O_CLOEXEC;
        let opened = |fd: libc::c_int, what: &str| {
            assert!(fd >= 0, "{what}: {}", std::io::Error::last_os_error());
            // SAFETY: `fd` was just opened by the call named, and is owned here alone.
            unsafe { OwnedFd::from_raw_fd(fd) }
        };
        // SAFETY: `posix_openpt` takes flags and returns a fresh descriptor or -1.
        let master = opened(unsafe { libc::posix_openpt(FLAGS) }, "posix_openpt");
        let raw = master.as_raw_fd();
        // SAFETY: both take the master opened above and nothing else.
        let ready = unsafe { libc::grantpt(raw) == 0 && libc::unlockpt(raw) == 0 };
        assert!(ready, "the terminal: {}", std::io::Error::last_os_error());
        // SAFETY: `TIOCGPTPEER` takes the open flags as its integer argument and returns a fresh
        // descriptor for the master's slave, or -1.
        let slave = unsafe { libc::ioctl(raw, libc::TIOCGPTPEER, FLAGS) };
        let slave = opened(slave, "TIOCGPTPEER");
        if let Some(ws) = &ws {
            // SAFETY: `TIOCSWINSZ` reads the `struct winsize` it is handed.
            let set = unsafe { libc::ioctl(raw, libc::TIOCSWINSZ, ws as *const libc::winsize) };
            assert_eq!(set, 0, "its size: {}", std::io::Error::last_os_error());
        }
        Pty {
            master,
            slave: Some(slave),
        }
    }

    /// A close-on-exec copy of the slave, for one of a launch's standard streams. The spawn moves
    /// it onto 0, 1 or 2, which clears the flag for the child alone.
    pub fn stdio(&self) -> Stdio {
        let slave = self.slave.as_ref().expect("the slave is still held");
        Stdio::from(
            slave
                .try_clone()
                .unwrap_or_else(|e| panic!("copying the terminal: {e}")),
        )
    }

    /// Close this process's own copy of the slave, once the launch holds its copies: the session
    /// ends when the last copy closes, and this one would otherwise outlive it.
    pub fn release_slave(&mut self) {
        self.slave = None;
    }

    /// The master's descriptor, for a caller that polls it itself.
    pub fn master(&self) -> libc::c_int {
        self.master.as_raw_fd()
    }

    /// Write all of `bytes` to the master, as typed input.
    pub fn send(&self, bytes: &[u8]) {
        let mut rest = bytes;
        while !rest.is_empty() {
            // SAFETY: a write of the given length from a live buffer.
            let n = unsafe { libc::write(self.master(), rest.as_ptr().cast(), rest.len()) };
            if n < 0 {
                let e = std::io::Error::last_os_error();
                assert_eq!(
                    e.kind(),
                    std::io::ErrorKind::Interrupted,
                    "typing into the terminal: {e}"
                );
                continue;
            }
            rest = &rest[n as usize..];
        }
    }

    /// Wait up to `wait_ms` for output and append what arrives to `out`. `false` once the session
    /// is over: every copy of the slave closed, which Linux reports as an end of file or `EIO`.
    pub fn read_into(&self, out: &mut Vec<u8>, wait_ms: libc::c_int) -> bool {
        let mut pfd = libc::pollfd {
            fd: self.master(),
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: one `pollfd` this frame owns.
        let ready = unsafe { libc::poll(&mut pfd, 1, wait_ms) };
        if ready < 0 {
            let e = std::io::Error::last_os_error();
            assert_eq!(
                e.kind(),
                std::io::ErrorKind::Interrupted,
                "polling the terminal: {e}"
            );
            return true;
        }
        if ready == 0 {
            return true;
        }
        let mut buf = [0u8; 4096];
        // SAFETY: a read into a buffer of the length given.
        let n = unsafe { libc::read(self.master(), buf.as_mut_ptr().cast(), buf.len()) };
        if n > 0 {
            out.extend_from_slice(&buf[..n as usize]);
            return true;
        }
        if n == 0 {
            return false;
        }
        let e = std::io::Error::last_os_error();
        match e.raw_os_error() {
            Some(libc::EIO) => false,
            Some(libc::EINTR | libc::EAGAIN) => true,
            _ => panic!("reading the terminal: {e}"),
        }
    }

    /// Read into `out` until `done` holds of it — `true` — or the session ends or `deadline`
    /// passes — `false`.
    pub fn read_until(
        &self,
        out: &mut Vec<u8>,
        deadline: Instant,
        done: impl Fn(&[u8]) -> bool,
    ) -> bool {
        while Instant::now() < deadline {
            if done(out) {
                return true;
            }
            if !self.read_into(out, 300) {
                return done(out);
            }
        }
        done(out)
    }

    /// Set the terminal's window size, as resizing the terminal window does.
    pub fn resize(&self, rows: u16, cols: u16) {
        let ws = libc::winsize {
            ws_row: rows,
            ws_col: cols,
            ws_xpixel: 0,
            ws_ypixel: 0,
        };
        // SAFETY: `TIOCSWINSZ` reads one `winsize`, which lives across the call.
        let rc = unsafe { libc::ioctl(self.master(), libc::TIOCSWINSZ, &ws) };
        assert_eq!(
            rc,
            0,
            "resizing the terminal: {}",
            std::io::Error::last_os_error()
        );
    }
}

/// Make the terminal on `stream` — one of the standard descriptors `command` was given a slave on —
/// the controlling terminal of the launch, as the terminal a person types the launch in is.
///
/// `setsid` starts a fresh session, which `TIOCSCTTY` then gives the terminal to. The keys that end
/// what runs there do so: a shell that starts a suite in its background has it ignore both signals,
/// and the launch would inherit that.
pub fn controlled_through(command: &mut Command, stream: libc::c_int) {
    // SAFETY: `signal`, `setsid` and `ioctl(TIOCSCTTY)` are async-signal-safe. The spawn has moved
    // the slave onto the standard streams before `pre_exec` runs, so `stream` is the slave by then.
    unsafe {
        command.pre_exec(move || {
            for ends in [libc::SIGINT, libc::SIGQUIT] {
                if libc::signal(ends, libc::SIG_DFL) == libc::SIG_ERR {
                    return Err(std::io::Error::last_os_error());
                }
            }
            if libc::setsid() == -1 {
                return Err(std::io::Error::last_os_error());
            }
            if libc::ioctl(stream, libc::TIOCSCTTY, 0) == -1 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
}

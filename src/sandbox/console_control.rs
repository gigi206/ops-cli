//! How a session has the web console of this machine open the page that answers what waits.
//!
//! A question on the desktop is answered on the console's Requests page, and the console is another
//! process, which a person starts when they want it. It listens here for as long as it runs, and a
//! session whose notification is clicked asks it to open that page ([`open_requests`]).
//!
//! What is asked is that one thing, and nothing comes back but that it was heard. A link to the
//! console carries a ticket good for everything the console does, so a session is handed none: the
//! console makes one, and gives it to the browser itself. A session starts no console either: with
//! none running, its notification offers no click ([`one_runs`]).
//!
//! The posture is the substrate's ([`super::lens`]): a socket by path, under the `0700` data
//! directory, never bound into a cage. Never an abstract one, whose name every cage that shares the
//! network of the host would reach. A cage that is shown the directory all the same is refused by the
//! PID namespace it connects from ([`super::peer`]), and what can be asked opens a tab at most, once
//! in [`OPENS_EVERY`].
//!
//! A socket that listens keeps the filesystem it is bound on from being unmounted. Where the data
//! is in a volume, which the console itself is asked to detach, the socket is bound under the plain
//! data directory beside it, and the data directory holds a link to it ([`serve`]).

use std::io::{self, Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use super::control::pids_named_in;
use super::lens;
use super::locks::locked;

/// What a session asks to know whether a console answers. A connection alone does not tell: the
/// kernel takes one for a console that is stopped.
const PING: &str = "PING";

/// What a session asks for: the page of what waits.
const REQUESTS: &str = "REQUESTS";

/// What comes before the activation token, which ends the line and may hold a space.
const TOKEN: &str = " token=";

/// The most bytes a token may measure. A desktop's is a few dozen.
const TOKEN_MAX: usize = 512;

/// The least time between two pages a console opens. A second click within it is the first one again.
const OPENS_EVERY: Duration = Duration::from_secs(1);

/// How long one console has to take a connection, and then to answer. It answers once it has started
/// what opens the browser, and one that is stopped never does.
const ANSWERS_WITHIN: Duration = Duration::from_secs(1);

/// How long is spent on the consoles there are, the one being asked when it runs out aside. It is
/// the delivery of the notifications that waits, which has others to see to.
const ASKED_WITHIN: Duration = Duration::from_secs(2);

/// The directory a console binds its socket in.
pub(crate) fn console_control_dir(data_dir: &Path) -> PathBuf {
    data_dir.join("web")
}

/// The pids of the consoles that left a socket in `dir`, or a link to one bound beside the data
/// ([`serve`]), those of consoles that are gone included.
fn console_pids(dir: &Path) -> Vec<u32> {
    use std::os::unix::fs::FileTypeExt as _;
    pids_named_in(dir, |kind| kind.is_socket() || kind.is_symlink())
}

/// The directory of `data_dir` a console binds its socket in, made and rid of what the consoles
/// that are gone left there: one is interrupted, not ended, so its socket outlives it.
fn ready_dir(data_dir: &Path) -> io::Result<PathBuf> {
    let dir = console_control_dir(data_dir);
    lens::ensure_control_dir(&dir)?;
    for pid in console_pids(&dir) {
        if !crate::session::pid_is_live(pid) {
            let _ = std::fs::remove_file(lens::control_socket(&dir, pid));
        }
    }
    Ok(dir)
}

/// Whether `a` and `b` lead to the same directory, by whatever names.
fn is_one_dir(a: &Path, b: &Path) -> io::Result<bool> {
    use std::os::unix::fs::MetadataExt as _;
    let (a, b) = (std::fs::metadata(a)?, std::fs::metadata(b)?);
    Ok((a.dev(), a.ino()) == (b.dev(), b.ino()))
}

/// Listen for the sessions of `data_dir` for as long as this process runs, and `open` the page of
/// what waits when one asks. `open` is given the token the desktop made for the click, which lets
/// the browser come to the front.
///
/// `beside` is the plain data directory where `data_dir` is a volume. The socket is bound there,
/// and `data_dir` is given a link to it, so that the volume can be detached while the console runs,
/// and clicks are heard again once it is mounted. A plain directory whose path is too long for a
/// socket leaves it in the volume, which is then busy for as long as the console runs. One that is
/// `data_dir` under another name needs no link.
pub(crate) fn serve(
    data_dir: &Path,
    beside: Option<&Path>,
    open: impl Fn(Option<&str>) + Send + Sync + 'static,
) -> io::Result<()> {
    serve_by(Instant::now, data_dir, beside, open)
}

/// [`serve`], the time between two pages read on the clock `now`.
fn serve_by(
    now: impl Fn() -> Instant + Send + Sync + 'static,
    data_dir: &Path,
    beside: Option<&Path>,
    open: impl Fn(Option<&str>) + Send + Sync + 'static,
) -> io::Result<()> {
    let named = lens::control_socket(&ready_dir(data_dir)?, std::process::id());
    let opened: Mutex<Option<Instant>> = Mutex::new(None);
    let answer = move |line: &str| {
        if line == PING {
            return "ok\n".to_string();
        }
        let Some(token) = line.strip_prefix(REQUESTS) else {
            return "err bad-request\n".to_string();
        };
        let mut opened = locked(&opened);
        let now = now();
        if opened.is_none_or(|at| now.saturating_duration_since(at) >= OPENS_EVERY) {
            *opened = Some(now);
            open(token.strip_prefix(TOKEN).filter(|token| is_token(token)));
        }
        "ok\n".to_string()
    };
    let answer = std::sync::Arc::new(answer);
    let listen = |at: &Path| {
        let answer = std::sync::Arc::clone(&answer);
        lens::bind_and_serve(at, move |listener| {
            lens::serve(listener, move |line| answer(line))
        })
    };
    if let Some(beside) = beside {
        let kept = ready_dir(beside).and_then(|dir| {
            if is_one_dir(&dir, &console_control_dir(data_dir))? {
                return Err(io::ErrorKind::AlreadyExists.into());
            }
            let socket = lens::control_socket(&dir, std::process::id());
            listen(&socket)?;
            Ok(socket)
        });
        if let Ok(socket) = kept {
            let _ = std::fs::remove_file(&named);
            return std::os::unix::fs::symlink(socket, named);
        }
    }
    listen(&named)
}

/// Whether `token` can be one: it is handed on in a line, then in the environment of a program.
fn is_token(token: &str) -> bool {
    (1..=TOKEN_MAX).contains(&token.len()) && !token.chars().any(char::is_control)
}

/// Whether a console runs that would take a click.
pub(super) fn one_runs(data_dir: &Path) -> bool {
    one_hears(data_dir, PING)
}

/// Have a console open the page of what waits. `token` is the one the desktop gave for the click.
/// Whether one was there to.
pub(crate) fn open_requests(data_dir: &Path, token: Option<&str>) -> bool {
    let token = token.filter(|token| is_token(token));
    let token = token.map(|token| format!("{TOKEN}{token}"));
    one_hears(
        data_dir,
        &format!("{REQUESTS}{}", token.unwrap_or_default()),
    )
}

/// Say `line` to the consoles of `data_dir` one after the other, until one answers that it heard.
/// Those of the highest pids come first: of two that run, the one started last is most often the
/// one in use.
fn one_hears(data_dir: &Path, line: &str) -> bool {
    let dir = console_control_dir(data_dir);
    let until = Instant::now() + ASKED_WITHIN;
    let pids = console_pids(&dir).into_iter().rev();
    pids.take_while(|_| Instant::now() < until)
        .any(|pid| hears(&lens::control_socket(&dir, pid), line).is_ok_and(|heard| heard))
}

/// Say `line` to the console at `socket`, and answer whether it heard.
fn hears(socket: &Path, line: &str) -> io::Result<bool> {
    let mut stream = lens::connect(socket, ANSWERS_WITHIN)?;
    stream.write_all(format!("{line}\n").as_bytes())?;
    let mut answer = String::new();
    stream.take(16).read_to_string(&mut answer)?;
    Ok(answer == "ok\n")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::TmpDir;
    use std::os::unix::net::UnixListener;
    use std::sync::Arc;

    /// What a console was asked to open, one token a page.
    type Opened = Arc<Mutex<Vec<Option<String>>>>;

    /// A console of `data_dir` that notes what it would open.
    fn console(data_dir: &Path) -> Opened {
        let opened = Opened::default();
        let noted = Arc::clone(&opened);
        serve(data_dir, None, move |token| {
            locked(&noted).push(token.map(str::to_string));
        })
        .expect("the socket is bound");
        opened
    }

    /// A click reaches the console that runs, past the sockets of those that ended, and opens one page
    /// however many times it is made.
    #[test]
    fn a_click_opens_the_page_of_a_console_that_runs() {
        let data = TmpDir::new();
        assert!(!one_runs(data.path()));
        assert!(!open_requests(data.path(), None));

        // Its clock is the test's, so that no time passes between two clicks but what is said to.
        let (opened, later) = (Opened::default(), Arc::new(Mutex::new(Duration::ZERO)));
        let (noted, clock, start) = (Arc::clone(&opened), Arc::clone(&later), Instant::now());
        let now = move || start + *locked(&clock);
        serve_by(now, data.path(), None, move |token| {
            locked(&noted).push(token.map(str::to_string));
        })
        .expect("the socket is bound");
        assert!(one_runs(data.path()));
        assert_eq!(*locked(&opened), [], "asking whether it runs opens nothing");
        assert!(open_requests(data.path(), Some("a token_TIME7")));
        *locked(&later) = OPENS_EVERY - Duration::from_nanos(1);
        assert!(open_requests(data.path(), None));
        assert_eq!(*locked(&opened), [Some("a token_TIME7".to_string())]);

        // Of pids above any other: one whose console ended, and one whose console is stopped.
        let dir = console_control_dir(data.path());
        let socket_of = |pid| lens::control_socket(&dir, pid);
        drop(UnixListener::bind(socket_of(u32::MAX)).unwrap());
        let stopped = UnixListener::bind(socket_of(u32::MAX - 1)).unwrap();
        *locked(&later) = OPENS_EVERY;
        assert!(open_requests(data.path(), None));
        assert_eq!(locked(&opened)[1..], [None]);

        stopped.set_nonblocking(true).unwrap();
        assert!(stopped.accept().is_ok(), "the highest pid is asked first");

        std::fs::remove_file(socket_of(std::process::id())).unwrap();
        assert!(!one_runs(data.path()), "one that is stopped takes no click");
        // Nor does whatever else answers there, as a console does that refuses who asks.
        let _refuses = lens::bind_and_serve(&socket_of(7), |listener| {
            lens::serve(listener, |_| String::new())
        });
        assert!(!one_runs(data.path()));

        // Several that are stopped do not add up: each takes the time it is given to answer, and
        // the last of more than that time allows is not asked.
        let more = |n| UnixListener::bind(socket_of(u32::MAX - n)).unwrap();
        let more: Vec<_> = (2..8).map(more).collect();
        assert!(!one_runs(data.path()));
        let last = more.last().unwrap();
        last.set_nonblocking(true).unwrap();
        assert!(last.accept().is_err(), "the time for the consoles is over");
    }

    /// The sockets of the consoles that are gone are cleared by the next one, and no other is.
    #[test]
    fn a_console_clears_the_sockets_of_those_that_are_gone() {
        let data = TmpDir::new();
        let dir = console_control_dir(data.path());
        lens::ensure_control_dir(&dir).unwrap();
        // No process has a pid that high, and the parent of this one is there.
        let gone = lens::control_socket(&dir, i32::MAX as u32);
        let runs = lens::control_socket(&dir, std::os::unix::process::parent_id());
        for socket in [&gone, &runs] {
            drop(UnixListener::bind(socket).unwrap());
        }
        let _opened = console(data.path());
        assert!(!gone.exists());
        assert!(runs.exists());
    }

    /// A console that serves the sessions of a volume hears their clicks, and does not keep the
    /// volume from being detached.
    #[test]
    fn a_console_leaves_the_volume_its_data_is_in_free() {
        let dir = TmpDir::new();
        if let Err(why) = crate::testutil::alone_with_mounts(
            concat!(module_path!(), "::a_volume_goes_and_comes_back"),
            dir.path(),
            "the volume of a console",
        ) {
            skip_incapable!("skipping: {why}");
        }
    }

    /// The body of [`a_console_leaves_the_volume_its_data_is_in_free`], a mount of its own standing
    /// for the volume.
    #[test]
    #[ignore = "run alone, in a user and mount namespace of the test that runs it"]
    fn a_volume_goes_and_comes_back() {
        crate::testutil::when_run_alone(|dir| {
            let dir = Path::new(dir);
            let (plain, kept, volume) = (dir.join("plain"), dir.join("kept"), dir.join("volume"));
            std::fs::create_dir(&kept)?;
            std::fs::create_dir(&volume)?;
            let c_path = |path: &Path| std::ffi::CString::new(path.as_os_str().as_encoded_bytes());
            let (from, at) = (c_path(&kept)?, c_path(&volume)?);
            let told = |rc: libc::c_int| match rc {
                0 => Ok(()),
                _ => Err(io::Error::last_os_error()),
            };
            let mount = || {
                let (none, no_data) = (std::ptr::null(), std::ptr::null());
                // SAFETY: NUL-terminated strings that outlive the call, no type and no data,
                // neither of which a bind reads.
                told(unsafe {
                    libc::mount(from.as_ptr(), at.as_ptr(), none, libc::MS_BIND, no_data)
                })
            };
            mount()?;
            serve(&volume, Some(&plain), |_| {})?;
            assert!(one_runs(&volume));
            // SAFETY: a NUL-terminated string that outlives the call.
            told(unsafe { libc::umount2(at.as_ptr(), 0) })?;
            assert!(!one_runs(&volume));
            mount()?;
            assert!(one_runs(&volume));
            Ok(())
        });
    }

    /// The link of a console outlives a volume that is detached and mounted again, and the one of a
    /// console that is gone is cleared with its socket.
    #[test]
    fn a_console_is_found_by_a_link_beside_the_data_it_serves() {
        let tmp = TmpDir::new();
        let (plain, volume) = (tmp.path().join("plain"), tmp.path().join("volume"));
        let own = std::process::id();
        for dir in [&plain, &volume] {
            let dir = ready_dir(dir).unwrap();
            let gone = lens::control_socket(&dir, i32::MAX as u32);
            match dir.starts_with(&plain) {
                true => drop(UnixListener::bind(gone).unwrap()),
                false => std::os::unix::fs::symlink("/gone", gone).unwrap(),
            }
        }
        // One of the same pid, which is live again, is written over.
        let named = lens::control_socket(&console_control_dir(&volume), own);
        std::os::unix::fs::symlink("/gone", &named).unwrap();
        serve(&volume, Some(&plain), |_| {}).unwrap();
        assert!(one_runs(&volume));
        let socket = lens::control_socket(&console_control_dir(&plain), own);
        assert_eq!(std::fs::read_link(&named).unwrap(), socket);
        for dir in [&plain, &volume] {
            assert_eq!(console_pids(&console_control_dir(dir)), [own], "{dir:?}");
        }
        // The data beside itself, under its own name or another, has the socket alone.
        let other = tmp.path().join("other");
        std::os::unix::fs::symlink(&plain, &other).unwrap();
        for beside in [&plain, &other] {
            serve(&plain, Some(beside), |_| {}).unwrap();
            assert!(std::fs::read_link(&socket).is_err(), "{beside:?}");
            assert!(one_runs(&plain), "{beside:?}");
        }
        // Where none can be bound beside it, the console listens in the data all the same.
        let long = tmp.path().join("a".repeat(120));
        serve(&volume, Some(&long), |_| {}).unwrap();
        assert!(std::fs::read_link(&named).is_err());
        assert!(one_runs(&volume));
    }

    /// A token that could end the line or the environment it is handed on in is left out, and the
    /// page is opened without it.
    #[test]
    fn a_token_is_one_line_of_a_few_characters() {
        for token in ["a\nREQUESTS", "a\0b", "", &"a".repeat(TOKEN_MAX + 1)] {
            let data = TmpDir::new();
            let opened = console(data.path());
            assert!(open_requests(data.path(), Some(token)));
            assert_eq!(*locked(&opened), [None], "{token:?}");
        }
        // Neither does the console take one from whoever asks.
        let data = TmpDir::new();
        let opened = console(data.path());
        let socket = lens::control_socket(&console_control_dir(data.path()), std::process::id());
        let say = |line: &str| {
            let mut stream = lens::connect(&socket, Duration::from_secs(10)).unwrap();
            stream.write_all(line.as_bytes()).unwrap();
            let mut answer = String::new();
            stream.read_to_string(&mut answer).unwrap();
            answer
        };
        assert_eq!(say("STOP\n"), "err bad-request\n");
        assert_eq!(*locked(&opened), []);
        assert_eq!(say("REQUESTS token=a\0b\n"), "ok\n");
        assert_eq!(*locked(&opened), [None]);
    }

    /// The socket is where nobody but the user reaches it, whatever the directory was before.
    #[test]
    fn the_socket_is_in_a_directory_of_the_user_alone() {
        use std::os::unix::fs::PermissionsExt as _;
        let data = TmpDir::new();
        let dir = console_control_dir(data.path());
        std::fs::create_dir(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        let _opened = console(data.path());
        let mode = std::fs::metadata(&dir).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o700);
    }
}

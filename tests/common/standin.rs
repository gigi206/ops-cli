//! A stand-in for a live session, for the suites that answer what it parked or load rules into it
//! over its control sockets: it says what the test has it say, and keeps what it was asked.

use super::project::Project;

/// Join `thread`, which finishes on its own once what it serves or reads has ended: a stand-in
/// session's replies spent, or a killed follow's pipe closed. One still running after a few seconds
/// fails the test with `what` rather than holding it in `accept` or `read` for good.
#[track_caller]
pub fn join_within<T>(thread: std::thread::JoinHandle<T>, what: impl FnOnce() -> String) -> T {
    use std::time::{Duration, Instant};
    let deadline = Instant::now() + Duration::from_secs(10);
    while !thread.is_finished() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(thread.is_finished(), "{}", what());
    thread.join().expect("the thread ended without panicking")
}

/// How a [`StandIn`] handles one connection: the bytes it writes once it has read the command, or a
/// close before the command is read, which is what a server does to a peer it refuses.
pub enum Reply<'a> {
    Bytes(&'a [u8]),
    CloseUnread,
}

/// A stand-in for session `pid`: its egress control socket under `fx`'s data directory answers one
/// connection per entry of `replies`, in order, and keeps the command line each connection sent.
///
/// Once the replies are spent the socket's file stays, with nothing listening on it, so a test can
/// run sbx again to show that a second run is refused before it would connect.
pub struct StandIn {
    pid: u32,
    socket: std::path::PathBuf,
    replies: usize,
    asked: std::sync::Arc<std::sync::Mutex<Vec<String>>>,
    server: std::thread::JoinHandle<()>,
}

/// Wait until nothing takes a connection on `socket`, whose listener has been dropped.
pub fn no_longer_served(socket: &std::path::Path) {
    let gone = super::procs::wait_until(
        std::time::Instant::now() + std::time::Duration::from_secs(30),
        || std::os::unix::net::UnixStream::connect(socket).is_err(),
    );
    assert!(gone, "{} is still served", socket.display());
}

impl StandIn {
    pub fn serve(fx: &Project, pid: u32, replies: &[&str]) -> StandIn {
        let replies: Vec<Reply> = replies.iter().map(|r| Reply::Bytes(r.as_bytes())).collect();
        Self::serve_with(fx, pid, &replies)
    }

    /// [`StandIn::serve`], with each connection handled as its [`Reply`] says. A connection closed
    /// before its command is read leaves no command line behind.
    pub fn serve_with(fx: &Project, pid: u32, replies: &[Reply]) -> StandIn {
        Self::serve_on(fx, "egress", pid, replies)
    }

    /// [`StandIn::serve_with`], on the control socket the session holds under `plane`, the
    /// directory of one of the planes a session is controlled through: `egress`, or `proc`.
    pub fn serve_on(fx: &Project, plane: &str, pid: u32, replies: &[Reply]) -> StandIn {
        use std::io::{BufRead, BufReader, Write};
        let sockets = fx.data_home.path().join("sbx").join(plane);
        std::fs::create_dir_all(&sockets).unwrap();
        let socket = sockets.join(format!("control-{pid}.sock"));
        let listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
        let asked = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let seen = std::sync::Arc::clone(&asked);
        let replies: Vec<Option<Vec<u8>>> = replies
            .iter()
            .map(|r| match r {
                Reply::Bytes(bytes) => Some(bytes.to_vec()),
                Reply::CloseUnread => None,
            })
            .collect();
        let count = replies.len();
        let server = std::thread::spawn(move || {
            for reply in replies {
                let (stream, _) = listener.accept().unwrap();
                let Some(reply) = reply else {
                    drop(stream);
                    continue;
                };
                let mut cmd = String::new();
                BufReader::new(&stream).read_line(&mut cmd).unwrap();
                seen.lock().unwrap().push(cmd.trim_end().to_string());
                (&stream).write_all(&reply).unwrap();
            }
        });
        StandIn {
            pid,
            socket,
            replies: count,
            asked,
            server,
        }
    }

    /// Whether no sbx run connected to this session, which has one reply to give: it is still there
    /// for a probe of the test's own.
    #[track_caller]
    pub fn left_alone(self) -> bool {
        use std::io::{Read as _, Write as _};
        if let Ok(mut probe) = std::os::unix::net::UnixStream::connect(&self.socket) {
            probe.write_all(b"PROBE\n").unwrap();
            probe.read_to_end(&mut Vec::new()).unwrap();
        }
        self.asked() == ["PROBE"]
    }

    /// The command line of each connection, once the sbx run that was to make them has exited. A
    /// reply never asked for fails the test here.
    ///
    /// A session with no reply to give is one whose socket nobody serves, and it is handed back
    /// once that is so: a child a neighbouring test forked may hold a copy of the listener until it
    /// execs, and takes a connection for as long as it does.
    #[track_caller]
    pub fn asked(self) -> Vec<String> {
        let StandIn {
            pid,
            socket,
            replies,
            asked,
            server,
        } = self;
        join_within(server, || {
            format!(
                "session {pid} was asked {:?}, and {replies} connection(s) were expected",
                asked.lock().unwrap()
            )
        });
        if replies == 0 {
            no_longer_served(&socket);
        }
        asked.lock().unwrap().clone()
    }
}

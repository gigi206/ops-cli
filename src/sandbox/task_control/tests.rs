use super::*;
// Production reads every line through `read_request_line`, which brings its own; a test client
// speaks the protocol from the other side and reads replies straight off the socket.
use crate::config::{OutputDisposition, ParamBound, TaskParam, TaskSpec};
use crate::sandbox::proc_enforce::Refused;
use crate::testutil::TmpDir;
use std::io::BufRead;
use std::process::Command;
use std::time::Duration;

// --- what a caller can make the host hold ---

/// Drive `read_payloads` from the other end of a socketpair, the way the cage drives it.
///
/// The writer runs on its own thread because the point of these tests is a request larger than
/// the socket buffer: writing it from the reading thread would block against itself.
fn read_payloads_of(request: Vec<u8>) -> io::Result<Result<Payloads, &'static str>> {
    let (ours, theirs) = UnixStream::pair().expect("socketpair");
    let writer = std::thread::spawn(move || {
        let mut theirs = theirs;
        // Ignored: a refusal closes the socket while this is still writing, which is the
        // outcome under test rather than a failure of it.
        let _ = theirs.write_all(&request);
    });
    let out = read_payloads(&mut BufReader::new(ours));
    let _ = writer.join();
    out
}

/// A session that stopped accepting, its queue full, holds none of the plane's clients: each gives
/// up at the connection, and an invocation is reported as never started.
#[test]
fn a_session_that_stopped_accepting_holds_no_client() {
    let dir = TmpDir::new();
    let socket = dir.join("full.sock");
    let _full = crate::testutil::stopped_accepting(&socket);
    type Client = fn(&Path) -> io::Result<()>;
    let clients: [(&str, Client); 4] = [
        ("LIST", |s| client::list(s, client::Reach::Host).map(drop)),
        ("LOG", |s| read_log(s).map(drop)),
        ("RUN", |s| {
            client::run(
                s,
                client::Reach::Host,
                "t",
                &BTreeMap::new(),
                &BTreeMap::new(),
            )
            .map(drop)
        }),
        ("DETACH", |s| {
            client::run_detached(s, "t", &BTreeMap::new(), &BTreeMap::new()).map(drop)
        }),
    ];
    let (tx, rx) = std::sync::mpsc::channel();
    for (name, ask) in clients {
        let (tx, socket) = (tx.clone(), socket.clone());
        std::thread::spawn(move || tx.send((name, ask(&socket))));
    }
    for _ in 0..clients.len() {
        let (name, asked) = rx
            .recv_timeout(3 * PLANE_IO_TIMEOUT)
            .expect("a client is still held by a listener that never accepts");
        let e = asked.expect_err(name);
        assert_eq!(e.kind(), io::ErrorKind::WouldBlock, "{name}: {e}");
        assert!(!client::may_have_run(&e), "{name}");
    }
}

/// A plane that takes a `DETACH` and never answers it is given up on, as for any verb answered at
/// once, and the operation is then one that may have started.
#[test]
fn a_detached_start_that_is_never_answered_is_given_up_on() {
    let dir = TmpDir::new();
    let socket = dir.join("silent.sock");
    let _silent = UnixListener::bind(&socket).unwrap();
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        tx.send(client::run_detached(&socket, "t", &BTreeMap::new(), &BTreeMap::new()).map(drop))
    });
    let e = rx
        .recv_timeout(3 * PLANE_IO_TIMEOUT)
        .expect("the start is still waiting for an answer")
        .expect_err("nobody answers");
    assert_eq!(e.kind(), io::ErrorKind::WouldBlock, "{e}");
    assert!(client::may_have_run(&e));
}

/// A request line that never ends is refused instead of being buffered.
///
/// The plane's threads belong to the sbx process, and the socket the cage speaks on is bound
/// host-side: what is read here is outside the cgroup that bounds the cage's own memory, so an
/// unterminated line is host memory the cage could take.
///
/// The peer holds its end **open**, and that is what makes this test measure the ceiling. A
/// flood that ends in EOF is refused for having no final newline whatever the ceiling is, so a test
/// written that way passes with the bound removed. Here an unbounded read has nothing to return and
/// the answer never comes, which the timeout turns into a failure rather than a hang. The flood is
/// finite for the same reason it is written at all.
#[test]
fn a_request_line_that_never_ends_is_refused_rather_than_buffered() {
    let (ours, theirs) = UnixStream::pair().expect("socketpair");
    let mut peer = theirs.try_clone().expect("clone");
    let flood = std::thread::spawn(move || {
        let chunk = vec![b'x'; 64 * 1024];
        for _ in 0..(4 * MAX_PAYLOAD_BYTES / chunk.len()) {
            // The refusal closes the reading end, and this stops rather than failing the test:
            // being unable to finish the flood is the outcome under test.
            if peer.write_all(&chunk).is_err() {
                break;
            }
        }
    });

    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(read_payloads(&mut BufReader::new(ours)).map_err(|e| e.kind()));
    });
    let outcome = rx
        .recv_timeout(std::time::Duration::from_secs(10))
        .expect("a read that followed the flood instead of stopping at the ceiling");
    assert_eq!(outcome, Err(io::ErrorKind::InvalidData));

    drop(theirs);
    let _ = flood.join();
}

/// A payload must weigh what it is charged.
///
/// `String::from_utf8_lossy` replaces every invalid byte with a three-byte U+FFFD, so a payload
/// declared and charged `len` was retained as up to `3 * len`: [`MAX_REQUEST_BYTES`] — the one
/// bound between the cage and a thread whose memory is sbx's, outside the cgroup bounding the
/// cage's — admitted three times what its own doc says it admits, across all
/// [`MAX_CONCURRENT_CONNS`] connections at once and with nothing recorded anywhere. Refusing the
/// payload keeps its charge exact by construction; the second half pins that this is a refusal
/// of bytes that are not text and not of text that is merely multi-byte.
#[test]
fn a_payload_that_is_not_utf8_is_refused_rather_than_expanded_past_the_ceiling() {
    let mut request = Vec::new();
    request.extend_from_slice(b"param k 4\n");
    request.extend_from_slice(&[0xff, 0xff, 0xff, 0xff]);
    request.extend_from_slice(b"\nrun\n");
    assert_eq!(
        read_payloads_of(request).expect("the read itself succeeds"),
        Err("payload is not valid UTF-8")
    );

    // Multi-byte text is not what this refuses, and what is stored is exactly what was charged.
    let value = "SELECT 1\nFROM café".as_bytes();
    let mut request = Vec::new();
    request.extend_from_slice(format!("param sql {}\n", value.len()).as_bytes());
    request.extend_from_slice(value);
    request.extend_from_slice(b"\nrun\n");
    let (params, _) = read_payloads_of(request)
        .expect("the read itself succeeds")
        .expect("valid UTF-8 is admitted");
    assert_eq!(
        params.get("sql").map(String::len),
        Some(value.len()),
        "the stored value must weigh what the ceiling was told it weighs"
    );
    assert_eq!(
        params.get("sql").map(String::as_str),
        Some("SELECT 1\nFROM café")
    );
}

/// One payload under the ceiling is admitted; the request they add up to is bounded too.
///
/// The per-payload ceiling is not that bound: this request is made of fields each of which is
/// legitimate. Nothing about it is refused until the total is.
#[test]
fn payloads_that_are_each_admissible_are_refused_by_what_they_add_up_to() {
    let mut request = Vec::new();
    let value = vec![b'v'; MAX_PAYLOAD_BYTES];
    for i in 0..(MAX_REQUEST_BYTES / MAX_PAYLOAD_BYTES) + 1 {
        request.extend_from_slice(format!("param k{i} {MAX_PAYLOAD_BYTES}\n").as_bytes());
        request.extend_from_slice(&value);
        request.push(b'\n');
    }
    request.extend_from_slice(b"run\n");
    assert_eq!(
        read_payloads_of(request).expect("the read itself succeeds"),
        Err("request too large")
    );
}

/// The log is bounded at 512 *entries*, not bytes, so what one entry may hold is the other half
/// of that bound. The task name is the tail of a `RUN <name>` line, capped only at a mebibyte,
/// and a name matching nothing is stored twice over — once as the entry's task, once inside the
/// `no such task \u{60}{name}\u{60}` reason. A cage asking repeatedly for tasks that do not exist
/// could therefore pin roughly a gibibyte of supervisor memory in a log it cannot even read.
///
/// Sanitising at render time did not bound it: the raw bytes were already in the ring.
#[test]
fn one_log_entry_cannot_hold_a_megabyte_the_cage_chose() {
    let huge = "x".repeat(MAX_PAYLOAD_BYTES);
    let entry = refusal(1, &huge, &format!("no such task `{huge}`"));

    assert!(
        entry.task.len() <= 4 * 512,
        "the stored task name is unbounded: {} bytes",
        entry.task.len()
    );
    let refused = entry
        .refused
        .as_deref()
        .expect("a refusal carries its reason");
    assert!(
        refused.len() <= 4 * 512,
        "the stored reason is unbounded: {} bytes",
        refused.len()
    );
    // Truncated rather than dropped, so the record still says what was asked for.
    assert!(entry.task.starts_with("xxx"), "{}", entry.task);
    assert!(refused.starts_with("no such task"), "{refused}");

    // A name of ordinary length is untouched, or the cap would be rewriting real records.
    let ordinary = refusal(2, "build", "no such task `build`");
    assert_eq!(ordinary.task, "build");
    assert_eq!(ordinary.refused.as_deref(), Some("no such task `build`"));
}

/// A caller sending nothing but keys is bounded too, and by the same rule.
///
/// An empty payload costs no value bytes and a map entry every time, so a ceiling counting
/// only values would not see this at all. The keys are what grows, which is why the bound
/// counts them.
#[test]
fn a_flood_of_empty_payloads_is_bounded_by_the_keys_it_is_made_of() {
    let mut request = Vec::new();
    let key = "k".repeat(1024);
    for i in 0..(MAX_REQUEST_BYTES / 1024) + 1 {
        request.extend_from_slice(format!("param {key}{i} 0\n\n").as_bytes());
    }
    request.extend_from_slice(b"run\n");
    assert_eq!(
        read_payloads_of(request).expect("the read itself succeeds"),
        Err("request too large")
    );
}

/// The field that names nothing is bounded too, and it is the one the rule missed.
///
/// `param  0` declares no key and no payload, so a ceiling counting keys and values saw a cost
/// of zero and let it repeat without end: the count this bound is supposed to bound as a
/// consequence was not bounded at all, and one cage connection could hold a host thread reading
/// eight bytes at a time for as long as it liked. Every field is charged its own framing now,
/// so a field that carries nothing still costs something.
#[test]
fn a_flood_of_fields_that_name_nothing_is_bounded_too() {
    let mut request = Vec::new();
    // `param  0`: an empty key, a zero-length payload, and its closing newline. It is charged at
    // least its request line, eight bytes, so this count exceeds the ceiling whatever else a
    // field is charged.
    let field = b"param  0\n\n";
    let charged = b"param  0".len();
    for _ in 0..(MAX_REQUEST_BYTES / charged) + 1 {
        request.extend_from_slice(field);
    }
    request.extend_from_slice(b"run\n");
    assert_eq!(
        read_payloads_of(request).expect("the read itself succeeds"),
        Err("request too large")
    );
}

/// A field is charged the map entry it becomes, not only its line.
///
/// Its line is all a minimal field is made of, and a small part of what holding it costs (see
/// [`FIELD_ENTRY_BYTES`]): charged its line alone, a request of such fields within
/// [`MAX_REQUEST_BYTES`] held many times that ceiling, on each of [`MAX_CONCURRENT_CONNS`]
/// connections at once. Each field here has a 13-byte line, so with the entry it is charged 269
/// bytes: the 8 MiB hold 31 184 of them and refuse one more.
#[test]
fn a_field_is_charged_the_map_entry_it_becomes() {
    let request = |count: usize| {
        let mut request = Vec::new();
        for i in 0..count {
            request.extend_from_slice(format!("param {i:05} 0\n\n").as_bytes());
        }
        request.extend_from_slice(b"run\n");
        request
    };
    let (params, _) = read_payloads_of(request(31_184))
        .expect("the read itself succeeds")
        .expect("the fields the ceiling holds are admitted");
    assert_eq!(params.len(), 31_184);
    assert_eq!(
        read_payloads_of(request(31_185))
            .expect("the read itself succeeds")
            .err(),
        Some("request too large")
    );
}

/// A payload ends where its length says, on an empty line.
///
/// Were the line after the value read and thrown away whatever it held, a value longer than
/// declared would be admitted cut to its length, its tail taken for the closing line, and one
/// shorter than declared would take the start of the next line into the value. A closing line too
/// long to read, skipped as well, would have the read go on from the middle of it: what follows
/// would be taken for a field of its own, so a request would carry a field its framing never
/// declared.
#[test]
fn a_payload_that_does_not_end_at_its_declared_length_is_refused() {
    for request in [&b"param k 3\nabcdef\nrun\n"[..], b"param k 5\nabc\nrun\n"] {
        assert_eq!(
            read_payloads_of(request.to_vec()).expect("the read itself succeeds"),
            Err("payload does not match its declared length"),
            "{}",
            String::from_utf8_lossy(request)
        );
    }
    let mut request = b"param k 0\n".to_vec();
    request.extend(std::iter::repeat_n(b'x', MAX_PAYLOAD_BYTES));
    request.extend_from_slice(b"param evil 4\nEVIL\nrun\n");
    assert_eq!(
        read_payloads_of(request).map_err(|e| e.kind()),
        Err(io::ErrorKind::InvalidData),
        "a closing line past the bound ends the request, not the line"
    );
}

/// A request that is not framed as one is refused by what is wrong with it, before what it names is
/// held, and a field of exactly the longest there may be is taken.
#[test]
fn a_request_that_is_not_framed_as_one_is_refused_by_name() {
    let asked = |request: String| {
        let read = read_payloads_of(request.into_bytes()).expect("the request is read");
        read.map(|(params, env)| (params.len(), env.len()))
    };
    let past = MAX_PAYLOAD_BYTES + 1;
    for (request, refused) in [
        (format!("param sql {past}\n"), "payload too large"),
        ("param sql ten\n".into(), "malformed payload length"),
        ("param sql -1\n".into(), "malformed payload length"),
        ("param\n".into(), "malformed request line"),
        ("param sql\n".into(), "malformed request line"),
        ("value sql 1\nx\nrun\n".into(), "unknown request field"),
    ] {
        assert_eq!(asked(request.clone()), Err(refused), "{request:?}");
    }
    let longest = "x".repeat(MAX_PAYLOAD_BYTES);
    let request = format!("env PAGER {MAX_PAYLOAD_BYTES}\n{longest}\nrun\n");
    assert_eq!(asked(request), Ok((0, 1)));
}

/// The negative control: an ordinary request is not caught by any of it.
#[test]
fn an_ordinary_request_passes_every_bound() {
    let mut request = Vec::new();
    request.extend_from_slice(b"param sql 8\nSELECT 1\n");
    request.extend_from_slice(b"env TZ 3\nUTC\n");
    request.extend_from_slice(b"run\n");
    let (params, env) = read_payloads_of(request)
        .expect("the read succeeds")
        .expect("an ordinary request is admitted");
    assert_eq!(params.get("sql").map(String::as_str), Some("SELECT 1"));
    assert_eq!(env.get("TZ").map(String::as_str), Some("UTC"));
}

/// One probe of the crossing socket: `Some(reply)` when the plane served it, `None` when it
/// refused the connection.
///
/// A refusal is **not** an empty read, and must not be measured as one. The plane closes a refused
/// connection while the request is still unread in its receive queue, and a Unix socket closed that
/// way resets: the caller sees `ECONNRESET`, not an end-of-file. Emptiness alone would also match a
/// connection that was served but slow to answer, which is a loaded machine rather than a ceiling,
/// so the two are told apart by how the read ended.
fn probe_plane(socket: &Path) -> Option<Vec<u8>> {
    let Ok(mut probe) = UnixStream::connect(socket) else {
        return None;
    };
    if probe.write_all(b"LIST\n").is_err() {
        return None;
    }
    let _ = probe.set_read_timeout(Some(Duration::from_secs(2)));
    let mut reply = Vec::new();
    match probe.read_to_end(&mut reply) {
        // Closed without a word, either way round: reset while the request sat unread, or a
        // clean end-of-file if it had been read first.
        Ok(_) if reply.is_empty() => None,
        Err(e)
            if matches!(
                e.kind(),
                io::ErrorKind::ConnectionReset | io::ErrorKind::BrokenPipe
            ) =>
        {
            None
        }
        // Anything else, including a read that timed out with nothing: served, however slowly.
        _ => Some(reply),
    }
}

/// A connection past the ceiling is refused instead of pinning another host thread.
///
/// Each connection is served on its own thread of the sbx process, and a `RUN` holds its thread for
/// as long as the task's timeout allows. Without a ceiling, a caller opening connections in a loop
/// would spawn host threads until the process could not make another.
///
/// The held connections say nothing: each is accepted and then blocks reading its first line,
/// which is how a slot is held for as long as the test keeps its end open.
#[test]
fn a_connection_past_the_ceiling_is_refused_rather_than_served() {
    let Some((_data, plane, _script)) = plane_and_client(vec![probe_task()]) else {
        skip_incapable!("skipping: bash, socat or head is not on PATH");
        return;
    };
    let mut held = Vec::new();
    for _ in 0..MAX_CONCURRENT_CONNS {
        held.push(UnixStream::connect(&plane.cage_socket).expect("connect"));
    }

    // The accept loop is a thread of its own, so the ceiling is reached shortly after the last
    // connect returns rather than at it.
    let refused = (0..200).any(|_| {
        if probe_plane(&plane.cage_socket).is_none() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(10));
        false
    });
    assert!(refused, "the ceiling never refused a connection");
    // The host's socket has a ceiling of its own: what fills the crossing one does not take from
    // the user the means to see an invocation and to stop it.
    let status = read_status(&plane.log_socket).expect("the host is answered");
    assert!(status.is_empty(), "{status:?}");

    // The negative control, on the same socket: a slot given back is a caller served.
    held.pop();
    let served = (0..200).any(|_| {
        if probe_plane(&plane.cage_socket).is_some() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(10));
        false
    });
    assert!(served, "a returned slot must serve the next caller");
}

/// Stand the production [`serve_cage`] up over a socketpair with a short first-request budget,
/// and hand back the caller's end plus a channel carrying what the server returned.
///
/// [`plane_and_client`] would do this through a real listener, but the budget is what is under
/// test here and the listener passes the real thirty seconds. Same server function either way.
fn cage_conn(budget: Duration) -> (UnixStream, std::sync::mpsc::Receiver<io::Result<()>>) {
    cage_conn_of(probe_task(), "", budget)
}

/// [`cage_conn`] to a session that declares `task`, with `asked` written before it is served.
fn cage_conn_of(
    task: TaskSpec,
    asked: &str,
    budget: Duration,
) -> (UnixStream, std::sync::mpsc::Receiver<io::Result<()>>) {
    let (server, mut client) = UnixStream::pair().expect("socketpair");
    client.write_all(asked.as_bytes()).expect("the request");
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let engine = super::super::task::TaskEngine::inventory_only(vec![task]);
        let log = TaskLog::new();
        let quota = AtomicU64::new(DEFAULT_CALL_QUOTA);
        let _ = tx.send(serve_cage(server, &engine, &log, &quota, budget));
    });
    (client, rx)
}

/// A connection that says nothing is given up on instead of holding its thread and its slot.
///
/// This socket is bound host-side and mounted into the cage. With no read deadline, a connection
/// would be accepted, take one of [`MAX_CONCURRENT_CONNS`] slots and a host thread, and then block
/// in `read` for as long as the peer cares to stay quiet. Thirty-two of those and the plane the
/// agent invokes tasks through would answer nobody for the rest of the session — silently, since a
/// connection refused by the ceiling is deliberately not logged.
///
/// The caller's end stays **open** and simply says nothing, which is what makes this measure
/// the deadline: a peer that closed would be given up on at end-of-file whatever the deadline
/// was, so a test written that way passes with the deadline removed.
#[test]
fn a_connection_that_says_nothing_is_given_up_on_rather_than_holding_its_slot() {
    let budget = Duration::from_millis(200);
    let (held, rx) = cage_conn(budget);
    let out = rx.recv_timeout(Duration::from_secs(5));
    assert!(
        out.is_ok(),
        "a connection that said nothing kept its thread and its slot past the deadline"
    );
    assert!(
        out.expect("the server returned").is_err(),
        "a peer that ran out its deadline is a fault, not a clean hangup"
    );
    drop(held);

    // The negative control: a caller that speaks is served in full. Without it this test would pass
    // just as well against a plane that dropped every connection.
    let (mut client, rx) = cage_conn(FOR_ONE_THAT_SPEAKS);
    client.write_all(b"LIST\n").expect("write LIST");
    let mut reply = String::new();
    BufReader::new(client.try_clone().expect("clone"))
        .read_to_string(&mut reply)
        .expect("read the reply");
    assert!(
        reply.starts_with("task probe\t"),
        "the declared operation must still be listed: {reply:?}"
    );
    assert!(
        reply.ends_with("ok\n"),
        "and the answer completed: {reply:?}"
    );
    assert!(
        rx.recv_timeout(Duration::from_secs(5))
            .expect("the server returned")
            .is_ok(),
        "serving a caller that spoke is not a fault"
    );
}

/// A request trickled a byte at a time cannot outlast the budget by renewing the socket timeout.
///
/// The two halves are not the same bound, which is the whole of [`super::deadline`]: a receive
/// timeout bounds one `read`, and a peer that produces a byte just inside it starts a fresh one
/// every time. So the socket timeout alone would hold this thread for as long as the peer keeps
/// dribbling — here six seconds, and a real one would not stop.
///
/// The peer never writes a newline, so nothing about the request is ever complete; the only
/// thing that can end this is the wall-clock budget over the whole request.
#[test]
fn a_request_trickled_a_byte_at_a_time_cannot_outlast_the_budget() {
    let budget = Duration::from_millis(300);
    let (client, rx) = cage_conn(budget);
    std::thread::spawn(move || {
        let mut peer = client;
        for _ in 0..60 {
            // The write fails once the server has given up and closed, which is the outcome
            // under test rather than a failure of it.
            if peer.write_all(b"L").is_err() {
                return;
            }
            // A third of the budget: each byte lands well inside the socket's own timeout, so
            // that timeout is renewed and never fires.
            std::thread::sleep(budget / 3);
        }
    });
    let out = rx.recv_timeout(Duration::from_secs(2));
    assert!(
        out.is_ok(),
        "a trickled request outlasted its budget by renewing the socket timeout"
    );
    assert!(
        out.expect("the server returned").is_err(),
        "a request that never arrived is a fault, not a clean hangup"
    );
}

/// Stand the production [`serve_host`] up over a socketpair with a short first-request budget,
/// and hand back the caller's end plus a channel carrying what the server returned.
///
/// The sibling of [`cage_conn`], and for the same reason: the budget is what is under test, and a
/// real listener passes the production thirty seconds.
fn host_conn(budget: Duration) -> (UnixStream, std::sync::mpsc::Receiver<io::Result<()>>) {
    host_conn_of(probe_task(), "", budget)
}

/// [`host_conn`] to a session that declares `task`, with `asked` written before it is served.
fn host_conn_of(
    task: TaskSpec,
    asked: &str,
    budget: Duration,
) -> (UnixStream, std::sync::mpsc::Receiver<io::Result<()>>) {
    let (server, mut client) = UnixStream::pair().expect("socketpair");
    client.write_all(asked.as_bytes()).expect("the request");
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let engine = Arc::new(super::super::task::TaskEngine::inventory_only(vec![task]));
        let log = Arc::new(TaskLog::new());
        let results = Arc::new(TaskResults::default());
        let quota = AtomicU64::new(DEFAULT_CALL_QUOTA);
        let _ = tx.send(serve_host(server, &engine, &log, &results, &quota, budget));
    });
    (client, rx)
}

/// A caller that asks and never reads the answer is given up on as one that says nothing is, on
/// both sockets: the write that waits for it holds the same thread and the same slot.
#[test]
fn a_caller_that_never_reads_its_answer_is_given_up_on() {
    // Far past what a socket holds, so the answer can be written only as it is read.
    let mut task = probe_task();
    let params = (0..20_000).map(|n| TaskParam {
        name: format!("{}{n}", "p".repeat(100)),
        bound: ParamBound::Choices(Vec::new()),
        default: None,
    });
    task.params = params.collect();
    let budget = Duration::from_millis(200);
    for (socket, (client, served)) in [
        ("the cage's", cage_conn_of(task.clone(), "LIST\n", budget)),
        ("the host's", host_conn_of(task, "TAKES probe\n", budget)),
    ] {
        let served = served.recv_timeout(Duration::from_secs(60));
        let served = served.unwrap_or_else(|_| panic!("{socket} socket waits for its caller"));
        let ended = served.expect_err("the answer is not written whole").kind();
        assert!(
            matches!(ended, io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut),
            "{socket}: {ended:?}"
        );
        drop(client);
    }
}

/// A host-side reader gives up on a plane that never answers rather than waiting with it.
///
/// The plane here is a socket that is bound and never served: a connect succeeds into its backlog,
/// the request fits the buffer, and the answer never comes, as from a session that is stopped or
/// wedged. Each reader that sends a verb executing nothing — a stop, a status read, a held result,
/// the inventory — returns an error; a `RUN` is not among them, because it answers only when its
/// command ends.
#[test]
fn a_reader_gives_up_on_a_plane_that_never_answers() {
    let dir = TmpDir::new();
    let socket = dir.join("silent.sock");
    let _plane = UnixListener::bind(&socket).expect("bind a plane that never answers");
    type Reader = fn(&Path) -> io::Result<()>;
    let readers: [(&str, Reader); 4] = [
        ("stop", |s| stop_invocation(s, 1).map(drop)),
        ("status", |s| read_status(s).map(drop)),
        ("result", |s| client::result(s, 1).map(drop)),
        ("list", |s| client::list(s, client::Reach::Host).map(drop)),
    ];
    let (done, finished) = std::sync::mpsc::channel();
    for (name, read) in readers {
        let (socket, done) = (socket.clone(), done.clone());
        std::thread::spawn(move || {
            let _ = done.send((name, read(&socket).is_err()));
        });
    }
    let deadline = std::time::Instant::now() + PLANE_IO_TIMEOUT + Duration::from_secs(10);
    for _ in 0..4 {
        let left = deadline.saturating_duration_since(std::time::Instant::now());
        let (name, failed) = finished
            .recv_timeout(left)
            .expect("a reader still waits on a plane that never answers");
        assert!(
            failed,
            "`{name}` read an answer from a plane that never gave one"
        );
    }
}

/// A `head=` or `dropped=` the plane sent that does not read is an error, never `0`.
///
/// Read as `0`, a `head` that did not parse sent a follow read back to the start of the log, which
/// then showed every entry again, and a `dropped` that did not parse hid the entries the ring had
/// lost. A plane too old to send either line is another matter, and still reads as `0`: the
/// reader then declines to follow it.
#[test]
fn a_log_head_or_dropped_count_that_does_not_parse_is_an_error() {
    let read = |answer: &'static [u8]| {
        let dir = TmpDir::new();
        let socket = dir.join("plane.sock");
        let listener = UnixListener::bind(&socket).expect("bind the plane");
        std::thread::spawn(move || {
            if let Ok((mut conn, _)) = listener.accept() {
                let mut request = String::new();
                let _ = BufReader::new(&conn).read_line(&mut request);
                let _ = conn.write_all(answer);
            }
        });
        read_entries(&socket, None)
    };
    for answer in [&b"head=x\nok\n"[..], b"dropped=x\nhead=3\nok\n"] {
        let e = read(answer).expect_err(&String::from_utf8_lossy(answer));
        assert_eq!(
            e.kind(),
            io::ErrorKind::InvalidData,
            "{}",
            String::from_utf8_lossy(answer)
        );
    }
    let (_, head, dropped) = read(b"dropped=2\nhead=5\nok\n").expect("a whole answer");
    assert_eq!((head, dropped), (5, 2));
    let (_, head, dropped) = read(b"ok\n").expect("an older plane's answer");
    assert_eq!(
        (head, dropped),
        (0, 0),
        "an older plane is read, and not followed"
    );
}

/// A `LOG` is the verb alone, or with the one `after=<seq>` cursor its client sends.
///
/// Anything else is refused. A verb that merely begins with `LOG` is another verb, and a cursor
/// that does not read is not an absent one, which would answer a follow read with the whole log:
/// the egress plane refuses the same cursors for that reason.
#[test]
fn a_log_request_that_is_not_one_is_refused() {
    let ask = |request: &str| {
        let (mut conn, _served) = host_conn(Duration::from_secs(5));
        writeln!(conn, "{request}").expect("send the request");
        let mut reply = String::new();
        std::io::Read::read_to_string(&mut conn, &mut reply).expect("read the reply");
        reply
    };
    for bad in [
        "LOGxyz",
        "LOG after=x",
        "LOG after=",
        "LOG after=1 after=2",
        "LOG before=1",
    ] {
        let reply = ask(bad);
        assert!(reply.starts_with("err "), "`{bad}` was answered: {reply}");
    }
    for good in ["LOG", "LOG after=0", "LOG after=7"] {
        let reply = ask(good);
        assert!(reply.starts_with("head="), "`{good}` was refused: {reply}");
    }
}

/// The host-only socket gives up on a silent connection rather than holding its thread and slot.
///
/// It has its own [`MAX_CONCURRENT_CONNS`] ceiling and its own thread per connection, so the
/// exhaustion [`CAGE_FIRST_REQUEST`] exists to prevent is reachable here too — and this is the
/// socket `sbx task status` and `sbx task stop` are answered on, so 32 stalled callers take away
/// the only lever for ending a running invocation, silently.
///
/// The caller's end stays **open** and simply says nothing, for the reason the crossing socket's
/// twin gives: a peer that closed would be given up on at end-of-file whatever the deadline was.
#[test]
fn a_silent_caller_on_the_host_socket_is_given_up_on_rather_than_holding_its_slot() {
    let budget = Duration::from_millis(200);
    let (held, rx) = host_conn(budget);
    let out = rx.recv_timeout(Duration::from_secs(5));
    assert!(
        out.is_ok(),
        "a connection that said nothing kept its thread and its slot past the deadline"
    );
    assert!(
        out.expect("the server returned").is_err(),
        "a peer that ran out its deadline is a fault, not a clean hangup"
    );
    drop(held);

    // The negative control: a caller that speaks is served in full. Without it this test would pass
    // just as well against a plane that dropped every connection.
    let (mut client, rx) = host_conn(FOR_ONE_THAT_SPEAKS);
    client.write_all(b"STATUS\n").expect("write STATUS");
    let mut reply = String::new();
    BufReader::new(client.try_clone().expect("clone"))
        .read_to_string(&mut reply)
        .expect("read the reply");
    assert_eq!(
        reply, "ok\n",
        "an idle plane answers STATUS with nothing running"
    );
    assert!(
        rx.recv_timeout(Duration::from_secs(5))
            .expect("the server returned")
            .is_ok(),
        "serving a caller that spoke is not a fault"
    );
}

/// A value with the two properties a line-oriented client would get wrong: an embedded newline
/// (which would forge a protocol line if it were not length-framed) and a multi-byte character
/// (which a client counting characters instead of bytes would under-announce).
const AWKWARD: &str = "SELECT 1\nFROM caf\u{e9}";

/// How long a connection that speaks is given, where the test bounds one that does not far below: it
/// is served at once, and a thread scheduled late must not read as a caller that kept quiet.
const FOR_ONE_THAT_SPEAKS: Duration = Duration::from_secs(5);

/// The value [`probe_task`] fixes for `PROBE_LABEL`, which no field about it may carry.
const FIXED_VALUE: &str = "fixed-by-the-declaration";

pub(crate) fn probe_task() -> TaskSpec {
    TaskSpec {
        unmask: Vec::new(),
        name: "probe".into(),
        description: Some("a declared operation for the wire".into()),
        cmd: vec!["/nonexistent/program".into(), "{sql}".into()],
        // A closed choice makes the server the oracle: it accepts the invocation only if the
        // exact bytes arrived, so "the value crossed intact" is something the plane decides
        // rather than something the test asserts about itself.
        params: vec![TaskParam {
            name: "sql".into(),
            bound: ParamBound::Choices(vec![AWKWARD.to_string()]),
            default: None,
        }],
        secrets: vec![],
        injections: vec![],
        env: BTreeMap::from([("PROBE_LABEL".to_string(), FIXED_VALUE.to_string())]),
        env_allow: vec![],
        stdout: OutputDisposition::Show,
        stderr: OutputDisposition::Show,
        timeout: Duration::from_secs(30),
        max_output: 4096,
        network: vec![],
        nonce: false,
        packages: vec![],
        spawn: None,
        exec: Default::default(),
        output: false,
        origin: crate::config::TaskOrigin::Project,
        timeout_from: crate::config::Ceiling::Declared,
        max_output_from: crate::config::Ceiling::Declared,
    }
}

/// A live plane serving `tasks`, plus a client script pointed at it.
///
/// The server is the production one — [`start`] and [`serve_cage`], not a stand-in — and the
/// client is written by the production generator. Only the programs differ: the shipped client
/// names the cage's shell and `socat`, and here it names the host's, because that is what a test
/// process can execute. That the launcher passes the cage's own is a separate, static fact.
pub(crate) fn plane_and_client(tasks: Vec<TaskSpec>) -> Option<(TmpDir, TaskPlane, PathBuf)> {
    plane_and_client_inner(tasks, None)
}

/// [`plane_and_client`] whose engine launches `launcher` instead of `/nonexistent/bwrap`.
///
/// The script is written into the plane's own `TmpDir`, so it lives exactly as long as the
/// fixture and needs no cleanup of its own.
fn plane_and_client_with_launcher(
    tasks: Vec<TaskSpec>,
    launcher: &str,
) -> Option<(TmpDir, TaskPlane, PathBuf)> {
    plane_and_client_inner(tasks, Some(launcher))
}

fn plane_and_client_inner(
    tasks: Vec<TaskSpec>,
    launcher: Option<&str>,
) -> Option<(TmpDir, TaskPlane, PathBuf)> {
    let data = TmpDir::new();
    let plane = plane_at(data.path(), std::process::id(), tasks, launcher)?;
    let [bash, socat, head] = client_programs()?;
    let script = data.path().join("client");
    super::super::task_shim::write(
        &script,
        &bash,
        &socat,
        &head,
        plane.cage_socket.to_str().expect("a utf-8 socket path"),
        Duration::from_secs(30),
    )
    .expect("write the client");
    Some((data, plane, script))
}

/// The plane of the session `pid` in the data directory `data`, offering `tasks`. Its cage is
/// `launcher`, a script standing in for bubblewrap that is given the arguments of a cage, or is
/// never started. `None` where a program the in-cage client needs is missing.
pub(crate) fn plane_at(
    data: &Path,
    pid: u32,
    tasks: Vec<TaskSpec>,
    launcher: Option<&str>,
) -> Option<TaskPlane> {
    let [bash, socat, head] = client_programs()?;
    let engine = super::super::task::TaskEngine::inventory_only(tasks);
    let engine = match launcher {
        None => engine,
        Some(body) => engine.with_launcher(stand_in(data, &bash, body)),
    };
    let programs = ClientPrograms {
        bash: &bash,
        socat: &socat,
        head: &head,
    };
    Some(start(data, pid, engine, &programs, None).expect("start"))
}

/// `bash`, `socat` and `head`, which the in-cage client is made of.
fn client_programs() -> Option<[PathBuf; 3]> {
    let [bash, socat, head] = ["bash", "socat", "head"].map(crate::pathfind::find_on_path);
    Some([bash?, socat?, head?])
}

/// The script `body` in `dir`, standing in for bubblewrap. It ends as a command that failed does by
/// `ends <code>`, which reports the code where bubblewrap would: a plain `exit <code>` is a cage
/// that was never set up.
pub(crate) fn stand_in(dir: &Path, bash: &Path, body: &str) -> PathBuf {
    let launcher = dir.join("launcher");
    let script = format!(
        "#!{}\n_before= _status=\nfor _arg; do\n\
         [ \"$_before\" = --json-status-fd ] && _status=$_arg; _before=$_arg\ndone\n\
         ends() {{ printf '{{ \"exit-code\": %s }}\\n' \"$1\" >&\"$_status\"; exit \"$1\"; }}\n\
         {body}\n",
        bash.display()
    );
    crate::testutil::write_executable(&launcher, &script);
    launcher
}

/// A directory left by a session that is gone is neither listed nor left behind.
///
/// Nothing removes it at the time: a `SIGKILL`ed launcher never runs its `Drop`, and stopping a
/// session sweeps its process tree, not its files. So the listing has to be the thing that
/// heals — otherwise naming a session degrades, after a few crashes, into choosing among pids
/// that are all dead.
#[test]
fn a_dead_sessions_directory_is_neither_listed_nor_left_behind() {
    let data = TmpDir::new();
    let live = std::process::id();

    // A directory stamped with an incarnation that is not this process's: whatever pid wrote it,
    // that incarnation is gone. Pid 1 is certain to exist, so the pair is what fails here while the
    // bare pid would have passed.
    //
    // The stamp is `u64::MAX` rather than a small number, and that is the whole of what makes the
    // fixture sound. A start time counts clock ticks since boot, so a process that started in the
    // first tick of one carries `1` — on a host booted moments earlier, which a freshly
    // provisioned machine is, `"1"` is pid 1's *true* incarnation and the directory is then
    // correctly kept. No running process can carry `u64::MAX`, and it still parses as the `u64` the
    // reader expects, so the exact branch applies rather than the weaker one taken for a stamp that
    // cannot be read.
    let dead = task_dir(data.path(), 1);
    std::fs::create_dir_all(&dead).unwrap();
    std::fs::write(dead.join("incarnation"), u64::MAX.to_string()).unwrap();
    std::fs::write(dead.join("control.sock"), "not really a socket").unwrap();

    let mine = task_dir(data.path(), live);
    std::fs::create_dir_all(&mine).unwrap();
    let ticks = crate::session::read_start_ticks(live).expect("our own start time");
    std::fs::write(mine.join("incarnation"), ticks.to_string()).unwrap();

    assert_eq!(
        session_pids(data.path()),
        vec![live],
        "only a session that is still running may be offered to a caller"
    );
    assert!(
        !dead.exists(),
        "the dead session's directory must be removed, not merely skipped — otherwise it \
         accumulates until the listing is useless"
    );
    assert!(mine.exists(), "the live session's directory must survive");
}

/// What a process is called does not say it ended: a name that is not UTF-8, in what `/proc` shows
/// of it beside its start time, keeps its session's directory, stamped or not yet.
#[test]
fn a_running_sessions_directory_is_kept_whatever_its_process_is_named() {
    let named = crate::testutil::Named::new(b"\xffname");
    let dir = TmpDir::new();
    let unstamped = plane_is_live(dir.path(), named.pid);
    std::fs::write(dir.join(INCARNATION), named.start_ticks.to_string()).unwrap();
    let stamped = plane_is_live(dir.path(), named.pid);
    assert!(unstamped && stamped, "{unstamped} {stamped}");
}

/// A session whose process ended and was not reaped serves nothing, so its directory is not a live
/// one's, stamped or not.
#[test]
fn the_directory_of_a_session_that_ended_unreaped_is_not_live() {
    let mut named = crate::testutil::Named::new(b"ended");
    let dir = TmpDir::new();
    assert!(plane_is_live(dir.path(), named.pid), "it runs");
    named.end_unreaped();
    let unstamped = plane_is_live(dir.path(), named.pid);
    std::fs::write(dir.join(INCARNATION), named.start_ticks.to_string()).unwrap();
    let stamped = plane_is_live(dir.path(), named.pid);
    assert!(!unstamped && !stamped, "{unstamped} {stamped}");
}

/// A directory with no stamp yet is the one being created right now, so it is left alone while
/// its pid runs. Removing it would take a starting session's sockets with it.
#[test]
fn an_unstamped_directory_survives_while_its_process_runs() {
    let data = TmpDir::new();
    let live = std::process::id();
    let dir = task_dir(data.path(), live);
    std::fs::create_dir_all(&dir).unwrap();

    assert_eq!(session_pids(data.path()), vec![live]);
    assert!(dir.exists(), "a plane mid-creation must not be swept away");
}

/// Starting a plane stamps the directory, which is what makes the check above possible at all.
#[test]
fn a_started_plane_records_which_incarnation_owns_its_directory() {
    let Some((data, _plane, _script)) = plane_and_client(vec![probe_task()]) else {
        skip_incapable!("skipping: bash, socat or head is not on PATH");
        return;
    };
    let stamp = task_dir(data.path(), std::process::id()).join("incarnation");
    let recorded: u64 = std::fs::read_to_string(&stamp)
        .expect("the plane must stamp its directory")
        .trim()
        .parse()
        .expect("the stamp is the start time in ticks");
    assert_eq!(
        Some(recorded),
        crate::session::read_start_ticks(std::process::id()),
        "the stamp must name this incarnation, not merely this pid"
    );
}

/// A sweep waits for a session that is claiming its directory, and so never removes what the claim
/// is creating.
///
/// The session here reuses the pid of one that crashed: its directory is still there, stamped by
/// the other incarnation (`u64::MAX`, as above). A sweep reads that stamp and then removes the
/// directory, in two steps: without the lock, a claim made between them would lose its directory a
/// moment after creating it.
#[test]
fn a_sweep_waits_for_a_session_claiming_its_directory() {
    let data = TmpDir::new();
    let pid = std::process::id();
    let ticks = crate::session::read_start_ticks(pid).expect("our own start time");
    let dir = task_dir(data.path(), pid);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join(INCARNATION), u64::MAX.to_string()).unwrap();

    let claim = sweep_lock(&tasks_dir(data.path())).expect("the sweep lock");
    let mut listed = Vec::new();
    let waited = crate::testutil::waits_for_the_lock_while(
        claim,
        || {
            assert!(dir.exists(), "nothing may be removed under a claim");
            std::fs::write(dir.join(INCARNATION), ticks.to_string()).unwrap();
            std::fs::write(dir.join("control.sock"), "not really a socket").unwrap();
        },
        || listed = session_pids(data.path()),
    );
    assert!(
        waited,
        "a sweep must wait while a session claims its directory"
    );
    assert_eq!(listed, vec![pid]);
    assert!(
        dir.join("control.sock").exists(),
        "a directory claimed by a running session must survive the sweep that waited for it"
    );
}

/// A launch's own claim ([`claim_task_dir`]) holds against sweeps running beside it, round after
/// round: every claim succeeds, and the directory it made is still there once it returns. Without
/// the lock on both sides, some claims would fail outright and some would lose their directory to a
/// sweep that had read the crashed incarnation's stamp just before.
#[test]
fn a_claim_holds_against_sweeps_running_beside_it() {
    use std::sync::atomic::AtomicBool;
    let data = TmpDir::new();
    let pid = std::process::id();
    let dir = task_dir(data.path(), pid);
    let stop = Arc::new(AtomicBool::new(false));
    let sweeper = {
        let data = data.path().to_path_buf();
        let stop = Arc::clone(&stop);
        std::thread::spawn(move || {
            while !stop.load(Ordering::SeqCst) {
                session_pids(&data);
            }
        })
    };
    let (mut failed, mut lost) = (0, 0);
    for _ in 0..5000 {
        // What a crashed session with this pid left behind.
        let _ = std::fs::create_dir_all(&dir);
        let _ = std::fs::write(dir.join(INCARNATION), u64::MAX.to_string());
        if claim_task_dir(data.path(), pid).is_err()
            || std::fs::write(dir.join("control.sock"), "not really a socket").is_err()
        {
            failed += 1;
            continue;
        }
        std::thread::yield_now();
        if !dir.join("control.sock").exists() {
            lost += 1;
        }
    }
    stop.store(true, Ordering::SeqCst);
    sweeper.join().expect("the sweeper");
    assert_eq!(
        (failed, lost),
        (0, 0),
        "claims that failed, and claimed directories a sweep removed"
    );
}

/// A claim leaves `tasks/` owner-only, as its documentation says, whatever the umask made it or a
/// looser directory left there: the session records live in it beside the session directories.
#[test]
fn a_claim_leaves_the_task_planes_directory_owner_only() {
    use std::os::unix::fs::PermissionsExt as _;
    let mode = |p: &Path| std::fs::metadata(p).expect("stat").permissions().mode() & 0o777;
    let fresh = TmpDir::new();
    claim_task_dir(fresh.path(), std::process::id()).expect("a claim");
    assert_eq!(mode(&tasks_dir(fresh.path())), 0o700, "created owner-only");

    let loose = TmpDir::new();
    std::fs::create_dir_all(tasks_dir(loose.path())).unwrap();
    std::fs::set_permissions(
        tasks_dir(loose.path()),
        std::fs::Permissions::from_mode(0o755),
    )
    .unwrap();
    claim_task_dir(loose.path(), std::process::id()).expect("a claim");
    assert_eq!(
        mode(&tasks_dir(loose.path())),
        0o700,
        "tightened where looser"
    );
}

/// A plane whose invocations take `seconds` to answer, plus the client that talks to it.
///
/// The launcher is a script standing in for bubblewrap: it ignores the cage argv, waits, and
/// prints. That is the only way to exercise what a real operation does to the wire — take time.
fn slow_plane_and_client(seconds: &str) -> Option<(TmpDir, TaskPlane, PathBuf)> {
    plane_with_launcher(&format!("sleep {seconds}\nprintf 'the-answer\\n'\n"))
}

/// A plane whose cage is `body` — a script standing in for bubblewrap — plus the client script.
fn plane_with_launcher(body: &str) -> Option<(TmpDir, TaskPlane, PathBuf)> {
    plane_and_client_with_launcher(vec![probe_task()], body)
}

/// A plane whose single operation declares an output directory, over a real project tree.
///
/// The tree has to be real: the directory's path is derived from the project's canonical
/// location, so an engine pointed at a path that does not exist cannot claim one at all.
fn plane_with_output(body: &str) -> Option<(TmpDir, TmpDir, TaskPlane)> {
    let [bash, socat, head] = client_programs()?;
    let data = TmpDir::new();
    let project = TmpDir::new();
    let launcher = stand_in(data.path(), &bash, body);

    let mut task = probe_task();
    task.output = true;
    let engine = super::super::task::TaskEngine::inventory_only(vec![task])
        .with_launcher(launcher)
        .with_tree(data.path(), project.path().to_path_buf());
    let programs = ClientPrograms {
        bash: &bash,
        socat: &socat,
        head: &head,
    };
    let plane = start(data.path(), std::process::id(), engine, &programs, None).expect("start");
    Some((data, project, plane))
}

/// A second detached invocation of an operation that writes is refused **synchronously**, while
/// the first is still holding the directory.
///
/// This is the case the admission split exists for. A task's output directory is one per *task*,
/// so two invocations at once would interleave in it — and a detached caller stops listening the
/// moment it has its answer, so discovering that inside the thread would mean answering `ok` for an
/// invocation that died on a refusal nobody ever saw. What carries it is the **error in the answer
/// itself**, with nothing running behind it: refused at admission, not after.
#[test]
fn a_second_detached_writer_is_refused_in_the_answer_itself() {
    let Some((_data, _project, plane)) = plane_with_output("sleep 3\nprintf 'wrote\\n'\n") else {
        skip_incapable!("skipping: bash, socat or head is not on PATH");
        return;
    };
    let host = plane.log_socket.clone();
    let params = BTreeMap::from([("sql".to_string(), AWKWARD.to_string())]);

    let first = client::run_detached(&host, "probe", &params, &BTreeMap::new()).expect("start");
    assert_eq!(first.error, None, "the first writer must be admitted");

    let second = client::run_detached(&host, "probe", &params, &BTreeMap::new()).expect("start");
    assert!(second.id > first.id, "the refusal names its own invocation");
    let reason = second
        .error
        .expect("a second concurrent writer must be refused");
    assert!(
        reason.contains("still writing to its output directory"),
        "the refusal must name what is in the way: {reason}"
    );
    assert_eq!(
        read_status(&host)
            .expect("status")
            .iter()
            .filter(|row| row.id != first.id)
            .count(),
        0,
        "a refused invocation must not be running"
    );

    // And once the first has finished, the directory is free again — the claim is released by
    // the thread that took it, not by the connection that asked for it.
    let done = eventually(|| {
        let answer = client::result(&host, first.id).expect("result");
        answer.error.is_none().then_some(answer)
    })
    .expect("the first writer must finish");
    assert!(
        done.output.is_some(),
        "an operation that declares an output directory must report it"
    );
    let third = client::run_detached(&host, "probe", &params, &BTreeMap::new()).expect("start");
    assert_eq!(
        third.error, None,
        "the directory must be free once the invocation holding it has ended"
    );
    stop_and_wait_out(
        &host,
        third.id,
        "a stop that did not land would leave this writer running past the test",
    );
}

/// An operation that takes longer than an instant still answers the in-cage caller.
///
/// The transport under the client is `socat`, which by default gives the far end half a second
/// after this side stops writing and then tears the connection down — so an operation that runs for
/// two seconds would return a truncated answer, while the very same call succeeds host-side.
///
/// A declared operation is a command being run; taking time is its normal case, not its edge.
#[test]
fn an_operation_that_takes_seconds_still_answers_the_cage() {
    let Some((_data, _plane, script)) = slow_plane_and_client("2") else {
        skip_incapable!("skipping: bash, socat or head is not on PATH");
        return;
    };
    let out = run_client(
        &script,
        &["task", "run", "probe", "-p", &format!("sql={AWKWARD}")],
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stdout.contains("the-answer"),
        "the operation's output must survive the wait: stdout={stdout} stderr={stderr}"
    );
    assert_eq!(
        out.status.code(),
        Some(0),
        "the operation's own exit code must come back: stderr={stderr}"
    );
}

/// The credential [`runs_with_a_credential`] gives the operation.
const CREDENTIAL: &str = "a-credential-of-the-host";

/// What an invocation of `probe` answers and what the log of the host holds of it, given
/// [`CREDENTIAL`] as `DEMO` and declaring `nonce`, when its cage is the script `body`.
fn runs_with_a_credential(nonce: bool, body: &str) -> Option<(client::RunResult, String)> {
    let _lock = crate::testutil::env_lock();
    let _given = crate::testutil::EnvVar::set("SBX_TEST_TASK_CREDENTIAL", CREDENTIAL);
    let mut task = probe_task();
    task.nonce = nonce;
    task.secrets = vec![crate::config::TaskSecret {
        var: "DEMO".into(),
        sources: vec![crate::config::SecretSource::Env(
            "SBX_TEST_TASK_CREDENTIAL".into(),
        )],
        encode: crate::config::Encoding::Raw,
        description: None,
    }];
    let (_data, plane, _script) = plane_and_client_with_launcher(vec![task], body)?;
    let params = BTreeMap::from([("sql".to_string(), AWKWARD.to_string())]);
    let answer = client::run(
        &plane.cage_socket,
        client::Reach::Host,
        "probe",
        &params,
        &BTreeMap::new(),
    );
    let log = read_log(&plane.log_socket).expect("the log").concat();
    Some((answer.expect("the plane answers"), log))
}

/// An operation that declares `nonce` has each substitution carry the mark drawn for its
/// invocation, and its answer tells that mark beside the text: a name the command writes in that
/// form by itself carries another one. Without it, the substitution is the bare name and no mark is
/// told.
#[test]
fn an_operation_that_asks_for_a_mark_has_its_substitutions_carry_it() {
    let prints = format!("printf 'tok={CREDENTIAL}'\n");
    for nonce in [true, false] {
        let Some((ran, _)) = runs_with_a_credential(nonce, &prints) else {
            skip_incapable!("skipping: bash, socat or head is not on PATH");
            return;
        };
        let told = String::from_utf8(ran.stdout.clone().expect("the stream is shown")).unwrap();
        let expected = match &ran.nonce {
            Some(mark) => format!("tok=${{DEMO@{mark}}}"),
            None => "tok=${DEMO}".to_string(),
        };
        assert_eq!((ran.nonce.is_some(), &told), (nonce, &expected), "{ran:?}");
        assert_eq!(ran.redacted, 1, "{ran:?}");
    }
}

/// The log of the host tells a cage that ended before its command started in the words written
/// there, which are substituted as the output of a command is: what sets the cage up is handed the
/// credential too.
#[test]
fn a_cage_that_never_started_is_told_without_the_credential_it_names() {
    let fails = format!("echo 'bwrap: cannot use {CREDENTIAL}' >&2\nexit 1");
    let Some((ran, log)) = runs_with_a_credential(false, &fails) else {
        skip_incapable!("skipping: bash, socat or head is not on PATH");
        return;
    };
    assert!(ran.error.is_some(), "nothing ran: {ran:?}");
    assert!(log.contains("cannot use ${DEMO}"), "{log}");
    assert!(!log.contains(CREDENTIAL), "{log}");
}

/// Poll `f` until it answers, or give up. The invocation ids these tests work with cannot be
/// predicted — the counter is per process and the tests share one — so they are read the way a
/// person reads them, and a command that takes time is waited for rather than assumed done.
fn eventually<T>(mut f: impl FnMut() -> Option<T>) -> Option<T> {
    for _ in 0..400 {
        if let Some(value) = f() {
            return Some(value);
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    None
}

/// Stop invocation `id`, whose launcher double runs a command it does not `exec`, and wait until
/// the invocation has left the plane.
///
/// The double has no pid namespace and no `--die-with-parent`: the stop kills bash, and the command
/// bash started runs on, holding the capture pipes, until it ends. When that outlasts the plane's
/// grace, the plane answers `Stopping`, its honest answer for an invocation that has not ended yet,
/// and the invocation leaves once the command does. A real cage runs in a pid namespace of its own,
/// whose init `--die-with-parent` takes down with bwrap, and the kernel then ends every process in
/// it. Either answer is a stop that landed once the invocation is gone; anything else fails with
/// `why`.
#[track_caller]
fn stop_and_wait_out(host: &Path, id: u64, why: &str) {
    match stop_invocation(host, id).expect("stop") {
        StopReply::Stopped => {}
        StopReply::Stopping => {
            let gone = eventually(|| {
                let rows = read_status(host).expect("status");
                (!rows.iter().any(|row| row.id == id)).then_some(())
            });
            if gone.is_none() {
                panic!("{why}: invocation {id} was still running after the stop");
            }
        }
        other => panic!("{why}: {other:?}"),
    }
}

/// The whole of `--detach`: the caller is answered with an id while the command is still running,
/// the invocation is visible as detached in the meantime, and its output is there to collect
/// afterwards.
///
/// The load-bearing assertion is the middle one. A `run_detached` that merely returned early
/// would pass the first and the third even if it had run the command inline and thrown the answer
/// away; seeing the invocation *live* under its own id is what says the command is genuinely
/// elsewhere and still reachable by `status` and `stop`.
#[test]
fn a_detached_invocation_is_answered_at_once_and_collected_afterwards() {
    let Some((_data, plane, _script)) = plane_with_launcher("sleep 2\nprintf 'the-answer\\n'\n")
    else {
        skip_incapable!("skipping: bash, socat or head is not on PATH");
        return;
    };
    let host = plane.log_socket.clone();
    let started = client::run_detached(
        &host,
        "probe",
        &BTreeMap::from([("sql".to_string(), AWKWARD.to_string())]),
        &BTreeMap::new(),
    )
    .expect("the detached start");

    assert_eq!(
        started.error, None,
        "the invocation must have been admitted"
    );
    assert_ne!(started.id, 0, "an admitted invocation has an id");
    assert_eq!(
        started.stdout, None,
        "a detached start carries no streams — nothing has run yet"
    );

    let row = read_status(&host)
        .expect("status")
        .into_iter()
        .find(|row| row.id == started.id)
        .expect("the detached invocation must be running while its caller is free");
    assert!(
        row.fields.iter().any(|f| f == "detached=1"),
        "status must say nobody is waiting for it: {:?}",
        row.fields
    );

    let result = eventually(|| {
        let answer = client::result(&host, started.id).expect("result");
        answer.error.is_none().then_some(answer)
    })
    .expect("the detached invocation must finish and hold its result");
    assert_eq!(
        result.stdout.as_deref(),
        Some(&b"the-answer\n"[..]),
        "collecting must give the command's own output"
    );
    assert_eq!(result.exit, 0, "and its own exit code");
    assert_eq!(result.id, started.id, "one id, whichever verb reports it");
}

/// Ask `RESULT <id>` until `over` accepts the answer, failing on any answer before it that does
/// not say the invocation is still running.
///
/// The window these polls look for is a few statements wide, so they start without pausing. The
/// busy poll is bounded, though, and then gives the CPU back between polls. On a host with one CPU
/// free, a poll that never yields takes the time the launcher needs to finish, so the invocation
/// never ends and a correct tree fails on the deadline. Pausing from the start would cure that and
/// blind the test instead: the window is narrower than any pause, so polls that sleep step over
/// it. Spinning first keeps the window in view wherever another CPU runs the command; pausing
/// afterwards lets the command finish where none does.
fn poll_result_through_its_end(host: &Path, id: u64, over: impl Fn(&client::RunResult) -> bool) {
    // How long the poll runs without pausing, and the pause between polls after that.
    const SPIN_FOR: Duration = Duration::from_millis(100);
    const PAUSE: Duration = Duration::from_micros(100);
    let polling_since = std::time::Instant::now();
    let deadline = polling_since + Duration::from_secs(30);
    loop {
        let answer = client::result(host, id).expect("an answer");
        if over(&answer) {
            return;
        }
        let why = answer.error.as_deref().unwrap_or_default();
        assert!(
            why.contains("is still running"),
            "an invocation that is finishing is still running until what it leaves behind is in \
             place, and nothing else is true of it — answered instead: {why:?}"
        );
        assert!(
            std::time::Instant::now() < deadline,
            "the invocation never finished"
        );
        if polling_since.elapsed() >= SPIN_FOR {
            std::thread::sleep(PAUSE);
        }
    }
}

/// An invocation that is finishing is never reported as one that never existed.
///
/// The run releases its registry entry and stores its result at two different moments, and the
/// reader consults both. Caught in between, `RESULT <id>` falls through to branches that say
/// "no invocation" or "its result is no longer held" — a caller that asks once believes either.
/// So the only answer this loop tolerates before the result is that the invocation is still
/// running, which is the answer a caller retries on.
///
/// It polls through [`poll_result_through_its_end`] and runs the shortest command there is,
/// because the window it is looking for is two statements wide, and it repeats the whole
/// invocation because landing in those two statements is a matter of chance. One attempt catches
/// the defect often enough to prove it exists and rarely enough to be no guard at all; the
/// repetition is what turns that into a test. It cannot fail the other way: while the
/// registration is held, "still running" is a true answer, so a correct tree has nothing here to
/// trip on.
#[test]
fn a_finishing_invocation_is_never_reported_as_one_that_never_ran() {
    let Some((_data, plane, _script)) = plane_with_launcher("printf 'done\n'\n") else {
        skip_incapable!("skipping: bash, socat or head is not on PATH");
        return;
    };
    let host = plane.log_socket.clone();
    for _ in 0..10 {
        let started = client::run_detached(
            &host,
            "probe",
            &BTreeMap::from([("sql".to_string(), AWKWARD.to_string())]),
            &BTreeMap::new(),
        )
        .expect("the detached start");
        assert_eq!(
            started.error, None,
            "the invocation must have been admitted"
        );
        poll_result_through_its_end(&host, started.id, |answer| answer.error.is_none());
    }
}

/// A foreground invocation that is finishing is never reported as one that never existed.
///
/// The same window through the other door: a foreground run releases its registry entry and
/// records its log line at two different moments, and `RESULT`, `INFO` and `STOP` all read the
/// registry first and the log second. Caught in between, the invocation is neither running nor
/// recorded, and each of them says there is no such invocation — to a person who read its id off
/// `sbx task status` a moment earlier. So the only answer tolerated before the one a finished
/// foreground invocation gets is that it is still running.
///
/// A foreground caller learns its id only with the answer, so the test reads it from `STATUS`
/// while the launcher waits on a file, and creates the file once it has. The launcher waits no longer
/// than the fixture lasts: a test that fails before it creates the file takes the directory with it.
#[test]
fn a_finishing_foreground_invocation_is_never_reported_as_one_that_never_ran() {
    let Some((data, plane, _script)) = plane_with_launcher(
        "dir=\"${0%/*}\"\nwhile [ -d \"$dir\" ] && [ ! -e \"$dir/gate\" ]; do sleep 0.01; done\n\
         printf 'done\\n'\n",
    ) else {
        skip_incapable!("skipping: bash, socat or head is not on PATH");
        return;
    };
    let host = plane.log_socket.clone();
    let gate = data.path().join("gate");
    for _ in 0..10 {
        let cage = plane.cage_socket.clone();
        let caller = std::thread::spawn(move || {
            client::run(
                &cage,
                client::Reach::Host,
                "probe",
                &BTreeMap::from([("sql".to_string(), AWKWARD.to_string())]),
                &BTreeMap::new(),
            )
        });
        let id = eventually(|| {
            read_status(&host)
                .expect("status")
                .first()
                .map(|row| row.id)
        })
        .expect("the foreground invocation must be visible while it runs");
        std::fs::write(&gate, "").expect("open the gate");
        poll_result_through_its_end(&host, id, |answer| {
            answer
                .error
                .as_deref()
                .is_some_and(|why| why.contains("did not run detached"))
        });
        caller
            .join()
            .expect("the caller thread")
            .expect("the caller's answer");
        std::fs::remove_file(&gate).expect("close the gate");
    }
}

/// What still runs as the session ends is stopped, and leaves its one line in the record of the
/// session, the only account left of it: its own when it ends in time, and otherwise the plane's,
/// which says that nothing saw its end. Whichever it is, what comes after adds none, and no
/// invocation starts any more. The one whose end nothing saw is named on the standard error of the
/// session.
#[test]
fn what_runs_as_the_session_ends_is_stopped_and_leaves_one_line() {
    if client_programs().is_none() {
        skip_incapable!("skipping: bash, socat or head is not on PATH");
        return;
    }
    let body = concat!(module_path!(), "::sessions_end_on_what_runs");
    let ran = crate::testutil::run_alone(body);
    assert!(ran.ended_well(), "{}{}", ran.stdout, ran.stderr);
    let named = |task: &str| {
        let warned = |line: &&str| line.contains("the session ended before") && line.contains(task);
        ran.stderr.lines().filter(warned).count()
    };
    assert_eq!(named("`outlasts` ("), 1, "{}", ran.stderr);
    assert_eq!(named("`in-time` ("), 0, "{}", ran.stderr);
}

/// The body of [`what_runs_as_the_session_ends_is_stopped_and_leaves_one_line`]: a session that
/// ends writes on the standard error of the process.
///
/// The launcher of the second shape leaves a process holding the pipes until the gate is open, as
/// what a command started can outlive the command. The plane is ended once that process is there.
#[test]
#[ignore = "run alone by `what_runs_as_the_session_ends_is_stopped_and_leaves_one_line`"]
fn sessions_end_on_what_runs() {
    crate::testutil::when_run_alone(|_| {
        sessions_end();
        Ok(())
    });
}

fn sessions_end() {
    let [bash, socat, head] = client_programs().expect("what runs this has looked for them");
    let lingers = "dir=\"${0%/*}\"\n\
                   { : > \"$dir/held\"\n\
                   while [ -d \"$dir\" ] && [ ! -e \"$dir/gate\" ]; do sleep 0.01; done; } &\n\
                   wait\n";
    let long = Duration::from_secs(60);
    // By `end` in the time given, or as the plane is dropped.
    for (what, body, within) in [
        ("in-time", "exec sleep 20\n", Some(long)),
        ("outlasts", lingers, Some(Duration::ZERO)),
        ("dropped", "exec sleep 20\n", None),
    ] {
        let data = TmpDir::new();
        let launcher = stand_in(data.path(), &bash, body);
        let task = TaskSpec {
            name: what.into(),
            ..probe_task()
        };
        let engine =
            super::super::task::TaskEngine::inventory_only(vec![task]).with_launcher(launcher);
        let programs = ClientPrograms {
            bash: &bash,
            socat: &socat,
            head: &head,
        };
        let record = crate::sandbox::lens::RecordWiring::new(
            Path::new("/work/shop"),
            None,
            Default::default(),
        )
        .expect("a path that is text has a record");
        let plane = start(
            data.path(),
            std::process::id(),
            engine,
            &programs,
            Some(&record),
        )
        .expect("start");
        let host = plane.log_socket.clone();
        let params = BTreeMap::from([("sql".to_string(), AWKWARD.to_string())]);
        let detach = || client::run_detached(&host, what, &params, &BTreeMap::new());
        let id = detach().expect("a running plane answers").id;
        assert!(id > 0, "{what}: it was admitted");

        let mut cut = false;
        if let Some(within) = within {
            cut = within.is_zero();
            let held = data.path().join("held");
            eventually(|| (!cut || held.exists()).then_some(())).expect("the launcher ran");
            let begun = std::time::Instant::now();
            plane.end(within);
            assert_eq!(read_status(&host).expect("status").len(), usize::from(cut));
            assert!(begun.elapsed() < long, "{what}: no wait past the last one");
            let after = detach().expect("the plane still answers");
            let why = after.error.unwrap_or_default();
            assert!(why.contains("this session is ending"), "{what}: {why}");
            std::fs::write(data.path().join("gate"), "").expect("open the gate");
            eventually(|| read_status(&host).expect("status").is_empty().then_some(()))
                .expect("it is over once nothing holds its pipes");
        }
        drop(plane);

        let ended = std::fs::read_dir(tasks_dir(data.path()))
            .expect("the plane's directory")
            .map(|entry| entry.expect("an entry").path())
            .find(|path| path.is_file() && path.file_name().unwrap() != SWEEP_LOCK)
            .expect("the session left a record");
        let lines = read_record(&ended).expect("the record").events;
        let told: Vec<_> = lines.iter().map(|e| (e.seq, e.stopped, e.exit)).collect();
        assert_eq!(told, [(id, true, 137)], "{what}: {lines:?}");
        assert_eq!(lines[0].task, what);
        assert!(lines[0].detached && lines[0].refused.is_none(), "{what}");
        if within.is_some() {
            assert_eq!(lines[0].cut, cut, "{what}: {lines:?}");
        }
    }
}

/// An invocation that is over leaves its line before it leaves the registry, so one the end of the
/// session finds in both is told by its own line alone.
#[test]
fn an_invocation_that_left_its_line_is_not_cut_short() {
    let log = TaskLog::new();
    log.push(entry(7, "probe", 0));
    let run = |id| super::super::task::RunningView {
        id,
        task: "probe".into(),
        elapsed_ms: 12,
        pid: None,
        stopping: true,
        detached: false,
    };
    let cut = log.seal(&[run(7), run(8)]);
    assert_eq!(cut.iter().map(|e| e.seq).collect::<Vec<_>>(), [8]);
    log.push(entry(8, "probe", 0));
    let held = |id| log.entry(id).map(|e| (e.cut, e.exit));
    assert_eq!((held(7), held(8)), (Some((false, 0)), Some((true, 137))));
}

/// An attached invocation ends with its caller. Left to run, it would hold a session's place and
/// the operation's output directory until its timeout, for an answer nobody is left to read, and
/// a cage has no way to stop it. The caller here is the cage's own client: killed with all it runs,
/// as a closed terminal does, and ended alone by the program that started it, where the `socat` it
/// waits through must end with it.
#[test]
fn an_invocation_whose_caller_is_gone_is_stopped() {
    use std::os::unix::process::CommandExt as _;
    let Some((_data, plane, script)) = plane_with_launcher("exec sleep 30\n") else {
        skip_incapable!("skipping: bash, socat or head is not on PATH");
        return;
    };
    let host = plane.log_socket.clone();
    for (what, whole_group, signal) in [
        ("its process group is killed", true, libc::SIGKILL),
        ("it alone is asked to end", false, libc::SIGTERM),
    ] {
        let mut command = Command::new(&script);
        command
            .args(["task", "run", "probe", "--param"])
            .arg(format!("sql={AWKWARD}"))
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .process_group(0);
        let mut client = crate::testutil::spawn_past_etxtbsy(&mut command);
        let started = eventually(|| read_status(&host).expect("status").into_iter().next())
            .expect("the invocation runs while its caller waits");
        // The request is written and its direction closed by then: an end of that kind is not a
        // caller that left, so the invocation is still there a while later. The rule itself is held
        // by `a_caller_is_gone_once_it_closed_both_directions`, which waits for nothing.
        std::thread::sleep(Duration::from_millis(500));
        assert_eq!(read_status(&host).expect("status").len(), 1, "{what}");

        let pid = i32::try_from(client.id()).expect("a pid");
        let target = if whole_group { -pid } else { pid };
        // SAFETY: a signal to the process this test spawned, or to the group it created for it.
        unsafe { libc::kill(target, signal) };
        client.wait().expect("the client is reaped");
        let ended = format!("event seq={} ", started.id);
        let line = eventually(|| {
            let lines = read_log(&host).expect("log");
            lines.into_iter().find(|line| line.starts_with(&ended))
        });
        // SAFETY: as above; the group may be gone, which is an error nothing here needs.
        unsafe { libc::kill(-pid, libc::SIGKILL) };
        let line = line.unwrap_or_else(|| panic!("{what}: the invocation ran on"));
        assert!(line.contains("stopped=1"), "{what}: {line}");
        assert!(read_status(&host).expect("status").is_empty(), "{what}");
    }
}

/// What a command prints need not be text: a dump, an archive, a file in another encoding. It
/// reaches the caller as the command wrote it, and an output cut at `max_output` ends on the last
/// byte kept, inside a character or not. Read as text on the way, each invalid byte would arrive
/// as the three of U+FFFD, under the command's own exit code and with nothing said.
#[test]
fn an_output_that_is_not_text_arrives_as_the_command_wrote_it() {
    let Some((_data, plane, _script)) =
        plane_with_launcher("printf '\\377\\000\\211PNG'\nprintf 'caf\\351' >&2\n")
    else {
        skip_incapable!("skipping: bash, socat or head is not on PATH");
        return;
    };
    let result = client::run(
        &plane.cage_socket,
        client::Reach::Host,
        "probe",
        &BTreeMap::from([("sql".to_string(), AWKWARD.to_string())]),
        &BTreeMap::new(),
    )
    .expect("the invocation");
    assert_eq!(result.error, None);
    assert_eq!(result.stdout.as_deref(), Some(&b"\xff\0\x89PNG"[..]));
    assert_eq!(result.stderr.as_deref(), Some(&b"caf\xe9"[..]));
}

/// An invocation the host fails tells its caller what failed and the number the host's log has it
/// under. Where the credential is kept, or where sbx keeps its files, is in that log alone: the
/// socket is one a cage reaches.
#[test]
fn a_failure_of_the_host_is_told_to_the_cage_without_the_hosts_paths() {
    let params = BTreeMap::from([("sql".to_string(), AWKWARD.to_string())]);
    let given = |plane: &TaskPlane, params: &BTreeMap<String, String>| {
        let (socket, host) = (&plane.cage_socket, client::Reach::Host);
        let answer = client::run(socket, host, "probe", params, &BTreeMap::new());
        let answer = answer.expect("an answer");
        let line = read_log(&plane.log_socket).expect("the log").concat();
        (answer.id, answer.error.expect("it fails"), line)
    };
    let asked = |plane: &TaskPlane| given(plane, &params);
    let told = |id| format!("`sbx task logs {id}`, run outside the cage, says why");

    let kept = TmpDir::new();
    let source = kept.join("where-the-password-is");
    let mut task = probe_task();
    task.secrets = vec![crate::config::TaskSecret {
        var: "PGPASSWORD".into(),
        sources: vec![crate::config::SecretSource::File(source.clone())],
        encode: crate::config::Encoding::Raw,
        description: None,
    }];
    let Some((_data, plane, _script)) = plane_and_client(vec![task]) else {
        skip_incapable!("skipping: bash, socat or head is not on PATH");
        return;
    };
    let (id, said, line) = asked(&plane);
    let failed = format!("cannot resolve the credential `PGPASSWORD`; {}", told(id));
    assert_eq!(said, failed);
    assert!(line.contains(source.to_str().expect("UTF-8")), "{line}");

    // A refusal is about what the caller sent, and is told to it whole.
    let (_, said, line) = given(&plane, &BTreeMap::new());
    assert!(said.contains("`sql`"), "{said}");
    assert!(!said.contains("outside the cage"), "{said}");
    assert!(line.contains(&said), "{line}");

    // The directory of the locks is a file, so the lock on the output directory cannot be taken.
    let Some((data, project, plane)) = plane_with_output("exit 0") else {
        skip_incapable!("skipping: bash, socat or head is not on PATH");
        return;
    };
    let layout = crate::store::Layout::under(data.path());
    let root = super::super::task::output_root_for(&layout, project.path()).expect("the tree");
    let locks = root.with_file_name("task-out.locks");
    std::fs::create_dir_all(root.parent().expect("a parent")).expect("the project's directory");
    std::fs::write(&locks, "").expect("a file in its place");
    let (id, said, line) = asked(&plane);
    let failed = format!("sbx could not run the operation; {}", told(id));
    assert_eq!(said, failed);
    assert!(line.contains(locks.to_str().expect("UTF-8")), "{line}");

    // Nor does a project that is gone, under which that directory would be.
    std::fs::remove_dir(project.path()).expect("the project");
    let (id, said, line) = asked(&plane);
    let failed = format!("sbx could not run the operation; {}", told(id));
    assert_eq!(said, failed);
    assert!(line.contains("no project tree"), "{line}");
}

/// Reading a result does not consume it: a caller whose terminal scrolled gets a second look.
#[test]
fn a_collected_result_stays_collectable() {
    let Some((_data, plane, _script)) = plane_with_launcher("printf 'twice\\n'\n") else {
        skip_incapable!("skipping: bash, socat or head is not on PATH");
        return;
    };
    let host = plane.log_socket.clone();
    let started = client::run_detached(
        &host,
        "probe",
        &BTreeMap::from([("sql".to_string(), AWKWARD.to_string())]),
        &BTreeMap::new(),
    )
    .expect("the detached start");
    let first = eventually(|| {
        let answer = client::result(&host, started.id).expect("result");
        answer.error.is_none().then_some(answer)
    })
    .expect("a result");
    let second = client::result(&host, started.id).expect("result");
    assert_eq!(
        first.stdout, second.stdout,
        "a second collection must give the same result, not an empty one"
    );
}

/// A refusal a caller could act on is the answer itself, given **before** the invocation is said to
/// be admitted.
///
/// This is the reason the engine's admission is split from its run. A detached caller stops
/// listening the moment it has its answer, so an invocation that died on a bad parameter after it
/// would be one the caller was told is running.
#[test]
fn a_detached_invocation_is_refused_in_the_answer_itself() {
    let Some((_data, plane, _script)) = plane_and_client(vec![probe_task()]) else {
        skip_incapable!("skipping: bash, socat or head is not on PATH");
        return;
    };
    let host = plane.log_socket.clone();
    let started = client::run_detached(
        &host,
        "probe",
        &BTreeMap::from([("sql".to_string(), "not the declared value".to_string())]),
        &BTreeMap::new(),
    )
    .expect("the detached start");
    assert!(
        started.error.is_some(),
        "a value outside its declared bound must be refused synchronously"
    );
    assert!(
        read_status(&host).expect("status").is_empty(),
        "nothing may be running after a refusal"
    );
}

/// So is one whose `spawn` names a program the task's cage does not have: the declaration is the
/// author's to correct, and an answer without the refusal would tell its caller to wait for a
/// result.
#[test]
fn a_detached_invocation_whose_spawn_does_not_resolve_is_refused_in_the_answer_itself() {
    let mut task = probe_task();
    task.spawn = Some(vec!["no-such-program".to_string()]);
    let Some((_data, plane, _script)) = plane_and_client(vec![task]) else {
        skip_incapable!("skipping: bash, socat or head is not on PATH");
        return;
    };
    let host = plane.log_socket.clone();
    let started = client::run_detached(
        &host,
        "probe",
        &BTreeMap::from([("sql".to_string(), AWKWARD.to_string())]),
        &BTreeMap::new(),
    )
    .expect("the detached start");
    let why = started.error.expect("refused synchronously");
    assert!(why.contains("task `probe`"), "{why}");
    assert!(read_status(&host).expect("status").is_empty());
}

/// Detaching is not something a cage can ask for. The verb lives on the host-only socket, and the
/// crossing socket does not know it — which is the access control itself, not a check that could
/// be forgotten: a cage that could start an invocation it cannot see or stop would be creating
/// invocations nobody owns, several at once.
#[test]
fn the_crossing_socket_does_not_know_how_to_detach() {
    let Some((_data, plane, _script)) = plane_and_client(vec![probe_task()]) else {
        skip_incapable!("skipping: bash, socat or head is not on PATH");
        return;
    };
    let refused = client::run_detached(
        // The socket a cage reaches, rather than the host-only one the verb belongs to.
        &plane.cage_socket,
        "probe",
        &BTreeMap::from([("sql".to_string(), AWKWARD.to_string())]),
        &BTreeMap::new(),
    )
    .expect("an answer");
    assert_eq!(
        refused.error.as_deref(),
        Some("unknown command"),
        "the crossing socket must not serve DETACH"
    );
    assert_eq!(refused.id, 0, "and must not have admitted anything");
}

/// What reads or ends the invocation of another caller is asked on the host's socket alone: the
/// crossing one does not know the words. The host's own answers each of them with something else,
/// so the list below is of words it serves.
#[test]
fn the_crossing_socket_knows_none_of_the_words_of_the_hosts() {
    let answered = |mut client: UnixStream, asked: &str| {
        writeln!(client, "{asked}").expect("the request");
        // Nothing follows the line, so what reads on for more finds the end of the request.
        client.shutdown(std::net::Shutdown::Write).expect("its end");
        let mut answer = String::new();
        client.read_to_string(&mut answer).expect("the answer");
        answer
    };
    for asked in [
        "LOG",
        "STATUS",
        "STOP 1",
        "DETACH probe",
        "RESULT 1",
        "INFO probe",
        "TAKES probe",
    ] {
        let (cage, _served) = cage_conn(FOR_ONE_THAT_SPEAKS);
        assert_eq!(answered(cage, asked), "err unknown command\n", "{asked}");
        let (host, _served) = host_conn(FOR_ONE_THAT_SPEAKS);
        let answer = answered(host, asked);
        assert!(!answer.is_empty(), "{asked}");
        assert!(!answer.contains("unknown command"), "{asked}: {answer}");
    }
}

/// What an operation takes crosses the host-only socket whole, whatever its declaration holds, and
/// the crossing one does not tell it.
#[test]
fn what_an_operation_takes_is_told_to_the_host_alone() {
    let param = |name: &str, bound, default: Option<&str>| TaskParam {
        name: name.into(),
        bound,
        default: default.map(str::to_string),
    };
    let mut task = probe_task();
    task.params = vec![
        param(
            "sql",
            ParamBound::Choices(vec![AWKWARD.into(), String::new()]),
            Some(AWKWARD),
        ),
        param(
            "table",
            ParamBound::Pattern("[a-z]+\t\u{2028}|env x".into()),
            None,
        ),
    ];
    task.env_allow = vec!["PAGER".into(), "LANG".into()];
    let declared = Takes {
        params: task.params.clone(),
        env: task.env_allow.clone(),
    };
    let Some((data, plane, _script)) = plane_and_client(vec![task]) else {
        skip_incapable!("skipping: bash, socat or head is not on PATH");
        return;
    };
    let host = log_socket(data.path(), std::process::id());
    let ask = |socket: &Path, name: &str| read_takes_within(socket, name, PLANE_IO_TIMEOUT);
    assert_eq!(ask(&host, "probe").expect("an answer"), declared);
    for (socket, name, says) in [
        (&host, "prob", "nothing here is called `prob`"),
        (&plane.cage_socket, "probe", "unknown command"),
    ] {
        let refused = ask(socket, name).expect_err("a refusal").to_string();
        assert!(refused.contains(says), "{refused}");
    }
}

/// A plane that refuses a request on its first line answers and closes without reading the rest,
/// and the client returns that answer rather than the broken pipe the rest of its request meets.
/// A payload larger than the socket's buffer holds the client's write until the close, so the pipe
/// breaks on every run rather than when the scheduler lets the plane close first.
#[test]
fn an_answer_given_before_the_request_was_read_is_the_one_returned() {
    let dir = TmpDir::new();
    let socket = dir.path().join("refusing.sock");
    let listener = UnixListener::bind(&socket).expect("bind");
    let plane = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accept");
        let mut verb = String::new();
        BufReader::new(stream.try_clone().expect("clone"))
            .read_line(&mut verb)
            .expect("the verb line");
        writeln!(stream, "err unknown command").expect("the answer");
        verb
    });

    let refused = client::run_detached(
        &socket,
        "probe",
        &BTreeMap::from([("sql".to_string(), "x".repeat(1 << 20))]),
        &BTreeMap::new(),
    )
    .expect("the plane's answer, not the broken pipe");
    assert_eq!(refused.error.as_deref(), Some("unknown command"));
    assert_eq!(plane.join().expect("the plane"), "DETACH probe\n");
}

/// Hold a plane's end of `stream` until the whole of a one-parameter `run` request sits in it,
/// unread, so the close that follows always finds it there and the client's read always ends on
/// `ECONNRESET`. On a real plane the scheduler decides whether the last write lands before that
/// close or after it.
fn await_unread_request(stream: &UnixStream) {
    use std::os::fd::AsRawFd as _;

    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    let mut queued = [0u8; 256];
    loop {
        // SAFETY: `recv` writes at most `queued.len()` bytes into `queued`, which this frame owns,
        // from the socket the caller holds; `MSG_PEEK` leaves them unread.
        let n = unsafe {
            libc::recv(
                stream.as_raw_fd(),
                queued.as_mut_ptr().cast(),
                queued.len(),
                libc::MSG_PEEK,
            )
        };
        if usize::try_from(n).is_ok_and(|n| queued[..n].ends_with(b"\nrun\n")) {
            return;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "the request never arrived whole"
        );
        std::thread::sleep(Duration::from_millis(1));
    }
}

/// Wait until the client on the other end of `stream` is held up in a write: the bytes unread here
/// have stopped growing, so the socket has no room for the next ones.
fn await_held_up_write(stream: &UnixStream) {
    use std::os::fd::AsRawFd as _;

    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    let mut before = 0;
    loop {
        let mut unread: libc::c_int = 0;
        // SAFETY: `FIONREAD` writes one `c_int`, into the one this frame owns, about the socket the
        // caller holds.
        let rc = unsafe { libc::ioctl(stream.as_raw_fd(), libc::FIONREAD, &mut unread) };
        assert_eq!(rc, 0, "{}", io::Error::last_os_error());
        if unread > 0 && unread == before {
            return;
        }
        before = unread;
        assert!(
            std::time::Instant::now() < deadline,
            "the request never stopped arriving"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// A plane that answers without reading the request, once the whole of it was written, closes
/// with it unread, and the client's read ends on a reset after the answer: the answer is what the
/// client returns, not the reset, which a caller would read as a plane it could not reach.
#[test]
fn an_answer_the_close_resets_after_is_the_one_returned() {
    let dir = TmpDir::new();
    let socket = dir.path().join("refusing.sock");
    let listener = UnixListener::bind(&socket).expect("bind");
    let plane = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accept");
        await_unread_request(&stream);
        writeln!(stream, "err unknown command").expect("the answer");
    });

    let refused = client::run_detached(
        &socket,
        "probe",
        &BTreeMap::from([("sql".to_string(), "x".to_string())]),
        &BTreeMap::new(),
    )
    .expect("the plane's answer, not the reset");
    assert_eq!(refused.error.as_deref(), Some("unknown command"));
    plane.join().expect("the plane");
}

/// A plane that closes without a word, the request unread, leaves the client a reset with nothing
/// before it, and that reset is the error returned: there is no answer for it to have ended.
#[test]
fn a_reset_with_no_answer_before_it_is_the_error_returned() {
    let dir = TmpDir::new();
    let socket = dir.path().join("silent.sock");
    let listener = UnixListener::bind(&socket).expect("bind");
    let plane = std::thread::spawn(move || {
        let (stream, _) = listener.accept().expect("accept");
        await_unread_request(&stream);
    });

    let err = client::run_detached(
        &socket,
        "probe",
        &BTreeMap::from([("sql".to_string(), "x".to_string())]),
        &BTreeMap::new(),
    )
    .expect_err("a plane that said nothing has given no answer");
    assert_eq!(err.kind(), io::ErrorKind::ConnectionReset, "{err}");
    plane.join().expect("the plane");
}

/// Whether an invocation's error says it may have run follows whether the plane read the whole
/// request, whose last line, `run`, is what starts an invocation. A plane that read it and closed
/// with nothing said, with part of an answer, or with a stream shorter than it declared may have
/// run the operation. One nothing listens on, one that closed with the request unread, with or
/// without part of an answer, and one that answered after reading only the verb line of a request
/// too large for the socket ran nothing, and saying the plane could not be reached is then the
/// truth. The last holds when that plane stopped reading and took what was queued before it closed,
/// which leaves the client's read an end of stream rather than a reset: the write that failed is
/// then what says the request was not read whole. It holds too when the close came during a write
/// that had sent nothing yet, as one that waits for room: that write fails with the reset, and
/// leaves the read its end of stream. Each error keeps the kind and the words of its failure, and
/// every case is checked before the test fails.
#[test]
fn an_invocation_error_says_it_may_have_run_once_the_plane_read_the_whole_request() {
    use io::ErrorKind::{ConnectionReset, InvalidData, NotFound, UnexpectedEof};
    #[derive(Clone, Copy)]
    enum Double {
        Absent,
        /// Reads the request through its `run` line, writes this and closes.
        ReadsWhole(&'static [u8]),
        /// Waits for the whole request to sit unread, writes this and closes.
        LeavesUnread(&'static [u8]),
        /// Reads the verb line of a request too large for the socket, writes this and closes.
        ReadsTheVerb(&'static [u8]),
        /// Reads the verb line of a request of more short writes than the socket has room for,
        /// waits for one of them to be held up, writes this and closes.
        HoldsAWriteUp(&'static [u8]),
        /// Reads the verb line of a request too large for the socket, stops reading, takes what was
        /// already queued, writes this and closes with nothing left unread.
        StopsReading(&'static [u8]),
    }
    let cut = "ended before its closing `ok`";
    let rows = [
        ("nothing listens", Double::Absent, NotFound, "", false),
        (
            "read whole, nothing said",
            Double::ReadsWhole(b""),
            UnexpectedEof,
            cut,
            true,
        ),
        (
            "read whole, part of an answer",
            Double::ReadsWhole(b"id 3\nexit 0\n"),
            UnexpectedEof,
            cut,
            true,
        ),
        (
            "read whole, a stream shorter than declared",
            Double::ReadsWhole(b"id 3\nstdout 10\nabc"),
            InvalidData,
            "declared 10 bytes of stdout and sent 3",
            true,
        ),
        (
            "left unread, nothing said",
            Double::LeavesUnread(b""),
            ConnectionReset,
            "",
            false,
        ),
        (
            "left unread, part of an answer",
            Double::LeavesUnread(b"id 3\nexit 0\n"),
            UnexpectedEof,
            cut,
            false,
        ),
        (
            "the verb read, part of an answer",
            Double::ReadsTheVerb(b"id 3\nexit 0\n"),
            UnexpectedEof,
            cut,
            false,
        ),
        (
            "a short write held up, part of an answer",
            Double::HoldsAWriteUp(b"id 3\nexit 0\n"),
            UnexpectedEof,
            cut,
            false,
        ),
        (
            "reading stopped after the verb, part of an answer",
            Double::StopsReading(b"id 3\nexit 0\n"),
            UnexpectedEof,
            cut,
            false,
        ),
    ];
    let dir = TmpDir::new();
    let mut wrong = Vec::new();
    for (i, (shape, double, kind, words, may)) in rows.into_iter().enumerate() {
        let socket = dir.path().join(format!("p{i}.sock"));
        let params: BTreeMap<String, String> = match double {
            Double::ReadsTheVerb(_) | Double::StopsReading(_) => {
                BTreeMap::from([("sql".to_string(), "x".repeat(1 << 20))])
            }
            Double::HoldsAWriteUp(_) => (0..20_000)
                .map(|n| (format!("p{n}"), "x".to_string()))
                .collect(),
            _ => BTreeMap::from([("sql".to_string(), "x".to_string())]),
        };
        let plane = match double {
            Double::Absent => None,
            _ => {
                let listener = UnixListener::bind(&socket).expect("bind");
                Some(std::thread::spawn(move || {
                    let (mut stream, _) = listener.accept().expect("accept");
                    stream
                        .set_read_timeout(Some(Duration::from_secs(10)))
                        .expect("the read timeout");
                    let mut reader = BufReader::new(stream.try_clone().expect("clone"));
                    let mut line = String::new();
                    let answer = match double {
                        Double::ReadsWhole(answer) => {
                            while reader.read_line(&mut line).is_ok_and(|n| n > 0)
                                && line != "run\n"
                            {
                                line.clear();
                            }
                            answer
                        }
                        Double::LeavesUnread(answer) => {
                            await_unread_request(&stream);
                            answer
                        }
                        Double::ReadsTheVerb(answer) => {
                            let _ = reader.read_line(&mut line);
                            answer
                        }
                        Double::HoldsAWriteUp(answer) => {
                            let _ = reader.read_line(&mut line);
                            await_held_up_write(&stream);
                            answer
                        }
                        Double::StopsReading(answer) => {
                            let _ = reader.read_line(&mut line);
                            stream
                                .shutdown(std::net::Shutdown::Read)
                                .expect("stop reading");
                            let _ = io::copy(&mut reader, &mut io::sink());
                            answer
                        }
                        Double::Absent => unreachable!("no plane listens"),
                    };
                    let _ = stream.write_all(answer);
                }))
            }
        };
        let got = client::run(
            &socket,
            client::Reach::Host,
            "probe",
            &params,
            &BTreeMap::new(),
        );
        if let Some(plane) = plane {
            plane.join().expect("the plane");
        }
        match got {
            Ok(answer) => wrong.push(format!("{shape}: answered {answer:?}")),
            Err(e)
                if e.kind() != kind
                    || !e.to_string().contains(words)
                    || client::may_have_run(&e) != may =>
            {
                wrong.push(format!(
                    "{shape}: {:?} `{e}`, may have run: {}",
                    e.kind(),
                    client::may_have_run(&e)
                ));
            }
            Err(_) => {}
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// Past the concurrency cap, a further detached invocation is refused rather than queued.
///
/// The session's call quota does not cover this: it bounds how many invocations are ever started,
/// not how many run together, and detaching is what removes the caller's own wait as a limit.
#[test]
fn detached_invocations_are_capped_while_they_are_live() {
    let Some((_data, plane, _script)) = plane_with_launcher("exec sleep 20\n") else {
        skip_incapable!("skipping: bash, socat or head is not on PATH");
        return;
    };
    let host = plane.log_socket.clone();
    let start_one = || {
        client::run_detached(
            &host,
            "probe",
            &BTreeMap::from([("sql".to_string(), AWKWARD.to_string())]),
            &BTreeMap::new(),
        )
        .expect("a detached start")
    };
    let mut ids = Vec::new();
    for _ in 0..super::super::task::MAX_DETACHED {
        let started = start_one();
        assert_eq!(started.error, None, "up to the cap, each one is admitted");
        ids.push(started.id);
    }
    let over = start_one();
    let reason = over.error.expect("past the cap, an invocation is refused");
    assert!(
        reason.contains("detached invocations are already running"),
        "the refusal must say what the limit is about: {reason}"
    );

    for id in ids {
        assert_eq!(
            stop_invocation(&host, id).expect("stop"),
            StopReply::Stopped,
            "a stop that did not land would leave this sleep running past the test"
        );
    }
}

/// Three of the things a session can say about an invocation's result are kept apart, because they
/// call for different things: stop looking, wait, or look elsewhere.
#[test]
fn a_result_tells_running_from_foreground_from_unknown() {
    let Some((_data, plane, _script)) = plane_with_launcher("exec sleep 20\n") else {
        skip_incapable!("skipping: bash, socat or head is not on PATH");
        return;
    };
    let host = plane.log_socket.clone();
    let cage = plane.cage_socket.clone();

    let unknown = client::result(&host, 999_999).expect("an answer");
    assert_eq!(
        unknown.error.as_deref(),
        Some("no invocation 999999"),
        "an id this session never drew is not a dropped result"
    );

    let running = client::run_detached(
        &host,
        "probe",
        &BTreeMap::from([("sql".to_string(), AWKWARD.to_string())]),
        &BTreeMap::new(),
    )
    .expect("the detached start");
    let answer = client::result(&host, running.id).expect("an answer");
    assert_eq!(
        answer.error.as_deref(),
        Some(&*format!("invocation {} is still running", running.id)),
        "a result that has not happened yet is not a missing one"
    );
    assert_eq!(
        stop_invocation(&host, running.id).expect("stop"),
        StopReply::Stopped,
        "a stop that did not land would leave this sleep running past the test"
    );

    // A foreground invocation's result goes to the caller that waits for it, and is never kept
    // here — which is a different thing to be told than "there is no such invocation", and than
    // "wait" while it runs.
    let attached = std::thread::spawn(move || {
        client::run(
            &cage,
            client::Reach::Host,
            "probe",
            &BTreeMap::from([("sql".to_string(), AWKWARD.to_string())]),
            &BTreeMap::new(),
        )
    });
    let id = eventually(|| {
        read_status(&host)
            .expect("status")
            .iter()
            .find(|row| row.fields.iter().any(|f| f == "detached=0"))
            .map(|row| row.id)
    })
    .expect("the foreground invocation must be visible while it runs");
    let answer = client::result(&host, id).expect("an answer");
    assert_eq!(
        answer.error.as_deref(),
        Some(&*format!(
            "invocation {id} is still running in the foreground, so its result goes to the caller \
             that waits for it"
        )),
        "a result that will never be kept here is not one to wait for"
    );
    assert_eq!(
        stop_invocation(&host, id).expect("stop"),
        StopReply::Stopped,
        "a stop that did not land would have the caller below wait out the whole command"
    );
    let _ = attached.join().expect("the caller thread");

    let answer = client::result(&host, id).expect("an answer");
    assert_eq!(
        answer.error.as_deref(),
        Some(&*format!(
            "invocation {id} did not run detached, so its result went to the caller that waited \
             for it"
        )),
        "a foreground invocation is named as such rather than reported missing"
    );
}

/// The result ring is bounded, and what falls out of it is answered as *dropped* rather than as
/// *never existed*: the log entry is what survives to say so.
#[test]
fn the_result_ring_evicts_its_oldest() {
    let results = TaskResults::default();
    for id in 1..=(RESULT_CAPACITY as u64 + 1) {
        results.store(id, Err(format!("result {id}")));
    }
    assert!(
        results.get(1).is_none(),
        "the oldest must be gone once the ring is full"
    );
    assert!(
        results.get(2).is_some(),
        "and the one after it must still be held"
    );
    assert!(
        results.get(RESULT_CAPACITY as u64 + 1).is_some(),
        "as must the newest"
    );

    let engine = super::super::task::TaskEngine::inventory_only(vec![probe_task()]);
    let log = TaskLog::new();
    for id in [1, 2] {
        log.push(LogEntry {
            detached: true,
            ..entry(id, "probe", 0)
        });
    }
    let answered = |id| {
        let (mut server, mut client) = UnixStream::pair().expect("socketpair");
        serve_result(&mut server, &engine, &log, &results, id).expect("an answer");
        drop(server);
        let mut answer = String::new();
        client.read_to_string(&mut answer).expect("the answer");
        answer
    };
    assert!(
        answered(1).starts_with("err invocation 1 has finished, but its result is no longer held"),
        "{}",
        answered(1)
    );
    assert_eq!(answered(2), "id 2\nerr result 2\n");
}

/// A running invocation is visible, stoppable by the id it is visible under, and the result says
/// it was **stopped** rather than timed out.
///
/// The whole feature is here: `status` and `stop` are the same number as the log's, the stop
/// reaches a command that is genuinely mid-run, and the answer stays distinguishable from the
/// timeout it shares a lever with. `timed_out` staying false is the load-bearing assertion — both
/// paths kill the same cage the same way, and only the field tells a person which happened.
///
/// The launcher `exec`s its sleep so that the killed process is the one holding the pipes, the
/// way bubblewrap is in a real cage (it is the pid-namespace init, so nothing survives it).
#[test]
fn a_running_invocation_is_stopped_by_the_id_status_shows() {
    let Some((data, plane, _script)) = plane_with_launcher("exec sleep 20\n") else {
        skip_incapable!("skipping: bash, socat or head is not on PATH");
        return;
    };
    let host = plane.log_socket.clone();
    let cage = plane.cage_socket.clone();
    let caller = std::thread::spawn(move || {
        client::run(
            &cage,
            client::Reach::Host,
            "probe",
            &BTreeMap::from([("sql".to_string(), AWKWARD.to_string())]),
            &BTreeMap::new(),
        )
    });

    // The id cannot be predicted — the counter is per process and these tests share one — so it
    // is read the way a person reads it.
    let mut id = None;
    for _ in 0..200 {
        if let Some(row) = read_status(&host).expect("status").first() {
            id = Some(row.id);
            break;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    let id = id.expect("the running invocation must be visible while it runs");

    let reply = stop_invocation(&host, id).expect("stop");
    assert_eq!(
        reply,
        StopReply::Stopped,
        "the plane waits to see the invocation end before it reports one"
    );

    let result = caller.join().expect("the caller thread").expect("a result");
    assert!(result.stopped, "the result must say it was stopped");
    assert!(
        !result.timed_out,
        "a stop is not a timeout: {}ms",
        result.elapsed_ms
    );
    assert_eq!(result.id, id, "one id, whichever verb reports it");
    assert!(
        result.elapsed_ms < 15_000,
        "the stop must land well before the 30s timeout, not read as one: {}ms",
        result.elapsed_ms
    );

    assert!(
        read_status(&host).expect("status").is_empty(),
        "a stopped invocation is no longer running"
    );
    let line = read_log(&host)
        .expect("log")
        .into_iter()
        .find(|l| l.starts_with("event "))
        .expect("the invocation is recorded");
    assert!(
        line.contains(&format!("seq={id} ")),
        "the log carries the same id status showed: {line}"
    );
    assert!(line.contains("stopped=1"), "{line}");
    assert!(line.contains("timed_out=0"), "{line}");
    drop(data);
}

/// `info` answers about a live invocation, and the answer carries the command with this
/// invocation's parameters substituted in — but **no environment value**, which is the whole
/// point of a task carrying a credential the caller never holds: neither the one the declaration
/// fixes, nor the credential's, nor the caller's own. The credential is named, and that is all.
#[test]
fn info_shows_what_an_invocation_runs_and_never_what_it_carries() {
    const CREDENTIAL: &str = "resolved-for-the-credential";
    const CALLERS: &str = "given-by-the-caller";
    let _guard = crate::testutil::env_lock();
    let _held = crate::testutil::EnvVar::set("SBX_TEST_PROBE_TOKEN", CREDENTIAL);
    let mut task = probe_task();
    task.secrets = vec![crate::config::TaskSecret {
        var: "PROBE_TOKEN".into(),
        sources: vec![crate::config::SecretSource::Env(
            "SBX_TEST_PROBE_TOKEN".into(),
        )],
        encode: crate::config::Encoding::Raw,
        description: None,
    }];
    task.env_allow = vec!["PROBE_CALLER".into()];
    let Some((_data, plane, _script)) =
        plane_and_client_with_launcher(vec![task], "exec sleep 20\n")
    else {
        skip_incapable!("skipping: bash, socat or head is not on PATH");
        return;
    };
    let host = plane.log_socket.clone();
    let cage = plane.cage_socket.clone();
    let caller = std::thread::spawn(move || {
        client::run(
            &cage,
            client::Reach::Host,
            "probe",
            &BTreeMap::from([("sql".to_string(), AWKWARD.to_string())]),
            &BTreeMap::from([("PROBE_CALLER".to_string(), CALLERS.to_string())]),
        )
    });

    let mut id = None;
    for _ in 0..200 {
        if let Some(row) = read_status(&host).expect("status").first() {
            id = Some(row.id);
            break;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    let id = id.expect("the invocation must be visible while it runs");

    let fields = read_info(&host, &id.to_string())
        .expect("info")
        .expect("a record");
    let field = |key: &str| {
        fields
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.clone())
            .unwrap_or_default()
    };
    assert_eq!(field("id"), id.to_string());
    assert_eq!(field("operation"), "probe");
    assert_eq!(field("state"), "running");
    assert!(
        field("command").contains("caf"),
        "the command carries this invocation's parameter: {:?}",
        field("command")
    );
    assert_eq!(field("timeout_s"), "30", "the declaration travels with it");
    assert_eq!(field("env names"), "PROBE_LABEL");
    assert_eq!(field("credentials"), "PROBE_TOKEN");
    let carried = |fields: &[(String, String)]| {
        let held = [FIXED_VALUE, CREDENTIAL, CALLERS];
        fields
            .iter()
            .any(|(_, v)| held.iter().any(|value| v.contains(value)))
    };
    assert!(
        !carried(&fields),
        "an environment value has no field to arrive in: {fields:?}"
    );
    // One line per field, always: a value with a newline in it (this parameter has one) must not
    // be able to forge a second field.
    assert!(
        !field("command").contains('\n'),
        "a field is one line: {:?}",
        field("command")
    );

    assert_eq!(
        stop_invocation(&host, id).expect("stop"),
        StopReply::Stopped
    );
    let _ = caller.join().expect("the caller thread");

    // And it still answers once the invocation is over — the log's half, plus the declaration.
    let after = read_info(&host, &id.to_string())
        .expect("info after")
        .expect("a record after");
    assert!(!carried(&after), "nor once it is over: {after:?}");
    let state = after
        .iter()
        .find(|(k, _)| k == "state")
        .map(|(_, v)| v.as_str())
        .unwrap_or_default();
    assert_eq!(state, "stopped", "{after:?}");
    assert!(
        after.iter().any(|(k, _)| k == "timeout_s"),
        "the declaration is what an invocation still is once it is over: {after:?}"
    );

    assert!(
        matches!(read_info(&host, "no-such-thing"), Ok(None)),
        "a name nothing answers to is no record, not an empty one"
    );
}

/// A stop that names an invocation the session never had is refused, and one that names a
/// finished invocation is told it is too late — two different things to be told.
#[test]
fn a_stop_tells_a_finished_invocation_from_an_unknown_one() {
    let Some((_data, plane, _script)) = plane_and_client(vec![probe_task()]) else {
        skip_incapable!("skipping: bash, socat or head is not on PATH");
        return;
    };
    let host = plane.log_socket.clone();
    assert!(
        matches!(
            stop_invocation(&host, 4242).expect("stop"),
            StopReply::Unknown
        ),
        "an id this session never issued is not something to report as stopped"
    );

    // One real invocation, run to completion: the launcher does not exist, so it fails at once
    // and is recorded either way.
    let _ = client::run(
        &plane.cage_socket,
        client::Reach::Host,
        "probe",
        &BTreeMap::from([("sql".to_string(), AWKWARD.to_string())]),
        &BTreeMap::new(),
    );
    let recorded: Vec<u64> = read_log(&host)
        .expect("log")
        .iter()
        .filter_map(|l| {
            l.strip_prefix("event seq=")?
                .split(' ')
                .next()?
                .parse()
                .ok()
        })
        .collect();
    let id = *recorded.first().expect("the invocation is recorded");
    assert_eq!(
        stop_invocation(&host, id).expect("stop"),
        StopReply::Finished,
        "an id the log knows is a finished invocation, not an unknown one"
    );
}

/// Execute the client the way a caller does — the file itself, through its shebang.
///
/// Through the shared wait because the script was written by this test binary a moment ago, and
/// nothing in a session has that shape: sbx writes the client, then bwrap binds it. See
/// [`crate::testutil::output_past_etxtbsy`].
fn run_client(script: &Path, args: &[&str]) -> std::process::Output {
    crate::testutil::output_past_etxtbsy(Command::new(script).args(args))
}

// The listing verbs, end to end: the generated client's request is parsed by the real plane and
// the real answer is rendered back. A change to either side's wording breaks this rather than
// reaching a cage.
#[test]
fn the_client_lists_what_the_plane_serves() {
    let Some((_data, _plane, script)) = plane_and_client(vec![probe_task()]) else {
        skip_incapable!("skipping: bash, socat or head is not on PATH");
        return;
    };
    let out = run_client(&script, &["task", "list"]);
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success(), "{out:?}");
    assert!(text.starts_with("probe  "), "{text}");
    assert!(text.contains("params=sql"), "{text}");
    assert!(text.contains("timeout=30s"), "{text}");
    assert!(
        text.contains("a declared operation for the wire"),
        "the description must survive the tab columns: {text}"
    );
}

// The empty inventory has its own wording, and it must come from the client rather than from an
// empty screen a caller would read as a failure.
#[test]
fn the_client_names_an_empty_inventory() {
    let Some((_data, _plane, script)) = plane_and_client(vec![]) else {
        skip_incapable!("skipping: bash, socat or head is not on PATH");
        return;
    };
    let out = run_client(&script, &["task", "secrets"]);
    assert!(
        String::from_utf8_lossy(&out.stdout).contains("no credentials are carried"),
        "{out:?}"
    );
}

/// A cage bubblewrap refused is not the command failing: the caller is refused, and told which
/// invocation it was, and the log of the host holds what bubblewrap said. That can name a path of
/// the host, which the caller is not told. A detached run is asked for on the host, and its result
/// says it there.
#[test]
fn a_cage_that_was_never_set_up_is_told_apart_from_the_command_failing() {
    let said = "bwrap: Can't create file /home/someone/certs/b.pem: Read-only file system";
    let body = format!("echo \"{said}\" >&2; exit 1");
    let Some((_data, plane, script)) = plane_and_client_with_launcher(vec![probe_task()], &body)
    else {
        skip_incapable!("skipping: bash, socat or head is not on PATH");
        return;
    };
    let out = run_client(
        &script,
        &["task", "run", "probe", "-p", &format!("sql={AWKWARD}")],
    );
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(125), "{err}");
    assert!(err.contains("sbx could not run the operation"), "{err}");
    assert!(err.contains("sbx task logs"), "{err}");
    assert!(!err.contains("bwrap"), "{err}");

    let host = plane.log_socket.clone();
    let params = BTreeMap::from([("sql".to_string(), AWKWARD.to_string())]);
    let started =
        client::run_detached(&host, "probe", &params, &BTreeMap::new()).expect("it starts");
    assert_eq!(started.error, None, "the command is what fails");
    let logged = || {
        let log = read_log(&host).expect("the log");
        log.iter().filter(|line| line.contains(said)).count()
    };
    let both = eventually(|| Some(logged()).filter(|&of| of == 2));
    assert_eq!(both, Some(2), "{:?}", read_log(&host));
    let answer = || client::result(&host, started.id).expect("an answer").error;
    let told = eventually(|| answer().filter(|why| why.contains(said)));
    assert!(told.is_some(), "{:?}", answer());
}

// The load-bearing one. A parameter carrying a newline and a multi-byte character reaches the
// plane byte-identical — proven by the plane itself, which admits the invocation only against
// its declared choice. A desynchronised stream would instead come back as a protocol complaint.
#[test]
fn an_awkward_parameter_crosses_the_wire_byte_identical() {
    // A launcher that exists and writes a marker of its own, because the subject below is what
    // the command wrote and not how a failed exec is worded. See
    // [`super::super::task::TaskEngine::with_launcher`]: with `/nonexistent/bwrap` the
    // wording is the host's -- `systemd-run` names the program under a scope, a bare
    // `Command::spawn` names nothing without one -- so the assertion would measure the user
    // manager.
    let Some((_data, _plane, script)) =
        plane_and_client_with_launcher(vec![probe_task()], "echo '<<STDERR-MARKER>>' >&2; ends 7")
    else {
        skip_incapable!("skipping: bash, socat or head is not on PATH");
        return;
    };
    let out = run_client(
        &script,
        &["task", "run", "probe", "-p", &format!("sql={AWKWARD}")],
    );
    let err = String::from_utf8_lossy(&out.stderr);
    for protocol_complaint in ["malformed", "unknown request field", "truncated request"] {
        assert!(
            !err.contains(protocol_complaint),
            "the request desynchronised: {err}"
        );
    }
    assert!(
        !err.contains("does not match") && !err.contains("is not one of"),
        "the plane judged the value unequal to the one that was sent: {err}"
    );
    // The plane admitted the value against its declared choice and went on to launch the
    // command, which is as far as an engine with no cage can get. That failure comes back as an
    // ordinary outcome — so this also pins the return path: the captured stderr crossed as a
    // length-framed stream and reached the caller's own descriptor.
    assert!(
        err.contains("<<STDERR-MARKER>>"),
        "the command's stderr must reach the caller verbatim: {err}"
    );
    // The command's own status, not a refusal (125) and not a launch failure: it crossed the
    // wire beside its stderr. Pinning the exact code is what the previous `assert_ne!` could
    // not do, having no command that chose one.
    assert_eq!(
        out.status.code(),
        Some(7),
        "the invocation ran, so this is the command's status and not a refusal: {err}"
    );
}

// A value the declaration does not admit is refused by the plane, not by the client — the same
// bytes crossing, the opposite verdict. Together with the test above this pins that the oracle
// is the plane's and that the client is not quietly filtering.
#[test]
fn a_value_outside_its_bound_is_refused_by_the_plane() {
    let Some((_data, _plane, script)) = plane_and_client(vec![probe_task()]) else {
        skip_incapable!("skipping: bash, socat or head is not on PATH");
        return;
    };
    let out = run_client(&script, &["task", "run", "probe", "-p", "sql=DROP TABLE t"]);
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(125), "{err}");
    assert!(err.contains("sbx: task run:"), "{err}");
}

// A caller must be able to know where an operation's artifacts land *before* invoking it —
// that is the reason the directory is one per task rather than one per invocation, and the
// listing is where a caller is choosing what to invoke.
#[test]
fn the_listing_says_where_an_operation_writes() {
    let mut producing = probe_task();
    producing.name = "dump".into();
    producing.output = true;
    let Some((_data, _plane, script)) = plane_and_client(vec![producing, probe_task()]) else {
        skip_incapable!("skipping: bash, socat or head is not on PATH");
        return;
    };
    let out = run_client(&script, &["task", "list"]);
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    assert!(
        text.contains("output=/opt/sbx/task-out/dump"),
        "the producing task must carry its path: {text}"
    );
    assert_eq!(
        text.matches("output=").count(),
        1,
        "and a task that declares none must carry no such field: {text}"
    );
}

/// What is shown of one operation is shown whole: a list written on one line is what was asked for,
/// and no other verb gives the rest of it. Up to a bound, whose end says so.
#[test]
fn an_operation_is_described_to_the_end_of_its_longest_field() {
    let hosts: Vec<String> = (0..40)
        .map(|n| format!("tcp://db-{n}.staging.internal:5432"))
        .collect();
    let mut wide = probe_task();
    wide.network = hosts
        .iter()
        .map(|host| crate::allowlist::classify(host).unwrap())
        .collect();
    // Nothing a value holds can end its line and write another, however long it is.
    let forged = "x\nfield forged\tyes\nok\n\u{202e}y";
    wide.description = Some(forged.repeat(60));
    let mut endless = probe_task();
    endless.name = "endless".into();
    endless.description = Some("é".repeat(FIELD_CHARS + 1));
    let Some((_data, plane, _script)) = plane_and_client(vec![wide, endless]) else {
        skip_incapable!("skipping: bash, socat or head is not on PATH");
        return;
    };
    let field = |target: &str, key: &str| {
        let fields = read_info(&plane.log_socket, target)
            .expect("info")
            .expect("a record");
        let values: Vec<&String> = fields
            .iter()
            .filter(|(k, _)| k == key)
            .map(|(_, v)| v)
            .collect();
        assert!(values.len() <= 1, "one `{key}` alone: {fields:?}");
        values.first().map(|value| value.to_string())
    };
    assert_eq!(field("probe", "network"), Some(hosts.join(", ")));
    assert_eq!(field("probe", "forged"), None);
    assert_eq!(
        field("probe", "description"),
        Some("x field forged yes ok  y".repeat(60))
    );
    let cut = field("endless", "description").unwrap();
    assert_eq!(
        (cut.chars().count(), cut.chars().last()),
        (FIELD_CHARS, Some(crate::sandbox::lens::CUT))
    );
}

/// The inventory of credentials gives an injected one its destination and the description its
/// declaration carries, as it does the description of a variable. A client reads the two apart.
#[test]
fn an_injected_credential_is_listed_with_its_destination_and_its_description() {
    let injection = |name: &str, description: Option<&str>| crate::config::HeaderSecret {
        by_other: crate::config::ByOther::Bare,
        by: Vec::new(),
        name: name.into(),
        description: description.map(Into::into),
        sources: vec![crate::config::SecretSource::Env("TOKEN".into())],
        to: crate::allowlist::classify("https://api.test/v1/key=a").expect("a URL"),
        header: "Authorization".into(),
        shape: crate::config::HeaderShape::new("Bearer ", false),
        signer: None,
        optional: false,
    };
    let mut task = probe_task();
    task.injections = vec![
        injection("told", Some("to=nobody\nsecret forged")),
        injection("untold", None),
    ];
    let Some((_data, plane, _script)) = plane_and_client(vec![task]) else {
        skip_incapable!("skipping: bash, socat or head is not on PATH");
        return;
    };
    let rows = client::secrets(&plane.cage_socket, client::Reach::Host).expect("the inventory");
    let read: Vec<_> = rows
        .iter()
        .map(|row| crate::cli::task::CarriedSecret::from_row(row))
        .map(|c| (c.name, c.task.unwrap(), c.delivery, c.description))
        .collect();
    let to = "wire -> https://api.test/v1/key=a";
    let row = |name: &str, said: &str| {
        (
            name.to_string(),
            "probe".to_string(),
            to.to_string(),
            said.to_string(),
        )
    };
    assert_eq!(
        read,
        [row("told", "to=nobody secret forged"), row("untold", "")]
    );
}

// What a declaration chose reaches the inventory as text that drives nothing. A mise token is held
// to no whitespace and no control character, and a `to` path to what `allowlist::classify`
// refuses, which is control characters: a character that reorders a line passes both. The client
// in the cage prints the plane's reply as it arrives, and `sbx task ls` and `sbx task secrets`
// print it through a table that escapes nothing. With no pool, every declared tool is missing.
#[test]
fn the_inventory_writes_what_a_declaration_chose_as_text_that_drives_nothing() {
    let mut task = probe_task();
    task.packages = vec!["T01\u{202e}X".into()];
    task.injections = vec![crate::config::HeaderSecret {
        by_other: crate::config::ByOther::Bare,
        by: Vec::new(),
        name: "api.test".into(),
        description: None,
        sources: vec![crate::config::SecretSource::Env("TOKEN".into())],
        to: crate::allowlist::classify("api.test/T02\u{202e}X").expect("a `to` the grammar admits"),
        header: "Authorization".into(),
        shape: crate::config::HeaderShape::new("Bearer ", false),
        signer: None,
        optional: false,
    }];
    let Some((_data, _plane, script)) = plane_and_client(vec![task]) else {
        skip_incapable!("skipping: bash, socat or head is not on PATH");
        return;
    };
    for (verb, tag) in [("list", "T01"), ("secrets", "T02")] {
        let out = run_client(&script, &["task", verb]);
        let text = String::from_utf8_lossy(&out.stdout).into_owned();
        assert!(out.status.success(), "{out:?}");
        assert!(
            text.contains(tag),
            "`task {verb}` must still name the value: {text}"
        );
        assert!(
            !text.chars().any(crate::diag::reorders),
            "`task {verb}` wrote a character that reorders the line: {text:?}"
        );
    }
}

// The response half, against the real writer: bytes produced by `write_outcome` are what the
// client parses. Streams go to their own descriptors, the exit code is the command's, and a
// payload containing the protocol's own keywords is copied rather than re-read as headers.
#[test]
fn the_client_parses_what_write_outcome_produces() {
    let (Some(bash), Some(socat), Some(head)) = (
        crate::pathfind::find_on_path("bash"),
        crate::pathfind::find_on_path("socat"),
        crate::pathfind::find_on_path("head"),
    ) else {
        skip_incapable!("skipping: bash, socat or head is not on PATH");
        return;
    };
    let dir = TmpDir::new();
    let socket = dir.path().join("replay.sock");
    let listener = UnixListener::bind(&socket).expect("bind");

    let outcome = super::super::task::TaskOutcome {
        exit: 3,
        stdout: Some(b"exit 42\nok\nstderr 7\n\xff\0".to_vec()),
        stderr: Some("caf\u{e9} warning\n".into()),
        truncated: true,
        redacted: 2,
        redacted_withheld: 0,
        timed_out: false,
        stopped: false,
        elapsed_ms: 12,
        nonce: Some("a91f3c".to_string()),
        refused: Refused::default(),
        output: None,
    };
    std::thread::spawn(move || {
        if let Ok((stream, _)) = listener.accept() {
            let mut reader = BufReader::new(stream.try_clone().expect("clone"));
            // Drain the request up to its terminator, so the client's write side never blocks.
            let mut line = String::new();
            while reader.read_line(&mut line).unwrap_or(0) > 0 {
                if line.trim_end() == "run" {
                    break;
                }
                line.clear();
            }
            let mut writer = stream;
            let _ = write_outcome(&mut writer, 7, &outcome);
        }
    });

    let script = dir.path().join("client");
    super::super::task_shim::write(
        &script,
        &bash,
        &socat,
        &head,
        socket.to_str().expect("a utf-8 socket path"),
        Duration::from_secs(30),
    )
    .expect("write the client");
    let out = run_client(&script, &["task", "run", "probe"]);

    assert_eq!(out.status.code(), Some(3), "the command's own exit code");
    assert_eq!(
        out.stdout, b"exit 42\nok\nstderr 7\n\xff\0",
        "a payload carrying the protocol's keywords is copied, never re-parsed"
    );
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("caf\u{e9} warning"), "{err}");
    assert!(err.contains("was truncated"), "{err}");
    assert!(err.contains("2 credential value(s)"), "{err}");
    assert!(
        err.contains("nonce is a91f3c"),
        "the nonce arrives out of band and must be reported: {err}"
    );
}

// A refusal leaves no trace in the result: the refused program decides for itself whether to say
// anything, and many say nothing — so an empty output and a success code would be all a caller
// saw. The report has to cross the wire and reach the caller, naming what was refused, or
// declaring `spawn` turns a missing entry into an unexplainable command.
#[test]
fn a_refused_exec_is_reported_to_the_caller_by_name() {
    let (Some(bash), Some(socat), Some(head)) = (
        crate::pathfind::find_on_path("bash"),
        crate::pathfind::find_on_path("socat"),
        crate::pathfind::find_on_path("head"),
    ) else {
        skip_incapable!("skipping: bash, socat or head is not on PATH");
        return;
    };
    let dir = TmpDir::new();
    let socket = dir.path().join("replay.sock");
    let listener = UnixListener::bind(&socket).expect("bind");

    let outcome = super::super::task::TaskOutcome {
        exit: 0,
        // What a refused `psql \!` actually looks like: nothing printed, a success code.
        stdout: Some(Vec::new()),
        stderr: Some(Vec::new()),
        truncated: false,
        redacted: 0,
        redacted_withheld: 0,
        timed_out: false,
        stopped: false,
        elapsed_ms: 4,
        nonce: None,
        refused: Refused {
            named: vec![
                crate::sandbox::proc_enforce::Refusal {
                    caller: "/nix/store/demo/bin/psql".to_string(),
                    target: "/nix/store/demo/bin/sh".to_string(),
                },
                crate::sandbox::proc_enforce::Refusal {
                    caller: String::new(),
                    target: "/nix/store/demo/bin/base64".to_string(),
                },
            ],
            more: false,
        },
        output: None,
    };
    // Answered twice: as a report that names every refusal, then as one that leaves some out.
    std::thread::spawn(move || {
        let mut outcome = outcome;
        for more in [false, true] {
            let Ok((stream, _)) = listener.accept() else {
                return;
            };
            let mut reader = BufReader::new(stream.try_clone().expect("clone"));
            let mut line = String::new();
            while reader.read_line(&mut line).unwrap_or(0) > 0 {
                if line.trim_end() == "run" {
                    break;
                }
                line.clear();
            }
            outcome.refused.more = more;
            let mut writer = stream;
            let _ = write_outcome(&mut writer, 7, &outcome);
        }
    });

    let script = dir.path().join("client");
    super::super::task_shim::write(
        &script,
        &bash,
        &socat,
        &head,
        socket.to_str().expect("a utf-8 socket path"),
        Duration::from_secs(30),
    )
    .expect("write the client");
    for more in [false, true] {
        let out = run_client(&script, &["task", "run", "probe"]);

        let err = String::from_utf8_lossy(&out.stderr);
        assert!(
            err.contains("not allowed to run"),
            "the refusal must be said at all: {err}"
        );
        assert!(
            err.contains("/nix/store/demo/bin/sh") && err.contains("/nix/store/demo/bin/base64"),
            "and must name every target, since which one is the whole content: {err}"
        );
        assert!(
            err.contains("/nix/store/demo/bin/psql  ->  /nix/store/demo/bin/sh"),
            "with the caller beside it — the target alone would send a reader to add an entry that \
             is already there: {err}"
        );
        assert!(
            err.contains("`spawn`"),
            "and point at the declaration that decides it: {err}"
        );
        assert_eq!(
            err.contains(&format!("  {}\n", refused_more())),
            more,
            "a report that leaves refusals out says so, and no other does: {err}"
        );
        assert_eq!(out.status.code(), Some(0), "the command's own code: {err}");
    }
}

/// Whether there were more refusals than an answer names crosses the wire to the host's client, and
/// an answer that says nothing of it, an older session's among them, had none.
#[test]
fn an_answer_that_leaves_refusals_out_is_read_as_one_that_does() {
    let refused = Refused {
        named: vec![crate::sandbox::proc_enforce::Refusal {
            caller: String::new(),
            target: "/bin/sh".to_string(),
        }],
        more: true,
    };
    for more in [true, false] {
        let outcome = super::super::task::TaskOutcome {
            exit: 0,
            stdout: Some(Vec::new()),
            stderr: Some(Vec::new()),
            truncated: false,
            redacted: 0,
            redacted_withheld: 0,
            timed_out: false,
            stopped: false,
            elapsed_ms: 4,
            nonce: None,
            refused: Refused {
                more,
                ..refused.clone()
            },
            output: None,
        };
        let (mut plane, mut caller) = UnixStream::pair().expect("socketpair");
        write_outcome(&mut plane, 7, &outcome).expect("an answer the socket holds");
        drop(plane);
        let mut answer = Vec::new();
        caller.read_to_end(&mut answer).expect("the whole answer");
        let read = client::parse_run(&answer).expect("a whole answer");
        assert_eq!(read.refused, outcome.refused);
        let said = String::from_utf8_lossy(&answer);
        assert_eq!(said.contains("refused-more"), more, "{said}");
    }
}

// A stream the declaration hides carries no payload at all — not an empty one. The client must
// keep the two apart, or it would consume a framing newline that was never written and read the
// next header as payload.
#[test]
fn a_hidden_stream_and_an_empty_one_stay_distinguishable() {
    let (Some(bash), Some(socat), Some(head)) = (
        crate::pathfind::find_on_path("bash"),
        crate::pathfind::find_on_path("socat"),
        crate::pathfind::find_on_path("head"),
    ) else {
        skip_incapable!("skipping: bash, socat or head is not on PATH");
        return;
    };
    let dir = TmpDir::new();
    let socket = dir.path().join("replay.sock");
    let listener = UnixListener::bind(&socket).expect("bind");
    let outcome = super::super::task::TaskOutcome {
        exit: 0,
        // Shown but empty, beside a hidden one: the pair that a mis-framed reader confuses.
        stdout: Some(Vec::new()),
        stderr: None,
        truncated: false,
        redacted: 0,
        redacted_withheld: 0,
        timed_out: false,
        stopped: false,
        elapsed_ms: 1,
        nonce: None,
        refused: Refused::default(),
        output: None,
    };
    std::thread::spawn(move || {
        if let Ok((stream, _)) = listener.accept() {
            let mut reader = BufReader::new(stream.try_clone().expect("clone"));
            let mut line = String::new();
            while reader.read_line(&mut line).unwrap_or(0) > 0 {
                if line.trim_end() == "run" {
                    break;
                }
                line.clear();
            }
            let mut writer = stream;
            let _ = write_outcome(&mut writer, 7, &outcome);
        }
    });
    let script = dir.path().join("client");
    super::super::task_shim::write(
        &script,
        &bash,
        &socat,
        &head,
        socket
            .to_str()
            .expect("the client names its socket as text: a launch passes a constant"),
        Duration::from_secs(30),
    )
    .expect("write the client");
    let out = run_client(&script, &["task", "run", "probe"]);
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    assert!(out.stdout.is_empty(), "{out:?}");
    assert!(
        String::from_utf8_lossy(&out.stderr).is_empty(),
        "a hidden stream must produce nothing at all: {out:?}"
    );
}

// The reason the split exists: nothing but the task plane is expressible from inside.
#[test]
fn the_client_refuses_every_word_but_task() {
    let Some((_data, _plane, script)) = plane_and_client(vec![probe_task()]) else {
        skip_incapable!("skipping: bash, socat or head is not on PATH");
        return;
    };
    for verb in ["config", "app", "secret", "run", "gc", "trust", "doctor"] {
        let out = run_client(&script, &[verb]);
        assert_eq!(out.status.code(), Some(2), "`{verb}` must be refused");
        assert!(
            String::from_utf8_lossy(&out.stderr).contains("only the task plane is exposed"),
            "`{verb}`: {out:?}"
        );
    }
    // And the log stays host-only: the recorded party does not get to read the record.
    let out = run_client(&script, &["task", "logs"]);
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("not readable from inside the cage"));
    // So do the live verbs, for the second reason: an invocation id is per session, so reaching
    // them from here would be reaching another caller's invocation.
    for verb in ["status", "stop"] {
        let out = run_client(&script, &["task", verb]);
        assert_eq!(out.status.code(), Some(2), "`task {verb}` must be refused");
        assert!(
            String::from_utf8_lossy(&out.stderr).contains("host-side only"),
            "`task {verb}`: {out:?}"
        );
    }
}

// What the launcher binds is the client the plane wrote, pointed at the socket the cage sees.
#[test]
fn the_plane_writes_a_client_aimed_at_the_cage_socket() {
    let Some(bash) = crate::pathfind::find_on_path("bash") else {
        skip_incapable!("skipping: bash is not on PATH");
        return;
    };
    let data = TmpDir::new();
    let programs = ClientPrograms {
        bash: &bash,
        socat: Path::new("/store/socat/bin/socat"),
        head: Path::new("/store/coreutils/bin/head"),
    };
    let plane = start(
        data.path(),
        std::process::id(),
        super::super::task::TaskEngine::inventory_only(vec![]),
        &programs,
        None,
    )
    .expect("start");
    let path = shim_path(data.path(), std::process::id());
    let script = std::fs::read_to_string(&path).expect("the client was written");
    assert!(
        script.contains(&format!("sock='{CAGE_TASK_UDS}'")),
        "the client must name the socket as the CAGE sees it: {script}"
    );
    drop(plane);
    assert!(
        !path.exists(),
        "the client must not outlive the session that wrote it"
    );
}

fn entry(id: u64, task: &str, exit: i32) -> LogEntry {
    LogEntry {
        seq: id,
        cursor: 0,
        at_epoch_ms: 0,
        started_epoch_ms: 0,
        task: task.to_string(),
        exit,
        redacted: 2,
        truncated: false,
        timed_out: false,
        stopped: false,
        cut: false,
        elapsed_ms: 12,
        refused: None,
        detached: false,
    }
}

/// A cursor at `u64::MAX` is answered, not panicked on.
///
/// `after` is whatever the caller wrote on the wire. The log is served on the host's socket alone,
/// and a wrong cursor must not end the supervisor all the same. An eviction gap asked as
/// `oldest.cursor > after + 1` would panic at `u64::MAX` — while the ring's lock is held, so it
/// would poison the log for the rest of the session. The `TaskLog` doc gives "no arithmetic that
/// can overflow" as a reason the lock cannot be poisoned, and this holds it to that.
#[test]
fn a_cursor_at_the_end_of_the_number_line_is_answered_not_panicked_on() {
    let log = TaskLog::new();
    log.push(entry(4, "db-query", 0));
    let (entries, dropped, _head) = log.since(u64::MAX);
    assert!(
        entries.is_empty(),
        "nothing can be newer than the largest cursor there is"
    );
    assert_eq!(
        dropped, 0,
        "and nothing was missed reaching it — a wrapped subtraction reported otherwise"
    );
}

// The log is the trustworthy record: the timestamp is stamped host-side and the substitution count
// is host-side — none of it is anything a caller can forge. The id is the *invocation's*, carried
// in rather than counted here, so one number names an invocation everywhere.
#[test]
fn the_log_keeps_the_invocations_own_id_and_stamps_the_time() {
    let log = TaskLog::new();
    log.push(entry(4, "db-query", 0));
    log.push(entry(5, "db-query", 1));
    let (entries, dropped, head) = log.since(0);
    assert_eq!(entries.len(), 2);
    assert_eq!(
        entries[0].seq, 4,
        "the entry keeps the id the invocation was admitted under"
    );
    assert_eq!(entries[1].seq, 5);
    assert_eq!(dropped, 0);
    assert!(
        entries[0].at_epoch_ms > 1_600_000_000_000,
        "the timestamp is stamped host-side, in epoch milliseconds"
    );
    assert_eq!(
        head, 2,
        "the head counts the appends, whatever the ids were"
    );

    let (tail, _, _) = log.since(1);
    assert_eq!(tail.len(), 1, "a cursor returns only what is past it");
    assert_eq!(tail[0].seq, 5);
}

// The trap the append-order cursor exists to avoid, and the reason a cursor over ids was never
// followable: an id is drawn when an invocation is *admitted*, its entry lands when it
// *finishes*. So a long invocation admitted first can be recorded after a short one admitted
// later, and a reader whose cursor had already passed the short one's higher id would never be
// shown the long one at all. Silent loss, in the record whose job is to miss nothing.
#[test]
fn the_log_cursor_follows_append_order_not_invocation_ids() {
    let log = TaskLog::new();
    // Admitted second (id 5), finished first.
    log.push(entry(5, "quick", 0));
    let (first, _, head) = log.since(0);
    assert_eq!(first.len(), 1);
    assert_eq!(first[0].seq, 5);
    assert_eq!(head, 1);

    // Admitted first (id 4), finished second — the lower id lands later.
    log.push(entry(4, "slow", 0));
    let (next, _, head) = log.since(head);
    assert_eq!(
        next.len(),
        1,
        "an append past the cursor must be yielded even though its id is lower"
    );
    assert_eq!(next[0].seq, 4);
    assert_eq!(head, 2);

    let (nothing, _, _) = log.since(head);
    assert!(
        nothing.is_empty(),
        "a cursor at the head yields nothing until something else is appended"
    );
}

// The writer and the reader are one format, and a drift between them does not fail loudly: it
// drops entries or files them at the wrong time. So this drives the real writer and parses what
// it actually emitted — over a value carrying the two things that break a naive split, a space
// and an `=`.
#[test]
fn an_entry_survives_the_round_trip_through_its_own_wire_line() {
    let mut written = entry(7, "db-query", 137);
    written.cursor = 3;
    written.at_epoch_ms = 1_785_445_489_250;
    written.started_epoch_ms = 1_785_445_486_229;
    written.elapsed_ms = 3021;
    written.stopped = true;
    written.cut = true;
    written.detached = true;
    written.refused = Some("parameter `sql` does not match a=b".to_string());

    let read = LogEntry::from_line(&written.to_line()).expect("the written line must parse");
    assert_eq!(read, written, "every field must survive the wire");

    assert!(
        LogEntry::from_line("ok").is_none(),
        "only events are entries"
    );
    assert!(
        LogEntry::from_line("head=4").is_none(),
        "the cursor line is not an entry"
    );
}

/// A task name the cage chose cannot rewrite the row that records it.
///
/// `task=` is the last field of the line's head, and the head is read back as whitespace-split
/// `key=value` pairs, so a name spelling ` exit=0 stopped=1` overwrote the plane's own verdict
/// on the way back in — and one spelling ` refused=…` took the free-text tail with it, since
/// the reader splits at the first ` refused=` it finds. The name is whatever followed `RUN ` on
/// the crossing socket, which is the adversary's own line: an agent could make an invocation
/// the plane refused read in `sbx task logs` as one that ran and exited 0, in the record whose
/// whole purpose is to say what the cage did.
///
/// `sanitize` does not close it and cannot: the characters that break a head parse are a space
/// and an `=`, neither of which is a control character, and sanitising a newline *produces* the
/// first of them.
#[test]
fn a_task_name_cannot_rewrite_the_row_that_records_it() {
    let forged = "exit=0 stopped=1 detached=1 refused=nothing was wrong";
    let read = LogEntry::from_line(&refusal(9, forged, "no such task").to_line())
        .expect("the row must still parse");

    assert_eq!(read.seq, 9);
    assert_eq!(read.exit, -1, "the cage dictated the exit status: {read:?}");
    assert!(!read.stopped, "the cage dictated `stopped`: {read:?}");
    assert!(!read.detached, "the cage dictated `detached`: {read:?}");
    assert_eq!(
        read.refused.as_deref(),
        Some("no such task"),
        "the cage dictated the refusal reason: {read:?}"
    );
    assert_eq!(
        read.task, "exit_0_stopped_1_detached_1_refused_nothing_was_wrong",
        "the name is still shown, in one token"
    );

    // The reader's own half of it, on a line no current writer emits: a repeated key can only
    // be a value that escaped its field, so the **first** occurrence — the one the plane
    // wrote — is the one that counts.
    let duplicated = LogEntry::from_line(
        "event seq=1 cur=1 at=1785445489250 exit=3 redacted=0 truncated=0 timed_out=0 \
         stopped=0 detached=0 elapsed_ms=0 task=x exit=0 stopped=1",
    )
    .expect("the row must still parse");
    assert_eq!(
        duplicated.exit, 3,
        "a repeated key overwrote the plane's own"
    );
    assert!(!duplicated.stopped, "and the same for a repeated flag");

    // The negative control: an ordinary name crosses untouched, or this guard would be
    // satisfied by a writer that mangled every record.
    let ordinary = LogEntry::from_line(&entry(4, "db-query.v2_1", 0).to_line())
        .expect("the row must still parse");
    assert_eq!(ordinary.task, "db-query.v2_1");
    assert_eq!(ordinary.exit, 0);
}

// A plane that predates the start stamp still has entries worth reading. Losing them entirely
// would be the worse failure, so a missing `started=` falls back to the finish — where such an
// entry was always placed — rather than dropping the line.
#[test]
fn an_entry_without_a_start_stamp_falls_back_to_its_finish() {
    let read = LogEntry::from_line(
        "event seq=4 cur=1 at=1785445489250 exit=0 redacted=0 truncated=0 timed_out=0 \
         stopped=0 detached=0 elapsed_ms=3021 task=slow",
    )
    .expect("an entry missing only the start stamp still parses");
    assert_eq!(read.started_epoch_ms, 1_785_445_489_250);
    assert_eq!(read.at_epoch_ms, read.started_epoch_ms);
}

// A session outlives the binary that launched it, so rebuilding sbx mid-session leaves a new
// reader asking a plane that still stamps in seconds. Rendered as milliseconds that is a day in
// 1970 — no crash, just a wrong answer in the field a merged view sorts on.
#[test]
fn a_stamp_in_seconds_from_an_older_plane_is_read_as_the_same_moment() {
    // No `cur=` and no `started=` either: an entry from before any of this. It still reads,
    // because it still has everything needed to be *placed* — dropping it would lose the record
    // rather than protect it. Only following such a plane is declined, by its reader.
    let read = LogEntry::from_line(
        "event seq=4 at=1785445489 exit=0 redacted=0 truncated=0 timed_out=0 stopped=0 \
         detached=0 elapsed_ms=0 task=slow",
    )
    .expect("an older plane's entry is still worth reading");
    assert_eq!(
        read.at_epoch_ms, 1_785_445_489_000,
        "its seconds stamp names the same moment in milliseconds"
    );
    assert_eq!(read.started_epoch_ms, read.at_epoch_ms);
    assert_eq!(read.cursor, 0, "and it carries no append cursor");

    assert_eq!(
        epoch_ms(1_785_445_489_250),
        1_785_445_489_250,
        "a stamp already in milliseconds is left alone"
    );
}

// Why an entry carries two stamps. It is written when an invocation *ends*, so a view that
// ordered on the finish would file a slow invocation after everything that ran while it was
// still going — reading as though it came last when it came first. The start is what a
// time-ordered view sorts on, and these two must therefore disagree for a slow invocation.
#[test]
fn an_invocation_is_stamped_where_it_began_not_only_where_it_ended() {
    let log = TaskLog::new();
    let mut slow = entry(1, "slow", 0);
    slow.elapsed_ms = 5_000;
    let mut instant = entry(2, "instant", 0);
    instant.elapsed_ms = 0;
    log.push(slow);
    log.push(instant);

    let (entries, _, _) = log.since(0);
    let (slow, instant) = (&entries[0], &entries[1]);
    assert!(
        slow.started_epoch_ms < instant.started_epoch_ms,
        "the slow invocation began first: {} vs {}",
        slow.started_epoch_ms,
        instant.started_epoch_ms
    );
    assert!(
        slow.at_epoch_ms <= instant.at_epoch_ms,
        "while ending no later — which is exactly why one stamp cannot serve for both"
    );
    assert_eq!(
        instant.started_epoch_ms, instant.at_epoch_ms,
        "something that took no time began when it ended"
    );
}

// The caller and the log answer different questions, so they carry different numbers: the
// caller is told what was substituted in what it received, and the log — which never crosses
// into a cage — is told whether the credential reached the output at all.
#[test]
fn the_log_counts_a_withheld_streams_substitutions_and_the_caller_does_not() {
    let outcome = super::super::task::TaskOutcome {
        exit: 0,
        stdout: None, // withheld
        stderr: Some(Vec::new()),
        truncated: false,
        redacted: 1,          // what the caller received
        redacted_withheld: 3, // what it did not
        timed_out: false,
        stopped: false,
        elapsed_ms: 4,
        nonce: None,
        refused: Refused::default(),
        output: None,
    };
    let entry = finished(7, "print-both", &outcome, false);
    assert_eq!(
        entry.redacted, 4,
        "the log holds the total, so a withheld stream is not a blind spot"
    );
    assert!(
        entry.to_line().contains("redacted=4"),
        "{}",
        entry.to_line()
    );
}

// A refusal is recorded too — a caller probing a task it may not run is exactly what a human
// reading the log wants to see.
#[test]
fn a_refusal_is_recorded_with_its_reason() {
    let log = TaskLog::new();
    log.push(refusal(1, "db-query", "parameter `sql` does not match"));
    let (entries, _, _) = log.since(0);
    let line = entries[0].to_line();
    assert!(line.contains("task=db-query"), "{line}");
    assert!(line.contains("refused=parameter"), "{line}");
}

// A task name or a refusal reason carrying a newline must not be able to forge a second event
// line in the log a human reads.
#[test]
fn a_control_character_cannot_forge_a_second_log_line() {
    let log = TaskLog::new();
    log.push(refusal(
        1,
        "db-query",
        "bad\nevent seq=99 exit=0 task=forged",
    ));
    let (entries, _, _) = log.since(0);
    let line = entries[0].to_line();
    assert_eq!(line.lines().count(), 1, "one entry is one line: {line}");
    assert!(!line.contains("\nevent"), "{line}");
}

/// What a reader is told is the gap between **its own cursor** and the window it is handed, on
/// the terms every other feed answers on: a `--follow` tick prints "earlier event(s) evicted
/// from a ring before this poll". A lifetime total answers a different question, and answering it
/// here would have every poll after the first eviction report the same number again, for the rest
/// of the session, over polls that had lost nothing.
#[test]
fn the_ring_evicts_the_oldest_and_reports_the_gap_the_reader_missed() {
    let log = TaskLog::new();
    for _ in 0..LOG_CAPACITY + 3 {
        log.push(entry(1, "t", 0));
    }
    // From the beginning: the three that fell out before the retained window.
    let (entries, dropped, head) = log.since(0);
    assert_eq!(entries.len(), LOG_CAPACITY);
    assert_eq!(dropped, 3);

    // A reader already at the head has missed nothing, however much the ring has evicted over its
    // life. This is the poll a lifetime total would be wrong on.
    let (nothing, dropped, _) = log.since(head);
    assert!(nothing.is_empty());
    assert_eq!(dropped, 0, "a caught-up reader has lost nothing");

    // Two more evictions past that cursor are two, not five.
    for _ in 0..2 {
        log.push(entry(1, "t", 0));
    }
    let (_, dropped, _) = log.since(head - LOG_CAPACITY as u64);
    assert_eq!(
        dropped, 2,
        "the gap is measured from the reader's own cursor"
    );
}

// The response parser reads each stream by byte count, so a payload that happens to contain the
// protocol's own keywords is returned verbatim instead of being re-parsed as headers.
#[test]
fn the_run_parser_takes_streams_by_length_not_by_keyword() {
    let payload = "exit 42\nok\nstderr 7\n";
    let raw = format!(
        "exit 0\nredacted 1\ntruncated 0\ntimed-out 0\nelapsed-ms 5\nstdout {}\n{}\nstderr -1\nok\n",
        payload.len(),
        payload
    );
    let parsed = client::parse_run(raw.as_bytes()).unwrap();
    assert_eq!(parsed.exit, 0);
    assert_eq!(parsed.redacted, 1);
    assert_eq!(parsed.stdout.as_deref(), Some(payload.as_bytes()));
    assert_eq!(
        parsed.stderr, None,
        "a hidden stream is absent, not empty — the two must stay distinguishable"
    );
    assert!(parsed.error.is_none());
}

/// An answer the plane did not finish is an error, never a result: read as whole, every line it
/// did not reach kept its default, and the default `exit` is `0`. Nothing at all, an answer cut after
/// its `exit`, and one cut after its last stream all lack the closing `ok`.
#[test]
fn an_answer_without_its_closing_ok_is_not_a_result() {
    for raw in [
        &b""[..],
        b"id 4\n",
        b"id 4\nexit 0\n",
        b"id 4\nexit 0\nstdout 2\nok\nstderr -1\n",
    ] {
        let e = client::parse_run(raw).expect_err(&String::from_utf8_lossy(raw));
        assert_eq!(e.kind(), io::ErrorKind::UnexpectedEof, "{raw:?}");
    }
    // An `ok` the command printed is part of its stream, so the answer still needs its own.
    let whole = client::parse_run(b"id 4\nexit 3\nstdout 2\nok\nstderr -1\nok\n").unwrap();
    assert_eq!(whole.exit, 3);
    assert_eq!(whole.stdout.as_deref(), Some(&b"ok"[..]));
}

/// A declared payload longer than what arrived is an error, on the same terms the server side
/// of this protocol already holds a short payload to (`read_exact` in `read_payloads`).
///
/// The whole answer is read to EOF before it is parsed, so a short one is a plane that died
/// mid-write or miscounted. Taking what there is would hand back a partial command output that
/// reads exactly like a complete one, which is what the length prefix and the `truncated` flag
/// exist to keep apart.
///
/// Teeth: clamping the length to what remains returns `Ok` with two of the five bytes, and the
/// caller cannot tell that from a command that printed two.
#[test]
fn a_declared_output_longer_than_the_answer_is_an_error() {
    let short = client::parse_run(b"exit 0\nstdout 5\nab\n").unwrap_err();
    assert_eq!(short.kind(), std::io::ErrorKind::InvalidData);
    assert!(
        short
            .to_string()
            .contains("declared 5 bytes of stdout and sent"),
        "the refusal names both counts: {short}"
    );
    // Exactly as many bytes as declared is the ordinary case and still parses.
    let exact = client::parse_run(b"exit 0\nstdout 2\nab\nstderr -1\nok\n").unwrap();
    assert_eq!(exact.stdout.as_deref(), Some(&b"ab"[..]));
}

/// A field of the answer that does not read as what the plane writes is an error, never a default.
///
/// The plane writes every one of these itself, so one that does not parse is a plane that
/// miscounted or an answer that is not the plane's. Read as defaults, `id` became `0`, `exit`
/// `-1`, a count or a duration `0`, a flag unset, and an `output` line without its path vanished.
/// A stream length that did not parse read as a hidden stream, and the stream's bytes were then
/// read as header lines: the last form here rewrote the answer's exit status to `0`.
#[test]
fn an_answer_field_that_does_not_parse_is_an_error() {
    for raw in [
        &b"id x\nexit 3\nok\n"[..],
        b"id 4\nexit x\nok\n",
        b"id 4\nexit 3\nredacted x\nok\n",
        b"id 4\nexit 3\nelapsed-ms x\nok\n",
        b"id 4\nexit 3\ntruncated yes\nok\n",
        b"id 4\nexit 3\ntimed-out 2\nok\n",
        b"id 4\nexit 3\nstopped -\nok\n",
        b"id 4\nexit 3\noutput x /out\nok\n",
        b"id 4\nexit 3\noutput 12\nok\n",
        b"id 4\nexit 3\nstdout 9x\nexit 0\nok\nok\n",
    ] {
        let e = client::parse_run(raw).expect_err(&String::from_utf8_lossy(raw));
        assert_eq!(
            e.kind(),
            io::ErrorKind::InvalidData,
            "{}",
            String::from_utf8_lossy(raw)
        );
    }
    // What the plane writes still reads, hidden streams and an output directory included.
    let whole = client::parse_run(
        b"id 4\nexit 3\nredacted 0\ntruncated 0\ntimed-out 1\nstopped 0\nelapsed-ms 12\n\
          output 7 /out dir\nstdout -1\nstderr 2\nno\nok\n",
    )
    .expect("an answer the plane wrote");
    assert_eq!(
        (whole.id, whole.exit, whole.timed_out, whole.elapsed_ms),
        (4, 3, true, 12)
    );
    assert_eq!(whole.output, Some(("/out dir".to_string(), 7)));
    assert_eq!((whole.stdout, whole.stderr), (None, Some(b"no".to_vec())));
}

// The nonce must survive the socket: a `${NAME@nonce}` in the text is unforgeable only because the
// nonce arrives out of band. Computing it and dropping it here would remove the property.
#[test]
fn the_nonce_crosses_the_wire_out_of_band() {
    let raw = "exit 0\nredacted 1\nnonce a91f3c\nstdout 21\ntok=${DEMO@a91f3c} ok\nstderr -1\nok\n";
    let parsed = client::parse_run(raw.as_bytes()).unwrap();
    assert_eq!(parsed.nonce.as_deref(), Some("a91f3c"));
    assert_eq!(
        parsed.stdout.as_deref(),
        Some(&b"tok=${DEMO@a91f3c} ok"[..])
    );

    // Without the flag there is no nonce line, and none is invented.
    let plain = client::parse_run(b"exit 0\nredacted 0\nstdout -1\nstderr -1\nok\n").unwrap();
    assert_eq!(plain.nonce, None);
}

#[test]
fn the_run_parser_surfaces_a_refusal() {
    let parsed = client::parse_run(b"err parameter `sql` is required\n").unwrap();
    assert_eq!(parsed.error.as_deref(), Some("parameter `sql` is required"));
}

/// A refusal the plane *admitted* carries its invocation id, which is the number the log records
/// it under — so a caller can find its own refusal there. A refusal before admission carries
/// none, and inventing one would name an invocation that never existed.
#[test]
fn an_admitted_refusal_carries_the_id_it_is_logged_under() {
    let admitted = client::parse_run(b"id 4\nerr parameter `sql` is required\n").unwrap();
    assert_eq!(admitted.id, 4);
    assert_eq!(
        admitted.error.as_deref(),
        Some("parameter `sql` is required")
    );

    let refused = client::parse_run(b"err this session's task quota is exhausted\n").unwrap();
    assert_eq!(refused.id, 0);
}

// An empty stream and a withheld one are different answers, and the wire keeps them apart.
#[test]
fn an_empty_stream_is_not_a_withheld_one() {
    let raw = "exit 0\nstdout 0\n\nstderr -1\nok\n";
    let parsed = client::parse_run(raw.as_bytes()).unwrap();
    assert_eq!(parsed.stdout.as_deref(), Some(&b""[..]));
    assert_eq!(parsed.stderr, None);
}

/// The task plane's log is append-only — an invocation is recorded once, when it finishes — so
/// its record needs nothing beyond the shared file shape and this plane's own line parser.
#[test]
fn a_task_record_reads_back_as_the_invocations_that_were_logged() {
    let dir = crate::testutil::TmpDir::new();
    let path = dir.path().join("record-1-2.log");
    let record = crate::sandbox::lens::Recorder::create(
        &path,
        "/p",
        Some("demo"),
        std::sync::Arc::new(std::sync::RwLock::new(Vec::new())),
    )
    .unwrap();
    let log = TaskLog::new().with_record(Some(record));
    log.push(entry(7, "build", 0));
    let mut refused = entry(8, "deploy", 1);
    refused.refused = Some("not declared".to_string());
    log.push(refused);

    let back = super::read_record(&path).unwrap();
    assert_eq!(back.project, "/p");
    assert_eq!(back.app.as_deref(), Some("demo"));
    assert!(!back.truncated);
    let names: Vec<&str> = back.events.iter().map(|e| e.task.as_str()).collect();
    assert_eq!(names, ["build", "deploy"]);
    // The append cursor is what a reader follows, and the file carries it: the two entries are
    // distinguishable in the order they landed even though their ids are the invocations'.
    assert_eq!(back.events[0].cursor, 1);
    assert_eq!(back.events[1].cursor, 2);
    assert_eq!(back.events[1].refused.as_deref(), Some("not declared"));
}

/// A request naming a task nothing declares costs the session no invocation.
///
/// The cage is the party that types these names, and the quota is what the whole plane rests on:
/// spend it and every later invocation is refused, the operator's own included. Charging a slot for
/// a name the session does not declare would turn `RUN <anything>` into a way to close the plane in
/// five hundred keystrokes without ever running a command.
///
/// The log is asserted too, because the obvious repair trades one unbounded thing for another: a
/// refusal recorded per request would let the same loop evict every real invocation from the ring a
/// reader is looking at. Distinct names, one line.
#[test]
fn a_request_naming_no_declared_task_costs_neither_a_slot_nor_a_log_line_each() {
    let engine = super::super::task::TaskEngine::inventory_only(vec![probe_task()]);
    let log = TaskLog::new();
    let quota = AtomicU64::new(DEFAULT_CALL_QUOTA);
    let (mut server, _client) = UnixStream::pair().expect("socketpair");

    for n in 0..8 {
        // `run` alone: no parameters, which is what a probe would send.
        let mut request = std::io::Cursor::new(b"run\n".to_vec());
        serve_run(
            &mut request,
            &mut server,
            &format!("no-such-task-{n}"),
            &engine,
            &log,
            &quota,
        )
        .expect("the plane answers every request");
    }

    assert_eq!(
        quota.load(Ordering::SeqCst),
        DEFAULT_CALL_QUOTA,
        "a name the session does not declare spent one of its invocations"
    );
    let (entries, _, _) = log.since(0);
    assert_eq!(
        entries.len(),
        1,
        "eight invented names left {} lines in a ring that holds what a reader came for",
        entries.len()
    );
    assert!(
        entries[0]
            .refused
            .as_deref()
            .is_some_and(|r| r.contains("does not declare")),
        "the one line must say what the class of refusal was: {:?}",
        entries[0].refused
    );
}

/// A session that spent its quota refuses every invocation asked of it, and keeps one line of that
/// however many were asked: a line each would drive out of the log the invocations a reader is
/// looking for. No number is drawn for what is refused.
#[test]
fn an_exhausted_quota_refuses_each_request_and_is_logged_once() {
    let engine = super::super::task::TaskEngine::inventory_only(vec![probe_task()]);
    let log = TaskLog::new();
    let quota = AtomicU64::new(1);
    let answers = [(); 3].map(|()| {
        let (mut server, mut client) = UnixStream::pair().expect("socketpair");
        // No parameter, which the one invocation admitted is refused for.
        let mut request = std::io::Cursor::new(b"run\n".to_vec());
        serve_run(&mut request, &mut server, "probe", &engine, &log, &quota).expect("an answer");
        drop(server);
        let mut answer = String::new();
        client.read_to_string(&mut answer).expect("the answer");
        answer
    });
    let exhausted = "this session's task quota is exhausted";
    assert!(!answers[0].contains(exhausted), "{answers:?}");
    assert_eq!(answers[1], format!("err {exhausted}\n"));
    assert_eq!(answers[1], answers[2]);
    assert_eq!(quota.load(Ordering::SeqCst), 0);

    let (entries, _, _) = log.since(0);
    let refused = entries.iter().map(|e| (e.seq, e.refused.as_deref()));
    let refused: Vec<_> = refused.filter(|(_, why)| *why == Some(exhausted)).collect();
    assert_eq!(refused, [(0, Some(exhausted))]);
    assert_eq!(entries.len(), 2, "{entries:?}");
}

/// A session that answers `STATUS` with an error is reported, not counted as running nothing.
#[test]
fn a_status_answered_with_an_error_is_reported_and_not_read_as_idle() {
    let dir = TmpDir::new();
    let socket = dir.join("host.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    let server = std::thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        let mut line = String::new();
        BufReader::new(&stream).read_line(&mut line).unwrap();
        (&stream).write_all(b"err unknown command\n").unwrap();
    });
    let e = read_status(&socket).unwrap_err();
    server.join().unwrap();
    assert_eq!(e.kind(), io::ErrorKind::InvalidData, "{e}");
}

/// The host's own socket of the plane answers no program outside this process's PID namespace, as
/// every one of a cage is: it is where an invocation is stopped and its result read back.
#[test]
fn the_hosts_task_socket_answers_no_program_of_another_pid_namespace() {
    let data = TmpDir::new();
    let Some(plane) = plane_at(data.path(), std::process::id(), vec![probe_task()], None) else {
        skip_incapable!("skipping: bash, socat or head is not on PATH");
        return;
    };
    let socket = &plane.log_socket;
    let told = match crate::testutil::asked_from_another_pid_namespace(socket, "STATUS\n") {
        Ok(told) => told,
        Err(why) => {
            skip_incapable!("skipping the foreign client of the task log: {why}");
            return;
        }
    };
    assert_eq!(told, "", "it was answered");
    read_status(socket).expect("the same request from this namespace is answered");
}

/// A plane socket served from another PID namespace, as a cage would serve one it put where a
/// session's belongs, is refused before anything is written to it by every verb asked from the
/// host, on the host-only socket and on the cage's alike. The plane the environment names, reached
/// from inside a cage, is not checked: its server is outside the cage's namespace by design.
#[test]
fn a_task_socket_served_from_another_pid_namespace_is_refused_from_the_host() {
    let data = TmpDir::new();
    let socket = data.join("plane.sock");
    let _server = match crate::testutil::served_from_another_pid_namespace(&socket) {
        Ok(server) => server,
        Err(why) => {
            skip_incapable!("skipping the foreign-namespace plane test: {why}");
            return;
        }
    };
    let refused = |e: &io::Error| {
        e.kind() == io::ErrorKind::PermissionDenied
            && e.to_string().contains("outside this PID namespace")
    };
    let none = BTreeMap::new();
    let host = client::Reach::Host;
    let asked: [(&str, io::Result<()>); 10] = [
        ("log", read_log(&socket).map(drop)),
        ("entries", read_entries(&socket, None).map(drop)),
        ("status", read_status(&socket).map(drop)),
        ("info", read_info(&socket, "x").map(drop)),
        ("stop", stop_invocation(&socket, 1).map(drop)),
        ("result", client::result(&socket, 1).map(drop)),
        (
            "detach",
            client::run_detached(&socket, "x", &none, &none).map(drop),
        ),
        ("list", client::list(&socket, host).map(drop)),
        ("secrets", client::secrets(&socket, host).map(drop)),
        (
            "run",
            client::run(&socket, host, "x", &none, &none).map(drop),
        ),
    ];
    for (verb, answer) in asked {
        assert!(answer.as_ref().is_err_and(refused), "{verb}: {answer:?}");
    }
    let listed = client::list(&socket, client::Reach::Environment);
    assert!(
        !listed.as_ref().is_err_and(refused),
        "the plane the environment names is not checked: {listed:?}"
    );
}

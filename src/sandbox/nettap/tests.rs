//! Tests for the transparent-capture tap.
//!
//! Two halves. The codec and the table are pure and are exercised directly. The connection paths
//! need sockets but no privilege: [`serve_capture`] takes its destination as an argument precisely
//! so a plain loopback connection stands in for a redirected one, and a stand-in listener on a Unix
//! socket stands in for the proxy — which is also how the synthesized `CONNECT` is read back as
//! bytes rather than asserted about in prose.

use super::*;
use crate::testutil::{TmpDir, Trickle, returns_within, run_alone, when_run_alone};
use std::io::{BufRead, BufReader};
use std::net::TcpListener;
use std::os::unix::net::{UnixDatagram, UnixListener};

/// A DNS query on the wire: header, one question, no additional records.
fn query(name: &str, qtype: u16) -> Vec<u8> {
    let mut q = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
    for label in name.split('.') {
        q.push(u8::try_from(label.len()).expect("label fits a byte"));
        q.extend_from_slice(label.as_bytes());
    }
    q.push(0);
    q.extend_from_slice(&qtype.to_be_bytes());
    q.extend_from_slice(&1u16.to_be_bytes());
    q
}

fn rcode(reply: &[u8]) -> u16 {
    u16::from_be_bytes([reply[2], reply[3]]) & 0x000f
}

fn ancount(reply: &[u8]) -> u16 {
    u16::from_be_bytes([reply[6], reply[7]])
}

#[test]
fn a_well_formed_question_is_read_back_whole() {
    let q = parse_question(&query("cache.nixos.org", QTYPE_A)).expect("parsed");
    assert_eq!(q.name, "cache.nixos.org");
    assert_eq!(q.qtype, QTYPE_A);
    // 13 label bytes + 3 label lengths + root + qtype + qclass
    assert_eq!(q.qlen, 13 + 3 + 1 + 4);
}

/// The one function that reads bytes the workload chose. Every refusal here is a way a parser gets
/// walked off the end of its buffer or into its own tail, so they are asserted as a set: a new
/// bound may be added, none may be dropped.
#[test]
fn a_malformed_question_is_refused_not_parsed() {
    let good = query("example.test", QTYPE_A);

    assert!(parse_question(&[]).is_none(), "empty");
    assert!(parse_question(&good[..8]).is_none(), "truncated header");
    assert!(
        parse_question(&good[..good.len() - 2]).is_none(),
        "question cut before qclass"
    );

    // A compression pointer in a question: legal nowhere, and the way a parser is made to loop.
    let mut pointer = good.clone();
    pointer[12] = 0xc0;
    pointer[13] = 0x0c;
    assert!(parse_question(&pointer).is_none(), "compression pointer");

    // A label length past the buffer.
    let mut over = good.clone();
    over[12] = 60;
    assert!(parse_question(&over).is_none(), "label runs off the end");

    // A label longer than the protocol's 63.
    let mut long_label = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
    long_label.push(64);
    long_label.extend_from_slice(&[b'a'; 64]);
    long_label.push(0);
    long_label.extend_from_slice(&QTYPE_A.to_be_bytes());
    long_label.extend_from_slice(&1u16.to_be_bytes());
    assert!(parse_question(&long_label).is_none(), "label over 63");

    // A name longer than the protocol's 255, built from legal labels.
    let mut long_name = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
    for _ in 0..6 {
        long_name.push(63);
        long_name.extend_from_slice(&[b'a'; 63]);
    }
    long_name.push(0);
    long_name.extend_from_slice(&QTYPE_A.to_be_bytes());
    long_name.extend_from_slice(&1u16.to_be_bytes());
    assert!(parse_question(&long_name).is_none(), "name over 255");

    // The cap is on the name as the wire holds it: each label with its length, and the root.
    for (last, held) in [(61, true), (62, false)] {
        let label = "a".repeat(63);
        let name = [&label, &label, &label, &label[..last]].join(".");
        let asked = query(&name, QTYPE_A);
        let octets = asked.len() - 12 - 4;
        assert_eq!(parse_question(&asked).is_some(), held, "{octets} octets");
    }

    // Several questions in one message: not what a resolver in this position serves.
    let mut two = good.clone();
    two[5] = 2;
    assert!(parse_question(&two).is_none(), "qdcount != 1");

    // A non-ASCII label — an international name reaches the wire as punycode, so this is malformed.
    let mut utf8 = good.clone();
    utf8[13] = 0xff;
    assert!(parse_question(&utf8).is_none(), "non-ascii label");

    // Bytes that are ASCII but not name bytes. The name is written into the egress record, so a
    // byte that ends a line or splits a token would let a caged workload forge an entry beside the
    // real ones — `is_ascii()` alone admits every one of these.
    for (byte, what) in [
        (b'\n', "newline"),
        (b'\r', "carriage return"),
        (b' ', "space"),
        (b'\t', "tab"),
        (
            b'=',
            "an equals sign, which the record's fields are keyed by",
        ),
        (0x00, "a NUL"),
    ] {
        let mut forged = good.clone();
        forged[13] = byte;
        assert!(
            parse_question(&forged).is_none(),
            "a label carrying {what} must be refused"
        );
    }

    // Longer than any query this tap answers: the same question, with bytes behind it.
    let mut padded = good;
    padded.resize(DNS_MAX, 0);
    assert!(parse_question(&padded).is_some(), "at DNS_MAX");
    padded.push(0);
    assert!(parse_question(&padded).is_none(), "over DNS_MAX");
}

/// Only a standard query is a question: a response is never answered, nor a message whose opcode
/// asks for something other than an address. The flags a client may set on a query do not count
/// against it.
#[test]
fn only_a_standard_query_is_answered() {
    let good = query("example.test", QTYPE_A);

    let mut flagged = good.clone();
    flagged[3] |= 0x30; // AD and CD
    assert!(
        parse_question(&flagged).is_some(),
        "a query's own flags do not make it another kind of message"
    );

    let mut response = good.clone();
    response[2] |= 0x80;
    assert!(parse_question(&response).is_none(), "a response");

    for (opcode, what) in [(4u8, "NOTIFY"), (5, "UPDATE")] {
        let mut other = good.clone();
        other[2] = (other[2] & 0x87) | (opcode << 3);
        assert!(parse_question(&other).is_none(), "{what}");
    }
}

#[test]
fn an_a_question_is_answered_with_the_synthetic_address() {
    let table = Mutex::new(FakeIps::new());
    let q = query("github.com", QTYPE_A);
    let reply = answer_query(&q, &table, &Reporter::default()).expect("answered");

    assert_eq!(reply[0..2], q[0..2], "the query's id is echoed");
    assert_eq!(rcode(&reply), 0, "NOERROR");
    assert_eq!(ancount(&reply), 1);
    let addr = &reply[reply.len() - 4..];
    assert_eq!(addr[0], 198, "the answer is in the benchmarking range");
    assert_eq!(addr[1], 18);
    // The record's TTL sits four bytes before the two-byte rdlength and the four-byte address.
    let ttl_at = reply.len() - 4 - 2 - 4;
    assert_eq!(
        u32::from_be_bytes(reply[ttl_at..ttl_at + 4].try_into().expect("four bytes")),
        FAKE_TTL
    );
}

/// The rule that keeps a dual-stack client on the address the tap can actually route: an `AAAA`
/// question is answered NOERROR with no records — *not* NXDOMAIN, which would tell the client the
/// name does not exist at all and strand it before it ever asks for an `A`.
#[test]
fn a_non_a_question_is_answered_noerror_and_empty() {
    let table = Mutex::new(FakeIps::new());
    for qtype in [
        28u16, /* AAAA */
        65,    /* HTTPS */
        33,    /* SRV */
    ] {
        let reply = answer_query(&query("github.com", qtype), &table, &Reporter::default())
            .expect("answered");
        assert_eq!(rcode(&reply), 0, "qtype {qtype} must be NOERROR");
        assert_eq!(ancount(&reply), 0, "qtype {qtype} must carry no answer");
    }
    assert_eq!(
        table.lock().expect("lock").len(),
        0,
        "a question the tap cannot route must not consume an address"
    );
}

#[test]
fn the_same_name_keeps_its_address_and_a_second_name_gets_another() {
    let table = Mutex::new(FakeIps::new());
    let first = answer_query(&query("github.com", QTYPE_A), &table, &Reporter::default())
        .expect("answered");
    let again = answer_query(&query("github.com", QTYPE_A), &table, &Reporter::default())
        .expect("answered");
    let other = answer_query(
        &query("cache.nixos.org", QTYPE_A),
        &table,
        &Reporter::default(),
    )
    .expect("answered");

    assert_eq!(first[first.len() - 4..], again[again.len() - 4..]);
    assert_ne!(first[first.len() - 4..], other[other.len() - 4..]);
}

#[test]
fn a_claimed_address_names_its_host() {
    let mut t = FakeIps::new();
    let ip = t.alloc("api.anthropic.com").expect("allocated").0;
    assert_eq!(t.claim(ip).as_deref(), Some("api.anthropic.com"));
    assert_eq!(
        t.claim(Ipv4Addr::new(198, 18, 200, 200)),
        None,
        "never handed out"
    );
}

/// The eviction rule, stated as the failure it prevents: a client that cached a synthetic address
/// and connects to it later must never be told it bypassed DNS. So a connect pins, and only names
/// that were resolved and never used are reclaimed.
#[test]
fn eviction_reclaims_an_unused_name_and_never_a_connected_one() {
    let mut t = FakeIps::new();
    let pinned = t.alloc("pinned.test").expect("allocated").0;
    t.claim(pinned);
    let doomed = t.alloc("unused.test").expect("allocated").0;
    for i in 0..FAKE_IP_CAP - 2 {
        t.alloc(&format!("filler{i}.test")).expect("allocated");
    }
    assert_eq!(t.len(), FAKE_IP_CAP);

    t.alloc("newcomer.test").expect("evicts to make room");
    assert_eq!(
        t.peek(pinned),
        Some("pinned.test"),
        "a connected name must survive"
    );
    assert_eq!(t.peek(doomed), None, "the oldest unused name is reclaimed");
}

/// A reclaimed address is never handed to a second name inside one session: a client holding a
/// stale answer must get a refusal it can be told about, never another host's traffic.
#[test]
fn a_reclaimed_address_is_not_handed_out_again() {
    let mut t = FakeIps::new();
    let first = t.alloc("first.test").expect("allocated").0;
    for i in 0..FAKE_IP_CAP {
        t.alloc(&format!("filler{i}.test")).expect("allocated");
    }
    assert_eq!(t.peek(first), None, "reclaimed");
    // Every later name is given an address, each its own: a table that stopped allocating would
    // otherwise leave nothing here for the check below to look at.
    let seen: std::collections::HashSet<_> = (0..64)
        .map(|i| t.alloc(&format!("later{i}.test")).expect("allocated").0)
        .collect();
    assert_eq!(seen.len(), 64, "each later name has an address of its own");
    assert!(
        !seen.contains(&first),
        "an address must not be reused within a session"
    );
}

/// A table whose every name is in use cannot promise another address, and says so with SERVFAIL —
/// a client retries on that, where an empty NOERROR would be cached as "no such host".
#[test]
fn a_table_full_of_connected_names_answers_servfail() {
    let table = Mutex::new(FakeIps::new());
    {
        let mut t = table.lock().expect("lock");
        for i in 0..FAKE_IP_CAP {
            let (ip, _) = t.alloc(&format!("held{i}.test")).expect("allocated");
            t.claim(ip);
        }
    }
    let reply = answer_query(
        &query("overflow.test", QTYPE_A),
        &table,
        &Reporter::default(),
    )
    .expect("answered");
    assert_eq!(rcode(&reply), 2, "SERVFAIL");
    assert_eq!(ancount(&reply), 0);
}

#[test]
fn the_synthesized_request_is_the_one_an_obedient_client_sends() {
    assert_eq!(
        synthesize_connect("github.com", 443, None),
        "CONNECT github.com:443 HTTP/1.1\r\nHost: github.com:443\r\n\r\n"
    );
    // Both ends of a captured client's connection ride along, for the supervisor to name it by.
    let stated = crate::sandbox::caller::Stated {
        from: "127.0.0.1:43210".parse().unwrap(),
        to: "140.82.112.3:443".parse().unwrap(),
    };
    assert_eq!(
        synthesize_connect("github.com", 443, Some(stated)),
        "CONNECT github.com:443 HTTP/1.1\r\nHost: github.com:443\r\n\
         Sbx-Tap-Source: 127.0.0.1:43210 140.82.112.3:443\r\n\r\n"
    );
}

#[test]
fn only_a_two_hundred_opens_the_tunnel() {
    assert!(head_is_success(
        b"HTTP/1.1 200 Connection established\r\n\r\n"
    ));
    assert!(head_is_success(b"HTTP/1.0 200 OK\r\n\r\n"));
    // The other successes are not the one the proxy writes, so they are not taken as it.
    for other in ["201 Created", "204 No Content", "299 Other"] {
        assert!(
            !head_is_success(format!("HTTP/1.1 {other}\r\n\r\n").as_bytes()),
            "{other} opens no tunnel"
        );
    }
    assert!(!head_is_success(b"HTTP/1.1 403 Forbidden\r\n\r\n"));
    assert!(!head_is_success(b"HTTP/1.1 502 Bad Gateway\r\n\r\n"));
    assert!(!head_is_success(b"HTTP/1.1 nonsense\r\n\r\n"));
    assert!(!head_is_success(b"\x16\x03\x01 not http at all"));
    assert!(!head_is_success(b""));
}

/// A stand-in proxy: accepts one connection on `uds`, hands back the request head it was given,
/// answers `status`, then echoes whatever follows so the pump can be observed end to end.
fn stand_in_proxy(uds: &Path, status: &'static str) -> std::sync::mpsc::Receiver<String> {
    let listener = UnixListener::bind(uds).expect("bind the stand-in proxy");
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let (stream, _) = listener.accept().expect("accept");
        let mut reader = BufReader::new(stream.try_clone().expect("clone"));
        let mut head = String::new();
        loop {
            let mut line = String::new();
            if reader.read_line(&mut line).unwrap_or(0) == 0 {
                break;
            }
            let end = line == "\r\n";
            head.push_str(&line);
            if end {
                break;
            }
        }
        tx.send(head).expect("report the head");
        let mut stream = stream;
        if stream.write_all(status.as_bytes()).is_err() {
            return;
        }
        let _ = stream.flush();
        // Echo one payload back so the caller can prove bytes flow after the tunnel opens.
        let mut buf = [0u8; 64];
        if let Ok(n) = reader.read(&mut buf)
            && n > 0
        {
            let _ = stream.write_all(&buf[..n]);
            let _ = stream.flush();
        }
    });
    rx
}

/// Drive one captured connection through `serve_capture` on a real socket pair, with `dest` given
/// explicitly — the redirect's job, done by the test.
fn capture_through(
    dest_ip: Ipv4Addr,
    table: &Mutex<FakeIps>,
    uds: &Path,
    payload: &[u8],
) -> (Capture, Vec<u8>) {
    let (outcome, echoed, _) = capture_within(dest_ip, table, uds, payload, CONNECT_TIMEOUT);
    (outcome, echoed)
}

/// [`capture_through`], with the time the proxy is given to answer, and with the address the client
/// says it connected from.
fn capture_within(
    dest_ip: Ipv4Addr,
    table: &Mutex<FakeIps>,
    uds: &Path,
    payload: &[u8],
    answer: Duration,
) -> (Capture, Vec<u8>, std::net::SocketAddr) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind the client side");
    let addr = listener.local_addr().expect("addr");
    let payload = payload.to_vec();
    let client = std::thread::spawn(move || {
        let mut c = TcpStream::connect(addr).expect("connect");
        let from = c.local_addr().expect("the client's own address");
        let _ = c.set_read_timeout(Some(Duration::from_secs(5)));
        if !payload.is_empty() {
            let _ = c.write_all(&payload);
        }
        let mut back = Vec::new();
        let _ = c.read_to_end(&mut back);
        (back, from)
    });
    let (server_side, source) = listener.accept().expect("accept");
    let kept = server_side.try_clone().expect("a second descriptor");
    let outcome = serve_capture(
        server_side,
        SocketAddrV4::new(dest_ip, 443),
        Some(source),
        table,
        uds,
        answer,
    );
    if matches!(outcome, Capture::Proxied { .. }) {
        assert!(
            kept.nodelay().expect("the option is read"),
            "a pumped connection sends each write at once"
        );
    }
    drop(kept);
    let (echoed, from) = client.join().expect("client thread");
    (outcome, echoed, from)
}

/// A table that has handed out one address, and that address, for `name`.
fn one_name(name: &str) -> (Mutex<FakeIps>, Ipv4Addr) {
    let mut table = FakeIps::new();
    let ip = table.alloc(name).expect("allocated").0;
    (Mutex::new(table), ip)
}

#[test]
fn a_named_address_reaches_the_proxy_as_a_connect_and_then_pumps() {
    let dir = TmpDir::new();
    let uds = dir.join("egress.sock");
    let heads = stand_in_proxy(&uds, "HTTP/1.1 200 Connection established\r\n\r\n");

    let (table, ip) = one_name("github.com");

    let (outcome, echoed, from) = capture_within(ip, &table, &uds, b"hello", CONNECT_TIMEOUT);
    assert_eq!(
        outcome,
        Capture::Proxied {
            host: "github.com".to_string(),
            port: 443
        }
    );
    let head = heads.recv_timeout(Duration::from_secs(5)).expect("head");
    // The two ends of the client's connection, its own first: the program behind it is looked for
    // by that pair, which the other way round is no connection's.
    assert_eq!(
        head,
        format!(
            "CONNECT github.com:443 HTTP/1.1\r\nHost: github.com:443\r\n\
             Sbx-Tap-Source: {from} {ip}:443\r\n\r\n"
        )
    );
    assert_eq!(
        echoed, b"hello",
        "bytes must flow both ways once the tunnel is open"
    );
}

/// A proxy that takes the connection and never answers is given up on once its time is out, and the
/// captured client is let go: a stuck proxy would otherwise hold the client, and one of the tap's
/// threads and slots with it, for the life of the cage.
#[test]
fn a_proxy_that_never_answers_is_given_up_on() {
    let dir = TmpDir::new();
    let uds = dir.join("mute.sock");
    // Connected to and never accepted: the kernel holds the connection open behind it.
    let _mute = UnixListener::bind(&uds).expect("bind the mute proxy");
    let (table, ip) = one_name("github.com");

    let (outcome, echoed, _) = crate::testutil::returns_within(
        Duration::from_secs(20),
        "the capture of a client whose proxy never answers",
        move || capture_within(ip, &table, &uds, b"x", Duration::from_millis(200)),
    );
    assert_eq!(
        outcome,
        Capture::ProxyUnreachable {
            host: "github.com".to_string(),
            port: 443
        }
    );
    assert!(echoed.is_empty());
}

/// The answer to a connection that waits for a person comes after minutes, and a session stopped
/// and continued meanwhile has the wait for it interrupted. What follows the head stays unread.
#[test]
fn an_interrupted_wait_for_the_proxys_answer_goes_on() {
    let head = b"HTTP/1.1 200 Connection established\r\n\r\n";
    let sent = [&head[..], b"next"].concat();
    let mut proxy = Trickle::new(&sent, vec![1], vec![true, false]);
    assert_eq!(read_head(&mut proxy).expect("a head"), head);
    let mut next = String::new();
    proxy.read_to_string(&mut next).unwrap();
    assert_eq!(next, "next");
}

/// The time the proxy has to answer in is not the tunnel's: one that stays silent for longer than
/// it, as a connection kept open between two requests does, still carries what comes next.
#[test]
fn an_open_tunnel_may_stay_silent_past_the_time_the_proxy_had() {
    let answer = Duration::from_secs(1);
    let dir = TmpDir::new();
    let uds = dir.join("egress.sock");
    let listener = UnixListener::bind(&uds).expect("bind the stand-in proxy");
    let proxy = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accept");
        read_head(&mut stream).expect("the tap's request");
        stream
            .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
            .expect("the answer");
        std::thread::sleep(answer * 2);
        // Refused when the tunnel is gone, which the client's empty reading says below.
        let _ = stream.write_all(b"late");
    });
    let (table, ip) = one_name("github.com");

    let (outcome, echoed, _) = capture_within(ip, &table, &uds, b"", answer);
    proxy.join().expect("the stand-in proxy");
    assert_eq!(
        outcome,
        Capture::Proxied {
            host: "github.com".to_string(),
            port: 443
        }
    );
    assert_eq!(echoed, b"late", "what the silence was followed by");
}

/// A proxy socket at `uds` that must not be dialled: it listens without waiting, so
/// [`assert_not_dialled`] can ask it whether anything came.
fn proxy_not_to_dial(uds: &Path) -> UnixListener {
    let listener = UnixListener::bind(uds).expect("bind the proxy's socket");
    listener.set_nonblocking(true).expect("a listener to poll");
    listener
}

/// Nothing connected to `proxy`.
fn assert_not_dialled(proxy: &UnixListener) {
    let came = proxy.accept().map(|_| ()).map_err(|e| e.kind());
    assert_eq!(
        came,
        Err(io::ErrorKind::WouldBlock),
        "the proxy was dialled"
    );
}

/// A refusal cannot be explained to a client that believes it is already speaking to its
/// destination, so the connection is closed — and it is named, where a bare `ENETUNREACH` would be
/// silent.
#[test]
fn a_refused_request_closes_the_captured_connection() {
    let dir = TmpDir::new();
    let uds = dir.join("egress.sock");
    let heads = stand_in_proxy(&uds, "HTTP/1.1 403 Forbidden\r\n\r\n");

    let (table, ip) = one_name("blocked.test");

    let (outcome, echoed) = capture_through(ip, &table, &uds, b"hello");
    assert_eq!(
        outcome,
        Capture::Refused {
            host: "blocked.test".to_string(),
            port: 443
        }
    );
    assert!(echoed.is_empty(), "nothing is relayed after a refusal");
    heads.recv_timeout(Duration::from_secs(5)).expect("head");
    assert!(outcome.describe().contains("refused by policy"));
}

/// The visibility this design buys: a connect the tap never handed an address for is refused *and
/// named*, where the empty netns alone would have failed it silently at `connect(2)`.
#[test]
fn an_address_the_tap_never_handed_out_is_refused_and_named() {
    let dir = TmpDir::new();
    let uds = dir.join("never-dialed.sock");
    let proxy = proxy_not_to_dial(&uds);
    let table = Mutex::new(FakeIps::new());

    let (outcome, echoed) = capture_through(Ipv4Addr::new(93, 184, 216, 34), &table, &uds, b"x");
    assert_eq!(
        outcome,
        Capture::Unmapped {
            addr: SocketAddrV4::new(Ipv4Addr::new(93, 184, 216, 34), 443)
        }
    );
    assert!(echoed.is_empty());
    assert!(outcome.describe().contains("bypassed DNS"));
    assert_not_dialled(&proxy);
}

/// `SO_ORIGINAL_DST` does *not* fail on a connection that was never redirected — it answers with
/// the socket's own local address (`127.0.0.1:<the listener's port>` for a plain loopback connect).
/// So a cage process dialing the tap's port directly arrives here with a loopback destination, and
/// without its own refusal it would be told it bypassed DNS: a wrong diagnosis, on a connection
/// that never carried a destination at all.
#[test]
fn a_connection_made_to_the_tap_itself_is_refused_under_its_own_name() {
    let dir = TmpDir::new();
    let uds = dir.join("never-dialed.sock");
    let proxy = proxy_not_to_dial(&uds);
    let table = Mutex::new(FakeIps::new());

    let (outcome, echoed) = capture_through(Ipv4Addr::LOCALHOST, &table, &uds, b"x");
    assert_eq!(outcome, Capture::Direct { port: 443 });
    assert!(echoed.is_empty());
    assert!(outcome.describe().contains("direct connection"));
    assert!(
        !outcome.describe().contains("bypassed DNS"),
        "a direct connection must not be reported as a DNS bypass: {}",
        outcome.describe()
    );
    assert_not_dialled(&proxy);
}

#[test]
fn a_proxy_that_is_not_there_is_reported_not_hung() {
    let dir = TmpDir::new();
    let uds = dir.join("absent.sock");
    let (table, ip) = one_name("github.com");

    let (outcome, _) = capture_through(ip, &table, &uds, b"x");
    assert_eq!(
        outcome,
        Capture::ProxyUnreachable {
            host: "github.com".to_string(),
            port: 443
        }
    );
}

/// RFC 7766: one TCP connection carries several queries. Serving only the first is a hang for every
/// client that reuses the connection — and a resolver that passes a one-query test can still have
/// that defect, because glibc happens to open a fresh connection per lookup.
#[test]
fn one_dns_connection_serves_several_queries() {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind");
    let addr = listener.local_addr().expect("addr");
    let table = Arc::new(Mutex::new(FakeIps::new()));
    let served = Arc::clone(&table);
    std::thread::spawn(move || {
        let (stream, _) = listener.accept().expect("accept");
        let _ = serve_dns_stream(stream, &served, &Reporter::default(), CONNECT_TIMEOUT);
    });

    let mut c = TcpStream::connect(addr).expect("connect");
    c.set_read_timeout(Some(Duration::from_secs(5)))
        .expect("timeout");
    let mut addrs = Vec::new();
    for name in ["one.test", "two.test", "three.test"] {
        let q = query(name, QTYPE_A);
        let len = u16::try_from(q.len()).expect("fits");
        c.write_all(&len.to_be_bytes()).expect("write length");
        c.write_all(&q).expect("write query");
        c.flush().expect("flush");

        let mut hdr = [0u8; 2];
        c.read_exact(&mut hdr).expect("reply length");
        let mut reply = vec![0u8; usize::from(u16::from_be_bytes(hdr))];
        c.read_exact(&mut reply).expect("reply body");
        assert_eq!(
            ancount(&reply),
            1,
            "{name} must be answered on this same connection"
        );
        addrs.push(reply[reply.len() - 4..].to_vec());
    }
    addrs.sort();
    addrs.dedup();
    assert_eq!(addrs.len(), 3, "each name gets its own address");
}

/// What a resolver answers to one query on `client`, or the error of a connection it closed
/// instead: the end of the stream, or a reset where the query was still to be read.
fn asked(client: &mut TcpStream) -> io::Result<Vec<u8>> {
    client.set_read_timeout(Some(Duration::from_secs(30)))?;
    let query = query("one.test", QTYPE_A);
    client.write_all(&u16::try_from(query.len()).expect("fits").to_be_bytes())?;
    client.write_all(&query)?;
    let mut len = [0u8; 2];
    client.read_exact(&mut len)?;
    let mut reply = vec![0u8; usize::from(u16::from_be_bytes(len))];
    client.read_exact(&mut reply)?;
    Ok(reply)
}

/// Past its ceiling the TCP resolver closes a connection instead of giving it a thread, and the
/// place of one that ended serves the next.
#[test]
fn the_tcp_resolver_closes_a_connection_past_its_ceiling() {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind");
    let at = listener.local_addr().expect("addr");
    let table = Arc::new(Mutex::new(FakeIps::new()));
    // Never joined: the loop has no end of its own, and goes with the process.
    std::thread::spawn(move || serve_dns_tcp(&listener, &table, &Arc::default(), 1));
    let asks = || {
        let mut client = TcpStream::connect(at).expect("connect");
        asked(&mut client).map_err(|e| {
            assert_ne!(
                e.kind(),
                io::ErrorKind::WouldBlock,
                "neither served nor closed"
            );
        })
    };
    let mut first = TcpStream::connect(at).expect("connect");
    asked(&mut first).expect("the first is served");
    asks().expect_err("the second is past the ceiling");
    drop(first);
    let deadline = std::time::Instant::now() + Duration::from_secs(30);
    while asks().is_err() {
        assert!(
            std::time::Instant::now() < deadline,
            "its place is not given back"
        );
    }
}

/// Past its ceiling the tap closes a captured connection without introducing it to the proxy, and
/// the place of one that ended serves the next.
#[test]
fn a_captured_connection_past_the_ceiling_is_closed() {
    let dir = TmpDir::new();
    let uds = dir.join("proxy.sock");
    // Silent, so a connection introduced to it stays held.
    let proxy = UnixListener::bind(&uds).expect("bind the stand-in proxy");
    proxy
        .set_nonblocking(true)
        .expect("polled, never waited on");
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind");
    let at = listener.local_addr().expect("addr");
    let (table, ip) = one_name("github.com");
    let going = move |_: &TcpStream| Ok(SocketAddrV4::new(ip, 443));
    // Never joined: the loop has no end of its own, and goes with the process.
    std::thread::spawn(move || {
        serve_captured(&listener, going, &Arc::new(table), &Arc::default(), &uds, 1)
    });
    // A client, with the proxy's end of its connection, or none when it was closed unanswered.
    let connects = || {
        let mut client = TcpStream::connect(at).expect("connect to the tap");
        client
            .set_nonblocking(true)
            .expect("polled, never waited on");
        let deadline = std::time::Instant::now() + Duration::from_secs(30);
        loop {
            if let Ok((introduced, _)) = proxy.accept() {
                return Some((client, introduced));
            }
            match client.read(&mut [0]) {
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                // The end of the stream, or a reset.
                _ => return None,
            }
            assert!(
                std::time::Instant::now() < deadline,
                "neither introduced nor closed"
            );
            std::thread::sleep(Duration::from_millis(5));
        }
    };
    let first = connects().expect("the first is introduced");
    assert!(connects().is_none(), "the second is past the ceiling");
    drop(first);
    let deadline = std::time::Instant::now() + Duration::from_secs(30);
    while connects().is_none() {
        assert!(
            std::time::Instant::now() < deadline,
            "its place is not given back"
        );
    }
}

/// A malformed query is dropped, and the connection stays serving — the workload cannot take its
/// own resolver down (and with it the cage's egress) by writing rubbish at it.
#[test]
fn rubbish_on_the_dns_connection_does_not_end_the_service() {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind");
    let addr = listener.local_addr().expect("addr");
    let table = Arc::new(Mutex::new(FakeIps::new()));
    let served = Arc::clone(&table);
    std::thread::spawn(move || {
        let (stream, _) = listener.accept().expect("accept");
        let _ = serve_dns_stream(stream, &served, &Reporter::default(), CONNECT_TIMEOUT);
    });

    let mut c = TcpStream::connect(addr).expect("connect");
    c.set_read_timeout(Some(Duration::from_secs(5)))
        .expect("timeout");
    let junk = [0xffu8; 24];
    c.write_all(&u16::try_from(junk.len()).expect("fits").to_be_bytes())
        .expect("write length");
    c.write_all(&junk).expect("write junk");
    c.flush().expect("flush");

    let q = query("after.test", QTYPE_A);
    c.write_all(&u16::try_from(q.len()).expect("fits").to_be_bytes())
        .expect("write length");
    c.write_all(&q).expect("write query");
    c.flush().expect("flush");

    let mut hdr = [0u8; 2];
    c.read_exact(&mut hdr).expect("the service still answers");
    let mut reply = vec![0u8; usize::from(u16::from_be_bytes(hdr))];
    c.read_exact(&mut reply).expect("reply body");
    assert_eq!(ancount(&reply), 1);
}

/// Shrink a socket's `option` buffer (`SO_RCVBUF` or `SO_SNDBUF`) to the least the kernel allows,
/// which also stops it growing the buffer on its own, so that a few answers fill it.
fn shrink_buffer(socket: &impl AsRawFd, option: libc::c_int) {
    let size: libc::c_int = 1;
    // SAFETY: the option takes one `c_int`, passed by pointer with its size, on a socket the
    // caller holds open for the call.
    let rc = unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            libc::SOL_SOCKET,
            option,
            std::ptr::addr_of!(size).cast(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    assert_eq!(rc, 0, "shrink the socket buffer");
}

/// A peer that keeps asking and never reads its answers is let go once a write has waited as long
/// as a read may: the answers fill both buffers, and without a bound on the write the connection
/// would hold its thread and its slot for as long as the cage lives. The service is held to ending
/// on that write's own failure, since a connection that ended sooner for any other reason would
/// also have let its thread go.
#[test]
fn a_dns_connection_whose_peer_stops_reading_is_let_go() {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind");
    let addr = listener.local_addr().expect("addr");
    let (ended, served) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let (stream, _) = listener.accept().expect("accept");
        shrink_buffer(&stream, libc::SO_SNDBUF);
        let table = Mutex::new(FakeIps::new());
        let _ = ended.send(serve_dns_stream(
            stream,
            &table,
            &Reporter::default(),
            Duration::from_secs(1),
        ));
    });

    // Held open until the assertion: a peer that closed would end the write with an error, which
    // says nothing about one that is merely not reading.
    let client = TcpStream::connect(addr).expect("connect");
    shrink_buffer(&client, libc::SO_RCVBUF);
    let mut writer = client.try_clone().expect("a second handle to write with");
    // Written from a thread of its own, because the writes stop too once the tap stops reading.
    std::thread::spawn(move || {
        let q = query("same.test", QTYPE_A);
        let mut framed = u16::try_from(q.len()).expect("fits").to_be_bytes().to_vec();
        framed.extend_from_slice(&q);
        for _ in 0..20_000 {
            if writer.write_all(&framed).is_err() {
                return;
            }
        }
    });

    let ended = served
        .recv_timeout(Duration::from_secs(10))
        .expect("the connection must be let go once its answers have nowhere to go");
    assert!(
        matches!(&ended, Err(e) if matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut)),
        "the write that waited is what ended the service: {ended:?}"
    );
    drop(client);
}

/// The resolver address the cage is pointed at must never be one the table can hand out, or a name
/// would answer with the address of the resolver itself.
#[test]
fn allocation_stays_inside_the_low_half_of_the_synthetic_block() {
    let highest = addr_for(FAKE_IP_MAX_INDEX).expect("the last index the range expresses");
    assert_eq!(
        highest.octets()[0..2],
        FAKE_NET_HIGH,
        "every address must stay in the benchmarking block"
    );
    assert_eq!(
        highest,
        Ipv4Addr::new(198, 18, 255, 255),
        "the walk must stop at the top of the low half, leaving the high half free"
    );
    assert_eq!(
        addr_for(FAKE_IP_MAX_INDEX + 1),
        None,
        "the range is bounded"
    );
    assert_eq!(addr_for(0), None, "the network address is never handed out");
}

/// The rule order is load-bearing: a nat statement is terminal, so the first match decides. With
/// the general TCP rule first, a DNS query to a public resolver would be captured as ordinary
/// traffic and never answered — the cage would resolve nothing at all.
#[test]
fn the_ruleset_reaches_the_resolver_before_the_general_capture() {
    let rules = redirect_ruleset();
    let dns_udp = rules.find(&format!("udp dport 53 redirect to :{TAP_DNS_PORT}"));
    let dns_tcp = rules.find(&format!("tcp dport 53 redirect to :{TAP_DNS_PORT}"));
    let general = rules.find(&format!("redirect to :{TAP_PORT}"));
    let (dns_udp, dns_tcp, general) = (
        dns_udp.expect("udp/53"),
        dns_tcp.expect("tcp/53"),
        general.expect("capture"),
    );
    assert!(dns_udp < general && dns_tcp < general, "{rules}");
}

/// The cage's own address is neither captured nor refused: a service it runs answers there as it
/// does on loopback. A query to that address stays the resolver's, whose rules come first.
#[test]
fn the_ruleset_leaves_the_cages_own_address_alone() {
    let rules = redirect_ruleset();
    let own = "ip daddr 10.11.12.13 accept";
    let (nat, refuse) = rules.split_once("chain refuse").expect("two chains");
    let at = |chain: &str, needle: &str| {
        chain
            .find(needle)
            .unwrap_or_else(|| panic!("missing {needle:?}: {rules}"))
    };
    assert!(at(nat, "tcp dport 53") < at(nat, own), "{rules}");
    assert!(
        at(nat, own) < at(nat, &format!("redirect to :{TAP_PORT}")),
        "{rules}"
    );
    assert!(at(refuse, own) < at(refuse, "reject"), "{rules}");
}

/// Two properties nftables itself enforces, and one the egress path depends on. They are asserted
/// on the text because the kernel is what proves them and a unit test cannot install a rule: this
/// pins the spelling the kernel takes.
#[test]
fn the_ruleset_keeps_what_nftables_and_the_egress_forwarder_require() {
    let rules = redirect_ruleset();
    assert!(
        rules.contains("meta l4proto tcp ip daddr != 127.0.0.0/8"),
        "nftables refuses a `redirect to :port` with no transport-protocol match, and the \
         loopback exclusion is what keeps the egress forwarder's own connections out: {rules}"
    );
    assert!(
        rules.starts_with("table ip sbx {"),
        "the rules live in sbx's own table, never a shared chain: {rules}"
    );
    assert!(
        rules.contains("type nat hook output priority dstnat"),
        "{rules}"
    );
}

/// The default route the holder installs alongside these rules gives every protocol somewhere to
/// go, but only TCP and DNS are captured. Without the closing `reject` the rest would reach the
/// dummy device and be dropped there, so a `sendto` would succeed into a black hole instead of
/// failing at once. The order is what makes the refusal narrow: the accepts that precede it are the
/// traffic the tap and the egress forwarder own, the tap's answers to the cage among them.
#[test]
fn the_ruleset_refuses_what_it_does_not_capture() {
    let rules = redirect_ruleset();
    let offset = |needle: &str| {
        rules
            .find(needle)
            .unwrap_or_else(|| panic!("missing {needle:?}: {rules}"))
    };
    assert!(
        rules.contains("type filter hook output priority filter"),
        "`reject` is not valid in a nat chain, so the refusal needs a filter chain of its own: \
         {rules}"
    );
    let reject = offset("reject with icmp type net-unreachable");
    for accept in [
        "ct status dnat accept",
        "ip daddr 127.0.0.0/8 accept",
        "udp dport 53 accept",
        "meta l4proto tcp accept",
    ] {
        assert!(
            offset(accept) < reject,
            "{accept:?} must be reached before the catch-all refusal: {rules}"
        );
    }
}

#[test]
fn the_cage_resolver_file_names_an_address_the_redirect_catches() {
    let body = resolv_conf();
    assert!(body.contains(&CAGE_RESOLVER.to_string()), "{body}");
    assert!(
        !CAGE_RESOLVER.is_loopback(),
        "a loopback resolver would be excluded from the redirect by the rule above"
    );
    assert!(
        body.lines().any(|l| l.starts_with("nameserver ")),
        "glibc needs a nameserver line: {body}"
    );
}

/// A report channel: the tap's end, and the far end a launch reads.
fn channel() -> (UnixDatagram, UnixDatagram) {
    let (tap, far) = UnixDatagram::pair().expect("a pair");
    (tap, far)
}

/// The name [`reported_since`] reports last, under a top-level domain no host is ever given.
const MARKER: &str = "marker.invalid";

/// Every report `reporter` made since `lines` was last read, in order, up to a marker reported
/// now. The reporter sends from one thread in the order the reports were made, so a report an
/// action made arrives before the marker however late either thread runs, where a wait for silence
/// passes on a report later than its window, and on a channel that has gone.
fn reported_since(reporter: &Reporter, lines: &std::sync::mpsc::Receiver<String>) -> Vec<String> {
    reporter.resolved(MARKER);
    let marker = format!("RESOLVED {MARKER}");
    let mut before = Vec::new();
    loop {
        let line = lines
            .recv_timeout(Duration::from_secs(5))
            .expect("the marker is reported");
        if line == marker {
            return before;
        }
        before.push(line);
    }
}

/// A stand-in for the far end of a report channel: collects each datagram the tap reports, as the
/// launch's end reads it.
fn stand_in_report_channel(far: UnixDatagram) -> std::sync::mpsc::Receiver<String> {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut datagram = [0u8; 512];
        while let Ok(n) = far.recv(&mut datagram) {
            let line = String::from_utf8_lossy(&datagram[..n]).trim().to_string();
            if tx.send(line).is_err() {
                break;
            }
        }
    });
    rx
}

/// Each report is one datagram down the channel, whole: the far end reads one report per read
/// and nothing frames it.
#[test]
fn each_report_is_one_datagram_down_the_channel() {
    let (tap, far) = channel();
    far.set_read_timeout(Some(Duration::from_secs(5)))
        .expect("timeout");
    let reporter = Reporter::new(Some(tap));
    reporter.resolved("github.com");
    let mut datagram = [0u8; 512];
    let n = far.recv(&mut datagram).expect("the report arrives");
    assert_eq!(&datagram[..n], b"RESOLVED github.com\n");
}

/// A name is reported when it is first given an address, and **not** on the queries that follow.
/// A build resolving one host thousands of times must leave one entry: the record answers "which
/// names did this cage ask for", and repeating it would drown that answer in its own noise.
#[test]
fn a_name_is_reported_once_however_often_it_is_asked_for() {
    let (tap, far) = channel();
    let lines = stand_in_report_channel(far);
    let reporter = Reporter::new(Some(tap));
    let table = Mutex::new(FakeIps::new());

    for _ in 0..3 {
        answer_query(&query("github.com", QTYPE_A), &table, &reporter).expect("answered");
    }
    answer_query(&query("cache.nixos.org", QTYPE_A), &table, &reporter).expect("answered");

    assert_eq!(
        reported_since(&reporter, &lines),
        ["RESOLVED github.com", "RESOLVED cache.nixos.org"],
        "a repeated query must not repeat the report"
    );
}

/// A name's case is not part of it: `GitHub.COM` and `github.com` are one host, given one address
/// and reported once. Each reply still echoes its question in the case it was asked in, which a
/// client that randomises the case of its queries checks.
#[test]
fn a_name_asked_in_another_case_is_the_same_name() {
    let (tap, far) = channel();
    let lines = stand_in_report_channel(far);
    let reporter = Reporter::new(Some(tap));
    let table = Mutex::new(FakeIps::new());

    let mixed = query("GitHub.COM", QTYPE_A);
    let first = answer_query(&mixed, &table, &reporter).expect("answered");
    let second = answer_query(&query("github.com", QTYPE_A), &table, &reporter).expect("answered");
    assert_eq!(
        first[first.len() - 4..],
        second[second.len() - 4..],
        "one host, one address"
    );
    assert_eq!(
        reported_since(&reporter, &lines),
        ["RESOLVED github.com"],
        "and one report"
    );
    assert_eq!(
        first[12..mixed.len()],
        mixed[12..],
        "the question is echoed as it was asked"
    );
}

/// A question the tap cannot route consumes no address, so there is nothing to report either: the
/// record would otherwise name hosts the cage never got an answer for.
#[test]
fn a_question_that_gets_no_address_is_not_reported() {
    let (tap, far) = channel();
    let lines = stand_in_report_channel(far);
    let reporter = Reporter::new(Some(tap));
    let table = Mutex::new(FakeIps::new());

    answer_query(&query("github.com", 28 /* AAAA */), &table, &reporter).expect("answered");
    assert_eq!(reported_since(&reporter, &lines), Vec::<String>::new());
}

/// Exactly one capture outcome is owed a line in the egress record, and this pins which.
///
/// The address carrying no name never reaches the proxy — the tap closes it — so the proxy cannot
/// log it and nothing else in the system sees it. The other four must stay out: two are the proxy's
/// own decisions and would appear twice, one is a connection to the tap's own port rather than
/// egress, and the last could not be reported anyway because the process that would take the report
/// is the one that could not be reached.
#[test]
fn only_the_address_with_no_name_is_reported_to_the_record() {
    let (tap, far) = channel();
    let lines = stand_in_report_channel(far);
    let reporter = Reporter::new(Some(tap));

    for quiet in [
        Capture::Proxied {
            host: "github.com".to_string(),
            port: 443,
        },
        Capture::Refused {
            host: "github.com".to_string(),
            port: 443,
        },
        Capture::ProxyUnreachable {
            host: "github.com".to_string(),
            port: 443,
        },
        Capture::Direct { port: TAP_PORT },
    ] {
        quiet.report(&reporter);
        assert_eq!(
            reported_since(&reporter, &lines),
            Vec::<String>::new(),
            "{} must not be reported: {}",
            quiet.describe(),
            "the proxy already holds it, or there is no record to add to"
        );
    }

    Capture::Unmapped {
        addr: SocketAddrV4::new(Ipv4Addr::new(93, 184, 216, 34), 443),
    }
    .report(&reporter);
    assert_eq!(
        reported_since(&reporter, &lines),
        ["BYPASSED 93.184.216.34 443"]
    );
}

/// Reporting is never a prerequisite: a tap wired without a report channel, or holding one whose
/// far end is gone, must answer DNS exactly the same. A cage whose egress works must not lose it
/// because a log line could not be delivered.
#[test]
fn a_reporter_with_nowhere_to_report_still_answers() {
    let table = Mutex::new(FakeIps::new());
    let (tap, far) = channel();
    drop(far);
    for reporter in [Reporter::default(), Reporter::new(Some(tap))] {
        let reply = answer_query(&query("github.com", QTYPE_A), &table, &reporter)
            .expect("the answer does not depend on the report");
        assert_eq!(ancount(&reply), 1);
    }
}

/// A report nobody reads is dropped rather than waited for. With the channel and the queue behind
/// it full, a name asked for the first time is answered at once, where one held until its report
/// had room would wait [`REPORT_TIMEOUT`] each time.
#[test]
fn a_report_nobody_reads_does_not_hold_an_answer() {
    const NAMES: usize = 4 * 1024;
    let (tap, far) = channel();
    let answered = returns_within(Duration::from_secs(30), "the answers", move || {
        let (table, reporter) = (Mutex::new(FakeIps::new()), Reporter::new(Some(tap)));
        let asked = (0..NAMES).map(|n| query(&format!("host{n}.example"), QTYPE_A));
        asked
            .filter_map(|asked| answer_query(&asked, &table, &reporter))
            .filter(|reply| ancount(reply) == 1)
            .count()
    });
    assert_eq!(answered, NAMES);

    far.set_read_timeout(Some(Duration::from_millis(200)))
        .expect("a bound on the last read");
    let mut datagram = [0u8; 512];
    let kept = std::iter::from_fn(|| far.recv(&mut datagram).ok()).count();
    assert!(
        kept < NAMES,
        "every report found room: nothing was full, and this shows nothing"
    );
}

/// The tap's argument list is parsed strictly, like the holder's: a list this process does not
/// fully understand is one the launcher did not give it, and serving with a guessed wiring is worse
/// than refusing to start.
#[test]
fn the_taps_arguments_are_parsed_strictly() {
    let sock = OsString::from("/run/sbx/egress.sock");
    let fd = OsString::from("7");

    let (uds, reported) =
        parse_tap_args(std::slice::from_ref(&sock)).expect("the socket alone is enough");
    assert_eq!(uds, PathBuf::from("/run/sbx/egress.sock"));
    assert_eq!(
        reported, None,
        "no report channel is a tap that reports nothing"
    );

    let (_, reported) = parse_tap_args(&[sock.clone(), OsString::from("--report-fd"), fd.clone()])
        .expect("with a report channel");
    assert_eq!(reported, Some(7));

    assert_eq!(parse_tap_args(&[]), None, "no socket at all");
    assert_eq!(
        parse_tap_args(&[sock.clone(), OsString::from("--report-fd")]),
        None,
        "a flag with no value"
    );
    for refused in ["0", "1", "2", "-1", "seven"] {
        assert_eq!(
            parse_tap_args(&[
                sock.clone(),
                OsString::from("--report-fd"),
                OsString::from(refused),
            ]),
            None,
            "descriptor {refused} is not a report channel's end"
        );
    }
    // Two flags that name a socket by its path: a launcher passing one hands over a socket anyone
    // who sees it can reach, which this process must not accept. The tap is handed a channel
    // instead.
    for flag in ["--report", "--control"] {
        assert_eq!(
            parse_tap_args(&[
                sock.clone(),
                OsString::from(flag),
                OsString::from("/run/sbx/report.sock"),
            ]),
            None,
            "`{flag}` is not the tap's to report on"
        );
    }
    assert_eq!(
        parse_tap_args(&[sock, OsString::from("--unknown"), fd]),
        None,
        "an option this process does not understand"
    );
}

/// The tap's work, under its filter: on a thread confined as the tap confines itself, the
/// destination of an accepted connection is asked for and answered (the local address, or `ENOENT`
/// where no connection tracking follows loopback, and never `EPERM`), a name is answered and
/// reported from a thread the filter holds as well, and the captured connection reaches the proxy
/// and is pumped both ways. What the filter refuses is pinned beside it
/// ([`crate::sandbox::seccomp::tap`]); this pins what it must not.
///
/// In a process of its own, as the tap is, for the reason [`run_alone`] gives: the stand-in proxy,
/// the far end of the report channel and the client run there too, on threads started before the
/// filter and out of it.
#[test]
fn the_taps_work_runs_under_its_filter() {
    let ran = run_alone(concat!(module_path!(), "::the_taps_process"));
    assert!(
        ran.ended_well(),
        "the tap's process ended with {}: {}{}",
        ran.status,
        ran.stdout,
        ran.stderr
    );
}

/// The tap's process, run alone by [`the_taps_work_runs_under_its_filter`]; anywhere else it does
/// nothing.
#[test]
#[ignore = "run alone by the test that reads how it ended"]
fn the_taps_process() {
    when_run_alone(|dir| {
        the_taps_work_under_its_filter(Path::new(dir));
        Ok(())
    });
}

/// The tap's work under its filter, with its sockets in `dir`, asserted as it goes.
fn the_taps_work_under_its_filter(dir: &Path) {
    let uds = dir.join("egress.sock");
    let heads = stand_in_proxy(&uds, "HTTP/1.1 200 Connection established\r\n\r\n");
    let (report, far) = channel();
    let lines = stand_in_report_channel(far);
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind the client side");
    let addr = listener.local_addr().expect("addr");
    let client = std::thread::spawn(move || {
        let mut c = TcpStream::connect(addr).expect("connect");
        let _ = c.set_read_timeout(Some(Duration::from_secs(5)));
        let _ = c.write_all(b"hello");
        let mut back = Vec::new();
        // To the end the tap puts to the connection: left open, the read fails on the bound above.
        c.read_to_end(&mut back).expect("the connection ends");
        back
    });

    let (unredirected, outcome) = std::thread::spawn(move || {
        crate::sandbox::seccomp::tap::confine().expect("the tap's filter installs");
        let (stream, _) = listener.accept().expect("accept under the filter");
        let unredirected = original_dst(&stream).map_err(|e| e.raw_os_error());
        let table = Mutex::new(FakeIps::new());
        let reporter = Reporter::new(Some(report));
        let reply = answer_query(&query("github.com", QTYPE_A), &table, &reporter).expect("answer");
        let at = reply.len() - 4;
        let ip = Ipv4Addr::new(reply[at], reply[at + 1], reply[at + 2], reply[at + 3]);
        let dest = SocketAddrV4::new(ip, 443);
        let outcome = serve_capture(stream, dest, None, &table, &uds, CONNECT_TIMEOUT);
        (unredirected, outcome)
    })
    .join()
    .expect("the confined thread");

    match unredirected {
        Ok(dest) => assert_eq!(std::net::SocketAddr::V4(dest), addr),
        Err(errno) => assert_eq!(
            errno,
            Some(libc::ENOENT),
            "the filter must let the question through"
        ),
    }
    assert_eq!(
        outcome,
        Capture::Proxied {
            host: "github.com".to_string(),
            port: 443
        }
    );
    assert_eq!(
        heads.recv_timeout(Duration::from_secs(5)).expect("head"),
        synthesize_connect("github.com", 443, None)
    );
    assert_eq!(client.join().expect("client thread"), b"hello");
    assert_eq!(
        lines.recv_timeout(Duration::from_secs(5)).expect("report"),
        "RESOLVED github.com"
    );
}

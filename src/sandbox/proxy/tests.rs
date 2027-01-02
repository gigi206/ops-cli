use super::ca::{client_tls, server_tls, server_tls_for};
use super::splice::{SpliceGuard, splice_copy, splice_copy_with};
use super::*;
use crate::allowlist::{DefaultAction, EgressPolicy, classify};
use crate::sandbox::deadline::READ_DEADLINE_PASSED;
use crate::sandbox::given::Held;
use crate::testutil::{TmpDir, beside, refusing_at};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::os::unix::net::{UnixListener, UnixStream};
use std::thread;

use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, ClientConnection, RootCertStore, ServerConnection, StreamOwned};

/// A head deadline far enough out that a test which is not about the deadline never meets it.
fn far_deadline() -> Instant {
    Instant::now() + Duration::from_secs(3600)
}

#[test]
fn counting_reader_and_writer_tally_bytes() {
    // The building block the relay uses to feed `sbx net live`'s byte counters: every byte read
    // or written is added to the shared atomic.
    let up = Arc::new(AtomicU64::new(0));
    let mut src = io::Cursor::new(vec![0u8; 5000]);
    let mut sink = Vec::new();
    io::copy(&mut CountingReader::new(&mut src, up.clone()), &mut sink).unwrap();
    assert_eq!(up.load(Ordering::Relaxed), 5000, "reader counts every byte");

    let down = Arc::new(AtomicU64::new(0));
    let mut out = Vec::new();
    {
        let mut cw = CountingWriter::new(&mut out, down.clone());
        cw.write_all(&[7u8; 300]).unwrap();
        cw.flush().unwrap();
    }
    assert_eq!(
        down.load(Ordering::Relaxed),
        300,
        "writer counts every byte"
    );
    assert_eq!(
        out.len(),
        300,
        "the wrapped writer still passes bytes through"
    );
}

#[test]
fn splice_copy_tallies_both_directions() {
    // Drive the real `splice_copy` (the L4 path) through an echo upstream and assert both byte
    // counters land — the wiring, not just the wrappers in isolation.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let echo = thread::spawn(move || {
        let mut sock = accept_one(&listener).expect("a connection");
        let mut buf = [0u8; 4096];
        while let Ok(n) = sock.read(&mut buf) {
            if n == 0 || sock.write_all(&buf[..n]).is_err() {
                break;
            }
        }
    });

    let (mut test_end, cage_end) = UnixStream::pair().unwrap();
    let upstream = TcpStream::connect(addr).unwrap();
    let up = Arc::new(AtomicU64::new(0));
    let down = Arc::new(AtomicU64::new(0));
    let (u, d) = (up.clone(), down.clone());
    let splicer = thread::spawn(move || {
        let _ = splice_copy(cage_end, upstream, u, d);
    });

    let payload = vec![42u8; 2000];
    test_end.write_all(&payload).unwrap();
    let mut got = vec![0u8; payload.len()];
    test_end.read_exact(&mut got).unwrap();
    assert_eq!(got, payload, "the echo round-trips the payload");
    // Close the cage side so the splice observes EOF and tears down (its internal join completes).
    test_end.shutdown(std::net::Shutdown::Both).unwrap();

    splicer.join().unwrap();
    echo.join().unwrap();
    assert_eq!(
        up.load(Ordering::Relaxed),
        2000,
        "client→upstream bytes counted (up)"
    );
    assert_eq!(
        down.load(Ordering::Relaxed),
        2000,
        "upstream→client bytes counted (down)"
    );
}

/// A policy allowing exactly the given entries (no deny), for the proxy tests.
fn policy(entries: &[&str]) -> EgressPolicy {
    EgressPolicy::new(
        entries.iter().map(|e| classify(e).unwrap()).collect(),
        vec![],
    )
}

/// Connect to the proxy listening on `path`, each read and write waiting at most [`UPSTREAM_WAIT`]:
/// a proxy that stopped answering fails the test that asked it instead of holding the run.
fn connect_to(path: &std::path::Path) -> UnixStream {
    let sock = UnixStream::connect(path).unwrap();
    sock.set_read_timeout(Some(UPSTREAM_WAIT)).unwrap();
    sock.set_write_timeout(Some(UPSTREAM_WAIT)).unwrap();
    sock
}

/// A proxy serving `ctx` on a socket of its own, in the directory that is removed with what this
/// returns.
fn serving(ctx: Arc<ProxyCtx>) -> (TmpDir, std::path::PathBuf) {
    let dir = TmpDir::new();
    let path = dir.join("proxy.sock");
    let listener = UnixListener::bind(&path).unwrap();
    thread::spawn(move || {
        let _ = serve(
            listener,
            ctx,
            std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
        );
    });
    (dir, path)
}

/// Opens a tunnel to `connect_host:connect_port` on the proxy listening on `path`, and the TLS
/// session a client runs inside it. The server name of the session is `sni_host`, which is sent
/// independently of the `CONNECT`, so a test can mismatch them.
fn open_tunnel(
    path: &std::path::Path,
    proxy_ca: CertificateDer<'static>,
    connect_host: &str,
    sni_host: &str,
    connect_port: u16,
) -> io::Result<StreamOwned<ClientConnection, UnixStream>> {
    let sock = open_raw_tunnel(path, connect_host, connect_port)?;
    let mut roots = RootCertStore::empty();
    roots.add(proxy_ca).unwrap();
    let client_config = client_tls(roots);
    let name = ServerName::try_from(sni_host.to_string()).unwrap();
    let conn = ClientConnection::new(Arc::new(client_config), name).map_err(io::Error::other)?;
    Ok(StreamOwned::new(conn, sock))
}

/// Opens a tunnel to `connect_host:connect_port` on the proxy listening on `path`, which accepts
/// it.
fn open_raw_tunnel(
    path: &std::path::Path,
    connect_host: &str,
    connect_port: u16,
) -> io::Result<UnixStream> {
    let mut sock = connect_to(path);
    write!(
        sock,
        "CONNECT {connect_host}:{connect_port} HTTP/1.1\r\n\r\n"
    )
    .unwrap();
    sock.flush().unwrap();
    // Nothing follows the blank line until the client speaks.
    let established = read_head_until_blank(&mut sock)?;
    assert!(
        established.contains("200 Connection established"),
        "CONNECT not accepted: {established:?}"
    );
    Ok(sock)
}

/// The first connection an upstream stand-in is given, its reads bounded by [`UPSTREAM_WAIT`], or
/// nothing once that long has passed without one.
///
/// Bounded because a test joins its stand-in before it reads what the client was answered. A proxy
/// that refuses a request the test means it to forward connects to no upstream, and an unbounded
/// wait would keep that refusal, and the reason in it, from ever being shown.
pub(super) fn accept_one(listener: &TcpListener) -> Option<TcpStream> {
    listener.set_nonblocking(true).ok()?;
    let deadline = Instant::now() + UPSTREAM_WAIT;
    loop {
        match listener.accept() {
            Ok((sock, _)) => {
                sock.set_nonblocking(false).ok()?;
                sock.set_read_timeout(Some(UPSTREAM_WAIT)).ok()?;
                return Some(sock);
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock && Instant::now() < deadline => {
                thread::sleep(Duration::from_millis(1));
            }
            Err(_) => return None,
        }
    }
}

/// How long an upstream stand-in waits for the body a request head declares.
const DECLARED_BODY_WAIT: Duration = Duration::from_secs(5);

/// The body a request `head` declares by `Content-Length`, read off `reader` — empty when the head
/// declares none or the body does not arrive whole.
///
/// An upstream stand-in reads it before replying even when the test has no use for it. A socket
/// closed while it still holds received bytes makes Linux send an RST rather than a FIN, and an
/// RST discards whatever this end had queued to send. When the response just written has not yet
/// left the socket, it goes with it: the proxy then answers its client that the upstream closed
/// without a response, and logs that as a second event. It takes a body that reaches the socket
/// after the read that took the head, and a response still queued at the close, so it depends on
/// timing. The caller bounds the socket's reads by [`DECLARED_BODY_WAIT`] first, so a body that
/// never comes delays the answer by that much instead of withholding it: what tells a body that
/// did not arrive is a test reading back what this returned.
fn read_declared_body(reader: &mut impl Read, head: &str) -> Vec<u8> {
    let declared = head.lines().find_map(|l| {
        let (name, value) = l.split_once(':')?;
        name.eq_ignore_ascii_case("content-length")
            .then(|| value.trim().parse::<usize>().ok())?
    });
    let mut body = vec![0; declared.unwrap_or(0)];
    if reader.read_exact(&mut body).is_err() {
        body.clear();
    }
    body
}

/// A one-shot loopback TLS "upstream" whose certificate, minted by an ephemeral CA of its own, is
/// for `host` alone; it accepts one connection, reads the request head and the body it declares,
/// and replies with `response`. Returns its address, the CA the proxy must trust to validate it,
/// and the join handle.
fn spawn_upstream(
    host: &str,
    response: &'static [u8],
) -> (SocketAddr, CertificateDer<'static>, thread::JoinHandle<()>) {
    let ca = Ca::ephemeral().unwrap();
    let ca_der = ca.ca_cert_der();
    let server_config = Arc::new(server_tls_for(&ca, host));
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = thread::spawn(move || {
        // tolerate errors: a forged-upstream test makes the proxy's validation fail, which
        // aborts this side's handshake — that must not panic a detached thread.
        let Some(sock) = accept_one(&listener) else {
            return;
        };
        let Ok(conn) = ServerConnection::new(server_config) else {
            return;
        };
        let mut tls = StreamOwned::new(conn, sock);
        let mut br = BufReader::new(&mut tls);
        let mut head = String::new();
        let mut line = String::new();
        loop {
            line.clear();
            match br.read_line(&mut line) {
                Ok(0) | Err(_) => return,
                Ok(_) if line == "\r\n" || line == "\n" => break,
                Ok(_) => head.push_str(&line),
            }
        }
        let _ = br.get_ref().sock.set_read_timeout(Some(DECLARED_BODY_WAIT));
        let _ = read_declared_body(&mut br, &head);
        let _ = tls.write_all(response);
        let _ = tls.flush();
    });
    (addr, ca_der, handle)
}

/// Like [`spawn_upstream`] but streams its reply in two parts with an idle gap between them — a
/// stand-in for a streaming completion / server-sent-events response that pauses between bursts.
/// It sends `head_and_first`, sleeps `idle`, sends `rest`, then closes (EOF ends the relay).
fn spawn_upstream_idle(
    head_and_first: &'static [u8],
    idle: Duration,
    rest: &'static [u8],
) -> (SocketAddr, CertificateDer<'static>, thread::JoinHandle<()>) {
    let ca = Arc::new(Ca::ephemeral().unwrap());
    let ca_der = ca.ca_cert_der();
    let server_config = Arc::new(server_tls(ca));
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = thread::spawn(move || {
        let Some(sock) = accept_one(&listener) else {
            return;
        };
        let Ok(conn) = ServerConnection::new(server_config) else {
            return;
        };
        let mut tls = StreamOwned::new(conn, sock);
        // drain the request head so the reply is not pipelined ahead of it
        {
            let mut br = BufReader::new(&mut tls);
            let mut line = String::new();
            loop {
                line.clear();
                match br.read_line(&mut line) {
                    Ok(0) | Err(_) => return,
                    Ok(_) if line == "\r\n" || line == "\n" => break,
                    Ok(_) => {}
                }
            }
        }
        let _ = tls.write_all(head_and_first);
        let _ = tls.flush();
        thread::sleep(idle);
        let _ = tls.write_all(rest);
        let _ = tls.flush();
    });
    (addr, ca_der, handle)
}

/// Like [`spawn_upstream`] but reports the request head it received over a channel, so a test
/// can assert what the proxy actually forwarded (e.g. a forced `Connection: close`).
fn spawn_upstream_capturing(
    response: &'static [u8],
) -> (
    SocketAddr,
    CertificateDer<'static>,
    std::sync::mpsc::Receiver<String>,
) {
    let (addr, ca_der, head, _body) = spawn_upstream_capturing_request(response);
    (addr, ca_der, head)
}

/// [`spawn_upstream_capturing`] whose certificate is for `host` alone. A handshake the proxy gives
/// up reports an empty head.
fn spawn_upstream_certified_for(
    host: &str,
    response: &'static [u8],
) -> (
    SocketAddr,
    CertificateDer<'static>,
    std::sync::mpsc::Receiver<String>,
) {
    let ca = Ca::ephemeral().unwrap();
    let (addr, head, _body) = capture_one_request(server_tls_for(&ca, host), response);
    (addr, ca.ca_cert_der(), head)
}

/// [`spawn_upstream_capturing`], handing back the request body too: the `Content-Length` bytes that
/// followed the head, on the second channel.
fn spawn_upstream_capturing_request(
    response: &'static [u8],
) -> (
    SocketAddr,
    CertificateDer<'static>,
    std::sync::mpsc::Receiver<String>,
    std::sync::mpsc::Receiver<Vec<u8>>,
) {
    let ca = Arc::new(Ca::ephemeral().unwrap());
    let ca_der = ca.ca_cert_der();
    let (addr, head, body) = capture_one_request(server_tls(ca), response);
    (addr, ca_der, head, body)
}

/// Accept one connection on loopback under `server_config`, report the head and the body of the
/// request it carries on the two channels, and answer `response`.
fn capture_one_request(
    server_config: rustls::ServerConfig,
    response: &'static [u8],
) -> (
    SocketAddr,
    std::sync::mpsc::Receiver<String>,
    std::sync::mpsc::Receiver<Vec<u8>>,
) {
    let server_config = Arc::new(server_config);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = std::sync::mpsc::channel();
    let (body_tx, body_rx) = std::sync::mpsc::channel();
    thread::spawn(move || {
        let Some(sock) = accept_one(&listener) else {
            return;
        };
        let Ok(conn) = ServerConnection::new(server_config) else {
            return;
        };
        let mut tls = StreamOwned::new(conn, sock);
        let (head, body) = {
            let mut br = BufReader::new(&mut tls);
            let mut head = String::new();
            let mut line = String::new();
            loop {
                line.clear();
                match br.read_line(&mut line) {
                    Ok(0) | Err(_) => break,
                    Ok(_) if line == "\r\n" || line == "\n" => break,
                    Ok(_) => head.push_str(&line),
                }
            }
            let _ = br.get_ref().sock.set_read_timeout(Some(DECLARED_BODY_WAIT));
            let body = read_declared_body(&mut br, &head);
            (head, body)
        };
        let _ = tx.send(head);
        let _ = body_tx.send(body);
        let _ = tls.write_all(response);
        let _ = tls.flush();
        // Read to the client's close before letting the socket go.
        //
        // Not politeness: a body not read above — a `chunked` one, or bytes past the
        // `Content-Length` — is still sitting unread, and the head loop's `BufReader` is dropped
        // with whatever it had read ahead. Closing a socket that holds unread received data makes
        // Linux send an RST rather than a FIN, and an RST discards whatever this end had queued to
        // send — including the response just written. It fires only when the response has not yet
        // been delivered: a test would fail now and then, with the proxy reporting an upstream that
        // closed without answering.
        let _ = tls.sock.set_read_timeout(Some(Duration::from_secs(30)));
        let mut rest = Vec::new();
        let _ = tls.read_to_end(&mut rest);
    });
    (addr, rx, body_rx)
}

/// A one-shot loopback upstream that answers `response` once it has read a request and the body it
/// declares, then reads on until the proxy closes, and reports every byte it was sent. Over TLS,
/// with the CA to trust, or in the clear.
fn spawn_recording_upstream(
    tls: bool,
    response: &'static [u8],
) -> (
    SocketAddr,
    CertificateDer<'static>,
    std::sync::mpsc::Receiver<Vec<u8>>,
) {
    fn record(stream: impl Read + Write, response: &[u8]) -> Vec<u8> {
        let mut br = BufReader::new(stream);
        let mut sent = Vec::new();
        while !sent.ends_with(b"\r\n\r\n") {
            match br.read_until(b'\n', &mut sent) {
                Ok(0) | Err(_) => return sent,
                Ok(_) => {}
            }
        }
        let body = read_declared_body(&mut br, &String::from_utf8_lossy(&sent));
        sent.extend(body);
        let _ = br.get_mut().write_all(response);
        let _ = br.get_mut().flush();
        let _ = br.read_to_end(&mut sent);
        sent
    }
    let ca = Arc::new(Ca::ephemeral().unwrap());
    let ca_der = ca.ca_cert_der();
    let server_config = Arc::new(server_tls(ca));
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = std::sync::mpsc::channel();
    thread::spawn(move || {
        let Some(sock) = accept_one(&listener) else {
            return;
        };
        let _ = tx.send(if tls {
            let conn = ServerConnection::new(server_config).unwrap();
            record(StreamOwned::new(conn, sock), response)
        } else {
            record(sock, response)
        });
    });
    (addr, ca_der, rx)
}

/// How a request reaches the proxy from the cage, for what has to hold whichever the cage picks.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Way {
    /// Inside TLS, through a `CONNECT` tunnel.
    Tunnel,
    /// As an absolute `https://` URL, on the proxy's own socket.
    Absolute,
    /// As an absolute `http://` URL, on the proxy's own socket.
    Clear,
}

impl Way {
    /// Send `request`, written in origin form, to `host:port` this way, and hand back the answer.
    fn asks(
        self,
        ctx: Arc<ProxyCtx>,
        proxy_ca: CertificateDer<'static>,
        host: &str,
        port: u16,
        request: &[u8],
    ) -> String {
        let request = self.form(host, port, request);
        match self {
            Way::Tunnel => through_proxy(ctx, proxy_ca, host, host, port, &request).unwrap(),
            Way::Absolute | Way::Clear => through_cleartext(ctx, &request).unwrap(),
        }
    }

    /// `request`, written in origin form, as this way writes it to `host:port`.
    fn form(self, host: &str, port: u16, request: &[u8]) -> Vec<u8> {
        let scheme = match self {
            Way::Tunnel => return request.to_vec(),
            Way::Absolute => "https",
            Way::Clear => "http",
        };
        let target = 1 + request.iter().position(|b| *b == b' ').expect("a target");
        let mut absolute = request[..target].to_vec();
        absolute.extend(format!("{scheme}://{host}:{port}").bytes());
        absolute.extend(&request[target..]);
        absolute
    }
}

/// Drive one HTTPS request through the proxy over a freshly bound UDS, returning the decrypted
/// response. The client trusts only `proxy_ca` (the proxy's interception CA).
fn through_proxy(
    ctx: Arc<ProxyCtx>,
    proxy_ca: CertificateDer<'static>,
    connect_host: &str,
    sni_host: &str,
    connect_port: u16,
    request: &[u8],
) -> io::Result<String> {
    let _settle = super::events::Settle(ctx.events.clone());
    let (_dir, path) = serving(ctx);
    through_listening_proxy(
        &path,
        proxy_ca,
        connect_host,
        sni_host,
        connect_port,
        request,
    )
}

/// [`through_proxy`] to a proxy already serving on `path`, for a test that sends it many tunnels, or
/// one of a proxy a launch started.
pub(in crate::sandbox) fn through_listening_proxy(
    path: &std::path::Path,
    proxy_ca: CertificateDer<'static>,
    connect_host: &str,
    sni_host: &str,
    connect_port: u16,
    request: &[u8],
) -> io::Result<String> {
    let mut tls = open_tunnel(path, proxy_ca, connect_host, sni_host, connect_port)?;
    tls.write_all(request)?;
    tls.flush().ok();
    let mut br = BufReader::new(&mut tls);
    let OneResponse {
        mut text,
        persistent,
    } = read_one_response(&mut br, request)?;
    // Whatever the proxy put on the wire past the message it framed belongs in what this returns.
    // On a path that sends one request there is nothing legitimate that could be, and appending it
    // is what keeps a test asserting "nothing follows the head" from asserting the reader's own
    // framing back at itself: a body wrongly relayed after a `304` arrives in the same read as the
    // head and would otherwise be silently skipped.
    //
    // A tunnel the proxy is closing is read to its end rather than to its buffer, which collects the
    // same thing and does one more job: it orders this helper against the work the proxy does after
    // the last relayed byte — recording the status, re-resolving a refused credential, parking the
    // upstream connection — so a test may assert on that state the moment this returns.
    if persistent {
        text.push_str(&String::from_utf8_lossy(br.buffer()));
    } else {
        let mut rest = Vec::new();
        let _ = br.read_to_end(&mut rest);
        text.push_str(&String::from_utf8_lossy(&rest));
    }
    Ok(text)
}

/// Close an intercepted tunnel from the client's side and read until the proxy closes it back, the
/// way a client that is done with a persistent connection ends one. Returns what was still to read.
fn close_and_drain(tls: &mut StreamOwned<ClientConnection, UnixStream>) -> Vec<u8> {
    tls.conn.send_close_notify();
    while tls.conn.wants_write() {
        if tls.conn.write_tls(&mut tls.sock).is_err() {
            break;
        }
    }
    let _ = tls.sock.flush();
    let mut rest = Vec::new();
    let _ = tls.read_to_end(&mut rest);
    rest
}

/// Read exactly one HTTP response off a stream, the way a real client does: the head, then as much
/// body as that head's framing delimits, with any interim `1xx` collected on the way.
///
/// Reading to end of stream instead would work only against a server that closes after answering,
/// and an intercepted tunnel that may carry a further request does not. What comes back is the
/// bytes a read to the end would give: head, then body.
///
/// The reader belongs to the caller because bytes it pulled past one response are the next one: a
/// fresh reader per response would drop a pipelined response on the floor, and what it left behind
/// is also how a caller tells whether the proxy sent more than it framed.
fn read_one_response<R: BufRead>(br: &mut R, request: &[u8]) -> io::Result<OneResponse> {
    let method = String::from_utf8_lossy(request.split(|&b| b == b' ').next().unwrap_or(b"GET"))
        .into_owned();
    let mut out = Vec::new();
    let (head, complete) = loop {
        let (head, complete) = read_response_head(br, HEAD_MAX);
        out.extend_from_slice(&head);
        let interim =
            complete && matches!(parse_status_code(&head), Some(c) if (100..200).contains(&c));
        if !interim {
            break (head, complete);
        }
    };
    if !head.is_empty() {
        let framing = if complete {
            response_framing(&head, &method)
        } else {
            BodyFraming::ToEof
        };
        match FramedBody::new(&mut *br, &framing).read_to_end(&mut out) {
            Ok(_) => {}
            Err(ref e) if e.kind() == io::ErrorKind::UnexpectedEof => {}
            Err(e) => return Err(e),
        }
    }
    Ok(OneResponse {
        text: String::from_utf8_lossy(&out).into_owned(),
        persistent: response_keeps_alive(&head),
    })
}

/// One response read off a stream, and whether the head said the connection carries another.
struct OneResponse {
    text: String,
    persistent: bool,
}

/// Like [`through_proxy`] but does NOT tolerate a missing TLS `close_notify`: the final read must
/// terminate cleanly (`Ok`), so a test can assert the proxy shuts the intercepted TLS down
/// properly instead of dropping the socket — the exact defect a streaming client reports as
/// `peer closed connection without sending TLS close_notify`.
fn through_proxy_clean_close(
    ctx: Arc<ProxyCtx>,
    proxy_ca: CertificateDer<'static>,
    connect_host: &str,
    connect_port: u16,
    request: &[u8],
) -> io::Result<String> {
    let _settle = super::events::Settle(ctx.events.clone());
    let (_dir, path) = serving(ctx);
    let mut sock = connect_to(&path);
    write!(
        sock,
        "CONNECT {connect_host}:{connect_port} HTTP/1.1\r\n\r\n"
    )
    .unwrap();
    sock.flush().unwrap();
    let established = read_head_until_blank(&mut sock)?;
    assert!(
        established.contains("200 Connection established"),
        "CONNECT not accepted: {established:?}"
    );
    let mut roots = RootCertStore::empty();
    roots.add(proxy_ca).unwrap();
    let client_config = client_tls(roots);
    let name = ServerName::try_from(connect_host.to_string()).unwrap();
    let conn = ClientConnection::new(Arc::new(client_config), name).map_err(io::Error::other)?;
    let mut tls = StreamOwned::new(conn, sock);
    tls.write_all(request)?;
    tls.flush().ok();
    let mut resp = String::new();
    // Propagate a missing close_notify (UnexpectedEof) instead of swallowing it — the whole point.
    tls.read_to_string(&mut resp)?;
    Ok(resp)
}

/// A one-shot loopback TLS "upstream" that speaks a WebSocket: it reads the upgrade head, replies
/// `101 Switching Protocols`, immediately pushes an unsolicited `S-FIRST;` (server→client, so a
/// test proves that direction and that the bytes buffered past the `101` are not lost), then reads
/// the client's frame and echoes it back as `ECHO:<frame>` (client→upstream→client), then closes.
fn spawn_ws_upstream() -> (SocketAddr, CertificateDer<'static>, thread::JoinHandle<()>) {
    spawn_ws_upstream_prefixed(b"")
}

/// An upstream that takes the handshake and closes without answering it. The shape of a server
/// that was reached and then went away, which on the request planes is `502 upstream-closed`.
fn spawn_ws_upstream_closing() -> (SocketAddr, CertificateDer<'static>, thread::JoinHandle<()>) {
    let ca = Arc::new(Ca::ephemeral().unwrap());
    let ca_der = ca.ca_cert_der();
    let server_config = Arc::new(server_tls(ca));
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = thread::spawn(move || {
        let Some(sock) = accept_one(&listener) else {
            return;
        };
        let Ok(conn) = ServerConnection::new(server_config) else {
            return;
        };
        let mut tls = StreamOwned::new(conn, sock);
        let mut br = BufReader::new(&mut tls);
        let mut line = String::new();
        loop {
            line.clear();
            match br.read_line(&mut line) {
                Ok(0) | Err(_) => return,
                Ok(_) if line == "\r\n" || line == "\n" => break,
                Ok(_) => {}
            }
        }
        // Read the handshake, answer nothing.
    });
    (addr, ca_der, handle)
}

/// The same upstream, writing `interim` before its `101`. A server may send interim `1xx` heads
/// ahead of its final one, and the relay has to read past them: taking the first head as the answer
/// reads a `103 Early Hints` as a declined upgrade.
fn spawn_ws_upstream_prefixed(
    interim: &'static [u8],
) -> (SocketAddr, CertificateDer<'static>, thread::JoinHandle<()>) {
    spawn_ws_upstream_answering(interim, WS_OPENING)
}

/// What [`spawn_ws_upstream`] answers a handshake with: the `101` owed to the key every test
/// handshake carries (RFC 6455 §1.3's example), then its unsolicited push.
const WS_OPENING: &[u8] = b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\
    Connection: Upgrade\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\nS-FIRST;";

/// The same upstream, answering the handshake with `opening` in place of [`WS_OPENING`].
fn spawn_ws_upstream_answering(
    interim: &'static [u8],
    opening: &'static [u8],
) -> (SocketAddr, CertificateDer<'static>, thread::JoinHandle<()>) {
    let ca = Arc::new(Ca::ephemeral().unwrap());
    let ca_der = ca.ca_cert_der();
    let server_config = Arc::new(server_tls(ca));
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = thread::spawn(move || {
        let Some(sock) = accept_one(&listener) else {
            return;
        };
        let Ok(conn) = ServerConnection::new(server_config) else {
            return;
        };
        let mut tls = StreamOwned::new(conn, sock);
        {
            let mut br = BufReader::new(&mut tls);
            let mut line = String::new();
            loop {
                line.clear();
                match br.read_line(&mut line) {
                    Ok(0) | Err(_) => return,
                    Ok(_) if line == "\r\n" || line == "\n" => break,
                    Ok(_) => {}
                }
            }
        }
        let _ = tls.write_all(interim);
        let _ = tls.write_all(opening);
        let _ = tls.flush();
        let mut buf = [0u8; 64];
        if let Ok(n) = tls.read(&mut buf) {
            let mut echo = b"ECHO:".to_vec();
            echo.extend_from_slice(&buf[..n]);
            let _ = tls.write_all(&echo);
            let _ = tls.flush();
        }
    });
    (addr, ca_der, handle)
}

/// Read a stream up to the `\r\n\r\n` blank-line terminator, leaving anything after it unread: the
/// client's own TLS after the cleartext answer to a `CONNECT`, the frames after a `101`.
fn read_head_until_blank<R: Read>(r: &mut R) -> io::Result<String> {
    let mut buf = Vec::new();
    let mut one = [0u8; 1];
    loop {
        if r.read(&mut one)? == 0 {
            break;
        }
        buf.push(one[0]);
        if buf.ends_with(b"\r\n\r\n") {
            break;
        }
    }
    Ok(String::from_utf8_lossy(&buf).into_owned())
}

/// Drive one WebSocket upgrade through the proxy: CONNECT + TLS, send the upgrade, read the `101`,
/// send a client frame, then read everything the server sent until close. Returns the whole
/// decrypted transcript (the `101` head + every relayed byte both the server pushed and echoed).
fn through_proxy_websocket(
    ctx: Arc<ProxyCtx>,
    proxy_ca: CertificateDer<'static>,
    connect_host: &str,
    connect_port: u16,
) -> io::Result<String> {
    let _settle = super::events::Settle(ctx.events.clone());
    let (_dir, path) = serving(ctx);
    let mut sock = connect_to(&path);
    write!(
        sock,
        "CONNECT {connect_host}:{connect_port} HTTP/1.1\r\n\r\n"
    )
    .unwrap();
    sock.flush().unwrap();
    let established = read_head_until_blank(&mut sock)?;
    assert!(
        established.contains("200 Connection established"),
        "CONNECT not accepted: {established:?}"
    );
    let mut roots = RootCertStore::empty();
    roots.add(proxy_ca).unwrap();
    let client_config = client_tls(roots);
    let name = ServerName::try_from(connect_host.to_string()).unwrap();
    let conn = ClientConnection::new(Arc::new(client_config), name).map_err(io::Error::other)?;
    let mut tls = StreamOwned::new(conn, sock);
    let upgrade = format!(
        "GET /chat HTTP/1.1\r\nHost: {connect_host}\r\nUpgrade: websocket\r\n\
             Connection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
             Sec-WebSocket-Version: 13\r\n\r\n"
    );
    // Everything after the CONNECT is best-effort: on a refusal the proxy writes its status over
    // the tunnel and closes, so any of these can hit a closed connection — that is the denied
    // case, where the transcript is simply the refusal the proxy sent.
    let _ = tls.write_all(upgrade.as_bytes());
    let _ = tls.flush();
    // A server may send interim `1xx` heads before its final one and the proxy relays them, so the
    // client reads past them as a real one would. They stay in the transcript; the decision below is
    // made on the head that answers. Without this the harness took a `103 Early Hints` for the
    // answer, never sent its frame, and deadlocked against an upstream waiting for one.
    let mut head = read_head_until_blank(&mut tls).unwrap_or_default();
    let mut heads = head.clone();
    while head.starts_with("HTTP/1.1 1") && !head.contains("101 Switching Protocols") {
        head = read_head_until_blank(&mut tls).unwrap_or_default();
        if head.is_empty() {
            break;
        }
        heads.push_str(&head);
    }
    // Only send a client frame on an established WebSocket. On a non-`101` (a refusal, or an
    // upstream that declined the upgrade) the tunnel is closing, so writing would RST the socket
    // and discard the buffered response body before `read_to_string` can relay it.
    if head.contains("101 Switching Protocols") {
        let _ = tls.write_all(b"client-frame");
        let _ = tls.flush();
    }
    // Read as bytes and rendered lossily: `read_to_string` keeps nothing of a read that is not
    // UTF-8, and what follows a `101` is frames, so a transcript would lose exactly the bytes an
    // assertion of absence is about. The bytes read before an error are kept either way.
    let mut rest = Vec::new();
    let _ = tls.read_to_end(&mut rest);
    Ok(format!("{heads}{}", String::from_utf8_lossy(&rest)))
}

/// A one-shot **plaintext** (no TLS) loopback upstream for the `http://` cleartext path: it
/// accepts one connection, reports the request head it received over a channel (so a test can
/// assert the proxy forwarded origin-form with `Connection: close`), reads the body that head
/// declares, and replies with `response`.
fn spawn_plain_upstream(
    response: &'static [u8],
) -> (SocketAddr, std::sync::mpsc::Receiver<String>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = std::sync::mpsc::channel();
    thread::spawn(move || {
        let Some(mut sock) = accept_one(&listener) else {
            return;
        };
        let mut head = String::new();
        {
            let mut br = BufReader::new(&mut sock);
            let mut line = String::new();
            loop {
                line.clear();
                match br.read_line(&mut line) {
                    Ok(0) | Err(_) => break,
                    Ok(_) if line == "\r\n" || line == "\n" => break,
                    Ok(_) => head.push_str(&line),
                }
            }
            let _ = br.get_ref().set_read_timeout(Some(DECLARED_BODY_WAIT));
            let _ = read_declared_body(&mut br, &head);
        }
        let _ = tx.send(head);
        let _ = sock.write_all(response);
        let _ = sock.flush();
    });
    (addr, rx)
}

/// A credential the cage sends over `http://` is told on every request that carries it, by the
/// reason of its event, and a request with none keeps the plain one. The second request matters: its
/// value is one the proxy holds already, which a count of what it newly learned would pass over.
#[test]
fn a_credential_sent_in_the_clear_is_told_each_time() {
    let log = Arc::new(crate::sandbox::control::LogRing::new(
        crate::sandbox::control::LOG_RING_CAP,
    ));
    let ca = Arc::new(Ca::ephemeral().unwrap());
    let mut ports = Vec::new();
    let sent = [
        "",
        "Authorization: Bearer tok-0123456789abcdef\r\n",
        "Authorization: Bearer tok-0123456789abcdef\r\n",
        "PRIVATE-TOKEN: short\r\n",
    ];
    for _ in &sent {
        ports.push(spawn_plain_upstream(
            b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        ));
    }
    let rules: Vec<String> = ports
        .iter()
        .map(|(addr, _)| format!("http://upstream.test:{}", addr.port()))
        .collect();
    let rules: Vec<&str> = rules.iter().map(String::as_str).collect();
    let ctx = Arc::new(
        ProxyCtx::new(ca, policy(&rules))
            .unwrap()
            .with_events(crate::sandbox::proxy::events::for_log(log.clone(), None))
            .unwrap()
            .with_resolver(Box::new(|_| Ok(vec![IpAddr::from([127, 0, 0, 1])]))),
    );
    for (header, (addr, _)) in sent.iter().zip(&ports) {
        let port = addr.port();
        let request = format!(
            "GET http://upstream.test:{port}/ HTTP/1.1\r\nHost: upstream.test:{port}\r\n{header}\
             Connection: close\r\n\r\n"
        );
        let resp = through_cleartext(ctx.clone(), request.as_bytes()).unwrap();
        assert!(
            resp.contains("200 OK"),
            "the request is let through: {resp:?}"
        );
    }
    let events = log.snapshot(None, None, false).events;
    let told: Vec<(&str, bool)> = events
        .iter()
        .map(|e| {
            let said = crate::cli::logs::credential_in_clear(e).is_some();
            (e.reason.as_str(), said)
        })
        .collect();
    let clear = (crate::sandbox::control::CREDENTIAL_IN_CLEAR, true);
    assert_eq!(told, [("allowed", false), clear, clear, clear]);
}

/// Drive one **cleartext** (`http://`) absolute-form request through the proxy over a freshly
/// bound UDS — no CONNECT, no TLS, exactly what a tool with `http_proxy` set sends. Returns the
/// plaintext response the proxy relayed (or its refusal).
fn through_cleartext(ctx: Arc<ProxyCtx>, request: &[u8]) -> io::Result<String> {
    let _settle = super::events::Settle(ctx.events.clone());
    let (_dir, path) = serving(ctx);
    let mut sock = connect_to(&path);
    sock.write_all(request)?;
    sock.flush().ok();
    let mut resp = String::new();
    match sock.read_to_string(&mut resp) {
        Ok(_) => {}
        // The proxy closed with bytes of the request unread, which Linux tells the peer as a reset
        // once it has read everything sent before.
        Err(ref e) if e.kind() == io::ErrorKind::ConnectionReset => {}
        Err(ref e) if e.kind() == io::ErrorKind::UnexpectedEof => {}
        Err(e) => return Err(e),
    }
    Ok(resp)
}

/// A client that trusts only the ephemeral CA completes a TLS handshake to a server whose
/// certificate is minted on the fly by the [`super::ca::CertResolver`] for the SNI host. This is
/// the interception seam — if the resolver or the CA signing were wrong, the handshake would fail.
#[test]
fn a_client_trusting_the_ca_handshakes_through_the_resolver() {
    let ca = Arc::new(Ca::ephemeral().unwrap());
    let ca_der = ca.ca_cert_der();

    let server_config = server_tls(ca.clone());
    let server_config = Arc::new(server_config);

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = thread::spawn(move || {
        let sock = accept_one(&listener).expect("a connection");
        let conn = ServerConnection::new(server_config).unwrap();
        let mut tls = StreamOwned::new(conn, sock);
        let mut buf = [0u8; 64];
        let n = tls.read(&mut buf).unwrap();
        assert_eq!(&buf[..n], b"PING");
        tls.write_all(b"PONG").unwrap();
        tls.flush().ok();
    });

    let mut roots = RootCertStore::empty();
    roots.add(ca_der).unwrap();
    let client_config = client_tls(roots);
    let name = ServerName::try_from("example.com").unwrap().to_owned();
    let sock = TcpStream::connect(addr).unwrap();
    let conn = ClientConnection::new(Arc::new(client_config), name).unwrap();
    let mut tls = StreamOwned::new(conn, sock);
    tls.write_all(b"PING").unwrap();
    tls.flush().ok();
    let mut resp = [0u8; 64];
    let n = tls.read(&mut resp).unwrap();
    assert_eq!(&resp[..n], b"PONG");
    srv.join().unwrap();
}

/// The happy path end to end: an allowed request is MITM'd, forwarded to a loopback upstream
/// validated against its own CA, and the response is streamed back. Proves the byte plumbing
/// across both read boundaries (CONNECT head → ClientHello, inner head → response body).
#[test]
fn an_allowed_request_is_proxied_to_a_validated_upstream() {
    let (addr, upstream_ca, up) = spawn_upstream(
        "upstream.test",
        b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello",
    );

    let proxy_ca = Arc::new(Ca::ephemeral().unwrap());
    let proxy_ca_der = proxy_ca.ca_cert_der();
    let mut roots = RootCertStore::empty();
    roots.add(upstream_ca).unwrap();
    let upstream_cfg = Arc::new(client_tls(roots));
    // allow the host on any port (the upstream's ephemeral port); resolve it to loopback —
    // permitted only because the deciding rule names this exact host (the explicit-internal case)
    let sdir = TmpDir::new();
    let stats = Arc::new(crate::sandbox::egress_stats::EgressStats::new(
        sdir.join("stats"),
        std::path::Path::new("/t"),
        None,
    ));
    let log = Arc::new(crate::sandbox::control::LogRing::new(
        crate::sandbox::control::LOG_RING_CAP,
    ));
    let ctx = Arc::new(
        ProxyCtx::new(proxy_ca, policy(&["upstream.test:*"]))
            .unwrap()
            .with_upstream(upstream_cfg)
            .with_events(crate::sandbox::proxy::events::for_log(
                log.clone(),
                Some(stats.clone()),
            ))
            .unwrap()
            .with_resolver(Box::new(|_| Ok(vec![IpAddr::from([127, 0, 0, 1])]))),
    );

    let resp = through_proxy(
            ctx,
            proxy_ca_der,
            "upstream.test",
            "upstream.test",
            addr.port(),
            b"GET /path HTTP/1.1\r\nHost: upstream.test\r\nContent-Type: application/connect+proto\r\nConnection: close\r\n\r\n",
        )
        .unwrap();
    up.join().unwrap();
    assert!(
        resp.contains("200 OK"),
        "no 200 from the upstream: {resp:?}"
    );
    assert!(
        resp.contains("hello"),
        "the body was not streamed back: {resp:?}"
    );
    // A forwarded request lands in the `allow` bucket (the one bucket counted only after the
    // upstream connects — the refusal buckets are pinned in `each_refusal_site_records_…`).
    assert_eq!(
        stats.snapshot()["upstream.test"].allow,
        1,
        "an egressed request must record one allow"
    );
    // …and the same forwarded request emits exactly one `allow` log event carrying its method
    // and path (the `allow` site the refusal-transcript test cannot reach).
    let events = log.snapshot(None, None, false).events;
    assert_eq!(events.len(), 1, "one allow event: {events:?}");
    assert_eq!(
        events[0].verdict,
        crate::sandbox::control::LogVerdict::Allow
    );
    assert_eq!(events[0].reason, "allowed");
    assert_eq!(events[0].host, "upstream.test");
    assert_eq!(events[0].method.as_deref(), Some("GET"));
    assert_eq!(events[0].path.as_deref(), Some("/path"));
    // The inspected HTTP/1.1 MITM forward is stamped `h1`, and its `Content-Type` is classified —
    // the motivating case (the agent hosts ride HTTP/1.1, so their RPC framing must surface here,
    // not only on the h2 path). A Connect-streaming content-type tags `connect`.
    assert_eq!(
        events[0].http_ver,
        crate::sandbox::control::HttpVer::H1,
        "an inspected h1 MITM forward is stamped h1"
    );
    assert_eq!(
        events[0].rpc,
        crate::sandbox::control::RpcKind::Connect,
        "the request's connect content-type is recognized and tagged"
    );
}

/// A muted refusal (`dontaudit`) is routed away from the default log view yet still counted — the
/// load-bearing routing: `outcome` sends a mute-matched deny to the log's separate ring, so the
/// default snapshot omits it, `--all` recovers it (tagged `muted`), and the stat counter records
/// it regardless (collapse, never destroy). Needs no TLS round-trip — `outcome` is the one
/// decision chokepoint, driven directly.
#[test]
fn a_muted_deny_is_kept_out_of_the_default_log_yet_still_counted() {
    let sdir = TmpDir::new();
    let stats = Arc::new(crate::sandbox::egress_stats::EgressStats::new(
        sdir.join("stats"),
        std::path::Path::new("/t"),
        None,
    ));
    let log = Arc::new(crate::sandbox::control::LogRing::new(
        crate::sandbox::control::LOG_RING_CAP,
    ));
    // Deny-by-default, muting exactly one host.
    let policy = crate::allowlist::EgressPolicy::new(vec![], vec![]).with_mute(vec![
        crate::allowlist::classify("play.googleapis.com").unwrap(),
    ]);
    let ctx = ProxyCtx::new(Arc::new(Ca::ephemeral().unwrap()), policy)
        .unwrap()
        .with_events(crate::sandbox::proxy::events::for_log(
            log.clone(),
            Some(stats.clone()),
        ))
        .unwrap();

    // One refusal to the muted host, one to an unmuted host.
    ctx.outcome(
        crate::sandbox::control::Proto::Https,
        "play.googleapis.com",
        443,
        Some("POST"),
        Some("/log"),
        StatKind::Deny,
        "denied-default",
    );
    ctx.outcome(
        crate::sandbox::control::Proto::Https,
        "api.example.com",
        443,
        Some("GET"),
        Some("/x"),
        StatKind::Deny,
        "denied-default",
    );
    ctx.events.as_ref().unwrap().flush();

    // The default view shows ONLY the unmuted refusal.
    let default_view = log.snapshot(None, None, false).events;
    assert_eq!(
        default_view.len(),
        1,
        "the default view hides the muted refusal: {default_view:?}"
    );
    assert_eq!(default_view[0].host, "api.example.com");
    assert!(!default_view[0].muted);

    // `--all` folds the muted ring back in, and the suppressed refusal is tagged.
    let all = log.snapshot(None, None, true).events;
    assert_eq!(all.len(), 2, "--all recovers the muted refusal: {all:?}");
    let muted_ev = all
        .iter()
        .find(|e| e.host == "play.googleapis.com")
        .expect("the muted refusal is recoverable under --all");
    assert!(muted_ev.muted, "the recovered refusal is tagged muted");
    assert_eq!(muted_ev.verdict, crate::sandbox::control::LogVerdict::Deny);

    // Both refusals are counted regardless of muting — the audit collapses, it is not destroyed.
    let snap = stats.snapshot();
    assert_eq!(
        snap["play.googleapis.com"].deny, 1,
        "a muted refusal is still counted in stats"
    );
    assert_eq!(snap["api.example.com"].deny, 1);
}

/// A live `--session` mute (loaded into the manual overlay, no config mute at all) suppresses a
/// deny exactly like a config mute — proving `outcome` consults the *effective* policy (config ∪
/// overlay), which is the whole point of the session path.
#[test]
fn a_session_mute_overlay_suppresses_a_deny_like_a_config_mute() {
    let sdir = TmpDir::new();
    let stats = Arc::new(crate::sandbox::egress_stats::EgressStats::new(
        sdir.join("stats"),
        std::path::Path::new("/t"),
        None,
    ));
    let log = Arc::new(crate::sandbox::control::LogRing::new(
        crate::sandbox::control::LOG_RING_CAP,
    ));
    // The policy carries NO config mute — the suppression can only come from the overlay.
    let manual = Arc::new(crate::sandbox::control::ManualRules::new());
    let ctx = ProxyCtx::new(
        Arc::new(Ca::ephemeral().unwrap()),
        crate::allowlist::EgressPolicy::new(vec![], vec![]),
    )
    .unwrap()
    .with_events(crate::sandbox::proxy::events::for_log(
        log.clone(),
        Some(stats.clone()),
    ))
    .unwrap()
    .with_manual(manual.clone());
    // Load a live session mute — exactly what `REMEMBER MUTE` does on the control socket.
    manual
        .remember_mute(crate::allowlist::classify("play.googleapis.com").unwrap())
        .expect("the proxy confirms the mute");

    ctx.outcome(
        crate::sandbox::control::Proto::Https,
        "play.googleapis.com",
        443,
        Some("POST"),
        Some("/log"),
        StatKind::Deny,
        "denied-default",
    );
    ctx.events.as_ref().unwrap().flush();

    assert!(
        log.snapshot(None, None, false).events.is_empty(),
        "a session mute keeps the refusal out of the default view"
    );
    let all = log.snapshot(None, None, true).events;
    assert_eq!(all.len(), 1, "--all recovers the session-muted refusal");
    assert!(all[0].muted, "the recovered refusal is tagged muted");
    assert_eq!(
        stats.snapshot()["play.googleapis.com"].deny,
        1,
        "a session-muted refusal is still counted"
    );
}

/// A streamed response that idles longer than the per-read timeout must not be cut: a cut truncates
/// a streaming agent mid-completion with a rustls "peer closed connection without sending TLS
/// close_notify". The per-read timeout is 1 s here and the upstream pauses 3 s mid-response; the
/// whole body must still arrive. Teeth: without `begin_response_stream` lifting the upstream read
/// timeout, the pause aborts the relay and the second half is lost — the assertion on `second`
/// fails.
#[test]
fn a_streaming_response_that_idles_past_the_timeout_is_not_cut() {
    let (addr, upstream_ca, up) = spawn_upstream_idle(
        b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nfirst-",
        Duration::from_secs(3),
        b"second",
    );
    let mut roots = RootCertStore::empty();
    roots.add(upstream_ca).unwrap();
    let upstream_cfg = Arc::new(client_tls(roots));
    let proxy_ca = Arc::new(Ca::ephemeral().unwrap());
    let proxy_ca_der = proxy_ca.ca_cert_der();
    let ctx = Arc::new(
        ProxyCtx::new(proxy_ca, policy(&["upstream.test:*"]))
            .unwrap()
            .with_upstream(upstream_cfg)
            .with_timeout(Duration::from_secs(1))
            .with_resolver(Box::new(|_| Ok(vec![IpAddr::from([127, 0, 0, 1])]))),
    );

    let resp = through_proxy(
        ctx,
        proxy_ca_der,
        "upstream.test",
        "upstream.test",
        addr.port(),
        b"GET /path HTTP/1.1\r\nHost: upstream.test\r\nConnection: close\r\n\r\n",
    )
    .unwrap();
    up.join().unwrap();
    assert!(resp.contains("200 OK"), "status line missing: {resp:?}");
    assert!(
        resp.contains("first-") && resp.contains("second"),
        "the streamed body was truncated at the idle gap: {resp:?}"
    );
}

/// A completed response closes the intercepted TLS with a proper `close_notify`, so a streaming
/// client does not see the reported `peer closed connection without sending TLS close_notify` at
/// end-of-stream — even for a close-delimited reply (no `Content-Length`), which `Connection:
/// close` can push an upstream toward. Teeth: without `finish_tls` on the completion path, the
/// client's read ends in `UnexpectedEof` and `through_proxy_clean_close` returns that error, so
/// the `unwrap` panics.
#[test]
fn a_completed_response_ends_with_a_clean_tls_close_notify() {
    // A close-delimited reply: no Content-Length, the body is ended by the upstream closing.
    let (addr, upstream_ca, up) = spawn_upstream(
        "upstream.test",
        b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nstreamed-body",
    );
    let mut roots = RootCertStore::empty();
    roots.add(upstream_ca).unwrap();
    let upstream_cfg = Arc::new(client_tls(roots));
    let proxy_ca = Arc::new(Ca::ephemeral().unwrap());
    let proxy_ca_der = proxy_ca.ca_cert_der();
    let ctx = Arc::new(
        ProxyCtx::new(proxy_ca, policy(&["upstream.test:*"]))
            .unwrap()
            .with_upstream(upstream_cfg)
            .with_resolver(Box::new(|_| Ok(vec![IpAddr::from([127, 0, 0, 1])]))),
    );

    let resp = through_proxy_clean_close(
        ctx,
        proxy_ca_der,
        "upstream.test",
        addr.port(),
        b"GET /path HTTP/1.1\r\nHost: upstream.test\r\nConnection: close\r\n\r\n",
    )
    .unwrap();
    up.join().unwrap();
    assert!(
        resp.contains("streamed-body"),
        "the body was not fully relayed: {resp:?}"
    );
}

/// A `101` that switches to anything but the WebSocket the handshake asked for is answered `502`
/// before any of it reaches the client: an upstream that honours `h2c` would otherwise hand the
/// cage raw HTTP/2 to the origin, past every rule on path and method, and one that does not answer
/// the key was not replying to this handshake.
#[test]
fn a_101_that_is_not_the_websocket_asked_for_is_answered_502() {
    for opening in [
        &b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: h2c\r\nConnection: Upgrade\r\n\r\n\
           PRI * HTTP/2.0"[..],
        b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\
          Sec-WebSocket-Accept: not-the-answer\r\n\r\nS-FIRST;",
    ] {
        let (addr, upstream_ca, up) = spawn_ws_upstream_answering(b"", opening);
        let mut roots = RootCertStore::empty();
        roots.add(upstream_ca).unwrap();
        let upstream_cfg = Arc::new(client_tls(roots));
        let proxy_ca = Arc::new(Ca::ephemeral().unwrap());
        let proxy_ca_der = proxy_ca.ca_cert_der();
        let ctx = Arc::new(
            ProxyCtx::new(proxy_ca, policy(&["{WS} upstream.test:*"]))
                .unwrap()
                .with_upstream(upstream_cfg)
                .with_resolver(Box::new(|_| Ok(vec![IpAddr::from([127, 0, 0, 1])]))),
        );
        let transcript =
            through_proxy_websocket(ctx, proxy_ca_der, "upstream.test", addr.port()).unwrap();
        up.join().unwrap();
        assert!(
            transcript.starts_with("HTTP/1.1 502") && transcript.contains("upstream-not-websocket"),
            "{transcript:?}"
        );
        for relayed in ["101", "PRI *", "S-FIRST"] {
            assert!(!transcript.contains(relayed), "{relayed}: {transcript:?}");
        }
    }
}

/// An allowed WebSocket upgrade is relayed bidirectionally: the client gets the `101`, the server's
/// unsolicited push (`S-FIRST;`, proving upstream→client AND that bytes buffered past the `101` are
/// not lost — the buffer-drain), and the echo of its own frame (`ECHO:client-frame`, proving
/// client→upstream→client). Teeth: without the upgrade relay, the one-shot path forces
/// `Connection: close` and never carries the frames, so the echo never comes back.
#[test]
fn a_websocket_upgrade_is_relayed_bidirectionally() {
    let (addr, upstream_ca, up) = spawn_ws_upstream();
    let mut roots = RootCertStore::empty();
    roots.add(upstream_ca).unwrap();
    let upstream_cfg = Arc::new(client_tls(roots));
    let proxy_ca = Arc::new(Ca::ephemeral().unwrap());
    let proxy_ca_der = proxy_ca.ca_cert_der();
    let ctx = Arc::new(
        ProxyCtx::new(proxy_ca, policy(&["{WS} upstream.test:*"]))
            .unwrap()
            .with_upstream(upstream_cfg)
            .with_resolver(Box::new(|_| Ok(vec![IpAddr::from([127, 0, 0, 1])]))),
    );

    let transcript =
        through_proxy_websocket(ctx, proxy_ca_der, "upstream.test", addr.port()).unwrap();
    up.join().unwrap();
    assert!(
        transcript.contains("101 Switching Protocols"),
        "the upgrade was not completed: {transcript:?}"
    );
    assert!(
        transcript.contains("S-FIRST;"),
        "the server push (upstream→client, buffered past the 101) was lost: {transcript:?}"
    );
    assert!(
        transcript.contains("ECHO:client-frame"),
        "the client frame did not round-trip (client→upstream→client): {transcript:?}"
    );
}

/// The transcript of an upgraded tunnel keeps every byte the upstream sent past the `101`, a byte
/// that is not UTF-8 included: a frame is binary, and a transcript that dropped it would make an
/// assertion that something was not relayed pass for want of reading it.
#[test]
fn a_websocket_transcript_keeps_bytes_that_are_not_text() {
    let (addr, upstream_ca, up) = spawn_ws_upstream_answering(
        b"",
        b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\
          Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\nS-FIRST;\xff",
    );
    let mut roots = RootCertStore::empty();
    roots.add(upstream_ca).unwrap();
    let upstream_cfg = Arc::new(client_tls(roots));
    let proxy_ca = Arc::new(Ca::ephemeral().unwrap());
    let proxy_ca_der = proxy_ca.ca_cert_der();
    let ctx = Arc::new(
        ProxyCtx::new(proxy_ca, policy(&["{WS} upstream.test:*"]))
            .unwrap()
            .with_upstream(upstream_cfg)
            .with_resolver(Box::new(|_| Ok(vec![IpAddr::from([127, 0, 0, 1])]))),
    );
    let transcript =
        through_proxy_websocket(ctx, proxy_ca_der, "upstream.test", addr.port()).unwrap();
    up.join().unwrap();
    assert!(
        transcript.contains("S-FIRST;\u{fffd}") && transcript.contains("ECHO:client-frame"),
        "{transcript:?}"
    );
}

/// An interim `1xx` ahead of the `101` is read past, not taken for the upstream's answer.
///
/// A server may send `103 Early Hints` (or `100 Continue`) before its final response. An upgrade
/// relay that read exactly one head would take the `103` for "the upstream declined", and relay an
/// upgrade the upstream is about to accept to the cage as an ordinary response with the tunnel
/// closed behind it. The request plane reads past interim heads too (`relay_response_head`); this
/// plane differs only in that a `101` here *is* the answer.
#[test]
fn an_interim_head_before_the_101_does_not_decline_the_upgrade() {
    let (addr, upstream_ca, up) = spawn_ws_upstream_prefixed(
        b"HTTP/1.1 103 Early Hints\r\nLink: </s.css>; rel=preload\r\n\r\n",
    );
    let mut roots = RootCertStore::empty();
    roots.add(upstream_ca).unwrap();
    let upstream_cfg = Arc::new(client_tls(roots));
    let proxy_ca = Arc::new(Ca::ephemeral().unwrap());
    let proxy_ca_der = proxy_ca.ca_cert_der();
    let ctx = Arc::new(
        ProxyCtx::new(proxy_ca, policy(&["{WS} upstream.test:*"]))
            .unwrap()
            .with_upstream(upstream_cfg)
            .with_resolver(Box::new(|_| Ok(vec![IpAddr::from([127, 0, 0, 1])]))),
    );

    let transcript =
        through_proxy_websocket(ctx, proxy_ca_der, "upstream.test", addr.port()).unwrap();
    up.join().unwrap();
    assert!(
        transcript.contains("103 Early Hints"),
        "the interim head is relayed to the client, as the request plane relays one: {transcript:?}"
    );
    assert!(
        transcript.contains("101 Switching Protocols"),
        "and the upgrade still completes behind it: {transcript:?}"
    );
    assert!(
        transcript.contains("ECHO:client-frame"),
        "so the tunnel carries frames both ways: {transcript:?}"
    );
}

/// No head an upstream sends carries the header sbx names its own refusals by: not its final one,
/// not an interim `1xx`, not the `101` of a WebSocket. Relayed, it would pass the upstream's answer
/// off as a refusal of the policy, which an agent reads as a reason to ask for a wider one.
#[test]
fn an_upstream_cannot_pass_its_answer_off_as_a_refusal_of_sbx() {
    let ctx_for = |upstream_ca, rule: &str| {
        let mut roots = RootCertStore::empty();
        roots.add(upstream_ca).unwrap();
        let proxy_ca = Arc::new(Ca::ephemeral().unwrap());
        let proxy_ca_der = proxy_ca.ca_cert_der();
        let ctx = ProxyCtx::new(proxy_ca, policy(&[rule]))
            .unwrap()
            .with_upstream(Arc::new(client_tls(roots)))
            .with_resolver(Box::new(|_| Ok(vec![IpAddr::from([127, 0, 0, 1])])));
        (Arc::new(ctx), proxy_ca_der)
    };
    const EARLY: &str =
        "HTTP/1.1 103 Early Hints\r\nX-Early: 1\r\nX-Sbx-Egress-Reason: denied-default\r\n\r\n";

    let (addr, upstream_ca, up) = spawn_upstream(
        "upstream.test",
        b"HTTP/1.1 103 Early Hints\r\nX-Early: 1\r\nX-Sbx-Egress-Reason: denied-default\r\n\r\n\
          HTTP/1.1 403 Forbidden\r\nX-Final: 1\r\nx-sbx-egress-reason: denied-default\r\n\
          Content-Length: 4\r\n\r\nmine",
    );
    let (ctx, proxy_ca) = ctx_for(upstream_ca, "upstream.test:*");
    let request = through_proxy(
        ctx,
        proxy_ca,
        "upstream.test",
        "upstream.test",
        addr.port(),
        b"GET / HTTP/1.1\r\nHost: upstream.test\r\n\r\n",
    )
    .unwrap();
    up.join().unwrap();

    let (addr, upstream_ca, up) = spawn_ws_upstream_answering(
        EARLY.as_bytes(),
        b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\
          X-Sbx-Egress-Reason: denied-default\r\nX-Final: 1\r\n\
          Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n",
    );
    let (ctx, proxy_ca) = ctx_for(upstream_ca, "{WS} upstream.test:*");
    let upgrade = through_proxy_websocket(ctx, proxy_ca, "upstream.test", addr.port()).unwrap();
    up.join().unwrap();

    for (what, got, end) in [("request", request, "mine"), ("upgrade", upgrade, "ECHO:")] {
        assert!(
            got.contains("X-Early: 1") && got.contains("X-Final: 1") && got.contains(end),
            "{what}: both heads and what follows them are relayed: {got:?}"
        );
        assert!(
            !got.to_ascii_lowercase().contains("x-sbx-egress-reason"),
            "{what}: {got:?}"
        );
    }
}

/// A `{WS}` rule grants the upgrade and not the `GET` its handshake is when no WebSocket comes of
/// it: the answer to that `GET` reaches the client only where the policy admits the `GET` as well.
/// The upgrade's headers are the client's to add, so without this any path under a `{WS}` rule could
/// be read, one a `deny` of `{GET}` closes included.
///
/// Both planes that take a handshake: the tunnel, whose upstream declines it, and the absolute form,
/// which opens no WebSocket at all and is refused before anything leaves. The record names the `GET`
/// that no rule admits, beside the allow of the `WS` one does. A `GET` an allow-by-default policy
/// admits is held to the addresses it may reach on its own: the rule that names the host, and so
/// opens a loopback address, is the upgrade's.
#[test]
fn a_websocket_grant_does_not_read_what_no_rule_lets_a_get_read() {
    use crate::allowlist::DefaultAction;
    use crate::sandbox::control::{LOG_RING_CAP, LogRing, LogVerdict, PendingState};
    let rules = |allow: &[&str], deny: &[&str]| {
        let of = |rules: &[&str]| rules.iter().map(|r| classify(r).unwrap()).collect();
        EgressPolicy::new(of(allow), of(deny))
    };
    let ws = ["{WS} upstream.test:*"];
    for (what, policy, refused) in [
        ("WS alone", rules(&ws, &[]), Some("denied-method")),
        (
            "a deny of GET",
            rules(&["{*,WS} upstream.test:*"], &["{GET,HEAD} upstream.test:*"]),
            Some("denied-by-rule"),
        ),
        (
            "an undecided GET",
            rules(&ws, &[]).with_default(DefaultAction::Ask),
            Some("denied-method"),
        ),
        (
            "both verbs",
            rules(&["{GET,WS} upstream.test:*"], &[]),
            None,
        ),
        (
            "a loopback address no rule names for a GET",
            rules(&ws, &[]).with_default(DefaultAction::Allow),
            Some("ssrf-blocked"),
        ),
    ] {
        for tunnel in [true, false] {
            let plane = if tunnel { "tunnel" } else { "absolute form" };
            let (addr, upstream_ca, rx) = spawn_upstream_capturing(
                b"HTTP/1.1 200 OK\r\nContent-Length: 8\r\nConnection: close\r\n\r\nthe-page",
            );
            let mut roots = RootCertStore::empty();
            roots.add(upstream_ca).unwrap();
            let proxy_ca = Arc::new(Ca::ephemeral().unwrap());
            let proxy_ca_der = proxy_ca.ca_cert_der();
            let log = Arc::new(LogRing::new(LOG_RING_CAP));
            let pending = Arc::new(PendingState::new());
            let ctx = Arc::new(
                ProxyCtx::new(proxy_ca, policy.clone())
                    .unwrap()
                    .with_upstream(Arc::new(client_tls(roots)))
                    .with_events(crate::sandbox::proxy::events::for_log(log.clone(), None))
                    .unwrap()
                    .with_pending_silent(pending.clone())
                    .with_resolver(Box::new(|_| Ok(vec![IpAddr::from([127, 0, 0, 1])]))),
            );
            let port = addr.port();
            let got = if tunnel {
                through_proxy_websocket(ctx, proxy_ca_der, "upstream.test", port).unwrap()
            } else {
                through_cleartext(
                    ctx,
                    format!(
                        "GET https://upstream.test:{port}/chat HTTP/1.1\r\n\
                         Host: upstream.test:{port}\r\nUpgrade: websocket\r\n\
                         Connection: Upgrade\r\nSec-WebSocket-Version: 13\r\n\
                         Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"
                    )
                    .as_bytes(),
                )
                .unwrap()
            };
            let events: Vec<_> = log
                .snapshot(None, None, false)
                .events
                .into_iter()
                .map(|e| (e.verdict, e.method.unwrap_or_default(), e.reason, e.status))
                .collect();
            let allowed = (
                LogVerdict::Allow,
                "WS".to_string(),
                "allowed".to_string(),
                Some(200),
            );
            assert!(pending.list().is_empty(), "{what}, {plane}: nothing parks");
            let Some(reason) = refused else {
                assert!(got.contains("the-page"), "{what}, {plane}: {got:?}");
                assert_eq!(events, [allowed], "{what}, {plane}");
                continue;
            };
            assert!(
                got.starts_with("HTTP/1.1 403")
                    && got.contains(&format!("X-Sbx-Egress-Reason: {reason}\r\n"))
                    && !got.contains("the-page"),
                "{what}, {plane}: {got:?}"
            );
            let verdict = match reason {
                "ssrf-blocked" => LogVerdict::Blocked,
                _ => LogVerdict::Deny,
            };
            let denied = (verdict, "GET".to_string(), reason.to_string(), None);
            let expected = if tunnel {
                vec![allowed, denied]
            } else {
                vec![denied]
            };
            assert_eq!(events, expected, "{what}, {plane}");
            assert_eq!(
                rx.try_recv().is_ok(),
                tunnel,
                "{what}, {plane}: an absolute form is refused before anything leaves"
            );
        }
    }
}

/// A tunnel one side of which is closed both ways ends, though the other side stays open and says
/// nothing. `poll` reports a closed socket on every call, whether or not anything is asked of it,
/// so a relay that went on waiting for the other side turned without end, one core of the host
/// taken for as long as that side stayed.
///
/// Both ways round: a client that goes while the upstream holds its connection, and an upstream that
/// goes while the client holds its own and has one more frame to send, which is what makes the
/// upstream's end reach the relay.
#[test]
fn a_tunnel_whose_one_side_is_gone_ends_while_the_other_stays_open() {
    for client_goes in [true, false] {
        let ca = Arc::new(Ca::ephemeral().unwrap());
        let mut roots = RootCertStore::empty();
        roots.add(ca.ca_cert_der()).unwrap();
        let server_config = Arc::new(server_tls(ca));
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let (ended, end) = std::sync::mpsc::channel();
        let up = thread::spawn(move || {
            let sock = accept_one(&listener).expect("a connection");
            let mut tls = StreamOwned::new(ServerConnection::new(server_config).unwrap(), sock);
            read_head_until_blank(&mut tls).unwrap();
            tls.write_all(WS_OPENING).unwrap();
            tls.flush().unwrap();
            if client_goes {
                // The socket itself, past the end of the TLS session the relay announces first: it
                // is the relay's own close that is waited for.
                tls.sock.set_read_timeout(Some(UPSTREAM_WAIT)).unwrap();
                let _ = ended.send(io::copy(&mut tls.sock, &mut io::sink()).is_ok());
            }
        });
        let proxy_ca = Arc::new(Ca::ephemeral().unwrap());
        let mut client_roots = RootCertStore::empty();
        client_roots.add(proxy_ca.ca_cert_der()).unwrap();
        let ctx = Arc::new(
            ProxyCtx::new(proxy_ca, policy(&["{WS} upstream.test:*"]))
                .unwrap()
                .with_upstream(Arc::new(client_tls(roots)))
                .with_resolver(Box::new(|_| Ok(vec![IpAddr::from([127, 0, 0, 1])]))),
        );
        let dir = TmpDir::new();
        let path = dir.join("proxy.sock");
        let listener = UnixListener::bind(&path).unwrap();
        thread::spawn(move || {
            let _ = serve(
                listener,
                ctx,
                std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
            );
        });
        let mut sock = connect_to(&path);
        write!(
            sock,
            "CONNECT upstream.test:{} HTTP/1.1\r\n\r\n",
            addr.port()
        )
        .unwrap();
        read_head_until_blank(&mut sock).unwrap();
        let name = ServerName::try_from("upstream.test").unwrap();
        let conn = ClientConnection::new(Arc::new(client_tls(client_roots)), name).unwrap();
        let mut tls = StreamOwned::new(conn, sock);
        tls.write_all(
            b"GET /chat HTTP/1.1\r\nHost: upstream.test\r\nUpgrade: websocket\r\n\
              Connection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
              Sec-WebSocket-Version: 13\r\n\r\n",
        )
        .unwrap();
        let head = read_head_until_blank(&mut tls).unwrap();
        assert!(head.starts_with("HTTP/1.1 101"), "{head:?}");
        if client_goes {
            // What the upstream pushed is read first: a socket closed on unread bytes is reset, which
            // ends the relay through its read rather than through what is tested here.
            tls.read_exact(&mut [0; b"S-FIRST;".len()]).unwrap();
            drop(tls);
            assert_eq!(
                end.recv_timeout(UPSTREAM_WAIT * 2),
                Ok(true),
                "the relay keeps an upstream whose client is gone"
            );
            up.join().unwrap();
        } else {
            up.join().unwrap();
            // Read to the end of the session, which is the upstream's end passed on, then sent into:
            // the frame meets a socket nobody holds any more.
            tls.read_to_end(&mut Vec::new()).unwrap();
            tls.write_all(b"one more").unwrap();
            tls.flush().unwrap();
            tls.sock.set_read_timeout(Some(UPSTREAM_WAIT)).unwrap();
            assert!(
                io::copy(&mut tls.sock, &mut io::sink()).is_ok(),
                "the relay keeps a client whose upstream is gone"
            );
        }
    }
}

/// The WebSocket plane answers an upgrade the upstream never resolved, like the other three.
///
/// Three shapes, each answered with a `502` naming its own cause, as the request planes name it. An
/// upstream that floods interim heads holds a proxy thread and pours bytes into the cage, so the
/// flood stops at `INTERIM_HEAD_MAX`. An upstream that closes without answering is
/// `upstream-closed`. A head that runs past `HEAD_MAX` without ending is
/// `upstream-head-too-large`, not a close: the upstream did answer, with more than a head may
/// hold. A client waiting on an upgrade cannot tell any of them from a hang without the answer.
///
/// The record is the other half of the answer. The allow was recorded before the relay was entered
/// and its status never arrives, so the `error` line naming the upstream is the only thing that
/// tells an operator reading `sbx net logs` why the WebSocket never opened.
#[test]
fn an_upgrade_the_upstream_never_answers_is_refused_rather_than_dropped() {
    for (label, prefix, reason) in [
        (
            "a flood of interim heads",
            Box::leak(
                b"HTTP/1.1 100 Continue\r\n\r\n"
                    .repeat(64)
                    .into_boxed_slice(),
            ) as &'static [u8],
            "interim-head-cap",
        ),
        ("a close before any answer", b"", "upstream-closed"),
        (
            "a head past the budget",
            Box::leak(
                format!(
                    "HTTP/1.1 101 Switching Protocols\r\nX-Pad: {}",
                    "a".repeat(HEAD_MAX + 1)
                )
                .into_bytes()
                .into_boxed_slice(),
            ) as &'static [u8],
            "upstream-head-too-large",
        ),
    ] {
        // The second arm's upstream sends its prefix and nothing else: `spawn_ws_upstream_closing`
        // shuts the connection down where the handshake response would go.
        let (addr, upstream_ca, up) = if reason == "upstream-closed" {
            spawn_ws_upstream_closing()
        } else {
            spawn_ws_upstream_prefixed(prefix)
        };
        let mut roots = RootCertStore::empty();
        roots.add(upstream_ca).unwrap();
        let upstream_cfg = Arc::new(client_tls(roots));
        let proxy_ca = Arc::new(Ca::ephemeral().unwrap());
        let proxy_ca_der = proxy_ca.ca_cert_der();
        let log = Arc::new(crate::sandbox::control::LogRing::new(
            crate::sandbox::control::LOG_RING_CAP,
        ));
        let ctx = Arc::new(
            ProxyCtx::new(proxy_ca, policy(&["{WS} upstream.test:*"]))
                .unwrap()
                .with_upstream(upstream_cfg)
                .with_events(crate::sandbox::proxy::events::for_log(log.clone(), None))
                .unwrap()
                .with_resolver(Box::new(|_| Ok(vec![IpAddr::from([127, 0, 0, 1])]))),
        );
        let transcript =
            through_proxy_websocket(ctx, proxy_ca_der, "upstream.test", addr.port()).unwrap();
        let _ = up.join();
        assert!(
            transcript.contains("502") && transcript.contains(reason),
            "{label}: the client must be told why the upgrade never resolved: {transcript:?}"
        );
        // The allow stands and is not amended; the `error` beside it is what names the cause.
        let events = log.snapshot(None, None, false).events;
        assert!(
            events
                .iter()
                .any(|e| e.reason == "allowed" && e.method.as_deref() == Some("WS")),
            "{label}: the allow the policy granted must still be recorded: {events:?}"
        );
        let refusal = events
            .iter()
            .find(|e| e.verdict == crate::sandbox::control::LogVerdict::Error)
            .unwrap_or_else(|| {
                panic!("{label}: the refusal must leave a line naming the upstream: {events:?}")
            });
        assert_eq!(refusal.reason, reason, "{label}: {events:?}");
        assert_eq!(refusal.method.as_deref(), Some("WS"), "{label}: {events:?}");
        assert_eq!(refusal.host, "upstream.test", "{label}: {events:?}");
        if reason == "interim-head-cap" {
            let crossed = transcript.matches("100 Continue").count();
            assert!(
                crossed < 64,
                "{label}: the flood must stop at the ceiling, {crossed} crossed"
            );
        }
    }
}

/// A WebSocket upgrade does not bypass the verdict: an upgrade to a host no rule allows is refused
/// (`403`) at the same gate as any request, and no tunnel is opened. So the allowlist governs which
/// host may open a WebSocket, exactly as for a normal request.
#[test]
fn a_websocket_upgrade_to_a_denied_host_is_refused() {
    let (addr, upstream_ca, _up) = spawn_ws_upstream();
    let mut roots = RootCertStore::empty();
    roots.add(upstream_ca).unwrap();
    let upstream_cfg = Arc::new(client_tls(roots));
    let proxy_ca = Arc::new(Ca::ephemeral().unwrap());
    let proxy_ca_der = proxy_ca.ca_cert_der();
    // The policy allows only `allowed.test`, but the upgrade targets `denied.test`.
    let ctx = Arc::new(
        ProxyCtx::new(proxy_ca, policy(&["allowed.test:*"]))
            .unwrap()
            .with_upstream(upstream_cfg)
            .with_resolver(Box::new(|_| Ok(vec![IpAddr::from([127, 0, 0, 1])]))),
    );
    let transcript =
        through_proxy_websocket(ctx, proxy_ca_der, "denied.test", addr.port()).unwrap();
    // Asserted on the status LINE, not on the digits anywhere in the transcript: a refusal names
    // the target it refused (`denied.test:<port>`), and an ephemeral port carrying `101`, as
    // `34101` does, reads as an upgrade that never happened.
    assert!(
        transcript.contains("HTTP/1.1 403"),
        "a denied-host upgrade must be refused, not tunneled: {transcript:?}"
    );
    assert!(
        !transcript.contains("HTTP/1.1 101"),
        "no tunnel may be established to a denied host: {transcript:?}"
    );
}

/// When the upstream declines the upgrade (any non-`101`), its response is relayed as a normal one
/// and the tunnel closes — it does not hang waiting for a bidirectional channel that will never
/// open. Here the upstream answers a WebSocket upgrade with a `401` and closes; the client must
/// receive that `401` (body and all) and reach EOF.
#[test]
fn a_websocket_upgrade_the_upstream_declines_is_relayed_as_a_normal_response() {
    let (addr, upstream_ca, up) = spawn_upstream(
        "upstream.test",
        b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 14\r\n\r\nnot-upgradable",
    );
    let mut roots = RootCertStore::empty();
    roots.add(upstream_ca).unwrap();
    let upstream_cfg = Arc::new(client_tls(roots));
    let proxy_ca = Arc::new(Ca::ephemeral().unwrap());
    let proxy_ca_der = proxy_ca.ca_cert_der();
    let ctx = Arc::new(
        ProxyCtx::new(proxy_ca, policy(&["{GET,WS} upstream.test:*"]))
            .unwrap()
            .with_upstream(upstream_cfg)
            .with_resolver(Box::new(|_| Ok(vec![IpAddr::from([127, 0, 0, 1])]))),
    );
    let transcript =
        through_proxy_websocket(ctx, proxy_ca_der, "upstream.test", addr.port()).unwrap();
    up.join().unwrap();
    assert!(
        transcript.contains("401") && transcript.contains("not-upgradable"),
        "the declined-upgrade response was not relayed: {transcript:?}"
    );
    // The status line again, for the reason the denied-host test gives: a bare `101` is a digit
    // string an ephemeral port can carry.
    assert!(
        !transcript.contains("HTTP/1.1 101"),
        "no upgrade was completed: {transcript:?}"
    );
}

/// The handshake of an exchange whose answer will be scanned is forwarded asking for `identity`,
/// the same bargain every other plane strikes.
///
/// A credential scoped to a *path* on a host (`host/v1/*`) does not refuse an upgrade to another
/// path on it — the refusal is by injection match, the mask by host — so the WebSocket plane is
/// reached with a non-empty reflection mask. A declining upstream's body then passes through a
/// masker that strikes out verbatim occurrences only, and a `gzip` body holds none: the credential
/// the host echoes would re-enter the cage in the clear. The negative arm is the scoping: a
/// handshake nothing scans travels with no `identity` of sbx's own.
#[test]
fn a_websocket_handshake_whose_answer_will_be_scanned_is_asked_for_uncompressed() {
    for target in ["upstream.test/v1/*", "other.test:*"] {
        let scanned = target.starts_with("upstream.test");
        let (addr, upstream_ca, rx) = spawn_upstream_capturing(
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
        );
        let mut roots = RootCertStore::empty();
        roots.add(upstream_ca).unwrap();
        let upstream_cfg = Arc::new(client_tls(roots));
        let proxy_ca = Arc::new(Ca::ephemeral().unwrap());
        let proxy_ca_der = proxy_ca.ca_cert_der();
        let ctx = Arc::new(
            ProxyCtx::new(proxy_ca, policy(&["{GET,WS} upstream.test:*"]))
                .unwrap()
                .with_upstream(upstream_cfg)
                .with_resolver(Box::new(|_| Ok(vec![IpAddr::from([127, 0, 0, 1])])))
                .with_injections(vec![injection(
                    target,
                    "Authorization",
                    "Bearer sbx-secret-value",
                )])
                .with_redactions(vec![SecretNeedle::named(
                    "test-secret",
                    b"sbx-secret-value".to_vec(),
                )]),
        );
        let transcript =
            through_proxy_websocket(ctx, proxy_ca_der, "upstream.test", addr.port()).unwrap();
        assert!(
            transcript.contains("200"),
            "the declined upgrade must still be relayed: {transcript:?}"
        );
        let head = rx
            .recv_timeout(UPSTREAM_WAIT)
            .expect("the upstream received the handshake")
            .to_ascii_lowercase();
        // Matched per line, because `grpc-accept-encoding: identity` contains the other header's
        // spelling as a substring and a `contains` over the whole head would accept either alone.
        let lines: Vec<&str> = head.lines().map(str::trim_end).collect();
        assert!(
            lines.contains(&"upgrade: websocket"),
            "the handshake itself must still reach the upstream: {lines:?}"
        );
        assert_eq!(
            scanned,
            lines.contains(&"accept-encoding: identity")
                && lines.contains(&"grpc-accept-encoding: identity"),
            "only a handshake whose answer is scanned gives up compression: {lines:?}"
        );
    }
}

/// A WebSocket needs an explicit `{WS}` grant: a host allowed for all HTTP methods (`{*}`) does
/// NOT open a WebSocket. The upgrade is method-denied (host allowed, WS not) and no tunnel opens —
/// the opt-in that keeps a read/write HTTP allowance from silently becoming a bidirectional channel.
#[test]
fn a_websocket_upgrade_needs_an_explicit_ws_grant() {
    let addr = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap();
    let proxy_ca = Arc::new(Ca::ephemeral().unwrap());
    let proxy_ca_der = proxy_ca.ca_cert_der();
    let ctx = Arc::new(
        ProxyCtx::new(proxy_ca, policy(&["{*} upstream.test:*"]))
            .unwrap()
            .with_resolver(Box::new(|_| Ok(vec![IpAddr::from([127, 0, 0, 1])]))),
    );
    let transcript =
        through_proxy_websocket(ctx, proxy_ca_der, "upstream.test", addr.port()).unwrap();
    assert!(
        transcript.contains("403") && transcript.contains("denied-method"),
        "a WebSocket under `{{*}}` (no `{{WS}}`) must be method-denied: {transcript:?}"
    );
    assert!(
        !transcript.contains("101 Switching"),
        "no tunnel opens without an explicit WS grant: {transcript:?}"
    );
}

/// A WebSocket to a credential-injected host is refused: the injected secret rides the handshake,
/// but the frames cannot be redacted, so opening it would risk a reflected secret re-entering the
/// cage. The host permits WS (`{WS}`) AND carries an injection — the upgrade is refused fail-closed.
#[test]
fn a_credential_injected_websocket_is_refused() {
    let addr = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap();
    let proxy_ca = Arc::new(Ca::ephemeral().unwrap());
    let proxy_ca_der = proxy_ca.ca_cert_der();
    let ctx = Arc::new(
        ProxyCtx::new(proxy_ca, policy(&["{WS} secret-host.test:*"]))
            .unwrap()
            .with_injections(vec![injection(
                "secret-host.test:*",
                "Authorization",
                "Bearer s3cr3t",
            )])
            .with_resolver(Box::new(|_| Ok(vec![IpAddr::from([127, 0, 0, 1])]))),
    );
    let transcript =
        through_proxy_websocket(ctx, proxy_ca_der, "secret-host.test", addr.port()).unwrap();
    assert!(
        transcript.contains("403") && transcript.contains("ws-injection-refused"),
        "a credential-injected WebSocket must be refused: {transcript:?}"
    );
    assert!(
        !transcript.contains("101 Switching"),
        "no injected WebSocket tunnel opens: {transcript:?}"
    );
}

/// An open WebSocket holds no share of the shared body-buffer ceiling. A handshake may legally
/// declare `Transfer-Encoding: chunked`, which takes a whole request's reservation out of
/// `held_bodies` — but an upgrade buffers no body at all, and the relay it turns into runs for as
/// long as the peers keep the tunnel open. Teeth: without the release in the upgrade branch the
/// reservation rides into the relay, so a handful of such handshakes pin the whole ceiling with
/// nothing buffered and every later chunked or digested request is refused `body-buffer-cap`.
#[test]
fn an_open_websocket_holds_no_body_budget() {
    let (addr, upstream_ca, up) = spawn_ws_upstream();
    let mut roots = RootCertStore::empty();
    roots.add(upstream_ca).unwrap();
    let upstream_cfg = Arc::new(client_tls(roots));
    let proxy_ca = Arc::new(Ca::ephemeral().unwrap());
    let proxy_ca_der = proxy_ca.ca_cert_der();
    let ctx = Arc::new(
        ProxyCtx::new(proxy_ca, policy(&["{WS} upstream.test:*"]))
            .unwrap()
            .with_upstream(upstream_cfg)
            .with_resolver(Box::new(|_| Ok(vec![IpAddr::from([127, 0, 0, 1])]))),
    );
    let observer = Arc::clone(&ctx);

    let (_dir, path) = serving(ctx);
    let mut sock = connect_to(&path);
    write!(
        sock,
        "CONNECT upstream.test:{} HTTP/1.1\r\n\r\n",
        addr.port()
    )
    .unwrap();
    sock.flush().unwrap();
    let _ = read_head_until_blank(&mut sock).unwrap();
    let mut roots = RootCertStore::empty();
    roots.add(proxy_ca_der).unwrap();
    let client_config = client_tls(roots);
    let name = ServerName::try_from("upstream.test".to_string()).unwrap();
    let conn = ClientConnection::new(Arc::new(client_config), name).unwrap();
    let mut tls = StreamOwned::new(conn, sock);
    // The handshake the defect rides: a `GET` upgrade that also declares chunked framing, which the
    // framing inspector accepts on any method on this plane.
    tls.write_all(
        b"GET /chat HTTP/1.1\r\nHost: upstream.test\r\nUpgrade: websocket\r\n\
              Connection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
              Sec-WebSocket-Version: 13\r\nTransfer-Encoding: chunked\r\n\r\n",
    )
    .unwrap();
    tls.flush().unwrap();
    let head = read_head_until_blank(&mut tls).unwrap();
    assert!(head.contains("101 Switching Protocols"), "{head:?}");
    // Asked while the tunnel is open — the reservation is released before the relay is entered, so
    // the `101` the client just read is proof the release has already happened.
    assert_eq!(
        observer
            .held_bodies
            .load(std::sync::atomic::Ordering::Relaxed),
        0,
        "an open WebSocket buffers nothing and must reserve nothing"
    );
    tls.conn.send_close_notify();
    let _ = tls.flush();
    drop(tls);
    up.join().unwrap();
}

/// A deterministic large payload (no `\r\n` runs, so it cannot be mistaken for a head terminator).
fn bulk_payload(n: usize) -> Vec<u8> {
    (0..n).map(|i| (i % 251) as u8).collect()
}

/// Like [`spawn_ws_upstream`] but, after the `101`, pushes a large payload (server→client) then
/// closes — to drive the relay's non-blocking read/flush loop through many `WouldBlock`/`POLLOUT`
/// cycles and its backpressure gating under volume.
fn spawn_ws_upstream_bulk(
    n: usize,
) -> (SocketAddr, CertificateDer<'static>, thread::JoinHandle<()>) {
    let ca = Arc::new(Ca::ephemeral().unwrap());
    let ca_der = ca.ca_cert_der();
    let server_config = Arc::new(server_tls(ca));
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = thread::spawn(move || {
        let Some(sock) = accept_one(&listener) else {
            return;
        };
        let Ok(conn) = ServerConnection::new(server_config) else {
            return;
        };
        let mut tls = StreamOwned::new(conn, sock);
        {
            let mut br = BufReader::new(&mut tls);
            let mut line = String::new();
            loop {
                line.clear();
                match br.read_line(&mut line) {
                    Ok(0) | Err(_) => return,
                    Ok(_) if line == "\r\n" || line == "\n" => break,
                    Ok(_) => {}
                }
            }
        }
        let _ = tls.write_all(
            b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\
                  Connection: Upgrade\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n",
        );
        let _ = tls.write_all(&bulk_payload(n));
        let _ = tls.flush();
    });
    (addr, ca_der, handle)
}

/// Drive a WebSocket upgrade and return the raw bytes relayed after the `101` head (binary-safe,
/// unlike [`through_proxy_websocket`]'s lossy string).
fn through_proxy_ws_bytes(
    ctx: Arc<ProxyCtx>,
    proxy_ca: CertificateDer<'static>,
    connect_host: &str,
    connect_port: u16,
) -> io::Result<Vec<u8>> {
    let _settle = super::events::Settle(ctx.events.clone());
    let (_dir, path) = serving(ctx);
    let mut sock = connect_to(&path);
    write!(
        sock,
        "CONNECT {connect_host}:{connect_port} HTTP/1.1\r\n\r\n"
    )
    .unwrap();
    sock.flush().unwrap();
    let established = read_head_until_blank(&mut sock)?;
    assert!(established.contains("200 Connection established"));
    let mut roots = RootCertStore::empty();
    roots.add(proxy_ca).unwrap();
    let client_config = client_tls(roots);
    let name = ServerName::try_from(connect_host.to_string()).unwrap();
    let conn = ClientConnection::new(Arc::new(client_config), name).map_err(io::Error::other)?;
    let mut tls = StreamOwned::new(conn, sock);
    let upgrade = format!(
        "GET /chat HTTP/1.1\r\nHost: {connect_host}\r\nUpgrade: websocket\r\n\
             Connection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
             Sec-WebSocket-Version: 13\r\n\r\n"
    );
    tls.write_all(upgrade.as_bytes())?;
    tls.flush().ok();
    let head = read_head_until_blank(&mut tls)?;
    assert!(head.contains("101 Switching Protocols"), "no 101: {head:?}");
    let mut body = Vec::new();
    match tls.read_to_end(&mut body) {
        Ok(_) => {}
        Err(ref e) if e.kind() == io::ErrorKind::UnexpectedEof => {}
        Err(e) => return Err(e),
    }
    Ok(body)
}

/// The non-blocking relay carries a large payload intact — many `WouldBlock`/`POLLOUT` cycles and
/// its backpressure gating (a source is not read while its destination has unflushed output). A
/// byte-for-byte comparison of 256 KiB proves no loss, duplication, or reordering through the
/// buffering. (Backpressure triggers naturally: TLS re-encryption makes the client drain slower
/// than the upstream fills, so the relay hits `wants_write()` on the client and gates its reads.)
#[test]
fn a_large_websocket_payload_is_relayed_intact() {
    const N: usize = 256 * 1024;
    let (addr, upstream_ca, up) = spawn_ws_upstream_bulk(N);
    let mut roots = RootCertStore::empty();
    roots.add(upstream_ca).unwrap();
    let upstream_cfg = Arc::new(client_tls(roots));
    let proxy_ca = Arc::new(Ca::ephemeral().unwrap());
    let proxy_ca_der = proxy_ca.ca_cert_der();
    let ctx = Arc::new(
        ProxyCtx::new(proxy_ca, policy(&["{WS} upstream.test:*"]))
            .unwrap()
            .with_upstream(upstream_cfg)
            .with_resolver(Box::new(|_| Ok(vec![IpAddr::from([127, 0, 0, 1])]))),
    );
    let got = through_proxy_ws_bytes(ctx, proxy_ca_der, "upstream.test", addr.port()).unwrap();
    up.join().unwrap();
    assert_eq!(got.len(), N, "the whole payload must arrive");
    assert!(
        got == bulk_payload(N),
        "the payload must be byte-for-byte intact"
    );
}

/// Like [`spawn_ws_upstream_bulk`] but STAYS OPEN after the burst (blocks reading) instead of
/// closing — so the burst's tail cannot be re-driven by a trailing FIN. A relay that parks in
/// `poll` while plaintext still sits in rustls's buffer would strand that tail here.
fn spawn_ws_upstream_burst_then_idle(
    n: usize,
) -> (SocketAddr, CertificateDer<'static>, thread::JoinHandle<()>) {
    let ca = Arc::new(Ca::ephemeral().unwrap());
    let ca_der = ca.ca_cert_der();
    let server_config = Arc::new(server_tls(ca));
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = thread::spawn(move || {
        let Some(sock) = accept_one(&listener) else {
            return;
        };
        let Ok(conn) = ServerConnection::new(server_config) else {
            return;
        };
        let mut tls = StreamOwned::new(conn, sock);
        {
            let mut br = BufReader::new(&mut tls);
            let mut line = String::new();
            loop {
                line.clear();
                match br.read_line(&mut line) {
                    Ok(0) | Err(_) => return,
                    Ok(_) if line == "\r\n" || line == "\n" => break,
                    Ok(_) => {}
                }
            }
        }
        let _ = tls.write_all(
            b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\
                  Connection: Upgrade\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n",
        );
        let _ = tls.write_all(&bulk_payload(n));
        let _ = tls.flush();
        // Stay open: block reading until the client closes (returns 0), so nothing re-drives the
        // burst on the client side except the relay itself delivering rustls's buffered plaintext.
        let mut sink = [0u8; 64];
        let _ = tls.read(&mut sink);
    });
    (addr, ca_der, handle)
}

/// Drive a WebSocket upgrade, then read EXACTLY `n` bytes with a read timeout — so a relay that
/// strands the tail makes this time out (and fail) rather than hang.
fn through_proxy_ws_read_exact(
    ctx: Arc<ProxyCtx>,
    proxy_ca: CertificateDer<'static>,
    connect_host: &str,
    connect_port: u16,
    n: usize,
) -> io::Result<Vec<u8>> {
    let _settle = super::events::Settle(ctx.events.clone());
    let (_dir, path) = serving(ctx);
    let mut sock = connect_to(&path);
    write!(
        sock,
        "CONNECT {connect_host}:{connect_port} HTTP/1.1\r\n\r\n"
    )
    .unwrap();
    sock.flush().unwrap();
    let established = read_head_until_blank(&mut sock)?;
    assert!(established.contains("200 Connection established"));
    let mut roots = RootCertStore::empty();
    roots.add(proxy_ca).unwrap();
    let client_config = client_tls(roots);
    let name = ServerName::try_from(connect_host.to_string()).unwrap();
    let conn = ClientConnection::new(Arc::new(client_config), name).map_err(io::Error::other)?;
    let mut tls = StreamOwned::new(conn, sock);
    let upgrade = format!(
        "GET /chat HTTP/1.1\r\nHost: {connect_host}\r\nUpgrade: websocket\r\n\
             Connection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
             Sec-WebSocket-Version: 13\r\n\r\n"
    );
    tls.write_all(upgrade.as_bytes())?;
    tls.flush().ok();
    let head = read_head_until_blank(&mut tls)?;
    assert!(head.contains("101 Switching Protocols"), "no 101: {head:?}");
    let mut buf = vec![0u8; n];
    tls.read_exact(&mut buf)?;
    Ok(buf)
}

/// Volume/integrity coverage for the non-blocking relay on a STAY-OPEN connection: a burst larger
/// than the relay's read buffer arrives and the upstream then goes idle without closing, and the
/// whole burst must still be delivered byte-exact. This exercises the drain path (many read/flush
/// cycles, no trailing FIN to help); a broken drain would corrupt or hang. It is NOT a teeth test
/// for the drain-before-poll fix — whether that fix is load-bearing depends on rustls-internal
/// `read_tls` chunking, which a socket-timed test cannot reproduce deterministically (it would
/// flake). The fix is kept as the canonical correct non-blocking pattern regardless.
#[test]
fn a_burst_larger_than_the_read_buffer_then_idle_is_fully_delivered() {
    const N: usize = 128 * 1024; // well over the 16 KiB relay buffer
    let (addr, upstream_ca, up) = spawn_ws_upstream_burst_then_idle(N);
    let mut roots = RootCertStore::empty();
    roots.add(upstream_ca).unwrap();
    let upstream_cfg = Arc::new(client_tls(roots));
    let proxy_ca = Arc::new(Ca::ephemeral().unwrap());
    let proxy_ca_der = proxy_ca.ca_cert_der();
    let ctx = Arc::new(
        ProxyCtx::new(proxy_ca, policy(&["{WS} upstream.test:*"]))
            .unwrap()
            .with_upstream(upstream_cfg)
            .with_resolver(Box::new(|_| Ok(vec![IpAddr::from([127, 0, 0, 1])]))),
    );
    let got =
        through_proxy_ws_read_exact(ctx, proxy_ca_der, "upstream.test", addr.port(), N).unwrap();
    assert!(
        got == bulk_payload(N),
        "the whole burst must be delivered even though the upstream then idled without closing"
    );
    // The client drops here, closing the tunnel so the idle upstream's blocked read returns.
    up.join().unwrap();
}

#[test]
fn a_cleartext_http_request_is_forwarded_in_origin_form_when_allowed() {
    // The whole new seam: an absolute-form `http://` request (no CONNECT) that an `http://` allow
    // rule permits is forwarded to the plaintext upstream in ORIGIN-form and its response relayed.
    let (addr, up_head) = spawn_plain_upstream(
        b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello",
    );
    let port = addr.port();
    let sdir = TmpDir::new();
    let stats = Arc::new(crate::sandbox::egress_stats::EgressStats::new(
        sdir.join("stats"),
        std::path::Path::new("/t"),
        None,
    ));
    let log = Arc::new(crate::sandbox::control::LogRing::new(
        crate::sandbox::control::LOG_RING_CAP,
    ));
    let rule = format!("http://upstream.test:{port}");
    let ctx = Arc::new(
        ProxyCtx::new(Arc::new(Ca::ephemeral().unwrap()), policy(&[rule.as_str()]))
            .unwrap()
            .with_events(crate::sandbox::proxy::events::for_log(
                log.clone(),
                Some(stats.clone()),
            ))
            .unwrap()
            .with_resolver(Box::new(|_| Ok(vec![IpAddr::from([127, 0, 0, 1])]))),
    );
    let request = format!(
        "GET http://upstream.test:{port}/path HTTP/1.1\r\nHost: upstream.test:{port}\r\n\
             Connection: close\r\n\r\n"
    );
    let resp = through_cleartext(ctx, request.as_bytes()).unwrap();
    assert!(
        resp.contains("200 OK") && resp.contains("hello"),
        "cleartext response was not relayed: {resp:?}"
    );
    // The origin server must receive ORIGIN-form (`GET /path …`), not the absolute-form the proxy
    // received, with the client's Host preserved and `Connection: close` forced.
    let fwd = up_head.recv().unwrap();
    assert!(
        fwd.starts_with("GET /path HTTP/1.1"),
        "upstream did not get an origin-form request line: {fwd:?}"
    );
    assert!(
        !fwd.contains("http://"),
        "the absolute-form URL leaked to the origin server: {fwd:?}"
    );
    assert!(
        fwd.to_ascii_lowercase().contains("connection: close"),
        "the forwarded request must force Connection: close: {fwd:?}"
    );
    // One `allow` outcome recorded, with the request's method and (origin) path.
    assert_eq!(stats.snapshot()["upstream.test"].allow, 1);
    let events = log.snapshot(None, None, false).events;
    assert_eq!(events.len(), 1, "one allow event: {events:?}");
    assert_eq!(events[0].reason, "allowed");
    assert_eq!(events[0].method.as_deref(), Some("GET"));
    assert_eq!(events[0].path.as_deref(), Some("/path"));
}

#[test]
fn a_session_http_overlay_opens_a_cleartext_host_for_an_allowlist_agent() {
    // A session in **allowlist** mode (deny-by-default, NOT `ask`) whose config does not list the
    // host. A live `sbx net allow http://host --session` folds an `http://` allow into the
    // effective policy, so a cleartext request to that host proceeds — the whole point of
    // `--session` working outside `ask`. An unscoped overlay allow admits every verb (it is a
    // deliberate live grant), so a POST proceeds too, not just the GET a `curl` would send (the
    // method-scope gotcha a GET-only test would hide).
    use crate::sandbox::control::{ManualRules, Verdict};
    for method in ["GET", "POST"] {
        let (addr, _up_head) = spawn_plain_upstream(
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
        );
        let port = addr.port();
        let manual = Arc::new(ManualRules::new());
        manual
            .remember_rule(
                Verdict::Allow,
                classify(&format!("http://target.test:{port}")).unwrap(),
                Held::Session,
            )
            .unwrap();
        // An allowlist session (deny-by-default) that allows only an unrelated host — the target
        // is NOT config-permitted, so without the overlay a cleartext request is denied-default.
        let ctx = Arc::new(
            ProxyCtx::new(Arc::new(Ca::ephemeral().unwrap()), policy(&["other.test"]))
                .unwrap()
                .with_manual(manual)
                .with_resolver(Box::new(|_| Ok(vec![IpAddr::from([127, 0, 0, 1])]))),
        );
        let request = format!(
            "{method} http://target.test:{port}/x HTTP/1.1\r\nHost: target.test:{port}\r\n\
                 Connection: close\r\n\r\n"
        );
        let resp = through_cleartext(ctx, request.as_bytes()).unwrap();
        assert!(
            resp.contains("200 OK"),
            "a --session http:// allow must open the cleartext host for a {method}: {resp:?}"
        );
    }
}

#[test]
fn a_session_deny_blocks_a_config_allowed_host() {
    // The reverse override: a live `sbx net deny host --session` cuts a host the config allows.
    // Deny wins in the effective policy, so the request is refused (denied-by-rule) even though the
    // allowlist permits it. The resolver panics if reached — a deny refuses before resolving.
    use crate::sandbox::control::{ManualRules, Verdict};
    let manual = Arc::new(ManualRules::new());
    manual
        .remember_rule(Verdict::Deny, classify("api.test").unwrap(), Held::Session)
        .unwrap();
    let ca = Arc::new(Ca::ephemeral().unwrap());
    let der = ca.ca_cert_der();
    let ctx = Arc::new(
        ProxyCtx::new(ca, policy(&["api.test:*"]))
            .unwrap()
            .with_manual(manual)
            .with_resolver(Box::new(|_| {
                panic!("a session-denied host must not resolve")
            })),
    );
    let resp = through_proxy(
        ctx,
        der,
        "api.test",
        "api.test",
        443,
        b"GET / HTTP/1.1\r\nHost: api.test\r\nConnection: close\r\n\r\n",
    )
    .unwrap();
    assert!(
        resp.contains("403") && resp.contains("denied-by-rule"),
        "a --session deny must block a config-allowed host: {resp:?}"
    );
}

#[test]
fn a_cleartext_request_needs_an_explicit_http_rule() {
    // Cleartext is strictly opt-in: a bare (inspected-over-TLS) allow rule does NOT open the same
    // host in the clear. So a cleartext request to an https-allowed host is denied-default, and
    // the suggestion names the `http://` scheme (a bare `sbx net allow host` would add an https
    // rule that still would not open the clear).
    let ctx = Arc::new(
        ProxyCtx::new(
            Arc::new(Ca::ephemeral().unwrap()),
            policy(&["upstream.test:*"]),
        )
        .unwrap()
        .with_resolver(Box::new(|_| Ok(vec![IpAddr::from([127, 0, 0, 1])]))),
    );
    let resp = through_cleartext(
        ctx,
        b"GET http://upstream.test/x HTTP/1.1\r\nHost: upstream.test\r\nConnection: close\r\n\r\n",
    )
    .unwrap();
    assert!(
        resp.contains(" 403 ") && resp.contains("X-Sbx-Egress-Reason: denied-default"),
        "cleartext must be denied without an http:// rule: {resp:?}"
    );
    assert!(
        resp.contains("sbx net allow http://upstream.test"),
        "the deny-default suggestion must name the http:// scheme: {resp:?}"
    );
}

/// The command a cleartext refusal offers opens what was refused: the scheme, the port where it is
/// not the scheme's own, and the app the launch runs. Read whole in the body the client has, so the
/// port the refusal passes on is held, and not only the function that spells the rule.
#[test]
fn a_cleartext_refusal_offers_the_rule_for_the_port_it_was_refused_on() {
    for (at, rule) in [
        ("upstream.test", "http://upstream.test"),
        ("upstream.test:8080", "http://upstream.test:8080"),
    ] {
        let ctx = ProxyCtx::new(Arc::new(Ca::ephemeral().unwrap()), policy(&[]))
            .unwrap()
            .with_app(Some("demo".into()));
        let request =
            format!("GET http://{at}/x HTTP/1.1\r\nHost: {at}\r\nConnection: close\r\n\r\n");
        let resp = through_cleartext(Arc::new(ctx), request.as_bytes()).unwrap();
        let offered = format!("Allow it: sbx net allow {rule} --app demo");
        assert!(resp.trim_end().ends_with(&offered), "{resp}");
    }
}

#[test]
fn a_cleartext_request_is_denied_by_a_layer_agnostic_deny() {
    // Deny wins across layers: an `http://` allow plus a bare (L7) deny on the same host:port →
    // the cleartext request is denied-by-rule (the same layer-agnostic deny the splice uses).
    let allow = classify("http://evil.test:80").unwrap();
    let deny = classify("evil.test:80").unwrap();
    let ctx = Arc::new(
        ProxyCtx::new(
            Arc::new(Ca::ephemeral().unwrap()),
            EgressPolicy::new(vec![allow], vec![deny]),
        )
        .unwrap()
        .with_resolver(Box::new(|_| Ok(vec![IpAddr::from([127, 0, 0, 1])]))),
    );
    let resp = through_cleartext(
        ctx,
        b"GET http://evil.test/x HTTP/1.1\r\nHost: evil.test\r\nConnection: close\r\n\r\n",
    )
    .unwrap();
    assert!(
        resp.contains(" 403 ") && resp.contains("denied-by-rule"),
        "a deny rule must win over an http:// allow: {resp:?}"
    );
}

/// The SSRF guard holds on the inspected-cleartext (`http://`) path too, and is refused through
/// the counting chokepoint — the `blocked` bucket and the log line, like every other guard. This
/// is the path a tool takes with `http_proxy` set and no CONNECT, so a wildcard `http://` rule
/// covering a name that resolves into loopback is exactly the SSRF wildcard the guard closes; a
/// metadata address is refused even when the rule names the host outright.
#[test]
fn the_cleartext_path_blocks_ssrf_to_private_and_metadata_addresses() {
    use crate::sandbox::control::{LOG_RING_CAP, LogRing, LogVerdict};
    use crate::sandbox::egress_stats::{Counts, EgressStats};

    // wildcard match (no exact-named host) → loopback → blocked
    let dir = TmpDir::new();
    let stats = Arc::new(EgressStats::new(
        dir.join("stats"),
        std::path::Path::new("/t"),
        None,
    ));
    let log = Arc::new(LogRing::new(LOG_RING_CAP));
    let ctx = Arc::new(
        ProxyCtx::new(
            Arc::new(Ca::ephemeral().unwrap()),
            policy(&["http://*.corp.test"]),
        )
        .unwrap()
        .with_events(crate::sandbox::proxy::events::for_log(
            Arc::clone(&log),
            Some(Arc::clone(&stats)),
        ))
        .unwrap()
        .with_resolver(Box::new(|_| Ok(vec![IpAddr::from([127, 0, 0, 1])]))),
    );
    let resp = through_cleartext(
        ctx,
        b"POST http://internal.corp.test/admin HTTP/1.1\r\nHost: internal.corp.test\r\n\
              Content-Length: 0\r\nConnection: close\r\n\r\n",
    )
    .unwrap();
    assert!(
        resp.contains(" 403 ") && resp.contains("ssrf-blocked"),
        "a wildcard-matched private target is an SSRF wildcard and must be blocked: {resp:?}"
    );
    assert_eq!(
        stats
            .snapshot()
            .get("internal.corp.test")
            .copied()
            .unwrap_or_default(),
        Counts {
            blocked: 1,
            ..Default::default()
        },
        "an SSRF block is counted, not merely refused"
    );
    let events = log.snapshot(None, None, false).events;
    assert_eq!(events.len(), 1, "one event for one decision: {events:?}");
    assert_eq!(
        (
            events[0].host.as_str(),
            events[0].verdict,
            events[0].reason.as_str(),
            events[0].method.as_deref(),
            events[0].path.as_deref()
        ),
        (
            "internal.corp.test",
            LogVerdict::Blocked,
            "ssrf-blocked",
            Some("POST"),
            Some("/admin")
        )
    );

    // exact host, but the address is cloud metadata → blocked even though explicit
    let ctx = Arc::new(
        ProxyCtx::new(
            Arc::new(Ca::ephemeral().unwrap()),
            policy(&["http://meta.test"]),
        )
        .unwrap()
        .with_resolver(Box::new(|_| Ok(vec![IpAddr::from([169, 254, 169, 254])]))),
    );
    let resp = through_cleartext(
        ctx,
        b"GET http://meta.test/latest/meta-data/ HTTP/1.1\r\nHost: meta.test\r\n\
              Connection: close\r\n\r\n",
    )
    .unwrap();
    assert!(
        resp.contains(" 403 ") && resp.contains("ssrf-blocked"),
        "the cloud-metadata address must be blocked even for an exact host: {resp:?}"
    );
}

/// A top-level **absolute-form `https://`** request (no CONNECT) to an allowed host is forwarded
/// over a *validated TLS* upstream, and the upstream receives it in **origin-form** with a forced
/// `Connection: close` — the "secure web proxy" transport the Kiro IDE's token exchange uses,
/// which without this path is refused `405`.
#[test]
fn an_absolute_form_https_request_is_forwarded_over_a_validated_tls_upstream() {
    let (addr, upstream_ca, rx) = spawn_upstream_capturing(
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
    );
    let mut roots = RootCertStore::empty();
    roots.add(upstream_ca).unwrap();
    let upstream_cfg = Arc::new(client_tls(roots));
    let ctx = Arc::new(
        // Reuse off, so the forwarded head carries the `close` this test is about.
        ProxyCtx::new(
            Arc::new(Ca::ephemeral().unwrap()),
            policy(&["host.test:*"]).with_pool(false),
        )
        .unwrap()
        .with_upstream(upstream_cfg)
        .with_resolver(Box::new(|_| Ok(vec![IpAddr::from([127, 0, 0, 1])]))),
    );
    let request = format!(
        "POST https://host.test:{}/oauth/token HTTP/1.1\r\nHost: host.test\r\n\
             Content-Length: 5\r\n\r\nhello",
        addr.port()
    );
    let resp = through_cleartext(ctx, request.as_bytes()).unwrap();
    assert!(
        resp.contains("200"),
        "the upstream response is relayed to the plaintext client: {resp:?}"
    );
    let upstream_head = rx
        .recv_timeout(UPSTREAM_WAIT)
        .expect("the upstream received the forwarded request");
    assert!(
        upstream_head.starts_with("POST /oauth/token HTTP/1.1"),
        "the request must reach the upstream in origin-form, not absolute-form: {upstream_head:?}"
    );
    assert!(
        upstream_head
            .to_ascii_lowercase()
            .contains("connection: close"),
        "the proxy must force Connection: close upstream: {upstream_head:?}"
    );
}

/// A request body reaches the upstream whole on both planes that can hold one, framed by
/// `Content-Length` or `chunked`, held or not: a held body and its head are written one after the
/// other, and neither may be lost between them.
#[test]
fn a_request_body_reaches_the_upstream_whole_on_both_planes() {
    let upstream = || {
        let (addr, upstream_ca, _head, body) = spawn_upstream_capturing_request(
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
        );
        let mut roots = RootCertStore::empty();
        roots.add(upstream_ca).unwrap();
        let cfg = Arc::new(client_tls(roots));
        (addr, cfg, body)
    };
    // With a digest the body is held whatever its framing; without one a `chunked` body is
    // de-chunked into its own buffer and a `Content-Length` one streams. Every arm is crossed.
    let injections = |digest: bool| match digest {
        true => vec![digesting_injection()],
        false => Vec::new(),
    };
    let ctx = |cfg: Arc<ClientConfig>, digest: bool| {
        Arc::new(
            ProxyCtx::new(
                Arc::new(Ca::ephemeral().unwrap()),
                policy(&["host.test:*"]).with_pool(false),
            )
            .unwrap()
            .with_upstream(cfg)
            .with_injections(injections(digest))
            .with_resolver(Box::new(|_| Ok(vec![IpAddr::from([127, 0, 0, 1])]))),
        )
    };
    for (digest, framing) in [true, false].into_iter().flat_map(|digest| {
        [
            (digest, "Content-Length: 11\r\n\r\nhello world"),
            (
                digest,
                "Transfer-Encoding: chunked\r\n\r\nb\r\nhello world\r\n0\r\n\r\n",
            ),
        ]
    }) {
        // The tunneled plane.
        let (addr, cfg, body) = upstream();
        let proxy_ca = Arc::new(Ca::ephemeral().unwrap());
        let proxy_ca_der = proxy_ca.ca_cert_der();
        let tunneled = Arc::new(
            ProxyCtx::new(proxy_ca, policy(&["host.test:*"]).with_pool(false))
                .unwrap()
                .with_upstream(cfg)
                .with_injections(injections(digest))
                .with_resolver(Box::new(|_| Ok(vec![IpAddr::from([127, 0, 0, 1])]))),
        );
        let request = format!("POST / HTTP/1.1\r\nHost: host.test\r\n{framing}");
        let resp = through_proxy(
            tunneled,
            proxy_ca_der,
            "host.test",
            "host.test",
            addr.port(),
            request.as_bytes(),
        )
        .unwrap();
        assert!(resp.contains("200"), "{resp:?}");
        assert_eq!(
            body.recv_timeout(UPSTREAM_WAIT).unwrap_or_default(),
            b"hello world",
            "tunneled, digest {digest}, {framing:?}"
        );

        // The absolute-form plane.
        let (addr, cfg, body) = upstream();
        let request = format!(
            "POST https://host.test:{}/ HTTP/1.1\r\nHost: host.test\r\n{framing}",
            addr.port()
        );
        let resp = through_cleartext(ctx(cfg, digest), request.as_bytes()).unwrap();
        assert!(resp.contains("200"), "{resp:?}");
        assert_eq!(
            body.recv_timeout(UPSTREAM_WAIT).unwrap_or_default(),
            b"hello world",
            "absolute-form, digest {digest}, {framing:?}"
        );
    }
}

/// The **absolute-form** plane holds and digests a body on the same terms as the tunneled one.
///
/// Its own test rather than a parameter of the tunneled one, because the two planes are siblings
/// written out separately: they got the held-body edits by hand, and a property proved on one says
/// nothing about the other. What is asserted is the same triple, read off the head the upstream
/// received, plus the ceiling refusal this plane writes with its own refusal writer.
#[test]
fn the_absolute_form_plane_holds_a_body_to_digest_it_on_the_same_terms() {
    let forwarded = |request: String, wait: Duration| -> (String, String) {
        let (addr, upstream_ca, rx) = spawn_upstream_capturing(
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
        );
        let mut roots = RootCertStore::empty();
        roots.add(upstream_ca).unwrap();
        let upstream_cfg = Arc::new(client_tls(roots));
        let ctx = Arc::new(
            ProxyCtx::new(
                Arc::new(Ca::ephemeral().unwrap()),
                policy(&["host.test:*"]).with_pool(false),
            )
            .unwrap()
            .with_upstream(upstream_cfg)
            .with_injections(vec![digesting_injection()])
            .with_resolver(Box::new(|_| Ok(vec![IpAddr::from([127, 0, 0, 1])]))),
        );
        let resp = through_cleartext(
            ctx,
            request
                .replace("{port}", &addr.port().to_string())
                .as_bytes(),
        )
        .unwrap();
        let head = rx.recv_timeout(wait).unwrap_or_default();
        (resp, head)
    };
    let lengths = |head: &str| {
        head.lines()
            .filter(|l| l.to_ascii_lowercase().starts_with("content-length:"))
            .count()
    };
    let hello = "X-Body: 11/b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9";

    let (resp, head) = forwarded(
        "POST https://host.test:{port}/ HTTP/1.1\r\nHost: host.test\r\n\
         Content-Length: 11\r\n\r\nhello world"
            .to_string(),
        UPSTREAM_WAIT,
    );
    assert!(resp.contains("200"), "{resp:?}");
    assert!(head.contains(hello), "{head:?}");
    assert_eq!(lengths(&head), 1, "{head:?}");

    let (resp, head) = forwarded(
        "POST https://host.test:{port}/ HTTP/1.1\r\nHost: host.test\r\n\
         Transfer-Encoding: chunked\r\n\r\nb\r\nhello world\r\n0\r\n\r\n"
            .to_string(),
        UPSTREAM_WAIT,
    );
    assert!(resp.contains("200"), "{resp:?}");
    assert!(head.contains(hello), "{head:?}");
    assert!(
        !head.to_ascii_lowercase().contains("transfer-encoding:"),
        "{head:?}"
    );

    let (resp, head) = forwarded(
        "GET https://host.test:{port}/ HTTP/1.1\r\nHost: host.test\r\n\r\n".to_string(),
        UPSTREAM_WAIT,
    );
    assert!(resp.contains("200"), "{resp:?}");
    assert!(
        head.contains("X-Body: 0/e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"),
        "{head:?}"
    );
    assert_eq!(
        lengths(&head),
        0,
        "a bodyless request gains no framing on this plane either: {head:?}"
    );

    let (resp, _) = forwarded(
        format!(
            "POST https://host.test:{{port}}/ HTTP/1.1\r\nHost: host.test\r\nContent-Length: {}\r\n\r\n",
            crate::allowlist::DEFAULT_BODY_MAX + 1
        ),
        UPSTREAM_SILENCE,
    );
    assert!(
        resp.contains("413") && resp.contains("signer-body-too-large"),
        "the ceiling is refused with this plane's own writer: {resp:?}"
    );
}

/// An absolute-form `https://` forward to a host with no allow rule is refused `403 denied-default`
/// (the same allowlist verdict a `CONNECT` to that host would get), and never reaches an upstream:
/// the resolver panics if it is asked.
#[test]
fn an_absolute_form_https_forward_to_a_denied_host_is_refused() {
    let ctx = Arc::new(
        ProxyCtx::new(
            Arc::new(Ca::ephemeral().unwrap()),
            policy(&["allowed.test:*"]),
        )
        .unwrap()
        .with_resolver(Box::new(|_| {
            panic!("resolve must not run for a host no rule allows")
        })),
    );
    let resp = through_cleartext(
        ctx,
        b"POST https://evil.test/oauth/token HTTP/1.1\r\nHost: evil.test\r\n\
              Content-Length: 0\r\n\r\n",
    )
    .unwrap();
    assert!(
        resp.contains(" 403 ") && resp.contains("denied-default"),
        "a host not on the allowlist must be refused: {resp:?}"
    );
}

/// The other denial shape on the https-forward path: a deny rule refuses with `denied-by-rule`,
/// not the `denied-default` above. The policy is allow-by-default, so nothing but the rule itself
/// can produce the refusal — which is what makes this the arm and not the fallback. The resolver
/// panics if reached: a deny is decided before any name is looked up.
#[test]
fn an_absolute_form_https_forward_is_refused_by_a_deny_rule() {
    use crate::allowlist::DefaultAction;
    let denylist = EgressPolicy::new(vec![], vec![classify("evil.test:*").unwrap()])
        .with_default(DefaultAction::Allow);
    let ctx = Arc::new(
        ProxyCtx::new(Arc::new(Ca::ephemeral().unwrap()), denylist)
            .unwrap()
            .with_resolver(Box::new(|_| {
                panic!("resolve must not run for a deny-rule host")
            })),
    );
    let resp = through_cleartext(
        ctx,
        b"POST https://evil.test/oauth/token HTTP/1.1\r\nHost: evil.test\r\n\
              Content-Length: 0\r\n\r\n",
    )
    .unwrap();
    assert!(
        resp.contains(" 403 ") && resp.contains("denied-by-rule"),
        "a deny rule must refuse the forward as denied-by-rule: {resp:?}"
    );
}

/// A host the policy opens for reading only refuses a write on the https-forward path with
/// `denied-method`, the same method-scoped reason a `CONNECT` to that host produces — so the
/// agent can tell "not for this verb" from "not this host at all" whichever form it sent.
#[test]
fn a_method_outside_the_allow_set_is_refused_on_the_https_forward_path() {
    let policy = EgressPolicy::new(vec![classify("{GET,HEAD} host.test:*").unwrap()], vec![]);
    let ctx = Arc::new(
        ProxyCtx::new(Arc::new(Ca::ephemeral().unwrap()), policy)
            .unwrap()
            .with_resolver(Box::new(|_| {
                panic!("resolve must not run for a method-denied request")
            })),
    );
    let resp = through_cleartext(
        ctx,
        b"POST https://host.test/submit HTTP/1.1\r\nHost: host.test\r\n\
              Content-Length: 0\r\n\r\n",
    )
    .unwrap();
    assert!(
        resp.contains(" 403 ") && resp.contains("denied-method"),
        "a POST to a GET/HEAD-only host must be refused as denied-method: {resp:?}"
    );
}

/// On the https-forward path, a forged/untrusted upstream certificate is refused `502
/// upstream-cert-rejected` — never downgraded, the same upstream validation the MITM path applies.
#[test]
fn a_forged_upstream_on_the_https_forward_path_is_refused_with_502() {
    let (addr, _upstream_ca, _up) = spawn_upstream(
        "host.test",
        b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
    );
    // No `.with_upstream(...)` — the default webpki-roots config rejects the ephemeral upstream cert.
    let ctx = Arc::new(
        ProxyCtx::new(Arc::new(Ca::ephemeral().unwrap()), policy(&["host.test:*"]))
            .unwrap()
            .with_resolver(Box::new(|_| Ok(vec![IpAddr::from([127, 0, 0, 1])]))),
    );
    let request = format!(
        "POST https://host.test:{}/oauth/token HTTP/1.1\r\nHost: host.test\r\n\
             Content-Length: 0\r\n\r\n",
        addr.port()
    );
    let resp = through_cleartext(ctx, request.as_bytes()).unwrap();
    assert!(
        resp.contains("502") && resp.contains("upstream-cert-rejected"),
        "an untrusted upstream must be refused, not downgraded: {resp:?}"
    );
}

/// The https-forward path injects a host-scoped credential into the upstream request — unlike the
/// cleartext `http://` path, which never sends a header secret — because its upstream leg is
/// encrypted. sbx's injected header reaches the upstream, replacing any client-supplied copy.
#[test]
fn an_absolute_form_https_forward_injects_the_scoped_credential() {
    let (addr, upstream_ca, rx) = spawn_upstream_capturing(
        b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
    );
    let mut roots = RootCertStore::empty();
    roots.add(upstream_ca).unwrap();
    let upstream_cfg = Arc::new(client_tls(roots));
    let ctx = Arc::new(
        ProxyCtx::new(Arc::new(Ca::ephemeral().unwrap()), policy(&["host.test:*"]))
            .unwrap()
            .with_upstream(upstream_cfg)
            .with_resolver(Box::new(|_| Ok(vec![IpAddr::from([127, 0, 0, 1])])))
            .with_injections(vec![injection(
                "host.test:*",
                "Authorization",
                "Bearer sbx-secret-value",
            )]),
    );
    // the client sends its OWN Authorization — it must be stripped and replaced by sbx's.
    let request = format!(
        "POST https://host.test:{}/oauth/token HTTP/1.1\r\nHost: host.test\r\n\
             Authorization: Bearer attacker\r\nContent-Length: 0\r\n\r\n",
        addr.port()
    );
    let resp = through_cleartext(ctx, request.as_bytes()).unwrap();
    assert!(resp.contains("200"), "the response flows back: {resp:?}");
    let head = rx.recv_timeout(UPSTREAM_WAIT).unwrap_or_default();
    assert!(
        head.contains("Authorization: Bearer sbx-secret-value"),
        "sbx's credential must reach the upstream over the encrypted leg: {head:?}"
    );
    assert!(
        !head.contains("attacker"),
        "the client's own copy of the injected header must be stripped: {head:?}"
    );
}

/// The SSRF guard holds on the https-forward path — the canonical proxy attack: an in-cage agent
/// sending an absolute-form `https://` request to a host that resolves into a private / cloud-
/// metadata range must be blocked. A wildcard-matched host that resolves to loopback is an SSRF
/// wildcard; a metadata address is refused even for an exact host. This discriminates that the
/// deciding rule is threaded into the shared guard the same way the MITM path threads it.
#[test]
fn the_https_forward_path_blocks_ssrf_to_private_and_metadata_addresses() {
    // wildcard match (no exact-named host) → loopback → blocked
    let ctx = Arc::new(
        ProxyCtx::new(
            Arc::new(Ca::ephemeral().unwrap()),
            policy(&["*.corp.test:*"]),
        )
        .unwrap()
        .with_resolver(Box::new(|_| Ok(vec![IpAddr::from([127, 0, 0, 1])]))),
    );
    let resp = through_cleartext(
        ctx,
        b"POST https://internal.corp.test/oauth/token HTTP/1.1\r\n\
              Host: internal.corp.test\r\nContent-Length: 0\r\n\r\n",
    )
    .unwrap();
    assert!(
        resp.contains("403") && resp.contains("ssrf-blocked"),
        "a wildcard-matched private target is an SSRF wildcard and must be blocked: {resp:?}"
    );

    // exact host, but the address is cloud metadata → blocked even though explicit
    let ctx = Arc::new(
        ProxyCtx::new(Arc::new(Ca::ephemeral().unwrap()), policy(&["meta.test:*"]))
            .unwrap()
            .with_resolver(Box::new(|_| Ok(vec![IpAddr::from([169, 254, 169, 254])]))),
    );
    let resp = through_cleartext(
        ctx,
        b"POST https://meta.test/oauth/token HTTP/1.1\r\n\
              Host: meta.test\r\nContent-Length: 0\r\n\r\n",
    )
    .unwrap();
    assert!(
        resp.contains("403") && resp.contains("ssrf-blocked"),
        "the cloud-metadata address must be blocked even for an exact host: {resp:?}"
    );
}

/// The outbound-secret tripwire holds on the https-forward path — and it matters more here because
/// the client leg is cleartext: a request re-sending a configured secret verbatim in its head is
/// refused (block, never strip).
#[test]
fn an_outbound_secret_on_the_https_forward_path_is_refused() {
    let ctx = Arc::new(
        ProxyCtx::new(Arc::new(Ca::ephemeral().unwrap()), policy(&["host.test:*"]))
            .unwrap()
            .with_resolver(Box::new(|_| Ok(vec![IpAddr::from([127, 0, 0, 1])])))
            .with_redactions(vec![SecretNeedle::named(
                "test-secret",
                b"s3cret-reflected-value".to_vec(),
            )]),
    );
    let resp = through_cleartext(
        ctx,
        b"POST https://host.test/oauth/token HTTP/1.1\r\nHost: host.test\r\n\
              X-Leak: s3cret-reflected-value\r\nContent-Length: 0\r\n\r\n",
    )
    .unwrap();
    assert!(
        resp.contains("403") && resp.contains("outbound-secret"),
        "a secret re-sent in an outbound header must be refused: {resp:?}"
    );
}

/// Under the `ask` posture an undecided host on the https-forward path **parks** — exactly as the
/// same host would through a CONNECT — and an out-of-band `allow` lets it proceed to the validated
/// upstream. The teeth are in the deciding rule the allow synthesizes: it names this exact
/// host:port, which is the only reason the loopback upstream passes the SSRF guard. A park that
/// returned no deciding rule would be refused `ssrf-blocked` here.
#[test]
fn an_ask_undecided_host_on_the_https_forward_path_parks_and_proceeds_when_allowed() {
    use crate::allowlist::DefaultAction;
    use crate::sandbox::control::{PendingState, Verdict};
    let (addr, upstream_ca, rx) = spawn_upstream_capturing(
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
    );
    let mut roots = RootCertStore::empty();
    roots.add(upstream_ca).unwrap();
    let upstream_cfg = Arc::new(client_tls(roots));
    let state = Arc::new(PendingState::new());
    let ctx = Arc::new(
        ProxyCtx::new(
            Arc::new(Ca::ephemeral().unwrap()),
            EgressPolicy::default().with_default(DefaultAction::Ask),
        )
        .unwrap()
        .with_upstream(upstream_cfg)
        .with_resolver(Box::new(|_| Ok(vec![IpAddr::from([127, 0, 0, 1])])))
        .with_pending_silent(state.clone()),
    );
    let answerer = {
        let state = state.clone();
        thread::spawn(move || answer_when_parked(&state, Verdict::Allow))
    };
    let request = format!(
        "POST https://undecided.test:{}/oauth/token HTTP/1.1\r\nHost: undecided.test\r\n\
             Content-Length: 0\r\n\r\n",
        addr.port()
    );
    let resp = through_cleartext(ctx, request.as_bytes()).unwrap();
    assert_eq!(
        answerer.join().unwrap().as_deref(),
        Some("undecided.test"),
        "the request must reach the pending queue, not be denied outright"
    );
    assert!(
        resp.contains("200"),
        "an allowed ask must reach the upstream: {resp:?}"
    );
    assert!(
        rx.recv_timeout(UPSTREAM_WAIT)
            .unwrap_or_default()
            .starts_with("POST /oauth/token HTTP/1.1"),
        "the parked-then-allowed request must be forwarded in origin-form"
    );
}

/// The other half of the park: an out-of-band `deny` refuses the parked https-forward request
/// with `asked-denied`, and the upstream is never contacted (the resolver panics if reached).
#[test]
fn an_ask_undecided_host_on_the_https_forward_path_is_refused_when_denied() {
    use crate::allowlist::DefaultAction;
    use crate::sandbox::control::{PendingState, Verdict};
    let state = Arc::new(PendingState::new());
    let ctx = Arc::new(
        ProxyCtx::new(
            Arc::new(Ca::ephemeral().unwrap()),
            EgressPolicy::default().with_default(DefaultAction::Ask),
        )
        .unwrap()
        .with_resolver(Box::new(|_| {
            panic!("a denied ask must never resolve the host")
        }))
        .with_pending_silent(state.clone()),
    );
    let answerer = {
        let state = state.clone();
        thread::spawn(move || answer_when_parked(&state, Verdict::Deny))
    };
    let resp = through_cleartext(
        ctx,
        b"POST https://undecided.test/oauth/token HTTP/1.1\r\n\
              Host: undecided.test\r\nContent-Length: 0\r\n\r\n",
    )
    .unwrap();
    assert_eq!(answerer.join().unwrap().as_deref(), Some("undecided.test"));
    assert!(
        resp.contains("403") && resp.contains("asked-denied"),
        "a denied ask must refuse with asked-denied: {resp:?}"
    );
}

/// The same rule the capture ring holds, on the other operator surface a needle reaches: the path
/// that enters the event ring and the pending queue.
///
/// Masking a learned needle on the service it was learned on is load-bearing and is what
/// `a_parked_request_masks_a_secret_riding_in_its_query_or_its_method` depends on. On any other
/// host those same bytes are the leak, and a reader who greps `sbx net logs` for a token that
/// walked off to another destination must find it rather than a run of stars a cage put there.
#[test]
fn a_learned_needle_masks_a_logged_path_for_its_own_service_only() {
    const TOKEN: &str = "topsecretvalue-abcdef";
    let credentials = Arc::new(Credentials::new(
        Vec::new(),
        Vec::new(),
        crate::sandbox::redact::MIN_LEN_DEFAULT,
        Vec::new(),
    ));
    assert!(
        credentials.observe("Authorization", &format!("Bearer {TOKEN}"), "api.test"),
        "the learned needle is the premise of this test"
    );
    let ctx = ProxyCtx::new(Arc::new(Ca::ephemeral().unwrap()), EgressPolicy::default())
        .unwrap()
        .with_shared_credentials(credentials);
    let path = format!("/v1/x?token={TOKEN}&page=2");
    assert_eq!(
        ctx.redact_logged("api.test", &path),
        format!("/v1/x?token={}&page=2", "*".repeat(TOKEN.len())),
        "the app's own credential is masked on the way to its own service"
    );
    assert_eq!(
        ctx.redact_logged("elsewhere.test", &path),
        path,
        "and the same value bound for another host stays readable, which is what makes the line \
         worth reading"
    );
}

/// A value the cage signed in with on one service, pushed out of the live set by newer ones, then
/// used on another masks the record of both: the history holds it for each.
#[test]
fn a_value_learned_on_two_services_masks_the_record_of_each() {
    const TOKEN: &str = "learned-first-token-abcdef";
    let credentials = Credentials::new(
        Vec::new(),
        Vec::new(),
        crate::sandbox::redact::MIN_LEN_DEFAULT,
        Vec::new(),
    );
    let sign_in = |token: &str, host: &str| {
        credentials.observe("Authorization", &format!("Bearer {token}"), host)
    };
    assert!(sign_in(TOKEN, "one.test"));
    for later in 0..16 {
        sign_in(&format!("later-token-{later:04}-abcdefgh"), "one.test");
    }
    assert!(sign_in(TOKEN, "two.test"), "it had left the live set");
    for host in ["one.test", "two.test", "other.test"] {
        let mut record = TOKEN.as_bytes().to_vec();
        super::redact_record_in_place(&mut record, &credentials.masking_needles(), host);
        assert_eq!(
            record != TOKEN.as_bytes(),
            host != "other.test",
            "masked in the record of {host}"
        );
    }
}

/// A logged or parked path is masked with every value the launch has carried, as a capture is, not
/// with the live set alone. What a cage can produce is a token it signed in with that newer learned
/// tokens pushed out of the live set. A declared value is one sbx issued and the cage never held;
/// replaced so often that the live set no longer keeps it either, it is masked the same way, since
/// the history holds it. Both shapes are
/// checked before the verdict.
#[test]
fn a_value_retired_from_the_live_set_is_still_masked_in_a_logged_path() {
    const DECLARED: &str = "declared-old-value-0123456789";
    const LEARNED: &str = "learned-first-token-abcdef";
    let credentials = Arc::new(Credentials::new(
        Vec::new(),
        vec![SecretNeedle::named("token", DECLARED.as_bytes().to_vec())],
        crate::sandbox::redact::MIN_LEN_DEFAULT,
        Vec::new(),
    ));
    assert!(
        credentials.observe("Authorization", &format!("Bearer {LEARNED}"), "api.test"),
        "the learned needle is the premise of this test"
    );
    for n in 0..=super::inject::RETIRED_MAX {
        credentials.replace(CredentialSet {
            injections: Vec::new(),
            needles: vec![SecretNeedle::named(
                "token",
                format!("declared-new-value-{n}").into_bytes(),
            )],
        });
    }
    let live = |value: &str| {
        credentials
            .snapshot()
            .needles
            .iter()
            .any(|n| n.as_bytes() == value.as_bytes())
    };
    let mut later = 0;
    while live(LEARNED) {
        assert!(
            later < 64,
            "the first learned value never left the live set"
        );
        credentials.observe(
            "Authorization",
            &format!("Bearer later-token-{later:04}-abcdefgh"),
            "api.test",
        );
        later += 1;
    }
    assert!(
        !live(DECLARED),
        "the re-resolutions pushed the declared value out"
    );
    let ctx = ProxyCtx::new(Arc::new(Ca::ephemeral().unwrap()), EgressPolicy::default())
        .unwrap()
        .with_shared_credentials(credentials);
    let mut failures = Vec::new();
    for (shape, value) in [
        ("a declared value re-resolved away", DECLARED),
        ("a learned value pushed out", LEARNED),
    ] {
        let path = format!("/v1/x?token={value}&page=2");
        let logged = ctx.redact_logged("api.test", &path);
        if logged != format!("/v1/x?token={}&page=2", "*".repeat(value.len())) {
            failures.push(format!("{shape}: {logged}"));
        }
    }
    assert!(failures.is_empty(), "{failures:#?}");
}

/// A parked request reaches a person's terminal — `sbx net pending`, its `--json` form, and the
/// park notice all print the path — so it gets the same masking the event ring gets. The needle
/// here is one the cage's own sign-in taught the proxy for this very host, which is exactly the
/// case the outbound tripwire waves through (`scanned_for` exempts a learned needle on the host it
/// was learned on) — a declared secret in the same query never reaches the verdict at all, it is
/// refused as a leak. So on the one request that *can* park with a live token in its query, the
/// masking here is the only thing between that token and the operator's screen. The deny half is
/// used because it needs no upstream: the point is the parked row, not the verdict.
#[test]
fn a_parked_request_masks_a_secret_riding_in_its_query_or_its_method() {
    use crate::allowlist::DefaultAction;
    use crate::sandbox::control::{PendingState, Verdict};
    const TOKEN: &str = "topsecretvalue-abcdef";
    let masked = "*".repeat(TOKEN.len());
    for (method, shown) in [("POST", "POST"), (TOKEN, masked.as_str())] {
        let credentials = Arc::new(Credentials::new(
            Vec::new(),
            Vec::new(),
            crate::sandbox::redact::MIN_LEN_DEFAULT,
            Vec::new(),
        ));
        assert!(
            credentials.observe(
                "Authorization",
                &format!("Bearer {TOKEN}"),
                "undecided.test"
            ),
            "the learned needle is the premise of this test"
        );
        let state = Arc::new(PendingState::new());
        let ctx = Arc::new(
            ProxyCtx::new(
                Arc::new(Ca::ephemeral().unwrap()),
                EgressPolicy::default().with_default(DefaultAction::Ask),
            )
            .unwrap()
            .with_resolver(Box::new(|_| {
                panic!("a denied ask must never resolve the host")
            }))
            .with_shared_credentials(credentials)
            .with_pending_silent(state.clone()),
        );
        // The parked row is read *before* it is answered: the answer pops it off the queue.
        let answerer = {
            let state = state.clone();
            thread::spawn(move || {
                let deadline = std::time::Instant::now() + Duration::from_secs(5);
                loop {
                    if let Some(row) = state.list().first() {
                        let _ = state.answer_like(row.seq, Verdict::Deny);
                        return row.clone();
                    }
                    assert!(
                        std::time::Instant::now() < deadline,
                        "no request parked within the deadline"
                    );
                    thread::sleep(Duration::from_millis(5));
                }
            })
        };
        let request = format!(
            "{method} https://undecided.test/v1/x?token={TOKEN}&page=2 HTTP/1.1\r\n\
             Host: undecided.test\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        );
        let resp = through_cleartext(ctx, request.as_bytes()).unwrap();
        let row = answerer.join().unwrap();
        assert_eq!(
            row.method.as_deref(),
            Some(shown),
            "the operator is told the verb they are deciding on, and never a secret sent as one"
        );
        let parked = row.path;
        assert!(
            !parked.contains(TOKEN),
            "a parked path must not carry the secret in the clear: {parked:?}"
        );
        assert!(
            parked.contains(&format!("token={}", "*".repeat(TOKEN.len())))
                && parked.contains("page=2"),
            "the secret must be masked in place, leaving the rest of the query readable: {parked:?}"
        );
        assert!(
            resp.contains("403") && resp.contains("asked-denied"),
            "the deny half of the park must still refuse: {resp:?}"
        );
    }
}

/// The forwarded origin-form target keeps the **query string, percent-escapes included**,
/// verbatim — while a *path-scoped* rule still decides it. `parse_url_target` returns
/// path-including-query and `explain` canonicalizes internally (decoding `%2F`, resolving `..`),
/// so the two must stay separate: the canonical path is what the rule matches, the raw one is
/// what the upstream receives. Routing the *forwarded* path through the canonicalizer would
/// silently break every OAuth callback (`?code=…&state=…`), and no other test would notice.
#[test]
fn an_absolute_form_https_forward_preserves_the_query_string() {
    let (addr, upstream_ca, rx) = spawn_upstream_capturing(
        b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
    );
    let mut roots = RootCertStore::empty();
    roots.add(upstream_ca).unwrap();
    let upstream_cfg = Arc::new(client_tls(roots));
    // A path-scoped rule, so the verdict runs through `explain`'s canonicalizer too.
    let ctx = Arc::new(
        ProxyCtx::new(
            Arc::new(Ca::ephemeral().unwrap()),
            policy(&["host.test:*/oauth/*"]),
        )
        .unwrap()
        .with_upstream(upstream_cfg)
        .with_resolver(Box::new(|_| Ok(vec![IpAddr::from([127, 0, 0, 1])]))),
    );
    let request = format!(
        "GET https://host.test:{}/oauth/callback?code=abc%2Fdef&state=xyz HTTP/1.1\r\n\
             Host: host.test\r\n\r\n",
        addr.port()
    );
    let resp = through_cleartext(ctx, request.as_bytes()).unwrap();
    assert!(resp.contains("200"), "the response flows back: {resp:?}");
    let head = rx.recv_timeout(UPSTREAM_WAIT).unwrap_or_default();
    assert!(
        head.starts_with("GET /oauth/callback?code=abc%2Fdef&state=xyz HTTP/1.1"),
        "the query string must reach the upstream verbatim: {head:?}"
    );
}

/// A `Transfer-Encoding: chunked` request on the https-forward path is de-chunked and re-framed
/// with a synthesized `Content-Length` — the same treatment the tunneled path gives it — so a
/// client that streams its body (no up-front length) is served rather than refused `400`, and no
/// CL/TE framing ambiguity reaches the upstream.
#[test]
fn a_chunked_absolute_form_https_forward_is_de_chunked_and_re_framed() {
    let (addr, upstream_ca, rx) = spawn_upstream_capturing(
        b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
    );
    let mut roots = RootCertStore::empty();
    roots.add(upstream_ca).unwrap();
    let upstream_cfg = Arc::new(client_tls(roots));
    let ctx = Arc::new(
        ProxyCtx::new(Arc::new(Ca::ephemeral().unwrap()), policy(&["host.test:*"]))
            .unwrap()
            .with_upstream(upstream_cfg)
            .with_resolver(Box::new(|_| Ok(vec![IpAddr::from([127, 0, 0, 1])]))),
    );
    // "grant_type=x" split over two 6-byte chunks (12 bytes total).
    let request = format!(
        "POST https://host.test:{}/oauth/token HTTP/1.1\r\nHost: host.test\r\n\
             Transfer-Encoding: chunked\r\n\r\n6\r\ngrant_\r\n6\r\ntype=x\r\n0\r\n\r\n",
        addr.port()
    );
    let resp = through_cleartext(ctx, request.as_bytes()).unwrap();
    assert!(resp.contains("200"), "the response flows back: {resp:?}");
    let head = rx.recv_timeout(UPSTREAM_WAIT).unwrap_or_default();
    let lower = head.to_ascii_lowercase();
    assert!(
        lower.contains("content-length: 12"),
        "the de-chunked body must be re-framed with its length: {head:?}"
    );
    assert!(
        !lower.contains("transfer-encoding"),
        "the client's chunked framing must not reach the upstream: {head:?}"
    );
}

/// `Proxy-Authorization` is a credential the client addressed to the **proxy hop**; it must never
/// be forwarded to the origin server. This path is where a cage tool genuinely speaks the proxy
/// protocol to sbx, so it is where the header actually shows up.
#[test]
fn a_proxy_authorization_header_is_never_forwarded_upstream() {
    let (addr, upstream_ca, rx) = spawn_upstream_capturing(
        b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
    );
    let mut roots = RootCertStore::empty();
    roots.add(upstream_ca).unwrap();
    let upstream_cfg = Arc::new(client_tls(roots));
    let ctx = Arc::new(
        ProxyCtx::new(Arc::new(Ca::ephemeral().unwrap()), policy(&["host.test:*"]))
            .unwrap()
            .with_upstream(upstream_cfg)
            .with_resolver(Box::new(|_| Ok(vec![IpAddr::from([127, 0, 0, 1])]))),
    );
    let request = format!(
        "GET https://host.test:{}/ HTTP/1.1\r\nHost: host.test\r\n\
             Proxy-Authorization: Basic dXNlcjpwYXNz\r\n\r\n",
        addr.port()
    );
    let resp = through_cleartext(ctx, request.as_bytes()).unwrap();
    assert!(resp.contains("200"), "the response flows back: {resp:?}");
    let head = rx.recv_timeout(UPSTREAM_WAIT).unwrap_or_default();
    assert!(
        !head.to_ascii_lowercase().contains("proxy-authorization"),
        "the proxy-hop credential must be stripped: {head:?}"
    );
}

/// A WebSocket handshake in absolute form does not open a WebSocket: this plane relays one request
/// and one response. The handshake reaches the upstream without the `Connection: Upgrade` an
/// upgrade needs, and a `101` the upstream sends anyway reaches the client with nothing of what the
/// upstream pushes behind it. Pinned because the networking guide says so.
#[test]
fn an_absolute_form_websocket_handshake_opens_no_websocket() {
    let (addr, upstream_ca, rx) = spawn_upstream_capturing(
        b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\
          Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\nS-FIRST;",
    );
    let mut roots = RootCertStore::empty();
    roots.add(upstream_ca).unwrap();
    let upstream_cfg = Arc::new(client_tls(roots));
    let ctx = Arc::new(
        ProxyCtx::new(
            Arc::new(Ca::ephemeral().unwrap()),
            policy(&["{GET,WS} host.test:*"]),
        )
        .unwrap()
        .with_upstream(upstream_cfg)
        .with_resolver(Box::new(|_| Ok(vec![IpAddr::from([127, 0, 0, 1])]))),
    );
    let _settle = super::events::Settle(ctx.events.clone());
    let (_dir, path) = serving(ctx);
    let mut sock = connect_to(&path);
    let port = addr.port();
    sock.write_all(
        format!(
            "GET https://host.test:{port}/socket HTTP/1.1\r\nHost: host.test:{port}\r\n\
             Upgrade: websocket\r\nConnection: Upgrade\r\n\
             Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n\
             client-frame"
        )
        .as_bytes(),
    )
    .unwrap();

    let head = rx.recv_timeout(UPSTREAM_WAIT).unwrap_or_default();
    assert!(head.contains("Upgrade: websocket"), "{head:?}");
    assert!(
        !head.to_ascii_lowercase().contains("connection:"),
        "the upgrade's `Connection` does not reach the upstream: {head:?}"
    );

    // What the upstream pushes after its `101` arrives within milliseconds on a plane that relays
    // it; a second with nothing is the answer.
    sock.set_read_timeout(Some(Duration::from_millis(1500)))
        .unwrap();
    let mut got = Vec::new();
    let mut buf = [0u8; 4096];
    while let Ok(n) = sock.read(&mut buf) {
        if n == 0 {
            break;
        }
        got.extend_from_slice(&buf[..n]);
    }
    let got = String::from_utf8_lossy(&got);
    assert!(
        got.starts_with("HTTP/1.1 101") && !got.contains("S-FIRST"),
        "{got:?}"
    );
}

#[test]
fn parse_status_code_reads_a_well_formed_status_line_only() {
    // A normal status line → the code.
    assert_eq!(parse_status_code(b"HTTP/1.1 200 OK\r\n"), Some(200));
    assert_eq!(parse_status_code(b"HTTP/1.0 404 Not Found\r\n"), Some(404));
    assert_eq!(parse_status_code(b"HTTP/2 503 \r\n"), Some(503));
    // Only the first line is consulted, even when more of the head was read.
    assert_eq!(
        parse_status_code(b"HTTP/1.1 301 Moved\r\nLocation: /x\r\n"),
        Some(301)
    );
    // Not HTTP, no code, or an implausible code → None (records no status).
    assert_eq!(parse_status_code(b"garbage bytes\r\n"), None);
    assert_eq!(parse_status_code(b"ICY 200 OK\r\n"), None);
    assert_eq!(parse_status_code(b"HTTP/1.1 OK\r\n"), None);
    assert_eq!(parse_status_code(b"HTTP/1.1 999 X\r\n"), None);
    assert_eq!(parse_status_code(b""), None);
    // The reason phrase may be missing.
    assert_eq!(parse_status_code(b"HTTP/1.1 204\r\n"), Some(204));
    assert_eq!(parse_status_code(b"HTTP/1.1 204 \r\n"), Some(204));
    // The code is three digits after one SP, as a client reads it: nothing else reads as one.
    for line in [
        "HTTP/1.1 +204 X",
        "HTTP/1.1 0204 X",
        "HTTP/1.1 20 X",
        "HTTP/1.1 2040 X",
        "HTTP/1.1  204 X",
        "HTTP/1.1\t204 X",
        "HTTP/1.1\u{a0}204 X",
        "HTTP/1.1 204\u{a0}X",
        "HTTP/1.1 \u{a0}204 X",
    ] {
        let head = format!("{line}\r\nContent-Length: 5\r\n\r\n");
        assert_eq!(parse_status_code(head.as_bytes()), None, "{line:?}");
        assert!(
            matches!(
                wire::response_framing(head.as_bytes(), "GET"),
                wire::BodyFraming::Length(5)
            ),
            "{line:?} is not a bodiless status"
        );
    }
}

#[test]
fn read_response_head_stops_at_the_blank_line_and_leaves_the_body() {
    // The head ends at the blank line and NOT one byte later: the body stays in the reader, which
    // is what lets the framed relay read it without going back to the socket.
    let mut src = io::BufReader::new(io::Cursor::new(
        b"HTTP/1.1 200 OK\r\nheader: v\r\n\r\nbody".to_vec(),
    ));
    let (head, complete) = read_response_head(&mut src, HEAD_MAX);
    assert!(complete, "a terminated head must report complete");
    assert_eq!(head, b"HTTP/1.1 200 OK\r\nheader: v\r\n\r\n");
    assert_eq!(parse_status_code(&head), Some(200));
    let mut rest = Vec::new();
    src.read_to_end(&mut rest).unwrap();
    assert_eq!(rest, b"body", "the body must survive the head read");
}

#[test]
fn read_response_head_hands_back_a_head_the_upstream_cut_short() {
    // A truncated head is a truncated relay, never an error: the caller writes what arrived and
    // delimits the rest by the close. With no code token there is nothing to parse, so the event
    // simply records no status.
    let mut cut = io::BufReader::new(io::Cursor::new(b"HTTP/1.".to_vec()));
    let (head, complete) = read_response_head(&mut cut, HEAD_MAX);
    assert!(!complete, "an unterminated head must report incomplete");
    assert_eq!(head, b"HTTP/1.");
    assert_eq!(parse_status_code(&head), None);
}

/// A plane that serves one request tells the client `close` in sbx's own words, whatever the
/// upstream answered.
///
/// The cleartext and https-forward planes force `Connection: close` on the request, and a response
/// to such a request must itself say `close`. But saying so is the upstream's job, and the upstream
/// is not a party sbx trusts to do its job. Relayed untouched, the head of one that answers
/// `keep-alive` anyway would hand the cage a promise of a second request on a connection sbx closes
/// the moment the body ends, and its `Keep-Alive: timeout=` would describe the upstream's socket
/// while reading as this leg's.
#[test]
fn a_one_request_leg_states_its_own_close_over_an_upstream_that_offered_reuse() {
    let wire = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\
                 Connection: keep-alive\r\nKeep-Alive: timeout=60\r\n\r\nok";
    let mut up = io::BufReader::new(io::Cursor::new(wire.to_vec()));
    let mut client = Vec::new();
    let down = Arc::new(AtomicU64::new(0));
    let RelayedHead {
        head, persistent, ..
    } = relay_response_head(
        &mut up,
        &mut client,
        &down,
        None,
        None,
        "GET",
        &ClientLeg::Close,
    )
    .unwrap();

    let written = String::from_utf8_lossy(&client).into_owned();
    let lower = written.to_ascii_lowercase();
    assert!(
        lower.contains("connection: close"),
        "the client is told the connection ends here: {written:?}"
    );
    assert!(
        !lower.contains("keep-alive"),
        "neither the upstream's offer nor its timeout may reach this leg: {written:?}"
    );
    assert!(!persistent, "nothing may ride on a leg that was told close");
    // The head that comes back is the upstream's own bytes, so every decision downstream is read
    // off what arrived rather than off what sbx wrote.
    assert!(
        String::from_utf8_lossy(&head)
            .to_ascii_lowercase()
            .contains("keep-alive"),
        "the returned head is the one that arrived: {:?}",
        String::from_utf8_lossy(&head)
    );
    assert_eq!(
        down.load(Ordering::Relaxed),
        client.len() as u64,
        "the counter measures what crossed"
    );
}

/// A status line with no status code the grammar reads leaves neither leg reusable.
///
/// The code is what says whether a response has a body at all, so without one sbx frames the
/// message by its headers alone, while a client reading the grammar refuses the line. Each shape
/// below frames by its `Content-Length` and is offered for nothing more; the well-formed line beside
/// them still is, so what refuses them is the status code and nothing else.
#[test]
fn a_status_line_without_a_readable_code_is_not_offered_for_another_request() {
    let relayed = |status_line: &str| {
        let wire = format!("{status_line}\r\nContent-Length: 2\r\n\r\nok");
        let mut up = io::BufReader::new(io::Cursor::new(wire.into_bytes()));
        let mut client = Vec::new();
        let down = Arc::new(AtomicU64::new(0));
        let relayed = relay_response_head(
            &mut up,
            &mut client,
            &down,
            None,
            None,
            "GET",
            &ClientLeg::MayReuse {
                idle: Duration::from_secs(30),
            },
        )
        .unwrap();
        (
            relayed,
            String::from_utf8_lossy(&client).to_ascii_lowercase(),
        )
    };
    let (well_formed, _) = relayed("HTTP/1.1 200 OK");
    assert!(
        well_formed.persistent,
        "a well-formed line is offered for another request"
    );
    for status_line in [
        "HTTP/1.1",
        "HTTP/1.1 ",
        "HTTP/1.1 +20 OK",
        "HTTP/1.1 2000 OK",
    ] {
        let (head, written) = relayed(status_line);
        assert!(
            matches!(head.framing, BodyFraming::Length(2)),
            "{status_line:?}: framed by its length"
        );
        assert!(
            !head.persistent,
            "{status_line:?}: the client leg is offered for another request"
        );
        assert!(
            !response_keeps_alive(&head.head),
            "{status_line:?}: the upstream leg is parked"
        );
        assert!(
            written.contains("connection: close"),
            "{status_line:?}: the client is not told close: {written:?}"
        );
    }
}

/// A response head carrying a control byte is framed by nothing and offered for nothing.
///
/// The head crosses to the cage as it arrived, so a bare CR, a NUL or a DEL inside it is where the
/// cage's client and sbx may read two different heads: the bytes an inspected request is refused
/// for. The response is still relayed, to the close and on a leg told it ends there. A `204` has no
/// body whatever its fields say, so its framing stays empty, and what keeps its connection from
/// being offered again is the reuse decision alone.
#[test]
fn a_response_head_carrying_a_control_byte_is_neither_framed_nor_offered_again() {
    let relayed = |wire: String| {
        let mut up = io::BufReader::new(io::Cursor::new(wire.into_bytes()));
        let mut client = Vec::new();
        let down = Arc::new(AtomicU64::new(0));
        let relayed = relay_response_head(
            &mut up,
            &mut client,
            &down,
            None,
            None,
            "GET",
            &ClientLeg::MayReuse {
                idle: Duration::from_secs(30),
            },
        )
        .unwrap();
        (
            relayed,
            String::from_utf8_lossy(&client).to_ascii_lowercase(),
        )
    };
    let ok =
        |note: &str| format!("HTTP/1.1 200 OK\r\nX-Note: {note}\r\nContent-Length: 2\r\n\r\nok");
    let no_content = |note: &str| format!("HTTP/1.1 204 No Content\r\nX-Note: {note}\r\n\r\n");
    for clean in [ok("ab"), no_content("ab")] {
        let (head, _) = relayed(clean.clone());
        assert!(
            head.persistent,
            "{clean:?}: a head without one is offered for another request"
        );
    }
    for control in ['\r', '\0', '\u{7f}'] {
        let note = format!("a{control}b");
        let (head, written) = relayed(ok(&note));
        assert!(
            matches!(head.framing, BodyFraming::ToEof),
            "{note:?} in a 200: framed by a length only sbx may read"
        );
        assert!(
            !head.persistent,
            "{note:?} in a 200: the client leg is offered for another request"
        );
        assert!(
            !response_keeps_alive(&head.head),
            "{note:?} in a 200: the upstream leg is parked"
        );
        assert!(
            written.contains("connection: close"),
            "{note:?} in a 200: the client is not told close: {written:?}"
        );
        let (head, written) = relayed(no_content(&note));
        assert!(
            matches!(head.framing, BodyFraming::Empty),
            "{note:?} in a 204: a bodiless status has no body"
        );
        assert!(
            !head.persistent,
            "{note:?} in a 204: the client leg is offered for another request"
        );
        assert!(
            !response_keeps_alive(&head.head),
            "{note:?} in a 204: the upstream leg is parked"
        );
        assert!(
            written.contains("connection: close"),
            "{note:?} in a 204: the client is not told close: {written:?}"
        );
    }
}

/// The `down` byte total for `sbx net live` must equal what actually crossed to the cage — every
/// head, not just the last one. An interim `1xx` is the case that could drift: it is relayed but
/// then read past, so a counter placed only on the returned head would under-report it. Masking
/// is equal-length, so a masked head counts the same as the bytes the upstream sent.
#[test]
fn every_relayed_head_is_counted_including_an_interim_one() {
    let wire = b"HTTP/1.1 103 Early Hints\r\nLink: </s.css>\r\n\r\n\
                     HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
    for needles in [
        Vec::new(),
        vec![SecretNeedle::named("test-secret", b"</s.css>".to_vec())],
    ] {
        let mut up = io::BufReader::new(io::Cursor::new(wire.to_vec()));
        let mut client = Vec::new();
        let down = Arc::new(AtomicU64::new(0));
        let RelayedHead { head, framing, .. } = relay_response_head(
            &mut up,
            &mut client,
            &down,
            None,
            Some(&mut ResponseMask::against(&needles)),
            "GET",
            &ClientLeg::Close,
        )
        .unwrap();
        assert_eq!(
            parse_status_code(&head),
            Some(200),
            "the FINAL head is returned"
        );
        assert!(
            matches!(framing, BodyFraming::Length(2)),
            "the framing comes from the final head, not the interim one"
        );
        assert_eq!(
            down.load(Ordering::Relaxed),
            client.len() as u64,
            "the counter must equal the bytes written to the client"
        );
        // Both heads crossed, so the count covers the interim one too. The interim head is not one
        // sbx speaks about, so no `Connection` line is put on it (its `Link` value is the redaction
        // pass's business, and that replacement is the same length); the final head carries sbx's
        // own `Connection: close`, which is why the total is the wire's heads plus that line.
        assert!(
            client.starts_with(b"HTTP/1.1 103 Early Hints\r\nLink: ")
                && !client.starts_with(b"HTTP/1.1 103 Early Hints\r\nConnection:"),
            "the interim head crossed without sbx's own answer put on it: {:?}",
            String::from_utf8_lossy(&client)
        );
        let heads = wire.len() - b"ok".len();
        assert_eq!(
            down.load(Ordering::Relaxed),
            (heads + b"Connection: close\r\n".len()) as u64
        );
    }
}

/// An upstream may put interim `1xx` heads in front of its response, and each one is relayed and
/// read past. Without a ceiling on how many, an allowed but hostile upstream answers `100 Continue`
/// for as long as it likes: the relay thread never leaves this loop, and the bytes cross into the
/// cage the whole time. The read bound is already lifted by then, so nothing else stops it.
///
/// The count is what is bounded here. How long the upstream may take *between* heads is the same
/// wait a slowly streamed body gets, which this proxy deliberately does not cut short.
#[test]
fn an_upstream_that_only_sends_interim_heads_is_cut_off() {
    let mut wire = Vec::new();
    for _ in 0..64 {
        wire.extend_from_slice(b"HTTP/1.1 100 Continue\r\n\r\n");
    }
    wire.extend_from_slice(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
    let mut up = io::BufReader::new(io::Cursor::new(wire));
    let mut client = Vec::new();
    let down = Arc::new(AtomicU64::new(0));
    let relayed = relay_response_head(
        &mut up,
        &mut client,
        &down,
        None,
        None,
        "GET",
        &ClientLeg::Close,
    )
    .unwrap();
    let crossed = String::from_utf8_lossy(&client)
        .matches("100 Continue")
        .count();
    assert!(
        crossed < 64,
        "the relay must stop short of an unbounded run of interim heads, {crossed} crossed"
    );
    assert!(
        relayed.head.is_empty(),
        "past the ceiling there is no head to hand back: {:?}",
        String::from_utf8_lossy(&relayed.head)
    );
    assert!(
        matches!(relayed.no_final, Some(NoFinalHead::InterimCap)),
        "and the caller is told which refusal to answer with"
    );
}

/// The live log captures the **upstream** HTTP status for a completed L7 request (the
/// `--with-status` data). Teeth: two requests sbx permits identically (both `allow`) reach two
/// upstreams that differ ONLY in their response status — so a recorded 200 vs 404 can come only
/// from reading the real response, never from sbx's own verdict.
#[test]
fn an_allowed_request_records_the_upstream_status_code() {
    use crate::sandbox::control::{LOG_RING_CAP, LogRing, LogVerdict};
    let log = Arc::new(LogRing::new(LOG_RING_CAP));

    for response in [
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nhi".as_slice(),
        b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".as_slice(),
    ] {
        let (addr, upstream_ca, up) = spawn_upstream("upstream.test", response);
        let proxy_ca = Arc::new(Ca::ephemeral().unwrap());
        let proxy_ca_der = proxy_ca.ca_cert_der();
        let mut roots = RootCertStore::empty();
        roots.add(upstream_ca).unwrap();
        let upstream_cfg = Arc::new(client_tls(roots));
        let ctx = Arc::new(
            ProxyCtx::new(proxy_ca, policy(&["upstream.test:*"]))
                .unwrap()
                .with_upstream(upstream_cfg)
                .with_events(crate::sandbox::proxy::events::for_log(log.clone(), None))
                .unwrap()
                .with_resolver(Box::new(|_| Ok(vec![IpAddr::from([127, 0, 0, 1])]))),
        );
        let _ = through_proxy(
            ctx,
            proxy_ca_der,
            "upstream.test",
            "upstream.test",
            addr.port(),
            b"GET /p HTTP/1.1\r\nHost: upstream.test\r\nConnection: close\r\n\r\n",
        )
        .unwrap();
        up.join().unwrap();
    }

    let events = log.snapshot(None, None, false).events;
    assert_eq!(events.len(), 2, "one allow event per request: {events:?}");
    // Both are `allow` (sbx permitted both); only the captured upstream status differs.
    assert!(events.iter().all(|e| e.verdict == LogVerdict::Allow));
    assert_eq!(
        events[0].status,
        Some(200),
        "the 200 upstream response is captured"
    );
    assert_eq!(
        events[1].status,
        Some(404),
        "the 404 is captured — distinct from sbx's allow verdict"
    );
}

/// Reading the head must not eat the response: the buffered reader that reads the head pulls
/// body bytes off the socket with it, and the body relay has to continue from THAT reader. A
/// body larger than one pump chunk forces the relay well past whatever the head read buffered,
/// so a mis-wired seam shows up as a short or corrupt body. Teeth: the whole body arrives
/// byte-identical AND the status is still captured off the front of the same stream. A tiny-body
/// test cannot see this — the entire response fits in the buffer, so the seam is never crossed.
#[test]
fn a_large_response_body_relays_intact_past_the_head_read() {
    use crate::sandbox::control::{LOG_RING_CAP, LogRing};
    // Larger than one pump chunk, so the relay must read well past what the head read buffered.
    // Derived from the chunk constant rather than written as a literal, so growing the chunk
    // cannot quietly cost this test its teeth. A leaked static slice satisfies `spawn_upstream`.
    let body = vec![b'x'; RELAY_CHUNK * 2 + 1_000];
    let mut resp =
        format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", body.len()).into_bytes();
    resp.extend_from_slice(&body);
    let resp: &'static [u8] = Box::leak(resp.into_boxed_slice());

    let (addr, upstream_ca, up) = spawn_upstream("upstream.test", resp);
    let proxy_ca = Arc::new(Ca::ephemeral().unwrap());
    let proxy_ca_der = proxy_ca.ca_cert_der();
    let mut roots = RootCertStore::empty();
    roots.add(upstream_ca).unwrap();
    let upstream_cfg = Arc::new(client_tls(roots));
    let log = Arc::new(LogRing::new(LOG_RING_CAP));
    let ctx = Arc::new(
        ProxyCtx::new(proxy_ca, policy(&["upstream.test:*"]))
            .unwrap()
            .with_upstream(upstream_cfg)
            .with_events(crate::sandbox::proxy::events::for_log(log.clone(), None))
            .unwrap()
            .with_resolver(Box::new(|_| Ok(vec![IpAddr::from([127, 0, 0, 1])]))),
    );
    let got = through_proxy(
        ctx,
        proxy_ca_der,
        "upstream.test",
        "upstream.test",
        addr.port(),
        b"GET /p HTTP/1.1\r\nHost: upstream.test\r\nConnection: close\r\n\r\n",
    )
    .unwrap();
    up.join().unwrap();

    // The whole body survived the head-read seam, byte-identical.
    let sep = got
        .find("\r\n\r\n")
        .expect("the relayed response has a head/body separator");
    let relayed_body = &got[sep + 4..];
    assert_eq!(
        relayed_body.len(),
        RELAY_CHUNK * 2 + 1_000,
        "the whole body relayed intact"
    );
    assert!(
        relayed_body.bytes().all(|b| b == b'x'),
        "the body bytes are unaltered across the head-read seam"
    );
    // …and the status was still read off the front of that same stream.
    assert_eq!(log.snapshot(None, None, false).events[0].status, Some(200));
}

/// A one-shot loopback TLS upstream that sends `response` and then, instead of closing, **holds
/// the connection open** for as long as the test allows. Every relay in this file otherwise ends
/// on the upstream's EOF, so nothing here could tell "the proxy knew where the message ended"
/// apart from "the upstream happened to close". This upstream removes that confound: a relay
/// that finishes against it finished because the framing said so.
fn spawn_upstream_that_never_closes(
    response: &'static [u8],
) -> (
    SocketAddr,
    CertificateDer<'static>,
    Arc<std::sync::atomic::AtomicBool>,
) {
    let ca = Arc::new(Ca::ephemeral().unwrap());
    let ca_der = ca.ca_cert_der();
    let server_config = Arc::new(server_tls(ca));
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let release = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let held = release.clone();
    thread::spawn(move || {
        let Some(sock) = accept_one(&listener) else {
            return;
        };
        let Ok(conn) = ServerConnection::new(server_config) else {
            return;
        };
        answer_and_hold(StreamOwned::new(conn, sock), response, &held);
    });
    (addr, ca_der, release)
}

/// [`spawn_upstream_that_never_closes`], in the clear.
fn spawn_plain_upstream_that_never_closes(
    response: &'static [u8],
) -> (SocketAddr, Arc<std::sync::atomic::AtomicBool>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let release = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let held = release.clone();
    thread::spawn(move || {
        if let Some(sock) = accept_one(&listener) {
            answer_and_hold(sock, response, &held);
        }
    });
    (addr, release)
}

/// Read one request head off `stream`, answer `response`, and keep the connection open until
/// `release` is set, which a test does once it has its answer.
fn answer_and_hold(
    mut stream: impl Read + Write,
    response: &[u8],
    release: &std::sync::atomic::AtomicBool,
) {
    if !matches!(read_head_until_blank(&mut stream), Ok(head) if head.ends_with("\r\n\r\n")) {
        return;
    }
    let _ = stream.write_all(response);
    let _ = stream.flush();
    while !release.load(Ordering::Relaxed) {
        thread::sleep(Duration::from_millis(5));
    }
}

/// Run one request against an upstream that never closes, and require the relay to finish anyway.
/// Returns the relayed response. Panics with a clear message on the failure this guards: a proxy
/// that does not know where the message ends waits forever on a socket that will never EOF.
fn through_non_closing_upstream(response: &'static [u8], request: &'static [u8]) -> String {
    let (addr, upstream_ca, release) = spawn_upstream_that_never_closes(response);
    let proxy_ca = Arc::new(Ca::ephemeral().unwrap());
    let proxy_ca_der = proxy_ca.ca_cert_der();
    let mut roots = RootCertStore::empty();
    roots.add(upstream_ca).unwrap();
    let upstream_cfg = Arc::new(client_tls(roots));
    let ctx = Arc::new(
        ProxyCtx::new(proxy_ca, policy(&["upstream.test:*"]))
            .unwrap()
            .with_upstream(upstream_cfg)
            .with_resolver(Box::new(|_| Ok(vec![IpAddr::from([127, 0, 0, 1])]))),
    );
    let port = addr.port();
    let (tx, rx) = std::sync::mpsc::channel();
    thread::spawn(move || {
        let got = through_proxy(
            ctx,
            proxy_ca_der,
            "upstream.test",
            "upstream.test",
            port,
            request,
        );
        let _ = tx.send(got);
    });
    let got = rx.recv_timeout(UPSTREAM_WAIT);
    release.store(true, Ordering::Relaxed);
    got.expect("the relay must end at the end of the message, not wait for the upstream to close")
        .expect("the relay failed")
}

/// The headline of response framing: the relay ends where the **message** ends, not where the
/// socket does. Every other relay test in this file is satisfied by an upstream that closes, so
/// none of them can tell the two apart. Here the upstream deliberately never closes, so a proxy
/// that still delimits by EOF hangs and the test times out.
#[test]
fn a_content_length_response_ends_without_waiting_for_the_upstream_to_close() {
    let got = through_non_closing_upstream(
        b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello",
        b"GET /p HTTP/1.1\r\nHost: upstream.test\r\n\r\n",
    );
    assert!(got.contains("200 OK"), "{got:?}");
    assert!(got.ends_with("hello"), "the whole body arrived: {got:?}");
}

/// The trap that makes framing worth doing carefully: a `304` (and a `204`, and any response to
/// `HEAD`) routinely carries a `Content-Length` describing the entity that *would* have been
/// sent. A proxy that believes that length waits forever for a body the server will never send —
/// and conditional GETs against a binary cache produce this shape constantly. The status wins.
#[test]
fn a_304_with_a_content_length_ends_at_its_head() {
    let got = through_non_closing_upstream(
        b"HTTP/1.1 304 Not Modified\r\nContent-Length: 4096\r\nETag: \"v1\"\r\n\r\n",
        b"GET /p HTTP/1.1\r\nHost: upstream.test\r\nIf-None-Match: \"v1\"\r\n\r\n",
    );
    assert!(got.contains("304 Not Modified"), "{got:?}");
    assert!(
        got.ends_with("\r\n\r\n"),
        "nothing follows the head: {got:?}"
    );
}

/// A response to `HEAD` is bodiless whatever its head declares — the length describes the body a
/// `GET` would have returned. The method is what decides, so the framing has to be told it, and
/// each of the two absolute-form planes tells it separately.
///
/// Those planes serve one request and close, so a client reading to the close waits as long as the
/// proxy does. A tunnel stays open instead and its client stops reading at the head by itself: what
/// tells a proxy still waiting there is the next request on that tunnel, which
/// [`a_tunnel_survives_a_chunked_and_a_bodiless_response`] sends.
#[test]
fn a_forwarded_head_response_ends_at_its_head_despite_its_declared_length() {
    const DECLARED: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 4096\r\n\r\n";
    for scheme in ["https", "http"] {
        let mut roots = RootCertStore::empty();
        let (addr, release) = if scheme == "https" {
            let (addr, upstream_ca, release) = spawn_upstream_that_never_closes(DECLARED);
            roots.add(upstream_ca).unwrap();
            (addr, release)
        } else {
            spawn_plain_upstream_that_never_closes(DECLARED)
        };
        let port = addr.port();
        let clear = format!("http://upstream.test:{port}");
        let ctx = ProxyCtx::new(
            Arc::new(Ca::ephemeral().unwrap()),
            policy(&["upstream.test:*", &clear]),
        )
        .unwrap()
        .with_upstream(Arc::new(client_tls(roots)))
        .with_resolver(Box::new(|_| Ok(vec![IpAddr::from([127, 0, 0, 1])])));
        let request = format!(
            "HEAD {scheme}://upstream.test:{port}/p HTTP/1.1\r\nHost: upstream.test:{port}\r\n\r\n"
        );
        let got = through_cleartext(Arc::new(ctx), request.as_bytes());
        release.store(true, Ordering::Relaxed);
        let got = got.expect("the relay ends at the head, with the upstream still open");
        assert!(got.contains("200 OK"), "{scheme}: {got:?}");
        assert!(
            got.ends_with("\r\n\r\n"),
            "{scheme}: nothing follows the head: {got:?}"
        );
    }
}

/// A chunked response ends at its terminal chunk, and reaches the cage **verbatim** — size lines,
/// CRLFs and trailers included. The proxy learns where the body ends without rewriting a byte.
#[test]
fn a_chunked_response_ends_at_its_terminal_chunk_and_arrives_verbatim() {
    let got = through_non_closing_upstream(
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n3\r\n mo\r\n0\r\n\r\n",
        b"GET /p HTTP/1.1\r\nHost: upstream.test\r\n\r\n",
    );
    let sep = got.find("\r\n\r\n").expect("head/body separator");
    assert_eq!(
        &got[sep + 4..],
        "5\r\nhello\r\n3\r\n mo\r\n0\r\n\r\n",
        "the chunked body must reach the cage byte-identical: {got:?}"
    );
}

/// An interim `1xx` is a complete message of its own that the real response follows. `103 Early
/// Hints` is emitted by real CDNs, so the head read has to loop past it rather than mistake it
/// for the response — and both heads still reach the cage, which is what the client expects.
#[test]
fn an_interim_1xx_is_relayed_and_the_real_response_is_framed_after_it() {
    let got = through_non_closing_upstream(
        b"HTTP/1.1 103 Early Hints\r\nLink: </s.css>; rel=preload\r\n\r\n\
              HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello",
        b"GET /p HTTP/1.1\r\nHost: upstream.test\r\n\r\n",
    );
    assert!(
        got.contains("103 Early Hints"),
        "the hint reaches the client: {got:?}"
    );
    assert!(
        got.contains("200 OK"),
        "the real response follows it: {got:?}"
    );
    assert!(
        got.ends_with("hello"),
        "the body is framed off the FINAL head, not the interim one: {got:?}"
    );
}

/// The framing decides how long to read, never what to forward: a head this proxy cannot delimit
/// falls back to relaying until the upstream closes. Teeth: the upstream declares BOTH framings
/// (the classic desync ambiguity) and then closes, and the body still arrives whole rather than
/// being cut or refused. The body is longer than the length beside it, so neither framing would
/// have let it all through.
#[test]
fn an_ambiguously_framed_response_still_relays_whole() {
    let (addr, upstream_ca, up) = spawn_upstream(
        "upstream.test",
        b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\nhello, world",
    );
    let proxy_ca = Arc::new(Ca::ephemeral().unwrap());
    let proxy_ca_der = proxy_ca.ca_cert_der();
    let mut roots = RootCertStore::empty();
    roots.add(upstream_ca).unwrap();
    let upstream_cfg = Arc::new(client_tls(roots));
    let ctx = Arc::new(
        ProxyCtx::new(proxy_ca, policy(&["upstream.test:*"]))
            .unwrap()
            .with_upstream(upstream_cfg)
            .with_resolver(Box::new(|_| Ok(vec![IpAddr::from([127, 0, 0, 1])]))),
    );
    let got = through_proxy(
        ctx,
        proxy_ca_der,
        "upstream.test",
        "upstream.test",
        addr.port(),
        b"GET /p HTTP/1.1\r\nHost: upstream.test\r\n\r\n",
    )
    .unwrap();
    up.join().unwrap();
    assert!(
        got.ends_with("\r\n\r\nhello, world"),
        "the body relays whole: {got:?}"
    );
}

/// What a keep-alive upstream reports back: how many TCP connections it had to accept, the request
/// heads and bodies it served, in order, and how many requests it met with a reset.
#[derive(Clone, Default)]
struct UpstreamWitness {
    accepted: Arc<AtomicUsize>,
    heads: Arc<std::sync::Mutex<Vec<String>>>,
    bodies: Arc<std::sync::Mutex<Vec<Vec<u8>>>>,
    dropped: Arc<AtomicUsize>,
}

impl UpstreamWitness {
    fn connections(&self) -> usize {
        self.accepted.load(Ordering::Relaxed)
    }

    fn heads(&self) -> Vec<String> {
        self.heads.lock().unwrap().clone()
    }

    /// The body each request in [`heads`](Self::heads) declared, empty for one that did not arrive
    /// whole.
    fn bodies(&self) -> Vec<Vec<u8>> {
        self.bodies.lock().unwrap().clone()
    }

    /// The requests that reached a connection this upstream then left without answering them.
    fn dropped(&self) -> usize {
        self.dropped.load(Ordering::SeqCst)
    }

    /// Read the next request off `tls` and record it, or `false` once the connection carries no
    /// more of them. A byte at a time, so nothing of a following request is taken in with its head.
    ///
    /// The body is read rather than left for the next turn, which would find it in front of the
    /// next head. Only that read is bounded: the connection may then wait for its next request as
    /// long as a test leaves it parked.
    fn read_request(&self, tls: &mut StreamOwned<ServerConnection, std::net::TcpStream>) -> bool {
        let mut head = Vec::new();
        let mut one = [0u8; 1];
        while !head.ends_with(b"\r\n\r\n") {
            match tls.read(&mut one) {
                Ok(0) | Err(_) => return false,
                Ok(_) => head.push(one[0]),
            }
        }
        let head = String::from_utf8_lossy(&head).into_owned();
        self.heads.lock().unwrap().push(head.clone());
        let _ = tls.sock.set_read_timeout(Some(DECLARED_BODY_WAIT));
        let body = read_declared_body(tls, &head);
        let _ = tls.sock.set_read_timeout(None);
        self.bodies.lock().unwrap().push(body);
        true
    }
}

/// A loopback TLS "upstream" that keeps its connections open: it serves request after request on
/// the same connection, replying `response` to each, and accepts as many connections as it is
/// given. The returned counter is the figure the reuse tests turn on — how many TCP connections
/// it had to accept to serve them all.
fn spawn_keepalive_upstream(
    response: &'static [u8],
) -> (SocketAddr, CertificateDer<'static>, UpstreamWitness) {
    spawn_keepalive_upstream_with(response, false)
}

/// [`spawn_keepalive_upstream`], each response written in one socket write with the first half of
/// one more TLS record behind it when `trailing_half_record` is set: what a proxy reading the end
/// of the response takes in with it, and whose rest never comes.
fn spawn_keepalive_upstream_with(
    response: &'static [u8],
    trailing_half_record: bool,
) -> (SocketAddr, CertificateDer<'static>, UpstreamWitness) {
    let ca = Arc::new(Ca::ephemeral().unwrap());
    let ca_der = ca.ca_cert_der();
    let server_config = Arc::new(server_tls(ca));
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let witness = UpstreamWitness::default();
    let seen = witness.clone();
    thread::spawn(move || {
        while let Ok((sock, _)) = listener.accept() {
            seen.accepted.fetch_add(1, Ordering::Relaxed);
            let config = server_config.clone();
            let seen = seen.clone();
            thread::spawn(move || {
                let Ok(conn) = ServerConnection::new(config) else {
                    return;
                };
                let mut tls = StreamOwned::new(conn, sock);
                while seen.read_request(&mut tls) {
                    if trailing_half_record {
                        let mut bytes = Vec::new();
                        let mut next = Vec::new();
                        let sealed = tls.conn.writer().write_all(response).is_ok()
                            && tls.conn.write_tls(&mut bytes).is_ok()
                            && tls.conn.writer().write_all(b"UNSOLICITED").is_ok()
                            && tls.conn.write_tls(&mut next).is_ok();
                        bytes.extend_from_slice(&next[..next.len() / 2]);
                        if !sealed || tls.sock.write_all(&bytes).is_err() {
                            return;
                        }
                    } else if tls.write_all(response).is_err() || tls.flush().is_err() {
                        return;
                    }
                }
            });
        }
    });
    (addr, ca_der, witness)
}

/// Drive several HTTPS requests through **one** proxy instance, one client connection each — the
/// shape the cage's forwarder produces. A single `ProxyCtx` serves them all, which is what lets a
/// connection one request leaves behind be found by the next. Each response is read to the
/// client-side end of stream before the following request starts, so what the proxy did with its
/// upstream connection has already happened by then.
fn through_proxy_repeatedly(
    ctx: Arc<ProxyCtx>,
    proxy_ca: CertificateDer<'static>,
    connect_host: &str,
    connect_port: u16,
    requests: &[&[u8]],
) -> io::Result<Vec<String>> {
    let _settle = super::events::Settle(ctx.events.clone());
    let (_dir, path) = serving(ctx);
    let mut roots = RootCertStore::empty();
    roots.add(proxy_ca).unwrap();
    let client_config = Arc::new(client_tls(roots));
    let mut out = Vec::new();
    for request in requests {
        let mut sock = connect_to(&path);
        write!(
            sock,
            "CONNECT {connect_host}:{connect_port} HTTP/1.1\r\n\r\n"
        )
        .unwrap();
        sock.flush().unwrap();
        let established = read_head_until_blank(&mut sock)?;
        assert!(
            established.contains("200 Connection established"),
            "CONNECT not accepted: {established:?}"
        );
        let name = ServerName::try_from(connect_host.to_string()).unwrap();
        let conn = ClientConnection::new(client_config.clone(), name).map_err(io::Error::other)?;
        let mut tls = StreamOwned::new(conn, sock);
        tls.write_all(request)?;
        tls.flush().ok();
        // What the proxy sends past the message it framed is part of what this returns, as it is
        // for [`through_listening_proxy`]: a byte relayed too many shows in the response.
        let mut resp = {
            let mut br = BufReader::new(&mut tls);
            let mut text = read_one_response(&mut br, request)?.text;
            text.push_str(&String::from_utf8_lossy(br.buffer()));
            text
        };
        // Then finish with the tunnel and wait for the proxy to let it go. Each request here is
        // meant to arrive on a connection of its own, and the wait is also what orders the run: the
        // upstream is back in the pool before the next request goes looking for it.
        resp.push_str(&String::from_utf8_lossy(&close_and_drain(&mut tls)));
        out.push(resp);
    }
    Ok(out)
}

/// A context for the reuse tests: allows `upstream.test` on any port, resolves it to loopback,
/// validates against the upstream's own CA, and reuses connections when `pool` is set.
fn reuse_ctx(
    upstream_ca: CertificateDer<'static>,
    pool: bool,
    injections: Vec<HeaderInjection>,
) -> (Arc<ProxyCtx>, CertificateDer<'static>) {
    reuse_ctx_allowing(upstream_ca, pool, injections, &["upstream.test:*"])
}

/// [`reuse_ctx`] with the allowlist spelled out, for a test that needs one request through the
/// tunnel to pass the verdict and another to fail it.
fn reuse_ctx_allowing(
    upstream_ca: CertificateDer<'static>,
    pool: bool,
    injections: Vec<HeaderInjection>,
    entries: &[&str],
) -> (Arc<ProxyCtx>, CertificateDer<'static>) {
    reuse_ctx_trusting(vec![upstream_ca], pool, injections, entries)
}

/// [`reuse_ctx_allowing`] for a test with several upstreams, each under an authority of its own.
fn reuse_ctx_trusting(
    upstream_cas: Vec<CertificateDer<'static>>,
    pool: bool,
    injections: Vec<HeaderInjection>,
    entries: &[&str],
) -> (Arc<ProxyCtx>, CertificateDer<'static>) {
    let proxy_ca = Arc::new(Ca::ephemeral().unwrap());
    let proxy_ca_der = proxy_ca.ca_cert_der();
    let mut roots = RootCertStore::empty();
    for ca in upstream_cas {
        roots.add(ca).unwrap();
    }
    let upstream_cfg = Arc::new(client_tls(roots));
    let ctx = ProxyCtx::new(proxy_ca, policy(entries).with_pool(pool))
        .unwrap()
        .with_upstream(upstream_cfg)
        .with_resolver(Box::new(|_| Ok(vec![IpAddr::from([127, 0, 0, 1])])));
    let ctx = if injections.is_empty() {
        ctx
    } else {
        ctx.with_injections(injections)
    };
    (Arc::new(ctx), proxy_ca_der)
}

/// A parked connection is offered to the host and the port it was opened to, and to no other: a
/// request that took one of another host would send it, cookies and all, to that one. In the tunnel
/// and in absolute form.
#[test]
fn a_parked_connection_is_offered_to_its_own_host_and_port_alone() {
    const OK: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
    for absolute in [false, true] {
        let (one, one_ca, at_one) = spawn_keepalive_upstream(OK);
        let (two, two_ca, at_two) = spawn_keepalive_upstream(OK);
        let (ctx, proxy_ca) = reuse_ctx_trusting(
            vec![one_ca, two_ca],
            true,
            Vec::new(),
            &["one.test:*", "two.test:*"],
        );
        let asks = |host: &str, port: u16| {
            let ctx = Arc::clone(&ctx);
            let answer = match absolute {
                true => {
                    let request = format!(
                        "GET https://{host}:{port}/ HTTP/1.1\r\nHost: {host}:{port}\r\n\r\n"
                    );
                    through_cleartext(ctx, request.as_bytes()).unwrap()
                }
                false => {
                    let request = format!("GET / HTTP/1.1\r\nHost: {host}:{port}\r\n\r\n");
                    let requests = [request.as_bytes()];
                    through_proxy_repeatedly(ctx, proxy_ca.clone(), host, port, &requests)
                        .unwrap()
                        .remove(0)
                }
            };
            assert!(answer.starts_with("HTTP/1.1 200"), "{answer:?}");
        };
        let form = if absolute { "absolute form" } else { "tunnel" };

        asks("one.test", one.port());
        asks("one.test", one.port());
        assert_eq!(at_one.connections(), 1, "{form}: the control is reused");
        asks("two.test", one.port());
        assert_eq!(
            at_one.connections(),
            2,
            "{form}: another host opens its own"
        );
        asks("one.test", two.port());
        assert_eq!(
            (at_one.heads().len(), at_two.heads().len()),
            (3, 1),
            "{form}: another port is another service"
        );
    }
}

/// An upstream that serves one request, waits for its connection to be parked, then destroys it
/// with a reset rather than a clean shutdown. `SO_LINGER` at zero is what turns the close into a
/// `RST`: the shape a peer produces when it tears a connection down rather than closing it, and
/// the one a `read` probe cannot always see coming.
fn spawn_upstream_that_resets_after_one(
    response: &'static [u8],
) -> (SocketAddr, CertificateDer<'static>, UpstreamWitness) {
    spawn_upstream_gone_after_one(response, Goodbye::Reset)
}

/// How an upstream leaves a connection whose next request it does not answer.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Goodbye {
    /// With a reset.
    Reset,
    /// With TLS's own notice that it closes, and the close.
    Notice,
    /// The same, behind a record that belongs to the session and holds no answer.
    KeyUpdateThenNotice,
}

/// [`spawn_upstream_that_resets_after_one`], whose first connection is left with `goodbye`.
fn spawn_upstream_gone_after_one(
    response: &'static [u8],
    goodbye: Goodbye,
) -> (SocketAddr, CertificateDer<'static>, UpstreamWitness) {
    use std::os::unix::io::AsRawFd;
    let ca = Arc::new(Ca::ephemeral().unwrap());
    let ca_der = ca.ca_cert_der();
    let server_config = Arc::new(server_tls(ca));
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let witness = UpstreamWitness::default();
    let seen = witness.clone();
    thread::spawn(move || {
        let mut nth = 0usize;
        while let Ok((sock, _)) = listener.accept() {
            seen.accepted.fetch_add(1, Ordering::Relaxed);
            nth += 1;
            let config = server_config.clone();
            let seen = seen.clone();
            thread::spawn(move || {
                let Ok(conn) = ServerConnection::new(config) else {
                    return;
                };
                let mut tls = StreamOwned::new(conn, sock);
                while seen.read_request(&mut tls) {
                    if tls.write_all(response).is_err() || tls.flush().is_err() {
                        return;
                    }
                    // Only the first connection is destroyed, so the retry has somewhere to go.
                    //
                    // Two things have to be true before the reset, and each has its own wait. The
                    // response above must reach the client: `SO_LINGER 0` discards whatever is
                    // still in the send buffer, so a reset that raced it would fail the *first*
                    // request rather than the second. And the next request must already be on the
                    // wire: a reset that lands before it is written leaves a connection the pool's
                    // checkout probe simply discards, which is a different branch from the one
                    // these tests are about — the POST would go out on a fresh connection and be
                    // answered instead of refused.
                    //
                    // The second wait is a *peek*, so it is a fact rather than a guess. A fixed
                    // stretch of wall clock would decide which branch runs by whichever of the
                    // proxy and this thread the scheduler happens to reach first.
                    if nth == 1 {
                        thread::sleep(Duration::from_millis(80));
                        // A bound so a proxy that never sends again ends this thread rather than
                        // holding it for the life of the run; the timeout lands on the same reset.
                        let _ = tls.sock.set_read_timeout(Some(Duration::from_secs(30)));
                        let mut next = [0u8; 1];
                        if matches!(tls.sock.peek(&mut next), Ok(1)) {
                            seen.dropped.fetch_add(1, Ordering::SeqCst);
                        }
                        if goodbye != Goodbye::Reset {
                            if goodbye == Goodbye::KeyUpdateThenNotice {
                                tls.conn.refresh_traffic_keys().unwrap();
                            }
                            tls.conn.send_close_notify();
                            while tls.conn.wants_write() {
                                if tls.conn.write_tls(&mut tls.sock).is_err() {
                                    return;
                                }
                            }
                            // The request is read, unanswered, because closing over it would send a
                            // reset instead.
                            let _ = tls.sock.shutdown(std::net::Shutdown::Write);
                            let _ = io::copy(&mut tls.sock, &mut io::sink());
                            return;
                        }
                        let linger = libc::linger {
                            l_onoff: 1,
                            l_linger: 0,
                        };
                        unsafe {
                            libc::setsockopt(
                                tls.sock.as_raw_fd(),
                                libc::SOL_SOCKET,
                                libc::SO_LINGER,
                                std::ptr::addr_of!(linger).cast(),
                                std::mem::size_of::<libc::linger>() as libc::socklen_t,
                            );
                        }
                        return;
                    }
                }
            });
        }
    });
    (addr, ca_der, witness)
}

/// A parked connection the far side destroyed must never cost the request that finds it. Two guards
/// stand between the two: the probe at checkout, and, when the close arrives as a reset the probe
/// did not see, a retry on a fresh connection, whether the write fails or the connection takes the
/// request and answers nothing.
///
/// The upstream resets only when the next request is on the wire, so the case played here is the
/// last one: the request is taken and nothing answers it. A reset landing between the probe and the
/// write is a microsecond race no harness here can schedule, and forcing it would mean a switch in
/// the serving path that every other test in this binary runs concurrently with. What this pins is
/// the invariant, not which guard keeps it: a destroyed parked connection is never what the cage
/// sees.
#[test]
fn a_parked_connection_the_upstream_reset_does_not_fail_the_next_request() {
    let (addr, upstream_ca, upstream) =
        spawn_upstream_that_resets_after_one(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello");
    let (ctx, proxy_ca_der) = reuse_ctx(upstream_ca, true, vec![]);
    let got = through_proxy_repeatedly(
        ctx,
        proxy_ca_der,
        "upstream.test",
        addr.port(),
        &[
            b"GET /one HTTP/1.1\r\nHost: upstream.test\r\n\r\n",
            b"GET /two HTTP/1.1\r\nHost: upstream.test\r\n\r\n",
        ],
    )
    .unwrap();
    for resp in &got {
        assert!(
            resp.ends_with("hello"),
            "a destroyed parked connection must not reach the cage as a failure: {resp:?}"
        );
    }
    assert_eq!(
        upstream.connections(),
        2,
        "the second request cannot have ridden the connection that was reset"
    );
}

/// The retry cannot tell a server that never saw the request from one that took it and died
/// before answering. For a `GET` the distinction does not matter. For a `POST` it decides
/// whether an effect lands once or twice, so that request is not sent again: it gets the `502`,
/// and the client keeps a decision only the client can make.
///
/// The upstream here stops reading after the first request, so the second one always finds a
/// connection that will not answer — no race to schedule, and removing the method check turns
/// this red (the `POST` would be replayed on a second connection and answered).
#[test]
fn a_post_that_loses_its_reused_connection_is_refused_rather_than_sent_again() {
    let (addr, upstream_ca, upstream) =
        spawn_upstream_that_resets_after_one(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello");
    let (ctx, proxy_ca_der) = reuse_ctx(upstream_ca, true, vec![]);
    let got = through_proxy_repeatedly(
        ctx,
        proxy_ca_der,
        "upstream.test",
        addr.port(),
        &[
            b"GET /one HTTP/1.1\r\nHost: upstream.test\r\n\r\n",
            b"POST /two HTTP/1.1\r\nHost: upstream.test\r\nContent-Length: 0\r\n\r\n",
        ],
    )
    .unwrap();
    assert!(
        got[0].ends_with("hello"),
        "the first request is served normally: {:?}",
        got[0]
    );
    assert!(
        got[1].contains("502 Bad Gateway") && got[1].contains("upstream-closed"),
        "the POST must be refused, naming what happened: {:?}",
        got[1]
    );
    assert_eq!(
        upstream.connections(),
        1,
        "and it must not have been sent a second time on a fresh connection"
    );
}

/// A server that closes a kept connection just as a request reaches it says so in TLS before it
/// does, and may have said something else of the session's: neither is an answer. The request is
/// sent again where its method allows it and refused where it does not, on both planes that keep
/// connections.
#[test]
fn a_kept_connection_closed_with_tlss_own_notice_is_not_taken_for_an_answer() {
    for way in [Way::Tunnel, Way::Absolute] {
        for goodbye in [Goodbye::Notice, Goodbye::KeyUpdateThenNotice] {
            for (method, sent_again) in [("GET", true), ("POST", false)] {
                let case = format!("{way:?}, {goodbye:?}, {method}");
                let (addr, upstream_ca, upstream) = spawn_upstream_gone_after_one(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello",
                    goodbye,
                );
                let (ctx, proxy_ca) = reuse_ctx(upstream_ca, true, vec![]);
                let port = addr.port();
                let request = format!(
                    "{method} /x HTTP/1.1\r\nHost: upstream.test:{port}\r\n\
                     Content-Length: 0\r\nConnection: close\r\n\r\n"
                );
                let got = [(); 2].map(|()| {
                    let (ctx, proxy_ca) = (Arc::clone(&ctx), proxy_ca.clone());
                    way.asks(ctx, proxy_ca, "upstream.test", port, request.as_bytes())
                });
                assert!(got[0].ends_with("hello"), "{case}: {:?}", got[0]);
                assert_eq!(upstream.dropped(), 1, "{case}: the connection was taken");
                let (told, connections) = match sent_again {
                    true => ("hello", 2),
                    false => ("not safe to send a second time", 1),
                };
                assert!(got[1].contains(told), "{case}: {:?}", got[1]);
                assert_eq!(upstream.connections(), connections, "{case}");
            }
        }
    }
}

/// A host whose first address does not answer is reached at its second, with the guard on both.
///
/// A caller that composed only the *first* permitted address would answer
/// `502 upstream-unreachable` for a multi-homed name whose first A record is out of service — where
/// an ordinary client, which walks the address list, connects. The walk is not a second chance at
/// the guard: the list it walks is the list the guard passed, so an address it refused is not in it
/// and cannot be tried.
#[test]
fn a_host_whose_first_address_refuses_is_reached_at_its_second() {
    let ((addr, upstream_ca, _upstream), _refusing) =
        beside(&[[127, 0, 0, 2]], hello_upstream, refusing_at);
    let (ctx, proxy_ca_der) = reuse_ctx(upstream_ca, false, vec![]);
    // The first dial is refused at once, 127.0.0.2 being held for that; the upstream is on
    // 127.0.0.1. Both pass the guard — the deciding rule names the exact host, which is what opens
    // a private address to it at all — so the test measures the walk and not the guard.
    let ctx = Arc::new(
        Arc::try_unwrap(ctx)
            .unwrap_or_else(|_| panic!("the context is not shared yet"))
            .with_resolver(Box::new(|_| {
                Ok(vec![
                    IpAddr::from([127, 0, 0, 2]),
                    IpAddr::from([127, 0, 0, 1]),
                ])
            })),
    );
    let got = through_proxy(
        ctx,
        proxy_ca_der,
        "upstream.test",
        "upstream.test",
        addr.port(),
        b"GET /one HTTP/1.1\r\nHost: upstream.test\r\n\r\n",
    )
    .unwrap();
    assert!(
        got.ends_with("hello"),
        "the second address answers where the first would not: {got:?}"
    );
}

/// Start `upstream`, then on each of `ips` a listener on the upstream's port that accepts TCP and
/// answers with bytes no TLS client accepts, so a handshake with it fails after the connection
/// succeeded. Returns what `upstream` built and, per address, a count of what it accepted.
///
/// `upstream` returns its value and the port it serves on, and is run again until that port is
/// free on every one of `ips` ([`beside`]).
pub(super) fn refusing_tls_beside<T>(
    ips: &[[u8; 4]],
    upstream: impl FnMut() -> (T, u16),
) -> (T, Vec<Arc<AtomicUsize>>) {
    let (built, listeners) = beside(ips, upstream, |ip, port| {
        TcpListener::bind((IpAddr::from(ip), port))
    });
    let counts = listeners
        .into_iter()
        .map(|listener| {
            let accepted = Arc::new(AtomicUsize::new(0));
            let counter = accepted.clone();
            thread::spawn(move || {
                while let Ok((mut sock, _)) = listener.accept() {
                    counter.fetch_add(1, Ordering::SeqCst);
                    let _ = sock.write_all(b"HTTP/1.1 400 Not TLS\r\n\r\n");
                }
            });
            accepted
        })
        .collect();
    (built, counts)
}

/// A [`spawn_keepalive_upstream`] that says hello, and the port it serves on.
fn hello_upstream() -> ((SocketAddr, CertificateDer<'static>, UpstreamWitness), u16) {
    let up = spawn_keepalive_upstream(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello");
    let port = up.0.port();
    (up, port)
}

#[test]
fn a_refusing_listener_waits_for_a_port_free_on_its_own_address() {
    // The first port offered is already held on 127.0.0.2, as a neighbouring test's socket can hold
    // it: the helper must start the upstream again rather than fail on `AddrInUse`. The next one is
    // chosen free on 127.0.0.2 itself, where the helper binds it: a port chosen on 127.0.0.1 can be
    // held on 127.0.0.2 by that same neighbour, and would be passed over too.
    let taken = TcpListener::bind("127.0.0.2:0").unwrap();
    let taken_port = taken.local_addr().unwrap().port();
    let mut offered = Vec::new();
    let (port, counts) = refusing_tls_beside(&[[127, 0, 0, 2]], || {
        let port = if offered.is_empty() {
            taken_port
        } else {
            TcpListener::bind("127.0.0.2:0")
                .unwrap()
                .local_addr()
                .unwrap()
                .port()
        };
        offered.push(port);
        (port, port)
    });
    assert_eq!(
        offered.len(),
        2,
        "the held port is passed over once: {offered:?}"
    );
    assert_ne!(port, taken_port);
    assert_eq!(counts.len(), 1);
    std::net::TcpStream::connect(("127.0.0.2", port)).unwrap();
    drop(taken);
}

/// [`reuse_ctx`] resolving `upstream.test` to `ips`, in that order.
fn ctx_resolving_to(
    upstream_ca: CertificateDer<'static>,
    ips: Vec<IpAddr>,
) -> (Arc<ProxyCtx>, CertificateDer<'static>) {
    let (ctx, proxy_ca_der) = reuse_ctx(upstream_ca, false, vec![]);
    let ctx = Arc::try_unwrap(ctx)
        .unwrap_or_else(|_| panic!("the context is not shared yet"))
        .with_resolver(Box::new(move |_| Ok(ips.clone())));
    (Arc::new(ctx), proxy_ca_der)
}

/// A host whose first address takes the connection and then fails the TLS handshake is reached at
/// its second, as a first address that refuses the connection is: the supervisor opens connections
/// and the proxy completes the handshake, so a failed handshake asks the supervisor again from the
/// next address rather than ending the request.
#[test]
fn a_host_whose_first_address_fails_its_handshake_is_reached_at_its_second() {
    let ((addr, upstream_ca, upstream), refusers) =
        refusing_tls_beside(&[[127, 0, 0, 2]], hello_upstream);
    let failing = refusers[0].clone();
    let (ctx, proxy_ca_der) = ctx_resolving_to(
        upstream_ca,
        vec![IpAddr::from([127, 0, 0, 2]), IpAddr::from([127, 0, 0, 1])],
    );
    let got = through_proxy(
        ctx,
        proxy_ca_der,
        "upstream.test",
        "upstream.test",
        addr.port(),
        b"GET /one HTTP/1.1\r\nHost: upstream.test\r\n\r\n",
    )
    .unwrap();
    assert!(
        got.ends_with("hello"),
        "the second address answers where the first failed its handshake: {got:?}"
    );
    assert_eq!(
        failing.load(Ordering::SeqCst),
        1,
        "the first address took the connection"
    );
    assert_eq!(upstream.connections(), 1);
}

/// The same under `ask`, where the request reaches its host only on an operator's allow: the allow
/// is the request's, not its first connection's, so the connection asked for again after a failed
/// handshake is admitted like the first.
#[test]
fn a_request_an_operator_allowed_is_reached_at_its_second_address_too() {
    use crate::allowlist::DefaultAction;
    use crate::sandbox::control::{PendingState, Verdict};
    let ((addr, upstream_ca, upstream), refusers) =
        refusing_tls_beside(&[[127, 0, 0, 2]], hello_upstream);
    let failing = refusers[0].clone();
    let mut roots = RootCertStore::empty();
    roots.add(upstream_ca).unwrap();
    let upstream_cfg = Arc::new(client_tls(roots));
    let proxy_ca = Arc::new(Ca::ephemeral().unwrap());
    let proxy_ca_der = proxy_ca.ca_cert_der();
    let state = Arc::new(PendingState::new());
    let ctx = Arc::new(
        ProxyCtx::new(
            proxy_ca,
            EgressPolicy::default().with_default(DefaultAction::Ask),
        )
        .unwrap()
        .with_upstream(upstream_cfg)
        .with_resolver(Box::new(|_| {
            Ok(vec![
                IpAddr::from([127, 0, 0, 2]),
                IpAddr::from([127, 0, 0, 1]),
            ])
        }))
        .with_pending_silent(state.clone()),
    );
    let answerer = {
        let state = state.clone();
        thread::spawn(move || answer_when_parked(&state, Verdict::Allow))
    };
    let got = through_proxy(
        ctx,
        proxy_ca_der,
        "upstream.test",
        "upstream.test",
        addr.port(),
        b"GET /one HTTP/1.1\r\nHost: upstream.test\r\n\r\n",
    )
    .unwrap();
    assert_eq!(answerer.join().unwrap().as_deref(), Some("upstream.test"));
    assert!(got.ends_with("hello"), "{got:?}");
    assert_eq!(failing.load(Ordering::SeqCst), 1);
    assert_eq!(upstream.connections(), 1);
}

/// A request none of whose addresses can be had leaves one line, naming the last failure, as when
/// the proxy dialled every address itself: a handshake that failed before it is not a line of its
/// own.
#[test]
fn a_request_no_address_serves_leaves_one_line_naming_the_last_failure() {
    use crate::sandbox::control::{LOG_RING_CAP, LogRing, LogVerdict};
    // A dial to 127.0.0.3 is refused at once.
    let (((addr, upstream_ca, _upstream), _refusing), _failing) =
        refusing_tls_beside(&[[127, 0, 0, 2]], || {
            let up = beside(&[[127, 0, 0, 3]], hello_upstream, refusing_at);
            let port = up.0.0.port();
            (up, port)
        });
    let port = addr.port();
    for (ips, reason) in [
        ([[127, 0, 0, 2], [127, 0, 0, 3]], "upstream-unreachable"),
        ([[127, 0, 0, 3], [127, 0, 0, 2]], "upstream-cert-rejected"),
    ] {
        let log = Arc::new(LogRing::new(LOG_RING_CAP));
        let (ctx, proxy_ca_der) =
            ctx_resolving_to(upstream_ca.clone(), ips.map(IpAddr::from).to_vec());
        let ctx = Arc::new(
            Arc::try_unwrap(ctx)
                .unwrap_or_else(|_| panic!("the context is not shared yet"))
                .with_events(crate::sandbox::proxy::events::for_log(
                    Arc::clone(&log),
                    None,
                ))
                .unwrap(),
        );
        let got = through_proxy(
            ctx,
            proxy_ca_der,
            "upstream.test",
            "upstream.test",
            port,
            b"GET /one HTTP/1.1\r\nHost: upstream.test\r\n\r\n",
        )
        .unwrap();
        assert!(got.contains(" 502 ") && got.contains(reason), "{got:?}");
        let events = log.snapshot(None, None, false).events;
        assert_eq!(
            events
                .iter()
                .map(|e| (e.verdict, e.reason.as_str()))
                .collect::<Vec<_>>(),
            [(LogVerdict::Error, reason)],
            "{ips:?}"
        );
    }
}

/// A parked connection is reused only for a request whose own connection could reach the address
/// it is connected to. Here the first request is admitted by a rule naming the host, which opens a
/// private address, and leaves its connection to one behind; the second is admitted by a wildcard,
/// which does not, while the host now resolves to a public address. The second request passes the
/// supervisor's check, and must not ride the connection the first left.
#[test]
fn a_parked_connection_to_an_address_the_request_may_not_reach_is_not_reused() {
    let (addr, upstream_ca, upstream) =
        spawn_keepalive_upstream(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello");
    let (ctx, proxy_ca_der) = reuse_ctx_allowing(
        upstream_ca,
        true,
        vec![],
        &["{GET} upstream.test:*", "*.test:*"],
    );
    let resolved = Arc::new(AtomicUsize::new(0));
    let ctx = Arc::new(
        Arc::try_unwrap(ctx)
            .unwrap_or_else(|_| panic!("the context is not shared yet"))
            .with_resolver(Box::new(move |_| {
                Ok(vec![if resolved.fetch_add(1, Ordering::SeqCst) == 0 {
                    IpAddr::from([127, 0, 0, 1])
                } else {
                    IpAddr::from([1, 2, 3, 4])
                }])
            })),
    );
    let judge = ctx.link.judge().unwrap();
    let got = through_proxy_repeatedly(
        ctx,
        proxy_ca_der,
        "upstream.test",
        addr.port(),
        &[
            b"GET /one HTTP/1.1\r\nHost: upstream.test\r\n\r\n",
            b"POST /two HTTP/1.1\r\nHost: upstream.test\r\nContent-Length: 0\r\n\r\n",
        ],
    )
    .unwrap();
    assert!(got[0].ends_with("hello"), "{:?}", got[0]);
    assert!(got[1].contains(" 502 "), "{:?}", got[1]);
    assert_eq!(
        upstream.heads().len(),
        1,
        "the second request never reached the connection the first left"
    );
    assert_eq!(
        judge.dialed(),
        [IpAddr::from([127, 0, 0, 1]), IpAddr::from([1, 2, 3, 4])],
        "it asked for a connection of its own, to the address it may reach"
    );
}

/// The supervisor's copy of the policy is the last word on a connection: one that is ahead of the
/// proxy's (a `--session` deny sent and not yet installed) refuses a request the proxy admitted,
/// under its own reason, counted as a denial, and the upstream is never reached.
#[test]
fn a_request_the_supervisors_copy_refuses_is_refused_under_its_own_reason() {
    use crate::sandbox::control::{LOG_RING_CAP, LogRing, LogVerdict};
    use crate::sandbox::egress_stats::{Counts, EgressStats};
    let (addr, upstream_ca, upstream) =
        spawn_keepalive_upstream(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello");
    let dir = TmpDir::new();
    let stats = Arc::new(EgressStats::new(
        dir.join("stats"),
        std::path::Path::new("/t"),
        None,
    ));
    let log = Arc::new(LogRing::new(LOG_RING_CAP));
    let (ctx, proxy_ca_der) = reuse_ctx(upstream_ca, false, vec![]);
    let ctx = Arc::try_unwrap(ctx)
        .unwrap_or_else(|_| panic!("the context is not shared yet"))
        .with_events(crate::sandbox::proxy::events::for_log(
            Arc::clone(&log),
            Some(Arc::clone(&stats)),
        ))
        .unwrap();
    ctx.link.judge().unwrap().sent(
        1,
        &super::link::Overlay {
            deny: vec![classify("upstream.test:*").unwrap()].into(),
            ..super::link::Overlay::default()
        },
    );
    let got = through_proxy(
        Arc::new(ctx),
        proxy_ca_der,
        "upstream.test",
        "upstream.test",
        addr.port(),
        b"GET /one HTTP/1.1\r\nHost: upstream.test\r\n\r\n",
    )
    .unwrap();
    assert!(
        got.contains(" 403 ") && got.contains("supervisor-denied"),
        "{got:?}"
    );
    assert_eq!(
        stats
            .snapshot()
            .get("upstream.test")
            .copied()
            .unwrap_or_default(),
        Counts {
            deny: 1,
            ..Default::default()
        }
    );
    let events = log.snapshot(None, None, false).events;
    assert_eq!(
        events
            .iter()
            .map(|e| (e.verdict, e.reason.as_str()))
            .collect::<Vec<_>>(),
        [(LogVerdict::Deny, "supervisor-denied")]
    );
    assert_eq!(upstream.connections(), 0);
}

/// Two requests to the same host, one TLS handshake. An upstream helper that serves one request and
/// closes could not show it: reuse would look identical to no reuse.
#[test]
fn two_requests_to_one_host_share_a_single_upstream_connection() {
    let (addr, upstream_ca, upstream) =
        spawn_keepalive_upstream(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello");
    let (ctx, proxy_ca_der) = reuse_ctx(upstream_ca, true, vec![]);
    let pool_ctx = ctx.clone();
    let got = through_proxy_repeatedly(
        ctx,
        proxy_ca_der,
        "upstream.test",
        addr.port(),
        &[
            b"GET /one HTTP/1.1\r\nHost: upstream.test\r\n\r\n",
            b"GET /two HTTP/1.1\r\nHost: upstream.test\r\n\r\n",
        ],
    )
    .unwrap();
    for resp in &got {
        assert!(resp.ends_with("hello"), "both responses arrive: {resp:?}");
    }
    assert_eq!(
        upstream.connections(),
        1,
        "the second request must ride the connection the first left behind"
    );
    assert_eq!(
        pool_ctx.pool.as_ref().unwrap().len(),
        1,
        "and it must go back for a third"
    );
}

/// A `Content-Length` body under the ceiling rides the connection the request before it left
/// behind, and one over it does not.
///
/// Reuse asks one thing of a request: that it could be sent a second time, because a connection the
/// far side closed while parked only shows up after the write. A streamed body is gone once
/// written, so such a request opens its own connection and pays a handshake for it every
/// time. Holding a small body trades a copy for that handshake, which is why the ceiling exists and
/// why the test covers both sides of it.
#[test]
fn a_small_declared_body_reuses_a_parked_connection_and_a_large_one_does_not() {
    let body_of = |n: usize| -> Vec<u8> {
        let mut r =
            format!("POST /p HTTP/1.1\r\nHost: upstream.test\r\nContent-Length: {n}\r\n\r\n")
                .into_bytes();
        r.extend(std::iter::repeat_n(b'x', n));
        r
    };

    // Under the ceiling: held, so the second request takes the first's connection.
    let (addr, upstream_ca, upstream) =
        spawn_keepalive_upstream(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello");
    let (ctx, proxy_ca_der) = reuse_ctx(upstream_ca, true, vec![]);
    let small = body_of(1024);
    let got = through_proxy_repeatedly(
        ctx,
        proxy_ca_der,
        "upstream.test",
        addr.port(),
        &[&small, &small],
    )
    .unwrap();
    for resp in &got {
        assert!(resp.ends_with("hello"), "both responses arrive: {resp:?}");
    }
    assert!(
        upstream.bodies() == vec![vec![b'x'; 1024]; 2],
        "each request carries its whole body, on the first connection or the reused one"
    );
    assert_eq!(
        upstream.connections(),
        1,
        "a body small enough to hold is a body the request can re-send, so it may take a parked \
         connection"
    );

    // Over it: streamed, so each request opens its own.
    let (addr, upstream_ca, upstream) =
        spawn_keepalive_upstream(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello");
    let (ctx, proxy_ca_der) = reuse_ctx(upstream_ca, true, vec![]);
    let large = body_of(POOL_HOLD_MAX as usize + 1);
    let got = through_proxy_repeatedly(
        ctx,
        proxy_ca_der,
        "upstream.test",
        addr.port(),
        &[&large, &large],
    )
    .unwrap();
    for resp in &got {
        assert!(
            resp.ends_with("hello"),
            "both responses still arrive: {resp:?}"
        );
    }
    assert_eq!(
        upstream.connections(),
        2,
        "past the ceiling the body streams, and a streamed body cannot be re-sent"
    );
}

/// A held-for-reuse body is invited exactly once. The interim answer is written where the body is
/// read, and the streaming relay writes its own further down — a body read in the first place must
/// not meet the second.
#[test]
fn a_body_held_for_reuse_is_invited_exactly_once() {
    let (addr, upstream_ca, _upstream) =
        spawn_keepalive_upstream(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello");
    let (ctx, proxy_ca_der) = reuse_ctx(upstream_ca, true, vec![]);
    let mut request =
        b"POST /p HTTP/1.1\r\nHost: upstream.test\r\nExpect: 100-continue\r\nContent-Length: 8\r\n\r\n"
            .to_vec();
    request.extend_from_slice(b"payload8");
    let resp = through_proxy(
        ctx,
        proxy_ca_der,
        "upstream.test",
        "upstream.test",
        addr.port(),
        &request,
    )
    .unwrap();
    assert_eq!(
        resp.matches("100 Continue").count(),
        1,
        "one interim answer, not two: {resp:?}"
    );
    assert!(resp.ends_with("hello"), "{resp:?}");
}

/// The control for the test above, and the guarantee for every launch that does not ask for
/// reuse: without the setting the proxy opens — and validates — its own connection per request.
#[test]
fn without_the_setting_each_request_opens_its_own_upstream_connection() {
    let (addr, upstream_ca, upstream) =
        spawn_keepalive_upstream(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello");
    let (ctx, proxy_ca_der) = reuse_ctx(upstream_ca, false, vec![]);
    let pool_ctx = ctx.clone();
    through_proxy_repeatedly(
        ctx,
        proxy_ca_der,
        "upstream.test",
        addr.port(),
        &[
            b"GET /one HTTP/1.1\r\nHost: upstream.test\r\n\r\n",
            b"GET /two HTTP/1.1\r\nHost: upstream.test\r\n\r\n",
        ],
    )
    .unwrap();
    assert_eq!(
        upstream.connections(),
        2,
        "no reuse means one upstream connection per request"
    );
    assert!(pool_ctx.pool.is_none(), "and no pool exists to hold one");
}

/// Drive several requests down **one** intercepted tunnel — one CONNECT, one client TLS handshake,
/// several requests — which is what an ordinary HTTP client's connection pool does through a proxy.
///
/// `pipelined` decides whether the client waits for each response before sending the next request
/// or puts them all on the wire at once. The second shape is the one a per-request check has to
/// survive.
///
/// It stops as soon as the proxy stops answering, so the number of responses is itself the
/// assertion: a tunnel that carried two requests returns two, and one that closed after refusing
/// returns one.
fn through_one_tunnel(
    ctx: Arc<ProxyCtx>,
    proxy_ca: CertificateDer<'static>,
    connect_host: &str,
    connect_port: u16,
    requests: &[&[u8]],
    pipelined: bool,
) -> io::Result<Vec<String>> {
    through_one_tunnel_paused(
        ctx,
        proxy_ca,
        connect_host,
        connect_port,
        requests,
        pipelined,
        Duration::ZERO,
    )
}

/// [`through_one_tunnel`] with `pause` waited before each request after the first — the only way to
/// observe what the tunnel is actually held for between requests, as opposed to what its
/// `Keep-Alive` announces.
#[allow(clippy::too_many_arguments)]
fn through_one_tunnel_paused(
    ctx: Arc<ProxyCtx>,
    proxy_ca: CertificateDer<'static>,
    connect_host: &str,
    connect_port: u16,
    requests: &[&[u8]],
    pipelined: bool,
    pause: Duration,
) -> io::Result<Vec<String>> {
    let requests: Vec<_> = requests.iter().map(|request| request.to_vec()).collect();
    through_one_tunnel_doing(
        ctx,
        proxy_ca,
        connect_host,
        connect_port,
        &requests,
        pipelined,
        || thread::sleep(pause),
    )
}

/// [`through_one_tunnel`] with `between` run before each request after the first.
#[allow(clippy::too_many_arguments)]
fn through_one_tunnel_doing(
    ctx: Arc<ProxyCtx>,
    proxy_ca: CertificateDer<'static>,
    connect_host: &str,
    connect_port: u16,
    requests: &[Vec<u8>],
    pipelined: bool,
    mut between: impl FnMut(),
) -> io::Result<Vec<String>> {
    let _settle = super::events::Settle(ctx.events.clone());
    let (_dir, path) = serving(ctx);
    let tls = open_tunnel(&path, proxy_ca, connect_host, connect_host, connect_port)?;
    // One reader for the whole session: what it pulls past one response is the next one, and a
    // reader per response would lose a pipelined one.
    let mut br = BufReader::new(tls);
    if pipelined {
        for request in requests {
            br.get_mut().write_all(request)?;
        }
        br.get_mut().flush().ok();
    }
    let mut out = Vec::new();
    for (i, request) in requests.iter().enumerate() {
        if i > 0 {
            between();
        }
        if !pipelined && (br.get_mut().write_all(request).is_err() || br.get_mut().flush().is_err())
        {
            break;
        }
        let response = read_one_response(&mut br, request)?.text;
        if response.is_empty() {
            break;
        }
        out.push(response);
    }
    Ok(out)
}

/// An ordinary client keeps its tunnel and sends its next request down it, so the CONNECT and the
/// interception handshake are paid once rather than per request.
#[test]
fn one_tunnel_carries_several_requests() {
    let (addr, upstream_ca, upstream) =
        spawn_keepalive_upstream(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello");
    let (ctx, proxy_ca_der) = reuse_ctx(upstream_ca, true, vec![]);
    let got = through_one_tunnel(
        ctx,
        proxy_ca_der,
        "upstream.test",
        addr.port(),
        &[
            b"GET /one HTTP/1.1\r\nHost: upstream.test\r\n\r\n",
            b"GET /two HTTP/1.1\r\nHost: upstream.test\r\n\r\n",
            b"GET /three HTTP/1.1\r\nHost: upstream.test\r\n\r\n",
        ],
        false,
    )
    .unwrap();
    assert_eq!(got.len(), 3, "every request is answered: {got:?}");
    for response in &got {
        assert!(response.ends_with("hello"), "in full: {response:?}");
    }
    let paths: Vec<String> = upstream
        .heads()
        .iter()
        .filter_map(|h| h.split_whitespace().nth(1).map(str::to_string))
        .collect();
    assert_eq!(
        paths,
        vec!["/one", "/two", "/three"],
        "and all three reached the upstream, in order"
    );
}

/// The other two framings a tunnel may be held across, which `Content-Length` cannot stand in for.
///
/// A **chunked** response is relayed verbatim, so what has to be exactly right is where sbx stops
/// reading it: the terminal chunk's own CRLF and any trailer are part of the message, and one byte
/// of either left on the upstream connection makes the position unknown and closes the tunnel. A
/// **bodiless** response is the textbook keep-alive desync in the other direction: a `304` routinely
/// declares the length of the entity it is not sending, and a proxy that believed it would wait for
/// a body that never comes while the client waits for it. The answer to a `HEAD` declares it the
/// same way under any status, so there the method alone says that nothing follows.
#[test]
fn a_tunnel_survives_a_chunked_and_a_bodiless_response() {
    for (label, method, response, ends_with) in [
        (
            "chunked",
            "GET",
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\nX-Done: 1\r\n\r\n"
                .as_slice(),
            "0\r\nX-Done: 1\r\n\r\n",
        ),
        (
            "bodiless by status",
            "GET",
            b"HTTP/1.1 304 Not Modified\r\nContent-Length: 4096\r\nETag: \"v1\"\r\n\r\n".as_slice(),
            "\r\n\r\n",
        ),
        (
            "bodiless by method",
            "HEAD",
            b"HTTP/1.1 200 OK\r\nContent-Length: 4096\r\n\r\n".as_slice(),
            "\r\n\r\n",
        ),
    ] {
        let (addr, upstream_ca, upstream) = spawn_keepalive_upstream(response);
        let (ctx, proxy_ca_der) = reuse_ctx(upstream_ca, true, vec![]);
        let port = addr.port();
        // Both failures are hangs rather than wrong answers — a proxy waiting for a body that will
        // never arrive, or a client waiting for a response the proxy is not sending — so the
        // deadline is as much of the assertion as the count is.
        let (tx, rx) = std::sync::mpsc::channel();
        thread::spawn(move || {
            let [one, two] = ["one", "two"]
                .map(|path| format!("{method} /{path} HTTP/1.1\r\nHost: upstream.test\r\n\r\n"));
            let _ = tx.send(through_one_tunnel(
                ctx,
                proxy_ca_der,
                "upstream.test",
                port,
                &[one.as_bytes(), two.as_bytes()],
                false,
            ));
        });
        let got = rx
            .recv_timeout(UPSTREAM_WAIT)
            .unwrap_or_else(|_| panic!("{label}: neither side may be left waiting"))
            .unwrap();
        assert_eq!(got.len(), 2, "{label}: the tunnel carried both: {got:?}");
        for response in &got {
            assert!(
                response.ends_with(ends_with),
                "{label}: relayed to its last byte and no further: {response:?}"
            );
        }
        assert_eq!(
            upstream.heads().len(),
            2,
            "{label}: and both requests were forwarded"
        );
    }
}

/// The property the whole shape exists to protect: reuse must not let a request inherit the verdict
/// of the one before it. The tunnel is opened to a host allowed for exactly one path, and the second
/// request asks for another — so a proxy that decided once per tunnel would serve it.
#[test]
fn a_later_request_on_a_tunnel_is_judged_on_its_own_path() {
    let (addr, upstream_ca, upstream) =
        spawn_keepalive_upstream(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello");
    let (ctx, proxy_ca_der) =
        reuse_ctx_allowing(upstream_ca, true, vec![], &["upstream.test:*/allowed"]);
    let got = through_one_tunnel(
        ctx,
        proxy_ca_der,
        "upstream.test",
        addr.port(),
        &[
            b"GET /allowed HTTP/1.1\r\nHost: upstream.test\r\n\r\n",
            b"GET /elsewhere HTTP/1.1\r\nHost: upstream.test\r\n\r\n",
        ],
        false,
    )
    .unwrap();
    assert!(got[0].ends_with("hello"), "the first is served: {got:?}");
    assert!(
        got[1].contains("403") && got[1].contains("denied-default"),
        "the second is refused on its own path: {got:?}"
    );
    assert_eq!(
        upstream.heads().len(),
        1,
        "and never reached the upstream at all"
    );
}

/// A rule given for a time decides no request that comes once its time is over, on the connection it
/// let in too: a client that keeps its connection open does not keep the permission. The time runs
/// out by itself: nothing is sent to the proxy for it.
#[test]
fn a_later_request_on_a_tunnel_does_not_outlive_the_time_of_its_rule() {
    use crate::sandbox::control::{ManualRules, Verdict};
    let (addr, upstream_ca, upstream) =
        spawn_keepalive_upstream(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello");
    let (ctx, proxy_ca_der) = reuse_ctx_allowing(upstream_ca, true, vec![], &["other.test"]);
    let manual = Arc::new(ManualRules::new());
    // Long enough that a loaded machine serves the first request within it.
    let time = Held::For(Duration::from_secs(4));
    manual
        .remember(Verdict::Allow, "upstream.test", addr.port(), time)
        .unwrap();
    let ctx = Arc::into_inner(ctx).unwrap().with_manual(manual.clone());
    let got = through_one_tunnel_doing(
        Arc::new(ctx),
        proxy_ca_der,
        "upstream.test",
        addr.port(),
        &[
            b"GET /one HTTP/1.1\r\nHost: upstream.test\r\n\r\n".to_vec(),
            b"GET /two HTTP/1.1\r\nHost: upstream.test\r\n\r\n".to_vec(),
        ],
        false,
        || {
            let deadline = Instant::now() + UPSTREAM_WAIT;
            while !manual.snapshot().allow.is_empty() {
                assert!(Instant::now() < deadline, "the rule never ran out");
                thread::sleep(Duration::from_millis(20));
            }
        },
    )
    .unwrap();
    assert!(got[0].ends_with("hello"), "the first is served: {got:?}");
    assert!(
        got[1].contains("403") && got[1].contains("denied-default"),
        "the second is refused as if the rule had never been: {got:?}"
    );
    assert_eq!(upstream.heads().len(), 1, "and never egressed");
}

/// The same, for the anti-fronting check rather than the verdict: a client may put a different
/// `Host` on its second request, and the tunnel it arrived through is still bound to the host the
/// CONNECT named and the leaf was minted for.
#[test]
fn a_later_request_on_a_tunnel_still_has_to_name_the_tunnel_s_host() {
    let (addr, upstream_ca, upstream) =
        spawn_keepalive_upstream(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello");
    let (ctx, proxy_ca_der) = reuse_ctx(upstream_ca, true, vec![]);
    let got = through_one_tunnel(
        ctx,
        proxy_ca_der,
        "upstream.test",
        addr.port(),
        &[
            b"GET /one HTTP/1.1\r\nHost: upstream.test\r\n\r\n",
            b"GET /two HTTP/1.1\r\nHost: elsewhere.test\r\n\r\n",
        ],
        false,
    )
    .unwrap();
    assert!(got[0].ends_with("hello"), "the first is served: {got:?}");
    assert!(
        got[1].contains("421") && got[1].contains("host-mismatch"),
        "the second is refused as domain-fronting: {got:?}"
    );
    assert_eq!(upstream.heads().len(), 1, "and never egressed");
}

/// Pipelining — the client putting its second request on the wire before the first response comes
/// back — is admitted, and the check it must not skip is the same one: the second request is read
/// as its own turn, and refused.
#[test]
fn a_pipelined_second_request_is_judged_rather_than_carried() {
    let (addr, upstream_ca, upstream) =
        spawn_keepalive_upstream(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello");
    let (ctx, proxy_ca_der) =
        reuse_ctx_allowing(upstream_ca, true, vec![], &["upstream.test:*/allowed"]);
    let got = through_one_tunnel(
        ctx,
        proxy_ca_der,
        "upstream.test",
        addr.port(),
        &[
            b"GET /allowed HTTP/1.1\r\nHost: upstream.test\r\n\r\n",
            b"GET /elsewhere HTTP/1.1\r\nHost: upstream.test\r\n\r\n",
        ],
        true,
    )
    .unwrap();
    assert!(got[0].ends_with("hello"), "the first is served: {got:?}");
    assert!(
        got[1].contains("403") && got[1].contains("denied-default"),
        "the pipelined second is refused, in order: {got:?}"
    );
    assert_eq!(upstream.heads().len(), 1, "and never egressed");
}

/// A request whose connection died before its answer is sent again by sbx for the methods the guide
/// names, and for no other: a server may have acted on the first one before it died.
#[test]
fn the_methods_sent_again_are_those_the_guide_names() {
    let again = ["GET", "HEAD", "PUT", "DELETE", "OPTIONS", "TRACE"];
    for method in again {
        assert!(idempotent_method(method), "{method}");
    }
    for method in ["POST", "PATCH", "CONNECT", "get", "Put", "PURGE", ""] {
        assert!(!idempotent_method(method), "{method:?}");
    }
    let page = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("docs-site/docs/guide/configuration/network.md");
    let page = std::fs::read_to_string(page).unwrap();
    let page = page.split_whitespace().collect::<Vec<_>>().join(" ");
    let named = again.map(|method| format!("`{method}`")).join(", ");
    assert!(page.contains(&format!("Idempotent methods ({named}) are replayed.")));
}

/// A client that announced `Expect: 100-continue` sends its body once it is told to, which each
/// plane does for each of the ways it takes a body: held, de-chunked, or copied as it comes. The
/// body arrives whole, and the upstream is not asked to do as much.
#[test]
fn a_client_that_waits_to_be_told_sends_its_body_on_every_plane() {
    let plain = ("Content-Length: 8", "payload8");
    let chunked = ("Transfer-Encoding: chunked", "8\r\npayload8\r\n0\r\n\r\n");
    for (way, holds, (framing, body)) in [
        (Way::Tunnel, true, plain),
        (Way::Tunnel, false, chunked),
        (Way::Tunnel, false, plain),
        (Way::Absolute, true, plain),
        (Way::Absolute, false, chunked),
        (Way::Absolute, false, plain),
        (Way::Clear, false, plain),
    ] {
        let case = format!("{way:?}, held: {holds}, {framing}");
        let (addr, upstream_ca, sent) = spawn_recording_upstream(
            way != Way::Clear,
            b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello",
        );
        let port = addr.port();
        let allowed = ["host.test:*", &format!("http://host.test:{port}")];
        let (ctx, proxy_ca) = reuse_ctx_allowing(upstream_ca, holds, vec![], &allowed);
        let _settle = super::events::Settle(ctx.events.clone());
        let (_dir, path) = serving(ctx);
        let head = format!(
            "POST / HTTP/1.1\r\nHost: host.test\r\nExpect: 100-continue\r\n{framing}\r\n\r\n"
        );
        let head = way.form("host.test", port, head.as_bytes());
        let (told, answer) = if way == Way::Tunnel {
            let tunnel = open_tunnel(&path, proxy_ca, "host.test", "host.test", port).unwrap();
            waits_to_be_told(tunnel, &head, body)
        } else {
            waits_to_be_told(connect_to(&path), &head, body)
        };
        assert_eq!(told, "HTTP/1.1 100 Continue\r\n\r\n", "{case}");
        // One invitation, which is the whole of what comes before the answer.
        assert!(answer.starts_with("HTTP/1.1 200 OK"), "{case}: {answer:?}");
        assert!(answer.ends_with("hello"), "{case}: {answer:?}");

        let sent = sent.recv_timeout(UPSTREAM_WAIT).expect("a connection");
        let sent = String::from_utf8(sent).unwrap();
        let (head, body) = sent.split_once("\r\n\r\n").unwrap();
        assert_eq!(body, "payload8", "{case}");
        let head = head.to_ascii_lowercase();
        assert!(!head.contains("\r\nexpect:"), "{case}: {head}");
    }
}

/// What a client is told after the `head` of its request, and its answer once it has sent the
/// `body` it was holding back until then.
fn waits_to_be_told(stream: impl Read + Write, head: &[u8], body: &str) -> (String, String) {
    let mut br = BufReader::new(stream);
    br.get_mut().write_all(head).unwrap();
    br.get_mut().flush().unwrap();
    let (told, _) = read_response_head(&mut br, HEAD_MAX);
    br.get_mut().write_all(body.as_bytes()).unwrap();
    br.get_mut().flush().unwrap();
    let answer = read_one_response(&mut br, head).unwrap().text;
    (String::from_utf8(told).unwrap(), answer)
}

/// A body too long to be held is copied as it comes, and the copy ends where the body does: what
/// the client wrote behind it is another request, which no check has seen. Each plane copies for
/// itself.
#[test]
fn a_request_written_behind_a_long_body_is_not_carried_with_it() {
    for way in [Way::Tunnel, Way::Absolute, Way::Clear] {
        let (addr, upstream_ca, sent) = spawn_recording_upstream(
            way != Way::Clear,
            b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello",
        );
        let port = addr.port();
        let clear = format!("http://host.test:{port}/allowed");
        let allowed = ["host.test:*/allowed", &clear];
        let (ctx, proxy_ca_der) = reuse_ctx_allowing(upstream_ca, true, vec![], &allowed);
        let body = vec![b'b'; POOL_HOLD_MAX as usize + 1];
        let mut request = format!(
            "POST /allowed HTTP/1.1\r\nHost: host.test\r\nContent-Length: {}\r\n\r\n",
            body.len()
        )
        .into_bytes();
        request.extend(&body);
        request.extend(b"GET /elsewhere HTTP/1.1\r\nHost: host.test\r\n\r\n");

        let resp = way.asks(ctx, proxy_ca_der, "host.test", port, &request);
        assert!(resp.contains("\r\n\r\nhello"), "{way:?}: {resp:?}");
        let sent = sent.recv_timeout(UPSTREAM_WAIT).expect("a connection");
        let head = 4 + sent.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
        assert!(sent.starts_with(b"POST /allowed "), "{way:?}");
        assert!(
            sent[head..] == body,
            "{way:?}: past the head, the body and nothing else: {:?}",
            String::from_utf8_lossy(&sent[sent.len().saturating_sub(80)..])
        );
    }
}

/// A refused request ends the tunnel, and that is not politeness: its body was never read, so where
/// the client's stream sits is unknown and reading a head from it could frame anything.
#[test]
fn a_refusal_ends_the_tunnel_rather_than_reading_on() {
    let (addr, upstream_ca, _upstream) =
        spawn_keepalive_upstream(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello");
    let (ctx, proxy_ca_der) =
        reuse_ctx_allowing(upstream_ca, true, vec![], &["upstream.test:*/allowed"]);
    let got = through_one_tunnel(
        ctx,
        proxy_ca_der,
        "upstream.test",
        addr.port(),
        &[
            // Refused, and carrying a body the proxy therefore never drains.
            b"POST /elsewhere HTTP/1.1\r\nHost: upstream.test\r\nContent-Length: 4\r\n\r\nbody",
            b"GET /allowed HTTP/1.1\r\nHost: upstream.test\r\n\r\n",
        ],
        false,
    )
    .unwrap();
    assert_eq!(got.len(), 1, "the tunnel carried nothing after the refusal");
    assert!(
        got[0].contains("403") && got[0].to_lowercase().contains("connection: close"),
        "and the refusal says so on the wire: {got:?}"
    );
}

/// A response whose body is delimited by the close cannot be followed by another: the client is
/// reading until end of stream, so anything after it would be read as part of the body. The proxy
/// says `close` on such a head and means it.
#[test]
fn a_close_delimited_response_ends_the_tunnel() {
    let (addr, upstream_ca, _upstream) = spawn_upstream(
        "upstream.test",
        b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nhello",
    );
    let (ctx, proxy_ca_der) = reuse_ctx(upstream_ca, true, vec![]);
    let got = through_one_tunnel(
        ctx,
        proxy_ca_der,
        "upstream.test",
        addr.port(),
        &[
            b"GET /one HTTP/1.1\r\nHost: upstream.test\r\n\r\n",
            b"GET /two HTTP/1.1\r\nHost: upstream.test\r\n\r\n",
        ],
        false,
    )
    .unwrap();
    assert_eq!(got.len(), 1, "nothing follows a close-delimited response");
    assert!(
        got[0].to_lowercase().contains("connection: close"),
        "and the client is told before it waits: {got:?}"
    );
}

/// A TCP listener that forwards to the proxy's unix socket and counts the connections it accepts —
/// the cage's forwarder, with a tally. Counting on this side is the only way to see how many tunnels
/// a client opened, which is the question a real client has to answer.
fn spawn_counting_forwarder(uds: &std::path::Path) -> (SocketAddr, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let accepted = Arc::new(AtomicUsize::new(0));
    let counter = accepted.clone();
    let uds = uds.to_path_buf();
    thread::spawn(move || {
        while let Ok((client, _)) = listener.accept() {
            counter.fetch_add(1, Ordering::Relaxed);
            let Ok(proxy) = UnixStream::connect(&uds) else {
                return;
            };
            let (mut up_in, mut up_out) = (client.try_clone().unwrap(), proxy.try_clone().unwrap());
            let (mut down_in, mut down_out) = (proxy, client);
            thread::spawn(move || {
                let _ = io::copy(&mut up_in, &mut up_out);
                let _ = up_out.shutdown(std::net::Shutdown::Write);
            });
            thread::spawn(move || {
                let _ = io::copy(&mut down_in, &mut down_out);
                let _ = down_out.shutdown(std::net::Shutdown::Write);
            });
        }
    });
    (addr, accepted)
}

/// The idle bound a launch configures is the bound the client is told about. Two numbers that could
/// drift — what the tunnel is held for, and what its `Keep-Alive` announces — read from one place,
/// which is the only reason a client can act on the announcement.
#[test]
fn a_configured_idle_bound_is_the_one_the_tunnel_announces() {
    let (addr, upstream_ca, _upstream) =
        spawn_keepalive_upstream(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello");
    let proxy_ca = Arc::new(Ca::ephemeral().unwrap());
    let proxy_ca_der = proxy_ca.ca_cert_der();
    let mut roots = RootCertStore::empty();
    roots.add(upstream_ca).unwrap();
    let upstream_cfg = Arc::new(client_tls(roots));
    let ctx = Arc::new(
        ProxyCtx::new(
            proxy_ca,
            policy(&["upstream.test:*"])
                .with_pool(true)
                .with_idle_timeout(Some(Duration::from_secs(42))),
        )
        .unwrap()
        .with_upstream(upstream_cfg)
        .with_resolver(Box::new(|_| Ok(vec![IpAddr::from([127, 0, 0, 1])]))),
    );
    let got = through_one_tunnel(
        ctx,
        proxy_ca_der,
        "upstream.test",
        addr.port(),
        &[b"GET /one HTTP/1.1\r\nHost: upstream.test\r\n\r\n"],
        false,
    )
    .unwrap();
    let head = got[0].split("\r\n\r\n").next().unwrap().to_lowercase();
    assert!(
        head.contains("keep-alive: timeout=42"),
        "the launch's own bound is what the client is told: {:?}",
        got[0]
    );
}

/// A tunnel nothing more is asked through ends once the bound has passed, cleanly: one left open
/// holds a thread and a place under `max_connections` for as long as the cage likes.
#[test]
fn an_idle_tunnel_ends_at_the_configured_bound() {
    let (addr, upstream_ca, _upstream) =
        spawn_keepalive_upstream(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello");
    let proxy_ca = Arc::new(Ca::ephemeral().unwrap());
    let proxy_ca_der = proxy_ca.ca_cert_der();
    let mut roots = RootCertStore::empty();
    roots.add(upstream_ca).unwrap();
    let idle = Some(Duration::from_millis(200));
    let policy = policy(&["upstream.test:*"]).with_idle_timeout(idle);
    let ctx = ProxyCtx::new(proxy_ca, policy)
        .unwrap()
        .with_upstream(Arc::new(client_tls(roots)))
        .with_resolver(Box::new(|_| Ok(vec![IpAddr::from([127, 0, 0, 1])])))
        // Past what the client waits for the end below, so this bound cannot be what gives it.
        .with_timeout(UPSTREAM_WAIT);
    let (_dir, path) = serving(Arc::new(ctx));
    let (host, port) = ("upstream.test", addr.port());
    let mut tunnel = open_tunnel(&path, proxy_ca_der, host, host, port).unwrap();
    let request = b"GET / HTTP/1.1\r\nHost: upstream.test\r\n\r\n";
    tunnel.write_all(request).unwrap();
    let limit = Some(UPSTREAM_WAIT / 4);
    tunnel.sock.set_read_timeout(limit).unwrap();
    let mut br = BufReader::new(tunnel);
    let first = read_one_response(&mut br, request).unwrap();
    assert!(first.persistent, "the tunnel is offered: {:?}", first.text);
    let mut rest = Vec::new();
    let end = br.read_to_end(&mut rest);
    assert!(matches!(end, Ok(0)), "{end:?}, {rest:?}");
}

/// The third consumer of the same bound: what the tunnel is actually held for between
/// requests. Held for `min(request timeout, idle_timeout)`, a launch that asks for a long idle
/// would get the request timeout instead — while the response head announces the configured number.
/// A client that believes what it is told would come back inside the window it was given and find
/// the connection gone, which for a request the proxy must not repeat is a failed call.
///
/// The request timeout is deliberately the *shorter* of the two here: the pause outlives it and
/// stays well inside the idle bound, so a tunnel that survives can only be one held for the idle
/// bound.
#[test]
fn the_tunnel_is_held_for_the_configured_idle_bound_not_the_request_timeout() {
    let (addr, upstream_ca, upstream) =
        spawn_keepalive_upstream(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello");
    let proxy_ca = Arc::new(Ca::ephemeral().unwrap());
    let proxy_ca_der = proxy_ca.ca_cert_der();
    let mut roots = RootCertStore::empty();
    roots.add(upstream_ca).unwrap();
    let upstream_cfg = Arc::new(client_tls(roots));
    let ctx = Arc::new(
        ProxyCtx::new(
            proxy_ca,
            policy(&["upstream.test:*"])
                .with_pool(true)
                .with_idle_timeout(Some(Duration::from_secs(20))),
        )
        .unwrap()
        .with_upstream(upstream_cfg)
        .with_resolver(Box::new(|_| Ok(vec![IpAddr::from([127, 0, 0, 1])])))
        .with_timeout(Duration::from_secs(1)),
    );
    let got = through_one_tunnel_paused(
        ctx,
        proxy_ca_der,
        "upstream.test",
        addr.port(),
        &[
            b"GET /one HTTP/1.1\r\nHost: upstream.test\r\n\r\n",
            b"GET /two HTTP/1.1\r\nHost: upstream.test\r\n\r\n",
        ],
        false,
        Duration::from_millis(2500),
    )
    .unwrap();
    assert_eq!(
        got.len(),
        2,
        "a caller that came back inside the announced window must still be served: {got:?}"
    );
    assert_eq!(
        upstream.connections(),
        1,
        "and on the same tunnel, which is what the bound buys"
    );
}

/// The other consumer of the same bound, and the one a wire test cannot see: a parked upstream
/// connection older than it is not handed to the next request.
///
/// One setting with two consumers is exactly the shape that goes wrong — the proxy applying a
/// built-in bound while `sbx config show` reports the configured one — so the second consumer is
/// asserted rather than assumed. The bound is a nanosecond, which makes "older than it" true of
/// anything: what is being tested is that the pool reads the launch's number at all, not where a
/// threshold falls.
#[test]
fn a_parked_connection_older_than_the_configured_bound_is_not_reused() {
    let (addr, upstream_ca, upstream) =
        spawn_keepalive_upstream(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello");
    let proxy_ca = Arc::new(Ca::ephemeral().unwrap());
    let proxy_ca_der = proxy_ca.ca_cert_der();
    let mut roots = RootCertStore::empty();
    roots.add(upstream_ca).unwrap();
    let upstream_cfg = Arc::new(client_tls(roots));
    let ctx = Arc::new(
        ProxyCtx::new(
            proxy_ca,
            policy(&["upstream.test:*"])
                .with_pool(true)
                .with_idle_timeout(Some(Duration::from_nanos(1))),
        )
        .unwrap()
        .with_upstream(upstream_cfg)
        .with_resolver(Box::new(|_| Ok(vec![IpAddr::from([127, 0, 0, 1])]))),
    );
    let got = through_proxy_repeatedly(
        ctx,
        proxy_ca_der,
        "upstream.test",
        addr.port(),
        &[
            b"GET /one HTTP/1.1\r\nHost: upstream.test\r\n\r\n",
            b"GET /two HTTP/1.1\r\nHost: upstream.test\r\n\r\n",
        ],
    )
    .unwrap();
    for response in &got {
        assert!(response.ends_with("hello"), "both are served: {response:?}");
    }
    assert_eq!(
        upstream.connections(),
        2,
        "a connection stale by the launch's own bound is not handed to the next request"
    );
}

/// An IP-literal CONNECT target is refused on the inspected plane, and "IP literal" is a property
/// of the **canonical** host — the form every other reader of that target already uses.
///
/// `canonical_host` strips a trailing dot, so `127.0.0.1.` and `127.0.0.1` are one address; the
/// guard parsed the raw authority instead, which fails on the first and succeeds on the second.
/// The refusal then let the dotted spelling through while the log line beside it named the
/// canonical form — the value the guard had not asked about. Both spellings are driven here so a
/// green on one cannot stand in for the other.
#[test]
fn a_trailing_dot_does_not_carry_an_ip_literal_past_the_connect_guard() {
    for authority in ["127.0.0.1.", "127.0.0.1"] {
        let ctx = Arc::new(
            ProxyCtx::new(
                Arc::new(Ca::ephemeral().unwrap()),
                policy(&["upstream.test:*"]),
            )
            .unwrap(),
        );
        let dir = TmpDir::new();
        let path = dir.join("proxy.sock");
        let listener = UnixListener::bind(&path).unwrap();
        thread::spawn(move || {
            let _ = serve(
                listener,
                ctx,
                std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
            );
        });
        let mut sock = connect_to(&path);
        write!(sock, "CONNECT {authority}:443 HTTP/1.1\r\n\r\n").unwrap();
        sock.flush().unwrap();
        let reply = read_head_until_blank(&mut sock).unwrap();
        assert!(
            reply.contains("403") && reply.contains("ip-literal"),
            "`{authority}` is an IP literal once canonicalised: {reply:?}"
        );
    }
}

/// A connection over the cap is refused with a reason, not dropped.
///
/// The raw-splice cap has always answered `503 splice-cap`, and a caller that hits the connection
/// cap has exactly the same question. Dropped, it reaches the cage as a connection reset with
/// nothing anywhere to explain it — and this cap is the one an ordinary workload can reach, so the
/// answer has to name itself and name the setting that moves it.
#[test]
fn a_connection_over_the_cap_is_told_why() {
    let (addr, upstream_ca, _upstream) =
        spawn_keepalive_upstream(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello");
    let proxy_ca = Arc::new(Ca::ephemeral().unwrap());
    let mut roots = RootCertStore::empty();
    roots.add(upstream_ca).unwrap();
    let upstream_cfg = Arc::new(client_tls(roots));
    let log = Arc::new(crate::sandbox::control::LogRing::new(
        crate::sandbox::control::LOG_RING_CAP,
    ));
    let ctx = Arc::new(
        ProxyCtx::new(
            proxy_ca,
            policy(&["upstream.test:*"]).with_max_connections(Some(1)),
        )
        .unwrap()
        .with_upstream(upstream_cfg)
        .with_resolver(Box::new(|_| Ok(vec![IpAddr::from([127, 0, 0, 1])])))
        .with_events(crate::sandbox::proxy::events::for_log(log.clone(), None))
        .unwrap(),
    );
    let dir = TmpDir::new();
    let path = dir.join("proxy.sock");
    let listener = UnixListener::bind(&path).unwrap();
    let reported = ctx.events.clone().unwrap();
    thread::spawn(move || {
        let _ = serve(
            listener,
            ctx,
            std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
        );
    });

    // One connection that is accepted and then holds its thread: the CONNECT is answered, and the
    // handler waits for a TLS ClientHello that never comes. Reading the `200` is what makes the
    // hold observable — the slot is taken before the handler is spawned.
    let mut held = connect_to(&path);
    write!(
        held,
        "CONNECT upstream.test:{} HTTP/1.1\r\n\r\n",
        addr.port()
    )
    .unwrap();
    held.flush().unwrap();
    let established = read_head_until_blank(&mut held).unwrap();
    assert!(established.contains("200 Connection established"));

    let mut over = connect_to(&path);
    // Written tolerantly, for the same reason the read below is: the cap is checked when the
    // connection is accepted, so the proxy can answer and close before this request is fully
    // written, and the write then reports a broken pipe. That is the refusal working, not a
    // failure — and nothing is masked by allowing it, because the assertions below still have to
    // find the 503 and its reason in what came back.
    let _ = write!(
        over,
        "CONNECT upstream.test:{} HTTP/1.1\r\n\r\n",
        addr.port()
    );
    over.flush().ok();
    // Read tolerantly: the proxy answers and closes at once, and a stream socket closed with the
    // caller's own request still unread reports that to the caller as a reset — after handing over
    // the bytes that did arrive, which is what an HTTP client reads its response from.
    let mut raw = Vec::new();
    let _ = over.read_to_end(&mut raw);
    let refusal = String::from_utf8_lossy(&raw).into_owned();
    assert!(
        refusal.contains("503") && refusal.contains("connection-cap"),
        "the connection over the cap must be told what refused it: {refusal:?}"
    );
    assert!(
        refusal.contains("max_connections"),
        "and which setting moves it: {refusal:?}"
    );
    reported.flush();
    assert!(
        log.snapshot(None, None, false)
            .events
            .iter()
            .any(|e| e.reason == "connection-cap"),
        "and it must be visible in `sbx net logs`"
    );
}

/// The claim connection reuse rests on, asked of a real client rather than of sbx: an ordinary HTTP
/// client fetching two URLs from one host through the proxy opens **one** connection to it.
///
/// The tests above prove sbx serves a second request off a tunnel; this proves a client sends one,
/// which is what turns a capability into a saving. `curl` is the client because it is the one every
/// agent image has. Skipped where it is not installed, and run on its arguments alone: a `.curlrc`
/// or a `NO_PROXY` of the user's could send it past the proxy.
#[test]
fn a_real_client_fetches_twice_down_one_tunnel() {
    use std::process::{Command, Stdio};
    if Command::new("curl")
        .arg("--version")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_err()
    {
        skip_incapable!("skipping a_real_client_fetches_twice_down_one_tunnel: no curl on PATH");
        return;
    }
    let (addr, upstream_ca, upstream) =
        spawn_keepalive_upstream(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello");
    let proxy_ca = Arc::new(Ca::ephemeral().unwrap());
    let ca_pem = proxy_ca.ca_cert_pem().to_string();
    let mut roots = RootCertStore::empty();
    roots.add(upstream_ca).unwrap();
    let upstream_cfg = Arc::new(client_tls(roots));
    let ctx = Arc::new(
        ProxyCtx::new(proxy_ca, policy(&["upstream.test:*"]).with_pool(true))
            .unwrap()
            .with_upstream(upstream_cfg)
            .with_resolver(Box::new(|_| Ok(vec![IpAddr::from([127, 0, 0, 1])]))),
    );
    let dir = TmpDir::new();
    let sock = dir.join("proxy.sock");
    let listener = UnixListener::bind(&sock).unwrap();
    thread::spawn(move || {
        let _ = serve(
            listener,
            ctx,
            std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
        );
    });
    let ca_file = dir.join("ca.pem");
    std::fs::write(&ca_file, ca_pem).unwrap();
    let (forwarder, tunnels) = spawn_counting_forwarder(&sock);
    let port = addr.port();
    let out = Command::new("curl")
        // `-q` is read only as the first argument.
        .args(["-q", "--noproxy", "", "--max-time", "60"])
        .args(["--silent", "--show-error", "--proxy"])
        .arg(format!("http://{forwarder}"))
        .arg("--cacert")
        .arg(&ca_file)
        .arg(format!("https://upstream.test:{port}/one"))
        .arg(format!("https://upstream.test:{port}/two"))
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "curl failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&out.stdout),
        "hellohello",
        "both fetches returned their body"
    );
    let paths: Vec<String> = upstream
        .heads()
        .iter()
        .filter_map(|h| h.split_whitespace().nth(1).map(str::to_string))
        .collect();
    assert_eq!(paths, vec!["/one", "/two"], "both requests were forwarded");
    assert_eq!(
        tunnels.load(Ordering::Relaxed),
        1,
        "and the client opened one tunnel for the pair"
    );
}

/// A loopback TLS upstream that serves one request per connection and then closes, accepting as many
/// connections as it is given — [`spawn_upstream`]'s shape, without the one-shot listener, so a test
/// can see what a client does *after* a response this one deliberately mis-serves.
fn spawn_upstream_per_connection(response: &'static [u8]) -> (SocketAddr, CertificateDer<'static>) {
    let ca = Arc::new(Ca::ephemeral().unwrap());
    let ca_der = ca.ca_cert_der();
    let server_config = Arc::new(server_tls(ca));
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    thread::spawn(move || {
        while let Ok((sock, _)) = listener.accept() {
            let config = server_config.clone();
            thread::spawn(move || {
                let Ok(conn) = ServerConnection::new(config) else {
                    return;
                };
                let mut tls = StreamOwned::new(conn, sock);
                let mut br = BufReader::new(&mut tls);
                let mut line = String::new();
                loop {
                    line.clear();
                    match br.read_line(&mut line) {
                        Ok(0) | Err(_) => return,
                        Ok(_) if line == "\r\n" || line == "\n" => break,
                        Ok(_) => {}
                    }
                }
                let _ = tls.write_all(response);
                let _ = tls.flush();
            });
        }
    });
    (addr, ca_der)
}

/// The other half of the reuse condition, and the one the head cannot answer: a response that ended
/// short of the length it declared leaves the exchange at a position nobody knows. The head said
/// `keep-alive` before the body proved otherwise, which is exactly why the announcement is necessary
/// and never sufficient — the turn still has to close.
///
/// The harm of holding on is what the deadline measures: the client is waiting on a body that will
/// never arrive, and only the close tells it so. A tunnel kept open makes it wait out the idle bound
/// instead, which is a hang rather than a truncation.
#[test]
fn a_response_that_ends_short_of_its_declared_length_ends_the_tunnel() {
    let (addr, upstream_ca) =
        spawn_upstream_per_connection(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhel");
    let (ctx, proxy_ca_der) = reuse_ctx(upstream_ca, true, vec![]);
    let port = addr.port();
    let (tx, rx) = std::sync::mpsc::channel();
    thread::spawn(move || {
        let _ = tx.send(through_one_tunnel(
            ctx,
            proxy_ca_der,
            "upstream.test",
            port,
            &[
                b"GET /one HTTP/1.1\r\nHost: upstream.test\r\n\r\n",
                b"GET /two HTTP/1.1\r\nHost: upstream.test\r\n\r\n",
            ],
            false,
        ));
    });
    let got = rx
        .recv_timeout(UPSTREAM_WAIT)
        .expect("the client must be released by the close, not left to wait out the idle bound")
        .unwrap();
    assert_eq!(
        got.len(),
        1,
        "a truncated response ends the tunnel: {got:?}"
    );
    assert!(
        got[0].ends_with("hel"),
        "what did arrive was relayed: {got:?}"
    );
}

/// The same condition read from the other side: an upstream that put bytes on the wire after the
/// response it framed. The client's leg is perfectly well formed — it can read this response and
/// send another — but sbx no longer knows what the *upstream* was doing, and a proxy that cannot say
/// where one message ended has no business starting to read the next one on either leg.
#[test]
fn an_upstream_that_says_more_than_it_framed_ends_the_tunnel() {
    let (addr, upstream_ca) =
        spawn_upstream_per_connection(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhelloand more");
    let (ctx, proxy_ca_der) = reuse_ctx(upstream_ca, true, vec![]);
    let got = through_one_tunnel(
        ctx,
        proxy_ca_der,
        "upstream.test",
        addr.port(),
        &[
            b"GET /one HTTP/1.1\r\nHost: upstream.test\r\n\r\n",
            b"GET /two HTTP/1.1\r\nHost: upstream.test\r\n\r\n",
        ],
        false,
    )
    .unwrap();
    assert_eq!(got.len(), 1, "the tunnel ends with the doubt: {got:?}");
    assert!(
        got[0].ends_with("hello"),
        "and only the framed body was relayed: {got:?}"
    );
}

/// The client's own `Connection: close` is the client saying this is its last request on the tunnel.
/// Answering it with an offer of another would be sbx telling the client something it did not ask.
#[test]
fn a_client_that_asks_to_close_is_not_offered_another_request() {
    let (addr, upstream_ca, _upstream) =
        spawn_keepalive_upstream(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello");
    let (ctx, proxy_ca_der) = reuse_ctx(upstream_ca, true, vec![]);
    let got = through_one_tunnel(
        ctx,
        proxy_ca_der,
        "upstream.test",
        addr.port(),
        &[
            b"GET /one HTTP/1.1\r\nHost: upstream.test\r\nConnection: close\r\n\r\n",
            b"GET /two HTTP/1.1\r\nHost: upstream.test\r\n\r\n",
        ],
        false,
    )
    .unwrap();
    assert_eq!(
        got.len(),
        1,
        "the tunnel ended where the client said it would"
    );
    assert!(
        got[0].to_lowercase().contains("connection: close"),
        "and said so in the response: {got:?}"
    );
}

/// The trap that makes reuse a regression if it is missed: the upstream's `Connection` and
/// `Keep-Alive` describe the *upstream* leg, and both legs are held on terms of their own. Relayed
/// unchanged, a `Keep-Alive: timeout=60` would tell the client it has a minute on a tunnel sbx holds
/// for its idle bound — so the client's next request would go into a connection already gone: an
/// idempotent one silently retried (doubling the traffic reuse was meant to save), a `POST` failed.
#[test]
fn the_client_leg_is_held_on_sbx_terms_not_the_upstream_leg_s() {
    let (addr, upstream_ca, _upstream) = spawn_keepalive_upstream(
            b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: keep-alive\r\nKeep-Alive: timeout=60\r\n\r\nhello",
        );
    let (ctx, proxy_ca_der) = reuse_ctx(upstream_ca, true, vec![]);
    let got = through_proxy_repeatedly(
        ctx,
        proxy_ca_der,
        "upstream.test",
        addr.port(),
        &[b"GET /one HTTP/1.1\r\nHost: upstream.test\r\n\r\n"],
    )
    .unwrap();
    let head = got[0].split("\r\n\r\n").next().unwrap().to_lowercase();
    assert!(
        head.contains("connection: keep-alive"),
        "the tunnel is offered a further request: {:?}",
        got[0]
    );
    assert!(
        head.contains(&format!(
            "keep-alive: timeout={}",
            crate::allowlist::DEFAULT_IDLE_TIMEOUT.as_secs()
        )),
        "on sbx's own idle bound: {:?}",
        got[0]
    );
    assert!(
        !head.contains("timeout=60"),
        "and never on the upstream leg's: {:?}",
        got[0]
    );
    assert!(
        got[0].ends_with("hello"),
        "the body is untouched: {:?}",
        got[0]
    );
}

/// An upstream that says it is closing is taken at its word, however willing the proxy is to
/// reuse: the next request opens its own connection rather than writing into a closing one.
#[test]
fn an_upstream_that_announces_a_close_is_not_reused() {
    let (addr, upstream_ca, upstream) = spawn_keepalive_upstream(
        b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello",
    );
    let (ctx, proxy_ca_der) = reuse_ctx(upstream_ca, true, vec![]);
    through_proxy_repeatedly(
        ctx,
        proxy_ca_der,
        "upstream.test",
        addr.port(),
        &[
            b"GET /one HTTP/1.1\r\nHost: upstream.test\r\n\r\n",
            b"GET /two HTTP/1.1\r\nHost: upstream.test\r\n\r\n",
        ],
    )
    .unwrap();
    assert_eq!(
        upstream.connections(),
        2,
        "a connection the upstream is closing must not be reused"
    );
}

/// The partition that matters most: a credential scoped to one path must not widen its reach
/// through a shared connection. Two requests to the same host and port, one receiving the
/// injection and one not, are two different keys — so they get two different connections, even
/// though everything about the address matches.
#[test]
fn a_path_scoped_credential_partitions_the_pool() {
    let (addr, upstream_ca, upstream) =
        spawn_keepalive_upstream(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello");
    let (ctx, proxy_ca_der) = reuse_ctx(
        upstream_ca,
        true,
        vec![injection(
            "upstream.test:*/secret",
            "Authorization",
            "Bearer sbx",
        )],
    );
    through_proxy_repeatedly(
        ctx,
        proxy_ca_der,
        "upstream.test",
        addr.port(),
        &[
            b"GET /secret HTTP/1.1\r\nHost: upstream.test\r\n\r\n",
            b"GET /public HTTP/1.1\r\nHost: upstream.test\r\n\r\n",
        ],
    )
    .unwrap();
    // Pinned first: the two requests really do differ in what they carry. Without this the
    // assertion below would pass just as well if the injection matched neither of them.
    let heads = upstream.heads();
    assert_eq!(
        heads.len(),
        2,
        "both requests reached the upstream: {heads:?}"
    );
    assert!(
        heads[0]
            .to_ascii_lowercase()
            .contains("authorization: bearer sbx"),
        "the scoped path carries the credential: {heads:?}"
    );
    assert!(
        !heads[1].to_ascii_lowercase().contains("authorization"),
        "the other path carries none: {heads:?}"
    );
    assert_eq!(
        upstream.connections(),
        2,
        "a connection that carried a credential is not offered to a request without it"
    );
}

/// Two requests that DO share a credential share a connection — the other half of the partition,
/// without which the rule above would be indistinguishable from reuse simply not working.
#[test]
fn two_requests_carrying_the_same_credential_share_a_connection() {
    let (addr, upstream_ca, upstream) =
        spawn_keepalive_upstream(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello");
    let (ctx, proxy_ca_der) = reuse_ctx(
        upstream_ca,
        true,
        vec![injection("upstream.test:*", "Authorization", "Bearer sbx")],
    );
    through_proxy_repeatedly(
        ctx,
        proxy_ca_der,
        "upstream.test",
        addr.port(),
        &[
            b"GET /one HTTP/1.1\r\nHost: upstream.test\r\n\r\n",
            b"GET /two HTTP/1.1\r\nHost: upstream.test\r\n\r\n",
        ],
    )
    .unwrap();
    let heads = upstream.heads();
    assert!(
        heads
            .iter()
            .all(|h| h.to_ascii_lowercase().contains("authorization: bearer sbx")),
        "both requests carry the same credential: {heads:?}"
    );
    assert_eq!(upstream.connections(), 1);
}

/// Install `Bearer after` for `upstream.test` in the proxy's copy of the credentials on the first
/// call of the supervisor's resolver: during the first request's check, after that request took its
/// snapshot.
fn replaced_during_the_first_check(ctx: &ProxyCtx) {
    let installs = Arc::clone(&ctx.credentials);
    let first = std::sync::atomic::AtomicBool::new(true);
    ctx.link
        .judge()
        .expect("a test proxy carries its own judge")
        .set_resolver(Arc::new(move |_| {
            if first.swap(false, Ordering::SeqCst) {
                installs.replace(super::inject::CredentialSet {
                    injections: vec![injection(
                        "upstream.test:*",
                        "Authorization",
                        "Bearer after",
                    )],
                    needles: Vec::new(),
                });
            }
            Ok(vec![IpAddr::from([127, 0, 0, 1])])
        }));
}

/// What the proxy answers to an absolute-form `GET` of `path` on `upstream.test`.
fn forwarded(ctx: &ProxyCtx, port: u16, path: &str) -> String {
    let bytes = format!(
        "GET https://upstream.test:{port}/{path} HTTP/1.1\r\nHost: upstream.test:{port}\r\n\r\n"
    )
    .into_bytes();
    let head = parse_head(&bytes).unwrap();
    let (method, target) = request_line_parts(&head.request_line).unwrap();
    let (client, mut peer) = UnixStream::pair().unwrap();
    let who = Who::nobody();
    handle_https_forward(client, &head, &bytes, &method, &target, ctx, &who).unwrap();
    let mut got = String::new();
    peer.read_to_string(&mut got).unwrap();
    got
}

/// A late `401` says nothing about the value in force: it answers a request that carried the one a
/// re-resolution has replaced since. Asking the source again would find the value already installed,
/// and take that for the proof it has nothing newer. The next refusal, of the value in force, is
/// asked about.
///
/// `sends` makes two requests through the proxy, one after the other.
fn a_late_refusal_asks_for_nothing(
    sends: impl FnOnce(Arc<ProxyCtx>, CertificateDer<'static>, u16),
) {
    let (addr, upstream_ca, upstream) =
        spawn_keepalive_upstream(b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\n\r\n");
    let before = vec![injection(
        "upstream.test:*",
        "Authorization",
        "Bearer before",
    )];
    let (ctx, proxy_ca_der) = reuse_ctx(upstream_ca, true, before.clone());
    let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let asked = Arc::clone(&calls);
    let supervisors = Arc::new(Credentials::new(
        before,
        Vec::new(),
        crate::sandbox::redact::MIN_LEN_DEFAULT,
        Vec::new(),
    ));
    let refresh = CredentialRefresh::answering(supervisors, move |_| {
        asked.fetch_add(1, Ordering::SeqCst);
        let refreshed = injection("upstream.test:*", "Authorization", "Bearer refreshed");
        Ok((vec![refreshed], Vec::new()))
    });
    let ctx = Arc::into_inner(ctx).expect("held here alone");
    let ctx = Arc::new(ctx.with_refresh(Arc::new(refresh)));
    replaced_during_the_first_check(&ctx);
    sends(Arc::clone(&ctx), proxy_ca_der, addr.port());
    let heads = upstream.heads();
    for (at, value) in ["Bearer before", "Bearer after"].into_iter().enumerate() {
        assert!(
            heads[at].contains(value),
            "request {at} must carry {value}: {heads:?}"
        );
    }
    assert_eq!(heads.len(), 2, "{heads:?}");
    assert_eq!(calls.load(Ordering::SeqCst), 1, "the second refusal alone");
    let set = ctx.credentials.snapshot();
    assert_eq!(set.injections[0].value(), "Bearer refreshed");
}

/// [`a_late_refusal_asks_for_nothing`], through a tunnel.
#[test]
fn a_late_refusal_of_a_replaced_value_asks_for_nothing_in_a_tunnel() {
    a_late_refusal_asks_for_nothing(|ctx, proxy_ca_der, port| {
        let request: &[u8] = b"GET / HTTP/1.1\r\nHost: upstream.test\r\n\r\n";
        let requests = [request, request];
        through_proxy_repeatedly(ctx, proxy_ca_der, "upstream.test", port, &requests).unwrap();
    });
}

/// [`a_late_refusal_asks_for_nothing`], for requests in absolute form.
#[test]
fn a_late_refusal_of_a_replaced_value_asks_for_nothing_when_forwarded() {
    a_late_refusal_asks_for_nothing(|ctx, _, port| {
        for path in ["one", "two"] {
            let got = forwarded(&ctx, port, path);
            assert!(got.starts_with("HTTP/1.1 401"), "{got:?}");
        }
    });
}

/// A re-resolution landing while a request waits on the supervisor's check does not let the
/// connection that request parks be offered to one carrying the value the re-resolution installed.
///
/// The pool key pairs the injection positions with the credential generation, because positions
/// are equal across a re-resolution. Both have to describe the state the request carries: a key
/// whose positions come from the request's snapshot and whose generation was read later, after a
/// replacement, is the key every request under the new state builds too.
///
/// The supervisor's resolver installs the new state on its first call, during the first request's
/// check: after that request took its snapshot and before its key is built.
#[test]
fn a_re_resolution_during_a_requests_check_does_not_share_its_connection_across_values() {
    let (addr, upstream_ca, upstream) =
        spawn_keepalive_upstream(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello");
    let (ctx, proxy_ca_der) = reuse_ctx(
        upstream_ca,
        true,
        vec![injection(
            "upstream.test:*",
            "Authorization",
            "Bearer before",
        )],
    );
    replaced_during_the_first_check(&ctx);
    through_proxy_repeatedly(
        ctx,
        proxy_ca_der,
        "upstream.test",
        addr.port(),
        &[
            b"GET /one HTTP/1.1\r\nHost: upstream.test\r\n\r\n",
            b"GET /two HTTP/1.1\r\nHost: upstream.test\r\n\r\n",
        ],
    )
    .unwrap();
    let heads: Vec<String> = upstream
        .heads()
        .iter()
        .map(|h| h.to_ascii_lowercase())
        .collect();
    assert_eq!(
        heads.len(),
        2,
        "both requests reached the upstream: {heads:?}"
    );
    assert!(
        heads[0].contains("authorization: bearer before"),
        "precondition: the first request carries the value it was admitted under: {heads:?}"
    );
    assert!(
        heads[1].contains("authorization: bearer after"),
        "precondition: the second carries the re-resolved one: {heads:?}"
    );
    assert_eq!(
        upstream.connections(),
        2,
        "a connection that carried one value is not offered to a request carrying another"
    );
}

/// [`a_re_resolution_during_a_requests_check_does_not_share_its_connection_across_values`], on the
/// absolute-form plane, whose pool key is built the same way from its own snapshot.
#[test]
fn a_re_resolution_during_a_forwarded_requests_check_does_not_share_its_connection_across_values() {
    let (addr, upstream_ca, upstream) =
        spawn_keepalive_upstream(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello");
    let (ctx, _) = reuse_ctx(
        upstream_ca,
        true,
        vec![injection(
            "upstream.test:*",
            "Authorization",
            "Bearer before",
        )],
    );
    replaced_during_the_first_check(&ctx);
    for path in ["one", "two"] {
        let got = forwarded(&ctx, addr.port(), path);
        assert!(
            got.ends_with("hello"),
            "the {path} request was answered: {got:?}"
        );
    }
    let heads: Vec<String> = upstream
        .heads()
        .iter()
        .map(|h| h.to_ascii_lowercase())
        .collect();
    assert_eq!(
        heads.len(),
        2,
        "both requests reached the upstream: {heads:?}"
    );
    assert!(
        heads[0].contains("authorization: bearer before"),
        "precondition: the first request carries the value it was admitted under: {heads:?}"
    );
    assert!(
        heads[1].contains("authorization: bearer after"),
        "precondition: the second carries the re-resolved one: {heads:?}"
    );
    assert_eq!(
        upstream.connections(),
        2,
        "a connection that carried one value is not offered to a request carrying another"
    );
}

/// A response head only sbx can read must not become a connection both sides think they agree on.
///
/// `Content-Length : 5` is malformed -- RFC 9112 §5.1 admits no whitespace before the colon -- and
/// a response head crosses to the cage as it arrived, so the cage's client reads that line as
/// whatever its own parser makes of it. Framing the body by it and then offering the connection for
/// another request is the response-side desync: sbx stops after five bytes and reads what follows
/// as the next head, while the client is still delimiting the first body. With such a head
/// accepted, the cage would be handed `Content-Length : 5` alongside sbx's own
/// `Connection: keep-alive` and `Keep-Alive: timeout=10`.
#[test]
fn a_response_head_sbx_alone_can_frame_does_not_keep_the_connection() {
    let response: &'static [u8] = b"HTTP/1.1 200 OK\r\nContent-Length : 5\r\n\r\nhello";
    let (addr, upstream_ca, up) = spawn_upstream("upstream.test", response);
    let (ctx, proxy_ca_der) = reuse_ctx(upstream_ca, true, vec![]);
    let pool_ctx = ctx.clone();
    let got = through_proxy(
        ctx,
        proxy_ca_der,
        "upstream.test",
        "upstream.test",
        addr.port(),
        b"GET /one HTTP/1.1\r\nHost: upstream.test\r\n\r\n",
    )
    .unwrap();
    up.join().unwrap();
    assert!(
        got.to_ascii_lowercase().contains("connection: close"),
        "a head sbx cannot read must not carry an offer of reuse: {got:?}"
    );
    assert!(
        !got.to_ascii_lowercase().contains("keep-alive"),
        "nor the upstream's own hop parameters: {got:?}"
    );
    // Degrading is not refusing: the response still crosses in full, delimited by the close.
    assert!(
        got.ends_with("hello"),
        "the body still reaches the cage: {got:?}"
    );
    assert_eq!(
        pool_ctx.pool.as_ref().unwrap().len(),
        0,
        "and the connection is not parked for a later request"
    );
}

/// The residual the socket alone cannot show: the start of a record past the message arrived with
/// its end, so the proxy's read of the response took it into rustls, and nothing is left in the
/// kernel to see. The connection is not parked, and each request gets a connection of its own.
#[test]
fn a_connection_whose_last_read_took_part_of_a_record_is_not_reused() {
    let (addr, upstream_ca, upstream) =
        spawn_keepalive_upstream_with(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello", true);
    let (ctx, proxy_ca_der) = reuse_ctx(upstream_ca, true, vec![]);
    let pool_ctx = ctx.clone();
    let got = through_proxy_repeatedly(
        ctx,
        proxy_ca_der,
        "upstream.test",
        addr.port(),
        &[
            b"GET /one HTTP/1.1\r\nHost: upstream.test\r\n\r\n",
            b"GET /two HTTP/1.1\r\nHost: upstream.test\r\n\r\n",
        ],
    )
    .unwrap();
    for resp in &got {
        assert!(resp.ends_with("hello"), "both responses arrive: {resp:?}");
    }
    assert_eq!(
        upstream.connections(),
        2,
        "the first connection is not reused"
    );
    assert_eq!(
        pool_ctx.pool.as_ref().unwrap().len(),
        0,
        "nor parked at all"
    );
}

/// A connection is only reusable if the message that just crossed it accounted for every byte the
/// upstream sent. Anything past the end means the connection has moved on from that message, and
/// nobody knows to what.
///
/// Both body sizes are here because the residue lands somewhere different in each, and a
/// different guard catches it. A small response is read through the proxy's own buffered reader,
/// so the residue stays there; a body past that reader's capacity is read straight through to the
/// TLS session, so the residue ends up inside **rustls** instead. Checking one place would hand a
/// poisoned connection to the next request in the other case.
#[test]
fn a_connection_holding_bytes_past_the_message_is_not_reused() {
    for (len, where_it_lands) in [(5usize, "the proxy's reader"), (RELAY_CHUNK * 2, "rustls")] {
        let mut response = format!("HTTP/1.1 200 OK\r\nContent-Length: {len}\r\n\r\n").into_bytes();
        response.extend(std::iter::repeat_n(b'x', len));
        response.extend_from_slice(b"BYTES-THE-MESSAGE-DID-NOT-CLAIM");
        let response: &'static [u8] = Box::leak(response.into_boxed_slice());

        let (addr, upstream_ca, upstream) = spawn_keepalive_upstream(response);
        let (ctx, proxy_ca_der) = reuse_ctx(upstream_ca, true, vec![]);
        let pool_ctx = ctx.clone();
        let got = through_proxy_repeatedly(
            ctx,
            proxy_ca_der,
            "upstream.test",
            addr.port(),
            &[
                b"GET /one HTTP/1.1\r\nHost: upstream.test\r\n\r\n",
                b"GET /two HTTP/1.1\r\nHost: upstream.test\r\n\r\n",
            ],
        )
        .unwrap();
        // The framing still holds: the cage gets its declared body, and not one byte of the residue.
        assert!(
            !got[0].contains("BYTES-THE-MESSAGE-DID-NOT-CLAIM"),
            "the relay must stop at the end of the message ({where_it_lands})"
        );
        assert_eq!(
            upstream.connections(),
            2,
            "a connection with bytes left in {where_it_lands} must not serve another request"
        );
        assert_eq!(
            pool_ctx.pool.as_ref().unwrap().len(),
            0,
            "nor be parked at all ({where_it_lands})"
        );
    }
}

/// An upstream that closes without answering is named: a `502 upstream-closed`. Relaying nothing
/// and ending the tunnel would read to the cage as a successful empty response. That is also where
/// the one failure reuse can produce surfaces — a connection the far side closed between the pool's
/// probe and the write — so it must not be a silent success.
#[test]
fn an_upstream_that_closes_without_answering_is_refused_rather_than_relayed_empty() {
    let (addr, upstream_ca, up) = spawn_upstream("upstream.test", b"");
    let (ctx, proxy_ca_der) = reuse_ctx(upstream_ca, false, vec![]);
    let got = through_proxy(
        ctx,
        proxy_ca_der,
        "upstream.test",
        "upstream.test",
        addr.port(),
        b"GET /p HTTP/1.1\r\nHost: upstream.test\r\n\r\n",
    )
    .unwrap();
    up.join().unwrap();
    assert!(got.contains("502 Bad Gateway"), "expected a 502: {got:?}");
    assert!(
        got.contains("upstream-closed"),
        "and the reason must name what happened: {got:?}"
    );
}

/// An upstream that closes without answering is refused on the cleartext plane as on the others:
/// a `502 upstream-closed`, not an empty success.
#[test]
fn a_cleartext_upstream_that_closes_without_answering_is_refused() {
    let (addr, _up_head) = spawn_plain_upstream(b"");
    let port = addr.port();
    let rule = format!("http://upstream.test:{port}");
    let ctx = Arc::new(
        ProxyCtx::new(Arc::new(Ca::ephemeral().unwrap()), policy(&[rule.as_str()]))
            .unwrap()
            .with_resolver(Box::new(|_| Ok(vec![IpAddr::from([127, 0, 0, 1])]))),
    );
    let request = format!(
        "GET http://upstream.test:{port}/path HTTP/1.1\r\nHost: upstream.test:{port}\r\n\
         Connection: close\r\n\r\n"
    );
    let resp = through_cleartext(ctx, request.as_bytes()).unwrap();
    assert!(
        resp.contains("502 Bad Gateway") && resp.contains("upstream-closed"),
        "{resp:?}"
    );
}

/// The same ceiling on the cleartext plane, which reaches it by a second route.
///
/// Stopping the head relay is not enough on its own here. Past the ceiling there is no final head,
/// so the framing is "read to the close", and a plane that did not ask why would hand what remains
/// of the upstream's stream to the client as a body: the flood crosses anyway, on a leg whose read
/// bound the response stream has already lifted. So this plane answers the refusal like the other
/// two rather than falling through to the body relay.
#[test]
fn a_cleartext_upstream_flooding_interim_heads_is_refused_too() {
    let mut wire = Vec::new();
    for _ in 0..64 {
        wire.extend_from_slice(b"HTTP/1.1 100 Continue\r\n\r\n");
    }
    let response: &'static [u8] = Box::leak(wire.into_boxed_slice());
    let (addr, _up_head) = spawn_plain_upstream(response);
    let port = addr.port();
    let rule = format!("http://upstream.test:{port}");
    let ctx = Arc::new(
        ProxyCtx::new(Arc::new(Ca::ephemeral().unwrap()), policy(&[rule.as_str()]))
            .unwrap()
            .with_resolver(Box::new(|_| Ok(vec![IpAddr::from([127, 0, 0, 1])]))),
    );
    let request = format!(
        "GET http://upstream.test:{port}/path HTTP/1.1\r\nHost: upstream.test:{port}\r\n\
         Connection: close\r\n\r\n"
    );
    let resp = through_cleartext(ctx, request.as_bytes()).unwrap();
    let crossed = resp.matches("100 Continue").count();
    assert!(
        crossed < 64,
        "the flood must stop at the ceiling on this plane too, {crossed} crossed: {resp:?}"
    );
    assert!(
        resp.contains("502") && resp.contains("interim-head-cap"),
        "and the client must be told which ceiling ended its request: {resp:?}"
    );
}

/// The ceiling on interim heads, on the plane that answers it. The upstream never sends a final
/// head at all, so the exchange ends in a refusal either way: what this pins is *which* one, since
/// an upstream cut off for flooding the client is not one that closed, and a reader chasing a
/// stalled request needs the two told apart.
#[test]
fn an_upstream_flooding_interim_heads_is_refused_under_its_own_reason() {
    let mut wire = Vec::new();
    for _ in 0..64 {
        wire.extend_from_slice(b"HTTP/1.1 100 Continue\r\n\r\n");
    }
    let response: &'static [u8] = Box::leak(wire.into_boxed_slice());
    let (addr, upstream_ca, up) = spawn_upstream("upstream.test", response);
    let (ctx, proxy_ca_der) = reuse_ctx(upstream_ca, false, vec![]);
    let got = through_proxy(
        ctx,
        proxy_ca_der,
        "upstream.test",
        "upstream.test",
        addr.port(),
        b"GET /p HTTP/1.1\r\nHost: upstream.test\r\n\r\n",
    )
    .unwrap();
    up.join().unwrap();
    assert!(got.contains("502 Bad Gateway"), "expected a 502: {got:?}");
    assert!(
        got.contains("interim-head-cap"),
        "the refusal must name the ceiling that was reached, not the close that followed: {got:?}"
    );
    let crossed = got.matches("100 Continue").count();
    assert!(
        crossed < 64,
        "and the relay must have stopped short of the flood, {crossed} crossed"
    );
}

/// The event log redacts a configured secret out of a request's path **before** it enters the
/// ring — the outbound-secret block is the sharp case, since its query is exactly the one
/// carrying the secret. So even in owner-only RAM the log never holds the raw credential.
#[test]
fn a_logged_path_has_its_secret_query_redacted_at_push() {
    use crate::sandbox::control::{LOG_RING_CAP, LogRing, LogVerdict};
    let ca = Arc::new(Ca::ephemeral().unwrap());
    let der = ca.ca_cert_der();
    let log = Arc::new(LogRing::new(LOG_RING_CAP));
    let ctx = Arc::new(
        ProxyCtx::new(ca, policy(&["host.test:*"]))
            .unwrap()
            .with_events(crate::sandbox::proxy::events::for_log(log.clone(), None))
            .unwrap()
            .with_redactions(vec![SecretNeedle::named(
                "test-secret",
                b"s3cret-token-value".to_vec(),
            )])
            .with_resolver(Box::new(|_| {
                panic!("resolve must not run on a secret leak")
            })),
    );
    let resp = through_proxy(
        ctx,
        der,
        "host.test",
        "host.test",
        8443,
        b"GET /v1/x?token=s3cret-token-value HTTP/1.1\r\nHost: host.test\r\n\r\n",
    )
    .unwrap();
    assert!(resp.contains("outbound-secret"), "{resp:?}");
    let events = log.snapshot(None, None, false).events;
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].verdict, LogVerdict::Blocked);
    assert_eq!(events[0].reason, "outbound-secret");
    let path = events[0].path.as_deref().unwrap();
    assert!(
        !path.contains("s3cret-token-value"),
        "the secret must be masked out of the logged path: {path:?}"
    );
    assert!(
        path.starts_with("/v1/x?token=") && path.contains('*'),
        "the path is kept but the secret run is masked: {path:?}"
    );
}

/// A WebSocket handshake refused before it is decided is recorded as one whichever way it came, as
/// its verdict would be: for a value it carries, for a `Host` that is not its destination, for a
/// framing no two readers agree on, for a target that is none or that two readers would split. The
/// cleartext plane opens no WebSocket and records the `GET`.
#[test]
fn a_handshake_refused_before_its_verdict_is_recorded_as_a_websocket() {
    use crate::sandbox::control::{LOG_RING_CAP, LogRing};
    for way in [Way::Tunnel, Way::Absolute, Way::Clear] {
        let (this, twice) = (
            "host.test:8443",
            "Content-Length: 0\r\nContent-Length: 0\r\n",
        );
        for (target, host, more, reason) in [
            (
                "/chat",
                this,
                "X-A: s3cret-token-value\r\n",
                "outbound-secret",
            ),
            ("/chat", "other.test:8443", "", "host-mismatch"),
            ("/chat", this, twice, "bad-request:dup-content-length"),
            ("/chat#part", this, "", "bad-request"),
            // Behind the port of an absolute-form target, a port there is none of.
            ("9999/chat", this, "", "bad-request"),
        ] {
            let ca = Arc::new(Ca::ephemeral().unwrap());
            let der = ca.ca_cert_der();
            let log = Arc::new(LogRing::new(LOG_RING_CAP));
            let ctx = Arc::new(
                ProxyCtx::new(ca, policy(&["{*,WS} host.test:*"]))
                    .unwrap()
                    .with_events(crate::sandbox::proxy::events::for_log(log.clone(), None))
                    .unwrap()
                    .with_redactions(vec![SecretNeedle::named(
                        "test-secret",
                        b"s3cret-token-value".to_vec(),
                    )])
                    .with_resolver(Box::new(|_| panic!("nothing of this is decided"))),
            );
            let request = format!(
                "GET {target} HTTP/1.1\r\nHost: {host}\r\nUpgrade: websocket\r\n\
                 Connection: Upgrade\r\n{more}\r\n"
            );
            let got = way.asks(ctx, der, "host.test", 8443, request.as_bytes());
            assert!(got.contains(reason), "{way:?}, {target}: {got:?}");
            let events = log.snapshot(None, None, false).events;
            let recorded: Vec<_> = events
                .iter()
                .map(|e| (e.method.as_deref(), e.reason.as_str()))
                .collect();
            let named = match way {
                Way::Clear => "GET",
                Way::Tunnel | Way::Absolute => "WS",
            };
            assert_eq!(recorded, [(Some(named), reason)], "{way:?}, {target}");
        }
    }
}

/// `with_control` turns the stderr park notices on, but honors a policy that silenced them
/// (`[network] ask_notice = false`) — and the union with the built-in set must preserve that. The
/// supervisor, which prints the notice, reads the same setting the proxy does.
#[test]
fn with_control_honors_the_policy_ask_notice() {
    let pending = Arc::new(crate::sandbox::control::PendingState::new());

    // Default policy → the notice is on under `with_control`.
    let on = ProxyCtx::new(Arc::new(Ca::ephemeral().unwrap()), EgressPolicy::default())
        .unwrap()
        .with_control(super::link::Link::detached());
    assert!(on.notices, "the park notice is on by default");
    assert!(
        on.parks(pending.clone()).notices,
        "the supervisor prints the notice the proxy counts on"
    );

    // A policy that silenced the notice → off, surviving the built-in union in `new`.
    let off = ProxyCtx::new(
        Arc::new(Ca::ephemeral().unwrap()),
        EgressPolicy::default().with_ask_notice(false),
    )
    .unwrap()
    .with_control(super::link::Link::detached());
    assert!(
        !off.notices,
        "ask_notice = false suppresses the park notice"
    );
    assert!(
        !off.parks(pending).notices,
        "and the supervisor prints none"
    );
}

/// The shared notice renderer: plain when the palette is plain (a captured/piped run), and
/// carrying the ANSI spans when colored — with the `head` red and the actions yellow, joined
/// by ` — ` then `  |  `.
#[test]
fn egress_notice_line_is_plain_or_colored() {
    let actions = [
        ("allow", "sbx net allow x.test"),
        ("deny", "sbx net deny x.test"),
    ];
    let plain = egress_notice_line(
        &crate::style::Palette::plain(),
        "egress refused x.test:443",
        &actions,
    );
    assert_eq!(
        plain,
        "sbx: egress refused x.test:443 — allow: sbx net allow x.test  |  \
             deny: sbx net deny x.test"
    );
    let colored = egress_notice_line(
        &crate::style::Palette::colored(),
        "egress refused x.test:443",
        &actions[..1],
    );
    assert!(
        colored.contains("\x1b[1;31m"),
        "the head carries the red span"
    );
    assert!(
        colored.contains("\x1b[33m"),
        "the action carries the yellow span"
    );
    assert!(colored.ends_with("\x1b[0m"), "the line resets its styling");
}

/// The refusal body's `sbx net allow` suggestion names the app when the launch is an
/// `sbx app <name>` (so the rule is scoped to that app), and stays bare otherwise.
#[test]
fn allow_suggestion_names_the_app_when_set() {
    let bare = ProxyCtx::new(Arc::new(Ca::ephemeral().unwrap()), policy(&[])).unwrap();
    let of = |ctx: &ProxyCtx| {
        ctx.allow_suggestion(crate::sandbox::control::Proto::Https, "h.test", 443, "GET")
    };
    assert_eq!(of(&bare), "Allow it: sbx net allow h.test");
    let app = ProxyCtx::new(Arc::new(Ca::ephemeral().unwrap()), policy(&[]))
        .unwrap()
        .with_app(Some("demo-app".into()));
    assert_eq!(of(&app), "Allow it: sbx net allow h.test --app demo-app");
}

/// A request the policy does not allow is refused with 403 inside the tunnel, and the upstream
/// is never contacted (the verdict is reached before any connect).
#[test]
fn a_denied_host_is_refused_with_403() {
    let proxy_ca = Arc::new(Ca::ephemeral().unwrap());
    let proxy_ca_der = proxy_ca.ca_cert_der();
    let ctx = Arc::new(
        ProxyCtx::new(proxy_ca, policy(&["allowed.test:*"]))
            .unwrap()
            .with_resolver(Box::new(|_| {
                panic!("resolve must not run for a denied host")
            })),
    );
    let resp = through_proxy(
        ctx,
        proxy_ca_der,
        "denied.test",
        "denied.test",
        8443,
        b"GET / HTTP/1.1\r\nHost: denied.test\r\nConnection: close\r\n\r\n",
    )
    .unwrap();
    assert!(
        resp.contains("403"),
        "a denied host should get 403: {resp:?}"
    );
    assert!(
        resp.contains("denied-default"),
        "the refusal must name the motif (no allow rule matched): {resp:?}"
    );
    // The body carries the actionable hint (no app here → the bare form), so the human who
    // reads the response also sees how to permit it — no separate host-side message needed.
    assert!(
        resp.contains("Allow it: sbx net allow denied.test"),
        "the denied-default body must suggest `sbx net allow`: {resp:?}"
    );
}

/// Both head readers bound a head that never ends, and give that bound a cause of its own: an
/// [`OversizedHead`] is what the upgrade plane answers `upstream-head-too-large` for, and a head
/// the connection closed on is not one.
#[test]
fn read_head_buffered_bounds_a_line_with_no_terminator() {
    // a single oversized line with no terminator must error (bounded), not buffer unboundedly
    let mut flood = std::io::Cursor::new(vec![b'a'; 64 * 1024]);
    let err = read_head_buffered(&mut flood, 16 * 1024, far_deadline()).unwrap_err();
    assert!(err.to_string().contains("request head too large"), "{err}");
    assert!(is_oversized_head(&err), "{err:?}");
    let mut flood = std::io::Cursor::new(vec![b'a'; 64 * 1024]);
    let err = read_head_raw(&mut flood, 16 * 1024, far_deadline(), &mut Vec::new()).unwrap_err();
    assert!(is_oversized_head(&err), "{err:?}");
    // Cut short by a close, on either reader, the head is not an oversized one.
    let cut = b"GET / HTTP/1.1\r\nHost: x\r\n";
    let mut closed = std::io::Cursor::new(cut.to_vec());
    let err = read_head_buffered(&mut closed, 16 * 1024, far_deadline()).unwrap_err();
    assert!(!is_oversized_head(&err), "{err:?}");
    let mut closed = std::io::Cursor::new(cut.to_vec());
    let err = read_head_raw(&mut closed, 16 * 1024, far_deadline(), &mut Vec::new()).unwrap_err();
    assert!(!is_oversized_head(&err), "{err:?}");
    // a normal head within the bound still parses
    let mut ok = std::io::Cursor::new(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n".to_vec());
    assert!(read_head_buffered(&mut ok, 16 * 1024, far_deadline()).is_ok());
}

/// A session stopped and continued has the reads that wait with a limit interrupted. The head is
/// then read on, by the reader of a connection's first head as by that of the ones after it.
#[test]
fn an_interrupted_read_of_a_head_goes_on() {
    let head = b"GET / HTTP/1.1\r\nHost: x\r\n\r\n";
    let client = || crate::testutil::Trickle::new(head, vec![1], vec![true, false]);
    let mut got = Vec::new();
    read_head_raw(&mut client(), HEAD_MAX, far_deadline(), &mut got).expect("a head");
    assert_eq!(got, head);
    let mut buffered = io::BufReader::new(client());
    assert_eq!(
        read_head_buffered(&mut buffered, HEAD_MAX, far_deadline()).expect("a head"),
        head
    );
}

/// A client that sends its head one byte at a time, each byte inside the socket's read timeout, is
/// bounded by the head's own wall-clock budget rather than by `HEAD_MAX`.
///
/// The gap this closes: a receive timeout bounds one `read`, and every byte resets it, so without a
/// budget on the whole head the read ends only at `HEAD_MAX` — sixteen thousand pauses on one host
/// thread, holding one of `max_connections` slots for all of them.
///
/// Teeth: with the budget removed, the reader below serves all 16385 bytes and the error becomes
/// `request head too large`; both assertions fail.
#[test]
fn a_head_dripped_a_byte_at_a_time_is_bounded_by_its_deadline() {
    /// A client that never finishes a head: one byte per read, with a pause its deadline outlives.
    struct Drip {
        served: usize,
    }
    impl Read for Drip {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            thread::sleep(Duration::from_millis(1));
            self.served += 1;
            buf[0] = b'x';
            Ok(1)
        }
    }

    let mut drip = Drip { served: 0 };
    let mut head = Vec::new();
    let err = read_head_raw(
        &mut drip,
        HEAD_MAX,
        Instant::now() + Duration::from_millis(20),
        &mut head,
    )
    .unwrap_err();
    assert!(
        err.to_string().contains(READ_DEADLINE_PASSED),
        "the budget must be what ends the read: {err}"
    );
    assert!(
        drip.served < HEAD_MAX,
        "the read must stop on its budget, not on HEAD_MAX: {} bytes served",
        drip.served
    );
}

/// The same budget bounds the line-wise reader, where a drip inside a *single* line would otherwise
/// pass between two line boundaries untouched.
///
/// Teeth: a budget checked only between lines never fires here, because the whole flood is one line;
/// the read then ends on the line bound and the error becomes `request head too large`.
#[test]
fn a_head_dripped_inside_one_line_is_bounded_by_its_deadline() {
    struct DripLine;
    impl Read for DripLine {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            thread::sleep(Duration::from_millis(1));
            buf[0] = b'x';
            Ok(1)
        }
    }

    let mut drip = BufReader::new(DripLine);
    let err = read_head_buffered(
        &mut drip,
        HEAD_MAX,
        Instant::now() + Duration::from_millis(20),
    )
    .unwrap_err();
    assert!(
        err.to_string().contains(READ_DEADLINE_PASSED),
        "the budget must be what ends the read: {err}"
    );
}

/// A client that sends its head a byte at a time and never ends it is let go at the deadline of the
/// launch, at the entrance and inside a tunnel: each of its reads ends well within the time one
/// read has, so the deadline alone ends the whole.
///
/// The same time bounds the handshake and the wait for the first byte, which a machine that holds
/// the process back spends too, so it is well past what such a wait lasts.
#[test]
fn a_head_that_never_ends_is_refused_at_the_deadline_of_the_launch() {
    let answered = |inside: bool| {
        let proxy_ca = Arc::new(Ca::ephemeral().unwrap());
        let proxy_ca_der = proxy_ca.ca_cert_der();
        let ctx = ProxyCtx::new(proxy_ca, policy(&["host.test:*"]))
            .unwrap()
            .with_timeout(Duration::from_secs(5));
        let (_dir, path) = serving(Arc::new(ctx));
        let between = Some(Duration::from_millis(50));
        if inside {
            let tunnel = open_tunnel(&path, proxy_ca_der, "host.test", "host.test", 443).unwrap();
            tunnel.sock.set_read_timeout(between).unwrap();
            drips(tunnel, left_in_the_tunnel)
        } else {
            let sock = connect_to(&path);
            sock.set_read_timeout(between).unwrap();
            drips(sock, |mut sock| {
                let mut left = Vec::new();
                let _ = sock.read_to_end(&mut left);
                left
            })
        }
    };
    let (outside, inside) = thread::scope(|s| {
        let inside = s.spawn(|| answered(true));
        (answered(false), inside.join().unwrap())
    });
    for (answer, at) in [(outside, "the entrance"), (inside, "inside a tunnel")] {
        assert!(
            answer.contains(" 400 ") && answer.contains(UNREADABLE_HEAD),
            "{at}: {answer:?}"
        );
    }
}

/// What a client that sends a byte at every read of `stream` that ends with nothing is answered,
/// `left` being how it reads what the proxy said before it closed.
fn drips<S: Read + Write>(mut stream: S, left: impl FnOnce(S) -> Vec<u8>) -> String {
    let mut answer = Vec::new();
    let give_up = Instant::now() + UPSTREAM_WAIT / 2;
    while Instant::now() < give_up {
        // A write is refused once the proxy has closed, and what it said before is still to read.
        // Any other error is a handshake that is not over.
        let sent = stream.write_all(b"x").and_then(|()| stream.flush());
        if sent.is_err_and(|e| {
            matches!(
                e.kind(),
                io::ErrorKind::BrokenPipe | io::ErrorKind::ConnectionReset
            )
        }) {
            answer.extend(left(stream));
            break;
        }
        let mut said = [0; 1024];
        match stream.read(&mut said) {
            Ok(0) => break,
            Ok(n) => answer.extend(&said[..n]),
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock
                        | io::ErrorKind::TimedOut
                        | io::ErrorKind::Interrupted
                ) => {}
            Err(_) => break,
        }
    }
    String::from_utf8_lossy(&answer).into_owned()
}

/// What a client inside a tunnel has still to read once a write of its is refused. A read of the
/// stream begins by sending again what was refused, and ends there, so its records are read beneath
/// it.
fn left_in_the_tunnel(mut tunnel: StreamOwned<ClientConnection, UnixStream>) -> Vec<u8> {
    let mut left = Vec::new();
    while tunnel
        .conn
        .read_tls(&mut tunnel.sock)
        .is_ok_and(|read| read > 0)
        && tunnel.conn.process_new_packets().is_ok()
    {}
    let _ = tunnel.conn.reader().read_to_end(&mut left);
    left
}

/// Every spelling of the blank line that ends a head ends one on the byte-wise reader the entrance
/// uses, as they already did on the line-wise reader inside a tunnel — and none of them reads a byte
/// past the head, which on the entrance is the first byte of the TLS ClientHello.
///
/// Teeth: with `\r\n\r\n` as the only terminator, the three bare-LF spellings never terminate, so
/// the reader runs to its deadline and the `unwrap` fails.
#[test]
fn every_spelling_of_the_blank_line_ends_a_head() {
    for head in [
        b"CONNECT h:443 HTTP/1.1\r\nHost: h\r\n\r\n".as_slice(),
        b"CONNECT h:443 HTTP/1.1\nHost: h\n\n",
        b"CONNECT h:443 HTTP/1.1\r\nHost: h\r\n\n",
        b"CONNECT h:443 HTTP/1.1\nHost: h\n\r\n",
    ] {
        // 0x16 is the TLS record type the handshake starts with: it must still be in the stream.
        let mut stream = io::Cursor::new([head, b"\x16"].concat());
        let mut got = Vec::new();
        read_head_raw(&mut stream, HEAD_MAX, far_deadline(), &mut got).unwrap();
        assert_eq!(got, head, "the head ends at its blank line, and there");
        let parsed = parse_head(&got).unwrap();
        assert_eq!(parsed.request_line, "CONNECT h:443 HTTP/1.1");
        assert_eq!(parsed.headers, vec![("Host".to_string(), "h".to_string())]);
    }
}

/// A first head that began and never finished leaves a line in `sbx net logs` and tells the caller
/// why. A client that connected and closed without sending a byte leaves nothing: that is how a
/// probe ends, and there is no attempt in it to see.
///
/// Teeth: with the two reads before the request line propagating their error as they did, the first
/// half finds an empty log and no response at all; with the emptiness test dropped, the second half
/// finds a logged event for a connection that said nothing.
#[test]
fn a_first_head_that_never_finished_is_logged_and_answered() {
    let log = Arc::new(crate::sandbox::control::LogRing::new(
        crate::sandbox::control::LOG_RING_CAP,
    ));
    let ctx = Arc::new(
        ProxyCtx::new(Arc::new(Ca::ephemeral().unwrap()), policy(&[]))
            .unwrap()
            .with_events(crate::sandbox::proxy::events::for_log(log.clone(), None))
            .unwrap(),
    );

    // A head that starts and stops: no blank line ever arrives, and the client keeps the connection
    // open, exactly as the accept loop would hand it over.
    let (mut test_end, cage_end) = UnixStream::pair().unwrap();
    cage_end
        .set_read_timeout(Some(Duration::from_millis(50)))
        .unwrap();
    test_end
        .write_all(b"CONNECT h:443 HTTP/1.1\r\nHost: h\r\n")
        .unwrap();
    let c = ctx.clone();
    let served = thread::spawn(move || handle_client(cage_end, &c));

    let mut answer = String::new();
    BufReader::new(&mut test_end)
        .read_to_string(&mut answer)
        .unwrap();
    served.join().unwrap().unwrap();

    assert!(
        answer.contains("400 Bad Request"),
        "a truncated head must be answered, not dropped: {answer:?}"
    );
    assert!(
        answer.contains("X-Sbx-Egress-Reason: bad-request:head"),
        "the caller must be able to tell this from a policy refusal: {answer:?}"
    );
    ctx.events.as_ref().unwrap().flush();
    let events = log.snapshot(None, None, false).events;
    assert_eq!(events.len(), 1, "one event for the attempt: {events:?}");
    assert_eq!(
        events[0].verdict,
        crate::sandbox::control::LogVerdict::Blocked
    );
    assert_eq!(events[0].reason, "bad-request:head");
    assert_eq!(
        events[0].host, "",
        "a head this proxy could not read names no host"
    );

    // A connection that says nothing at all is not an attempt.
    let (test_end, cage_end) = UnixStream::pair().unwrap();
    drop(test_end);
    handle_client(cage_end, &ctx).unwrap();
    ctx.events.as_ref().unwrap().flush();
    assert_eq!(
        log.snapshot(None, None, false).events.len(),
        1,
        "a client that connected and closed leaves nothing behind"
    );
}

/// A host the supervisor would refuse is malformed here, before this proxy decides it, whether a
/// CONNECT or an absolute-form target names it. Under a `tcp://` rule for the zone the host ends
/// in, the proxy would otherwise splice it and the supervisor refuse what the proxy admitted; a
/// name that ends in a number would be decided as a name and dialled as the address it spells.
#[test]
fn a_connect_host_the_supervisor_refuses_is_a_bad_request() {
    let log = Arc::new(crate::sandbox::control::LogRing::new(
        crate::sandbox::control::LOG_RING_CAP,
    ));
    let ctx = Arc::new(
        ProxyCtx::new(
            Arc::new(Ca::ephemeral().unwrap()),
            policy(&["tcp://*.allowed.test:22"]),
        )
        .unwrap()
        .with_events(crate::sandbox::proxy::events::for_log(log.clone(), None))
        .unwrap(),
    );
    let requests = [
        ("CONNECT x/.allowed.test:22", "x/.allowed.test:22"),
        ("CONNECT x%2f.allowed.test:22", "x%2f.allowed.test:22"),
        ("CONNECT x@.allowed.test:22", "x@.allowed.test:22"),
        ("CONNECT \u{e9}.allowed.test:22", "\u{e9}.allowed.test:22"),
        ("CONNECT 0x01010101:443", "0x01010101:443"),
        ("CONNECT 127.1:443", "127.1:443"),
        ("GET https://0x01010101/", "0x01010101"),
        ("CONNECT [::ffff:1.1.1.1]:443", "[::ffff:1.1.1.1]:443"),
        ("GET https://[64:ff9b::101:101]/", "[64:ff9b::101:101]"),
    ];
    for (line, host) in requests {
        let (mut test_end, cage_end) = UnixStream::pair().unwrap();
        // Bounded, so a request let through to a tunnel waiting for a handshake fails here rather
        // than holding the test.
        cage_end
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        test_end
            .write_all(format!("{line} HTTP/1.1\r\nHost: {host}\r\n\r\n").as_bytes())
            .unwrap();
        let _ = handle_client(cage_end, &ctx);
        let mut answer = String::new();
        test_end.read_to_string(&mut answer).unwrap();
        assert!(
            answer.contains("400 Bad Request")
                && answer.contains("X-Sbx-Egress-Reason: bad-request\r\n"),
            "{line}: {answer:?}"
        );
    }
    ctx.events.as_ref().unwrap().flush();
    let events = log.snapshot(None, None, false).events;
    assert_eq!(events.len(), requests.len(), "{events:?}");
    assert!(
        events
            .iter()
            .all(|e| e.reason == "bad-request" && e.host.is_empty()),
        "{events:?}"
    );
}

/// A CONNECT authority outside the grammar the `Host` header is read to is malformed: port 0, which
/// no rule can write, a port with a sign, a name in brackets, and an IPv6 address written bare.
/// Each was read as some host and port, and under a `:*` rule the first three were admitted.
///
/// Teeth: the resolver answers the cloud-metadata address, which the SSRF guard always refuses, so
/// an authority the rule admits comes back `403 ssrf-blocked` rather than `400 bad-request`, and
/// the last case proves a real port under the same rule still does.
#[test]
fn a_connect_authority_outside_the_grammar_is_a_bad_request() {
    let answer = |authority: &str| {
        let ctx = ProxyCtx::new(
            Arc::new(Ca::ephemeral().unwrap()),
            policy(&["tcp://allowed.test:*"]),
        )
        .unwrap()
        .with_resolver(Box::new(|_| Ok(vec![IpAddr::from([169, 254, 169, 254])])));
        let (mut test_end, cage_end) = UnixStream::pair().unwrap();
        cage_end
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        test_end
            .write_all(
                format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n").as_bytes(),
            )
            .unwrap();
        let _ = handle_client(cage_end, &ctx);
        let mut answer = String::new();
        test_end.read_to_string(&mut answer).unwrap();
        answer
    };
    for authority in [
        "allowed.test:0",
        "allowed.test:00",
        "[::1]:0",
        "allowed.test:+22",
        "[allowed.test]:22",
        "::1:22",
    ] {
        let resp = answer(authority);
        assert!(
            resp.contains("400 Bad Request")
                && resp.contains("X-Sbx-Egress-Reason: bad-request\r\n"),
            "`CONNECT {authority}` is outside the grammar: {resp:?}"
        );
    }
    let resp = answer("allowed.test:22");
    assert!(
        resp.contains("403") && resp.contains("ssrf-blocked"),
        "`CONNECT allowed.test:22` is admitted by the rule and must reach the gate: {resp:?}"
    );
}

/// The same grammar on an absolute-form target: a port written with a sign, or followed by a
/// blank, was read as the port it spells and admitted.
///
/// Teeth: as above, a target the rule admits comes back `403 ssrf-blocked`, and the last case
/// proves the port written plainly still does.
#[test]
fn an_absolute_form_authority_outside_the_grammar_is_a_bad_request() {
    let answer = |url: &str| {
        let ctx = Arc::new(
            ProxyCtx::new(
                Arc::new(Ca::ephemeral().unwrap()),
                policy(&["http://allowed.test:80"]),
            )
            .unwrap()
            .with_resolver(Box::new(|_| Ok(vec![IpAddr::from([169, 254, 169, 254])]))),
        );
        let request =
            format!("GET {url} HTTP/1.1\r\nHost: allowed.test\r\nConnection: close\r\n\r\n");
        through_cleartext(ctx, request.as_bytes()).unwrap()
    };
    for url in [
        "http://allowed.test:+80/x",
        "http://allowed.test:80\u{a0}/x",
    ] {
        let resp = answer(url);
        assert!(
            resp.contains("400") && resp.contains("bad-request"),
            "`{url}` is outside the grammar: {resp:?}"
        );
    }
    let resp = answer("http://allowed.test:80/x");
    assert!(
        resp.contains("403") && resp.contains("ssrf-blocked"),
        "`http://allowed.test:80/x` is admitted by the rule and must reach the gate: {resp:?}"
    );
}

/// An absolute-form target naming a host with an underscore is decided, as a CONNECT naming it
/// is, rather than refused as malformed.
///
/// Teeth: the resolver answers the cloud-metadata address, which the SSRF guard always refuses, so
/// a target the rule is asked about comes back `403 ssrf-blocked` rather than `400 bad-request`.
#[test]
fn an_absolute_form_host_with_an_underscore_is_decided() {
    let ctx = Arc::new(
        ProxyCtx::new(
            Arc::new(Ca::ephemeral().unwrap()),
            policy(&["http://*.allowed.test"]),
        )
        .unwrap()
        .with_resolver(Box::new(|_| Ok(vec![IpAddr::from([169, 254, 169, 254])]))),
    );
    let request =
        b"GET http://h_t.allowed.test/x HTTP/1.1\r\nHost: h_t.allowed.test\r\nConnection: close\r\n\r\n";
    let resp = through_cleartext(ctx, request).unwrap();
    assert!(
        resp.contains("403") && resp.contains("ssrf-blocked"),
        "`h_t.allowed.test` is a request host and must reach the gate: {resp:?}"
    );
}

/// A request head *inside a tunnel* that never arrives whole is answered and recorded against the
/// tunnel's own host, which the entrance's line has none to name. And a tunnel a client is simply
/// finished with is not an attempt: it leaves nothing behind.
///
/// Teeth: with the two reads before the tunneled request line propagating their error, the first
/// half finds no response for the client to read and an empty log. With the caller's
/// nothing-arrived test dropped, the second half finds an event for a connection that said nothing.
#[test]
fn a_tunneled_head_that_never_finished_is_logged_against_its_host() {
    // Both reads that come before a tunneled request line: one that never reaches its blank line,
    // and one that reaches it carrying bytes that are not UTF-8.
    for turn_two in [
        b"GET /again HTTP/1.1\r\nHost: upstream.test\r\n".as_slice(),
        b"GET /\xff HTTP/1.1\r\n\r\n",
    ] {
        let (addr, upstream_ca, up) = spawn_upstream(
            "upstream.test",
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi",
        );
        let mut roots = RootCertStore::empty();
        roots.add(upstream_ca).unwrap();
        let upstream_cfg = Arc::new(client_tls(roots));
        let proxy_ca = Arc::new(Ca::ephemeral().unwrap());
        let proxy_ca_der = proxy_ca.ca_cert_der();
        let log = Arc::new(crate::sandbox::control::LogRing::new(
            crate::sandbox::control::LOG_RING_CAP,
        ));
        let ctx = Arc::new(
            ProxyCtx::new(proxy_ca, policy(&["upstream.test:*"]))
                .unwrap()
                .with_upstream(upstream_cfg)
                .with_events(crate::sandbox::proxy::events::for_log(log.clone(), None))
                .unwrap()
                .with_timeout(Duration::from_secs(1))
                .with_resolver(Box::new(|_| Ok(vec![IpAddr::from([127, 0, 0, 1])]))),
        );

        // Turn one is an ordinary request, so the tunnel is live and keep-alive; turn two is the
        // head under test, sent on a connection the client holds open.
        let dir = TmpDir::new();
        let path = dir.join("proxy.sock");
        let listener = UnixListener::bind(&path).unwrap();
        let reported = ctx.events.clone().unwrap();
        thread::spawn(move || {
            let _ = serve(
                listener,
                ctx,
                std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
            );
        });
        let mut sock = connect_to(&path);
        write!(
            sock,
            "CONNECT upstream.test:{} HTTP/1.1\r\n\r\n",
            addr.port()
        )
        .unwrap();
        sock.flush().unwrap();
        assert!(
            read_head_until_blank(&mut sock)
                .unwrap()
                .contains("200 Connection established"),
            "the CONNECT must be accepted before the tunnel can be tested"
        );
        let mut roots = RootCertStore::empty();
        roots.add(proxy_ca_der).unwrap();
        let conn = ClientConnection::new(
            Arc::new(client_tls(roots)),
            ServerName::try_from("upstream.test").unwrap(),
        )
        .unwrap();
        let mut tls = StreamOwned::new(conn, sock);
        tls.write_all(b"GET /path HTTP/1.1\r\nHost: upstream.test\r\n\r\n")
            .unwrap();
        tls.flush().ok();
        {
            let mut br = BufReader::new(&mut tls);
            let first = read_one_response(&mut br, b"GET /path HTTP/1.1\r\n\r\n").unwrap();
            assert!(
                first.text.contains("200 OK"),
                "the first turn must succeed: {:?}",
                first.text
            );
            assert!(
                br.buffer().is_empty(),
                "nothing follows the first response, so the reader carries nothing into turn two"
            );
        }
        up.join().unwrap();

        tls.write_all(turn_two).unwrap();
        tls.flush().ok();
        // The proxy closes the tunnel after refusing, so reading to the end orders this against the
        // refusal rather than racing it.
        let mut rest = Vec::new();
        let _ = tls.read_to_end(&mut rest);
        let answer = String::from_utf8_lossy(&rest);
        assert!(
            answer.contains("400 Bad Request"),
            "a tunneled head that never became a request must be answered: {answer:?}"
        );
        assert!(
            answer.contains("X-Sbx-Egress-Reason: bad-request:head"),
            "and it must say which refusal it is: {answer:?}"
        );
        reported.flush();
        let events = log.snapshot(None, None, false).events;
        assert_eq!(events.len(), 2, "the allow, then the refusal: {events:?}");
        assert_eq!(events[1].reason, "bad-request:head");
        assert_eq!(
            events[1].verdict,
            crate::sandbox::control::LogVerdict::Blocked
        );
        assert_eq!(
            events[1].host, "upstream.test",
            "inside a tunnel the CONNECT already fixed the host, so the line names it"
        );
        assert_eq!(events[1].port, addr.port());
    }

    // The other half: a tunnel whose client is finished with it. Nothing arrives before the first
    // byte of a head, which is how a persistent connection ends, and it is not an attempt.
    let (addr2, upstream_ca2, up2) = spawn_upstream(
        "upstream.test",
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi",
    );
    let mut roots2 = RootCertStore::empty();
    roots2.add(upstream_ca2).unwrap();
    let proxy_ca2 = Arc::new(Ca::ephemeral().unwrap());
    let proxy_ca_der2 = proxy_ca2.ca_cert_der();
    let quiet = Arc::new(crate::sandbox::control::LogRing::new(
        crate::sandbox::control::LOG_RING_CAP,
    ));
    let ctx2 = Arc::new(
        ProxyCtx::new(proxy_ca2, policy(&["upstream.test:*"]))
            .unwrap()
            .with_upstream(Arc::new(client_tls(roots2)))
            .with_events(crate::sandbox::proxy::events::for_log(quiet.clone(), None))
            .unwrap()
            .with_timeout(Duration::from_secs(1))
            .with_resolver(Box::new(|_| Ok(vec![IpAddr::from([127, 0, 0, 1])]))),
    );
    let dir2 = TmpDir::new();
    let path2 = dir2.join("proxy.sock");
    let listener2 = UnixListener::bind(&path2).unwrap();
    let reported2 = ctx2.events.clone().unwrap();
    thread::spawn(move || {
        let _ = serve(
            listener2,
            ctx2,
            std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
        );
    });
    let mut sock2 = connect_to(&path2);
    write!(
        sock2,
        "CONNECT upstream.test:{} HTTP/1.1\r\n\r\n",
        addr2.port()
    )
    .unwrap();
    sock2.flush().unwrap();
    assert!(
        read_head_until_blank(&mut sock2)
            .unwrap()
            .contains("200 Connection established"),
        "the CONNECT must be accepted before the tunnel can be tested"
    );
    let conn2 = ClientConnection::new(
        Arc::new(client_tls({
            let mut r = RootCertStore::empty();
            r.add(proxy_ca_der2).unwrap();
            r
        })),
        ServerName::try_from("upstream.test").unwrap(),
    )
    .unwrap();
    let mut tls2 = StreamOwned::new(conn2, sock2);
    tls2.write_all(b"GET /path HTTP/1.1\r\nHost: upstream.test\r\n\r\n")
        .unwrap();
    tls2.flush().ok();
    {
        let mut br2 = BufReader::new(&mut tls2);
        let first = read_one_response(&mut br2, b"GET /path HTTP/1.1\r\n\r\n").unwrap();
        assert!(first.text.contains("200 OK"), "{:?}", first.text);
        assert!(br2.buffer().is_empty(), "nothing follows the response");
    }
    up2.join().unwrap();
    // Finished: half-close the write side and read the tunnel to its end, so this is ordered after
    // the turn that finds nothing waiting.
    tls2.sock.shutdown(std::net::Shutdown::Write).unwrap();
    let mut tail = Vec::new();
    let _ = tls2.read_to_end(&mut tail);
    reported2.flush();
    assert_eq!(
        quiet.snapshot(None, None, false).events.len(),
        1,
        "one allow and nothing for the hangup: {:?}",
        quiet.snapshot(None, None, false).events
    );
}

/// A cage that will not accept the minted leaf is an attempt that failed, and it is recorded as
/// one against the tunnel's own host.
///
/// The first read of a turn is also what drives the interception handshake to completion, so a
/// client whose trust store carries no sbx CA arrives there as the TLS alert it sent rather than as
/// the first byte of a request head. Counted among the shapes a finished tunnel ends with, it
/// closed the connection silently and left `sbx net logs` empty for a request that never left —
/// the one place an operator goes to find out why.
///
/// The other side of the same branch, a tunnel whose client is simply finished with it, still
/// leaves nothing behind; that half is
/// `a_tunneled_head_that_never_finished_is_logged_against_its_host`.
#[test]
fn a_client_that_refuses_the_minted_leaf_is_logged_rather_than_read_as_a_finished_tunnel() {
    let log = Arc::new(crate::sandbox::control::LogRing::new(
        crate::sandbox::control::LOG_RING_CAP,
    ));
    let ctx = Arc::new(
        ProxyCtx::new(
            Arc::new(Ca::ephemeral().unwrap()),
            policy(&["upstream.test:*"]),
        )
        .unwrap()
        .with_events(crate::sandbox::proxy::events::for_log(log.clone(), None))
        .unwrap(),
    );

    let (mut test_end, cage_end) = UnixStream::pair().unwrap();
    // A backstop only: every step below is driven by this thread, so nothing here waits on a peer
    // that is not about to act.
    cage_end
        .set_read_timeout(Some(Duration::from_secs(30)))
        .unwrap();
    let served = {
        let c = ctx.clone();
        thread::spawn(move || handle_client(cage_end, &c))
    };
    write!(test_end, "CONNECT upstream.test:443 HTTP/1.1\r\n\r\n").unwrap();
    test_end.flush().unwrap();
    assert!(
        read_head_until_blank(&mut test_end)
            .unwrap()
            .contains("200 Connection established"),
        "the CONNECT must be accepted before the handshake can be tested"
    );

    // An empty trust store is the cage that never had the session CA installed: the leaf the proxy
    // mints for `upstream.test` has no issuer this client knows, so it answers with an alert.
    let conn = ClientConnection::new(
        Arc::new(client_tls(RootCertStore::empty())),
        ServerName::try_from("upstream.test").unwrap(),
    )
    .unwrap();
    let mut tls = StreamOwned::new(conn, test_end);
    assert!(
        tls.write_all(b"GET /path HTTP/1.1\r\nHost: upstream.test\r\n\r\n")
            .is_err(),
        "a client that does not trust the leaf cannot get a request through the handshake"
    );
    drop(tls);
    let _ = served.join().unwrap();

    ctx.events.as_ref().unwrap().flush();
    let events = log.snapshot(None, None, false).events;
    assert_eq!(
        events.len(),
        1,
        "the failed handshake is one attempt, recorded once: {events:?}"
    );
    assert_eq!(
        events[0].verdict,
        crate::sandbox::control::LogVerdict::Blocked
    );
    assert_eq!(
        events[0].reason, "bad-request:head",
        "a turn whose first read failed is the head that never arrived"
    );
    assert_eq!(
        events[0].host, "upstream.test",
        "the CONNECT fixed the host before the handshake had a chance to fail"
    );
}

/// How a cage's client stops taking part in the interception handshake, in
/// [`a_tunnel_whose_handshake_never_finished_is_logged_and_one_that_finished_is_not`].
#[derive(Clone, Copy, Debug)]
enum HandshakeEnd {
    /// Sends nothing after the CONNECT, as a client of a protocol whose server speaks first does.
    Silent,
    /// Sends its hello, reads the start of the proxy's answer, and ends its side of the stream
    /// without an alert.
    ClosesMidHandshake,
    /// Refuses the minted leaf with an alert and keeps its socket open.
    AlertsAndStays,
    /// Completes the handshake and then sends nothing: a tunnel opened ahead of a request that
    /// never came.
    FinishesThenSilent,
}

/// Run one CONNECT whose client ends as `end`, against a proxy whose client-socket timeout is
/// `timeout`, and return the lines it logged with how long the connection's thread was held.
fn tunnel_ended_as(
    end: HandshakeEnd,
    timeout: Duration,
) -> (Vec<crate::sandbox::control::LogEvent>, Duration) {
    let log = Arc::new(crate::sandbox::control::LogRing::new(
        crate::sandbox::control::LOG_RING_CAP,
    ));
    let ca = Arc::new(Ca::ephemeral().unwrap());
    let ca_der = ca.ca_cert_der();
    let ctx = Arc::new(
        ProxyCtx::new(ca, policy(&["upstream.test:*"]))
            .unwrap()
            .with_events(crate::sandbox::proxy::events::for_log(log.clone(), None))
            .unwrap(),
    );
    let (mut test_end, cage_end) = UnixStream::pair().unwrap();
    // The timeout the accept loop gives every client socket, shrunk so a silent client costs this
    // test little.
    cage_end.set_read_timeout(Some(timeout)).unwrap();
    let served = {
        let c = ctx.clone();
        thread::spawn(move || {
            let started = Instant::now();
            let _ = handle_client(cage_end, &c);
            started.elapsed()
        })
    };
    write!(test_end, "CONNECT upstream.test:443 HTTP/1.1\r\n\r\n").unwrap();
    test_end.flush().unwrap();
    assert!(
        read_head_until_blank(&mut test_end)
            .unwrap()
            .contains("200 Connection established"),
        "the CONNECT must be accepted before the handshake can be tested"
    );
    // A backstop on this side's own reads, so a proxy that never answers fails the test instead
    // of hanging it.
    test_end
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let roots = match end {
        HandshakeEnd::AlertsAndStays => RootCertStore::empty(),
        _ => {
            let mut roots = RootCertStore::empty();
            roots.add(ca_der).unwrap();
            roots
        }
    };
    let mut conn = ClientConnection::new(
        Arc::new(client_tls(roots)),
        ServerName::try_from("upstream.test").unwrap(),
    )
    .unwrap();
    // Each shape drives the client as far as it goes. The socket stays open until the proxy's
    // thread is done, so only the proxy decides when the connection ends.
    match end {
        HandshakeEnd::Silent => {}
        HandshakeEnd::ClosesMidHandshake => {
            conn.write_tls(&mut test_end).unwrap();
            let mut answer = [0u8; 512];
            assert!(test_end.read(&mut answer).unwrap() > 0, "the proxy answers");
            // A half-close, so the proxy reads an end of stream. Dropping a socket with the rest of
            // the proxy's answer unread would reach it as a reset instead, a failed read, which is
            // another case.
            test_end.shutdown(std::net::Shutdown::Write).unwrap();
        }
        HandshakeEnd::AlertsAndStays => {
            while conn.is_handshaking() {
                if conn.complete_io(&mut test_end).is_err() {
                    break;
                }
            }
            assert!(
                conn.is_handshaking(),
                "a client with no sbx CA cannot finish the handshake"
            );
        }
        HandshakeEnd::FinishesThenSilent => {
            while conn.is_handshaking() {
                conn.complete_io(&mut test_end).unwrap();
            }
        }
    }
    let held = served.join().unwrap();
    drop(test_end);
    ctx.events.as_ref().unwrap().flush();
    (log.snapshot(None, None, false).events, held)
}

/// How long [`a_tunnel_whose_handshake_never_finished_is_logged_and_one_that_finished_is_not`] has
/// a silent client waited for. Spent in full, and long enough that a loaded machine finishes a
/// handshake within it and ends the thread within twice it.
const SILENT_CLIENT: Duration = Duration::from_secs(4);

/// A tunnel whose handshake never finished is the same failed attempt as one whose client sent an
/// alert, whichever way the client stopped, and it is recorded against the tunnel's host. A tunnel
/// whose handshake finished and which then carried nothing is how a persistent connection ends, and
/// it stays silent.
///
/// The first read of a turn drives the handshake, so a client that closed, or fell silent past the
/// socket timeout, must not be read there as a tunnel its client had finished with. A cage speaking
/// a protocol whose server speaks first, through a CONNECT no `tcp://` rule splices, waits for a
/// greeting while the proxy waits for a TLS hello, and the connection would then drop with nothing
/// in `sbx net logs`.
///
/// Nothing is written back to a client that never completed the handshake: there is no session to
/// carry it, and trying would drive the handshake again and hold the thread for a second timeout.
/// The bound on the elapsed time is what says so, against a timeout long enough that the client's
/// own share of that time cannot reach it.
#[test]
fn a_tunnel_whose_handshake_never_finished_is_logged_and_one_that_finished_is_not() {
    for end in [
        HandshakeEnd::ClosesMidHandshake,
        HandshakeEnd::Silent,
        HandshakeEnd::AlertsAndStays,
    ] {
        // Only the silent client is waited for. The other two stopped at once, so a timeout they
        // cost nothing by is what a second wait would show against.
        let timeout = match end {
            HandshakeEnd::Silent => SILENT_CLIENT,
            _ => Duration::from_secs(60),
        };
        let (events, held) = tunnel_ended_as(end, timeout);
        assert_eq!(
            events.len(),
            1,
            "{end:?}: the failed handshake is one attempt, recorded once: {events:?}"
        );
        assert_eq!(
            events[0].verdict,
            crate::sandbox::control::LogVerdict::Blocked,
            "{end:?}"
        );
        assert_eq!(events[0].reason, "bad-request:head", "{end:?}");
        assert_eq!(events[0].host, "upstream.test", "{end:?}");
        // The silent client is waited for once, which is the timeout doing its job. Nothing should
        // hold the thread for even one timeout behind the others.
        let allowed = match end {
            HandshakeEnd::Silent => 2 * timeout,
            _ => timeout,
        };
        assert!(
            held < allowed,
            "{end:?}: the thread was held {held:?}, not under {allowed:?}: nothing may be written \
             into a handshake that never finished"
        );
    }
    let (events, _) = tunnel_ended_as(HandshakeEnd::FinishesThenSilent, SILENT_CLIENT);
    assert!(
        events.is_empty(),
        "a tunnel that finished its handshake and carried nothing is no attempt: {events:?}"
    );
}

#[test]
fn read_chunked_body_dechunks_a_well_formed_body() {
    // one chunk + the terminating zero chunk, with a chunk extension on the size line (ignored).
    let body = std::io::Cursor::new(b"b\r\nhello world\r\n0\r\n\r\n".to_vec());
    let mut br = std::io::BufReader::new(body);
    let out = read_chunked_body(&mut br, 1024).unwrap();
    assert_eq!(
        out, b"hello world",
        "de-chunked body is the chunk data alone"
    );
}

/// The two framings a signer's digest may have to cover, read through the one function, so a body
/// held for a signature is the same bytes the upstream is sent whichever way the client framed it.
#[test]
fn a_held_body_is_the_same_bytes_however_the_client_framed_it() {
    let mut chunked = std::io::BufReader::new(std::io::Cursor::new(
        b"5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n".to_vec(),
    ));
    assert_eq!(
        hold_request_body(
            &mut chunked,
            true,
            0,
            BodyLimits::new(crate::allowlist::DEFAULT_BODY_MAX)
        )
        .unwrap(),
        b"hello world"
    );

    let mut framed = std::io::BufReader::new(std::io::Cursor::new(
        b"hello world and a pipelined leftover".to_vec(),
    ));
    assert_eq!(
        hold_request_body(
            &mut framed,
            false,
            11,
            BodyLimits::new(crate::allowlist::DEFAULT_BODY_MAX)
        )
        .unwrap(),
        b"hello world",
        "exactly the Content-Length, never a byte of what follows it"
    );
}

/// A signer that reports the digest it was told, in a header its manifest declares, so a test can
/// read off the forwarded request what the plugin was shown.
struct DigestEcho;

impl crate::sandbox::signer::Signing for DigestEcho {
    fn sign(
        &mut self,
        req: &crate::sandbox::signer::SignRequest<'_>,
    ) -> Result<crate::sandbox::signer::Signature, String> {
        use crate::sandbox::signer::BodyFacts;
        let told = match req.body {
            None => "none".to_string(),
            Some(BodyFacts::Held { bytes, digest, .. }) => format!("{bytes}/{digest}"),
            Some(BodyFacts::Unheld { .. }) => "unheld".to_string(),
        };
        Ok(crate::sandbox::signer::Signature {
            headers: vec![("X-Body".to_string(), told)],
            label: None,
        })
    }
}

fn digesting_injection() -> HeaderInjection {
    digesting_injection_for("host.test:*")
}

fn digesting_injection_for(to: &str) -> HeaderInjection {
    HeaderInjection {
        by_other: crate::config::ByOther::Bare,
        by: Vec::new(),
        rule: classify(to).unwrap(),
        form: super::Form::Signed(super::Signed {
            name: "digest-echo".to_string(),
            sets: vec!["X-Body".to_string()],
            sees: Vec::new(),
            key: "the-key".to_string(),
            marker: None,
            signer: crate::sandbox::proxy::Signer::asking(DigestEcho),
            body_digest: Some(crate::plugins::signer::BodyDigest::Sha256),
        }),
    }
}

/// Holding a body to digest it changes how sbx **forwards** a request, so what the upstream
/// receives is asserted rather than inferred from the digest alone.
///
/// The second half is the one that has no other witness: a request with no body must reach the
/// upstream framed exactly as it would have been had no signer asked, because forcing a length is
/// how a *re-framed* body is made unambiguous and a bodyless request has nothing to re-frame.
///
/// Forced there, it would put a `Content-Length: 0` on every `GET` to a signed destination.
#[test]
fn holding_a_body_to_digest_it_reframes_only_a_request_that_has_one() {
    let framed = |request: &[u8]| {
        run_with_injections_and_redactions(vec![digesting_injection()], &[], request, UPSTREAM_WAIT)
    };
    let lengths = |head: &str| {
        head.lines()
            .filter(|l| l.to_ascii_lowercase().starts_with("content-length:"))
            .count()
    };

    // A `Content-Length` body: held, digested, and forwarded under one length — the client's own
    // copy is dropped and sbx's measurement is the only framing the upstream sees.
    let (resp, head) =
        framed(b"POST / HTTP/1.1\r\nHost: host.test\r\nContent-Length: 11\r\n\r\nhello world");
    assert!(resp.contains("200"), "{resp:?}");
    assert!(
        head.contains(
            "X-Body: 11/b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9"
        ),
        "the plugin is told the length and the SHA-256 of `hello world`: {head:?}"
    );
    assert_eq!(
        lengths(&head),
        1,
        "one framing reaches the upstream: {head:?}"
    );

    // A `chunked` body: the same digest, and the framing replaced — no coding may survive it.
    let (resp, head) =
        framed(b"POST / HTTP/1.1\r\nHost: host.test\r\nTransfer-Encoding: chunked\r\n\r\nb\r\nhello world\r\n0\r\n\r\n");
    assert!(resp.contains("200"), "{resp:?}");
    assert!(
        head.contains(
            "X-Body: 11/b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9"
        ),
        "how the client framed the body is not what is digested: {head:?}"
    );
    assert_eq!(lengths(&head), 1, "{head:?}");
    assert!(
        !head.to_ascii_lowercase().contains("transfer-encoding:"),
        "the coding is replaced, never forwarded beside a length: {head:?}"
    );

    // No body: told the digest of nothing, and framed exactly as it was.
    let (resp, head) = framed(b"GET / HTTP/1.1\r\nHost: host.test\r\n\r\n");
    assert!(resp.contains("200"), "{resp:?}");
    assert!(
        head.contains("X-Body: 0/e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"),
        "the digest of the empty string is a fact, not an absence: {head:?}"
    );
    assert_eq!(
        lengths(&head),
        0,
        "a bodyless request gains no framing because a signer asked for a digest: {head:?}"
    );
}

/// The shared ceiling on request-body buffers, which is what keeps a per-request bound from being
/// multiplied by concurrency.
///
/// The proxy buffers a request body host-side, and `cgroup::wrap` puts *bwrap* in the launch's
/// systemd scope, so the cage's own `MemoryMax` does not reach these bytes. The per-request ceiling
/// alone therefore bounds one request while the connection cap's worth can be in flight: the product
/// is what an in-cage agent could make the host allocate, and this is what refuses it.
#[test]
fn the_body_buffer_budget_is_shared_and_released() {
    use std::sync::atomic::AtomicU64;

    let budget = AtomicU64::new(0);
    // No host RAM supplied: this test is about the multiple, and reading the running machine's RAM
    // would make the count below depend on how large that machine is. The share that bounds the
    // multiple on a small host has its own test.
    let limits = BodyLimits::sized(crate::allowlist::DEFAULT_BODY_MAX, None);
    // A chunked request cannot say how much it will read, so it reserves the per-request ceiling —
    // which makes this the number of concurrent chunked uploads, and why that is the named constant.
    assert_eq!(
        limits.total / limits.per_request,
        CONCURRENT_CHUNKED_UPLOADS
    );
    let held: Vec<_> = (0..CONCURRENT_CHUNKED_UPLOADS)
        .map(|_| reserve_body_buffer(&budget, true, 0, limits).expect("within the ceiling"))
        .collect();
    assert!(
        reserve_body_buffer(&budget, true, 0, limits).is_none(),
        "the ceiling is shared, so one more chunked body past it is refused"
    );
    assert!(
        reserve_body_buffer(
            &budget,
            false,
            1,
            BodyLimits::new(crate::allowlist::DEFAULT_BODY_MAX)
        )
        .is_none(),
        "and so is a single byte: the ceiling is on the sum, not on a count of requests"
    );
    drop(held);
    assert_eq!(
        budget.load(std::sync::atomic::Ordering::Relaxed),
        0,
        "every reservation is released when its request ends"
    );
    assert!(
        reserve_body_buffer(
            &budget,
            true,
            0,
            BodyLimits::new(crate::allowlist::DEFAULT_BODY_MAX)
        )
        .is_some(),
        "and the room comes back"
    );

    // A declared length reserves exactly itself, so many small bodies are not penalised by one
    // large one's ceiling.
    let budget = AtomicU64::new(0);
    let small: Vec<_> = (0..1000)
        .map(|_| {
            reserve_body_buffer(
                &budget,
                false,
                1024,
                BodyLimits::new(crate::allowlist::DEFAULT_BODY_MAX),
            )
            .expect("a KiB each")
        })
        .collect();
    assert_eq!(small.len(), 1000);
}

/// The budget is a share of the host as well as a multiple of the per-request ceiling, and on a
/// small host the share is what a caller meets.
///
/// The buffers are allocated host-side, outside the cage's cgroup, so the cage's `MemoryMax` does
/// not reach them: what an in-cage caller can make the host hold has to be stated against the host,
/// not as an absolute figure that means one thing on a workstation and another on a laptop.
///
/// Every expectation here is a literal. Deriving them from the constants would make the test agree
/// with whatever the code computes, including a wrong answer.
#[test]
fn the_body_budget_is_bounded_by_a_share_of_host_ram() {
    const MIB: u64 = 1024 * 1024;
    const GIB: u64 = 1024 * MIB;

    // 64 GiB: sixteen 64 MiB bodies is 1 GiB, well under the host's share (4 GiB), so the multiple
    // is what bounds it and nothing about the budget changes on a large machine.
    let big = BodyLimits::sized(64 * MIB, Some(64 * GIB));
    assert_eq!(big.total, GIB);

    // 8 GiB: the share is 512 MiB, below the same 1 GiB, so it is the share that bounds the budget —
    // eight concurrent chunked uploads instead of sixteen.
    let small = BodyLimits::sized(64 * MIB, Some(8 * GIB));
    assert_eq!(small.total, 512 * MIB);
    assert_eq!(small.total / small.per_request, 8);

    // A raised `body_max_mb` on a small host is bounded by the same share: raising the per-request
    // ceiling buys a larger single upload, not a larger sum.
    let raised = BodyLimits::sized(256 * MIB, Some(8 * GIB));
    assert_eq!(raised.total, 512 * MIB);

    // The floor is one body, so a per-request ceiling above the whole share still admits one upload.
    // Anything less would turn `body_max_mb` upside down: raising it would forbid more.
    let over = BodyLimits::sized(2 * GIB, Some(8 * GIB));
    assert_eq!(over.total, 2 * GIB);

    // An unreadable /proc/meminfo leaves the multiple alone rather than shrinking the budget to
    // nothing: it was the whole bound until the share existed.
    let unknown = BodyLimits::sized(64 * MIB, None);
    assert_eq!(unknown.total, GIB);

    // Everything above supplies the RAM, so nothing above reads the machine. That leaves the one
    // step that talks to the host untested, and its failure mode is quiet: a `MemTotal` line parsed
    // into `Some(0)` would floor every budget at a single body, and a launch would refuse
    // concurrent uploads for a reason no message names. The bound is loose on purpose — this asserts
    // that the read works, not how large this particular machine is.
    let read = host_ram().expect("MemTotal is readable on a Linux host");
    assert!(
        read >= 256 * MIB,
        "host_ram() parsed {read} bytes, which no machine that can run a sandbox actually has"
    );
}

/// The refusal the ceiling issues, through the real proxy, at **every** site that reserves.
///
/// Four relays read a request body into memory: each plane's held path (a signer asking for a
/// digest) and each plane's chunked path (de-chunked and re-framed, whatever any signer wanted).
/// Each one asks for its own reservation, and a test that removes the ceiling inside the helper
/// cannot catch a site that never calls the helper. So each site is driven with the ceiling already
/// spent.
///
/// A `503` and not a `4xx`: nothing is wrong with the request, the proxy is holding other bodies.
#[test]
fn every_site_that_buffers_a_body_refuses_once_the_ceiling_is_spent() {
    let signed = b"POST / HTTP/1.1\r\nHost: host.test\r\nContent-Length: 11\r\n\r\nhello world";
    let chunked = b"POST / HTTP/1.1\r\nHost: host.test\r\nTransfer-Encoding: chunked\r\n\r\n";

    // The tunneled plane, both of its sites.
    for (site, request, injections) in [
        (
            "tunneled, held for a digest",
            &signed[..],
            vec![digesting_injection()],
        ),
        ("tunneled, chunked", &chunked[..], Vec::new()),
    ] {
        let ca = Arc::new(Ca::ephemeral().unwrap());
        let der = ca.ca_cert_der();
        let ctx = Arc::new(
            ProxyCtx::new(ca, policy(&["host.test:*"]))
                .unwrap()
                .with_injections(injections)
                // Resolvable, nothing listening: the ceiling is reached before any upstream is
                // opened, so a `503` rather than an `upstream-unreachable` is itself the proof.
                .with_resolver(Box::new(|_| Ok(vec![IpAddr::from([127, 0, 0, 1])]))),
        );
        ctx.held_bodies
            .store(ctx.body.total, std::sync::atomic::Ordering::Relaxed);
        let resp = through_proxy(ctx, der, "host.test", "host.test", 8443, request)
            .unwrap_or_else(|e| panic!("{site}: {e}"));
        assert!(
            resp.contains("503") && resp.contains("body-buffer-cap"),
            "{site}: the proxy is busy, not the request malformed: {resp:?}"
        );
    }

    // The absolute-form plane, both of its sites. Its own writer, its own reservation.
    for (site, request, injections) in [
        (
            "absolute-form, held for a digest",
            // The head alone: the refusal precedes the read, and a plaintext client still writing
            // its body meets the close as a reset rather than as the `503` under test.
            &b"POST https://host.test:8443/ HTTP/1.1\r\nHost: host.test\r\nContent-Length: 11\r\n\r\n"[..],
            vec![digesting_injection()],
        ),
        (
            "absolute-form, chunked",
            &b"POST https://host.test:8443/ HTTP/1.1\r\nHost: host.test\r\nTransfer-Encoding: chunked\r\n\r\n"[..],
            Vec::new(),
        ),
    ] {
        let ctx = Arc::new(
            ProxyCtx::new(Arc::new(Ca::ephemeral().unwrap()), policy(&["host.test:*"]))
                .unwrap()
                .with_injections(injections)
                .with_resolver(Box::new(|_| Ok(vec![IpAddr::from([127, 0, 0, 1])]))),
        );
        ctx.held_bodies
            .store(ctx.body.total, std::sync::atomic::Ordering::Relaxed);
        let resp = through_cleartext(ctx, request).unwrap_or_else(|e| panic!("{site}: {e}"));
        assert!(
            resp.contains("503") && resp.contains("body-buffer-cap"),
            "{site}: {resp:?}"
        );
    }
}

/// A held body is **re-sendable**, which is the whole reason it may take a parked connection.
///
/// Two facts have to agree for a request to be safe on a pooled connection: whether it was allowed
/// to take one, and whether the proxy still holds every byte it sent. Holding a body to digest it
/// changes the first — a `Content-Length` request that would otherwise stream, on a connection of
/// its own, qualifies — so the second has to change with it, or a request would ride a connection
/// the upstream closed while it was parked with nothing left to send again. The code makes them one
/// binding; this proves the property that binding exists for.
///
/// Both halves, because either alone is satisfied by the wrong implementation: reuse without
/// re-sendability loses the second body, and re-sendability without reuse is a property nothing
/// exercises.
#[test]
fn a_held_body_is_reusable_and_re_sendable_together() {
    let put = |path: &'static str| -> &'static [u8] {
        match path {
            "one" => {
                b"PUT /one HTTP/1.1\r\nHost: upstream.test\r\nContent-Length: 11\r\n\r\nhello world"
            }
            _ => {
                b"PUT /two HTTP/1.1\r\nHost: upstream.test\r\nContent-Length: 11\r\n\r\nhello world"
            }
        }
    };

    // (a) Reuse. A `Content-Length` body is streamed straight through without a signer, which is
    //     what kept it off a parked connection; held, it rides the one the first request left.
    let (addr, upstream_ca, upstream) =
        spawn_keepalive_upstream(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello");
    let (ctx, proxy_ca_der) = reuse_ctx(
        upstream_ca,
        true,
        vec![digesting_injection_for("upstream.test:*")],
    );
    let got = through_proxy_repeatedly(
        ctx,
        proxy_ca_der,
        "upstream.test",
        addr.port(),
        &[put("one"), put("two")],
    )
    .unwrap();
    for resp in &got {
        assert!(resp.ends_with("hello"), "both responses arrive: {resp:?}");
    }
    assert_eq!(
        upstream.connections(),
        1,
        "a held body may take the connection the first request left behind"
    );
    let heads = upstream.heads();
    assert_eq!(heads.len(), 2, "{heads:?}");
    assert!(
        heads.iter().all(|h| h.contains(
            "X-Body: 11/b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9"
        )),
        "each carries the digest of the body it sent: {heads:?}"
    );
    assert_eq!(
        upstream.bodies(),
        [b"hello world"; 2],
        "and the body itself"
    );

    // (b) Re-sendability. The same shape against an upstream that destroys the parked connection:
    //     the second request discovers it on the write and must send the same body again rather
    //     than reach the cage as a failure. `PUT`, because the retry is only offered to a method
    //     whose effect does not depend on how many times it lands.
    let (addr, upstream_ca, upstream) =
        spawn_upstream_that_resets_after_one(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello");
    let (ctx, proxy_ca_der) = reuse_ctx(
        upstream_ca,
        true,
        vec![digesting_injection_for("upstream.test:*")],
    );
    let got = through_proxy_repeatedly(
        ctx,
        proxy_ca_der,
        "upstream.test",
        addr.port(),
        &[put("one"), put("two")],
    )
    .unwrap();
    for resp in &got {
        assert!(
            resp.ends_with("hello"),
            "a held body survives the connection it was first written to: {resp:?}"
        );
    }
    assert_eq!(
        (upstream.dropped(), upstream.connections()),
        (1, 2),
        "the parked connection was taken and destroyed, so a fresh one carried the retry"
    );
    assert_eq!(
        upstream.bodies(),
        [b"hello world"; 2],
        "the retry carries the body its head declares, not the head alone"
    );
}

/// The absolute-form plane sends a request again on the terms the tunneled one does: with its body,
/// and only for a method whose effect does not depend on how many times it lands.
///
/// Its own test for the reason
/// [`the_absolute_form_plane_holds_a_body_to_digest_it_on_the_same_terms`] gives: the two loops are
/// written out separately. The second request always reaches the connection the first left, which
/// the upstream then resets under it.
#[test]
fn a_forwarded_request_that_loses_its_reused_connection_is_sent_again_only_when_it_may_be() {
    for (method, sent_again) in [("PUT", true), ("POST", false)] {
        let (addr, upstream_ca, upstream) = spawn_upstream_that_resets_after_one(
            b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello",
        );
        let (ctx, _) = reuse_ctx(upstream_ca, true, vec![]);
        let port = addr.port();
        let got = ["one", "two"].map(|path| {
            let request = format!(
                "{method} https://upstream.test:{port}/{path} HTTP/1.1\r\n\
                 Host: upstream.test:{port}\r\nContent-Length: 11\r\n\r\nhello world"
            );
            through_cleartext(Arc::clone(&ctx), request.as_bytes()).unwrap()
        });
        assert!(got[0].ends_with("hello"), "{method}: {:?}", got[0]);
        assert_eq!(
            upstream.dropped(),
            1,
            "{method}: the second request took the connection the first left"
        );
        if sent_again {
            assert!(got[1].ends_with("hello"), "{method}: {:?}", got[1]);
        } else {
            assert!(
                got[1].contains("502 Bad Gateway") && got[1].contains("upstream-closed"),
                "{method}: {:?}",
                got[1]
            );
        }
        let served = if sent_again { 2 } else { 1 };
        assert_eq!(upstream.connections(), served, "{method}");
        assert_eq!(
            upstream.bodies(),
            vec![b"hello world"; served],
            "{method}: each request served carried its body"
        );
    }
}

/// A body held to be digested still reaches the **capture**.
///
/// The tee that fills the request-body sink lives on the streaming relay, and a held body never
/// goes through it: the held path has to hand the bytes over itself. Nothing about signing would
/// fail if it did not, which is exactly why this is asserted — `sbx net capture` would quietly lose
/// the request body of every request a signer touched, and every signer test would stay green.
#[test]
fn a_body_held_to_be_digested_still_reaches_the_capture() {
    use crate::sandbox::control::{CaptureLevel, LOG_RING_CAP, LogRing};

    for framing in [
        "Content-Length: 7\r\n\r\npayload",
        "Transfer-Encoding: chunked\r\n\r\n7\r\npayload\r\n0\r\n\r\n",
    ] {
        let (addr, upstream_ca, up) = spawn_upstream(
            "upstream.test",
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
        );
        let proxy_ca = Arc::new(Ca::ephemeral().unwrap());
        let proxy_ca_der = proxy_ca.ca_cert_der();
        let mut roots = RootCertStore::empty();
        roots.add(upstream_ca).unwrap();
        let upstream_cfg = Arc::new(client_tls(roots));
        let log = Arc::new(LogRing::new(LOG_RING_CAP));
        let (ctx, store) = capturing_ctx(
            proxy_ca,
            upstream_cfg,
            log.clone(),
            CaptureLevel::Bodies,
            8,
            vec![digesting_injection_for("upstream.test:*")],
            vec![],
        );
        let request =
            format!("POST /p HTTP/1.1\r\nHost: upstream.test\r\nConnection: close\r\n{framing}");
        let resp = through_proxy(
            ctx.clone(),
            proxy_ca_der,
            "upstream.test",
            "upstream.test",
            addr.port(),
            request.as_bytes(),
        )
        .unwrap();
        assert!(resp.contains("200"), "{framing:?}: {resp:?}");
        up.join().unwrap();

        let cap = one_capture(&ctx, &store, &log);
        assert_eq!(
            String::from_utf8(cap.req_body.bytes.clone()).unwrap(),
            "payload",
            "a held body is handed to the capture, not lost with the tee it bypassed ({framing:?})"
        );
    }
}

/// The ceiling is answered **before** the client is invited to send.
///
/// A client that announced `Expect: 100-continue` withholds its body until it sees a `100`, so the
/// order of those two writes is the difference between answering an oversized upload and receiving
/// one. Asserted on the absence of the interim response, which is the only thing that distinguishes
/// the two orderings from outside.
#[test]
fn an_oversized_body_is_refused_before_the_client_is_invited_to_send_it() {
    let ca = Arc::new(Ca::ephemeral().unwrap());
    let der = ca.ca_cert_der();
    let ctx = Arc::new(
        ProxyCtx::new(ca, policy(&["host.test:*"]))
            .unwrap()
            .with_injections(vec![digesting_injection()])
            .with_resolver(Box::new(|_| Ok(vec![IpAddr::from([127, 0, 0, 1])]))),
    );
    let resp = through_proxy(
        ctx,
        der,
        "host.test",
        "host.test",
        8443,
        format!(
            "POST / HTTP/1.1\r\nHost: host.test\r\nExpect: 100-continue\r\n\
             Content-Length: {}\r\n\r\n",
            crate::allowlist::DEFAULT_BODY_MAX + 1
        )
        .as_bytes(),
    )
    .unwrap();
    assert!(
        resp.contains("413") && resp.contains("signer-body-too-large"),
        "{resp:?}"
    );
    assert!(
        !resp.contains("100 Continue"),
        "a body sbx has already decided to refuse must never be invited: {resp:?}"
    );
}

/// A `chunked` body over the ceiling keeps the refusal it always had.
///
/// It declares no length, so there is nothing to answer from the head: the de-chunker meets the
/// ceiling while reading and fails closed, which is `400 bad-request:chunked` — the same answer an
/// over-cap chunked body got before any signer was involved. The guide says so, and this is what
/// makes the sentence checkable; a `413` here would mean the two framings had drifted apart.
#[test]
fn a_chunked_body_over_the_ceiling_keeps_its_own_refusal() {
    let ca = Arc::new(Ca::ephemeral().unwrap());
    let der = ca.ca_cert_der();
    let ctx = Arc::new(
        ProxyCtx::new(ca, policy(&["host.test:*"]))
            .unwrap()
            .with_injections(vec![digesting_injection()])
            .with_resolver(Box::new(|_| Ok(vec![IpAddr::from([127, 0, 0, 1])]))),
    );
    // One chunk declaring 4 GiB. The size line alone trips the cap, so the bytes are never sent.
    let resp = through_proxy(
        ctx,
        der,
        "host.test",
        "host.test",
        8443,
        b"POST / HTTP/1.1\r\nHost: host.test\r\nTransfer-Encoding: chunked\r\n\r\nffffffff\r\n",
    )
    .unwrap();
    assert!(
        resp.contains("400") && resp.contains("bad-request:chunked"),
        "an over-cap chunked body is discovered while reading, not read off the head: {resp:?}"
    );
    assert!(
        !resp.contains("signer-body-too-large"),
        "and it is not the declared-length refusal wearing another framing: {resp:?}"
    );
}

/// A `chunked` request body that stops arriving is answered with a sentence that names the timeout,
/// not with the operating system's words for it, the same split a head that stops arriving gets.
///
/// Both planes that de-chunk read a body on two paths, held before a signer is asked about it and
/// de-chunked on its way to an upstream already opened, and each of the four writes its own refusal.
#[test]
fn a_chunked_body_that_stops_arriving_is_refused_as_a_timeout_on_every_path() {
    // One chunk that declares sixteen bytes and delivers three, then nothing.
    let stalled = "Transfer-Encoding: chunked\r\n\r\n10\r\nabc";
    let refused = |plane: &str, held: bool| {
        // Reached only on the de-chunking path, which opens the upstream before it reads the body.
        let (addr, upstream_ca, _seen) = spawn_upstream_capturing(
            b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        );
        let mut roots = RootCertStore::empty();
        roots.add(upstream_ca).unwrap();
        let ca = Arc::new(Ca::ephemeral().unwrap());
        let der = ca.ca_cert_der();
        let ctx = ProxyCtx::new(ca, policy(&["host.test:*"]))
            .unwrap()
            .with_upstream(Arc::new(client_tls(roots)))
            .with_resolver(Box::new(|_| Ok(vec![IpAddr::from([127, 0, 0, 1])])))
            // The same wait bounds the connection to the upstream, which two of the four open
            // first: long enough that a loaded machine opens it within.
            .with_timeout(Duration::from_secs(5));
        // A signer that digests the body is what makes a plane hold it before anything is opened.
        let ctx = Arc::new(if held {
            ctx.with_injections(vec![digesting_injection()])
        } else {
            ctx
        });
        let resp = if plane == "tunnel" {
            through_proxy(
                ctx,
                der,
                "host.test",
                "host.test",
                addr.port(),
                format!("POST / HTTP/1.1\r\nHost: host.test\r\n{stalled}").as_bytes(),
            )
        } else {
            through_cleartext(
                ctx,
                format!(
                    "POST https://host.test:{}/ HTTP/1.1\r\nHost: host.test\r\n{stalled}",
                    addr.port()
                )
                .as_bytes(),
            )
        }
        .unwrap_or_default();
        let path = if held { "held" } else { "de-chunked" };
        assert!(
            resp.contains("400") && resp.contains("bad-request:chunked"),
            "{plane}, {path}: a body that stops arriving is the chunked refusal: {resp:?}"
        );
        assert!(
            resp.contains("the chunked request body stopped arriving and the connection timed out"),
            "{plane}, {path}: the refusal names the timeout: {resp:?}"
        );
        assert!(
            !resp.contains("os error"),
            "{plane}, {path}: and not in the operating system's words: {resp:?}"
        );
    };
    // Side by side, since each waits for its whole timeout.
    thread::scope(|s| {
        for plane in ["tunnel", "forward"] {
            for held in [true, false] {
                let refused = &refused;
                s.spawn(move || refused(plane, held));
            }
        }
    });
}

/// The launch's own ceiling is the one the de-chunker enforces.
///
/// The number reaches the wire through four hands — the table, the policy, the context, the reader —
/// so it is asserted where a client would feel it rather than where it was written: the same chunked
/// body passes under a ceiling that admits it and is refused under one that does not.
#[test]
fn a_configured_body_ceiling_is_the_one_the_de_chunker_enforces() {
    // A body of 4 KiB, against a ceiling of 1 KiB and one of 1 MiB.
    let chunk = format!(
        "POST / HTTP/1.1\r\nHost: host.test\r\nTransfer-Encoding: chunked\r\n\r\n1000\r\n{}\r\n0\r\n\r\n",
        "x".repeat(4096)
    );
    for (ceiling, refused) in [(1024_u64, true), (1024 * 1024, false)] {
        let (addr, upstream_ca, _head, received) = spawn_upstream_capturing_request(
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
        );
        let mut roots = RootCertStore::empty();
        roots.add(upstream_ca).unwrap();
        let ca = Arc::new(Ca::ephemeral().unwrap());
        let der = ca.ca_cert_der();
        let ctx = Arc::new(
            ProxyCtx::new(ca, policy(&["host.test:*"]).with_body_max(Some(ceiling)))
                .unwrap()
                .with_upstream(Arc::new(client_tls(roots)))
                // A signer that digests the body is what makes the de-chunker run *before* any
                // upstream is opened, so what this reads is the ceiling and not the network.
                .with_injections(vec![digesting_injection()])
                .with_resolver(Box::new(|_| Ok(vec![IpAddr::from([127, 0, 0, 1])]))),
        );
        let port = addr.port();
        let resp =
            through_proxy(ctx, der, "host.test", "host.test", port, chunk.as_bytes()).unwrap();
        if refused {
            assert!(
                resp.contains("bad-request:chunked"),
                "a {ceiling}-byte ceiling must refuse a 4 KiB body: {resp:?}"
            );
        } else {
            assert!(
                resp.ends_with("ok"),
                "a {ceiling}-byte ceiling must admit a 4 KiB body: {resp:?}"
            );
            assert!(received.recv_timeout(UPSTREAM_WAIT).unwrap() == [b'x'; 4096]);
        }
    }
}

/// The ceiling on a declared body is answered from the head, so an oversized upload is refused
/// before the client is invited to send it rather than after it has crossed the loopback. A chunked
/// request declares no length, so there is nothing to answer from and the de-chunker bounds it.
#[test]
fn a_declared_body_above_the_ceiling_is_known_from_the_head() {
    assert!(body_exceeds_hold(
        false,
        crate::allowlist::DEFAULT_BODY_MAX + 1,
        BodyLimits::new(crate::allowlist::DEFAULT_BODY_MAX)
    ));
    assert!(!body_exceeds_hold(
        false,
        crate::allowlist::DEFAULT_BODY_MAX,
        BodyLimits::new(crate::allowlist::DEFAULT_BODY_MAX)
    ));
    assert!(
        !body_exceeds_hold(
            true,
            crate::allowlist::DEFAULT_BODY_MAX + 1,
            BodyLimits::new(crate::allowlist::DEFAULT_BODY_MAX)
        ),
        "a chunked request's declared length is not its body's"
    );
}

/// A body that ends early is an error rather than a short one silently digested: the signature
/// would cover bytes the upstream never receives.
#[test]
fn a_body_that_ends_before_its_content_length_is_an_error() {
    let mut reader = std::io::BufReader::new(std::io::Cursor::new(b"short".to_vec()));
    assert!(
        hold_request_body(
            &mut reader,
            false,
            500,
            BodyLimits::new(crate::allowlist::DEFAULT_BODY_MAX)
        )
        .is_err()
    );
}

#[test]
fn read_chunked_body_concatenates_multiple_chunks_and_strips_trailers() {
    // two chunks then a trailer section (discarded) then the final blank line.
    let body =
        std::io::Cursor::new(b"5\r\nhello\r\n6\r\n world\r\n0\r\nX-Trailer: yes\r\n\r\n".to_vec());
    let mut br = std::io::BufReader::new(body);
    let out = read_chunked_body(&mut br, 1024).unwrap();
    assert_eq!(
        out, b"hello world",
        "chunks concatenate; trailers are not in the body"
    );
}

/// The trailer section after the zero chunk is bounded in line *count*, not only per line.
///
/// `CHUNK_LINE_MAX` caps each line and says nothing of how many there can be. Were their number not
/// bounded too, a cage that sends `0\r\n` and then keeps writing `x: y\r\n` would hold the reading
/// thread in that loop for as long as it cares to — a `ctx.conns` token held with it, no read
/// timeout firing against a peer that writes continuously, and every one of those bytes discarded
/// rather than forwarded.
///
/// A short trailer section is still accepted below, so the bound cannot be satisfied by refusing
/// trailers outright.
#[test]
fn a_chunked_body_whose_trailer_section_never_ends_is_refused() {
    let mut body = b"0\r\n".to_vec();
    for i in 0..1_000 {
        body.extend_from_slice(format!("x{i}: y\r\n").as_bytes());
    }
    // No blank line: in production the peer simply keeps writing, and the only reason this input
    // terminates at all is that a test cannot hand the reader an infinite stream.
    let mut br = std::io::BufReader::new(std::io::Cursor::new(body));
    let err = read_chunked_body(&mut br, 1024).unwrap_err();
    assert!(
        err.to_string().contains("trailer section too long"),
        "{err}"
    );

    let mut br = std::io::BufReader::new(std::io::Cursor::new(
        b"0\r\nX-Trailer: yes\r\n\r\n".to_vec(),
    ));
    assert!(
        read_chunked_body(&mut br, 1024).unwrap().is_empty(),
        "an ordinary trailer section is still read and discarded"
    );
}

#[test]
fn read_chunked_body_fails_closed_on_malformed_framing() {
    // a non-hex chunk size
    let mut br = std::io::BufReader::new(std::io::Cursor::new(b"zz\r\nx\r\n0\r\n\r\n".to_vec()));
    let err = read_chunked_body(&mut br, 1024).unwrap_err();
    assert!(err.to_string().contains("not hexadecimal"), "{err}");
    // chunk data not followed by CRLF
    let mut br =
        std::io::BufReader::new(std::io::Cursor::new(b"5\r\nhelloXX\r\n0\r\n\r\n".to_vec()));
    let err = read_chunked_body(&mut br, 1024).unwrap_err();
    assert!(err.to_string().contains("CRLF"), "{err}");
    // the body ends before a chunk size (EOF mid-frame)
    let mut br = std::io::BufReader::new(std::io::Cursor::new(Vec::new()));
    let err = read_chunked_body(&mut br, 1024).unwrap_err();
    assert!(err.to_string().contains("ended before"), "{err}");
    // a chunk size line with no terminator (truncated)
    let mut br = std::io::BufReader::new(std::io::Cursor::new(b"5".to_vec()));
    let err = read_chunked_body(&mut br, 1024).unwrap_err();
    assert!(err.to_string().contains("no line terminator"), "{err}");
    // the body ends after its zero chunk, or inside a trailer line, before its last line
    for wire in [&b"5\r\nhello\r\n0\r\n"[..], b"5\r\nhello\r\n0\r\nx: y"] {
        let mut br = std::io::BufReader::new(std::io::Cursor::new(wire.to_vec()));
        let err = read_chunked_body(&mut br, 1024).unwrap_err();
        assert!(err.to_string().contains("before its last line"), "{err}");
    }
}

#[test]
fn read_chunked_body_fails_closed_when_the_body_exceeds_the_cap() {
    // a single chunk claiming more than the cap is refused before any oversized allocation.
    let mut br = std::io::BufReader::new(std::io::Cursor::new(b"ffffff\r\n".to_vec()));
    let err = read_chunked_body(&mut br, 64).unwrap_err();
    assert!(err.to_string().contains("exceeds the proxy cap"), "{err}");
}

#[test]
fn read_chunked_body_does_not_overflow_on_a_max_u64_chunk_size() {
    // A running-total overflow: a small first chunk, then a size line of `u64::MAX` (16 hex
    // digits). `buf.len() + size` would overflow — checked_add refuses it (else it panics in
    // resize/the slice). The cap check must catch it as an over-cap error, never panic.
    let mut br = std::io::BufReader::new(std::io::Cursor::new(
        b"1\r\nX\r\nffffffffffffffff\r\n".to_vec(),
    ));
    let err = read_chunked_body(&mut br, 1024).unwrap_err();
    assert!(err.to_string().contains("exceeds the proxy cap"), "{err}");
}

#[test]
fn read_chunked_body_bounds_a_no_newline_size_line_flood() {
    // A chunk-size line with no terminator and more than CHUNK_LINE_MAX bytes must be a hard
    // error (bounded), not unbounded host-side buffering.
    let flood = vec![b'a'; (CHUNK_LINE_MAX + 4096) as usize];
    let mut br = std::io::BufReader::new(std::io::Cursor::new(flood));
    let err = read_chunked_body(&mut br, 64 * 1024 * 1024).unwrap_err();
    assert!(err.to_string().contains("too long"), "{err}");
}

/// Every request-framing vector the proxy claims to refuse, each pinned to **its own** reason.
///
/// The sub-categories exist so a reader can tell one desync vector from another, and the module
/// doc's status table names each: a test asserting only `bad-request` would let them collapse into
/// one another, or into nothing, and still pass. So each case asserts the token the table promises.
///
/// Each is refused **before** policy and resolution — the resolver panics if reached — because a
/// request whose framing is ambiguous has no single meaning to apply a policy to.
///
/// One `Transfer-Encoding: chunked` is deliberately absent: it is de-chunked and re-framed rather
/// than refused (see `a_chunked_request_body_is_dechunked_and_reframed_with_content_length`), which
/// is what makes the *other* codings a refusal rather than a blanket rule. Two of them are here,
/// because a framing stated twice is an ambiguity whichever coding it names.
#[test]
fn duplicated_framing_headers_are_refused_with_400_before_the_policy_check() {
    for (reason, req) in [
        (
            "bad-request:dup-content-length",
            &b"GET / HTTP/1.1\r\nHost: allowed.test\r\nContent-Length: 0\r\nContent-Length: 5\r\nConnection: close\r\n\r\n"[..],
        ),
        (
            "bad-request:dup-host",
            &b"GET / HTTP/1.1\r\nHost: allowed.test\r\nHost: evil.test\r\nConnection: close\r\n\r\n"[..],
        ),
        (
            "bad-request:invalid-content-length",
            &b"POST / HTTP/1.1\r\nHost: allowed.test\r\nContent-Length: 0x10\r\nConnection: close\r\n\r\n"[..],
        ),
        (
            "bad-request:transfer-encoding",
            &b"POST / HTTP/1.1\r\nHost: allowed.test\r\nTransfer-Encoding: gzip\r\nConnection: close\r\n\r\n"[..],
        ),
        // Two of them, the coding this plane does forward: the framing is stated twice, and
        // reading the first is not naming the ambiguity. Its neighbours have been counted from
        // the start, and this one is counted on the same terms.
        (
            "bad-request:dup-transfer-encoding",
            &b"POST / HTTP/1.1\r\nHost: allowed.test\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n"[..],
        ),
        // ...and the classic pair, where reading the first would have called it chunked and the
        // second names a coding this proxy refuses outright.
        (
            "bad-request:dup-transfer-encoding",
            &b"POST / HTTP/1.1\r\nHost: allowed.test\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: gzip\r\nConnection: close\r\n\r\n"[..],
        ),
    ] {
        let proxy_ca = Arc::new(Ca::ephemeral().unwrap());
        let proxy_ca_der = proxy_ca.ca_cert_der();
        let ctx = Arc::new(
            ProxyCtx::new(proxy_ca, policy(&["allowed.test:*"]))
                .unwrap()
                .with_resolver(Box::new(|_| {
                    panic!("resolve must not run for a framing refusal")
                })),
        );
        let resp = through_proxy(
            ctx,
            proxy_ca_der,
            "allowed.test",
            "allowed.test",
            8443,
            req,
        )
        .unwrap();
        assert!(
            resp.contains("400") && resp.contains(reason),
            "expected `{reason}`: {resp:?}"
        );
    }
}

/// The one framing asymmetry between the planes, pinned so it stays a decision rather than drift.
///
/// The tunneled and absolute-form planes accept `Transfer-Encoding: chunked` and re-frame it. The
/// **cleartext** `http://` plane refuses every `Transfer-Encoding`, chunked included: it does no
/// de-chunking, so accepting the coding would mean forwarding a framing it does not read. Refusing
/// is what keeps a CL/TE ambiguity from reaching an upstream through the one plane that would pass
/// it along unexamined.
#[test]
fn the_cleartext_plane_refuses_even_a_chunked_transfer_encoding() {
    let ctx = Arc::new(
        ProxyCtx::new(
            Arc::new(Ca::ephemeral().unwrap()),
            policy(&["http://upstream.test:*"]),
        )
        .unwrap()
        .with_resolver(Box::new(|_| {
            panic!("resolve must not run for a framing refusal")
        })),
    );
    let resp = through_cleartext(
        ctx,
        // The head alone: the refusal comes before any body is read, and a client still writing
        // one would meet the close as a reset rather than as the `400` under test.
        b"POST http://upstream.test/p HTTP/1.1\r\nHost: upstream.test\r\n\
          Transfer-Encoding: chunked\r\n\r\n",
    )
    .unwrap();
    assert!(
        resp.contains("400") && resp.contains("bad-request:transfer-encoding"),
        "the plane that does not de-chunk must not forward the coding: {resp:?}"
    );
}

#[test]
fn a_chunked_request_body_is_dechunked_and_reframed_with_content_length() {
    // A streaming client (e.g. agy's `POST /v1internal:streamGenerateContent`) sends
    // `Transfer-Encoding: chunked` with no Content-Length. The proxy de-chunks the body and
    // re-frames the request with a synthesized Content-Length, stripping Transfer-Encoding — so
    // the upstream sees one unambiguous CL-framed request (no CL/TE smuggling ambiguity) and the
    // response is relayed. The captured upstream head is the proof.
    let body = b"hello world";
    let chunked = format!(
        "POST /v1internal:streamGenerateContent HTTP/1.1\r\n\
             Host: chunked.test\r\n\
             Transfer-Encoding: chunked\r\n\
             Connection: close\r\n\r\n\
             {size:x}\r\n{data}\r\n0\r\n\r\n",
        size = body.len(),
        data = std::str::from_utf8(body).unwrap(),
    );
    let (addr, upstream_ca, rx) = spawn_upstream_capturing(
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
    );
    let proxy_ca = Arc::new(Ca::ephemeral().unwrap());
    let proxy_ca_der = proxy_ca.ca_cert_der();
    let mut roots = RootCertStore::empty();
    roots.add(upstream_ca).unwrap();
    let upstream_cfg = Arc::new(client_tls(roots));
    let ctx = Arc::new(
        ProxyCtx::new(proxy_ca, policy(&["chunked.test:*"]))
            .unwrap()
            .with_upstream(upstream_cfg)
            .with_resolver(Box::new(|_| Ok(vec![IpAddr::from([127, 0, 0, 1])]))),
    );
    let resp = through_proxy(
        ctx,
        proxy_ca_der,
        "chunked.test",
        "chunked.test",
        addr.port(),
        chunked.as_bytes(),
    )
    .unwrap();
    let head = rx
        .recv_timeout(UPSTREAM_WAIT)
        .expect("the upstream must receive the forwarded request");
    assert!(
        head.contains(&format!("Content-Length: {}", body.len())),
        "the upstream head must carry the synthesized Content-Length (re-framed): {head:?}"
    );
    assert!(
        !head.to_ascii_lowercase().contains("transfer-encoding"),
        "the upstream head must NOT carry Transfer-Encoding (de-chunked, not forwarded): {head:?}"
    );
    assert!(
        resp.contains("200 OK"),
        "the upstream response must be relayed back: {resp:?}"
    );
}

#[test]
fn a_chunked_request_carrying_a_content_length_is_reframed_without_ambiguity() {
    // The canonical CL.TE/TE.CL request-smuggling vector: the client sends BOTH
    // `Transfer-Encoding: chunked` and a (misleading) `Content-Length`. The proxy must resolve
    // it deterministically — chunked wins, the body is de-chunked, and the upstream sees ONE
    // synthesized Content-Length (the real de-chunked length) and NO Transfer-Encoding and NOT
    // the client's bogus Content-Length. So no desync can reach the upstream.
    let body = b"hello world";
    let chunked = format!(
        "POST /v1internal:streamGenerateContent HTTP/1.1\r\n\
             Host: smug.test\r\n\
             Transfer-Encoding: chunked\r\n\
             Content-Length: 3\r\n\
             Connection: close\r\n\r\n\
             {size:x}\r\n{data}\r\n0\r\n\r\n",
        size = body.len(),
        data = std::str::from_utf8(body).unwrap(),
    );
    let (addr, upstream_ca, rx) = spawn_upstream_capturing(
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
    );
    let proxy_ca = Arc::new(Ca::ephemeral().unwrap());
    let proxy_ca_der = proxy_ca.ca_cert_der();
    let mut roots = RootCertStore::empty();
    roots.add(upstream_ca).unwrap();
    let upstream_cfg = Arc::new(client_tls(roots));
    let ctx = Arc::new(
        ProxyCtx::new(proxy_ca, policy(&["smug.test:*"]))
            .unwrap()
            .with_upstream(upstream_cfg)
            .with_resolver(Box::new(|_| Ok(vec![IpAddr::from([127, 0, 0, 1])]))),
    );
    let resp = through_proxy(
        ctx,
        proxy_ca_der,
        "smug.test",
        "smug.test",
        addr.port(),
        chunked.as_bytes(),
    )
    .unwrap();
    let head = rx
        .recv_timeout(UPSTREAM_WAIT)
        .expect("the upstream must receive the forwarded request");
    // exactly one Content-Length, and it is the real de-chunked length (not the client's `3`).
    assert_eq!(
        head.to_ascii_lowercase().matches("content-length:").count(),
        1,
        "the upstream head must carry exactly one Content-Length: {head:?}"
    );
    assert!(
        head.contains(&format!("Content-Length: {}", body.len())),
        "the one Content-Length must be the de-chunked length, not the client's bogus 3: {head:?}"
    );
    assert!(
        !head.to_ascii_lowercase().contains("transfer-encoding"),
        "the upstream head must NOT carry Transfer-Encoding: {head:?}"
    );
    assert!(
        resp.contains("200 OK"),
        "the response must be relayed: {resp:?}"
    );
}

/// Under the `ask` posture an undecided request parks; an out-of-band `allow` lets it proceed
/// to the validated upstream. The allow synthesizes an exact-host deciding rule, so the loopback
/// upstream passes the SSRF guard (the "I explicitly said yes to an internal host" case) — the
/// parking path's teeth without a live cage.
#[test]
fn an_asked_request_proceeds_when_allowed() {
    use crate::sandbox::control::{PendingState, Verdict};
    let (addr, upstream_ca, up) = spawn_upstream(
        "ask.test",
        b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello",
    );
    let proxy_ca = Arc::new(Ca::ephemeral().unwrap());
    let proxy_ca_der = proxy_ca.ca_cert_der();
    let mut roots = RootCertStore::empty();
    roots.add(upstream_ca).unwrap();
    let upstream_cfg = Arc::new(client_tls(roots));
    let state = Arc::new(PendingState::new());
    let ctx = Arc::new(
        ProxyCtx::new(
            proxy_ca,
            EgressPolicy::default().with_default(DefaultAction::Ask),
        )
        .unwrap()
        .with_upstream(upstream_cfg)
        .with_resolver(Box::new(|_| Ok(vec![IpAddr::from([127, 0, 0, 1])])))
        .with_pending_silent(state.clone()),
    );
    // Answer `allow` as soon as the request parks.
    let answerer = {
        let state = state.clone();
        thread::spawn(move || answer_when_parked(&state, Verdict::Allow))
    };
    let resp = through_proxy(
        ctx,
        proxy_ca_der,
        "ask.test",
        "ask.test",
        addr.port(),
        b"GET / HTTP/1.1\r\nHost: ask.test\r\nConnection: close\r\n\r\n",
    )
    .unwrap();
    assert_eq!(answerer.join().unwrap().as_deref(), Some("ask.test"));
    up.join().unwrap();
    assert!(
        resp.contains("200 OK") && resp.contains("hello"),
        "an allowed ask must reach the upstream: {resp:?}"
    );
}

/// Under `ask`, an out-of-band `deny` refuses the parked request with 403 `asked-denied`, and
/// the upstream is never contacted (the resolver panics if reached).
#[test]
fn an_asked_request_is_refused_when_denied() {
    use crate::sandbox::control::{PendingState, Verdict};
    let proxy_ca = Arc::new(Ca::ephemeral().unwrap());
    let proxy_ca_der = proxy_ca.ca_cert_der();
    let state = Arc::new(PendingState::new());
    let sdir = TmpDir::new();
    let stats = Arc::new(crate::sandbox::egress_stats::EgressStats::new(
        sdir.join("stats"),
        std::path::Path::new("/t"),
        None,
    ));
    let ctx = Arc::new(
        ProxyCtx::new(
            proxy_ca,
            EgressPolicy::default().with_default(DefaultAction::Ask),
        )
        .unwrap()
        .with_resolver(Box::new(|_| {
            panic!("resolve must not run for a denied ask")
        }))
        .with_events(crate::sandbox::proxy::events::for_stats(stats.clone()))
        .unwrap()
        .with_pending_silent(state.clone()),
    );
    let answerer = {
        let state = state.clone();
        thread::spawn(move || answer_when_parked(&state, Verdict::Deny))
    };
    let resp = through_proxy(
        ctx,
        proxy_ca_der,
        "ask.test",
        "ask.test",
        8443,
        b"GET / HTTP/1.1\r\nHost: ask.test\r\nConnection: close\r\n\r\n",
    )
    .unwrap();
    answerer.join().unwrap();
    assert!(
        resp.contains("403") && resp.contains("asked-denied"),
        "a denied ask must get 403 asked-denied: {resp:?}"
    );
    // The parked-then-denied site records a deny (the sibling of the manual-deny site).
    assert_eq!(
        stats.snapshot()["ask.test"].deny,
        1,
        "a parked-and-denied request must record one deny"
    );
}

/// What the client of a parked request does while it waits.
#[derive(Clone, Copy, Debug)]
enum Client {
    Reads,
    /// Nothing more comes from it, which is all the cage's forwarder passes on of one that left.
    DoneSending,
    Gone,
}

/// A request allowed once its client left is not sent, whichever plane it came in on, and is counted
/// neither as allowed nor as denied. A client that is only done sending is one that may have left:
/// what may not be repeated is not sent for it, and it is told so, while a `GET` still is.
#[test]
fn a_request_allowed_after_its_client_left_is_not_sent() {
    use crate::sandbox::control::{LOG_RING_CAP, LogRing, LogVerdict, PendingState, Verdict};
    trait Both: Read + Write {}
    impl<T: Read + Write> Both for T {}
    let comes = |what: &dyn Fn() -> bool| {
        let by = Instant::now() + UPSTREAM_WAIT;
        while !what() && Instant::now() < by {
            thread::sleep(Duration::from_millis(5));
        }
        what()
    };
    const ABANDONED: (LogVerdict, &str) = (LogVerdict::Blocked, "asked-abandoned");
    const ALLOWED: (LogVerdict, &str) = (LogVerdict::Allow, "allowed");
    for (tunneled, method, client, wanted) in [true, false].into_iter().flat_map(|tunneled| {
        [
            ("POST", Client::Reads, ALLOWED),
            ("POST", Client::DoneSending, ABANDONED),
            ("POST", Client::Gone, ABANDONED),
            ("GET", Client::DoneSending, ALLOWED),
            ("GET", Client::Gone, ABANDONED),
        ]
        .map(|(method, client, wanted)| (tunneled, method, client, wanted))
    }) {
        let case = format!("{method}, {client:?}, tunneled: {tunneled}");
        let (addr, upstream_ca, received) = spawn_upstream_capturing(
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
        );
        let mut roots = RootCertStore::empty();
        roots.add(upstream_ca).unwrap();
        let proxy_ca = Arc::new(Ca::ephemeral().unwrap());
        let proxy_ca_der = proxy_ca.ca_cert_der();
        let state = Arc::new(PendingState::new());
        let log = Arc::new(LogRing::new(LOG_RING_CAP));
        let dir = TmpDir::new();
        let stats = Arc::new(crate::sandbox::egress_stats::EgressStats::new(
            dir.join("stats"),
            std::path::Path::new("/t"),
            None,
        ));
        let ctx = Arc::new(
            ProxyCtx::new(
                proxy_ca,
                EgressPolicy::default().with_default(DefaultAction::Ask),
            )
            .unwrap()
            .with_upstream(Arc::new(client_tls(roots)))
            .with_resolver(Box::new(|_| Ok(vec![IpAddr::from([127, 0, 0, 1])])))
            .with_events(crate::sandbox::proxy::events::for_log(
                log.clone(),
                Some(stats.clone()),
            ))
            .unwrap()
            .with_pending_silent(state.clone()),
        );
        let settle = super::events::Settle(ctx.events.clone());
        let path = dir.join("proxy.sock");
        let listener = UnixListener::bind(&path).unwrap();
        thread::spawn(move || {
            let _ = serve(
                listener,
                ctx,
                std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
            );
        });

        let mut sock = connect_to(&path);
        let end = sock.try_clone().unwrap();
        let (mut stream, target): (Box<dyn Both>, _) = if tunneled {
            write!(sock, "CONNECT ask.test:{} HTTP/1.1\r\n\r\n", addr.port()).unwrap();
            read_head_until_blank(&mut sock).unwrap();
            let mut roots = RootCertStore::empty();
            roots.add(proxy_ca_der).unwrap();
            let name = ServerName::try_from("ask.test").unwrap();
            let conn = ClientConnection::new(Arc::new(client_tls(roots)), name).unwrap();
            (Box::new(StreamOwned::new(conn, sock)), "/".to_string())
        } else {
            (Box::new(sock), format!("https://ask.test:{}/", addr.port()))
        };
        let head = "Host: ask.test\r\nContent-Length: 0\r\nConnection: close";
        write!(stream, "{method} {target} HTTP/1.1\r\n{head}\r\n\r\n").unwrap();
        stream.flush().unwrap();
        assert!(
            comes(&|| !state.list().is_empty()),
            "{case}: nothing parked"
        );
        let reader = match client {
            Client::Reads => Some(stream),
            Client::DoneSending => {
                end.shutdown(std::net::Shutdown::Write).unwrap();
                Some(stream)
            }
            Client::Gone => {
                drop(stream);
                None
            }
        };
        drop(end);
        // The queue says so before the answer. One plane is enough: both park in one place.
        if tunneled && (method, wanted) == ("POST", ABANDONED) {
            let listed = || state.list().iter().any(|row| row.gave_up);
            assert!(comes(&listed), "{case}: not listed as given up");
        }
        answer_when_parked(&state, Verdict::Allow);
        let response = reader.map(|mut stream| {
            let mut text = String::new();
            let _ = stream.read_to_string(&mut text);
            text
        });

        let told = || log.snapshot(None, None, false).events;
        assert!(comes(&|| !told().is_empty()), "{case}: nothing logged");
        drop(settle);
        let told = told();
        assert_eq!(
            (told[0].verdict, told[0].reason.as_str(), told.len()),
            (wanted.0, wanted.1, 1),
            "{case}"
        );
        let counted = stats
            .snapshot()
            .get("ask.test")
            .copied()
            .unwrap_or_default();
        let sent = wanted == ALLOWED;
        assert_eq!(
            (counted.allow, counted.total()),
            (sent.into(), sent.into()),
            "{case}"
        );
        if sent {
            let head = received.recv_timeout(UPSTREAM_WAIT).unwrap_or_default();
            assert!(head.starts_with(method), "{case}: {head:?}");
        }
        if let Some(response) = response {
            let status = if sent { "200" } else { "403" };
            assert!(response.contains(status), "{case}: {response:?}");
            assert_eq!(
                response.contains("asked-abandoned"),
                !sent,
                "{case}: {response:?}"
            );
        }
    }
}

/// A live manual rule (from a prior `--session` answer) short-circuits the ask: a remembered
/// allow lets the request proceed to the upstream **without parking** (nobody answers a park on
/// this proxy's link, so if the overlay did not decide, the request would be refused
/// `asked-denied` rather than reach the upstream), and a remembered deny refuses it. The 4b
/// verdict path, cage-free.
#[test]
fn a_manual_rule_decides_an_ask_without_parking() {
    use crate::sandbox::control::{ManualRules, Verdict};

    // A remembered allow on the upstream's exact host:port → proceeds, never parks.
    let (addr, upstream_ca, up) = spawn_upstream(
        "ask.test",
        b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello",
    );
    let proxy_ca = Arc::new(Ca::ephemeral().unwrap());
    let proxy_ca_der = proxy_ca.ca_cert_der();
    let mut roots = RootCertStore::empty();
    roots.add(upstream_ca).unwrap();
    let upstream_cfg = Arc::new(client_tls(roots));
    let manual = Arc::new(ManualRules::new());
    manual
        .remember(Verdict::Allow, "ask.test", addr.port(), Held::Session)
        .unwrap();
    let ctx = Arc::new(
        ProxyCtx::new(
            proxy_ca,
            EgressPolicy::default().with_default(DefaultAction::Ask),
        )
        .unwrap()
        .with_upstream(upstream_cfg)
        .with_resolver(Box::new(|_| Ok(vec![IpAddr::from([127, 0, 0, 1])])))
        .with_manual(manual),
    );
    let resp = through_proxy(
        ctx,
        proxy_ca_der,
        "ask.test",
        "ask.test",
        addr.port(),
        b"GET / HTTP/1.1\r\nHost: ask.test\r\nConnection: close\r\n\r\n",
    )
    .unwrap();
    up.join().unwrap();
    assert!(
        resp.contains("200 OK") && resp.contains("hello"),
        "a remembered allow must proceed without parking: {resp:?}"
    );

    // A remembered deny refuses without parking; the resolver panics if (wrongly) reached.
    let proxy_ca = Arc::new(Ca::ephemeral().unwrap());
    let proxy_ca_der = proxy_ca.ca_cert_der();
    let manual = Arc::new(ManualRules::new());
    manual
        .remember(Verdict::Deny, "blocked.test", 443, Held::Session)
        .unwrap();
    let ctx = Arc::new(
        ProxyCtx::new(
            proxy_ca,
            EgressPolicy::default().with_default(DefaultAction::Ask),
        )
        .unwrap()
        .with_resolver(Box::new(|_| {
            panic!("resolve must not run for a remembered deny")
        }))
        .with_manual(manual),
    );
    let resp = through_proxy(
        ctx,
        proxy_ca_der,
        "blocked.test",
        "blocked.test",
        443,
        b"GET / HTTP/1.1\r\nHost: blocked.test\r\nConnection: close\r\n\r\n",
    )
    .unwrap();
    assert!(
        resp.contains("403") && resp.contains("denied-by-rule"),
        "a remembered deny must 403 without parking (it is now a deny rule in the effective \
             policy): {resp:?}"
    );
}

/// An answer remembered for an address decides the next request to it as one for a name does. The
/// address here is a private one, on a port of its own: the answer names it exactly, so an allow
/// opens it.
#[test]
fn an_answer_remembered_for_an_address_decides_the_next_request_to_it() {
    use crate::sandbox::control::{ManualRules, Verdict};
    const REQUEST: &[u8] = b"GET /v1 HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n";
    for (verdict, answer) in [
        (Verdict::Allow, "200 OK"),
        (Verdict::Deny, "denied-by-rule"),
    ] {
        let (addr, upstream_ca, _head) = spawn_upstream_certified_for(
            "127.0.0.1",
            b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        );
        let mut roots = RootCertStore::empty();
        roots.add(upstream_ca).unwrap();
        let proxy_ca = Arc::new(Ca::ephemeral().unwrap());
        let proxy_ca_der = proxy_ca.ca_cert_der();
        let manual = Arc::new(ManualRules::new());
        manual
            .remember(verdict, "127.0.0.1", addr.port(), Held::Session)
            .unwrap();
        let asking = EgressPolicy::default().with_default(DefaultAction::Ask);
        let ctx = ProxyCtx::new(proxy_ca, asking)
            .unwrap()
            .with_upstream(Arc::new(client_tls(roots)))
            .with_manual(manual);
        let ctx = Arc::new(ctx);
        let got = Way::Absolute.asks(ctx, proxy_ca_der, "127.0.0.1", addr.port(), REQUEST);
        assert!(got.contains(answer), "{verdict:?}: {got}");
    }
}

/// A `--session` allow lives in the overlay, whose rules are folded into the config policy under
/// every posture ([`effective_policy`]). A deny wins over any allow of the folded policy, so loading
/// an overlay allow for a config-denied host must not let it through — the load-bearing security
/// property of the proactive-`--session` path. The resolver panics if reached (a deny refuses
/// before resolving), so an overlay that outranked the config would blow up rather than silently
/// pass.
#[test]
fn a_config_deny_is_not_overridable_by_a_session_overlay_allow() {
    use crate::sandbox::control::{ManualRules, Verdict};
    let ca = Arc::new(Ca::ephemeral().unwrap());
    let der = ca.ca_cert_der();
    let manual = Arc::new(ManualRules::new());
    manual
        .remember_rule(
            Verdict::Allow,
            classify("blocked.test").unwrap(),
            Held::Session,
        )
        .unwrap();
    let ctx = Arc::new(
        ProxyCtx::new(
            ca,
            EgressPolicy::new(vec![], vec![classify("blocked.test").unwrap()])
                .with_default(DefaultAction::Ask),
        )
        .unwrap()
        .with_manual(manual)
        .with_resolver(Box::new(|_| {
            panic!("a config-denied host must refuse before resolving")
        })),
    );
    let resp = through_proxy(
        ctx,
        der,
        "blocked.test",
        "blocked.test",
        443,
        b"GET / HTTP/1.1\r\nHost: blocked.test\r\nConnection: close\r\n\r\n",
    )
    .unwrap();
    assert!(
        resp.contains("403") && resp.contains("denied-by-rule"),
        "a config deny must win over a session overlay allow: {resp:?}"
    );
}

/// A session that was given an allow and a deny for one address refuses it, whichever came last: both
/// are held, and the deny wins as it does between two rules of the config.
#[test]
fn a_session_deny_wins_over_a_session_allow_of_the_same_address() {
    use crate::sandbox::control::{ManualRules, Verdict};
    for given in [
        [Verdict::Allow, Verdict::Deny],
        [Verdict::Deny, Verdict::Allow],
    ] {
        let ca = Arc::new(Ca::ephemeral().unwrap());
        let der = ca.ca_cert_der();
        let manual = Arc::new(ManualRules::new());
        for verdict in given {
            let held = manual
                .remember_rule(verdict, classify("held.test").unwrap(), Held::Session)
                .unwrap();
            assert_eq!(held, Held::Session);
        }
        let ctx = ProxyCtx::new(ca, EgressPolicy::default().with_default(DefaultAction::Ask))
            .unwrap()
            .with_manual(manual)
            .with_resolver(Box::new(|_| {
                panic!("a denied host refuses before resolving")
            }));
        let resp = through_proxy(
            Arc::new(ctx),
            der,
            "held.test",
            "held.test",
            443,
            b"GET / HTTP/1.1\r\nHost: held.test\r\nConnection: close\r\n\r\n",
        )
        .unwrap();
        assert!(
            resp.contains("403") && resp.contains("denied-by-rule"),
            "{given:?}: {resp:?}"
        );
    }
}

/// The security delta of proactive `--session` rules: an overlay allow carries the rule that
/// *matched* to the SSRF guard, so a **broad** rule does not silently unlock a private address the
/// way an exact-host approval deliberately does. Both resolve to the same loopback IP — the
/// wildcard `*.internal.test` is `ssrf-blocked`, while the exact host is permitted and reaches a
/// real loopback upstream (200). The contrast is the proof the guard treated them differently.
#[test]
fn a_broad_session_overlay_allow_does_not_unlock_a_private_ip() {
    use crate::sandbox::control::{ManualRules, Verdict};

    // A wildcard overlay allow (`:*` so it matches the upstream's random port) → the deciding rule
    // is a subdomain wildcard → the SSRF guard refuses the loopback address.
    let ca = Arc::new(Ca::ephemeral().unwrap());
    let der = ca.ca_cert_der();
    let manual = Arc::new(ManualRules::new());
    manual
        .remember_rule(
            Verdict::Allow,
            classify("*.internal.test:*").unwrap(),
            Held::Session,
        )
        .unwrap();
    let ctx = Arc::new(
        ProxyCtx::new(ca, EgressPolicy::default().with_default(DefaultAction::Ask))
            .unwrap()
            .with_manual(manual)
            .with_resolver(Box::new(|_| Ok(vec![IpAddr::from([127, 0, 0, 1])]))),
    );
    let resp = through_proxy(
        ctx,
        der,
        "sub.internal.test",
        "sub.internal.test",
        8443,
        b"GET / HTTP/1.1\r\nHost: sub.internal.test\r\nConnection: close\r\n\r\n",
    )
    .unwrap();
    assert!(
        resp.contains("403") && resp.contains("ssrf-blocked"),
        "a wildcard overlay allow must not unlock a private IP: {resp:?}"
    );

    // An exact-host overlay allow for the same private address IS permitted (the deliberate
    // "approve an internal target" behavior): it passes the SSRF guard and reaches a real upstream.
    let (addr, upstream_ca, up) = spawn_upstream(
        "exact.internal.test",
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
    );
    let proxy_ca = Arc::new(Ca::ephemeral().unwrap());
    let proxy_ca_der = proxy_ca.ca_cert_der();
    let mut roots = RootCertStore::empty();
    roots.add(upstream_ca).unwrap();
    let upstream_cfg = Arc::new(client_tls(roots));
    let manual = Arc::new(ManualRules::new());
    manual
        .remember(
            Verdict::Allow,
            "exact.internal.test",
            addr.port(),
            Held::Session,
        )
        .unwrap();
    let ctx = Arc::new(
        ProxyCtx::new(
            proxy_ca,
            EgressPolicy::default().with_default(DefaultAction::Ask),
        )
        .unwrap()
        .with_upstream(upstream_cfg)
        .with_resolver(Box::new(|_| Ok(vec![IpAddr::from([127, 0, 0, 1])])))
        .with_manual(manual),
    );
    let resp = through_proxy(
        ctx,
        proxy_ca_der,
        "exact.internal.test",
        "exact.internal.test",
        addr.port(),
        b"GET / HTTP/1.1\r\nHost: exact.internal.test\r\nConnection: close\r\n\r\n",
    )
    .unwrap();
    up.join().unwrap();
    assert!(
        resp.contains("200 OK"),
        "an exact-host overlay allow must reach the approved internal target: {resp:?}"
    );
}

/// The full proactive-`--session` wire path, cage-free: `inject_rule` (the client `sbx net allow
/// --session` drives) loads a rule over a real control `serve` into the overlay the proxy shares,
/// so an otherwise-undecided ask request proceeds to the upstream **without parking**. Nobody
/// answers a park on this proxy's link, so a request that (wrongly) parked would be refused
/// `asked-denied` — the 200 is the proof the injected rule decided it.
#[test]
fn a_session_injected_allow_makes_a_request_proceed_without_parking() {
    use crate::sandbox::control::{
        self, LOG_RING_CAP, LogRing, ManualRules, PendingState, Verdict,
    };
    use crate::testutil::TmpDir;
    use std::os::unix::net::UnixListener;

    let (addr, upstream_ca, up) = spawn_upstream(
        "ask.test",
        b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello",
    );

    // Stand up a real control socket sharing the overlay with the proxy below.
    let data = TmpDir::new();
    std::fs::create_dir_all(control::control_dir(data.path())).unwrap();
    let pid = std::process::id();
    let listener = UnixListener::bind(control::control_socket(data.path(), pid)).unwrap();
    let pending = Arc::new(PendingState::new());
    let manual = Arc::new(ManualRules::new());
    let log = Arc::new(LogRing::new(LOG_RING_CAP));
    let flows = Arc::new(control::FlowRegistry::new());
    {
        let (pending, served_manual, log, flows) =
            (pending.clone(), manual.clone(), log.clone(), flows.clone());
        std::thread::spawn(move || {
            let _ = control::serve(
                listener,
                control::Planes {
                    state: pending,
                    manual: served_manual,
                    log,
                    flows,
                    capture: None,
                },
                std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
            );
        });
    }

    // Load an allow for the upstream's exact host:port over the socket, exactly as the CLI does.
    let rule = format!("ask.test:{}", addr.port());
    assert!(matches!(
        control::inject_rule(data.path(), pid, Verdict::Allow, &rule, Held::Session).unwrap(),
        control::InjectOutcome::Loaded
    ));

    let proxy_ca = Arc::new(Ca::ephemeral().unwrap());
    let proxy_ca_der = proxy_ca.ca_cert_der();
    let mut roots = RootCertStore::empty();
    roots.add(upstream_ca).unwrap();
    let upstream_cfg = Arc::new(client_tls(roots));
    let ctx = Arc::new(
        ProxyCtx::new(
            proxy_ca,
            EgressPolicy::default().with_default(DefaultAction::Ask),
        )
        .unwrap()
        .with_upstream(upstream_cfg)
        .with_resolver(Box::new(|_| Ok(vec![IpAddr::from([127, 0, 0, 1])])))
        .with_manual(manual),
    );
    let resp = through_proxy(
        ctx,
        proxy_ca_der,
        "ask.test",
        "ask.test",
        addr.port(),
        b"GET / HTTP/1.1\r\nHost: ask.test\r\nConnection: close\r\n\r\n",
    )
    .unwrap();
    up.join().unwrap();
    assert!(
        resp.contains("200 OK") && resp.contains("hello"),
        "a session-injected allow must let the request proceed without parking: {resp:?}"
    );
}

/// How long a test waits for a spawned stand-in upstream to hand back what it received.
///
/// Generous on purpose. What these waits are *about* is the shape of the head that arrived, never
/// how fast it arrived — and the suite runs thousands of tests in parallel on however many cores
/// the machine has, so a budget tight enough to be meaningful is a budget a loaded scheduler can
/// miss, with nothing wrong in the code. A hung test still fails, just later, which is the right
/// trade for a wait that is not the subject.
const UPSTREAM_WAIT: Duration = Duration::from_secs(60);

/// How long a test waits when it is asserting that *nothing* reached the upstream.
///
/// The mirror of [`UPSTREAM_WAIT`], and short for the opposite reason: here the wait is the
/// subject. A request the proxy refuses never reaches the stand-in upstream, so the receive is
/// expected to time out and the budget is dead time paid on every run. It only has to outlast the
/// hand-off the proxy would have made had it forwarded, which is local and immediate.
const UPSTREAM_SILENCE: Duration = Duration::from_secs(1);

/// Block until exactly one request is parked in `state`, answer it with `verdict`, and return
/// the host it was for — so a test thread can answer a request the proxy thread just parked.
fn answer_when_parked(
    state: &crate::sandbox::control::PendingState,
    verdict: crate::sandbox::control::Verdict,
) -> Option<String> {
    // As long as the client of that request waits: an answerer that gave up sooner would leave a
    // request parked a moment later with nobody to answer it.
    let deadline = std::time::Instant::now() + UPSTREAM_WAIT;
    loop {
        if let Some(row) = state.list().first() {
            return state
                .answer_like(row.seq, verdict)
                .map(|(host, _port, _count)| host);
        }
        assert!(
            std::time::Instant::now() < deadline,
            "no request parked within the deadline"
        );
        thread::sleep(std::time::Duration::from_millis(5));
    }
}

/// The isolating teeth for the allow-by-default (denylist) mode. The test upstream is on
/// loopback, which the SSRF guard refuses for any host no rule names — so the *new* behavior
/// shows in the refusal *reason* on an identical unlisted request: under deny-by-default the
/// verdict blocks it (`denied-default`), under allow-by-default the verdict passes it and only
/// the SSRF guard stops it (`ssrf-blocked`). The reason is the proof the default action flipped
/// the verdict. A deny rule still wins under allow-by-default. (An unlisted *public* host being
/// reachable end-to-end is the live `tests/run.rs` smoke — it cannot be a loopback unit test.)
#[test]
fn allow_by_default_passes_the_verdict_while_deny_by_default_blocks_it() {
    // deny-by-default: an unlisted host is blocked AT the verdict — the resolver never runs.
    let deny_proxy_ca = Arc::new(Ca::ephemeral().unwrap());
    let deny_ca = deny_proxy_ca.ca_cert_der();
    let deny_ctx = Arc::new(
        ProxyCtx::new(deny_proxy_ca, EgressPolicy::default())
            .unwrap()
            .with_resolver(Box::new(|_| {
                panic!("resolve must not run for a denied verdict")
            })),
    );
    let resp = through_proxy(
        deny_ctx,
        deny_ca,
        "unlisted.test",
        "unlisted.test",
        8443,
        b"GET / HTTP/1.1\r\nHost: unlisted.test\r\nConnection: close\r\n\r\n",
    )
    .unwrap();
    assert!(
        resp.contains("403") && resp.contains("denied-default"),
        "deny-by-default must block an unlisted host at the verdict: {resp:?}"
    );

    // allow-by-default: the SAME unlisted host passes the verdict (the resolver runs), and is
    // stopped only by the SSRF guard on the loopback address — a different reason.
    let allow_proxy_ca = Arc::new(Ca::ephemeral().unwrap());
    let allow_ca_der = allow_proxy_ca.ca_cert_der();
    let allow_ctx = Arc::new(
        ProxyCtx::new(
            allow_proxy_ca,
            EgressPolicy::default().with_default(DefaultAction::Allow),
        )
        .unwrap()
        .with_resolver(Box::new(|_| Ok(vec![IpAddr::from([127, 0, 0, 1])]))),
    );
    let resp = through_proxy(
        allow_ctx,
        allow_ca_der,
        "unlisted.test",
        "unlisted.test",
        8443,
        b"GET / HTTP/1.1\r\nHost: unlisted.test\r\nConnection: close\r\n\r\n",
    )
    .unwrap();
    assert!(
        resp.contains("403") && resp.contains("ssrf-blocked"),
        "allow-by-default must pass the verdict, then the SSRF guard stops the loopback: {resp:?}"
    );

    // deny still wins under allow-by-default: a denied host is blocked at the verdict.
    let denylist = EgressPolicy::new(vec![], vec![classify("evil.test:*").unwrap()])
        .with_default(DefaultAction::Allow);
    let evil_proxy_ca = Arc::new(Ca::ephemeral().unwrap());
    let evil_ca_der = evil_proxy_ca.ca_cert_der();
    let evil_ctx = Arc::new(
        ProxyCtx::new(evil_proxy_ca, denylist)
            .unwrap()
            .with_resolver(Box::new(|_| {
                panic!("resolve must not run for a denied verdict")
            })),
    );
    let resp = through_proxy(
        evil_ctx,
        evil_ca_der,
        "evil.test",
        "evil.test",
        8443,
        b"GET / HTTP/1.1\r\nHost: evil.test\r\nConnection: close\r\n\r\n",
    )
    .unwrap();
    assert!(
        resp.contains("403") && resp.contains("denied-by-rule"),
        "a deny rule must still win under allow-by-default: {resp:?}"
    );
}

/// Because the proxy terminates TLS it sees the path: a deny carve-out wins over a host allow,
/// so a denied path is refused even though the host is allowed.
#[test]
fn a_path_deny_wins_over_a_host_allow() {
    let proxy_ca = Arc::new(Ca::ephemeral().unwrap());
    let proxy_ca_der = proxy_ca.ca_cert_der();
    let policy = EgressPolicy::new(
        vec![classify("host.test:*").unwrap()],
        vec![classify("host.test:*/secret").unwrap()],
    );
    let ctx = Arc::new(
        ProxyCtx::new(proxy_ca, policy)
            .unwrap()
            .with_resolver(Box::new(|_| {
                panic!("resolve must not run for a denied path")
            })),
    );
    let resp = through_proxy(
        ctx,
        proxy_ca_der,
        "host.test",
        "host.test",
        8443,
        b"GET /secret HTTP/1.1\r\nHost: host.test\r\nConnection: close\r\n\r\n",
    )
    .unwrap();
    assert!(
        resp.contains("403"),
        "a denied path should get 403: {resp:?}"
    );
    assert!(
        resp.contains("denied-by-rule"),
        "a deny-rule refusal must be distinguishable from a default deny: {resp:?}"
    );
}

/// The proxy decrypts the request, so it enforces the method: a verb outside a `{GET,HEAD}`
/// allow is refused as `denied-method` (distinct from a host that is not allowed at all). The
/// resolver panics if reached, so a pass would fail the test — proving the method is what blocks
/// it (a method-blind proxy would match the host kind, resolve, and panic).
#[test]
fn a_method_outside_the_allow_set_is_refused_as_denied_method() {
    let proxy_ca = Arc::new(Ca::ephemeral().unwrap());
    let proxy_ca_der = proxy_ca.ca_cert_der();
    let policy = EgressPolicy::new(vec![classify("{GET,HEAD} host.test:*").unwrap()], vec![]);
    let ctx = Arc::new(
        ProxyCtx::new(proxy_ca, policy)
            .unwrap()
            .with_resolver(Box::new(|_| {
                panic!("resolve must not run for a method-denied request")
            })),
    );
    let resp = through_proxy(
        ctx,
        proxy_ca_der,
        "host.test",
        "host.test",
        8443,
        b"POST /submit HTTP/1.1\r\nHost: host.test\r\nConnection: close\r\n\r\n",
    )
    .unwrap();
    assert!(
        resp.contains("403") && resp.contains("denied-method"),
        "a POST to a GET/HEAD-only host must be refused as denied-method: {resp:?}"
    );
}

/// The MITM must not downgrade transport: an upstream the proxy's root store does not trust is
/// refused with 502, never passed through. The default upstream config (webpki-roots) does not
/// trust the loopback upstream's own CA, so validation fails.
#[test]
fn a_forged_upstream_is_refused_with_502() {
    let (addr, _upstream_ca, _up) = spawn_upstream(
        "host.test",
        b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
    );
    let proxy_ca = Arc::new(Ca::ephemeral().unwrap());
    let proxy_ca_der = proxy_ca.ca_cert_der();
    let log = Arc::new(crate::sandbox::control::LogRing::new(
        crate::sandbox::control::LOG_RING_CAP,
    ));
    // NOTE: no `.with_upstream(...)` — the default webpki-roots config will reject the upstream
    let ctx = Arc::new(
        ProxyCtx::new(proxy_ca, policy(&["host.test:*"]))
            .unwrap()
            .with_events(crate::sandbox::proxy::events::for_log(log.clone(), None))
            .unwrap()
            .with_resolver(Box::new(|_| Ok(vec![IpAddr::from([127, 0, 0, 1])]))),
    );
    let resp = through_proxy(
        ctx,
        proxy_ca_der,
        "host.test",
        "host.test",
        addr.port(),
        b"GET / HTTP/1.1\r\nHost: host.test\r\nConnection: close\r\n\r\n",
    )
    .unwrap();
    assert!(
        resp.contains("502"),
        "an untrusted upstream must be refused, not downgraded: {resp:?}"
    );
    assert!(
        resp.contains("upstream-cert-rejected"),
        "a cert rejection must be distinguishable from an unreachable host: {resp:?}"
    );
    // Logged as an `error` (the host was allowed; its certificate failed downstream).
    let events = log.snapshot(None, None, false).events;
    assert_eq!(events.len(), 1, "one event: {events:?}");
    assert_eq!(
        events[0].verdict,
        crate::sandbox::control::LogVerdict::Error
    );
    assert_eq!(events[0].reason, "upstream-cert-rejected");
}

/// A certificate for another name is refused, although the proxy trusts the authority that signed
/// it: a rule admits a host, and what `other.test` can prove says nothing of `host.test`. The
/// upstream is refused before the request is written, so it learns no credential either.
#[test]
fn an_upstream_certified_for_another_name_is_refused_with_502() {
    for way in [Way::Tunnel, Way::Absolute] {
        for certified in ["host.test", "other.test"] {
            let (addr, upstream_ca, head) = spawn_upstream_certified_for(
                certified,
                b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
            );
            let mut roots = RootCertStore::empty();
            roots.add(upstream_ca).unwrap();
            let proxy_ca = Arc::new(Ca::ephemeral().unwrap());
            let proxy_ca_der = proxy_ca.ca_cert_der();
            let ctx = Arc::new(
                ProxyCtx::new(proxy_ca, policy(&["host.test:*"]))
                    .unwrap()
                    .with_upstream(Arc::new(client_tls(roots)))
                    .with_resolver(Box::new(|_| Ok(vec![IpAddr::from([127, 0, 0, 1])])))
                    .with_injections(vec![injection("host.test:*", "Authorization", "Bearer s")]),
            );
            let request = b"GET / HTTP/1.1\r\nHost: host.test\r\nConnection: close\r\n\r\n";
            let resp = way.asks(ctx, proxy_ca_der, "host.test", addr.port(), request);
            let head = head.recv_timeout(UPSTREAM_WAIT).expect("a connection");
            let case = format!("{way:?}, a certificate for {certified}: {resp:?}, {head:?}");
            if certified == "host.test" {
                assert!(resp.starts_with("HTTP/1.1 200"), "{case}");
                assert!(head.contains("Authorization: Bearer s"), "{case}");
            } else {
                assert!(resp.starts_with("HTTP/1.1 502"), "{case}");
                assert!(resp.contains("upstream-cert-rejected"), "{case}");
                assert_eq!(head, "", "{case}: no request is written");
            }
        }
    }
}

/// A name that does not resolve, for an *allowed* host, must be a clean 502 with a
/// `dns-failure` reason — not a dropped connection (which the agent could not tell from a
/// transport glitch). The host is on the allowlist, so the request passes the verdict and
/// reaches the resolve step, where the injected resolver fails.
#[test]
fn a_dns_failure_for_an_allowed_host_is_a_clean_502_not_a_dropped_connection() {
    use crate::sandbox::control::{LOG_RING_CAP, LogRing, LogVerdict};
    let proxy_ca = Arc::new(Ca::ephemeral().unwrap());
    let proxy_ca_der = proxy_ca.ca_cert_der();
    let log = Arc::new(LogRing::new(LOG_RING_CAP));
    let ctx = Arc::new(
        ProxyCtx::new(proxy_ca, policy(&["allowed.test:*"]))
            .unwrap()
            .with_events(crate::sandbox::proxy::events::for_log(log.clone(), None))
            .unwrap()
            .with_resolver(Box::new(|_| {
                Err(io::Error::other("name resolution failed"))
            })),
    );
    let resp = through_proxy(
        ctx,
        proxy_ca_der,
        "allowed.test",
        "allowed.test",
        8443,
        b"GET /q HTTP/1.1\r\nHost: allowed.test\r\nConnection: close\r\n\r\n",
    )
    .unwrap();
    assert!(
        resp.contains("502") && resp.contains("dns-failure"),
        "a DNS failure for an allowed host must be a clean 502 naming the motif, \
             not a dropped connection: {resp:?}"
    );
    // The log records it as an `error` (allowed but failed downstream), NOT a `deny`/`blocked`
    // (we never refused it) — the distinction the log exists to make.
    let events = log.snapshot(None, None, false).events;
    assert_eq!(events.len(), 1, "one event: {events:?}");
    assert_eq!(events[0].verdict, LogVerdict::Error);
    assert_eq!(events[0].reason, "dns-failure");
    assert_eq!(events[0].host, "allowed.test");
    assert_eq!(events[0].path.as_deref(), Some("/q"));
}

/// CONNECT-host must equal the TLS SNI: a domain-fronting attempt (CONNECT one host, SNI
/// another) is refused before any verdict or connect.
#[test]
fn a_connect_host_sni_mismatch_is_refused() {
    let proxy_ca = Arc::new(Ca::ephemeral().unwrap());
    let proxy_ca_der = proxy_ca.ca_cert_der();
    let ctx = Arc::new(
        ProxyCtx::new(proxy_ca, policy(&["allowed.test:*", "evil.test:*"]))
            .unwrap()
            .with_resolver(Box::new(|_| {
                panic!("resolve must not run on a fronting attempt")
            })),
    );
    // CONNECT to allowed.test, but send SNI evil.test (both are allowed individually — the
    // mismatch itself is what must be rejected)
    let resp = through_proxy(
        ctx,
        proxy_ca_der,
        "allowed.test",
        "evil.test",
        8443,
        b"GET / HTTP/1.1\r\nHost: allowed.test\r\nConnection: close\r\n\r\n",
    )
    .unwrap();
    assert!(
        resp.contains("421"),
        "a CONNECT/SNI mismatch must be refused: {resp:?}"
    );
    assert!(
        resp.contains("host-mismatch"),
        "the refusal must name the domain-fronting motif: {resp:?}"
    );
}

/// A DNS name under `.test`, as a CONNECT may write it and a TLS client may send it: one to three
/// labels of letters and digits, with `-` or `_` inside a label.
fn test_names() -> impl proptest::strategy::Strategy<Value = String> {
    use proptest::strategy::Strategy;
    proptest::collection::vec("[a-z0-9]([a-z0-9_-]{0,4}[a-z0-9])?", 1..=3)
        .prop_map(|labels| format!("{}.test", labels.join(".")))
}

/// `name` with each character's case taken in turn from `upper`, then `dots` trailing dots.
fn respelled(name: &str, upper: &[bool], dots: usize) -> String {
    let mut out: String = name
        .chars()
        .zip(upper.iter().cycle())
        .map(|(c, &up)| if up { c.to_ascii_uppercase() } else { c })
        .collect();
    out.extend(std::iter::repeat_n('.', dots));
    out
}

/// A CONNECT host and the server name a TLS client sends on its tunnel: the host itself, a name
/// beside it (a subdomain, the parent, a label or a character put before or after it, a character
/// replaced, an unrelated name), each in any case and with trailing dots, or an IP address, which a
/// client sends as no name at all. Only names a TLS client accepts to send are kept.
fn connect_and_server_names() -> impl proptest::strategy::Strategy<Value = (String, String)> {
    use proptest::prelude::any;
    use proptest::sample::Index;
    use proptest::strategy::Strategy;
    let upper = || proptest::collection::vec(any::<bool>(), 1..8);
    (
        (
            test_names(),
            test_names(),
            0..10u8,
            any::<Index>(),
            "[a-z0-9]",
        ),
        (upper(), 0..=2usize, upper(), 0..=1usize, any::<IpAddr>()),
    )
        .prop_map(|((host, other, kind, at, c), (cu, cdots, su, sdots, ip))| {
            let sni = match kind {
                0 | 1 => host.clone(),
                2 => format!("{c}.{host}"),
                3 => format!("{c}{host}"),
                4 => format!("{host}.{c}"),
                5 => format!("{host}{c}"),
                6 => host
                    .split_once('.')
                    .map_or(host.clone(), |(_, parent)| parent.into()),
                7 => {
                    let at = at.index(host.len());
                    format!("{}{c}{}", &host[..at], &host[at + 1..])
                }
                8 => other,
                _ => return (respelled(&host, &cu, cdots), ip.to_string()),
            };
            (respelled(&host, &cu, cdots), respelled(&sni, &su, sdots))
        })
        .prop_filter("a name a TLS client sends", |(_, sni)| {
            ServerName::try_from(sni.clone()).is_ok()
        })
}

/// A tunnel reaches the policy only when the server name its handshake sent is the host its
/// CONNECT named, once the case of both and their trailing dots are set aside, whatever either is.
///
/// Teeth: the resolver answers the cloud-metadata address, which the SSRF guard always refuses, so
/// a name let past the check comes back `403 ssrf-blocked` and a name held at it `421
/// host-mismatch` under the sentence that names the server name, not the `Host` header. An IP
/// address is sent as no name, and the handshake then has no leaf to present.
///
/// One proxy serves every case: [`through_proxy`] leaves its accept loop running, which a few
/// hundred cases would each leave behind.
#[test]
fn a_tunnel_reaches_the_policy_only_when_its_server_name_is_the_connect_host() {
    use proptest::test_runner::{Config, TestRunner};
    use std::sync::atomic::{AtomicBool, Ordering};

    let canonical = |name: &str| name.to_ascii_lowercase().trim_end_matches('.').to_string();
    let proxy_ca = Arc::new(Ca::ephemeral().unwrap());
    let proxy_ca_der = proxy_ca.ca_cert_der();
    let ctx = Arc::new(
        ProxyCtx::new(proxy_ca, policy(&["*.test:*"]))
            .unwrap()
            .with_resolver(Box::new(|_| Ok(vec![IpAddr::from([169, 254, 169, 254])]))),
    );
    let dir = TmpDir::new();
    let path = dir.join("proxy.sock");
    let listener = UnixListener::bind(&path).unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let proxy = {
        let stop = Arc::clone(&stop);
        thread::spawn(move || serve(listener, ctx, stop))
    };

    let mut runner = TestRunner::new(Config {
        source_file: Some(file!()),
        ..Config::with_cases(1024)
    });
    let verdict = runner.run(&connect_and_server_names(), |(connect, sni)| {
        let request = format!("GET / HTTP/1.1\r\nHost: {connect}\r\nConnection: close\r\n\r\n");
        let answer = through_listening_proxy(
            &path,
            proxy_ca_der.clone(),
            &connect,
            &sni,
            8443,
            request.as_bytes(),
        );
        if sni.parse::<IpAddr>().is_ok() {
            proptest::prop_assert!(answer.is_err(), "an IP sends no name: {answer:?}");
        } else if canonical(&sni) == canonical(&connect) {
            let resp =
                answer.map_err(|e| proptest::test_runner::TestCaseError::fail(e.to_string()))?;
            proptest::prop_assert!(
                resp.contains("403") && resp.contains("ssrf-blocked"),
                "`{sni}` names `{connect}`: {resp:?}"
            );
        } else {
            let resp =
                answer.map_err(|e| proptest::test_runner::TestCaseError::fail(e.to_string()))?;
            proptest::prop_assert!(
                resp.contains("421")
                    && resp.contains("host-mismatch")
                    && resp.contains("the TLS SNI does not match the CONNECT target"),
                "`{sni}` does not name `{connect}`: {resp:?}"
            );
        }
        Ok(())
    });

    stop.store(true, Ordering::SeqCst);
    let _ = UnixStream::connect(&path);
    proxy.join().unwrap().unwrap();
    if let Err(e) = verdict {
        panic!("{e}");
    }
}

/// The decrypted `Host` is bound to the CONNECT by the port it writes as well as by its host,
/// through the check the HTTP/2 plane uses (`authority_bound_to`): a port the tunnel was not
/// opened to, one too large to be a port, and a name written inside brackets are refused before
/// any verdict or connect. So is a request that names no host, which a server of several sites
/// would answer for whichever it likes.
///
/// Teeth: the resolver answers the cloud-metadata address, which the SSRF guard always refuses, so
/// a `Host` that passes the gate comes back `403 ssrf-blocked` rather than `421 host-mismatch`,
/// and the last two cases prove the tunnel's own authority, with or without its port, still does.
#[test]
fn a_tunneled_host_naming_another_port_or_a_bracketed_name_is_refused() {
    let answer = |named: &str| {
        let proxy_ca = Arc::new(Ca::ephemeral().unwrap());
        let proxy_ca_der = proxy_ca.ca_cert_der();
        let ctx = Arc::new(
            ProxyCtx::new(proxy_ca, policy(&["allowed.test:*"]))
                .unwrap()
                .with_resolver(Box::new(|_| Ok(vec![IpAddr::from([169, 254, 169, 254])]))),
        );
        let request = format!("GET / HTTP/1.1\r\n{named}Connection: close\r\n\r\n");
        through_proxy(
            ctx,
            proxy_ca_der,
            "allowed.test",
            "allowed.test",
            8443,
            request.as_bytes(),
        )
        .unwrap()
    };
    for named in [
        "Host: allowed.test:443\r\n",
        "Host: allowed.test:65979\r\n",
        "Host: [allowed.test]\r\n",
        "Host: [allowed.test]evil.test\r\n",
        "",
    ] {
        let resp = answer(named);
        assert!(
            resp.contains("421") && resp.contains("host-mismatch"),
            "{named:?} does not name allowed.test:8443: {resp:?}"
        );
    }
    for named in ["Host: allowed.test\r\n", "Host: allowed.test:8443\r\n"] {
        let resp = answer(named);
        assert!(
            resp.contains("403") && resp.contains("ssrf-blocked"),
            "{named:?} names the tunnel and must pass the gate: {resp:?}"
        );
    }
}

/// The same binding on an absolute-form request: there must be a `Host`, it must name the URL's
/// host, and its port when it writes one.
#[test]
fn an_absolute_form_host_naming_another_port_is_refused() {
    let answer = |named: &str| {
        let ctx = Arc::new(
            ProxyCtx::new(
                Arc::new(Ca::ephemeral().unwrap()),
                policy(&["http://allowed.test:80"]),
            )
            .unwrap()
            .with_resolver(Box::new(|_| Ok(vec![IpAddr::from([169, 254, 169, 254])]))),
        );
        let request =
            format!("GET http://allowed.test/x HTTP/1.1\r\n{named}Connection: close\r\n\r\n");
        through_cleartext(ctx, request.as_bytes()).unwrap()
    };
    for named in [
        "Host: allowed.test:8080\r\n",
        "Host: [allowed.test]:80\r\n",
        "",
    ] {
        let resp = answer(named);
        assert!(
            resp.contains("421") && resp.contains("host-mismatch"),
            "{named:?} does not name allowed.test:80: {resp:?}"
        );
    }
    for named in ["Host: allowed.test\r\n", "Host: allowed.test:80\r\n"] {
        let resp = answer(named);
        assert!(
            resp.contains("403") && resp.contains("ssrf-blocked"),
            "{named:?} names the URL and must pass the gate: {resp:?}"
        );
    }
}

/// The SSRF guard: a host that resolves to a private address is reachable only when the
/// deciding rule names it exactly. A `*.domain` (wildcard) match resolving to loopback is
/// blocked; a metadata address is blocked even for an exact-host rule.
#[test]
fn ssrf_guard_blocks_private_and_metadata_addresses() {
    // wildcard match → loopback → blocked
    let proxy_ca = Arc::new(Ca::ephemeral().unwrap());
    let proxy_ca_der = proxy_ca.ca_cert_der();
    let ctx = Arc::new(
        ProxyCtx::new(proxy_ca, policy(&["*.corp.test:*"]))
            .unwrap()
            .with_resolver(Box::new(|_| Ok(vec![IpAddr::from([127, 0, 0, 1])]))),
    );
    let resp = through_proxy(
        ctx,
        proxy_ca_der,
        "internal.corp.test",
        "internal.corp.test",
        8443,
        b"GET / HTTP/1.1\r\nHost: internal.corp.test\r\nConnection: close\r\n\r\n",
    )
    .unwrap();
    assert!(
        resp.contains("403") && resp.contains("ssrf-blocked"),
        "a wildcard-matched private target is an SSRF wildcard and must be blocked: {resp:?}"
    );

    // exact host, but the address is cloud metadata → blocked even though explicit
    let proxy_ca = Arc::new(Ca::ephemeral().unwrap());
    let proxy_ca_der = proxy_ca.ca_cert_der();
    let ctx = Arc::new(
        ProxyCtx::new(proxy_ca, policy(&["meta.test:*"]))
            .unwrap()
            .with_resolver(Box::new(|_| Ok(vec![IpAddr::from([169, 254, 169, 254])]))),
    );
    let resp = through_proxy(
        ctx,
        proxy_ca_der,
        "meta.test",
        "meta.test",
        8443,
        b"GET / HTTP/1.1\r\nHost: meta.test\r\nConnection: close\r\n\r\n",
    )
    .unwrap();
    assert!(
        resp.contains("403") && resp.contains("ssrf-blocked"),
        "the cloud-metadata address must be blocked even for an exact host: {resp:?}"
    );
}

/// The recorded invariant: the proxy's live verdict agrees with what `sbx test net` predicts,
/// because both go through the same `EgressPolicy::explain` on the same canonicalized request.
#[test]
fn proxy_verdict_matches_the_tester() {
    let p = EgressPolicy::new(
        vec![classify("host.test:*").unwrap()],
        vec![classify("host.test:*/secret").unwrap()],
    );
    // what `sbx test net` would report (via parse_url_target + explain) for these URLs
    let denied = allowlist::parse_url_target("https://host.test:8443/secret").unwrap();
    assert!(
        !p.permits(&denied.0, denied.1, &denied.2),
        "tester predicts DENIED"
    );
    let allowed = allowlist::parse_url_target("https://host.test:8443/public").unwrap();
    assert!(
        p.permits(&allowed.0, allowed.1, &allowed.2),
        "tester predicts ALLOWED"
    );

    // the proxy must enforce the same: /secret refused, /public reaches the upstream
    let (addr, upstream_ca, up) = spawn_upstream(
        "host.test",
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
    );
    let mut roots = RootCertStore::empty();
    roots.add(upstream_ca).unwrap();
    let upstream_cfg = Arc::new(client_tls(roots));
    let proxy_ca = Arc::new(Ca::ephemeral().unwrap());
    let proxy_ca_der = proxy_ca.ca_cert_der();
    let ctx = Arc::new(
        ProxyCtx::new(proxy_ca, p)
            .unwrap()
            .with_upstream(upstream_cfg)
            .with_resolver(Box::new(|_| Ok(vec![IpAddr::from([127, 0, 0, 1])]))),
    );

    let denied_resp = through_proxy(
        ctx.clone(),
        proxy_ca_der.clone(),
        "host.test",
        "host.test",
        addr.port(),
        b"GET /secret HTTP/1.1\r\nHost: host.test\r\nConnection: close\r\n\r\n",
    )
    .unwrap();
    assert!(
        denied_resp.contains("403") && denied_resp.contains("denied-by-rule"),
        "proxy must deny /secret, by the rule the tester reads: {denied_resp:?}"
    );

    let allowed_resp = through_proxy(
        ctx,
        proxy_ca_der,
        "host.test",
        "host.test",
        addr.port(),
        b"GET /public HTTP/1.1\r\nHost: host.test\r\nConnection: close\r\n\r\n",
    )
    .unwrap();
    up.join().unwrap();
    assert!(
        allowed_resp.contains("200"),
        "proxy must allow /public: {allowed_resp:?}"
    );
}

/// The built-in self-equip allow-set is unioned into every policy (even an empty one) so an
/// untrusted project can still self-equip, and is well-formed.
#[test]
fn builtin_allow_set_is_unioned_regardless_of_trust() {
    let cache = builtin_allow_rules();
    assert!(!cache.is_empty());
    // unioning into an empty (untrusted) policy still permits the cache host
    let p = union_with_builtin(EgressPolicy::default());
    assert!(p.permits("cache.nixos.org", 443, "/nar/abc"));
    assert!(
        p.permits("channels.nixos.org", 443, "/"),
        "*.nixos.org covers channels"
    );
    // a host not in the cache set is still denied by default
    assert!(!p.permits("example.com", 443, "/"));
}

/// mise reads Sigstore's trust root before it installs any attested `aqua:` or `github:` release,
/// whatever the app, so the host belongs to the built-in set: refused, the first install of such a
/// tool fails in every cage that did not list it (`TUF repository load failed`). Read-only, like
/// the rest of the set.
#[test]
fn the_built_in_set_reads_sigstores_trust_root_and_nothing_more() {
    let p = union_with_builtin(EgressPolicy::default());
    let host = "tuf-repo-cdn.sigstore.dev";
    for method in ["GET", "HEAD"] {
        assert!(
            matches!(
                p.explain(host, 443, "/timestamp.json", method),
                crate::allowlist::Decision::AllowedBy(rule) if rule.builtin
            ),
            "{method} on the trust root must ride the built-in set"
        );
    }
    assert!(
        !matches!(
            p.explain(host, 443, "/timestamp.json", "POST"),
            crate::allowlist::Decision::AllowedBy(_)
        ),
        "the built-in lane carries no write verb"
    );
}

/// With reuse off, the proxy must force `Connection: close` on the request it forwards even when
/// the client sent no `Connection` header: nothing is going to come back for that connection, so
/// leaving it open would hold an upstream socket for a launch that will never use it. The policy
/// says so explicitly here, since reuse is otherwise the default. The capturing upstream reports
/// the head it received.
#[test]
fn the_forwarded_request_forces_connection_close() {
    let (addr, upstream_ca, rx) = spawn_upstream_capturing(
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
    );
    let mut roots = RootCertStore::empty();
    roots.add(upstream_ca).unwrap();
    let upstream_cfg = Arc::new(client_tls(roots));
    let proxy_ca = Arc::new(Ca::ephemeral().unwrap());
    let proxy_ca_der = proxy_ca.ca_cert_der();
    let ctx = Arc::new(
        ProxyCtx::new(proxy_ca, policy(&["host.test:*"]).with_pool(false))
            .unwrap()
            .with_upstream(upstream_cfg)
            .with_resolver(Box::new(|_| Ok(vec![IpAddr::from([127, 0, 0, 1])]))),
    );
    // the client sends NO Connection header
    let resp = through_proxy(
        ctx,
        proxy_ca_der,
        "host.test",
        "host.test",
        addr.port(),
        b"GET / HTTP/1.1\r\nHost: host.test\r\n\r\n",
    )
    .unwrap();
    let upstream_head = rx
        .recv_timeout(UPSTREAM_WAIT)
        .expect("the upstream received a request");
    assert!(
        resp.contains("200"),
        "the response was not streamed back: {resp:?}"
    );
    assert!(
        upstream_head
            .to_ascii_lowercase()
            .contains("connection: close"),
        "the proxy must force Connection: close upstream: {upstream_head:?}"
    );
}

/// A target that carries a URL in its query (`/page?next=https://…`) is origin-form, not
/// absolute-form, so it must be allowed — the absolute-form check is on the target's start.
#[test]
fn a_url_in_the_query_is_not_absolute_form() {
    let (addr, upstream_ca, up) = spawn_upstream(
        "host.test",
        b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
    );
    let mut roots = RootCertStore::empty();
    roots.add(upstream_ca).unwrap();
    let upstream_cfg = Arc::new(client_tls(roots));
    let proxy_ca = Arc::new(Ca::ephemeral().unwrap());
    let proxy_ca_der = proxy_ca.ca_cert_der();
    let ctx = Arc::new(
        ProxyCtx::new(proxy_ca, policy(&["host.test:*"]))
            .unwrap()
            .with_upstream(upstream_cfg)
            .with_resolver(Box::new(|_| Ok(vec![IpAddr::from([127, 0, 0, 1])]))),
    );
    let resp = through_proxy(
        ctx,
        proxy_ca_der,
        "host.test",
        "host.test",
        addr.port(),
        b"GET /page?redirect=https://evil.test/x HTTP/1.1\r\nHost: host.test\r\n\r\n",
    )
    .unwrap();
    up.join().unwrap();
    assert!(
        resp.contains("200"),
        "a URL in the query must not be read as absolute-form: {resp:?}"
    );
}

/// A target the upstream may read otherwise than the policy does is refused `400 bad-request` before
/// any verdict, on the tunnel and on the absolute-form planes, with a sentence naming what is wrong:
/// a raw `#`, a raw `\` in the path, a `..` that servers resolve differently. An encoded `%23` or
/// `%5C` is a byte of the path and passes, as does a `\` in the query and an ordinary `..`.
///
/// Teeth: the resolver answers the cloud-metadata address, which the SSRF guard always refuses, so
/// a target that passes the check comes back `403 ssrf-blocked` rather than `400 bad-request`. Each
/// target is checked on each plane on its own, and every one answered the other way is named.
#[test]
fn a_target_an_upstream_may_read_otherwise_is_refused_on_every_plane() {
    let tunneled = |target: &str| {
        let proxy_ca = Arc::new(Ca::ephemeral().unwrap());
        let proxy_ca_der = proxy_ca.ca_cert_der();
        let ctx = Arc::new(
            ProxyCtx::new(proxy_ca, policy(&["allowed.test:*"]))
                .unwrap()
                .with_resolver(Box::new(|_| Ok(vec![IpAddr::from([169, 254, 169, 254])]))),
        );
        let request =
            format!("GET {target} HTTP/1.1\r\nHost: allowed.test\r\nConnection: close\r\n\r\n");
        through_proxy(
            ctx,
            proxy_ca_der,
            "allowed.test",
            "allowed.test",
            8443,
            request.as_bytes(),
        )
        .unwrap()
    };
    let absolute = |target: &str| {
        let ctx = Arc::new(
            ProxyCtx::new(
                Arc::new(Ca::ephemeral().unwrap()),
                policy(&["http://allowed.test:80"]),
            )
            .unwrap()
            .with_resolver(Box::new(|_| Ok(vec![IpAddr::from([169, 254, 169, 254])]))),
        );
        let request = format!(
            "GET http://allowed.test{target} HTTP/1.1\r\nHost: allowed.test\r\nConnection: close\r\n\r\n"
        );
        through_cleartext(ctx, request.as_bytes()).unwrap()
    };
    let mut wrong = Vec::new();
    for (target, refused) in [
        ("/a#t", Some("fragment")),
        ("/a?q=1#t", Some("fragment")),
        ("/#", Some("fragment")),
        ("/a%23t", None),
        ("/public/..\\admin/users", Some("%5C")),
        ("/.\\admin/users", Some("%5C")),
        ("/a%5Ct", None),
        ("/a?at=c:\\t", None),
        ("/admin//../users", Some("resolve differently")),
        ("/public/../users", None),
    ] {
        for (plane, resp) in [
            ("tunnel", tunneled(target)),
            ("absolute-form", absolute(target)),
        ] {
            let answered = if let Some(word) = refused {
                resp.contains("400") && resp.contains("bad-request") && resp.contains(word)
            } else {
                resp.contains("403") && resp.contains("ssrf-blocked")
            };
            if !answered {
                wrong.push(format!("{plane} `{target}`: {resp:?}"));
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// `WS` is the word the rules give a WebSocket, not a method: a client that writes it as one opens no
/// WebSocket, and a rule that admits WebSockets alone does not admit its request. The handshake
/// itself still passes under that rule inside a tunnel, the one plane that opens one, and any other
/// method is still refused by it.
///
/// Nor does the log show such a request as a WebSocket, whichever of the checks before a verdict
/// refuses it: the handshake alone is one there.
///
/// Teeth: as above, a request that passes comes back `403 ssrf-blocked`.
#[test]
fn a_method_named_ws_is_refused_on_every_plane() {
    use crate::sandbox::control::{LOG_RING_CAP, LogRing};
    let asks = |rule: &str, tunneled: bool, line: &str, more: &str| {
        let proxy_ca = Arc::new(Ca::ephemeral().unwrap());
        let der = proxy_ca.ca_cert_der();
        let log = Arc::new(LogRing::new(LOG_RING_CAP));
        let ctx = ProxyCtx::new(proxy_ca, policy(&[rule]))
            .unwrap()
            .with_events(crate::sandbox::proxy::events::for_log(log.clone(), None))
            .unwrap()
            .with_resolver(Box::new(|_| Ok(vec![IpAddr::from([169, 254, 169, 254])])));
        let asked = format!("{line} HTTP/1.1\r\nHost: allowed.test\r\n{more}\r\n");
        let (ctx, asked, host) = (Arc::new(ctx), asked.as_bytes(), "allowed.test");
        let resp = match tunneled {
            true => through_proxy(ctx, der, host, host, 443, asked),
            false => through_cleartext(ctx, asked),
        };
        let logged = log.snapshot(None, None, false).events;
        let [line] = &logged[..] else {
            panic!("one line expected: {logged:?}");
        };
        (resp.unwrap(), line.is_ws())
    };
    let upgrade = "Connection: Upgrade\r\nUpgrade: websocket\r\n\
                   Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n";
    let closes = "Connection: close\r\n";
    let mut wrong = Vec::new();
    let mut holds = |plane: &str, line: &str, more: &str, answer: &str| {
        let (rule, tunneled) = match plane {
            "tunnel" => ("{WS} allowed.test:*", true),
            "absolute https" => ("{WS} allowed.test:*", false),
            _ => ("{WS} http://allowed.test:80", false),
        };
        let (resp, shown) = asks(rule, tunneled, line, more);
        let handshake = tunneled && more == upgrade && line.starts_with("GET ");
        if !resp.contains(answer) || shown != handshake {
            wrong.push(format!(
                "{plane} `{line}`: {answer} expected, {resp:?}, shown as a WebSocket: {shown}"
            ));
        }
    };
    for (method, more, in_tunnel, absolute_form) in [
        ("WS", closes, "bad-request", "bad-request"),
        ("ws", closes, "bad-request", "bad-request"),
        ("WS", upgrade, "bad-request", "bad-request"),
        ("GET", upgrade, "ssrf-blocked", "denied-method"),
        ("GET", closes, "denied-method", "denied-method"),
        ("WSX", closes, "denied-method", "denied-method"),
    ] {
        holds("tunnel", &format!("{method} /x"), more, in_tunnel);
        for scheme in ["https", "http"] {
            let line = format!("{method} {scheme}://allowed.test/x");
            holds(&format!("absolute {scheme}"), &line, more, absolute_form);
        }
    }
    // Refused for their target, before their method is looked at. A handshake refused so is still
    // shown as one.
    holds("tunnel", "WS https://allowed.test/x", closes, "bad-request");
    holds("tunnel", "GET /x#t", upgrade, "bad-request");
    holds("absolute https", "WS https://:0/x", closes, "bad-request");
    holds("absolute http", "WS /x", closes, "method-not-allowed");
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// A header injection scoped to `to` (in allowlist-entry syntax), setting `header` to `value`.
fn injection(to: &str, header: &str, value: &str) -> HeaderInjection {
    HeaderInjection::fixed(classify(to).unwrap(), header.to_string(), value.to_string())
}

/// A credential held for named programs is withheld from a connection whose program cannot be
/// named, as a test's is (no supervisor answers): under `bare` the request reaches the upstream
/// without it, under `deny` it is refused with `by-mismatch` and reaches nothing.
#[test]
fn a_credential_held_for_other_programs_is_withheld_or_refuses() {
    let held = |by_other| {
        injection("host.test:*", "Authorization", "Bearer sbx-secret")
            .for_programs(&["gh".to_string()], by_other)
    };
    let request = b"GET / HTTP/1.1\r\nHost: host.test\r\n\r\n";
    let (resp, head) = run_with_injections(
        &["host.test:*"],
        vec![held(crate::config::ByOther::Bare)],
        "host.test",
        request,
    );
    assert!(
        resp.contains("200"),
        "bare: the request was proxied: {resp:?}"
    );
    assert!(
        !head.to_ascii_lowercase().contains("authorization"),
        "bare: the credential stayed behind: {head:?}"
    );

    // Refused before any upstream is asked for, so none is stood up: the port names nothing.
    let proxy_ca = Arc::new(Ca::ephemeral().unwrap());
    let proxy_ca_der = proxy_ca.ca_cert_der();
    let ctx = Arc::new(
        ProxyCtx::new(proxy_ca, policy(&["host.test:*"]))
            .unwrap()
            .with_resolver(Box::new(|_| Ok(vec![IpAddr::from([127, 0, 0, 1])])))
            .with_injections(vec![held(crate::config::ByOther::Deny)]),
    );
    let resp = through_proxy(ctx, proxy_ca_der, "host.test", "host.test", 9, request).unwrap();
    assert!(
        resp.contains("403") && resp.contains("by-mismatch"),
        "deny: refused under its own reason: {resp:?}"
    );
}

/// Of two credentials that write one header, the upstream receives the one for the narrower
/// destination and no second copy, inside a tunnel.
#[test]
fn two_credentials_for_one_header_reach_the_upstream_as_one() {
    let (resp, head) = run_with_injections(
        &["host.test:*"],
        vec![
            injection("host.test:*/v1/*", "Authorization", "Bearer narrow"),
            injection("host.test:*", "authorization", "Bearer wide"),
        ],
        "host.test",
        b"GET /v1/data HTTP/1.1\r\nHost: host.test\r\nConnection: close\r\n\r\n",
    );
    assert!(resp.starts_with("HTTP/1.1 200"), "{resp}");
    let received: Vec<String> = head
        .lines()
        .map(str::to_ascii_lowercase)
        .filter(|l| l.starts_with("authorization:"))
        .collect();
    assert_eq!(received, ["authorization: bearer narrow"], "{head}");
}

/// Drive one request through a proxy that allows `allow` and carries `injections`, to a
/// loopback capturing upstream. Returns the client-visible response and the request head the
/// upstream received — so a test can assert exactly what was forwarded (which headers sbx
/// injected, and which client copies it stripped).
fn run_with_injections(
    allow: &[&str],
    injections: Vec<HeaderInjection>,
    connect_host: &str,
    request: &[u8],
) -> (String, String) {
    let (addr, upstream_ca, rx) = spawn_upstream_capturing(
        b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
    );
    let mut roots = RootCertStore::empty();
    roots.add(upstream_ca).unwrap();
    let upstream_cfg = Arc::new(client_tls(roots));
    let proxy_ca = Arc::new(Ca::ephemeral().unwrap());
    let proxy_ca_der = proxy_ca.ca_cert_der();
    let ctx = Arc::new(
        ProxyCtx::new(proxy_ca, policy(allow))
            .unwrap()
            .with_upstream(upstream_cfg)
            .with_resolver(Box::new(|_| Ok(vec![IpAddr::from([127, 0, 0, 1])])))
            .with_injections(injections),
    );
    let resp = through_proxy(
        ctx,
        proxy_ca_der,
        connect_host,
        connect_host,
        addr.port(),
        request,
    )
    .unwrap();
    let head = rx.recv_timeout(UPSTREAM_WAIT).unwrap_or_default();
    (resp, head)
}

/// The headline: an allowed request to the scoped host gets sbx's credential, and the
/// agent's own copy of the same header is stripped — the injected value is the only one the
/// upstream sees, even though the cage never held the secret.
#[test]
fn an_allowed_request_gets_the_injected_header_replacing_the_clients_copy() {
    let (resp, head) = run_with_injections(
        &["host.test:*"],
        vec![injection(
            "host.test:*",
            "Authorization",
            "Bearer sbx-secret",
        )],
        "host.test",
        b"GET / HTTP/1.1\r\nHost: host.test\r\nauthorization: Bearer attacker\r\n\r\n",
    );
    assert!(resp.contains("200"), "the request was proxied: {resp:?}");
    let auth: Vec<&str> = head
        .lines()
        .filter(|l| l.to_ascii_lowercase().starts_with("authorization:"))
        .collect();
    assert_eq!(
        auth.len(),
        1,
        "exactly one Authorization header reaches the upstream: {head:?}"
    );
    assert!(
        auth[0].contains("sbx-secret"),
        "sbx's value must win: {head:?}"
    );
    assert!(
        !head.contains("attacker"),
        "the client's copy must be stripped: {head:?}"
    );
}

/// An injection is bound to its host: a request to a *different* allowed host never receives
/// it, so a credential cannot ride along to an unintended destination.
#[test]
fn an_injection_is_scoped_to_its_host() {
    let (resp, head) = run_with_injections(
        &["secret.test:*", "other.test:*"],
        vec![injection(
            "secret.test:*",
            "Authorization",
            "Bearer sbx-secret",
        )],
        "other.test",
        b"GET / HTTP/1.1\r\nHost: other.test\r\n\r\n",
    );
    assert!(resp.contains("200"));
    assert!(
        !head.to_ascii_lowercase().contains("authorization"),
        "a host outside the injection scope must get no credential: {head:?}"
    );
}

/// Because the proxy terminates TLS it can scope an injection by path: only the declared path
/// receives the header, a sibling path on the same host does not.
#[test]
fn an_injection_can_be_scoped_to_a_path() {
    let injs = || {
        vec![injection(
            "host.test:*/api",
            "Authorization",
            "Bearer sbx-secret",
        )]
    };
    let (resp, head) = run_with_injections(
        &["host.test:*"],
        injs(),
        "host.test",
        b"GET /api HTTP/1.1\r\nHost: host.test\r\n\r\n",
    );
    assert!(resp.contains("200"));
    assert!(
        head.to_ascii_lowercase()
            .contains("authorization: bearer sbx-secret"),
        "the scoped path must be injected: {head:?}"
    );
    let (resp2, head2) = run_with_injections(
        &["host.test:*"],
        injs(),
        "host.test",
        b"GET /public HTTP/1.1\r\nHost: host.test\r\n\r\n",
    );
    assert!(resp2.contains("200"));
    assert!(
        !head2.to_ascii_lowercase().contains("authorization"),
        "a path outside the injection scope must get no credential: {head2:?}"
    );
}

#[test]
fn header_name_eq_is_case_and_underscore_insensitive() {
    assert!(header_name_eq("Authorization", "authorization"));
    assert!(header_name_eq("X_API_KEY", "x-api-key"));
    assert!(header_name_eq("X-Api-Key", "x_api_key"));
    assert!(!header_name_eq("Authorization", "X-Auth"));
}

/// What the tap states about its client's connection is read back out of the head it wrote, and a
/// head that states nothing, or something other than two addresses, states no connection.
#[test]
fn a_taps_statement_is_read_from_the_head_it_wrote() {
    use crate::sandbox::caller::Stated;
    use crate::sandbox::nettap::synthesize_connect;
    let read = |head: &str| stated_source(&parse_head(head.as_bytes()).expect("a head"));
    let stated = Stated {
        from: "127.0.0.1:43210".parse().unwrap(),
        to: "198.18.0.1:443".parse().unwrap(),
    };
    let wrote = synthesize_connect("github.com", 443, Some(stated));
    assert_eq!(read(&wrote), Some(stated));
    assert_eq!(read(&synthesize_connect("github.com", 443, None)), None);
    // A header's name is read in any case, and its value is two addresses or nothing.
    let lower = wrote.replace(TAP_SOURCE_HEADER, "sbx-tap-source");
    assert_ne!(lower, wrote);
    assert_eq!(read(&lower), Some(stated));
    for other in ["", "127.0.0.1:43210", "127.0.0.1 198.18.0.1:443", "a b"] {
        let head = wrote.replace("127.0.0.1:43210 198.18.0.1:443", other);
        assert_ne!(head, wrote);
        assert_eq!(read(&head), None, "{other:?}");
    }
}

/// Strip-and-replace at the byte level: every spelling of an injected header (case, `_`/`-`,
/// duplicates) is removed and sbx's value appended exactly once, while unrelated headers and
/// the forced `Connection: close` survive.
#[test]
fn reserialize_strips_all_spellings_of_an_injected_header() {
    let head = parse_head(
        b"GET / HTTP/1.1\r\nHost: h.test\r\nAuthorization: client\r\nAUTHORIZATION: dup\r\n\
              x_api_key: sneaky\r\nAccept: text/html\r\n\r\n",
    )
    .unwrap();
    let out = reserialize_request(
        &head,
        &[
            ("Authorization".to_string(), "Bearer sbx".to_string()),
            ("X-Api-Key".to_string(), "K".to_string()),
        ],
        None,
        false,
        false,
    );
    let s = String::from_utf8(out).unwrap();
    assert_eq!(
        s.matches("Authorization: Bearer sbx").count(),
        1,
        "sbx's Authorization appears exactly once: {s:?}"
    );
    assert!(s.contains("X-Api-Key: K"));
    assert!(
        !s.contains("client") && !s.contains("dup") && !s.contains("sneaky"),
        "every client spelling of an injected header is stripped: {s:?}"
    );
    assert!(
        s.contains("Accept: text/html"),
        "an unrelated header survives"
    );
    assert!(
        s.contains("Connection: close"),
        "Connection: close is forced"
    );
}

/// A deliberately naive substring scan, kept for the tests alone.
///
/// The production path searches with a real substring searcher; asserting against a separate,
/// obviously-correct implementation means a test cannot inherit a bug from the code it checks.
fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || needle.len() > haystack.len() {
        return false;
    }
    haystack.windows(needle.len()).any(|w| w == needle)
}

#[test]
fn contains_subslice_matches_a_byte_run() {
    assert!(contains_subslice(b"hello world", b"o wo"));
    assert!(contains_subslice(b"abc", b"abc"));
    assert!(
        !contains_subslice(b"abc", b"abcd"),
        "needle longer than haystack"
    );
    assert!(
        !contains_subslice(b"abc", b""),
        "an empty needle never matches"
    );
    assert!(!contains_subslice(b"hello", b"xyz"));
}

#[test]
fn secret_needle_debug_is_redacted() {
    let n = SecretNeedle::named("test-secret", b"topsecretvalue".to_vec());
    let d = format!("{n:?}");
    assert!(
        !d.contains("topsecretvalue"),
        "the needle value must never appear in Debug: {d}"
    );
    assert!(d.contains("redacted"), "Debug should mark it redacted: {d}");
}

/// Drive one request through a proxy that allows `allow` and redacts `needles`, with a resolver
/// that must NOT run — an outbound-secret refusal fires before any verdict, resolve, or connect.
fn run_with_redactions(allow: &[&str], needles: &[&str], request: &[u8]) -> String {
    let proxy_ca = Arc::new(Ca::ephemeral().unwrap());
    let proxy_ca_der = proxy_ca.ca_cert_der();
    let ctx = Arc::new(
        ProxyCtx::new(proxy_ca, policy(allow))
            .unwrap()
            .with_resolver(Box::new(|_| {
                panic!("an exfil attempt must be refused before any resolve/connect")
            }))
            .with_redactions(
                needles
                    .iter()
                    .map(|n| SecretNeedle::named("test-secret", n.as_bytes().to_vec()))
                    .collect(),
            ),
    );
    through_proxy(ctx, proxy_ca_der, "host.test", "host.test", 8443, request).unwrap()
}

/// A secret value echoed back into an outbound *header* is refused (block, not strip), and the
/// upstream is never contacted (the resolver panics if reached).
#[test]
fn an_outbound_secret_in_a_header_is_refused() {
    let resp = run_with_redactions(
        &["host.test:*"],
        &["s3cret-reflected-value"],
        b"GET / HTTP/1.1\r\nHost: host.test\r\nX-Leak: s3cret-reflected-value\r\n\r\n",
    );
    assert!(
        resp.contains("403") && resp.contains("outbound-secret"),
        "a secret in an outbound header must be refused: {resp:?}"
    );
}

/// A secret value smuggled into the request *URL* (query) is caught too — the scan covers the
/// whole head, request line included.
#[test]
fn an_outbound_secret_in_the_url_is_refused() {
    let resp = run_with_redactions(
        &["host.test:*"],
        &["s3cret-reflected-value"],
        b"GET /steal?x=s3cret-reflected-value HTTP/1.1\r\nHost: host.test\r\n\r\n",
    );
    assert!(
        resp.contains("403") && resp.contains("outbound-secret"),
        "a secret in the request URL must be refused: {resp:?}"
    );
}

/// The stats classification: each refusal site records exactly the bucket its column means —
/// `deny` for a rule / `ask` decision, `blocked` for a security guard. A mis-bucketed guard (an
/// SSRF counted as a deny, say) would pass every other green test, so the refusal sites are pinned
/// one by one here. The `allow` site (counted only after a real upstream connects) is pinned
/// in the happy-path test and the live allowlist e2e. The counter is keyed on the CONNECT host.
#[test]
fn each_refusal_site_records_its_stat_bucket_and_emits_a_log_event() {
    use crate::allowlist::DefaultAction;
    use crate::sandbox::control::{LOG_RING_CAP, LogRing, LogVerdict};
    use crate::sandbox::egress_stats::{Counts, EgressStats};

    let dir = TmpDir::new();
    // One shared event ring across every block: because `outcome` folds the stat and the log
    // push into one call, proving each site records the right *bucket* AND emits the right
    // *event* proves the two can never drift — a missed site is a missed pair. The blocks run
    // sequentially, so the ring's events are a deterministic, ordered transcript asserted at the
    // end.
    let log = Arc::new(LogRing::new(LOG_RING_CAP));
    let seq = std::sync::atomic::AtomicU32::new(0);
    let fresh = || {
        let i = seq.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        // The file lives in the temp dir; the assertions read the in-memory snapshot.
        Arc::new(EgressStats::new(
            dir.join(&format!("stats-{i}")),
            std::path::Path::new("/t"),
            None,
        ))
    };
    // The recorded count for `host` (a missing host is the zero counts).
    let count =
        |s: &Arc<EgressStats>, host: &str| s.snapshot().get(host).copied().unwrap_or_default();

    // denied-default → deny. No allow rule matches; the resolver must never run.
    {
        let s = fresh();
        let ca = Arc::new(Ca::ephemeral().unwrap());
        let der = ca.ca_cert_der();
        let ctx = Arc::new(
            ProxyCtx::new(ca, policy(&["allowed.test:*"]))
                .unwrap()
                .with_events(crate::sandbox::proxy::events::for_log(
                    log.clone(),
                    Some(s.clone()),
                ))
                .unwrap()
                .with_resolver(Box::new(|_| {
                    panic!("resolve must not run for a denied host")
                })),
        );
        let resp = through_proxy(
            ctx,
            der,
            "denied.test",
            "denied.test",
            8443,
            b"GET / HTTP/1.1\r\nHost: denied.test\r\nConnection: close\r\n\r\n",
        )
        .unwrap();
        assert!(resp.contains("denied-default"), "{resp:?}");
        assert_eq!(
            count(&s, "denied.test"),
            Counts {
                deny: 1,
                ..Default::default()
            }
        );
    }

    // denied-by-rule → deny. A deny rule matches before any resolve.
    {
        let s = fresh();
        let ca = Arc::new(Ca::ephemeral().unwrap());
        let der = ca.ca_cert_der();
        let denylist = EgressPolicy::new(vec![], vec![classify("evil.test:*").unwrap()])
            .with_default(DefaultAction::Allow);
        let ctx = Arc::new(
            ProxyCtx::new(ca, denylist)
                .unwrap()
                .with_events(crate::sandbox::proxy::events::for_log(
                    log.clone(),
                    Some(s.clone()),
                ))
                .unwrap()
                .with_resolver(Box::new(|_| {
                    panic!("resolve must not run for a deny-rule host")
                })),
        );
        let resp = through_proxy(
            ctx,
            der,
            "evil.test",
            "evil.test",
            8443,
            b"GET / HTTP/1.1\r\nHost: evil.test\r\nConnection: close\r\n\r\n",
        )
        .unwrap();
        assert!(resp.contains("denied-by-rule"), "{resp:?}");
        assert_eq!(
            count(&s, "evil.test"),
            Counts {
                deny: 1,
                ..Default::default()
            }
        );
    }

    // asked-denied (an `ask` park that times out with no answer) → deny. A short timeout and no
    // answerer thread makes the park deny by timeout, which the supervisor serving the queue
    // applies — the still-reachable `asked-denied` path (a remembered/`--session` deny now folds
    // into the effective policy and surfaces as `denied-by-rule`, tested above).
    {
        let s = fresh();
        let ca = Arc::new(Ca::ephemeral().unwrap());
        let der = ca.ca_cert_der();
        let ctx = Arc::new(
            ProxyCtx::new(
                ca,
                EgressPolicy::default()
                    .with_default(DefaultAction::Ask)
                    .with_ask_timeout(Some(std::time::Duration::from_millis(50))),
            )
            .unwrap()
            .with_events(crate::sandbox::proxy::events::for_log(
                log.clone(),
                Some(s.clone()),
            ))
            .unwrap()
            .with_resolver(Box::new(|_| {
                panic!("resolve must not run for a timed-out ask")
            }))
            .with_pending_silent(Arc::new(crate::sandbox::control::PendingState::new())),
        );
        let resp = through_proxy(
            ctx,
            der,
            "blocked.test",
            "blocked.test",
            443,
            b"GET / HTTP/1.1\r\nHost: blocked.test\r\nConnection: close\r\n\r\n",
        )
        .unwrap();
        assert!(resp.contains("asked-denied"), "{resp:?}");
        assert_eq!(
            count(&s, "blocked.test"),
            Counts {
                deny: 1,
                ..Default::default()
            }
        );
    }

    // sni-mismatch (domain-fronting) → blocked.
    {
        let s = fresh();
        let ca = Arc::new(Ca::ephemeral().unwrap());
        let der = ca.ca_cert_der();
        let ctx = Arc::new(
            ProxyCtx::new(ca, policy(&["allowed.test:*", "evil.test:*"]))
                .unwrap()
                .with_events(crate::sandbox::proxy::events::for_log(
                    log.clone(),
                    Some(s.clone()),
                ))
                .unwrap()
                .with_resolver(Box::new(|_| {
                    panic!("resolve must not run on a fronting attempt")
                })),
        );
        let resp = through_proxy(
            ctx,
            der,
            "allowed.test",
            "evil.test",
            8443,
            b"GET / HTTP/1.1\r\nHost: allowed.test\r\nConnection: close\r\n\r\n",
        )
        .unwrap();
        assert!(resp.contains("host-mismatch"), "{resp:?}");
        assert_eq!(
            count(&s, "allowed.test"),
            Counts {
                blocked: 1,
                ..Default::default()
            }
        );
    }

    // host-header-mismatch (SNI matches, decrypted Host disagrees) → blocked.
    {
        let s = fresh();
        let ca = Arc::new(Ca::ephemeral().unwrap());
        let der = ca.ca_cert_der();
        let ctx = Arc::new(
            ProxyCtx::new(ca, policy(&["allowed.test:*"]))
                .unwrap()
                .with_events(crate::sandbox::proxy::events::for_log(
                    log.clone(),
                    Some(s.clone()),
                ))
                .unwrap()
                .with_resolver(Box::new(|_| {
                    panic!("resolve must not run on a host mismatch")
                })),
        );
        let resp = through_proxy(
            ctx,
            der,
            "allowed.test",
            "allowed.test",
            8443,
            b"GET / HTTP/1.1\r\nHost: other.test\r\nConnection: close\r\n\r\n",
        )
        .unwrap();
        assert!(resp.contains("host-mismatch"), "{resp:?}");
        assert_eq!(
            count(&s, "allowed.test"),
            Counts {
                blocked: 1,
                ..Default::default()
            }
        );
    }

    // outbound-secret (a configured value echoed in the head) → blocked.
    {
        let s = fresh();
        let ca = Arc::new(Ca::ephemeral().unwrap());
        let der = ca.ca_cert_der();
        let ctx = Arc::new(
            ProxyCtx::new(ca, policy(&["host.test:*"]))
                .unwrap()
                .with_events(crate::sandbox::proxy::events::for_log(
                    log.clone(),
                    Some(s.clone()),
                ))
                .unwrap()
                .with_redactions(vec![SecretNeedle::named(
                    "test-secret",
                    b"s3cret-reflected-value".to_vec(),
                )])
                .with_resolver(Box::new(|_| {
                    panic!("resolve must not run on a secret leak")
                })),
        );
        let resp = through_proxy(
            ctx,
            der,
            "host.test",
            "host.test",
            8443,
            b"GET / HTTP/1.1\r\nHost: host.test\r\nX-Leak: s3cret-reflected-value\r\n\r\n",
        )
        .unwrap();
        assert!(resp.contains("outbound-secret"), "{resp:?}");
        assert_eq!(
            count(&s, "host.test"),
            Counts {
                blocked: 1,
                ..Default::default()
            }
        );
    }

    // ssrf-blocked (an allowed host resolving to a metadata address) → blocked.
    {
        let s = fresh();
        let ca = Arc::new(Ca::ephemeral().unwrap());
        let der = ca.ca_cert_der();
        let ctx = Arc::new(
            ProxyCtx::new(ca, policy(&["host.test:*"]))
                .unwrap()
                .with_events(crate::sandbox::proxy::events::for_log(
                    log.clone(),
                    Some(s.clone()),
                ))
                .unwrap()
                // the cloud metadata address — always refused, even for an exact-host rule
                .with_resolver(Box::new(|_| Ok(vec![IpAddr::from([169, 254, 169, 254])]))),
        );
        let resp = through_proxy(
            ctx,
            der,
            "host.test",
            "host.test",
            8443,
            b"GET / HTTP/1.1\r\nHost: host.test\r\nConnection: close\r\n\r\n",
        )
        .unwrap();
        assert!(resp.contains("ssrf-blocked"), "{resp:?}");
        assert_eq!(
            count(&s, "host.test"),
            Counts {
                blocked: 1,
                ..Default::default()
            }
        );
    }

    // signer-body-too-large (a declared body above what sbx holds, for a signer that asked to be
    // told a digest of it) → blocked. Refused from the head, so the client sends none of the body
    // it declared and no upstream is opened.
    {
        let s = fresh();
        let ca = Arc::new(Ca::ephemeral().unwrap());
        let der = ca.ca_cert_der();
        let ctx = Arc::new(
            ProxyCtx::new(ca, policy(&["host.test:*"]))
                .unwrap()
                .with_events(crate::sandbox::proxy::events::for_log(
                    log.clone(),
                    Some(s.clone()),
                ))
                .unwrap()
                .with_injections(vec![digesting_injection()])
                .with_resolver(Box::new(|_| Ok(vec![IpAddr::from([127, 0, 0, 1])]))),
        );
        let resp = through_proxy(
            ctx,
            der,
            "host.test",
            "host.test",
            8443,
            format!(
                "POST / HTTP/1.1\r\nHost: host.test\r\nContent-Length: {}\r\n\r\n",
                crate::allowlist::DEFAULT_BODY_MAX + 1
            )
            .as_bytes(),
        )
        .unwrap();
        assert!(
            resp.contains("413") && resp.contains("signer-body-too-large"),
            "{resp:?}"
        );
        assert_eq!(
            count(&s, "host.test"),
            Counts {
                blocked: 1,
                ..Default::default()
            }
        );
    }

    // body-buffer-cap (the shared ceiling on request-body buffers is spent) → blocked. Recorded
    // before the allow is, and before any upstream is opened, so a request refused for want of
    // buffer is counted once rather than as an allow and a block.
    {
        let s = fresh();
        let ca = Arc::new(Ca::ephemeral().unwrap());
        let der = ca.ca_cert_der();
        let ctx = Arc::new(
            ProxyCtx::new(ca, policy(&["host.test:*"]))
                .unwrap()
                .with_events(crate::sandbox::proxy::events::for_log(
                    log.clone(),
                    Some(s.clone()),
                ))
                .unwrap()
                .with_resolver(Box::new(|_| Ok(vec![IpAddr::from([127, 0, 0, 1])]))),
        );
        ctx.held_bodies
            .store(ctx.body.total, std::sync::atomic::Ordering::Relaxed);
        let resp = through_proxy(
            ctx,
            der,
            "host.test",
            "host.test",
            8443,
            b"POST / HTTP/1.1\r\nHost: host.test\r\nTransfer-Encoding: chunked\r\n\r\n",
        )
        .unwrap();
        assert!(
            resp.contains("503") && resp.contains("body-buffer-cap"),
            "{resp:?}"
        );
        assert_eq!(
            count(&s, "host.test"),
            Counts {
                blocked: 1,
                ..Default::default()
            }
        );
    }

    // The shared ring is the ordered transcript of the nine blocks above: each site emitted
    // exactly one event with the host, verdict, and reason category it recorded. A mis-emitted
    // or missing event here is a log/stats drift (or a missed site), even though the per-block
    // stat assertions passed.
    let events = log.snapshot(None, None, false).events;
    let seen: Vec<(String, LogVerdict, String)> = events
        .iter()
        .map(|e| (e.host.clone(), e.verdict, e.reason.clone()))
        .collect();
    let expected = [
        ("denied.test", LogVerdict::Deny, "denied-default"),
        ("evil.test", LogVerdict::Deny, "denied-by-rule"),
        ("blocked.test", LogVerdict::Deny, "asked-denied"),
        ("allowed.test", LogVerdict::Blocked, "host-mismatch"),
        ("allowed.test", LogVerdict::Blocked, "host-mismatch"),
        ("host.test", LogVerdict::Blocked, "outbound-secret"),
        ("host.test", LogVerdict::Blocked, "ssrf-blocked"),
        ("host.test", LogVerdict::Blocked, "signer-body-too-large"),
        ("host.test", LogVerdict::Blocked, "body-buffer-cap"),
    ];
    assert_eq!(
        seen.len(),
        expected.len(),
        "one log event per decision site: {seen:?}"
    );
    for (i, (host, verdict, reason)) in expected.iter().enumerate() {
        assert_eq!(
            (seen[i].0.as_str(), seen[i].1, seen[i].2.as_str()),
            (*host, *verdict, *reason),
            "event {i} mismatched"
        );
    }
}

/// Like [`run_with_injections`] but also carrying redaction needles, to a capturing upstream —
/// so a test can assert a clean request still reaches the upstream (the tripwire scans only the
/// client head, never sbx's own injection).
fn run_with_injections_and_redactions(
    injections: Vec<HeaderInjection>,
    needles: &[&str],
    request: &[u8],
    wait: Duration,
) -> (String, String) {
    let (addr, upstream_ca, rx) = spawn_upstream_capturing(
        b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
    );
    let mut roots = RootCertStore::empty();
    roots.add(upstream_ca).unwrap();
    let upstream_cfg = Arc::new(client_tls(roots));
    let proxy_ca = Arc::new(Ca::ephemeral().unwrap());
    let proxy_ca_der = proxy_ca.ca_cert_der();
    let ctx = Arc::new(
        ProxyCtx::new(proxy_ca, policy(&["host.test:*"]))
            .unwrap()
            .with_upstream(upstream_cfg)
            .with_resolver(Box::new(|_| Ok(vec![IpAddr::from([127, 0, 0, 1])])))
            .with_injections(injections)
            .with_redactions(
                needles
                    .iter()
                    .map(|n| SecretNeedle::named("test-secret", n.as_bytes().to_vec()))
                    .collect(),
            ),
    );
    let resp = through_proxy(
        ctx,
        proxy_ca_der,
        "host.test",
        "host.test",
        addr.port(),
        request,
    )
    .unwrap();
    let head = rx.recv_timeout(wait).unwrap_or_default();
    (resp, head)
}

/// Drive one request, sent `way`, through the proxy against an upstream that answers `response`,
/// with a refresher wired, and report the credential state afterwards, once that answer has crossed
/// the proxy. The refresher counts its calls, so a test can tell "was not consulted" from "was
/// consulted and changed nothing".
fn run_with_refresh(
    way: Way,
    response: &'static [u8],
    injections: Vec<HeaderInjection>,
    request: &[u8],
) -> (Arc<Credentials>, Arc<std::sync::atomic::AtomicUsize>) {
    let (addr, upstream_ca, _rx) = spawn_upstream_capturing(response);
    let mut roots = RootCertStore::empty();
    roots.add(upstream_ca).unwrap();
    let upstream_cfg = Arc::new(client_tls(roots));
    let proxy_ca = Arc::new(Ca::ephemeral().unwrap());
    let proxy_ca_der = proxy_ca.ca_cert_der();

    let credentials = Arc::new(Credentials::new(
        injections,
        Vec::new(),
        crate::sandbox::redact::MIN_LEN_DEFAULT,
        Vec::new(),
    ));
    let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let seen = calls.clone();
    // The supervisor's copy, apart from the proxy's: what the test reads afterwards is what the
    // proxy installed from the set it was handed back.
    let supervisors = Arc::new(Credentials::decode(credentials.encode().unwrap()).unwrap());
    let refresh = Arc::new(CredentialRefresh::answering(supervisors, move |_| {
        seen.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Ok((
            vec![injection(
                "host.test:*",
                "Authorization",
                "Bearer refreshed",
            )],
            Vec::new(),
        ))
    }));

    let ctx = Arc::new(
        ProxyCtx::new(proxy_ca, policy(&["host.test:*"]))
            .unwrap()
            .with_upstream(upstream_cfg)
            .with_resolver(Box::new(|_| Ok(vec![IpAddr::from([127, 0, 0, 1])])))
            .with_shared_credentials(credentials.clone())
            .with_refresh(refresh),
    );
    let resp = way.asks(ctx, proxy_ca_der, "host.test", addr.port(), request);
    // The status is what the refresher would act on, so a refusal of the proxy's own in its place
    // would leave every count at zero.
    let status = response.split(|b| *b == b'\r').next().unwrap();
    assert!(
        resp.starts_with(std::str::from_utf8(status).unwrap())
            && !resp.contains("X-Sbx-Egress-Reason"),
        "the upstream's own answer reaches the client: {resp:?}"
    );
    (credentials, calls)
}

/// Every inspected plane refuses the same framing, and names it the same way.
///
/// This is the property the shared inspector exists for, asserted rather than assumed. Written out
/// on each plane, the check would drift from copy to copy: a bare CR refused on one plane while two
/// forward it, or reason tokens that diverge until the cleartext path answers a bare `bad-request`
/// for four distinct faults. This test fails the moment a plane grows an answer of its own.
///
/// The sentence may still differ — the cleartext path forwards no chunked framing at all, where the
/// other two de-chunk and re-frame — and the token may not, because the token is what a caller
/// matches on.
#[test]
fn every_inspected_plane_refuses_the_same_framing_with_the_same_reason() {
    for (fault, expected) in [
        ("X-Trace: before\rafter", "bad-request:control-char"),
        ("Transfer-Encoding: gzip", "bad-request:transfer-encoding"),
        (
            "Content-Length: 0\r\nContent-Length: 5",
            "bad-request:dup-content-length",
        ),
        ("Host: elsewhere.test", "bad-request:dup-host"),
        (
            "Content-Length: twelve",
            "bad-request:invalid-content-length",
        ),
    ] {
        let ctx = || {
            let ca = Arc::new(Ca::ephemeral().unwrap());
            let der = ca.ca_cert_der();
            let ctx = Arc::new(
                ProxyCtx::new(ca, policy(&["host.test:*", "http://host.test"]))
                    .unwrap()
                    .with_resolver(Box::new(|_| Ok(vec![IpAddr::from([127, 0, 0, 1])]))),
            );
            (ctx, der)
        };
        // The tunneled plane, inside its own TLS.
        let (c, der) = ctx();
        let tunneled = through_proxy(
            c,
            der,
            "host.test",
            "host.test",
            8443,
            format!("GET /p HTTP/1.1\r\nHost: host.test\r\n{fault}\r\n\r\n").as_bytes(),
        )
        .unwrap();
        // The two absolute-form planes, on the proxy's own socket.
        let (c, _) = ctx();
        let cleartext = through_cleartext(
            c,
            format!("GET http://host.test/p HTTP/1.1\r\nHost: host.test\r\n{fault}\r\n\r\n")
                .as_bytes(),
        )
        .unwrap();
        let (c, _) = ctx();
        let forward = through_cleartext(
            c,
            format!("GET https://host.test/p HTTP/1.1\r\nHost: host.test\r\n{fault}\r\n\r\n")
                .as_bytes(),
        )
        .unwrap();
        for (plane, resp) in [
            ("tunneled", &tunneled),
            ("cleartext", &cleartext),
            ("absolute-form https", &forward),
        ] {
            assert!(
                resp.contains("400") && resp.contains(expected),
                "`{fault}` must read `{expected}` on the {plane} plane: {resp:?}"
            );
        }
    }
}

/// The absolute-form `https://` plane learns the credentials the cage sends, and it is the plane
/// where that matters most: it exists for a client whose only egress transport is this form, such
/// as one exchanging an OAuth token. A credential acquired that way and never observed is one the
/// tripwires would not cover afterwards, on any plane, because the scan set is shared. The
/// cleartext plane is asked the same in
/// [`the_cleartext_plane_observes_a_credential_the_cage_sent_itself`].
#[test]
fn the_absolute_form_plane_observes_a_credential_the_cage_sent_itself() {
    let (addr, upstream_ca, _up) = spawn_upstream(
        "host.test",
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
    );
    let mut roots = RootCertStore::empty();
    roots.add(upstream_ca).unwrap();
    let upstream_cfg = Arc::new(client_tls(roots));
    let ctx = Arc::new(
        ProxyCtx::new(Arc::new(Ca::ephemeral().unwrap()), policy(&["host.test:*"]))
            .unwrap()
            .with_upstream(upstream_cfg)
            .with_resolver(Box::new(|_| Ok(vec![IpAddr::from([127, 0, 0, 1])]))),
    );
    let credentials = ctx.credentials.clone();
    let request = format!(
        "POST https://host.test:{}/oauth/token HTTP/1.1\r\nHost: host.test\r\n\
         Authorization: Bearer acquired-by-its-own-signin\r\nContent-Length: 0\r\n\r\n",
        addr.port()
    );
    let resp = through_cleartext(ctx, request.as_bytes()).unwrap();
    assert!(
        resp.contains("200"),
        "the request that teaches the value is not itself refused: {resp:?}"
    );
    let set = credentials.snapshot();
    assert!(
        set.needles
            .iter()
            .any(|n| n.as_bytes() == b"acquired-by-its-own-signin"),
        "the credential the cage sent must join the scan set"
    );
}

/// The **inspected-cleartext (`http://`)** plane learns the credentials the cage sends too.
///
/// The plane injects nothing, deliberately, because a bearer must not travel in the
/// clear. Observing is the other half and does not follow from that: what is learned here is what
/// refuses the same value on a *TLS* plane, toward a host it was never acquired on. Until it is a
/// needle, that re-send is not refused anywhere, so with the credential state used for the outbound
/// scan alone, the plane where a credential is most exposed would be the one contributing least to
/// covering it.
#[test]
fn the_cleartext_plane_observes_a_credential_the_cage_sent_itself() {
    let (addr, _up_head) = spawn_plain_upstream(
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
    );
    let port = addr.port();
    let rule = format!("http://upstream.test:{port}");
    let ctx = Arc::new(
        ProxyCtx::new(Arc::new(Ca::ephemeral().unwrap()), policy(&[rule.as_str()]))
            .unwrap()
            .with_resolver(Box::new(|_| Ok(vec![IpAddr::from([127, 0, 0, 1])]))),
    );
    let credentials = ctx.credentials.clone();
    let request = format!(
        "POST http://upstream.test:{port}/oauth/token HTTP/1.1\r\nHost: upstream.test:{port}\r\n\
         Authorization: Bearer acquired-over-cleartext\r\nContent-Length: 0\r\n\
         Connection: close\r\n\r\n"
    );
    let resp = through_cleartext(ctx, request.as_bytes()).unwrap();
    assert!(
        resp.contains("200"),
        "the request that teaches the value is not itself refused: {resp:?}"
    );
    let set = credentials.snapshot();
    assert!(
        set.needles
            .iter()
            .any(|n| n.as_bytes() == b"acquired-over-cleartext"),
        "a credential the cage sent in the clear must join the scan set: {:?}",
        set.needles.iter().map(|n| n.name()).collect::<Vec<_>>()
    );
}

/// The inbound backstop, asked of the **inspected-cleartext (`http://`)** plane.
///
/// A cleartext host can be an injection target. `validate_secret_target` forces a `[secret] to` rule
/// to `Layer::L7`, which is what keeps the bearer itself off this wire, but it says nothing about
/// what else the policy may open: an operator who also allows `http://<same host>` (for an
/// unencrypted status endpoint, say) has a host that holds the credential from its TLS requests and
/// can reflect it into a cleartext response. [`CredentialSet::masks_reflection_for`] answers `true`
/// for that host, so the two inspected-TLS planes mask it; this one has to ask the same question,
/// or the value the injection design exists to keep out of the cage arrives in the clear, logged as
/// a plain `allow`.
#[test]
fn a_reflected_injected_secret_is_masked_on_the_cleartext_plane() {
    const SECRET: &str = "sbx-secret-value";
    // The upstream echoes the injected value in a JSON body (43 bytes; the same-length mask keeps
    // `Content-Length` valid).
    let (addr, _up_head) = spawn_plain_upstream(
        b"HTTP/1.1 200 OK\r\nContent-Length: 43\r\nConnection: close\r\n\r\n\
          {\"authorization\":\"Bearer sbx-secret-value\"}",
    );
    let port = addr.port();
    let rule = format!("http://upstream.test:{port}");
    let ctx = Arc::new(
        ProxyCtx::new(Arc::new(Ca::ephemeral().unwrap()), policy(&[rule.as_str()]))
            .unwrap()
            .with_resolver(Box::new(|_| Ok(vec![IpAddr::from([127, 0, 0, 1])])))
            // The secret's own `to` rule names the same host the `http://` rule opens.
            .with_injections(vec![injection(
                "upstream.test:*",
                "Authorization",
                "Bearer sbx-secret-value",
            )])
            .with_redactions(vec![SecretNeedle::named(
                "test-secret",
                SECRET.as_bytes().to_vec(),
            )]),
    );
    let request = format!(
        "GET http://upstream.test:{port}/headers HTTP/1.1\r\nHost: upstream.test:{port}\r\n\
         Connection: close\r\n\r\n"
    );
    let resp = through_cleartext(ctx, request.as_bytes()).unwrap();
    assert!(resp.contains("200"), "the response still flows: {resp:?}");
    assert!(
        !resp.contains(SECRET),
        "the reflected secret must be masked out of the cleartext response: {resp:?}"
    );
    assert!(
        resp.contains(&"*".repeat(SECRET.len())),
        "the secret is replaced by an equal-length mask: {resp:?}"
    );
    assert!(
        resp.contains("{\"authorization\":\"Bearer "),
        "the legitimate response content around it survives: {resp:?}"
    );
}

/// A refused request teaches nothing, on each plane, which is the bound the guide states as "only
/// an allowed request is observed". It exists so an agent cannot seed the scan set with a value it
/// chose by aiming a header it controls at a host it knows is refused: such a needle would refuse
/// the cage's own later traffic and mutate the responses it reads.
///
/// Two refusals stand between the head and the wire, and they test different things: the verdict,
/// and the address guard, which answers after the policy said yes. The second holds the place where
/// the credential is observed, and not only that a refusal comes first.
///
/// The assertion is on the needle set itself rather than on a later request being blocked, so a pass
/// cannot be explained by anything downstream of the observation.
#[test]
fn a_refused_request_teaches_no_credential() {
    for way in [Way::Tunnel, Way::Absolute, Way::Clear] {
        for (path, expected) in [("/refused", "denied-default"), ("/allowed", "ssrf-blocked")] {
            let proxy_ca = Arc::new(Ca::ephemeral().unwrap());
            let proxy_ca_der = proxy_ca.ca_cert_der();
            let allowed = ["host.test:8443/allowed", "http://host.test:8443/allowed"];
            let ctx = ProxyCtx::new(proxy_ca, policy(&allowed))
                .unwrap()
                // An address the guard refuses whatever the rule says.
                .with_resolver(Box::new(|_| Ok(vec![IpAddr::from([169, 254, 169, 254])])));
            let credentials = ctx.credentials.clone();
            let request = format!(
                "GET {path} HTTP/1.1\r\nHost: host.test\r\n\
                 Authorization: Bearer chosen-by-the-agent\r\nConnection: close\r\n\r\n"
            );
            let resp = way.asks(
                Arc::new(ctx),
                proxy_ca_der,
                "host.test",
                8443,
                request.as_bytes(),
            );
            assert!(resp.contains(expected), "{way:?}, {path}: {resp:?}");
            let set = credentials.snapshot();
            assert!(
                set.needles
                    .iter()
                    .all(|n| n.as_bytes() != b"chosen-by-the-agent"),
                "{way:?}, {path}: the refusal must teach nothing"
            );
        }
    }
}

/// The value a program sends in the place of a credential sbx holds is not one it was given: the
/// header is replaced, so it never leaves, and learning it would refuse every later request that
/// carries it.
#[test]
fn a_header_sbx_replaces_teaches_no_credential() {
    for way in [Way::Tunnel, Way::Absolute] {
        let (addr, upstream_ca, head, _body) = spawn_upstream_capturing_request(
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
        );
        let held = injection(
            "upstream.test:*",
            "Authorization",
            "Bearer sbx-secret-value",
        );
        let (ctx, proxy_ca) = reuse_ctx(upstream_ca, false, vec![held]);
        let credentials = ctx.credentials.clone();
        let request = b"GET / HTTP/1.1\r\nHost: upstream.test\r\n\
            Authorization: Bearer placeholder-of-the-program\r\n\r\n";
        let resp = way.asks(ctx, proxy_ca, "upstream.test", addr.port(), request);
        assert!(resp.contains("200 OK"), "{way:?}: {resp:?}");
        let head = head.recv_timeout(UPSTREAM_WAIT).expect("a request");
        assert!(head.contains("Bearer sbx-secret-value"), "{way:?}: {head}");
        let set = credentials.snapshot();
        assert!(
            set.needles
                .iter()
                .all(|n| n.as_bytes() != b"placeholder-of-the-program"),
            "{way:?}: a value that did not leave was learned"
        );
    }
}

/// What observing buys, end to end, and where it stops. A token the cage obtained by its own
/// sign-in belongs to no declaration, so no declared secret refuses it on the way out. When the
/// proxy has seen the cage send it to an allowed host, carrying it to a DIFFERENT host is refused
/// like a declared secret's would be — the same tripwire, covering a credential nobody configured.
///
/// Sending it back to the host it was acquired on is allowed, and that half is as load-bearing as
/// the other. A session token exists to be re-sent to its own service on every subsequent request;
/// a tripwire that fired there would turn a successful sign-in into a dead application, refusing
/// the app's second authenticated request and every one after it. The exemption is by destination,
/// so what the tripwire still stops is the case it exists for: the cage taking a credential it
/// holds for one service and handing it to another.
///
/// The request that *taught* sbx the value is not itself refused either: observing happens after
/// the outbound scan, so a credential can never trip on its own first use.
#[test]
fn an_observed_credential_is_refused_toward_another_host_and_allowed_back_to_its_own() {
    // Two upstreams for the same name: each test upstream serves a single connection, and this
    // test needs two requests to reach one host — the one that teaches the value, and the one that
    // re-sends it there.
    let (addr, upstream_ca, _rx) = spawn_upstream_capturing(
        b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
    );
    let (again, again_ca, _rx2) = spawn_upstream_capturing(
        b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
    );
    let mut roots = RootCertStore::empty();
    roots.add(upstream_ca).unwrap();
    roots.add(again_ca).unwrap();
    let upstream_cfg = Arc::new(client_tls(roots));
    let proxy_ca = Arc::new(Ca::ephemeral().unwrap());
    let proxy_ca_der = proxy_ca.ca_cert_der();
    // Both hosts are allowed, so a refusal below can only come from the tripwire, never from the
    // verdict.
    let ctx = Arc::new(
        ProxyCtx::new(proxy_ca, policy(&["host.test:*", "other.test:*"]))
            .unwrap()
            .with_upstream(upstream_cfg)
            .with_resolver(Box::new(|_| Ok(vec![IpAddr::from([127, 0, 0, 1])]))),
    );

    // The cage authenticates with a credential of its own. Nothing is declared, so this is allowed
    // and proxied — and it is where sbx learns the value.
    let first = through_proxy(
        ctx.clone(),
        proxy_ca_der.clone(),
        "host.test",
        "host.test",
        addr.port(),
        b"GET / HTTP/1.1\r\nHost: host.test\r\nAuthorization: Bearer acquired-token-0123456789\r\n\r\n",
    )
    .unwrap();
    assert!(
        first.contains("200"),
        "the request that teaches the value must not be refused: {first:?}"
    );

    // The app's next authenticated request, to the service that issued the token. Allowed.
    let again = through_proxy(
        ctx.clone(),
        proxy_ca_der.clone(),
        "host.test",
        "host.test",
        again.port(),
        b"GET /me HTTP/1.1\r\nHost: host.test\r\nAuthorization: Bearer acquired-token-0123456789\r\n\r\n",
    )
    .unwrap();
    assert!(
        again.contains("200"),
        "an app must be able to re-send its own session token to its own service: {again:?}"
    );

    // The same value toward another host, here in a query string, is exfiltration of a credential
    // the cage holds — and is refused exactly as a declared secret's would be.
    let elsewhere = through_proxy(
        ctx,
        proxy_ca_der,
        "other.test",
        "other.test",
        addr.port(),
        b"GET /?leak=acquired-token-0123456789 HTTP/1.1\r\nHost: other.test\r\n\r\n",
    )
    .unwrap();
    assert!(
        elsewhere.contains("403") && elsewhere.contains("outbound-secret"),
        "an observed credential must be refused toward a host it was not acquired on: {elsewhere:?}"
    );
}

/// The mechanism end to end: an injection target answering `401` says the credential it was just
/// given is no longer accepted, so the proxy asks the supervisor to re-resolve and the *next*
/// request will carry the new value. The refused request itself is already lost — its head reached
/// the cage before the status was read — which is why this asserts on the state, not on the
/// response.
#[test]
fn a_401_from_an_injection_target_re_resolves_the_credential() {
    for way in [Way::Tunnel, Way::Absolute] {
        let (credentials, calls) = run_with_refresh(
            way,
            b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            vec![injection("host.test:*", "Authorization", "Bearer stale")],
            b"GET / HTTP/1.1\r\nHost: host.test\r\n\r\n",
        );
        assert_eq!(
            calls.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "the refusal must consult the source exactly once"
        );
        assert_eq!(
            credentials.snapshot().injections[0].value(),
            "Bearer refreshed",
            "the next request carries the re-resolved value"
        );
    }
}

/// A credential whose source has nothing newer is noted on the request that was refused, on both
/// HTTP/1.1 planes, and one that was renewed is not.
#[test]
fn a_401_that_gives_the_credential_up_is_noted_on_its_request() {
    use crate::sandbox::control::{LOG_RING_CAP, LogRing};
    for (way, next, given_up) in [
        (Way::Tunnel, "Bearer stale", true),
        (Way::Absolute, "Bearer stale", true),
        (Way::Tunnel, "Bearer new", false),
    ] {
        let (addr, upstream_ca, _rx) = spawn_upstream_capturing(
            b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        );
        let mut roots = RootCertStore::empty();
        roots.add(upstream_ca).unwrap();
        let ca = Arc::new(Ca::ephemeral().unwrap());
        let ca_der = ca.ca_cert_der();
        let holding = |value| vec![injection("host.test:*", "Authorization", value)];
        let credentials = || {
            let floor = crate::sandbox::redact::MIN_LEN_DEFAULT;
            Arc::new(Credentials::new(
                holding("Bearer stale"),
                Vec::new(),
                floor,
                Vec::new(),
            ))
        };
        let source = move |_: &[HeaderInjection]| Ok((holding(next), Vec::new()));
        let refresh = CredentialRefresh::answering(credentials(), source);
        let log = Arc::new(LogRing::new(LOG_RING_CAP));
        let ctx = ProxyCtx::new(ca, policy(&["host.test:*"]))
            .unwrap()
            .with_upstream(Arc::new(client_tls(roots)))
            .with_resolver(Box::new(|_| Ok(vec![IpAddr::from([127, 0, 0, 1])])))
            .with_events(super::events::for_log(log.clone(), None))
            .unwrap()
            .with_shared_credentials(credentials())
            .with_refresh(Arc::new(refresh));
        let ctx = Arc::new(ctx);
        let settle = super::events::Settle(ctx.events.clone());
        let request = b"GET / HTTP/1.1\r\nHost: host.test\r\n\r\n";
        let resp = way.asks(ctx, ca_der, "host.test", addr.port(), request);
        assert!(resp.starts_with("HTTP/1.1 401"), "{resp:?}");
        drop(settle);
        let events = log.snapshot(None, None, false).events;
        let noted = events.iter().map(|e| (e.status, e.credential_not_renewed));
        let noted: Vec<_> = noted.collect();
        assert_eq!(noted, [(Some(401), given_up)], "{next}: {events:?}");
    }
}

/// A `200` is not a signal about the credential. Re-resolving on anything but a refusal would spend
/// a resolver run — a bwrap spawn for a plugin source — on every successful request.
#[test]
fn a_successful_response_never_re_resolves() {
    for way in [Way::Tunnel, Way::Absolute] {
        let (credentials, calls) = run_with_refresh(
            way,
            b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            vec![injection("host.test:*", "Authorization", "Bearer stale")],
            b"GET / HTTP/1.1\r\nHost: host.test\r\n\r\n",
        );
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 0);
        assert_eq!(credentials.snapshot().injections[0].value(), "Bearer stale");
    }
}

/// A `401` from a host carrying no injection says nothing about our credentials. Acting on it would
/// let any allowed host — one the agent chose — drive sbx's resolver at will.
#[test]
fn a_401_from_a_host_we_inject_nothing_into_is_not_a_refresh_signal() {
    for way in [Way::Tunnel, Way::Absolute] {
        let (credentials, calls) = run_with_refresh(
            way,
            b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            vec![injection("other.test:*", "Authorization", "Bearer stale")],
            b"GET / HTTP/1.1\r\nHost: host.test\r\n\r\n",
        );
        assert_eq!(
            calls.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "an unrelated refusal must not reach the resolver"
        );
        assert_eq!(credentials.snapshot().injections[0].value(), "Bearer stale");
    }
}

/// The scan is on the pre-injection client head, so sbx's own injected credential — whose value
/// equals a redaction needle — never self-trips: a clean client request is still proxied and
/// receives the injection.
#[test]
fn the_redaction_does_not_self_trip_on_the_injected_value() {
    let (resp, head) = run_with_injections_and_redactions(
        vec![injection(
            "host.test:*",
            "Authorization",
            "Bearer sbx-secret-value",
        )],
        &["sbx-secret-value"],
        b"GET / HTTP/1.1\r\nHost: host.test\r\n\r\n",
        UPSTREAM_WAIT,
    );
    assert!(
        resp.contains("200"),
        "a clean request must still be proxied — the scan precedes injection: {resp:?}"
    );
    assert!(
        head.to_ascii_lowercase()
            .contains("authorization: bearer sbx-secret-value"),
        "sbx still injects its credential: {head:?}"
    );
}

/// The interaction with header strip-and-replace: an agent that *replays* the real secret value
/// (learned via a reflection) to the `to` host is now refused outright (not silently
/// stripped+reinjected); a *different* client auth value still hits the normal strip-and-replace
/// path — the two mechanisms coexist.
#[test]
fn replaying_the_secret_is_refused_but_a_different_value_is_stripped_and_replaced() {
    // (a) replaying the real secret → refused, before the strip-and-replace
    let (resp_a, head_a) = run_with_injections_and_redactions(
        vec![injection(
            "host.test:*",
            "Authorization",
            "Bearer sbx-secret-value",
        )],
        &["sbx-secret-value"],
        b"GET / HTTP/1.1\r\nHost: host.test\r\nAuthorization: Bearer sbx-secret-value\r\n\r\n",
        UPSTREAM_SILENCE,
    );
    assert!(
        resp_a.contains("403") && resp_a.contains("outbound-secret"),
        "replaying the real secret must be refused, not stripped+reinjected: {resp_a:?}"
    );
    assert_eq!(head_a, "", "and nothing of it reaches the upstream");

    // (b) a different client auth value → normal strip-and-replace, sbx's value wins
    let (resp_b, head_b) = run_with_injections_and_redactions(
        vec![injection(
            "host.test:*",
            "Authorization",
            "Bearer sbx-secret-value",
        )],
        &["sbx-secret-value"],
        b"GET / HTTP/1.1\r\nHost: host.test\r\nAuthorization: Bearer attacker\r\n\r\n",
        UPSTREAM_WAIT,
    );
    assert!(
        resp_b.contains("200"),
        "a different auth value is proxied: {resp_b:?}"
    );
    let auth: Vec<&str> = head_b
        .lines()
        .filter(|l| l.to_ascii_lowercase().starts_with("authorization:"))
        .collect();
    assert_eq!(
        auth.len(),
        1,
        "exactly one Authorization reaches the upstream: {head_b:?}"
    );
    assert!(
        auth[0].contains("sbx-secret-value"),
        "sbx's value wins: {head_b:?}"
    );
    assert!(
        !head_b.contains("attacker"),
        "the client's copy is stripped: {head_b:?}"
    );
}

/// Drive one request through a proxy (allowing `host.test`, carrying `injections` and redaction
/// `needles`) to a loopback upstream that returns `upstream_response` verbatim — so a test can
/// make the upstream *reflect* a secret in its response and assert what the client finally sees.
fn run_reflecting(
    injections: Vec<HeaderInjection>,
    needles: &[&str],
    upstream_response: &'static [u8],
    request: &[u8],
) -> String {
    let (addr, upstream_ca, up) = spawn_upstream("host.test", upstream_response);
    let mut roots = RootCertStore::empty();
    roots.add(upstream_ca).unwrap();
    let upstream_cfg = Arc::new(client_tls(roots));
    let proxy_ca = Arc::new(Ca::ephemeral().unwrap());
    let proxy_ca_der = proxy_ca.ca_cert_der();
    let ctx = Arc::new(
        ProxyCtx::new(proxy_ca, policy(&["host.test:*"]))
            .unwrap()
            .with_upstream(upstream_cfg)
            .with_resolver(Box::new(|_| Ok(vec![IpAddr::from([127, 0, 0, 1])])))
            .with_injections(injections)
            .with_redactions(
                needles
                    .iter()
                    .map(|n| SecretNeedle::named("test-secret", n.as_bytes().to_vec()))
                    .collect(),
            ),
    );
    let resp = through_proxy(
        ctx,
        proxy_ca_der,
        "host.test",
        "host.test",
        addr.port(),
        request,
    )
    .unwrap();
    up.join().unwrap();
    resp
}

/// The headline of the inbound backstop: a host an injection targets *reflects* the injected
/// credential in its response body; the proxy masks the value out before it reaches the cage, so
/// the agent gets the legitimate response with the secret struck out — never the plaintext.
#[test]
fn a_reflected_injected_secret_is_masked_in_the_response() {
    // the injected header is `Authorization: Bearer sbx-secret-value`; the upstream echoes the
    // value in a JSON body (body is 43 bytes; same-length masking keeps Content-Length valid).
    let resp = run_reflecting(
        vec![injection(
            "host.test:*",
            "Authorization",
            "Bearer sbx-secret-value",
        )],
        &["sbx-secret-value"],
        b"HTTP/1.1 200 OK\r\nContent-Length: 43\r\nConnection: close\r\n\r\n\
              {\"authorization\":\"Bearer sbx-secret-value\"}",
        b"GET /headers HTTP/1.1\r\nHost: host.test\r\n\r\n",
    );
    assert!(resp.contains("200"), "the response still flows: {resp:?}");
    assert!(
        !resp.contains("sbx-secret-value"),
        "the reflected secret must be masked out of the response: {resp:?}"
    );
    assert!(
        resp.contains(&"*".repeat("sbx-secret-value".len())),
        "the secret is replaced by an equal-length mask: {resp:?}"
    );
    assert!(
        resp.contains("{\"authorization\":\"Bearer "),
        "the legitimate response content around it survives: {resp:?}"
    );
}

/// The seam between the two maskers, which is why a head that never ends is refused rather than
/// relayed in pieces.
///
/// A head past [`HEAD_MAX`] relayed truncated would have everything after the cut arrive as a
/// `ToEof` body. The head's mask runs over its own bytes and the body's carry starts empty, so a
/// needle lying across the cut would be seen by neither and reach the cage in the clear — the one
/// thing masking a relayed head exists to stop. Three offsets: wholly inside what would be the
/// head, straddling the cut, and past it. The witness that the mask still works on a head this size
/// is [`a_reflected_injected_secret_is_masked_in_a_response_header`], which ends its head.
#[test]
fn a_secret_straddling_the_response_head_budget_never_reaches_the_cage() {
    const SECRET: &str = "sbx-secret-value";
    for (label, at) in [
        ("wholly inside the truncated head", HEAD_MAX - 400),
        ("straddling the cut", HEAD_MAX - SECRET.len() / 2),
        ("past the cut", HEAD_MAX + 700),
    ] {
        // One header line long enough to exhaust the budget and no blank line after it, so the
        // reader gives up where the cut falls. The echoed secret sits at `at`.
        let mut response = Vec::from(&b"HTTP/1.1 200 OK\r\nX-Echo: "[..]);
        response.resize(at, b'b');
        response.extend_from_slice(SECRET.as_bytes());
        response.resize(HEAD_MAX + 2000, b'c');
        let resp = run_reflecting(
            vec![injection(
                "host.test:*",
                "Authorization",
                "Bearer sbx-secret-value",
            )],
            &[SECRET],
            Box::leak(response.into_boxed_slice()),
            b"GET / HTTP/1.1\r\nHost: host.test\r\n\r\n",
        );
        assert!(
            !resp.contains(SECRET),
            "{label}: the reflected secret reached the cage: {:?}",
            &resp[resp.len().saturating_sub(200)..]
        );
        assert!(
            resp.contains("502") && resp.contains("upstream-head-too-large"),
            "{label}: a head that never ends is refused under its own reason: {resp:?}"
        );
    }
}

/// The masking is scoped to injection-target hosts: a response from a host with no injection is
/// streamed unmasked even with a redaction needle configured. A secret could be present there
/// only if the agent already had it (and placed it), so masking would buy nothing — and scoping
/// keeps the mutate-on-match off every unrelated lane (notably the nix cache).
#[test]
fn a_response_from_a_non_injection_host_is_not_masked() {
    let resp = run_reflecting(
        // the injection targets a DIFFERENT host than the one being requested (host.test)
        vec![injection(
            "other.test:*",
            "Authorization",
            "Bearer sbx-secret-value",
        )],
        &["sbx-secret-value"],
        b"HTTP/1.1 200 OK\r\nContent-Length: 16\r\nConnection: close\r\n\r\nsbx-secret-value",
        b"GET / HTTP/1.1\r\nHost: host.test\r\n\r\n",
    );
    assert!(
        resp.contains("sbx-secret-value"),
        "a non-injection host's response is streamed unmasked: {resp:?}"
    );
}

/// The inbound mask can only strike out bytes it can read, and a compressed body holds no verbatim
/// occurrence of anything. So the one exchange whose response will be scanned is the one that gives
/// up compression: a host an injection targets is asked for `identity`, and the client's own offer
/// does not travel beside it. Every other host keeps what the client asked for, since nothing reads
/// those bodies looking for a value.
#[test]
fn a_response_that_will_be_scanned_is_asked_for_uncompressed() {
    for target in ["host.test:*", "other.test:*"] {
        let scanned = target == "host.test:*";
        let (addr, upstream_ca, rx) = spawn_upstream_capturing(
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
        );
        let mut roots = RootCertStore::empty();
        roots.add(upstream_ca).unwrap();
        let upstream_cfg = Arc::new(client_tls(roots));
        let proxy_ca = Arc::new(Ca::ephemeral().unwrap());
        let proxy_ca_der = proxy_ca.ca_cert_der();
        let ctx = Arc::new(
            ProxyCtx::new(proxy_ca, policy(&["host.test:*"]).with_pool(false))
                .unwrap()
                .with_upstream(upstream_cfg)
                .with_resolver(Box::new(|_| Ok(vec![IpAddr::from([127, 0, 0, 1])])))
                .with_injections(vec![injection(
                    target,
                    "Authorization",
                    "Bearer sbx-secret-value",
                )])
                .with_redactions(vec![SecretNeedle::named(
                    "test-secret",
                    b"sbx-secret-value".to_vec(),
                )]),
        );
        let resp = through_proxy(
            ctx,
            proxy_ca_der,
            "host.test",
            "host.test",
            addr.port(),
            // The same offers under the spelling a server may fold onto the real header ride
            // along: stripped beside the real ones, or they reach the upstream as a `gzip`.
            b"GET /p HTTP/1.1\r\nHost: host.test\r\nAccept-Encoding: gzip, br\r\n\
              Grpc-Accept-Encoding: gzip\r\nAccept_Encoding: gzip\r\n\
              Grpc_Accept_Encoding: gzip\r\n\r\n",
        )
        .unwrap();
        assert!(resp.contains("200"), "the exchange must complete: {resp:?}");
        let head = rx
            .recv_timeout(UPSTREAM_WAIT)
            .expect("the upstream received a request")
            .to_ascii_lowercase();
        // Matched per line, because `grpc-accept-encoding: identity` contains the other header's
        // spelling as a substring and a `contains` over the whole head would accept either one
        // alone.
        let lines: Vec<&str> = head.lines().map(str::trim_end).collect();
        match scanned {
            true => {
                assert!(
                    lines.contains(&"accept-encoding: identity")
                        && lines.contains(&"grpc-accept-encoding: identity"),
                    "a response that will be scanned must be asked for uncompressed on both the \
                     HTTP coding and gRPC's own: {lines:?}"
                );
                assert!(
                    !head.contains("gzip"),
                    "and the client's own offer must not travel beside it: {head:?}"
                );
            }
            false => assert!(
                lines.contains(&"accept-encoding: gzip, br"),
                "a response nothing scans keeps the client's own offer: {lines:?}"
            ),
        }
    }
}

/// The backstop covers the response **head**, not just its body. A debug or echo endpoint that
/// mirrors request headers reflects the injected credential in a header of its own — the shape
/// this masking exists for as much as a body echo. The head is masked before it is written to
/// the client, and equal-length replacement is what keeps the framing parsed off it valid.
#[test]
fn a_reflected_injected_secret_is_masked_in_a_response_header() {
    let resp = run_reflecting(
        vec![injection(
            "host.test:*",
            "Authorization",
            "Bearer sbx-secret-value",
        )],
        &["sbx-secret-value"],
        b"HTTP/1.1 200 OK\r\nX-Echo-Authorization: Bearer sbx-secret-value\r\n\
              Content-Length: 2\r\nConnection: close\r\n\r\nok",
        b"GET /echo HTTP/1.1\r\nHost: host.test\r\n\r\n",
    );
    assert!(resp.contains("200"), "the response still flows: {resp:?}");
    assert!(
        !resp.contains("sbx-secret-value"),
        "a secret reflected in a response HEADER must be masked too: {resp:?}"
    );
    assert!(
        resp.contains(&"*".repeat("sbx-secret-value".len())),
        "the secret is replaced by an equal-length mask: {resp:?}"
    );
    assert!(
        resp.contains("X-Echo-Authorization: Bearer "),
        "the header around it survives: {resp:?}"
    );
    assert!(
        resp.ends_with("ok"),
        "the declared length still frames the body after masking: {resp:?}"
    );
}

/// The cage picks the plane its request takes and the shape of its body, so the backstop has to
/// hold for all of them: each plane masks for itself the interim heads, the final one and the body,
/// and writes the request by a different path for each way a body can travel, every one of which
/// asks for an uncompressed answer. In the clear the value sbx holds does not even leave: the
/// upstream there repeats what it was told on a TLS plane.
#[test]
fn a_repeated_credential_is_masked_however_the_request_is_sent() {
    let sized = |len: usize| format!("Content-Length: {len}\r\n\r\n{}", "b".repeat(len));
    let shapes = [
        ("GET", "\r\n".to_string()),
        ("POST", sized(4)),
        ("POST", sized(POOL_HOLD_MAX as usize + 1)),
        (
            "POST",
            "Transfer-Encoding: chunked\r\n\r\n4\r\nbbbb\r\n0\r\n\r\n".to_string(),
        ),
    ];
    for way in [Way::Tunnel, Way::Absolute, Way::Clear] {
        for (method, rest) in &shapes {
            if way == Way::Clear && rest.starts_with("Transfer-Encoding") {
                continue; // refused on that plane, which forwards no chunked body
            }
            let case = format!("{way:?}, {method} {}", rest.lines().next().unwrap());
            let (addr, upstream_ca, sent) = spawn_recording_upstream(
                way != Way::Clear,
                b"HTTP/1.1 103 Early Hints\r\nX-Interim: Bearer sbx-secret-value\r\n\r\n\
                  HTTP/1.1 200 OK\r\nX-Final: Bearer sbx-secret-value\r\nContent-Length: 23\r\n\
                  Connection: close\r\n\r\nBearer sbx-secret-value",
            );
            let port = addr.port();
            let clear = format!("http://host.test:{port}");
            let entries = ["host.test:*", &clear];
            let (ctx, proxy_ca_der) = repeating_ctx(upstream_ca, &entries, "host.test:*");
            let request = format!(
                "{method} /p HTTP/1.1\r\nHost: host.test\r\nAccept-Encoding: gzip\r\n{rest}"
            );
            let resp = way.asks(ctx, proxy_ca_der, "host.test", port, request.as_bytes());
            for masked in ["X-Interim: ", "X-Final: ", "\r\n\r\n"] {
                let masked = format!("{masked}Bearer {}", "*".repeat("sbx-secret-value".len()));
                assert!(resp.contains(&masked), "{case}: {masked:?} in {resp:?}");
            }
            assert!(!resp.contains("sbx-secret-value"), "{case}: {resp:?}");

            let sent = sent.recv_timeout(UPSTREAM_WAIT).expect("a connection");
            let sent = String::from_utf8(sent).unwrap().to_ascii_lowercase();
            let (head, _) = sent.split_once("\r\n\r\n").expect("a whole head");
            let lines: Vec<&str> = head.lines().collect();
            assert!(
                lines.contains(&"accept-encoding: identity"),
                "{case}: {lines:?}"
            );
            assert!(
                lines.contains(&"grpc-accept-encoding: identity"),
                "{case}: {lines:?}"
            );
            assert!(!head.contains("gzip"), "{case}: {lines:?}");
            let given = sent.contains("sbx-secret-value");
            assert_eq!(given, way != Way::Clear, "{case}: {lines:?}");
        }
    }
}

/// The same on a WebSocket handshake, declined or accepted: a credential held for another path of
/// the host does not refuse the upgrade, and the host can repeat it in any head it answers with, or
/// in the body of its refusal.
#[test]
fn a_repeated_credential_is_masked_in_the_answer_to_a_websocket_handshake() {
    let declined = b"HTTP/1.1 103 Early Hints\r\nX-Interim: Bearer sbx-secret-value\r\n\r\n\
        HTTP/1.1 200 OK\r\nX-Final: Bearer sbx-secret-value\r\nContent-Length: 23\r\n\r\n\
        Bearer sbx-secret-value";
    let accepted = b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\
        Connection: Upgrade\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\
        X-Final: Bearer sbx-secret-value\r\n\r\n";
    let answers: [(&'static [u8], &[&str]); 2] = [
        (declined, &["X-Interim: ", "X-Final: ", "\r\n\r\n"]),
        (accepted, &["X-Final: "]),
    ];
    for (answer, repeated) in answers {
        let (addr, upstream_ca, _up) = spawn_upstream("host.test", answer);
        let entries = ["{GET,WS} host.test:*"];
        let (ctx, proxy_ca_der) = repeating_ctx(upstream_ca, &entries, "host.test/v1/*");
        let request = b"GET /chat HTTP/1.1\r\nHost: host.test\r\nUpgrade: websocket\r\n\
            Connection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
            Sec-WebSocket-Version: 13\r\n\r\n";
        let resp = Way::Tunnel.asks(ctx, proxy_ca_der, "host.test", addr.port(), request);
        for masked in repeated {
            let masked = format!("{masked}Bearer {}", "*".repeat("sbx-secret-value".len()));
            assert!(resp.contains(&masked), "{masked:?} in {resp:?}");
        }
        assert!(!resp.contains("sbx-secret-value"), "{resp:?}");
    }
}

/// A proxy that allows `entries`, reuses its connections, and gives `Bearer sbx-secret-value` to
/// `target`, the value being one it masks.
fn repeating_ctx(
    upstream_ca: CertificateDer<'static>,
    entries: &[&str],
    target: &str,
) -> (Arc<ProxyCtx>, CertificateDer<'static>) {
    let mut roots = RootCertStore::empty();
    roots.add(upstream_ca).unwrap();
    let proxy_ca = Arc::new(Ca::ephemeral().unwrap());
    let proxy_ca_der = proxy_ca.ca_cert_der();
    let given = injection(target, "Authorization", "Bearer sbx-secret-value");
    let held = SecretNeedle::named("test-secret", b"sbx-secret-value".to_vec());
    let ctx = ProxyCtx::new(proxy_ca, policy(entries).with_pool(true))
        .unwrap()
        .with_upstream(Arc::new(client_tls(roots)))
        .with_resolver(Box::new(|_| Ok(vec![IpAddr::from([127, 0, 0, 1])])))
        .with_injections(vec![given])
        .with_redactions(vec![held]);
    (Arc::new(ctx), proxy_ca_der)
}

/// A reader that yields its data in fixed-size chunks, so a test can force a needle to straddle
/// a read boundary and prove the carry logic catches it.
struct ChunkReader {
    data: Vec<u8>,
    pos: usize,
    chunk: usize,
}

impl Read for ChunkReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.pos >= self.data.len() {
            return Ok(0);
        }
        let n = self.chunk.min(buf.len()).min(self.data.len() - self.pos);
        buf[..n].copy_from_slice(&self.data[self.pos..self.pos + n]);
        self.pos += n;
        Ok(n)
    }
}

#[test]
fn redact_in_place_masks_every_occurrence_at_equal_length() {
    let needles = vec![
        SecretNeedle::named("test-secret", b"AAA".to_vec()),
        SecretNeedle::named("test-secret", b"BB".to_vec()),
    ];
    let mut buf = b"AAA-mid-AAA-BB".to_vec();
    let before = buf.len();
    redact_in_place(&mut buf, &needles);
    assert_eq!(
        buf, b"***-mid-***-**",
        "every occurrence of every needle is masked"
    );
    assert_eq!(buf.len(), before, "masking preserves length");
}

/// Masking is left to right and NON-OVERLAPPING: the search resumes past a match, so a needle
/// never matches inside the `*` run its own occurrence produced. Pinned because the search is a
/// substring searcher rather than a hand-rolled walk, and a searcher that resumed one byte
/// later instead of one match later would keep finding the same region.
#[test]
fn redact_in_place_masks_left_to_right_without_overlapping_itself() {
    let needles = vec![SecretNeedle::named("test-secret", b"aaa".to_vec())];
    let mut buf = b"aaaaa".to_vec();
    redact_in_place(&mut buf, &needles);
    assert_eq!(
        buf, b"***aa",
        "the first match is consumed whole and the search resumes after it"
    );

    // A needle made only of the mask byte would, on a re-scanning implementation, keep matching
    // what it just wrote and never terminate.
    let stars = vec![SecretNeedle::named("test-secret", b"**".to_vec())];
    let mut buf = b"a**b**c".to_vec();
    redact_in_place(&mut buf, &stars);
    assert_eq!(buf, b"a**b**c", "masking is idempotent, and it terminates");
}

#[test]
fn redact_in_place_ignores_an_overlong_or_empty_needle() {
    let needles = vec![
        SecretNeedle::named("test-secret", b"WAYTOOLONG".to_vec()),
        SecretNeedle::named("test-secret", Vec::new()),
    ];
    let mut buf = b"short".to_vec();
    redact_in_place(&mut buf, &needles);
    assert_eq!(buf, b"short", "no match, no mutation, no panic");
}

#[test]
fn pump_redacting_masks_a_match_straddling_read_boundaries() {
    let needles = vec![SecretNeedle::named("test-secret", b"SECRET".to_vec())];
    // one byte per read forces the 6-byte needle to span six separate reads
    let mut r = ChunkReader {
        data: b"xxSECRETyy".to_vec(),
        pos: 0,
        chunk: 1,
    };
    let mut out = Vec::new();
    pump_redacting(&mut r, &mut out, &mut ResponseMask::against(&needles)).unwrap();
    assert_eq!(
        out, b"xx******yy",
        "a secret split across reads is still masked, length preserved"
    );
}

/// A value that begins another does not hide it, whichever is listed first and however the two are
/// cut by the reads: the longer one is masked whole. The cage can put the shorter there, by sending
/// the beginning of a declared secret as a credential of its own, which the proxy learns; and a
/// record cut inside the longer one keeps nothing of it.
#[test]
fn a_value_that_begins_another_does_not_hide_it() {
    let short = || SecretNeedle::named("short", b"SECRET".to_vec());
    let long = || SecretNeedle::named("long", b"SECRET-AND-MORE".to_vec());
    let sent = b"xxSECRET-AND-MORE yy SECRET zz";
    let masked = "xx*************** yy ****** zz";
    for (order, needles) in [
        ("short first", [short(), long()]),
        ("long first", [long(), short()]),
    ] {
        let mut whole = sent.to_vec();
        redact_in_place(&mut whole, &needles);
        assert_eq!(String::from_utf8_lossy(&whole), masked, "{order}");
        for chunk in 1..=sent.len() {
            let mut r = ChunkReader {
                data: sent.to_vec(),
                pos: 0,
                chunk,
            };
            let mut out = Vec::new();
            pump_redacting(&mut r, &mut out, &mut ResponseMask::against(&needles)).unwrap();
            assert_eq!(
                String::from_utf8_lossy(&out),
                masked,
                "{order}, {chunk} bytes a read"
            );
        }
        let mut cut = b"xxSECRET-AND".to_vec();
        redact_cut_record_in_place(&mut cut, &needles, "host.test");
        assert_eq!(String::from_utf8_lossy(&cut), "xx**********", "{order}");
    }
}

/// A response body crosses whole however the upstream's reads are split and interrupted, on either
/// pump and under every framing. An interrupted read moves no byte, so a pump that ended the relay
/// on one would cut the response. Retrying in the pumps is not enough: a chunked framing that loses
/// the `\r` it has read of a chunk's closing CRLF, when the read after it is interrupted, would
/// turn the cut response into a corrupted one.
#[test]
fn an_interrupted_upstream_read_neither_ends_the_relay_nor_loses_a_byte() {
    use crate::testutil::Trickle;
    let needles = vec![SecretNeedle::named("test-secret", b"SECRET".to_vec())];
    let chunked = &b"5\r\nhello\r\n3;x=1\r\nabc\r\n0\r\nT: 1\r\n\r\n"[..];
    for (kind, wire) in [
        (0, chunked),
        (1, &b"hello world"[..]),
        (2, &b"to the end"[..]),
    ] {
        for masks in [false, true] {
            for every in 1..=3usize {
                for capacity in [1, 2, 64] {
                    let framing = match kind {
                        0 => BodyFraming::Chunked,
                        1 => BodyFraming::Length(wire.len() as u64),
                        _ => BodyFraming::ToEof,
                    };
                    let interrupts: Vec<bool> = (0..every).map(|i| i + 1 == every).collect();
                    let mut up = BufReader::with_capacity(
                        capacity,
                        Trickle::new(wire, vec![1, 2, 3], interrupts),
                    );
                    let mut out = Vec::new();
                    let down = Arc::new(AtomicU64::new(0));
                    let mut mask = masks.then(|| ResponseMask::against(&needles));
                    let relayed = relay_response_body(
                        &mut up,
                        &mut out,
                        &framing,
                        &down,
                        None,
                        mask.as_mut(),
                    )
                    .unwrap_or_else(|e| {
                        panic!("an interrupted read ended the relay (framing {kind}): {e}")
                    });
                    let case = format!(
                        "framing {kind}, masking {masks}, every {every}, buffer {capacity}"
                    );
                    assert_eq!(
                        String::from_utf8_lossy(&out),
                        String::from_utf8_lossy(wire),
                        "{case}"
                    );
                    assert_eq!(relayed.ended_as_framed, kind != 2, "{case}");
                    assert_eq!(down.load(Ordering::Relaxed), wire.len() as u64, "{case}");
                }
            }
        }
    }
}

/// One of `parts` per read, as a streaming API's events arrive.
struct Events {
    parts: Vec<Vec<u8>>,
    at: usize,
}

impl Read for Events {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let Some(part) = self.parts.get(self.at) else {
            return Ok(0);
        };
        self.at += 1;
        buf[..part.len()].copy_from_slice(part);
        Ok(part.len())
    }
}

/// Every `write` a relay makes, kept whole: what the cage's socket sees, and when.
#[derive(Default)]
struct PerWrite(Vec<Vec<u8>>);

impl Write for PerWrite {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if !buf.is_empty() {
            self.0.push(buf.to_vec());
        }
        Ok(buf.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// A state holding one declared credential for `upstream.test`, whose value is `value`.
fn declared(value: &str) -> super::inject::CredentialSet {
    super::inject::CredentialSet {
        injections: vec![injection(
            "upstream.test:*",
            "Authorization",
            &format!("Bearer {value}"),
        )],
        needles: vec![SecretNeedle::named("declared", value.as_bytes().to_vec())],
    }
}

/// [`declared`], as the live state of a proxy.
fn holding(value: &str) -> Arc<Credentials> {
    let set = declared(value);
    Arc::new(Credentials::new(
        set.injections,
        set.needles,
        crate::sandbox::redact::MIN_LEN_DEFAULT,
        Vec::new(),
    ))
}

/// A credential's value is searched for once another has replaced it, and its successor as soon as
/// it is installed. On every plane a request that began under the first has both masked in its
/// answer, in the head and in the body; so has the next one, which began under the second; and a
/// request carrying the first is refused still.
///
/// The successor is installed by the supervisor's resolver, so after the first request took its
/// state and before its answer.
#[test]
fn a_replaced_value_is_masked_and_refused_still_and_its_successor_at_once() {
    const ANSWER: &[u8] = b"HTTP/1.1 200 OK\r\nX-Echo: declared-value-1, declared-value-2\r\n\
        Content-Length: 34\r\nConnection: close\r\n\r\ndeclared-value-1, declared-value-2";
    for way in [Way::Tunnel, Way::Absolute, Way::Clear] {
        let (ports, upstream_ca) = match way {
            Way::Clear => {
                let port = || spawn_plain_upstream(ANSWER).0.port();
                ([port(), port()], None)
            }
            _ => {
                let (addr, ca, _) = spawn_keepalive_upstream(ANSWER);
                ([addr.port(); 2], Some(ca))
            }
        };
        let mut roots = RootCertStore::empty();
        if let Some(ca) = upstream_ca {
            roots.add(ca).unwrap();
        }
        let open = ports.map(|port| format!("http://upstream.test:{port}"));
        let live = holding("declared-value-1");
        let (installs, first) = (Arc::clone(&live), std::sync::atomic::AtomicBool::new(true));
        let proxy_ca = Arc::new(Ca::ephemeral().unwrap());
        let ca_der = proxy_ca.ca_cert_der();
        let entries = ["upstream.test:*", &open[0], &open[1]];
        let ctx = ProxyCtx::new(proxy_ca, policy(&entries))
            .unwrap()
            .with_upstream(Arc::new(client_tls(roots)))
            .with_shared_credentials(Arc::clone(&live))
            .with_resolver(Box::new(move |_| {
                if first.swap(false, Ordering::SeqCst) {
                    installs.replace(declared("declared-value-2"));
                }
                Ok(vec![IpAddr::from([127, 0, 0, 1])])
            }));
        let ctx = Arc::new(ctx);
        let asks = |port: u16, carrying: &str| {
            let request = format!(
                "GET /echo HTTP/1.1\r\nHost: upstream.test:{port}\r\n{carrying}Connection: close\r\n\r\n"
            );
            way.asks(
                Arc::clone(&ctx),
                ca_der.clone(),
                "upstream.test",
                port,
                request.as_bytes(),
            )
        };

        let masked = format!("{0}, {0}", "*".repeat("declared-value-1".len()));
        for (port, began) in ports.into_iter().zip(["the first", "the second"]) {
            let answer = asks(port, "");
            assert!(
                answer.contains(&format!("X-Echo: {masked}\r\n")),
                "{way:?}, a request begun under {began} value, its head: {answer:?}"
            );
            assert!(
                answer.ends_with(&format!("\r\n\r\n{masked}")),
                "{way:?}, a request begun under {began} value, its body: {answer:?}"
            );
        }
        let answer = asks(ports[0], "X-Try: declared-value-1\r\n");
        assert!(
            answer.contains("outbound-secret"),
            "{way:?}: the replaced value leaves the cage: {answer:?}"
        );
    }
}

/// A response that runs past a re-resolution is masked against the value it installs, from the next
/// read on. The value is much longer than any searched for before it, and most of it comes in the
/// read before its end, so what is held back between two reads has to follow.
#[test]
fn a_running_response_is_masked_against_a_value_declared_since() {
    const LONGER: &str = "a-declared-value-that-is-much-longer-than-the-first";

    /// A response whose second part comes once `live` has been given its next value.
    struct Refreshed {
        live: Arc<Credentials>,
        parts: Events,
    }
    impl Read for Refreshed {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if self.parts.at == 1 {
                self.live.replace(declared(LONGER));
            }
            self.parts.read(buf)
        }
    }

    let live = holding("short-one");
    let mut mask = ResponseMask::of(&live, &live.snapshot(), "upstream.test").unwrap();
    let mut response = Refreshed {
        live,
        parts: Events {
            parts: vec![
                b"first: short-one; ".to_vec(),
                format!("then: {}", &LONGER[..45]).into_bytes(),
                format!("{}, short-one", &LONGER[45..]).into_bytes(),
            ],
            at: 0,
        },
    };
    let mut out = Vec::new();
    pump_redacting(&mut response, &mut out, &mut mask).unwrap();
    assert_eq!(
        String::from_utf8_lossy(&out),
        format!(
            "first: *********; then: {}, *********",
            "*".repeat(LONGER.len())
        )
    );
}

/// A streaming response to a credential-injected host reaches the cage event by event, exactly as it
/// would with no secret to mask.
///
/// The scan has to hold bytes back or a secret split across two reads escapes it; what it holds is
/// the line still open. A server-sent event ends `\n\n`, which no credential contains, so nothing
/// is held and no event waits for the next one. This is the response a streaming completion arrives
/// as, and the host it arrives from is the one with the injected key.
///
/// Teeth: holding a fixed `max_needle_len - 1` bytes instead delivers the first event one byte at a
/// time as later events arrive, so the writes stop matching the events and stop matching the control.
#[test]
fn a_streaming_response_is_not_held_back_by_the_secret_scan() {
    // A credential of the length an API key actually has, so the fixed-carry behaviour this guards
    // against would hold back 50 bytes: more than a whole event.
    let key = b"sk-proj-0123456789abcdef0123456789abcdef0123456789a".to_vec();
    let events: Vec<Vec<u8>> = vec![
        b"data: {\"delta\":\"Hello\"}\n\n".to_vec(),
        [
            b"data: {\"echo\":\"".as_slice(),
            &key,
            b"\"}\n\n".as_slice(),
        ]
        .concat(),
        b"data: [DONE]\n\n".to_vec(),
    ];

    let mut relayed = PerWrite::default();
    pump_redacting(
        &mut Events {
            parts: events.clone(),
            at: 0,
        },
        &mut relayed,
        &mut ResponseMask::against(&[SecretNeedle::named("api_key", key.clone())]),
    )
    .unwrap();

    let mut control = PerWrite::default();
    pump_redacting(
        &mut Events {
            parts: events.clone(),
            at: 0,
        },
        &mut control,
        &mut ResponseMask::against(&[]),
    )
    .unwrap();

    assert_eq!(
        relayed.0.len(),
        control.0.len(),
        "the scan must not change how many pieces the stream arrives in: {:?}",
        relayed
            .0
            .iter()
            .map(|w| String::from_utf8_lossy(w))
            .collect::<Vec<_>>()
    );
    assert_eq!(
        relayed.0[0], events[0],
        "the first event leaves whole, without waiting for the second"
    );
    assert_eq!(
        relayed.0[2], events[2],
        "and so does the last, which no further read follows"
    );
    // The masking still happens, on the same event, in the same write.
    let echoed = String::from_utf8_lossy(&relayed.0[1]).into_owned();
    assert!(
        echoed.contains(&"*".repeat(key.len())),
        "the reflected credential is masked in place: {echoed:?}"
    );
    assert!(
        !echoed.contains("sk-proj-"),
        "and none of it survives: {echoed:?}"
    );
    assert_eq!(
        relayed.0[1].len(),
        events[1].len(),
        "equal-length masking, so the framing the head declared still holds"
    );
}

/// How a masked response is cut into writes says nothing of the secrets it is masked for.
///
/// Each write is a TLS record on the cage's connection, whose length crosses in the clear. A cage
/// that can have a host return text it chose places a guess at a secret there, and a relay that
/// held back the bytes spelling the beginning of one would answer it in the lengths, one character
/// at a time, although the secret itself is in no response.
///
/// The same response is relayed for launches whose secrets differ: one whose secret the response
/// spells part of, one whose secret shares only its public prefix, one whose secret shares nothing,
/// and one whose secret is another length of the same order. Every read ends on a guess with no
/// line ending behind it, and the cut must be the same each time.
#[test]
fn the_pieces_a_masked_response_arrives_in_say_nothing_of_the_secrets() {
    let parts: Vec<Vec<u8>> = vec![
        b"{\"note\":\"ghp_Zk3".to_vec(),
        b"ghp_Q".to_vec(),
        b"\"}\r\n{\"note\":\"ghp_Zk3f".to_vec(),
        [b"x".repeat(200).as_slice(), b"ghp_Zk"].concat(),
        b"g".to_vec(),
    ];
    let cut = |secret: &[u8]| {
        let mut up = BufReader::new(Events {
            parts: parts.clone(),
            at: 0,
        });
        let mut out = PerWrite::default();
        relay_response_body(
            &mut up,
            &mut out,
            &BodyFraming::ToEof,
            &Arc::new(AtomicU64::new(0)),
            None,
            Some(&mut ResponseMask::against(&[SecretNeedle::named(
                "token",
                secret.to_vec(),
            )])),
        )
        .expect("the response is relayed");
        assert_eq!(
            out.0.concat(),
            parts.concat(),
            "no secret is in this response, so it crosses as it came"
        );
        out.0.iter().map(Vec::len).collect::<Vec<_>>()
    };

    let guessed = cut(b"ghp_Zk3f9wQ2m7Tn5Rb8Yc1Xd6Ve4Ua0Hs3Gj2");
    for (secret, why) in [
        (
            b"ghp_Qk3f9wQ2m7Tn5Rb8Yc1Xd6Ve4Ua0Hs3Gj2".as_slice(),
            "a secret that shares only its public prefix with the guess",
        ),
        (
            b"0123456789abcdef0123456789abcdef012345",
            "a secret that shares nothing with it",
        ),
        (
            b"ghp_Zk3f9wQ2m7Tn5Rb8Yc1Xd6Ve4Ua0Hs3Gj2pL9",
            "a longer secret of the same order of size",
        ),
    ] {
        assert_eq!(cut(secret), guessed, "{why}");
    }
}

/// A secret is masked wherever a read cuts it, whether it is one line, as a credential is, or spans
/// several, which a needle's type allows.
#[test]
fn a_secret_is_masked_wherever_a_read_cuts_it() {
    for secret in [
        b"tok-0123456789".as_slice(),
        b"tok-01\n23456789",
        b"tok-01\r\n3456789",
    ] {
        let body = [b"a line\r\nkey=".as_slice(), secret, b" and more\n"].concat();
        let masked = [
            b"a line\r\nkey=".as_slice(),
            &b"*".repeat(secret.len()),
            b" and more\n",
        ]
        .concat();
        for at in 1..body.len() {
            let mut out = Vec::new();
            pump_redacting(
                &mut Events {
                    parts: vec![body[..at].to_vec(), body[at..].to_vec()],
                    at: 0,
                },
                &mut out,
                &mut ResponseMask::against(&[SecretNeedle::named("token", secret.to_vec())]),
            )
            .unwrap();
            assert_eq!(
                String::from_utf8_lossy(&out),
                String::from_utf8_lossy(&masked),
                "cut at byte {at}"
            );
        }
    }
}

/// The beginning of a needle a tail spells, checked against the definition it implements rather
/// than against itself.
///
/// [`SecretNeedle::prefix_suffix_len`] walks a failure table where the definition tries every
/// candidate length; the two agree on every pair below, self-similar needles included, which are
/// exactly the shapes a table gets wrong when its fallbacks are off by one. The needle's value is
/// chosen by whoever holds the credential, so a shape that answers wrongly is a shape that either
/// leaves the beginning of a secret in a record or masks what is no part of one.
#[test]
fn the_begun_needle_agrees_with_its_own_definition() {
    /// The definition: the longest proper prefix of `pattern` that ends `window`.
    fn naive(window: &[u8], pattern: &[u8]) -> usize {
        (1..pattern.len())
            .rev()
            .find(|&k| k <= window.len() && window[window.len() - k..] == pattern[..k])
            .unwrap_or(0)
    }

    let patterns: [&[u8]; 7] = [
        b"SECRET",
        b"a",
        b"aa",
        b"aaaaaaaa",
        b"ababab",
        b"aabaabaaa",
        b"sk-proj-0123456789abcdef",
    ];
    let windows: [&[u8]; 12] = [
        b"",
        b"a",
        b"aaaaaaa",
        b"aaaaaaaaaaaaaaaa",
        b"xxaaaaaaa",
        b"ababababa",
        b"xxabab",
        b"aabaabaa",
        b"aabaabaabaabaa",
        b"data: {\"delta\":\"Hello\"}\n\n",
        b"xxSEC",
        b"nothing here at all",
    ];
    for pattern in patterns {
        let needle = SecretNeedle::named("n", pattern.to_vec());
        for window in windows {
            assert_eq!(
                needle.prefix_suffix_len(window),
                naive(window, pattern),
                "pattern {:?} window {:?}",
                String::from_utf8_lossy(pattern),
                String::from_utf8_lossy(window)
            );
        }
    }
}

/// What a record cut short may still hold of a secret, stated on its own: the tail that spells the
/// start of a needle, and nothing else.
#[test]
fn only_a_tail_that_begins_a_needle_is_what_a_cut_left_of_it() {
    let needles = vec![
        SecretNeedle::named("a", b"SECRET".to_vec()),
        SecretNeedle::named("b", b"tok-abcdef".to_vec()),
    ];
    for (window, begun, why) in [
        (
            b"data: hello\n\n".as_slice(),
            0,
            "ordinary bytes begin no needle",
        ),
        (
            b"xxSEC",
            3,
            "a needle the cut went through leaves its beginning",
        ),
        (
            b"xxtok-",
            4,
            "the longest suffix that begins one, over every needle",
        ),
        (
            b"xxSECRET",
            0,
            "a needle already whole was masked, so nothing is left of it",
        ),
        (b"", 0, "an empty window holds nothing"),
    ] {
        assert_eq!(needle_prefix_suffix(window, &needles), begun, "{why}");
    }
    assert_eq!(
        needle_prefix_suffix(b"xxSEC", &[]),
        0,
        "with no needles there is nothing a tail could begin"
    );
}

/// A response cut by a failing connection gives the client all that was read of it, masked, whether
/// or not a secret is scanned for.
#[test]
fn a_response_cut_by_an_error_is_delivered_up_to_it_masked() {
    struct Reset(ChunkReader);
    impl Read for Reset {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            match self.0.read(buf)? {
                0 => Err(io::ErrorKind::ConnectionReset.into()),
                n => Ok(n),
            }
        }
    }
    let cut = || {
        Reset(ChunkReader {
            data: b"one line\nand SECRET, unended".to_vec(),
            pos: 0,
            chunk: 5,
        })
    };
    let needles = [SecretNeedle::named("test-secret", b"SECRET".to_vec())];
    let (mut masked, mut plain) = (Vec::new(), Vec::new());
    let ended = pump_redacting(
        &mut cut(),
        &mut masked,
        &mut ResponseMask::against(&needles),
    )
    .map_err(|e| e.kind());
    assert_eq!(ended, Err(io::ErrorKind::ConnectionReset));
    assert_eq!(masked, b"one line\nand ******, unended");
    pump_to_eof(&mut cut(), &mut plain).expect_err("the same error");
    assert_eq!(plain.len(), masked.len());
}

#[test]
fn pump_redacting_passes_clean_bytes_through_unchanged() {
    let needles = vec![SecretNeedle::named("test-secret", b"SECRET".to_vec())];
    let mut r = ChunkReader {
        data: b"nothing to see here".to_vec(),
        pos: 0,
        chunk: 4,
    };
    let mut out = Vec::new();
    pump_redacting(&mut r, &mut out, &mut ResponseMask::against(&needles)).unwrap();
    assert_eq!(
        out, b"nothing to see here",
        "a stream without a secret is untouched"
    );
}

// ---- L4 (`tcp://`) raw splice -------------------------------------------------

/// A raw TCP echo "upstream" for the splice tests: it accepts one connection and echoes every
/// byte back until the peer closes its write half, then exits. Returns its loopback address.
fn spawn_raw_echo() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    thread::spawn(move || {
        if let Some(sock) = accept_one(&listener) {
            let _ = io::copy(&mut &sock, &mut &sock);
        }
    });
    addr
}

/// A [`ProxyCtx`] whose resolver maps every name to loopback (so a `tcp://` rule reaches a local
/// echo upstream), with the given allow entries.
fn loopback_ctx(allow: &[&str]) -> Arc<ProxyCtx> {
    let ca = Arc::new(Ca::ephemeral().unwrap());
    Arc::new(
        ProxyCtx::new(ca, policy(allow))
            .unwrap()
            .with_resolver(Box::new(|_h| Ok(vec!["127.0.0.1".parse().unwrap()]))),
    )
}

/// Drive a raw (non-HTTP) payload through the proxy over a fresh UDS: CONNECT, expect `200`, then
/// send `payload`, half-close, and read the echoed bytes back. Proves the L4 splice carries an
/// arbitrary byte stream end-to-end — the headline mechanism.
fn through_proxy_raw(
    ctx: Arc<ProxyCtx>,
    connect_host: &str,
    connect_port: u16,
    payload: &[u8],
) -> io::Result<Vec<u8>> {
    let _settle = super::events::Settle(ctx.events.clone());
    let (_dir, path) = serving(ctx);
    let mut sock = open_raw_tunnel(&path, connect_host, connect_port)?;
    sock.write_all(payload)?;
    sock.shutdown(std::net::Shutdown::Write)?;
    let mut resp = Vec::new();
    sock.read_to_end(&mut resp)?;
    Ok(resp)
}

/// Connect and read just the CONNECT-stage reply (a `200`, or a pre-tunnel refusal), for the
/// cases the proxy refuses before accepting the tunnel.
fn splice_connect_reply(ctx: Arc<ProxyCtx>, connect_host: &str, connect_port: u16) -> String {
    let _settle = super::events::Settle(ctx.events.clone());
    let (_dir, path) = serving(ctx);
    let mut sock = connect_to(&path);
    write!(
        sock,
        "CONNECT {connect_host}:{connect_port} HTTP/1.1\r\n\r\n"
    )
    .unwrap();
    sock.flush().unwrap();
    read_head_until_blank(&mut sock).unwrap()
}

#[test]
fn a_tcp_rule_splices_a_raw_stream_end_to_end() {
    let echo = spawn_raw_echo();
    let ctx = loopback_ctx(&[&format!("tcp://splice.test:{}", echo.port())]);
    let resp = through_proxy_raw(ctx, "splice.test", echo.port(), b"PING-OVER-RAW-L4").unwrap();
    assert_eq!(
        resp, b"PING-OVER-RAW-L4",
        "the raw payload must round-trip through the splice uninspected"
    );
}

/// A raw tunnel nothing crosses for longer than the launch gives one read stays open: an
/// interactive session or a database connection is idle most of the time.
#[test]
fn a_raw_tunnel_left_idle_stays_open() {
    let echo = spawn_raw_echo();
    let rule = format!("tcp://splice.test:{}", echo.port());
    // It bounds the opening of the tunnel too, which a machine that holds the process back delays.
    let given = Duration::from_secs(5);
    let ctx = ProxyCtx::new(Arc::new(Ca::ephemeral().unwrap()), policy(&[&rule]))
        .unwrap()
        .with_resolver(Box::new(|_| Ok(vec![IpAddr::from([127, 0, 0, 1])])))
        .with_timeout(given);
    let (_dir, path) = serving(Arc::new(ctx));
    let mut sock = open_raw_tunnel(&path, "splice.test", echo.port()).unwrap();
    let mut echoes = |said: &[u8; 4]| {
        sock.write_all(said)?;
        let mut heard = [0; 4];
        sock.read_exact(&mut heard).map(|()| heard)
    };
    assert_eq!(echoes(b"ping").unwrap(), *b"ping");
    thread::sleep(given + Duration::from_secs(1));
    assert_eq!(echoes(b"pong").unwrap(), *b"pong");
}

#[test]
fn an_ip_literal_connect_splices_with_no_sni() {
    // A raw splice needs no SNI, so an IP-literal CONNECT target is accepted when a `tcp://` Ip
    // rule names it — unlike the inspected path, which refuses an IP literal.
    let echo = spawn_raw_echo();
    let ctx = loopback_ctx(&[&format!("tcp://127.0.0.1:{}", echo.port())]);
    let resp = through_proxy_raw(ctx, "127.0.0.1", echo.port(), b"RAW-TO-IP").unwrap();
    assert_eq!(resp, b"RAW-TO-IP");
}

#[test]
fn an_ip_literal_target_without_a_tcp_rule_is_refused_and_logged_blocked() {
    use crate::sandbox::control::{LOG_RING_CAP, LogRing, LogVerdict};
    // With no `tcp://` rule the inspected L7 path refuses an IP-literal CONNECT pre-tunnel; the
    // attempt is logged (host = the IP the agent tried) as a block — a "what is it reaching for"
    // record the stats bucketing never captured.
    let log = Arc::new(LogRing::new(LOG_RING_CAP));
    let ctx = Arc::new(
        ProxyCtx::new(Arc::new(Ca::ephemeral().unwrap()), policy(&["host.test:*"]))
            .unwrap()
            .with_events(crate::sandbox::proxy::events::for_log(log.clone(), None))
            .unwrap(),
    );
    let reply = splice_connect_reply(ctx, "127.0.0.1", 443);
    assert!(reply.contains("ip-literal"), "{reply:?}");
    let events = log.snapshot(None, None, false).events;
    assert_eq!(events.len(), 1, "one event: {events:?}");
    assert_eq!(events[0].verdict, LogVerdict::Blocked);
    assert_eq!(events[0].reason, "ip-literal");
    assert_eq!(events[0].host, "127.0.0.1");
    assert_eq!(events[0].port, 443);
    assert_eq!(events[0].method, None, "pre-tunnel: no method/path");
}

#[test]
fn an_unroutable_non_connect_request_is_refused_and_logged() {
    use crate::sandbox::control::{LOG_RING_CAP, LogRing, LogVerdict};
    // A non-CONNECT request that is NOT a routable `http://` absolute-form (here a bare
    // origin-form `GET /secret`, which carries no host to route) still hits the `method-not-allowed`
    // branch — an `http://` absolute-form is handled by the cleartext path, but this is neither.
    // It is refused, and logged (host blank, method + raw target) as the "what is the agent trying
    // to do" signal it is.
    let log = Arc::new(LogRing::new(LOG_RING_CAP));
    let ctx = Arc::new(
        ProxyCtx::new(Arc::new(Ca::ephemeral().unwrap()), policy(&["host.test:*"]))
            .unwrap()
            .with_events(crate::sandbox::proxy::events::for_log(log.clone(), None))
            .unwrap(),
    );
    let dir = TmpDir::new();
    let path = dir.join("proxy.sock");
    let listener = UnixListener::bind(&path).unwrap();
    let reported = ctx.events.clone().unwrap();
    thread::spawn(move || {
        let _ = serve(
            listener,
            ctx,
            std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
        );
    });
    let mut sock = connect_to(&path);
    sock.write_all(b"GET /secret HTTP/1.1\r\nHost: host.test\r\n\r\n")
        .unwrap();
    sock.flush().unwrap();
    let reply = read_head_until_blank(&mut sock).unwrap();
    assert!(reply.contains("method-not-allowed"), "{reply:?}");
    reported.flush();
    let events = log.snapshot(None, None, false).events;
    assert_eq!(events.len(), 1, "one event: {events:?}");
    assert_eq!(events[0].verdict, LogVerdict::Blocked);
    assert_eq!(events[0].reason, "method-not-allowed");
    assert_eq!(
        events[0].host, "",
        "no clean host for a bare origin-form request"
    );
    assert_eq!(events[0].method.as_deref(), Some("GET"));
    assert_eq!(events[0].path.as_deref(), Some("/secret"));
}

#[test]
fn a_splice_to_a_private_address_is_ssrf_blocked_unless_the_rule_names_it() {
    // A `*.corp` subdomain rule does not name an exact host, so the SSRF guard refuses the
    // loopback (private) address it resolves to — a raw splice is still SSRF-guarded.
    let echo = spawn_raw_echo();
    let ctx = loopback_ctx(&[&format!("tcp://*.corp:{}", echo.port())]);
    let reply = splice_connect_reply(ctx, "db.corp", echo.port());
    assert!(
        reply.contains("403") && reply.contains("ssrf-blocked"),
        "a subdomain-ruled splice to a private address must be SSRF-blocked, got: {reply:?}"
    );
}

#[test]
fn the_splice_guard_counts_open_tunnels() {
    let counter = AtomicUsize::new(0);
    {
        let g1 = SpliceGuard::new(&counter);
        assert_eq!(g1.count(), 1);
        let g2 = SpliceGuard::new(&counter);
        assert_eq!(g2.count(), 2);
        assert_eq!(counter.load(Ordering::SeqCst), 2);
    }
    assert_eq!(
        counter.load(Ordering::SeqCst),
        0,
        "both guards released their slot on drop"
    );
}

/// A raw tunnel past the cap is refused with its own reason and never reaches an upstream, while
/// the last slot still opens one. A destination reserved for other programs is refused as reserved
/// even then: the reservation is read before a slot is asked for.
#[test]
fn a_raw_tunnel_over_the_cap_is_refused_and_a_reserved_one_never_asks_for_a_slot() {
    use super::splice::MAX_CONCURRENT_SPLICES;
    let echo = spawn_raw_echo();
    let ctx = loopback_ctx(&[&format!("tcp://splice.test:{}", echo.port())]);
    ctx.splices.store(MAX_CONCURRENT_SPLICES, Ordering::SeqCst);
    let reply = splice_connect_reply(Arc::clone(&ctx), "splice.test", echo.port());
    assert!(
        reply.contains(" 503 ") && reply.contains("splice-cap"),
        "{reply:?}"
    );

    // The echo server takes one connection, so this also says the refusal above opened none.
    let ctx = loopback_ctx(&[&format!("tcp://splice.test:{}", echo.port())]);
    ctx.splices
        .store(MAX_CONCURRENT_SPLICES - 1, Ordering::SeqCst);
    let echoed = through_proxy_raw(ctx, "splice.test", echo.port(), b"LAST-SLOT").unwrap();
    assert_eq!(echoed, b"LAST-SLOT");

    let (ctx, _) = reserving_ctx(
        &["tcp://locked.host.test:22"],
        &["tcp://locked.host.test:22"],
    );
    ctx.splices.store(MAX_CONCURRENT_SPLICES, Ordering::SeqCst);
    let reply = splice_connect_reply(ctx, "locked.host.test", 22);
    assert!(
        reply.contains(" 403 ") && reply.contains("by-mismatch"),
        "{reply:?}"
    );
}

// ── Traffic capture (`[network] capture`) ─────────────────────────────────────────────────────

/// A capturing proxy, allowing `upstream.test` and capturing at `level`, with the store it files
/// its captures into.
#[cfg(test)]
fn capturing_ctx(
    proxy_ca: Arc<Ca>,
    upstream_cfg: Arc<ClientConfig>,
    log: Arc<crate::sandbox::control::LogRing>,
    level: crate::sandbox::control::CaptureLevel,
    body_kb: u64,
    injections: Vec<HeaderInjection>,
    redactions: Vec<SecretNeedle>,
) -> (Arc<ProxyCtx>, Arc<crate::sandbox::control::CaptureRing>) {
    let ctx = ProxyCtx::new(proxy_ca, policy(&["upstream.test:*"]))
        .unwrap()
        .with_upstream(upstream_cfg)
        .with_injections(injections)
        .with_redactions(redactions);
    capturing(ctx, log, level, body_kb)
}

/// `ctx` capturing at `level`, every host resolved to loopback, with the store it files its
/// captures into.
fn capturing(
    ctx: ProxyCtx,
    log: Arc<crate::sandbox::control::LogRing>,
    level: crate::sandbox::control::CaptureLevel,
    body_kb: u64,
) -> (Arc<ProxyCtx>, Arc<crate::sandbox::control::CaptureRing>) {
    use crate::sandbox::control::{CaptureCaps, CaptureRing};
    let store = Arc::new(CaptureRing::new(CaptureCaps::new(level, body_kb)));
    let ctx = ctx
        .with_events(crate::sandbox::proxy::events::for_capture(
            log,
            Arc::clone(&store),
        ))
        .unwrap()
        .with_resolver(Box::new(|_| Ok(vec![IpAddr::from([127, 0, 0, 1])])));
    (Arc::new(ctx), store)
}

/// The captured exchange for the single event in `log`, read back the way the control socket
/// serves it (through the store `ctx` files into).
///
/// Waits for it: the capture is filed when the proxy's connection handler returns, which happens
/// on the proxy thread *after* the client has read the last byte — so a test that reads the
/// response and looks immediately would race the filing. This is the same ordering a live
/// `sbx net logs` sees (an exchange in flight simply has no traffic yet), so waiting is the
/// honest synchronization, not a workaround for a product race.
#[cfg(test)]
fn one_capture(
    ctx: &ProxyCtx,
    ring: &crate::sandbox::control::CaptureRing,
    log: &crate::sandbox::control::LogRing,
) -> crate::sandbox::control::Capture {
    // The decision was reported before the request was forwarded, so it is applied once what was
    // reported so far is.
    ctx.events.as_ref().expect("a reporting ctx").flush();
    let events = log.snapshot(None, None, false).events;
    assert_eq!(events.len(), 1, "one event expected: {events:?}");
    let deadline = std::time::Instant::now() + UPSTREAM_WAIT;
    loop {
        if let Some(cap) = ring.get(&[events[0].seq]).0.into_iter().next() {
            return cap;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "the exchange's capture was never filed"
        );
        thread::sleep(Duration::from_millis(10));
    }
}

/// End to end: `[network] websocket_secret` decides whether a frame carrying a configured secret
/// leaves the cage — `warn` relays it, `block` stops it at the proxy.
///
/// Asserted on what the **upstream** received rather than on what came back, so what is measured is
/// the outbound relay itself. The comparison is against the frame as it goes on the wire, mask and
/// all: the plaintext appears nowhere in those bytes, so matching the whole frame is what shows the
/// posture acted on the payload it decoded rather than on a chance byte sequence.
///
/// Teeth: both postures run the same tunnel in one loop, so `block` cannot pass by refusing
/// everything — the `warn` pass beside it requires the frame to cross when the posture allows it.
#[test]
fn a_secret_leaving_through_a_websocket_crosses_or_not_by_the_configured_posture() {
    use crate::allowlist::WebsocketSecret;
    const LEAK: &[u8] = br#"{"send":"SECRET-VALUE-0123456789"}"#;
    let sent = ws_frame(0x1, LEAK, Some(CAGE_MASK));
    let received = tunnel_carrying(WebsocketSecret::Warn, &sent);
    assert!(received == sent, "`warn` relays the frame: {received:?}");
    let received = tunnel_carrying(WebsocketSecret::Block, &sent);
    assert!(received.is_empty(), "`block` relays nothing: {received:?}");
}

/// The same posture decides once the frame reader has lost its place: past that, a secret would
/// cross unseen, so `block` ends the tunnel where `warn` relays it, and both say so. The run is a
/// process of its own, whose error stream is read for that warning.
#[test]
fn a_websocket_the_frame_reader_lost_goes_on_or_not_by_the_configured_posture() {
    let ran = crate::testutil::run_alone(concat!(
        module_path!(),
        "::a_websocket_carrying_a_frame_the_reader_cannot_follow"
    ));
    assert!(ran.ended_well(), "{}{}", ran.stdout, ran.stderr);
    let warned = "the WebSocket frame decoder for `upstream.test` lost the framing on the \
                  cage → upstream direction";
    let told = ran.stderr.matches(warned).count();
    assert_eq!(told, 2, "once for each tunnel: {}", ran.stderr);
}

/// What [`a_websocket_the_frame_reader_lost_goes_on_or_not_by_the_configured_posture`] runs alone.
/// The frame is marked compressed on a tunnel where no compression was agreed, and carries no
/// secret: losing the reader is the only reason to stop it.
#[test]
#[ignore = "run alone, by the test that reads what it warns"]
fn a_websocket_carrying_a_frame_the_reader_cannot_follow() {
    use crate::allowlist::WebsocketSecret;
    crate::testutil::when_run_alone(|_| {
        let mut sent = ws_frame(0x1, br#"{"send":"nothing"}"#, Some(CAGE_MASK));
        sent[0] |= 0x40;
        let received = tunnel_carrying(WebsocketSecret::Warn, &sent);
        assert!(received == sent, "`warn` relays the frame: {received:?}");
        let received = tunnel_carrying(WebsocketSecret::Block, &sent);
        assert!(received.is_empty(), "`block` relays nothing: {received:?}");
        Ok(())
    });
}

/// What the upstream of a WebSocket receives when the cage sends `frame` through it under
/// `posture`, with one secret configured.
fn tunnel_carrying(posture: crate::allowlist::WebsocketSecret, frame: &[u8]) -> Vec<u8> {
    let (addr, upstream_ca, got) = spawn_listening_ws_upstream();
    let mut roots = RootCertStore::empty();
    roots.add(upstream_ca).unwrap();
    let proxy_ca = Arc::new(Ca::ephemeral().unwrap());
    let proxy_ca_der = proxy_ca.ca_cert_der();
    let ctx = Arc::new(
        ProxyCtx::new(
            proxy_ca,
            policy(&["{WS} upstream.test:*"]).with_websocket_secret(posture),
        )
        .unwrap()
        .with_upstream(Arc::new(client_tls(roots)))
        .with_redactions(vec![SecretNeedle::named(
            "demo-token",
            b"SECRET-VALUE-0123456789".to_vec(),
        )])
        .with_resolver(Box::new(|_| Ok(vec![IpAddr::from([127, 0, 0, 1])]))),
    );
    ws_send_from_cage(ctx, proxy_ca_der, "upstream.test", addr.port(), frame, got)
}

/// End to end: an upstream that reflects a configured secret inside a WebSocket frame is
/// reported on the tunnel's own log event — and the cage still receives the frame byte for byte.
///
/// Both halves matter. The report is the whole feature: an open tunnel is relayed exactly, so
/// unlike the two HTTP tripwires nothing is refused or masked, and telling the user is the only
/// outcome there is. The byte-identical relay is what proves the tripwire is an observer: a
/// tripwire that perturbed the stream would break the very protocol it is watching.
///
/// Teeth: this ctx captures NOTHING. The scan must not ride on `[network] capture`, which is a
/// debugging convenience a user turns on and off — a security check that followed it would be
/// absent exactly when it was needed. And `block` changes nothing on the way back: what it stops is
/// a secret leaving, and closing the tunnel here would only lose the frame.
#[test]
fn a_secret_reflected_into_a_websocket_frame_is_reported_on_its_event() {
    use crate::allowlist::WebsocketSecret;
    reports_a_reflected_secret(0, WebsocketSecret::Warn);
    reports_a_reflected_secret(0, WebsocketSecret::Block);
}

/// The same report for a tunnel whose opening has left the log: what the proxy logged since then
/// has taken its place there, and the sighting brings the exchange back.
#[test]
fn a_secret_crossing_a_websocket_the_log_no_longer_lists_is_reported_on_its_event() {
    reports_a_reflected_secret(5, crate::allowlist::WebsocketSecret::Warn);
}

/// What the two tests above assert, `since` requests having been logged between the tunnel's
/// opening and the frame, in a log that keeps two, under `posture`.
#[cfg(test)]
fn reports_a_reflected_secret(since: usize, posture: crate::allowlist::WebsocketSecret) {
    use crate::sandbox::control::{LogRing, LogVerdict, Proto, SecretWay};
    const LEAK: &[u8] = br#"{"echo":"SECRET-VALUE-0123456789"}"#;
    let (hand, handed) = std::sync::mpsc::channel::<Arc<ProxyCtx>>();
    let (addr, upstream_ca, up) = spawn_leaking_ws_upstream(LEAK, move || {
        let ctx = handed.recv().expect("the proxy's context");
        for _ in 0..since {
            ctx.push_log(
                Proto::Https,
                "other.test",
                443,
                Some("GET"),
                Some("/"),
                LogVerdict::Allow,
                "allowed",
            );
        }
    });
    let mut roots = RootCertStore::empty();
    roots.add(upstream_ca).unwrap();
    let upstream_cfg = Arc::new(client_tls(roots));
    let proxy_ca = Arc::new(Ca::ephemeral().unwrap());
    let proxy_ca_der = proxy_ca.ca_cert_der();
    let log = Arc::new(LogRing::new(2));
    let ctx = Arc::new(
        ProxyCtx::new(
            proxy_ca,
            policy(&["{WS} upstream.test:*"]).with_websocket_secret(posture),
        )
        .unwrap()
        .with_upstream(upstream_cfg)
        .with_events(crate::sandbox::proxy::events::for_log(log.clone(), None))
        .unwrap()
        .with_redactions(vec![SecretNeedle::named(
            "demo-token",
            b"SECRET-VALUE-0123456789".to_vec(),
        )])
        .with_resolver(Box::new(|_| Ok(vec![IpAddr::from([127, 0, 0, 1])]))),
    );
    hand.send(ctx.clone()).unwrap();

    let relayed =
        through_proxy_ws_frames(ctx.clone(), proxy_ca_der, "upstream.test", addr.port()).unwrap();
    up.join().unwrap();
    assert_eq!(
        relayed,
        ws_frame(0x1, LEAK, None).repeat(2),
        "both frames reach the cage exactly as they were sent: this reports, it never rewrites"
    );

    // The sighting amends the tunnel's event, so a follow reader sees it without waiting for the
    // tunnel to close. Polled because the relay files it from the proxy thread.
    let deadline = std::time::Instant::now() + Duration::from_secs(60);
    let seen = loop {
        let events = log.snapshot(None, None, false).events;
        match events.iter().find(|e| !e.secrets_seen.is_empty()) {
            Some(e) => {
                assert_eq!((e.host.as_str(), e.is_ws()), ("upstream.test", true));
                break e.secrets_seen.clone();
            }
            None => assert!(
                std::time::Instant::now() < deadline,
                "the secret crossing the tunnel was never reported: {events:?}"
            ),
        }
        thread::sleep(Duration::from_millis(10));
    };
    assert_eq!(seen.len(), 1, "one credential, reported once: {seen:?}");
    assert_eq!(seen[0].name, "demo-token", "reported by NAME");
    assert_eq!(
        seen[0].way,
        SecretWay::Back,
        "the upstream sent it back, which is not the direction the cage sent"
    );
}

/// End to end over a real TLS MITM: a POST with a body is captured in both directions, and the
/// response the cage receives is byte-identical to what the upstream sent. Teeth: the tee sits in
/// the middle of the relay, so a bug there would either corrupt the relayed body or capture the
/// wrong bytes — this asserts both at once.
#[test]
fn a_capturing_launch_records_both_directions_without_disturbing_the_relay() {
    use crate::sandbox::control::{CaptureLevel, LOG_RING_CAP, LogRing};
    let (addr, upstream_ca, up) = spawn_upstream(
            "upstream.test",
            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 17\r\nConnection: close\r\n\r\n{\"reply\":\"pong\"}\n",
        );
    let proxy_ca = Arc::new(Ca::ephemeral().unwrap());
    let proxy_ca_der = proxy_ca.ca_cert_der();
    let mut roots = RootCertStore::empty();
    roots.add(upstream_ca).unwrap();
    let upstream_cfg = Arc::new(client_tls(roots));
    let log = Arc::new(LogRing::new(LOG_RING_CAP));
    let (ctx, store) = capturing_ctx(
        proxy_ca,
        upstream_cfg,
        log.clone(),
        CaptureLevel::Bodies,
        8,
        vec![],
        vec![],
    );
    let got = through_proxy(
            ctx.clone(),
            proxy_ca_der,
            "upstream.test",
            "upstream.test",
            addr.port(),
            b"POST /v1/messages HTTP/1.1\r\nHost: upstream.test\r\nContent-Type: application/json\r\nContent-Length: 16\r\nConnection: close\r\n\r\n{\"prompt\":\"hi\"}\n",
        )
        .unwrap();
    up.join().unwrap();

    assert!(
        got.ends_with("{\"reply\":\"pong\"}\n"),
        "the relayed response is untouched by the tee: {got:?}"
    );

    let cap = one_capture(&ctx, &store, &log);
    let req_head = String::from_utf8(cap.req_head.bytes.clone()).unwrap();
    assert!(
        req_head.starts_with("POST /v1/messages HTTP/1.1"),
        "the request line is captured: {req_head:?}"
    );
    assert!(req_head.contains("Content-Type: application/json"));
    assert_eq!(
        String::from_utf8(cap.req_body.bytes.clone()).unwrap(),
        "{\"prompt\":\"hi\"}\n",
        "the request body is captured"
    );
    let res_head = String::from_utf8(cap.res_head.bytes.clone()).unwrap();
    assert!(res_head.starts_with("HTTP/1.1 200 OK"), "{res_head:?}");
    assert_eq!(
        String::from_utf8(cap.res_body.bytes.clone()).unwrap(),
        "{\"reply\":\"pong\"}\n",
        "the response body is captured"
    );
    assert!(!cap.req_body.truncated && !cap.res_body.truncated);
}

/// The headers level captures the two heads and neither body — the level a user picks precisely
/// so no payload is retained.
#[test]
fn the_headers_level_captures_no_payload_at_all() {
    use crate::sandbox::control::{CaptureLevel, LOG_RING_CAP, LogRing};
    let (addr, upstream_ca, up) = spawn_upstream(
        "upstream.test",
        b"HTTP/1.1 200 OK\r\nContent-Length: 12\r\nConnection: close\r\n\r\nsecret-reply",
    );
    let proxy_ca = Arc::new(Ca::ephemeral().unwrap());
    let proxy_ca_der = proxy_ca.ca_cert_der();
    let mut roots = RootCertStore::empty();
    roots.add(upstream_ca).unwrap();
    let upstream_cfg = Arc::new(client_tls(roots));
    let log = Arc::new(LogRing::new(LOG_RING_CAP));
    let (ctx, store) = capturing_ctx(
        proxy_ca,
        upstream_cfg,
        log.clone(),
        CaptureLevel::Headers,
        8,
        vec![],
        vec![],
    );
    let got = through_proxy(
            ctx.clone(),
            proxy_ca_der,
            "upstream.test",
            "upstream.test",
            addr.port(),
            b"POST /p HTTP/1.1\r\nHost: upstream.test\r\nContent-Length: 11\r\nConnection: close\r\n\r\nsecret-body",
        )
        .unwrap();
    up.join().unwrap();
    assert!(
        got.ends_with("secret-reply"),
        "the relay still works: {got:?}"
    );

    let cap = one_capture(&ctx, &store, &log);
    assert!(!cap.req_head.bytes.is_empty() && !cap.res_head.bytes.is_empty());
    assert!(
        cap.req_body.is_empty(),
        "no request payload at the headers level"
    );
    assert!(
        cap.res_body.is_empty(),
        "no response payload at the headers level"
    );
}

/// A body over the per-body cap is cut and SAYS it was cut, while the cage still receives every
/// byte. Teeth: the cap is what bounds host memory, so a silent truncation (or a truncated
/// *relay*) would be the dangerous failure.
#[test]
fn a_body_over_the_cap_is_marked_truncated_and_still_relayed_whole() {
    use crate::sandbox::control::{CaptureLevel, LOG_RING_CAP, LogRing};
    // 3 KiB of body against a 1 KiB cap.
    let body = vec![b'y'; 3 * 1024];
    let mut resp =
        format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", body.len()).into_bytes();
    resp.extend_from_slice(&body);
    let resp: &'static [u8] = Box::leak(resp.into_boxed_slice());

    let (addr, upstream_ca, up) = spawn_upstream("upstream.test", resp);
    let proxy_ca = Arc::new(Ca::ephemeral().unwrap());
    let proxy_ca_der = proxy_ca.ca_cert_der();
    let mut roots = RootCertStore::empty();
    roots.add(upstream_ca).unwrap();
    let upstream_cfg = Arc::new(client_tls(roots));
    let log = Arc::new(LogRing::new(LOG_RING_CAP));
    let (ctx, store) = capturing_ctx(
        proxy_ca,
        upstream_cfg,
        log.clone(),
        CaptureLevel::Bodies,
        1,
        vec![],
        vec![],
    );
    let got = through_proxy(
        ctx.clone(),
        proxy_ca_der,
        "upstream.test",
        "upstream.test",
        addr.port(),
        b"GET /p HTTP/1.1\r\nHost: upstream.test\r\nConnection: close\r\n\r\n",
    )
    .unwrap();
    up.join().unwrap();
    assert_eq!(
        got.matches('y').count(),
        3 * 1024,
        "the cage receives the whole body regardless of the capture cap"
    );

    let cap = one_capture(&ctx, &store, &log);
    assert_eq!(cap.res_body.bytes.len(), 1024, "cut exactly at the cap");
    assert!(cap.res_body.truncated, "and the cut is reported");
}

/// An injected credential never enters the capture: the head recorded is the CLIENT's (taken
/// before the injection), so only the header's NAME is noted. Teeth: the same request is
/// forwarded upstream WITH the secret, so a capture taken one step later would hold it.
#[test]
fn an_injected_credential_is_named_in_the_capture_but_never_valued() {
    use crate::sandbox::control::{CaptureLevel, LOG_RING_CAP, LogRing};
    let (addr, upstream_ca, up) = spawn_upstream(
        "upstream.test",
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
    );
    let proxy_ca = Arc::new(Ca::ephemeral().unwrap());
    let proxy_ca_der = proxy_ca.ca_cert_der();
    let mut roots = RootCertStore::empty();
    roots.add(upstream_ca).unwrap();
    let upstream_cfg = Arc::new(client_tls(roots));
    let log = Arc::new(LogRing::new(LOG_RING_CAP));
    let (ctx, store) = capturing_ctx(
        proxy_ca,
        upstream_cfg,
        log.clone(),
        CaptureLevel::Bodies,
        8,
        vec![injection(
            "upstream.test:*",
            "authorization",
            "Bearer s3cr3t-token",
        )],
        vec![SecretNeedle::named("TOKEN", b"s3cr3t-token".to_vec())],
    );
    let _ = through_proxy(
        ctx.clone(),
        proxy_ca_der,
        "upstream.test",
        "upstream.test",
        addr.port(),
        b"GET /p HTTP/1.1\r\nHost: upstream.test\r\nConnection: close\r\n\r\n",
    )
    .unwrap();
    up.join().unwrap();

    let cap = one_capture(&ctx, &store, &log);
    let whole: Vec<u8> = cap
        .parts()
        .into_iter()
        .flat_map(|(_, b)| b.bytes.clone())
        .collect();
    assert!(
        !contains_subslice(&whole, b"s3cr3t-token"),
        "no part of the capture may carry the injected value"
    );
    assert_eq!(
        String::from_utf8(cap.injected.bytes.clone()).unwrap(),
        "authorization",
        "the injected header is named so the capture does not read as the whole request"
    );
}

/// A response that reflects a configured secret is masked in the capture — the ring never holds
/// a credential even when the upstream hands one back.
#[test]
fn a_reflected_secret_is_masked_out_of_the_capture() {
    use crate::sandbox::control::{CaptureLevel, LOG_RING_CAP, LogRing};
    let (addr, upstream_ca, up) = spawn_upstream(
            "upstream.test",
            b"HTTP/1.1 200 OK\r\nContent-Length: 26\r\nConnection: close\r\n\r\nyou sent s3cr3t-token back",
        );
    let proxy_ca = Arc::new(Ca::ephemeral().unwrap());
    let proxy_ca_der = proxy_ca.ca_cert_der();
    let mut roots = RootCertStore::empty();
    roots.add(upstream_ca).unwrap();
    let upstream_cfg = Arc::new(client_tls(roots));
    let log = Arc::new(LogRing::new(LOG_RING_CAP));
    let (ctx, store) = capturing_ctx(
        proxy_ca,
        upstream_cfg,
        log.clone(),
        CaptureLevel::Bodies,
        8,
        vec![],
        vec![SecretNeedle::named("TOKEN", b"s3cr3t-token".to_vec())],
    );
    let _ = through_proxy(
        ctx.clone(),
        proxy_ca_der,
        "upstream.test",
        "upstream.test",
        addr.port(),
        b"GET /p HTTP/1.1\r\nHost: upstream.test\r\nConnection: close\r\n\r\n",
    )
    .unwrap();
    up.join().unwrap();

    let cap = one_capture(&ctx, &store, &log);
    let body = String::from_utf8(cap.res_body.bytes.clone()).unwrap();
    assert_eq!(
        body, "you sent ************ back",
        "the reflected secret is masked, at equal length"
    );
}

/// The inspected-cleartext (`http://`) path captures too. Teeth: this is a separate handler from
/// the CONNECT/TLS one, wired separately, so nothing in the tunneled tests covers it.
#[test]
fn a_cleartext_exchange_is_captured_in_both_directions() {
    use crate::sandbox::control::{CaptureLevel, LOG_RING_CAP, LogRing};
    let (addr, _up_head) = spawn_plain_upstream(
        b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello",
    );
    let port = addr.port();
    let log = Arc::new(LogRing::new(LOG_RING_CAP));
    let rule = format!("http://upstream.test:{port}");
    let ctx = ProxyCtx::new(Arc::new(Ca::ephemeral().unwrap()), policy(&[rule.as_str()])).unwrap();
    let (ctx, store) = capturing(ctx, log.clone(), CaptureLevel::Bodies, 8);
    let request = format!(
        "POST http://upstream.test:{port}/path HTTP/1.1\r\nHost: upstream.test:{port}\r\n\
             Content-Length: 7\r\nConnection: close\r\n\r\npayload"
    );
    let resp = through_cleartext(ctx.clone(), request.as_bytes()).unwrap();
    assert!(resp.contains("hello"), "the relay still works: {resp:?}");

    let cap = one_capture(&ctx, &store, &log);
    assert!(
        String::from_utf8(cap.req_head.bytes.clone())
            .unwrap()
            .starts_with("POST http://upstream.test")
    );
    assert_eq!(
        String::from_utf8(cap.req_body.bytes.clone()).unwrap(),
        "payload",
        "the cleartext request body is captured"
    );
    assert!(
        String::from_utf8(cap.res_head.bytes.clone())
            .unwrap()
            .starts_with("HTTP/1.1 200 OK")
    );
    assert_eq!(
        String::from_utf8(cap.res_body.bytes.clone()).unwrap(),
        "hello"
    );
}

/// The absolute-form plane captures too, whichever of its three ways a request body takes: held to
/// ride a reusable connection, de-chunked, or streamed. Each hands the body to the capture at a
/// place of its own, and none of them is the tunneled plane's.
#[test]
fn an_absolute_form_exchange_is_captured_in_both_directions() {
    use crate::sandbox::control::{CaptureLevel, LOG_RING_CAP, LogRing};
    for (pool, framing) in [
        (true, "Content-Length: 7\r\n\r\npayload"),
        (
            true,
            "Transfer-Encoding: chunked\r\n\r\n7\r\npayload\r\n0\r\n\r\n",
        ),
        (false, "Content-Length: 7\r\n\r\npayload"),
    ] {
        let (addr, upstream_ca, _head, received) = spawn_upstream_capturing_request(
            b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello",
        );
        let port = addr.port();
        let mut roots = RootCertStore::empty();
        roots.add(upstream_ca).unwrap();
        let log = Arc::new(LogRing::new(LOG_RING_CAP));
        let ctx = ProxyCtx::new(
            Arc::new(Ca::ephemeral().unwrap()),
            policy(&["upstream.test:*"]).with_pool(pool),
        )
        .unwrap()
        .with_upstream(Arc::new(client_tls(roots)));
        let (ctx, store) = capturing(ctx, log.clone(), CaptureLevel::Bodies, 8);
        let request = format!(
            "POST https://upstream.test:{port}/path HTTP/1.1\r\nHost: upstream.test:{port}\r\n{framing}"
        );
        let resp = through_cleartext(ctx.clone(), request.as_bytes()).unwrap();
        let case = format!("reuse {pool}, {framing:?}");
        assert!(resp.ends_with("hello"), "{case}: {resp:?}");
        assert_eq!(
            received.recv_timeout(UPSTREAM_WAIT).unwrap(),
            b"payload",
            "{case}: the upstream receives the body the capture copied"
        );

        let cap = one_capture(&ctx, &store, &log);
        let text = |b: &[u8]| String::from_utf8(b.to_vec()).unwrap();
        assert!(
            text(&cap.req_head.bytes).starts_with("POST https://upstream.test"),
            "{case}"
        );
        assert_eq!(text(&cap.req_body.bytes), "payload", "{case}");
        assert!(
            text(&cap.res_head.bytes).starts_with("HTTP/1.1 200 OK"),
            "{case}"
        );
        assert_eq!(text(&cap.res_body.bytes), "hello", "{case}");
    }
}

/// A REQUEST body larger than the cap is marked truncated end to end, on both planes that stream
/// one over TLS. Teeth: the request sink is filled by the relay's own read loop, so a body that
/// fills it exactly on a read boundary is the case where a truncation could go unrecorded — and the
/// upstream must still receive every byte. Reuse is off, since a body this small is held for it and
/// handed to the capture in one piece.
#[test]
fn a_request_body_over_the_cap_is_marked_truncated_and_still_forwarded_whole() {
    use crate::sandbox::control::{CaptureLevel, LOG_RING_CAP, LogRing};
    // Exactly twice the 1 KiB cap, so the relay's copy lands the cut on a boundary.
    let body = "z".repeat(2048);
    for tunneled in [true, false] {
        let (addr, upstream_ca, _head, received) = spawn_upstream_capturing_request(
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
        );
        let port = addr.port();
        let proxy_ca = Arc::new(Ca::ephemeral().unwrap());
        let proxy_ca_der = proxy_ca.ca_cert_der();
        let mut roots = RootCertStore::empty();
        roots.add(upstream_ca).unwrap();
        let log = Arc::new(LogRing::new(LOG_RING_CAP));
        let ctx = ProxyCtx::new(proxy_ca, policy(&["upstream.test:*"]).with_pool(false))
            .unwrap()
            .with_upstream(Arc::new(client_tls(roots)));
        let (ctx, store) = capturing(ctx, log.clone(), CaptureLevel::Bodies, 1);
        let origin = match tunneled {
            true => String::new(),
            false => format!("https://upstream.test:{port}"),
        };
        let request = format!(
            "POST {origin}/p HTTP/1.1\r\nHost: upstream.test:{port}\r\nContent-Length: {}\r\n\
             Connection: close\r\n\r\n{body}",
            body.len()
        );
        let resp = if tunneled {
            through_proxy(
                ctx.clone(),
                proxy_ca_der,
                "upstream.test",
                "upstream.test",
                port,
                request.as_bytes(),
            )
        } else {
            through_cleartext(ctx.clone(), request.as_bytes())
        }
        .unwrap();
        assert!(resp.ends_with("ok"), "tunneled {tunneled}: {resp:?}");
        assert!(
            received.recv_timeout(UPSTREAM_WAIT).unwrap() == body.as_bytes(),
            "tunneled {tunneled}: the cut is the capture's, never the upstream's"
        );

        let cap = one_capture(&ctx, &store, &log);
        assert_eq!(
            cap.req_body.bytes.len(),
            1024,
            "tunneled {tunneled}: cut at the cap"
        );
        assert!(
            cap.req_body.truncated,
            "tunneled {tunneled}: a request body cut on a read boundary must still say it was cut"
        );
    }
}

/// A launch that does not capture takes no copy of an exchange it logs — the default costs no memory
/// and leaks no plaintext into the control plane. Every plane opens its capture through
/// [`ProxyCtx::begin_capture`], and copies nothing without one.
#[test]
fn a_launch_that_only_logs_opens_no_capture() {
    use crate::sandbox::control::{CaptureLevel, LOG_RING_CAP, LogRing};
    let ctx = || {
        let ca = Arc::new(Ca::ephemeral().unwrap());
        ProxyCtx::new(ca, policy(&["upstream.test:*"])).unwrap()
    };
    let log = || Arc::new(LogRing::new(LOG_RING_CAP));
    let logging = ctx()
        .with_events(crate::sandbox::proxy::events::for_log(log(), None))
        .unwrap();
    assert!(logging.begin_capture(Some(1), "upstream.test").is_none());
    let (capturing, _store) = capturing(ctx(), log(), CaptureLevel::Bodies, 8);
    assert!(capturing.begin_capture(Some(1), "upstream.test").is_some());
}

/// A capturing ctx allowing a WebSocket upgrade to `upstream.test`, with the store it files its
/// captures into.
#[cfg(test)]
fn capturing_ws_ctx(
    proxy_ca: Arc<Ca>,
    upstream_cfg: Arc<ClientConfig>,
    log: Arc<crate::sandbox::control::LogRing>,
    level: crate::sandbox::control::CaptureLevel,
) -> (Arc<ProxyCtx>, Arc<crate::sandbox::control::CaptureRing>) {
    use crate::sandbox::control::{CaptureCaps, CaptureRing};
    let store = Arc::new(CaptureRing::new(CaptureCaps::new(level, 8)));
    let ctx = Arc::new(
        ProxyCtx::new(proxy_ca, policy(&["{GET,WS} upstream.test:*"]))
            .unwrap()
            .with_upstream(upstream_cfg)
            .with_events(crate::sandbox::proxy::events::for_capture(
                log,
                Arc::clone(&store),
            ))
            .unwrap()
            .with_resolver(Box::new(|_| Ok(vec![IpAddr::from([127, 0, 0, 1])]))),
    );
    (ctx, store)
}

/// A WebSocket upstream that REFLECTS a secret back inside a frame: it accepts the upgrade with a
/// text frame carrying `payload` behind its `101`, and pushes the same frame again once the cage
/// has sent one, when the tunnel is being relayed. The shape the leak tripwire exists for — a
/// cooperating or compromised far side echoing a credential into the tunnel. `meanwhile` runs once
/// the request is read, which the proxy has logged by then, and before anything is answered.
#[cfg(test)]
fn spawn_leaking_ws_upstream(
    payload: &'static [u8],
    meanwhile: impl FnOnce() + Send + 'static,
) -> (SocketAddr, CertificateDer<'static>, thread::JoinHandle<()>) {
    let ca = Arc::new(Ca::ephemeral().unwrap());
    let ca_der = ca.ca_cert_der();
    let server_config = Arc::new(server_tls(ca));
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = thread::spawn(move || {
        let Some(sock) = accept_one(&listener) else {
            return;
        };
        let Ok(conn) = ServerConnection::new(server_config) else {
            return;
        };
        let mut tls = StreamOwned::new(conn, sock);
        {
            let mut br = BufReader::new(&mut tls);
            let mut line = String::new();
            loop {
                line.clear();
                match br.read_line(&mut line) {
                    Ok(0) | Err(_) => return,
                    Ok(_) if line == "\r\n" || line == "\n" => break,
                    Ok(_) => {}
                }
            }
        }
        meanwhile();
        let mut opening = b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\
                 Connection: Upgrade\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n"
            .to_vec();
        opening.extend(ws_frame(0x1, payload, None));
        let _ = tls.write_all(&opening);
        let _ = tls.flush();
        let mut buf = [0u8; 256];
        let _ = tls.read(&mut buf);
        let _ = tls.write_all(&ws_frame(0x1, payload, None));
        let _ = tls.flush();
    });
    (addr, ca_der, handle)
}

/// The mask a test cage puts on its frames. Fixed so a test can rebuild, byte for byte, the frame
/// it expects to find (or not find) on the far side.
#[cfg(test)]
const CAGE_MASK: [u8; 4] = [0x11, 0x22, 0x33, 0x44];

/// A WebSocket upstream that completes the handshake and reports every byte the cage sent it,
/// so a test can say whether a frame reached the far side rather than only what came back.
#[cfg(test)]
fn spawn_listening_ws_upstream() -> (
    SocketAddr,
    CertificateDer<'static>,
    std::sync::mpsc::Receiver<Vec<u8>>,
) {
    let ca = Arc::new(Ca::ephemeral().unwrap());
    let ca_der = ca.ca_cert_der();
    let server_config = Arc::new(server_tls(ca));
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = std::sync::mpsc::channel();
    thread::spawn(move || {
        let Some(sock) = accept_one(&listener) else {
            return;
        };
        let Ok(conn) = ServerConnection::new(server_config) else {
            return;
        };
        let mut tls = StreamOwned::new(conn, sock);
        {
            let mut br = BufReader::new(&mut tls);
            let mut line = String::new();
            loop {
                line.clear();
                match br.read_line(&mut line) {
                    Ok(0) | Err(_) => return,
                    Ok(_) if line == "\r\n" || line == "\n" => break,
                    Ok(_) => {}
                }
            }
        }
        let _ = tls.write_all(
            b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\
              Connection: Upgrade\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n",
        );
        let _ = tls.flush();
        let mut got = Vec::new();
        let _ = tls.read_to_end(&mut got);
        let _ = tx.send(got);
    });
    (addr, ca_der, rx)
}

/// Like [`spawn_listening_ws_upstream`] but reports every read as it arrives rather than the whole
/// stream at the close, so a test can order what it does next against what the tunnel has already
/// carried.
#[cfg(test)]
fn spawn_reporting_ws_upstream() -> (
    SocketAddr,
    CertificateDer<'static>,
    std::sync::mpsc::Receiver<Vec<u8>>,
) {
    let ca = Arc::new(Ca::ephemeral().unwrap());
    let ca_der = ca.ca_cert_der();
    let server_config = Arc::new(server_tls(ca));
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = std::sync::mpsc::channel();
    thread::spawn(move || {
        let Some(sock) = accept_one(&listener) else {
            return;
        };
        let Ok(conn) = ServerConnection::new(server_config) else {
            return;
        };
        let mut tls = StreamOwned::new(conn, sock);
        {
            let mut br = BufReader::new(&mut tls);
            let mut line = String::new();
            loop {
                line.clear();
                match br.read_line(&mut line) {
                    Ok(0) | Err(_) => return,
                    Ok(_) if line == "\r\n" || line == "\n" => break,
                    Ok(_) => {}
                }
            }
        }
        let _ = tls.write_all(
            b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\
              Connection: Upgrade\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n",
        );
        let _ = tls.flush();
        let mut buf = [0u8; 8192];
        while let Ok(n) = tls.read(&mut buf) {
            if n == 0 || tx.send(buf[..n].to_vec()).is_err() {
                return;
            }
        }
    });
    (addr, ca_der, rx)
}

/// A WebSocket tunnel outlives the request that opened it, and the scan set grows while it is open:
/// a credential the cage acquires by its own sign-in on another plane joins the shared set at any
/// moment. A tunnel that read that set once at the `101` therefore watched, for hours, for values
/// chosen before the interesting one existed, and the one a `block` posture exists to stop crossed
/// with nothing looking for it.
///
/// Both arms of it. With a declared needle at the `101` the tunnel already follows its framing and
/// the set has to grow; with none, under a `block` posture, there is nothing to follow it with, and
/// a decoder cannot join a stream it did not start with because a chunk boundary is not a frame
/// boundary. So the posture that promises the scan is the one that pays for the framing from the
/// start. A launch that declares no secret at all is the ordinary shape of the second arm, since a
/// learned credential is by definition one nobody declared.
///
/// The ordering is what makes this a measurement rather than a race: the first frame is waited for
/// at the upstream, which proves the relay loop is running and has taken its snapshot, and only
/// then is the credential learned and the second frame sent.
#[test]
fn a_credential_learned_after_a_tunnel_opens_is_scanned_on_it() {
    for declared_at_open in [true, false] {
        a_credential_learned_after_a_tunnel_opens_is_scanned(declared_at_open);
    }
}

fn a_credential_learned_after_a_tunnel_opens_is_scanned(declared_at_open: bool) {
    use crate::allowlist::WebsocketSecret;
    use crate::sandbox::control::{LOG_RING_CAP, LogRing};
    const LATE: &str = "LATE-LEARNED-VALUE-01234";

    let (addr, upstream_ca, got) = spawn_reporting_ws_upstream();
    let mut roots = RootCertStore::empty();
    roots.add(upstream_ca).unwrap();
    let upstream_cfg = Arc::new(client_tls(roots));
    let proxy_ca = Arc::new(Ca::ephemeral().unwrap());
    let proxy_ca_der = proxy_ca.ca_cert_der();
    let declared = match declared_at_open {
        // Never sent: it is here only so the tunnel has a scan from the `101`, which makes this arm
        // about a set that GROWS rather than one that starts empty.
        true => vec![SecretNeedle::named(
            "declared",
            b"DECLARED-VALUE-0123456789".to_vec(),
        )],
        false => Vec::new(),
    };
    let ctx = Arc::new(
        ProxyCtx::new(
            proxy_ca,
            policy(&["{WS} upstream.test:*"]).with_websocket_secret(WebsocketSecret::Block),
        )
        .unwrap()
        .with_upstream(upstream_cfg)
        .with_events(crate::sandbox::proxy::events::for_log(
            Arc::new(LogRing::new(LOG_RING_CAP)),
            None,
        ))
        .unwrap()
        .with_redactions(declared)
        .with_resolver(Box::new(|_| Ok(vec![IpAddr::from([127, 0, 0, 1])]))),
    );

    let dir = TmpDir::new();
    let path = dir.join("proxy.sock");
    let listener = UnixListener::bind(&path).unwrap();
    {
        let ctx = Arc::clone(&ctx);
        thread::spawn(move || {
            let _ = serve(
                listener,
                ctx,
                std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
            );
        });
    }
    let mut sock = connect_to(&path);
    write!(
        sock,
        "CONNECT upstream.test:{} HTTP/1.1\r\n\r\n",
        addr.port()
    )
    .unwrap();
    sock.flush().unwrap();
    let _ = read_head_until_blank(&mut sock).unwrap();
    let mut roots = RootCertStore::empty();
    roots.add(proxy_ca_der).unwrap();
    let client_config = client_tls(roots);
    let name = ServerName::try_from("upstream.test".to_string()).unwrap();
    let conn = ClientConnection::new(Arc::new(client_config), name).unwrap();
    let mut tls = StreamOwned::new(conn, sock);
    tls.write_all(
        b"GET /chat HTTP/1.1\r\nHost: upstream.test\r\nUpgrade: websocket\r\n\
          Connection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
          Sec-WebSocket-Version: 13\r\n\r\n",
    )
    .unwrap();
    tls.flush().unwrap();
    let head = read_head_until_blank(&mut tls).unwrap();
    assert!(head.contains("101 Switching Protocols"), "{head:?}");

    // The tunnel is carrying frames: the relay loop is past its own setup.
    tls.write_all(&ws_frame(0x1, b"hello", Some(CAGE_MASK)))
        .unwrap();
    tls.flush().unwrap();
    let first = got
        .recv_timeout(UPSTREAM_WAIT)
        .expect("the upstream must receive the opening frame");
    assert!(!first.is_empty(), "the tunnel carries frames");

    // The cage signs in somewhere else, and the proxy learns the credential.
    assert!(
        ctx.credentials
            .observe("authorization", &format!("Bearer {LATE}"), "api.test"),
        "the learned needle is the premise of this test"
    );

    let leak = format!(r#"{{"send":"{LATE}"}}"#);
    let frame = ws_frame(0x1, leak.as_bytes(), Some(CAGE_MASK));
    tls.write_all(&frame).unwrap();
    tls.flush().unwrap();
    tls.conn.send_close_notify();
    let _ = tls.flush();
    drop(tls);

    let mut rest = Vec::new();
    while let Ok(chunk) = got.recv_timeout(UPSTREAM_WAIT) {
        rest.extend_from_slice(&chunk);
    }
    assert!(
        !rest.windows(frame.len()).any(|w| w == frame),
        "a value learned after the tunnel opened must be watched for on it: the frame carrying \
         it reached the upstream under a `block` posture (declared at open: {declared_at_open})"
    );
}

/// A credential learned on the service a tunnel is bound for crosses that tunnel, whichever
/// spelling of the host the handshake's `Host` uses. The tunnel's host is read through the check
/// that admitted the handshake (`request_authority`), so a `Host` that writes the port names the
/// service the credential was learned on. Read off the raw header, it would name
/// `upstream.test:<port>`, a host nothing was learned on, and under `block` the tripwire would
/// refuse the app's own session token as a leak.
#[test]
fn a_learned_credential_crosses_its_own_services_websocket_when_the_host_writes_the_port() {
    use crate::allowlist::WebsocketSecret;
    use crate::sandbox::control::{LOG_RING_CAP, LogRing};
    const OWN: &str = "OWN-SERVICE-TOKEN-0123456";

    let (addr, upstream_ca, got) = spawn_reporting_ws_upstream();
    let mut roots = RootCertStore::empty();
    roots.add(upstream_ca).unwrap();
    let upstream_cfg = Arc::new(client_tls(roots));
    let proxy_ca = Arc::new(Ca::ephemeral().unwrap());
    let proxy_ca_der = proxy_ca.ca_cert_der();
    let ctx = Arc::new(
        ProxyCtx::new(
            proxy_ca,
            policy(&["{WS} upstream.test:*"]).with_websocket_secret(WebsocketSecret::Block),
        )
        .unwrap()
        .with_upstream(upstream_cfg)
        .with_events(crate::sandbox::proxy::events::for_log(
            Arc::new(LogRing::new(LOG_RING_CAP)),
            None,
        ))
        .unwrap()
        .with_resolver(Box::new(|_| Ok(vec![IpAddr::from([127, 0, 0, 1])]))),
    );
    assert!(
        ctx.credentials
            .observe("authorization", &format!("Bearer {OWN}"), "upstream.test"),
        "the learned needle is the premise of this test"
    );

    let dir = TmpDir::new();
    let path = dir.join("proxy.sock");
    let listener = UnixListener::bind(&path).unwrap();
    {
        let ctx = Arc::clone(&ctx);
        thread::spawn(move || {
            let _ = serve(
                listener,
                ctx,
                std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
            );
        });
    }
    let mut sock = connect_to(&path);
    write!(
        sock,
        "CONNECT upstream.test:{} HTTP/1.1\r\n\r\n",
        addr.port()
    )
    .unwrap();
    sock.flush().unwrap();
    let _ = read_head_until_blank(&mut sock).unwrap();
    let mut roots = RootCertStore::empty();
    roots.add(proxy_ca_der).unwrap();
    let client_config = client_tls(roots);
    let name = ServerName::try_from("upstream.test".to_string()).unwrap();
    let conn = ClientConnection::new(Arc::new(client_config), name).unwrap();
    let mut tls = StreamOwned::new(conn, sock);
    write!(
        tls,
        "GET /chat HTTP/1.1\r\nHost: upstream.test:{}\r\nUpgrade: websocket\r\n\
         Connection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
         Sec-WebSocket-Version: 13\r\n\r\n",
        addr.port()
    )
    .unwrap();
    tls.flush().unwrap();
    let head = read_head_until_blank(&mut tls).unwrap();
    assert!(head.contains("101 Switching Protocols"), "{head:?}");

    let own = format!(r#"{{"auth":"{OWN}"}}"#);
    let frame = ws_frame(0x1, own.as_bytes(), Some(CAGE_MASK));
    tls.write_all(&frame).unwrap();
    tls.flush().unwrap();
    tls.conn.send_close_notify();
    let _ = tls.flush();
    drop(tls);

    let mut received = Vec::new();
    while let Ok(chunk) = got.recv_timeout(UPSTREAM_WAIT) {
        received.extend_from_slice(&chunk);
    }
    assert!(
        received.windows(frame.len()).any(|w| w == frame),
        "the service's own credential must reach the service it was learned on: the frame \
         carrying it was held back as a leak"
    );
}

/// Drive one tunnel in which the cage sends `frame`, and hand back what the upstream
/// received.
#[cfg(test)]
fn ws_send_from_cage(
    ctx: Arc<ProxyCtx>,
    proxy_ca: CertificateDer<'static>,
    connect_host: &str,
    connect_port: u16,
    frame: &[u8],
    upstream_got: std::sync::mpsc::Receiver<Vec<u8>>,
) -> Vec<u8> {
    let (_dir, path) = serving(ctx);
    let mut sock = connect_to(&path);
    write!(
        sock,
        "CONNECT {connect_host}:{connect_port} HTTP/1.1\r\n\r\n"
    )
    .unwrap();
    sock.flush().unwrap();
    let _ = read_head_until_blank(&mut sock).unwrap();
    let mut roots = RootCertStore::empty();
    roots.add(proxy_ca).unwrap();
    let client_config = client_tls(roots);
    let name = ServerName::try_from(connect_host.to_string()).unwrap();
    let conn = ClientConnection::new(Arc::new(client_config), name).unwrap();
    let mut tls = StreamOwned::new(conn, sock);
    let upgrade = format!(
        "GET /chat HTTP/1.1\r\nHost: {connect_host}\r\nUpgrade: websocket\r\n\
             Connection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
             Sec-WebSocket-Version: 13\r\n\r\n"
    );
    tls.write_all(upgrade.as_bytes()).unwrap();
    tls.flush().unwrap();
    let head = read_head_until_blank(&mut tls).unwrap();
    assert!(head.contains("101 Switching Protocols"), "{head:?}");
    tls.write_all(frame).unwrap();
    tls.flush().unwrap();
    // Closed right behind the frame, so the upstream's read ends and the test does not wait on a
    // tunnel that has no reason to close. The close travels the same stream as the frame, so the
    // proxy relays the frame first and only then sees the end — unless it refused, which is the
    // outcome under test.
    tls.conn.send_close_notify();
    let _ = tls.flush();
    drop(tls);
    upstream_got
        .recv_timeout(UPSTREAM_WAIT)
        .expect("the upstream thread must report what it received")
}

/// Encode one WebSocket frame the way a peer would. A client must mask; a server must not.
#[cfg(test)]
fn ws_frame(opcode: u8, payload: &[u8], mask: Option<[u8; 4]>) -> Vec<u8> {
    // The seven-bit length is the only one written here: 126 and 127 announce an extended length
    // that is not, so a longer payload would make a frame no reader frames as intended.
    let len = u8::try_from(payload.len())
        .ok()
        .filter(|len| *len <= 125)
        .unwrap_or_else(|| panic!("a {}-byte payload needs an extended length", payload.len()));
    let mut out = vec![0x80 | opcode];
    let flag = if mask.is_some() { 0x80u8 } else { 0 };
    out.push(flag | len);
    match mask {
        Some(key) => {
            out.extend_from_slice(&key);
            out.extend(payload.iter().enumerate().map(|(i, b)| b ^ key[i % 4]));
        }
        None => out.extend_from_slice(payload),
    }
    out
}

/// A payload too long for the seven-bit length fails the test that builds it, rather than becoming
/// a frame whose length byte announces something else.
#[test]
#[should_panic(expected = "needs an extended length")]
fn a_frame_too_long_for_the_short_length_is_refused_by_the_builder() {
    let _ = ws_frame(0x1, &[b'x'; 126], None);
}

/// A WebSocket upstream that speaks real framing: it pushes a text frame **in the same write as
/// the `101`** (so the frame lands in the bytes the proxy read past the handshake head — the path
/// that would silently lose the first message), then echoes a frame back and closes.
#[cfg(test)]
fn spawn_frame_ws_upstream() -> (SocketAddr, CertificateDer<'static>, thread::JoinHandle<()>) {
    let ca = Arc::new(Ca::ephemeral().unwrap());
    let ca_der = ca.ca_cert_der();
    let server_config = Arc::new(server_tls(ca));
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = thread::spawn(move || {
        let Some(sock) = accept_one(&listener) else {
            return;
        };
        let Ok(conn) = ServerConnection::new(server_config) else {
            return;
        };
        let mut tls = StreamOwned::new(conn, sock);
        {
            let mut br = BufReader::new(&mut tls);
            let mut line = String::new();
            loop {
                line.clear();
                match br.read_line(&mut line) {
                    Ok(0) | Err(_) => return,
                    Ok(_) if line == "\r\n" || line == "\n" => break,
                    Ok(_) => {}
                }
            }
        }
        let mut opening = b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\
                 Connection: Upgrade\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n"
            .to_vec();
        opening.extend(ws_frame(0x1, br#"{"from":"server"}"#, None));
        let _ = tls.write_all(&opening);
        let _ = tls.flush();
        let mut buf = [0u8; 256];
        if matches!(tls.read(&mut buf), Ok(n) if n > 0) {
            let _ = tls.write_all(&ws_frame(0x1, br#"{"echo":true}"#, None));
            let _ = tls.flush();
        }
    });
    (addr, ca_der, handle)
}

/// Open a WebSocket through the proxy, send one properly masked text frame, and return every raw
/// byte the cage received after the handshake — so a test can check the relay was untouched.
#[cfg(test)]
fn through_proxy_ws_frames(
    ctx: Arc<ProxyCtx>,
    proxy_ca: CertificateDer<'static>,
    connect_host: &str,
    connect_port: u16,
) -> io::Result<Vec<u8>> {
    let _settle = super::events::Settle(ctx.events.clone());
    let (_dir, path) = serving(ctx);
    let mut sock = connect_to(&path);
    write!(
        sock,
        "CONNECT {connect_host}:{connect_port} HTTP/1.1\r\n\r\n"
    )?;
    sock.flush()?;
    let _ = read_head_until_blank(&mut sock)?;
    let mut roots = RootCertStore::empty();
    roots.add(proxy_ca).unwrap();
    let client_config = client_tls(roots);
    let name = ServerName::try_from(connect_host.to_string()).unwrap();
    let conn = ClientConnection::new(Arc::new(client_config), name).map_err(io::Error::other)?;
    let mut tls = StreamOwned::new(conn, sock);
    let upgrade = format!(
        "GET /chat HTTP/1.1\r\nHost: {connect_host}\r\nUpgrade: websocket\r\n\
             Connection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
             Sec-WebSocket-Version: 13\r\n\r\n"
    );
    tls.write_all(upgrade.as_bytes())?;
    tls.flush()?;
    let head = read_head_until_blank(&mut tls)?;
    assert!(head.contains("101 Switching Protocols"), "{head:?}");
    tls.write_all(&ws_frame(
        0x1,
        br#"{"from":"cage"}"#,
        Some([0x11, 0x22, 0x33, 0x44]),
    ))?;
    tls.flush()?;
    let mut frames = Vec::new();
    let _ = tls.read_to_end(&mut frames);
    Ok(frames)
}

/// The transcript of an established WebSocket is captured in both directions: the cage's own
/// frames under `ws-up`, the upstream's under `ws-down`, each holding the payloads and nothing
/// else. And the relay is untouched — the cage receives the upstream's frames byte for byte.
///
/// Three teeth in one: a client frame is XOR-masked on the wire, so capturing it verbatim would
/// store noise (the test asserts the plaintext is absent from the relayed bytes but present in
/// the capture); the upstream's first frame rides in the same write as the `101`, so it is only
/// captured if the bytes read past the handshake head are fed through the decoder; and the
/// frames must arrive as a SECOND filing folded into the handshake's entry, not as a duplicate.
#[test]
fn a_websocket_transcript_is_captured_in_both_directions_without_disturbing_the_relay() {
    use crate::sandbox::control::{CaptureLevel, LOG_RING_CAP, LogRing};
    let (addr, upstream_ca, up) = spawn_frame_ws_upstream();
    let mut roots = RootCertStore::empty();
    roots.add(upstream_ca).unwrap();
    let upstream_cfg = Arc::new(client_tls(roots));
    let proxy_ca = Arc::new(Ca::ephemeral().unwrap());
    let proxy_ca_der = proxy_ca.ca_cert_der();
    let log = Arc::new(LogRing::new(LOG_RING_CAP));
    let (ctx, store) = capturing_ws_ctx(proxy_ca, upstream_cfg, log.clone(), CaptureLevel::Bodies);

    let relayed =
        through_proxy_ws_frames(ctx.clone(), proxy_ca_der, "upstream.test", addr.port()).unwrap();
    up.join().unwrap();

    let mut expected = ws_frame(0x1, br#"{"from":"server"}"#, None);
    expected.extend(ws_frame(0x1, br#"{"echo":true}"#, None));
    assert_eq!(
        relayed, expected,
        "the cage must receive the upstream's frames byte for byte"
    );

    // The frames are filed when the tunnel ends, folded into the handshake's entry. That single
    // filing is what makes waiting on "both directions non-empty" the same moment as the contents
    // asserted below: a transcript is also filed early, whenever one direction reaches its capture
    // cap, and such a filing could show one of the two upstream frames without the other. The cap
    // is never reached here — these payloads are a few dozen bytes — so the only filing is the
    // final one, which carries both directions at once.
    let ring = &*store;
    let deadline = std::time::Instant::now() + Duration::from_secs(60);
    let cap = loop {
        let seqs: Vec<u64> = log
            .snapshot(None, None, false)
            .events
            .iter()
            .map(|e| e.seq)
            .collect();
        match ring.get(&seqs).0.into_iter().next() {
            Some(c) if !c.ws_up.is_empty() && !c.ws_down.is_empty() => break c,
            _ => {}
        }
        assert!(
            std::time::Instant::now() < deadline,
            "the WebSocket transcript was never filed"
        );
        thread::sleep(Duration::from_millis(10));
    };

    assert_eq!(
        String::from_utf8(cap.ws_up.bytes.clone()).unwrap(),
        r#"{"from":"cage"}"#,
        "the cage's own frame is captured unmasked"
    );
    assert_eq!(
        String::from_utf8(cap.ws_down.bytes.clone()).unwrap(),
        r#"{"from":"server"}{"echo":true}"#,
        "both upstream frames are captured, including the one sent with the `101`"
    );
    // The handshake filed earlier is still there: one entry per exchange, not two.
    assert!(
        String::from_utf8_lossy(&cap.req_head.bytes).contains("GET /chat HTTP/1.1")
            && String::from_utf8_lossy(&cap.res_head.bytes).contains("101 Switching Protocols"),
        "the frames folded into the handshake's capture rather than replacing it: {cap:?}"
    );
    assert_eq!(ring.get(&[cap.seq]).0.len(), 1, "no duplicate entry");
}

/// The WebSocket handshake is captured on both sides, INCLUDING the upstream's `101` — and it is
/// filed at the `101` rather than at teardown, so it reaches a reader while the tunnel is still
/// open. Teeth: a capture filed before the upstream response is read could not hold the `101`; and
/// a capture held until the guard drops would arrive only when the tunnel closes, which for a real
/// WebSocket can be hours.
///
/// This upstream does not speak real framing, which pins the other half of the contract: a byte
/// stream that is not WebSocket framing yields no transcript rather than an invented one.
#[test]
fn a_websocket_handshake_is_captured_including_the_101_but_not_the_frames() {
    use crate::sandbox::control::{CaptureLevel, LOG_RING_CAP, LogRing};
    let (addr, upstream_ca, up) = spawn_ws_upstream();
    let mut roots = RootCertStore::empty();
    roots.add(upstream_ca).unwrap();
    let upstream_cfg = Arc::new(client_tls(roots));
    let proxy_ca = Arc::new(Ca::ephemeral().unwrap());
    let proxy_ca_der = proxy_ca.ca_cert_der();
    let log = Arc::new(LogRing::new(LOG_RING_CAP));
    let (ctx, store) = capturing_ws_ctx(proxy_ca, upstream_cfg, log.clone(), CaptureLevel::Bodies);

    let transcript =
        through_proxy_websocket(ctx.clone(), proxy_ca_der, "upstream.test", addr.port()).unwrap();
    up.join().unwrap();
    // The relay is untouched by the capture: the `101`, the server's push, and the echo of the
    // client's own frame all still round-trip.
    assert!(
        transcript.contains("101 Switching Protocols")
            && transcript.contains("S-FIRST;")
            && transcript.contains("ECHO:client-frame"),
        "the capture disturbed the relay: {transcript:?}"
    );

    let cap = one_capture(&ctx, &store, &log);
    let req_head = String::from_utf8_lossy(&cap.req_head.bytes).into_owned();
    assert!(
        req_head.contains("GET /chat HTTP/1.1") && req_head.contains("Upgrade: websocket"),
        "the handshake request is captured: {req_head:?}"
    );
    let res_head = String::from_utf8_lossy(&cap.res_head.bytes).into_owned();
    assert!(
        res_head.contains("101 Switching Protocols") && res_head.contains("Sec-WebSocket-Accept"),
        "the upstream's `101` is captured: {res_head:?}"
    );
    for (part, bytes) in cap.parts() {
        let text = String::from_utf8_lossy(&bytes.bytes);
        assert!(
            !text.contains("S-FIRST;") && !text.contains("client-frame"),
            "a WebSocket frame must not reach the capture ({part:?}): {text:?}"
        );
    }
    // The status amendment was released with the capture, so `--with-status` shows the `101`
    // while the tunnel is open rather than after it closes.
    let events = log.snapshot(None, None, false).events;
    assert_eq!(events[0].status, Some(101), "{events:?}");
}

/// A WebSocket upstream that completes the handshake and then HOLDS the tunnel open until it is
/// released, so a test can observe what the proxy filed while the tunnel is **live** rather than
/// only after it closed. Returns the release channel alongside the usual pieces.
#[cfg(test)]
fn spawn_held_ws_upstream() -> (
    SocketAddr,
    CertificateDer<'static>,
    std::sync::mpsc::Sender<()>,
    thread::JoinHandle<()>,
) {
    let ca = Arc::new(Ca::ephemeral().unwrap());
    let ca_der = ca.ca_cert_der();
    let server_config = Arc::new(server_tls(ca));
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let (release, released) = std::sync::mpsc::channel::<()>();
    let handle = thread::spawn(move || {
        let Some(sock) = accept_one(&listener) else {
            return;
        };
        let Ok(conn) = ServerConnection::new(server_config) else {
            return;
        };
        let mut tls = StreamOwned::new(conn, sock);
        {
            let mut br = BufReader::new(&mut tls);
            let mut line = String::new();
            loop {
                line.clear();
                match br.read_line(&mut line) {
                    Ok(0) | Err(_) => return,
                    Ok(_) if line == "\r\n" || line == "\n" => break,
                    Ok(_) => {}
                }
            }
        }
        let _ = tls.write_all(
            b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\
                  Connection: Upgrade\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n",
        );
        let _ = tls.flush();
        // Send nothing more and do not close: the proxy stays inside its relay, which is the
        // state this upstream exists to hold.
        let _ = released.recv();
    });
    (addr, ca_der, release, handle)
}

/// The handshake capture is filed at the `101`, **while the tunnel is still open** — not when the
/// guard drops at teardown. That is a timing property, so it needs a live tunnel to assert
/// against: a real WebSocket can stay open for hours, and a capture held until then would keep
/// the `101` out of `sbx net logs` for exactly as long.
///
/// Teeth: move the filing back to the guard's `Drop` and the poll below never finds a capture,
/// because the only thing that ends this tunnel is the release at the bottom of the test.
#[test]
fn a_websocket_capture_is_filed_while_the_tunnel_is_still_open() {
    use crate::sandbox::control::{CaptureLevel, LOG_RING_CAP, LogRing};
    let (addr, upstream_ca, release, up) = spawn_held_ws_upstream();
    let mut roots = RootCertStore::empty();
    roots.add(upstream_ca).unwrap();
    let upstream_cfg = Arc::new(client_tls(roots));
    let proxy_ca = Arc::new(Ca::ephemeral().unwrap());
    let proxy_ca_der = proxy_ca.ca_cert_der();
    let log = Arc::new(LogRing::new(LOG_RING_CAP));
    let (ctx, store) = capturing_ws_ctx(proxy_ca, upstream_cfg, log.clone(), CaptureLevel::Headers);

    let dir = TmpDir::new();
    let path = dir.join("proxy.sock");
    let listener = UnixListener::bind(&path).unwrap();
    let serving = ctx.clone();
    thread::spawn(move || {
        let _ = serve(
            listener,
            serving,
            std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
        );
    });

    // A client that opens the tunnel and then STAYS on it: its final read returns only once the
    // upstream is released, so while this thread is alive the tunnel is provably open.
    let port = addr.port();
    let client = thread::spawn(move || -> String {
        let mut sock = connect_to(&path);
        write!(sock, "CONNECT upstream.test:{port} HTTP/1.1\r\n\r\n").unwrap();
        sock.flush().unwrap();
        let _ = read_head_until_blank(&mut sock);
        let mut roots = RootCertStore::empty();
        roots.add(proxy_ca_der).unwrap();
        let client_config = client_tls(roots);
        let name = ServerName::try_from("upstream.test".to_string()).unwrap();
        let conn = ClientConnection::new(Arc::new(client_config), name).unwrap();
        let mut tls = StreamOwned::new(conn, sock);
        let upgrade = "GET /chat HTTP/1.1\r\nHost: upstream.test\r\nUpgrade: websocket\r\n\
                 Connection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
                 Sec-WebSocket-Version: 13\r\n\r\n";
        let _ = tls.write_all(upgrade.as_bytes());
        let _ = tls.flush();
        let head = read_head_until_blank(&mut tls).unwrap_or_default();
        let mut rest = String::new();
        let _ = tls.read_to_string(&mut rest);
        head
    });

    let ring = &*store;
    // Generous on purpose: what is being asserted is an ORDERING (filed before the tunnel ends),
    // and the tunnel cannot end until the release at the bottom of this test. The deadline only
    // exists so a regression fails instead of hanging, so it costs nothing when passing and must
    // not be tight enough to trip on a loaded machine running the rest of the suite alongside.
    let deadline = std::time::Instant::now() + Duration::from_secs(60);
    let cap = loop {
        let seqs: Vec<u64> = log
            .snapshot(None, None, false)
            .events
            .iter()
            .map(|e| e.seq)
            .collect();
        if let Some(c) = ring.get(&seqs).0.into_iter().next() {
            break c;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "the handshake capture never arrived while the tunnel was open"
        );
        thread::sleep(Duration::from_millis(10));
    };
    // The observation only means something if the tunnel really is still open, and it is: the
    // client cannot finish until the upstream is released, which happens below.
    assert!(
        !client.is_finished(),
        "the tunnel closed before the capture was observed, so this proves nothing"
    );
    assert!(
        String::from_utf8_lossy(&cap.res_head.bytes).contains("101 Switching Protocols"),
        "{:?}",
        cap.res_head
    );
    assert_eq!(
        log.snapshot(None, None, false).events[0].status,
        Some(101),
        "the status amendment is released with the capture, not at teardown"
    );

    let _ = release.send(());
    let head = client.join().unwrap();
    let _ = up.join();
    assert!(
        head.contains("101 Switching Protocols"),
        "the client completed the handshake: {head:?}"
    );
}

/// An upgrade the upstream declines is not a WebSocket at all — it is an ordinary response, and
/// it is captured like one, body included. Teeth: this branch relays through a different reader
/// than every other response path, so it would be the one to silently miss the tee.
#[test]
fn a_declined_websocket_upgrade_is_captured_like_an_ordinary_response() {
    use crate::sandbox::control::{CaptureLevel, LOG_RING_CAP, LogRing};
    let (addr, upstream_ca, up) = spawn_upstream(
        "upstream.test",
        b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 14\r\n\r\nnot-upgradable",
    );
    let mut roots = RootCertStore::empty();
    roots.add(upstream_ca).unwrap();
    let upstream_cfg = Arc::new(client_tls(roots));
    let proxy_ca = Arc::new(Ca::ephemeral().unwrap());
    let proxy_ca_der = proxy_ca.ca_cert_der();
    let log = Arc::new(LogRing::new(LOG_RING_CAP));
    let (ctx, store) = capturing_ws_ctx(proxy_ca, upstream_cfg, log.clone(), CaptureLevel::Bodies);

    let transcript =
        through_proxy_websocket(ctx.clone(), proxy_ca_der, "upstream.test", addr.port()).unwrap();
    up.join().unwrap();
    assert!(
        transcript.contains("401") && transcript.contains("not-upgradable"),
        "the declined response was not relayed: {transcript:?}"
    );

    let cap = one_capture(&ctx, &store, &log);
    assert!(
        String::from_utf8_lossy(&cap.res_head.bytes).contains("401 Unauthorized"),
        "{:?}",
        cap.res_head
    );
    assert_eq!(
        cap.res_body.bytes, b"not-upgradable",
        "the declined response's body is captured like any other"
    );
}

/// A signer plugin's own words are answered *into the cage*, so the credential is taken out of
/// them first.
///
/// Every other refusal body is sbx's account of its own policy. This one repeats a third party's,
/// and a signer declaring `reads_secret` holds the credential in clear — so a plugin that named it
/// while explaining why it would not sign would be handing it to the one process that must never
/// have it. The feed applies the same scrub; this sink is the one where it matters.
#[test]
fn a_signer_refusal_answered_into_the_cage_carries_no_credential() {
    let needles = vec![super::SecretNeedle::named(
        "aws",
        b"wJalrXUtnFEMI-the-secret-key".to_vec(),
    )];
    let refusal = super::SignRefusal {
        signer: "aws-sigv4".to_string(),
        why: "cannot sign with wJalrXUtnFEMI-the-secret-key for that region".to_string(),
    };

    let body = super::signer_refusal_message(&refusal, &needles);
    assert!(
        !body.contains("wJalrXUtnFEMI-the-secret-key"),
        "the credential reached the cage: {body}"
    );
    assert!(
        body.contains("****************************"),
        "it is masked in place, as a reflected secret is: {body}"
    );
    // What the refusal exists to say survives the scrub.
    assert!(
        body.contains("`aws-sigv4`") && body.contains("so it was not sent"),
        "{body}"
    );

    // With nothing declared there is nothing to take out, and the plugin's words stand as written.
    let plain = super::signer_refusal_message(&refusal, &[]);
    assert!(plain.contains("wJalrXUtnFEMI-the-secret-key"), "{plain}");
}

/// A refusal leaves whole: a caller whose next write finds the connection closed is not left with
/// the start of one.
#[test]
fn a_refusal_leaves_in_one_write() {
    let mut sent = PerWrite::default();
    super::write_refusal(&mut sent, "403 Forbidden", "denied-by-rule", "a reason").unwrap();
    let [whole] = &sent.0[..] else {
        panic!("{} writes", sent.0.len());
    };
    assert!(whole.starts_with(b"HTTP/1.1 403 ") && whole.ends_with(b": a reason\n"));
}

/// Both planes answer a refusal with the same sentence.
///
/// The HTTP/1.1 planes serialize the body themselves and the HTTP/2 plane sends it as a DATA
/// frame, so the text is the only thing they share and the only thing that can drift. A caller
/// must not learn a different explanation for the same refusal depending on which protocol version
/// it happened to speak to the proxy over, as it would with a sentence written on one plane and
/// dropped on the other.
///
/// What is compared here is the two functions the planes take the sentence from. That the HTTP/2
/// plane sends what its own returns is held in a real cage, by
/// `an_http2_caller_is_told_why_its_request_was_not_signed` in `tests/run.rs`.
#[test]
fn a_refusal_says_the_same_thing_whichever_plane_answers_it() {
    let refusal = super::SignRefusal {
        signer: "aws-sigv4".to_string(),
        why: "this request carries a body".to_string(),
    };
    let detail = super::signer_refusal_message(&refusal, &[]);

    // What the HTTP/1.1 planes put on the wire, taken from the wire.
    let mut written = Vec::new();
    super::write_refusal(&mut written, "403 Forbidden", "signer-refused", &detail).unwrap();
    let written = String::from_utf8(written).unwrap();
    let (head, body) = written.split_once("\r\n\r\n").expect("a head and a body");

    // What the HTTP/2 plane sends as its DATA frame.
    assert_eq!(body, super::refusal_body(&detail));
    assert_eq!(
        head.matches(&format!("Content-Length: {}", body.len()))
            .count(),
        1,
        "the length framing must describe the shared body: {head}"
    );
    assert!(
        body.contains("`aws-sigv4`") && body.contains("so it was not sent"),
        "{body}"
    );
}

/// A byte another parser could break a line on is refused, on every plane that reads a request head,
/// before anything is resolved.
///
/// The vector: [`parse_head`] splits on CRLF and on a bare LF, so no LF survives into a header value
/// — but a lone CR does, and every inspected request is written out again, name and value verbatim,
/// by a reserializer. An upstream that reads a lone CR as a line break then sees a header the *client*
/// wrote sitting in front of the one sbx strips and replaces: a process in the cage putting its own
/// `Authorization` ahead of a credential it never held.
///
/// All three HTTP/1.1 planes, because each has its own reserializer and each reads its head in its
/// own place. The HTTP/2 plane cannot carry the byte at all, which is where the rule comes from —
/// `wire::a_head_carrying_a_byte_another_parser_could_break_a_line_on_is_refused` pins it against
/// `http::HeaderValue`, the validation HPACK decoding performs there.
///
/// The resolver **panics**: this must be settled from the head alone, so a refusal that reaches a
/// name lookup is one that ran too late to keep the byte off the wire.
#[test]
fn a_request_head_carrying_a_control_byte_is_refused_on_every_plane() {
    let refuser = || -> super::dns::Resolver {
        Box::new(|_| panic!("the head alone settles this, before any name is resolved"))
    };
    let refused = |resp: &str, plane: &str| {
        assert!(
            resp.starts_with("HTTP/1.1 400 Bad Request"),
            "{plane}: {resp:?}"
        );
        assert!(
            resp.contains("X-Sbx-Egress-Reason: bad-request:control-char"),
            "{plane}: {resp:?}"
        );
        assert!(
            !resp.contains("smuggled"),
            "{plane}: the refusal must not echo the smuggled header back: {resp:?}"
        );
    };

    // 1. The tunnelled MITM plane, with the credential this defends: a carriage return in a value.
    let proxy_ca = Arc::new(Ca::ephemeral().unwrap());
    let der = proxy_ca.ca_cert_der();
    let ctx = Arc::new(
        ProxyCtx::new(proxy_ca, policy(&["host.test:*"]))
            .unwrap()
            .with_injections(vec![injection(
                "host.test:*",
                "Authorization",
                "Bearer sbx-issued",
            )])
            .with_resolver(refuser()),
    );
    let resp = through_proxy(
        ctx,
        der,
        "host.test",
        "host.test",
        443,
        b"GET / HTTP/1.1\r\nHost: host.test\r\nX-Note: a\rAuthorization: Bearer smuggled\r\n\r\n",
    )
    .unwrap();
    refused(&resp, "the tunnelled plane");

    // 2. The cleartext plane, and a NUL rather than a carriage return.
    let ctx = Arc::new(
        ProxyCtx::new(
            Arc::new(Ca::ephemeral().unwrap()),
            policy(&["http://upstream.test:*"]),
        )
        .unwrap()
        .with_resolver(refuser()),
    );
    let resp = through_cleartext(
        ctx,
        b"GET http://upstream.test/p HTTP/1.1\r\nHost: upstream.test\r\nX-Note: a\0smuggled\r\n\r\n",
    )
    .unwrap();
    refused(&resp, "the cleartext plane");

    // 3. The absolute-form `https://` plane, and the byte in a header *name* rather than a value.
    let ctx = Arc::new(
        ProxyCtx::new(Arc::new(Ca::ephemeral().unwrap()), policy(&["host.test:*"]))
            .unwrap()
            .with_resolver(refuser()),
    );
    let resp = through_cleartext(
        ctx,
        b"GET https://host.test:443/p HTTP/1.1\r\nHost: host.test\r\nX-No\rte: smuggled\r\n\r\n",
    )
    .unwrap();
    refused(&resp, "the absolute-form https plane");

    // 4. A tab, which a field value may carry, in the request line: after the target, then after
    //    the method, on each plane.
    for (method, path) in [("GET", "/p\t"), ("GET\t", "/p")] {
        let ctx = |rule: &str| {
            let ctx = ProxyCtx::new(Arc::new(Ca::ephemeral().unwrap()), policy(&[rule])).unwrap();
            Arc::new(ctx.with_resolver(refuser()))
        };
        let proxy_ca = Arc::new(Ca::ephemeral().unwrap());
        let der = proxy_ca.ca_cert_der();
        let tunnelled = ProxyCtx::new(proxy_ca, policy(&["host.test:*"]))
            .unwrap()
            .with_resolver(refuser());
        let head = format!("{method} {path} HTTP/1.1\r\nHost: host.test\r\n\r\n");
        let resp = through_proxy(
            Arc::new(tunnelled),
            der,
            "host.test",
            "host.test",
            443,
            head.as_bytes(),
        )
        .unwrap();
        refused(&resp, "a tab on the tunnelled plane");
        for (rule, url) in [
            ("http://upstream.test:*", "http://upstream.test"),
            ("host.test:*", "https://host.test:443"),
        ] {
            let host = url.split('/').nth(2).unwrap();
            let head = format!("{method} {url}{path} HTTP/1.1\r\nHost: {host}\r\n\r\n");
            let resp = through_cleartext(ctx(rule), head.as_bytes()).unwrap();
            refused(&resp, url);
        }
    }
}

/// A body too large to hold is refused **permanently**, at every declared size — including the
/// sizes no shared budget could hold, which must not meet the budget's *transient* refusal instead.
///
/// The two refusals say opposite things to a caller. `signer-body-too-large` says this request will
/// never be taken, whatever happens next; `body-buffer-cap` says the proxy is full at this instant
/// and the very same request goes through once something in flight completes. A declared length
/// above the per-request ceiling is the first at every size, so a client is never told to retry
/// what cannot succeed. With the reservation first, it would be told exactly that above the shared
/// budget: a length no budget could ever admit would produce the transient answer for a permanent
/// condition.
///
/// The three sizes are the three regions: over the per-request ceiling, over the whole shared
/// budget, and the largest a `Content-Length` can declare.
#[test]
fn a_declared_body_above_the_ceiling_is_permanently_refused_at_every_size() {
    let refused = |resp: &str, plane: &str, len: u64| {
        assert!(
            resp.contains("413") && resp.contains(SIGNER_BODY_TOO_LARGE),
            "{plane}, {len} bytes: {resp:?}"
        );
        assert!(
            !resp.contains(BODY_BUFFER_CAP),
            "{plane}, {len} bytes: a permanent refusal must not arrive as the transient one: \
             {resp:?}"
        );
        assert!(
            !resp.contains("100 Continue"),
            "{plane}, {len} bytes: a body already refused must never be invited: {resp:?}"
        );
    };

    for len in [
        crate::allowlist::DEFAULT_BODY_MAX + 1,
        BodyLimits::new(crate::allowlist::DEFAULT_BODY_MAX).total + 1,
        u64::MAX,
    ] {
        // The tunnelled MITM plane.
        let ca = Arc::new(Ca::ephemeral().unwrap());
        let der = ca.ca_cert_der();
        let ctx = Arc::new(
            ProxyCtx::new(ca, policy(&["host.test:*"]))
                .unwrap()
                .with_injections(vec![digesting_injection()])
                .with_resolver(Box::new(|_| Ok(vec![IpAddr::from([127, 0, 0, 1])]))),
        );
        let resp = through_proxy(
            ctx,
            der,
            "host.test",
            "host.test",
            8443,
            format!(
                "POST / HTTP/1.1\r\nHost: host.test\r\nExpect: 100-continue\r\n\
                 Content-Length: {len}\r\n\r\n"
            )
            .as_bytes(),
        )
        .unwrap();
        refused(&resp, "the tunnelled plane", len);

        // The absolute-form `https://` plane, which reads its head in its own place.
        let ctx = Arc::new(
            ProxyCtx::new(Arc::new(Ca::ephemeral().unwrap()), policy(&["host.test:*"]))
                .unwrap()
                .with_injections(vec![digesting_injection()])
                .with_resolver(Box::new(|_| Ok(vec![IpAddr::from([127, 0, 0, 1])]))),
        );
        let resp = through_cleartext(
            ctx,
            format!(
                "POST https://host.test:8443/ HTTP/1.1\r\nHost: host.test\r\n\
                 Expect: 100-continue\r\nContent-Length: {len}\r\n\r\n"
            )
            .as_bytes(),
        )
        .unwrap();
        refused(&resp, "the absolute-form https plane", len);
    }
}

/// The reservation refuses rather than wraps.
///
/// Its callers now settle an over-ceiling length before it is reached, so nothing can currently
/// reach it with a length large enough to overflow the running total. That is exactly why this is
/// pinned: a guard whose arithmetic is safe only because its callers checked something first holds
/// by coincidence, and a wrapped total would admit the request the ceiling exists to refuse.
#[test]
fn the_body_budget_refuses_a_length_that_would_overflow_its_total() {
    let budget = std::sync::atomic::AtomicU64::new(1);
    assert!(
        reserve_body_buffer(
            &budget,
            false,
            u64::MAX,
            BodyLimits::new(crate::allowlist::DEFAULT_BODY_MAX)
        )
        .is_none(),
        "a length that overflows the running total is refused, never wrapped into a small one"
    );
    assert_eq!(
        budget.load(std::sync::atomic::Ordering::Relaxed),
        1,
        "a refused reservation moves nothing"
    );
}

/// The three things the two inspected planes say differently, while they share one admission path.
/// A wrong mapping here is exactly the divergence the shared function exists to prevent — and the
/// `http://`/`https://` detail is interpolated rather than written out, so nothing else pins it.
#[test]
fn each_inspected_plane_keeps_its_own_scheme_proto_and_chunked_rule() {
    use crate::sandbox::control::Proto;
    assert_eq!(super::Plane::Cleartext.scheme(), "http://");
    assert_eq!(super::Plane::HttpsForward.scheme(), "https://");
    assert!(matches!(super::Plane::Cleartext.proto(), Proto::Http));
    assert!(matches!(super::Plane::HttpsForward.proto(), Proto::Https));
    // The cleartext plane forwards no chunked framing at all; the https-forward plane de-chunks
    // and re-frames like the tunneled path, so chunked is forwardable there.
    assert!(!super::Plane::Cleartext.forwards_chunked());
    assert!(super::Plane::HttpsForward.forwards_chunked());
}

/// No inspected plane chooses between the redacting pump and the plain one itself.
///
/// With that block written in each — the counting reader, the tee, and the `masks_reflection`
/// branch — a **security decision** would live in two copies, and a fix could land on one of them
/// alone. `relay_response_body` is the one definition; this counts the call that would reopen the
/// split.
#[test]
fn no_inspected_plane_pumps_a_response_body_itself() {
    for (name, source) in [
        ("cleartext.rs", include_str!("cleartext.rs")),
        ("forward.rs", include_str!("forward.rs")),
        ("tunnel.rs", include_str!("tunnel.rs")),
    ] {
        let production = crate::testutil::production_half(source);
        for pump in ["pump_redacting(", "pump_to_eof("] {
            assert_eq!(
                production.matches(pump).count(),
                0,
                "{name} calls `{pump}` itself — the choice between them belongs to \
                 `relay_response_body`, where it is made once"
            );
        }
        assert!(
            production.contains("relay_response_body("),
            "{name} no longer relays a response through `relay_response_body`: this list names a \
             plane that has moved"
        );
    }
}

/// A tunnel whose second direction the host will not give a thread is ended, not left half-copied,
/// and the refusal does not panic the connection's thread: the call returns an error and the
/// client reads the end of the stream.
#[test]
fn a_tunnel_refused_its_second_thread_ends_without_a_panic() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let upstream = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let (mut test_end, cage_end) = UnixStream::pair().unwrap();
    test_end
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    // A stack larger than any address space, refused the way `RLIMIT_NPROC` refuses a thread (see
    // `conncap`'s own test of the same seam). Run aside, so a tunnel that started anyway, and now
    // waits on an upstream that never speaks, fails this test rather than hanging it.
    let (done_tx, done_rx) = std::sync::mpsc::channel();
    thread::spawn(move || {
        let ended = splice_copy_with(
            std::thread::Builder::new().stack_size(usize::MAX / 8),
            cage_end,
            upstream,
            Arc::new(AtomicU64::new(0)),
            Arc::new(AtomicU64::new(0)),
        );
        let _ = done_tx.send(ended.is_err());
    });
    let ended = done_rx.recv_timeout(Duration::from_secs(10));
    drop(listener);
    assert_eq!(
        ended,
        Ok(true),
        "a tunnel without its second direction ends, as an error"
    );
    let mut buf = [0u8; 1];
    assert_eq!(
        test_end
            .read(&mut buf)
            .expect("the end of the stream, not a timeout"),
        0
    );
}

/// The allow a raw splice is recorded under is the decision and the dial, not the client's receipt
/// of its `200`: a client gone before the `200` reaches it still leaves the allow in the log.
#[test]
fn a_splice_whose_client_left_before_its_200_is_still_logged_as_allowed() {
    let echo = spawn_raw_echo();
    let log = Arc::new(crate::sandbox::control::LogRing::new(
        crate::sandbox::control::LOG_RING_CAP,
    ));
    // The resolver the supervisor asks before it dials waits for the client to be gone, so the
    // `200` is written to a closed socket every time.
    let (gone_tx, gone_rx) = std::sync::mpsc::channel::<()>();
    let gone_rx = std::sync::Mutex::new(gone_rx);
    let ctx = Arc::new(
        ProxyCtx::new(
            Arc::new(Ca::ephemeral().unwrap()),
            policy(&[&format!("tcp://splice.test:{}", echo.port())]),
        )
        .unwrap()
        .with_events(crate::sandbox::proxy::events::for_log(log.clone(), None))
        .unwrap()
        .with_resolver(Box::new(move |_h| {
            let _ = gone_rx
                .lock()
                .unwrap()
                .recv_timeout(Duration::from_secs(10));
            Ok(vec!["127.0.0.1".parse().unwrap()])
        })),
    );
    let dir = TmpDir::new();
    let path = dir.join("proxy.sock");
    let listener = UnixListener::bind(&path).unwrap();
    let served = Arc::clone(&ctx);
    thread::spawn(move || {
        let _ = serve(
            listener,
            served,
            std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
        );
    });
    let mut sock = connect_to(&path);
    write!(sock, "CONNECT splice.test:{} HTTP/1.1\r\n\r\n", echo.port()).unwrap();
    sock.flush().unwrap();
    drop(sock);
    gone_tx.send(()).unwrap();

    let deadline = Instant::now() + Duration::from_secs(10);
    let allowed = loop {
        if let Some(events) = &ctx.events {
            events.flush();
        }
        let allowed = log.snapshot(None, None, true).events.into_iter().any(|e| {
            e.host == "splice.test"
                && e.verdict == crate::sandbox::control::LogVerdict::Allow
                && e.proto == crate::sandbox::control::Proto::Tcp
        });
        if allowed || Instant::now() > deadline {
            break allowed;
        }
        thread::sleep(Duration::from_millis(20));
    };
    assert!(
        allowed,
        "the splice was decided and dialed, so its allow is logged"
    );
}

/// A proxy allowing `allow`, with `reserved` reserved for `gh`, whose names resolve to loopback.
fn reserving_ctx(allow: &[&str], reserved: &[&str]) -> (Arc<ProxyCtx>, CertificateDer<'static>) {
    let ca = Arc::new(Ca::ephemeral().unwrap());
    let ca_der = ca.ca_cert_der();
    let reservations = reserved
        .iter()
        .map(|e| {
            crate::allowlist::Reservation::new(classify(e).unwrap(), vec!["gh".to_string()])
                .unwrap()
        })
        .collect();
    let ctx = ProxyCtx::new(ca, policy(allow).with_reserved(reservations))
        .unwrap()
        .with_resolver(Box::new(|_| Ok(vec![IpAddr::from([127, 0, 0, 1])])));
    (Arc::new(ctx), ca_der)
}

/// A reservation covers only its destination, and refuses a connection whose program cannot be
/// named, as a test's is (no supervisor answers).
#[test]
fn a_reservation_refuses_only_the_destination_it_covers() {
    use crate::sandbox::control::Proto;
    let (ctx, _) = reserving_ctx(&["*.host.test:*"], &["locked.host.test:*"]);
    let refused = |host: &str| {
        refused_by_reservation(&ctx, &Who::nobody(), Proto::Https, host, 443, None, None)
    };
    assert!(refused("locked.host.test"));
    assert!(
        refused("LOCKED.host.test."),
        "matched in the canonical spelling"
    );
    assert!(!refused("open.host.test"));
}

/// Runs `work` against a proxy under `ask` whose `locked.test` is reserved for `gh`, letting go
/// whatever a person is asked, and tells how many times one was, with what the proxy logged and
/// counted. The reservation's own rule leaves `POST` out, which is how a request no rule decides
/// reaches a reserved destination.
fn asked_of_a_reserved_destination<T>(
    work: impl FnOnce(Arc<ProxyCtx>, CertificateDer<'static>) -> T,
) -> (T, usize, Vec<String>, crate::sandbox::egress_stats::Counts) {
    use crate::sandbox::control::{LOG_RING_CAP, LogRing, PendingState, Verdict};
    use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
    let ca = Arc::new(Ca::ephemeral().unwrap());
    let ca_der = ca.ca_cert_der();
    let state = Arc::new(PendingState::new());
    let log = Arc::new(LogRing::new(LOG_RING_CAP));
    let dir = TmpDir::new();
    let stats = Arc::new(crate::sandbox::egress_stats::EgressStats::new(
        dir.join("stats"),
        std::path::Path::new("/t"),
        None,
    ));
    let reserved = classify("{GET}locked.test:*").unwrap();
    let ctx = ProxyCtx::new(
        ca,
        policy(&["{GET}locked.test:*"])
            .with_default(DefaultAction::Ask)
            .with_reserved(vec![
                crate::allowlist::Reservation::new(reserved, vec!["gh".to_string()]).unwrap(),
            ]),
    )
    .unwrap()
    .with_resolver(Box::new(|_| Err(io::Error::other("nothing to resolve"))))
    .with_events(crate::sandbox::proxy::events::for_log(
        log.clone(),
        Some(stats.clone()),
    ))
    .unwrap()
    .with_pending_silent(state.clone());
    let settle = super::events::Settle(ctx.events.clone());
    let stop = AtomicBool::new(false);
    let (done, asked) = thread::scope(|scope| {
        let answerer = scope.spawn(|| {
            let mut asked = 0;
            while !stop.load(SeqCst) {
                if let Some(row) = state.list().first() {
                    state.answer_like(row.seq, Verdict::Allow);
                    asked += 1;
                }
                thread::sleep(Duration::from_millis(5));
            }
            asked
        });
        let done = work(Arc::new(ctx), ca_der);
        stop.store(true, SeqCst);
        (done, answerer.join().unwrap())
    });
    drop(settle);
    let events = log.snapshot(None, None, false).events;
    let told = events.iter().map(|e| e.reason.to_string()).collect();
    let counted = stats.snapshot().get("locked.test").copied();
    (done, asked, told, counted.unwrap_or_default())
}

/// Under `ask`, a destination reserved for other programs is refused without asking, in the words of
/// any reserved destination and on both planes that ask: no answer would open it.
#[test]
fn a_reserved_destination_is_refused_without_asking() {
    let head = "Host: locked.test\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
    for tunneled in [true, false] {
        let (resp, asked, told, counted) = asked_of_a_reserved_destination(|ctx, ca| {
            if tunneled {
                let request = format!("POST / HTTP/1.1\r\n{head}");
                through_proxy(
                    ctx,
                    ca,
                    "locked.test",
                    "locked.test",
                    443,
                    request.as_bytes(),
                )
            } else {
                let request = format!("POST https://locked.test/ HTTP/1.1\r\n{head}");
                through_cleartext(ctx, request.as_bytes())
            }
        });
        let resp = resp.unwrap();
        for part in [" 403 ", BY_MISMATCH, RESERVED_MESSAGE] {
            assert!(resp.contains(part), "tunneled: {tunneled}, {part}: {resp}");
        }
        assert_eq!(asked, 0, "tunneled: {tunneled}");
        assert_eq!(told, [BY_MISMATCH], "tunneled: {tunneled}");
        assert_eq!(
            (counted.blocked, counted.total()),
            (1, 1),
            "tunneled: {tunneled}"
        );
    }
}

/// A program the reservation names is one an answer opens the destination to, so a person is asked.
#[test]
fn a_program_a_reservation_names_is_still_asked_about() {
    for (program, asks) in [("/usr/bin/gh", 1), ("/usr/bin/curl", 0)] {
        let who = Who::named_as(named(program));
        let (decided, asked, ..) = asked_of_a_reserved_destination(|ctx, _| {
            decide_https(
                &ctx,
                "locked.test",
                443,
                "/",
                "POST",
                AskPosture::Park(&who),
            )
            .is_ok()
        });
        assert_eq!((decided, asked), (asks == 1, asks), "{program}");
    }
}

/// A reserved destination is refused inside the tunnel with `by-mismatch`, though a wider `allow`
/// rule covers it, and before any upstream is asked for: the port names nothing.
#[test]
fn a_reserved_destination_is_refused_under_a_wider_allow() {
    let (ctx, ca) = reserving_ctx(&["*.host.test:*"], &["locked.host.test:*"]);
    let request = b"GET / HTTP/1.1\r\nHost: locked.host.test\r\n\r\n";
    let resp = through_proxy(ctx, ca, "locked.host.test", "locked.host.test", 9, request).unwrap();
    assert!(
        resp.contains("403") && resp.contains("by-mismatch"),
        "refused under its own reason: {resp:?}"
    );
    assert!(resp.contains("reserved for other programs"), "{resp:?}");
}

/// The cleartext plane refuses a reserved destination the same way.
#[test]
fn a_reserved_destination_is_refused_in_the_clear() {
    let (ctx, _) = reserving_ctx(&["http://*.host.test"], &["http://locked.host.test"]);
    let resp = through_cleartext(
        ctx,
        b"GET http://locked.host.test/x HTTP/1.1\r\nHost: locked.host.test\r\nConnection: close\r\n\r\n",
    )
    .unwrap();
    assert!(
        resp.contains(" 403 ") && resp.contains("by-mismatch"),
        "{resp:?}"
    );
}

/// A raw splice to a reserved destination is refused before the tunnel is accepted.
#[test]
fn a_reserved_splice_is_refused_before_the_tunnel() {
    let (ctx, _) = reserving_ctx(
        &["tcp://locked.host.test:22"],
        &["tcp://locked.host.test:22"],
    );
    let reply = splice_connect_reply(ctx, "locked.host.test", 22);
    assert!(
        reply.contains("403") && reply.contains("by-mismatch"),
        "{reply:?}"
    );
}

/// The program the supervisor would name from `exe`.
pub(super) fn named(exe: &str) -> super::link::Named {
    super::link::Named {
        exe: exe.to_string(),
        sha256: "ab".repeat(32),
    }
}

/// The line of an allowed request names the program behind it on the two planes that open no TLS, a
/// raw tunnel and a request in the clear, as it does over HTTPS. One nobody named stays without.
#[test]
fn an_allowed_request_outside_tls_names_its_program() {
    use crate::sandbox::control::Proto;
    for (program, proto) in [
        (Some("/usr/bin/gh"), Proto::Tcp),
        (Some("/usr/bin/gh"), Proto::Http),
        (None, Proto::Tcp),
        (None, Proto::Http),
    ] {
        let upstream = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = upstream.local_addr().unwrap().port();
        let log = Arc::new(crate::sandbox::control::LogRing::new(8));
        let ctx = ProxyCtx::new(
            Arc::new(Ca::ephemeral().unwrap()),
            policy(&[
                &format!("tcp://raw.test:{port}"),
                &format!("http://clear.test:{port}"),
            ]),
        )
        .unwrap()
        .with_events(crate::sandbox::proxy::events::for_log(log.clone(), None))
        .unwrap()
        .with_resolver(Box::new(|_| Ok(vec![IpAddr::from([127, 0, 0, 1])])));
        let who = match program {
            Some(program) => Who::named_as(named(program)),
            None => Who::nobody(),
        };
        // The client is gone and the upstream takes the connection and closes it, so both planes
        // end by themselves once the decision is recorded.
        let taken = thread::spawn(move || drop(accept_one(&upstream)));
        let (client, _) = UnixStream::pair().unwrap();
        let _ = match proto {
            Proto::Tcp => splice_l4(client, "raw.test", port, &ctx, &who),
            _ => {
                let target = format!("http://clear.test:{port}/");
                let sent = format!("GET {target} HTTP/1.1\r\nHost: clear.test:{port}\r\n\r\n");
                let head = parse_head(sent.as_bytes()).unwrap();
                handle_cleartext(client, &head, sent.as_bytes(), "GET", &target, &ctx, &who)
            }
        };
        taken.join().unwrap();
        ctx.events.as_ref().unwrap().flush();
        let logged: Vec<_> = (log.snapshot(None, None, false).events.into_iter())
            .filter(|e| e.verdict == crate::sandbox::control::LogVerdict::Allow)
            .map(|e| (e.proto, e.caller))
            .collect();
        assert_eq!(logged, [(proto, program.map(str::to_string))]);
    }
}

/// Over HTTPS/1.1 the line of a request names the program behind it, sent through a tunnel or in
/// the absolute form, allowed or refused for a credential held for another program. One nobody
/// named stays without.
#[test]
fn a_request_over_https_names_its_program() {
    use crate::config::ByOther;
    use crate::sandbox::control::{LogRing, LogVerdict};
    let asked_by = [Some("/usr/bin/gh"), Some("/usr/bin/curl"), None];
    for (tunneled, program) in [true, false]
        .into_iter()
        .flat_map(|tunneled| asked_by.map(|program| (tunneled, program)))
    {
        let case = format!("tunneled: {tunneled}, asked by {program:?}");
        let (addr, upstream_ca, upstream) = spawn_upstream(
            "host.test",
            b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        );
        let port = addr.port();
        let mut roots = RootCertStore::empty();
        roots.add(upstream_ca).unwrap();
        let ca = Arc::new(Ca::ephemeral().unwrap());
        let ca_der = ca.ca_cert_der();
        let log = Arc::new(LogRing::new(8));
        let held = injection("host.test:*", "Authorization", "Bearer sbx-secret");
        let ctx = ProxyCtx::new(ca, policy(&["host.test:*"]))
            .unwrap()
            .with_upstream(Arc::new(client_tls(roots)))
            .with_events(super::events::for_log(log.clone(), None))
            .unwrap()
            .with_resolver(Box::new(|_| Ok(vec![IpAddr::from([127, 0, 0, 1])])))
            .with_injections(vec![held.for_programs(&["gh".to_string()], ByOther::Deny)]);
        let who = match program {
            Some(program) => Who::named_as(named(program)),
            None => Who::nobody(),
        };
        let (client, cage) = UnixStream::pair().unwrap();
        for end in [&client, &cage] {
            end.set_read_timeout(Some(UPSTREAM_WAIT)).unwrap();
        }
        let answer = thread::scope(|threads| {
            let (ctx, who) = (&ctx, &who);
            threads.spawn(move || {
                if tunneled {
                    let tls = ServerConnection::new(ctx.server_config.clone()).unwrap();
                    let tunnel = Box::new(BufReader::new(StreamOwned::new(tls, client)));
                    let _ = serve_tunneled_request(tunnel, ctx, who, "host.test", port);
                } else {
                    let target = format!("https://host.test:{port}/");
                    let sent = format!("GET {target} HTTP/1.1\r\nHost: host.test:{port}\r\n\r\n");
                    let head = parse_head(sent.as_bytes()).unwrap();
                    let bytes = sent.as_bytes();
                    let _ = handle_https_forward(client, &head, bytes, "GET", &target, ctx, who);
                }
            });
            let mut answer = Vec::new();
            if tunneled {
                let mut roots = RootCertStore::empty();
                roots.add(ca_der).unwrap();
                let name = ServerName::try_from("host.test").unwrap();
                let conn = ClientConnection::new(Arc::new(client_tls(roots)), name).unwrap();
                let mut tls = StreamOwned::new(conn, cage);
                let sent = format!(
                    "GET / HTTP/1.1\r\nHost: host.test:{port}\r\nConnection: close\r\n\r\n"
                );
                tls.write_all(sent.as_bytes()).unwrap();
                let _ = tls.read_to_end(&mut answer);
            } else {
                let _ = (&cage).read_to_end(&mut answer);
            }
            String::from_utf8_lossy(&answer).into_owned()
        });
        // A refused request reaches no upstream: the stand-in is let go by a connection of the
        // test's own.
        let allowed = program == Some("/usr/bin/gh");
        if !allowed {
            drop(TcpStream::connect(addr).unwrap());
        }
        upstream.join().unwrap();
        let status = if allowed { " 200 " } else { " 403 " };
        assert!(answer.contains(status), "{case}: {answer:?}");
        ctx.events.as_ref().unwrap().flush();
        let logged: Vec<_> = (log.snapshot(None, None, false).events.into_iter())
            .map(|e| (e.verdict, e.caller))
            .collect();
        let verdict = match allowed {
            true => LogVerdict::Allow,
            false => LogVerdict::Blocked,
        };
        assert_eq!(logged, [(verdict, program.map(str::to_string))], "{case}");
    }
}

/// A program a reservation names may have its destination; one it does not is refused, and so is
/// one that only some of several reservations covering the destination name.
#[test]
fn a_reservation_admits_the_programs_it_names_and_each_must_name_them() {
    use crate::sandbox::control::Proto;
    let (ctx, _) = reserving_ctx(&["*.host.test:*"], &["locked.host.test:*"]);
    let refused = |who: &Who| {
        refused_by_reservation(&ctx, who, Proto::Https, "locked.host.test", 443, None, None)
    };
    assert!(!refused(&Who::named_as(named("/usr/bin/gh"))));
    assert!(refused(&Who::named_as(named("/usr/bin/curl"))));

    let ca = Arc::new(Ca::ephemeral().unwrap());
    let reserve = |entry: &str, by: &str| {
        crate::allowlist::Reservation::new(classify(entry).unwrap(), vec![by.to_string()]).unwrap()
    };
    let both = ProxyCtx::new(
        ca,
        policy(&["*.host.test:*"]).with_reserved(vec![
            reserve("locked.host.test:*", "gh"),
            reserve("*.host.test:443", "git"),
        ]),
    )
    .unwrap();
    assert!(refused_by_reservation(
        &both,
        &Who::named_as(named("/usr/bin/gh")),
        Proto::Https,
        "locked.host.test",
        443,
        None,
        None
    ));
}

/// A credential held for named programs is matched for a connection the supervisor named as one of
/// them, and not for one it named as another.
#[test]
fn a_credential_held_for_a_named_program_is_matched_for_that_program_alone() {
    let held = injection("host.test:*", "Authorization", "Bearer sbx-secret")
        .for_programs(&["gh".to_string()], crate::config::ByOther::Bare);
    let ctx = loopback_ctx(&["host.test:*"]);
    let ctx = Arc::try_unwrap(ctx)
        .ok()
        .expect("one owner")
        .with_injections(vec![held]);
    let creds = ctx.credentials.snapshot();
    let ids = |who: &Who| matching_injection_ids(&creds, "host.test", 443, "/", who, &ctx);
    assert_eq!(ids(&Who::named_as(named("/usr/bin/gh"))), vec![0]);
    assert_eq!(
        ids(&Who::named_as(named("/usr/bin/curl"))),
        Vec::<usize>::new()
    );
    assert!(
        ctx.names_callers_for("host.test", 443) && !ctx.names_callers_for("other.test", 443),
        "a `by` credential has the callers named"
    );
}

/// A request two credentials cover receives one copy of a header they both write: the one declared
/// for the narrower destination, wherever it stands in the configuration, and the last declared
/// where neither is narrower. Credentials that share no header are both received, and one held for a
/// program the connection is not from leaves its place to the wider one.
#[test]
fn a_request_receives_one_copy_of_a_header_two_credentials_write() {
    let ctx = loopback_ctx(&["host.test:*"]);
    let received = |injections: &[HeaderInjection], port: u16, target: &str| {
        let creds = CredentialSet {
            injections: injections.to_vec(),
            needles: Vec::new(),
        };
        let who = Who::named_as(named("/usr/bin/curl"));
        matching_injection_ids(&creds, "host.test", port, target, &who, &ctx)
    };
    let auth = |to: &str| injection(to, "Authorization", "Bearer sbx-secret");
    let narrower_first = [
        ("host.test/v1", "host.test/v1/*"),
        ("host.test/v1/x/*", "host.test/v1/*"),
        ("host.test/v1/*", "host.test"),
        ("host.test/*", "host.test:*"),
        ("host.test:443", "host.test:1-1000"),
        ("host.test:1-1000", "host.test:*"),
        ("host.test:*/v1/*", "host.test:443"),
    ];
    for (narrow, wide) in narrower_first {
        let target = if narrow.ends_with("/v1") {
            "/v1"
        } else {
            "/v1/x/y"
        };
        let case = format!("{narrow} beside {wide}");
        assert_eq!(
            received(&[auth(narrow), auth(wide)], 443, target),
            [0],
            "{case}"
        );
        assert_eq!(
            received(&[auth(wide), auth(narrow)], 443, target),
            [1],
            "{case}"
        );
    }
    let twice = [auth("host.test"), auth("host.test")];
    assert_eq!(received(&twice, 443, "/"), [1], "the last declared");

    let scoped = [auth("host.test"), auth("host.test/v1/*")];
    assert_eq!(
        received(&scoped, 443, "/v2"),
        [0],
        "the narrower covers it not"
    );
    let spelled = [
        injection("host.test", "X-Api-Key", "a"),
        injection("host.test/v1/*", "x_api_key", "b"),
        auth("host.test"),
    ];
    assert_eq!(
        received(&spelled, 443, "/v1/x"),
        [1, 2],
        "one name, two spellings"
    );
    let held = [
        auth("host.test"),
        auth("host.test/v1/*").for_programs(&["gh".to_string()], crate::config::ByOther::Bare),
    ];
    assert_eq!(
        received(&held, 443, "/v1/x"),
        [0],
        "held for another program"
    );
}

/// The absolute-form `https://` plane refuses a reserved destination as the tunnel does.
#[test]
fn a_reserved_destination_is_refused_on_the_absolute_form_plane() {
    let (ctx, _) = reserving_ctx(&["*.host.test:*"], &["locked.host.test:*"]);
    assert!(
        ctx.names_callers_for("locked.host.test", 443)
            && !ctx.names_callers_for("open.host.test", 443),
        "the reserved destination alone has its callers named"
    );
    let resp = through_cleartext(
        ctx,
        b"GET https://locked.host.test/x HTTP/1.1\r\nHost: locked.host.test\r\nConnection: close\r\n\r\n",
    )
    .unwrap();
    assert!(
        resp.contains(" 403 ") && resp.contains("by-mismatch"),
        "{resp:?}"
    );
}

/// The signer feed a proxy records to carries the history its record is masked with, read from the
/// credentials this proxy holds, as the logged path reads it ([`ProxyCtx::redact_logged`]).
#[test]
fn the_signer_feed_carries_the_masking_history_of_the_proxys_credentials() {
    use crate::sandbox::signer_control::{SIGNER_RING_CAP, SignerRing};
    const TOKEN: &str = "signed-in-session-token-0123456789";
    let events = super::events::spawn(super::events::Sinks {
        signer_log: Some(Arc::new(SignerRing::new(SIGNER_RING_CAP))),
        ..Default::default()
    })
    .unwrap();
    let credentials = Arc::new(super::inject::Credentials::new(
        Vec::new(),
        Vec::new(),
        crate::sandbox::redact::MIN_LEN_DEFAULT,
        Vec::new(),
    ));
    assert!(credentials.observe("authorization", &format!("Bearer {TOKEN}"), "api.test"));
    let ctx = ProxyCtx::new(Arc::new(Ca::ephemeral().unwrap()), policy(&["api.test:*"]))
        .unwrap()
        .with_events(events)
        .unwrap()
        .with_shared_credentials(credentials);
    let feed = ctx
        .signer_feed()
        .expect("a launch that keeps a signer feed");
    assert!(
        feed.masking
            .iter()
            .any(|n| n.as_bytes() == TOKEN.as_bytes()),
        "the history the logged path is masked with"
    );
}

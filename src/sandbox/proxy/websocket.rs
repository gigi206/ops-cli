//! WebSocket proxying for the inspected (MITM) TLS path.
//!
//! Once a decrypted request is permitted and turns out to be a `Upgrade: websocket`
//! handshake, the proxy stops parsing HTTP and relays the raw bidirectional byte stream
//! between the in-cage client and the validated upstream. These helpers detect the
//! upgrade, reserialize the upgrade request/response, and pump the two directions.
//!
//! The frame decoder the relay drives — the framing, the `permessage-deflate` inflation, the
//! capture tee and the leak tripwire — is [`super::wsframe`]: none of it is needed to forward a
//! byte, and the relay reaches it only through [`FrameTee`].

use super::capture::CaptureGuard;
use super::wsframe::{Deflate, FrameTee, negotiated_deflate};
use super::*;
use crate::sandbox::control::SecretWay;

/// Whether a decrypted request head is a WebSocket upgrade: a `GET` carrying `Upgrade: websocket`
/// together with a `Connection` header listing the `upgrade` token (the header checks are
/// case-insensitive; `Connection` is a comma-separated token list). All three are required — an
/// `Upgrade` header without `Connection: upgrade` is not an upgrade a client will complete, so it
/// stays on the normal request path.
///
/// The method is part of the question, not an assumption made downstream. RFC 6455 requires `GET`,
/// and the relay below reads the upstream's declining response with the framing rules for a `GET` —
/// so a `HEAD` carrying these headers was routed here and then had its bodiless response awaited as
/// though it had a body, hanging until the read timeout. A non-`GET` upgrade attempt is an ordinary
/// request instead, which is what it is: the normal path strips the hop headers and forces
/// `Connection: close`, so nothing can upgrade through it, and it is judged by its own method.
pub(super) fn is_websocket_upgrade(head: &Head) -> bool {
    let names_token = |header: &str, token: &str| {
        head.header(header)
            .is_some_and(|value| wire::list_names(value, token))
    };
    wire::request_line_method(&head.request_line) == Some("GET")
        && names_token("upgrade", "websocket")
        && names_token("connection", "upgrade")
}

/// Reserialize a WebSocket upgrade handshake for forwarding upstream. Like [`reserialize_request`]
/// it injects any matching credential and strips the client's copy of an injected header, but it
/// PRESERVES the hop-by-hop `Connection` header (and the `Sec-WebSocket-*` set) and writes
/// `Upgrade: websocket`, so the upstream actually performs the upgrade — the opposite of the normal
/// path, which forces `Connection: close`. The client's own `Upgrade` lines are replaced by that
/// one: they may offer a protocol beside the WebSocket. `Proxy-Connection` and `Expect` are still
/// stripped (proxy-local hop headers).
///
/// `force_identity_encoding` replaces the client's content codings with [`IDENTITY_ENCODINGS`], the
/// same rewrite [`reserialize_request`] performs and for the same reason: the caller masks this
/// exchange's response for a reflected credential, and that mask strikes out verbatim occurrences
/// only. A declined upgrade whose body the upstream compressed would carry the credential past it.
/// The two are one question, asked once by the caller.
pub(super) fn reserialize_upgrade(
    head: &Head,
    injections: &[(String, String)],
    force_identity_encoding: bool,
) -> Vec<u8> {
    let mut out = String::with_capacity(head.request_line.len() + 64);
    out.push_str(&head.request_line);
    out.push_str("\r\n");
    for (k, v) in &head.headers {
        if k.eq_ignore_ascii_case("proxy-connection")
            || k.eq_ignore_ascii_case("expect")
            // A credential the client addressed to the proxy hop, never to the origin server —
            // the same rule `reserialize_request` states for every other request, and it was
            // missing only here and on the h2 rebuild. `Connection` is deliberately *not* stripped
            // alongside it: an upgrade needs its `Connection: Upgrade` to survive.
            || k.eq_ignore_ascii_case("proxy-authorization")
            // The framing headers, which describe a body this exchange does not send. An upgrade
            // may legally declare one — `inspect_framing` accepts it, and a handshake carrying
            // `Transfer-Encoding: chunked` is a shape this plane serves — but the upgrade path
            // hands the socket to `relay_upgrade` at the `101` and never reads a body. Left on,
            // they promised the upstream bytes that arrive only after the switch, where they are
            // frames: a strict server waits for them until its deadline and the exchange ends
            // `502`, a lax one answers `101` and reads the client's first frames as the body it
            // was told to expect. Neither is what the client wrote, and neither is what the
            // handshake means, so what is forwarded stops claiming it.
            || k.eq_ignore_ascii_case("content-length")
            || k.eq_ignore_ascii_case("transfer-encoding")
            // The protocols the client offers to switch to, written once below as the WebSocket
            // alone: another offered beside it, on the same line or a second one, is one an
            // upstream may pick instead (`h2c`, with the settings it travels with), and the relay
            // past the `101` is a WebSocket's.
            || k.eq_ignore_ascii_case("upgrade")
            || k.eq_ignore_ascii_case("http2-settings")
        {
            continue;
        }
        if injections.iter().any(|(name, _)| header_name_eq(k, name)) {
            continue;
        }
        // The client's own content codings, dropped so sbx's `identity` below is the only offer the
        // upstream sees — leaving the client's beside it would let the upstream honour `gzip` and
        // hand the response mask bytes it cannot match. Matched as the injected names are, `_` as
        // `-`, so an `Accept_Encoding` a server folds onto the real header goes with them.
        if force_identity_encoding
            && IDENTITY_ENCODINGS
                .iter()
                .any(|(name, _)| header_name_eq(k, name))
        {
            continue;
        }
        out.push_str(k);
        out.push_str(": ");
        out.push_str(v);
        out.push_str("\r\n");
    }
    out.push_str("Upgrade: websocket\r\n");
    if force_identity_encoding {
        for (name, value) in IDENTITY_ENCODINGS {
            out.push_str(name);
            out.push_str(": ");
            out.push_str(value);
            out.push_str("\r\n");
        }
    }
    for (name, value) in injections {
        out.push_str(name);
        out.push_str(": ");
        out.push_str(value);
        out.push_str("\r\n");
    }
    out.push_str("\r\n");
    out.into_bytes()
}

/// The `Sec-WebSocket-Accept` a server owes a handshake carrying `key` (RFC 6455 §4.2.2): the
/// SHA-1 of the key followed by the protocol's own GUID, in base64.
fn accept_for(key: &str) -> String {
    const GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
    let mut sha1 = aws_lc_rs::digest::Context::new(&aws_lc_rs::digest::SHA1_FOR_LEGACY_USE_ONLY);
    sha1.update(key.as_bytes());
    sha1.update(GUID.as_bytes());
    crate::config::base64_encode(sha1.finish().as_ref())
}

/// Whether a `101` switched to the WebSocket `request` asked for: one `Upgrade` naming that
/// protocol alone, and one `Sec-WebSocket-Accept` answering the handshake's one key (RFC 6455
/// §4.1, where a client fails the connection on anything else).
///
/// The status alone is not that answer. A `101` is the switch to whatever protocol the upstream
/// chose, and one that honours `h2c` switches to raw HTTP/2, which the relay would carry as frames
/// it cannot decode: the cage would then reach any path and method of the origin, past every rule
/// on either. The key is checked as well because the proxy is the client of this exchange, and a
/// reply that does not answer it was not written for this handshake.
fn switched_to_websocket(response: &[u8], request: &Head) -> bool {
    let Ok(response) = wire::parse_head(response) else {
        return false;
    };
    let (Some(upgrade), Some(accept), Some(key)) = (
        only_one(&response, "upgrade"),
        only_one(&response, "sec-websocket-accept"),
        only_one(request, "sec-websocket-key"),
    ) else {
        return false;
    };
    upgrade.eq_ignore_ascii_case("websocket") && accept == accept_for(key)
}

/// The value of the header `name` in `head`, trimmed, when `head` carries exactly one.
fn only_one<'h>(head: &'h Head, name: &str) -> Option<&'h str> {
    (head.count(name) == 1)
        .then(|| head.header(name))
        .flatten()
        .map(str::trim)
}

/// Why an upgrade the policy permitted ends in a `502` rather than a WebSocket.
#[derive(Clone, Copy)]
enum Unresolved {
    /// The upstream gave no final head, as the three request planes read it.
    NoFinalHead(NoFinalHead),
    /// The upstream's `101` switched to something other than the WebSocket the handshake asked
    /// for ([`switched_to_websocket`]).
    NotWebSocket,
}

impl From<NoFinalHead> for Unresolved {
    fn from(why: NoFinalHead) -> Self {
        Unresolved::NoFinalHead(why)
    }
}

impl Unresolved {
    /// The refusal reason token this is logged and answered under, from the module's table.
    fn tag(self) -> &'static str {
        match self {
            Unresolved::NoFinalHead(why) => why.tag(),
            Unresolved::NotWebSocket => "upstream-not-websocket",
        }
    }

    /// The sentence the client is answered with, naming the upstream `host` it is about.
    fn sentence(self, host: &str) -> String {
        match self {
            Unresolved::NoFinalHead(why) => why.sentence(host),
            Unresolved::NotWebSocket => format!(
                "`{host}` answered the upgrade with a switch to something other than the \
                 WebSocket it asked for"
            ),
        }
    }
}

/// Answer an upgrade the upstream never resolved, and close.
///
/// The same `502`, the same reason token and the same `error` log line the three request planes
/// give when the upstream gave no final head, because they are the same fact about the server: it
/// was reached and sent no head that can be relayed as its answer. A refusal after interim heads
/// have already crossed is a legal response, and it is the shape `relay_response_head` produces. A
/// `101` that is not a WebSocket's is answered the same way, before anything of it reaches the
/// client.
///
/// The line is what makes the exchange readable. The `allow` was recorded before this plane was
/// entered and it stands — policy did permit the upgrade — but its status never arrives, so without
/// the line a stalled WebSocket shows in `sbx net logs` as an allow with no outcome and no cause.
fn refuse_upgrade(
    br: &mut BufReader<StreamOwned<ServerConnection, UnixStream>>,
    why: Unresolved,
    host: &str,
    ctx: &ProxyCtx,
    port: u16,
    target: &str,
) -> io::Result<()> {
    ctx.push_log(
        crate::sandbox::control::Proto::Https,
        // The name, not `host:port`: the caller reads it out of the `Host` header through
        // `request_authority`, and the port is its own field here, as on the `101` path.
        host,
        port,
        // The pseudo-verb the whole exchange was judged and logged under, so this line sits beside
        // its own allow rather than under the handshake's literal `GET`.
        Some("WS"),
        Some(target),
        crate::sandbox::control::LogVerdict::Error,
        why.tag(),
    );
    write_refusal(
        br.get_mut(),
        "502 Bad Gateway",
        why.tag(),
        &why.sentence(host),
    )?;
    finish_tls(br.get_mut());
    Ok(())
}

/// Forward an allowed WebSocket upgrade and, on a `101`, relay the two TLS streams bidirectionally.
/// The handshake was already inspected by the same verdict as any request (host / path / method /
/// anti-fronting / SSRF / upstream-cert), so the allowlist still governs which host and path may open
/// a WebSocket; from the `101` on, the framed bytes are opaque and relayed verbatim. If the upstream
/// declines the upgrade (any non-`101`), its response is the one to an ordinary `GET`: it is relayed
/// as a normal one when the policy admits that `GET` too (`as_get`, from
/// [`handshake_as_get`]), refused otherwise, and the tunnel closes.
///
/// Takes `br` and `upstream` by value: the response phase owns both streams, and on the `101` path the
/// buffered bytes each `BufReader` read past its head are handed to [`relay_websocket`] to flush first.
///
/// `capture` is the traffic capture of the handshake, already carrying the client's request head. A
/// declined upgrade is captured like any other response (head and body); an accepted one is captured
/// up to and including the `101` and filed there — see the `101` branch for why it cannot wait.
///
/// `redactions` is the response-side reflection backstop, non-empty only for a host an injection
/// targets — the same set [`relay_response_head`] applies to every other relayed head. Both
/// handshake answers pass through it, because an upstream that echoes the injected credential in a
/// header of its own does so as readily here as anywhere else. It reaches no further than the heads:
/// the frames past a `101` are a byte-exact pipe by design, and this function's own contract. When
/// it is non-empty the handshake is forwarded asking for [`IDENTITY_ENCODINGS`], so a declined
/// upgrade's body reaches the mask uncompressed — the invariant every other plane keeps.
///
/// `port` and `target` are the exchange's own, carried in for one purpose: naming the `error` line
/// [`refuse_upgrade`] pushes when the upstream gives no final head this plane can relay.
#[allow(clippy::too_many_arguments)]
pub(super) fn relay_upgrade(
    mut br: BufReader<StreamOwned<ServerConnection, UnixStream>>,
    mut upstream: UpstreamTls,
    inner: &Head,
    injected: &[(String, String)],
    redactions: &[SecretNeedle],
    ctx: &ProxyCtx,
    port: u16,
    target: &str,
    as_get: Result<Option<Rule>, PolicyRefusal>,
    allow_seq: Option<u64>,
    capture: Option<&CaptureGuard>,
    up: Arc<AtomicU64>,
    down: Arc<AtomicU64>,
) -> io::Result<()> {
    // Forward the handshake with its upgrade headers preserved (a handshake carries no body). A
    // non-empty `redactions` is the one question the caller already asked — this exchange's response
    // will be scanned — so the handshake goes up asking for `identity`, or the scan below would run
    // over bytes it cannot read.
    let handshake = reserialize_upgrade(inner, injected, !redactions.is_empty());
    upstream.write_all(&handshake)?;
    up.fetch_add(handshake.len() as u64, Ordering::Relaxed);
    upstream.flush().ok();

    // Read the upstream's response head. A BufReader may read past it into the server's first frames;
    // those buffered bytes are drained below so none is lost.
    //
    // An interim `1xx` is relayed and read past, exactly as [`relay_response_head`] does on the
    // request path, with the one difference this plane exists for: here a `101` *is* the answer.
    // Reading a single head treated a `103 Early Hints` as the upstream's verdict and declined an
    // upgrade the upstream was about to accept. The deadline is taken once, before the loop, so the
    // whole head phase is bounded by one timeout however many interim heads arrive.
    let mut up_br = BufReader::new(upstream);
    let deadline = head_deadline(ctx);
    // The name the handshake's `Host` names, read the way the check that admitted it reads it.
    let host = inner
        .header("host")
        .and_then(request_authority)
        .map(|(host, _)| host)
        .unwrap_or_default();
    let mut interim_seen = 0usize;
    let resp_head = loop {
        // An upstream that closes, resets or runs past the head budget leaves this plane with
        // nothing to relay, and it is answered as the three request planes answer it: a `502`
        // naming the reason, rather than a tunnel that dies with the client holding an upgrade
        // that never resolved. A head past `HEAD_MAX` is refused under its own reason, as
        // `relay_response_head` refuses it; a close, a reset or the deadline is an upstream that
        // closed.
        let head = match read_head_buffered(&mut up_br, HEAD_MAX, deadline) {
            Ok(head) => head,
            Err(e) => {
                let why = if is_oversized_head(&e) {
                    NoFinalHead::HeadTooLarge
                } else {
                    NoFinalHead::UpstreamClosed
                };
                return refuse_upgrade(&mut br, why.into(), &host, ctx, port, target);
            }
        };
        match parse_status_code(&head) {
            Some(code) if (100..200).contains(&code) && code != 101 => {
                // Counted before it is written on, as `relay_response_head` counts it: an upstream
                // that only ever sends interim heads holds one of the proxy's threads and pours
                // bytes into the cage, and this plane had no ceiling at all while the other three
                // stopped at the same small number.
                interim_seen += 1;
                if interim_seen > INTERIM_HEAD_MAX {
                    return refuse_upgrade(
                        &mut br,
                        NoFinalHead::InterimCap.into(),
                        &host,
                        ctx,
                        port,
                        target,
                    );
                }
                write_head_to_client(head, br.get_mut(), &down, redactions)?;
                br.get_mut().flush()?;
            }
            _ => break head,
        }
    };

    // A switch to anything but the WebSocket asked for is refused before the `101` is recorded or
    // reaches the client: past it, the relay carries whatever that protocol is.
    if parse_status_code(&resp_head) == Some(101) && !switched_to_websocket(&resp_head, inner) {
        return refuse_upgrade(&mut br, Unresolved::NotWebSocket, &host, ctx, port, target);
    }

    if parse_status_code(&resp_head) != Some(101) {
        // The upstream declined the upgrade — relay its response as a normal one, then close. The
        // upstream keeps the read timeout it was given (the handshake did not force `Connection:
        // close`), so a keep-alive response without an EOF is bounded by that timeout, not hung.
        if let Some(code) = parse_status_code(&resp_head)
            && code >= 200
        {
            // The bare `set_status`, not `note_final_status`, and the difference is one case: a
            // `401` that would ask a refreshable credential to refresh. No credential is injected
            // into an exchange that reaches here — `refuse_ws_into_injected_host` ends an upgrade
            // toward an injected host before any egress — so there is nothing to refresh and the
            // two would do the same thing. Written here because that is a fact about another
            // function, and a reader of this line cannot see it from where they stand.
            ctx.set_status(allow_seq, code);
        }
        // The connection was opened under the rule that admits the upgrade. A `GET` admitted by
        // another is held to the address that rule may reach, as a parked connection is.
        let refused = match as_get {
            Ok(rule) if reusable(up_br.get_ref(), &host, rule.as_ref()) => None,
            Ok(_) => Some(GetRefused::Address),
            Err(refusal) => Some(GetRefused::Policy(refusal)),
        };
        if let Some(refused) = refused {
            if let Some(c) = capture {
                c.push_response(&resp_head);
            }
            let status = parse_status_code(&resp_head)
                .map_or_else(String::new, |code| format!(" with a {code}"));
            refuse_handshake_as_get(
                br.get_mut(),
                ctx,
                refused,
                &format!(
                    "`{host}` declined the WebSocket{status}, which makes of its handshake an \
                     ordinary `GET`"
                ),
                &host,
                port,
                target,
            )?;
            finish_tls(br.get_mut());
            return Ok(());
        }
        // A declined upgrade is an ordinary response and is relayed as one: sbx's own
        // `Connection: close` in place of whatever the upstream said about its socket — this leg is
        // shut down at the end of this branch, and an upstream that answered `keep-alive` anyway
        // would have told the cage it could send a second request into a connection already going
        // away — and the reflection mask over the head. Written out here rather than routed through
        // [`relay_response_head`], which treats a `101` as an interim head to relay and read past.
        write_head_to_client(
            force_close_in_head(&resp_head),
            br.get_mut(),
            &down,
            redactions,
        )?;
        // Capture the head, then tee the body like any other response. The guard files when this
        // handler returns.
        if let Some(c) = capture {
            c.push_response(&resp_head);
        }
        // Framed like any ordinary response, so the relay ends at the end of the message. The
        // handshake was a `GET` — [`is_websocket_upgrade`] requires it, which is what makes this
        // literal a fact about the request rather than an assumption about it — so no
        // bodiless-method rule applies here.
        let framing = response_framing(&resp_head, "GET");
        // Count the declined response body (`down`) as it streams back to the client.
        let counted = CountingReader::new(FramedBody::new(up_br, &framing), down);
        let mut body = tee_response(counted, capture);
        // Teed ahead of the masking, as on every other plane: the capture masks its own buffers at
        // filing time, so what is stored is masked either way.
        if redactions.is_empty() {
            pump_to_eof(&mut body, br.get_mut())?;
        } else {
            pump_redacting(&mut body, br.get_mut(), redactions)?;
        }
        finish_tls(br.get_mut());
        return Ok(());
    }

    // What the peers agreed for payload compression, decided by this response alone.
    let deflate = negotiated_deflate(&resp_head);
    // A `101` is never the status that asks a credential to refresh, so the bare setter is the whole
    // of what this records; see the declined branch above for the injected-host half of it.
    ctx.set_status(allow_seq, 101);
    // Relay the `101` to the client so it completes the WebSocket handshake. Its own hop headers
    // stand — rewriting the `Connection: Upgrade` out of it would undo the switch the two peers just
    // agreed — but it is masked like any other head sbx relays. The masking is equal-length, so what
    // the client parses is the head the upstream sent.
    write_head_to_client(resp_head.clone(), br.get_mut(), &down, redactions)?;
    br.get_mut().flush()?;
    // Capture the handshake and file it here rather than letting the guard file on return: a
    // WebSocket tunnel can stay open for hours and the log event carries exactly one amendment, so a
    // capture held open would keep the `101` out of `sbx net logs` until the tunnel closed. What is
    // captured is the handshake, both heads; the frames past it are opaque (masked, framed binary)
    // and are not captured.
    if let Some(c) = capture {
        c.push_response(&resp_head);
        c.file_now();
    }
    // Drain what each BufReader already read past its head, then relay the raw TLS streams.
    let upstream_pending = up_br.buffer().to_vec();
    let upstream = up_br.into_inner();
    let client_pending = br.buffer().to_vec();
    let client = br.into_inner();
    // The host this tunnel is bound for, which decides which learned credential the leak tripwire
    // scans for. Read off the handshake's own `Host` rather than threaded down from the CONNECT:
    // `serve_tunneled_request` refuses the request outright unless the CONNECT target, the SNI and
    // this header all name the same host (`authority_bound_to`), so there is one host here and
    // not two.
    let dest = host;
    relay_websocket(
        client,
        &client_pending,
        upstream,
        &upstream_pending,
        deflate,
        &dest,
        TunnelObservers {
            up,
            down,
            capture,
            ctx,
            seq: allow_seq,
        },
    )
}

/// Flush a rustls connection's pending TLS output to its (non-blocking) socket, stopping when the
/// buffer is drained or the socket would block (the rest goes out on the next `POLLOUT`).
pub(super) fn flush_tls<D: rustls::SideData>(
    conn: &mut rustls::ConnectionCommon<D>,
    sock: &mut impl Write,
) -> io::Result<()> {
    while conn.wants_write() {
        match conn.write_tls(sock) {
            Ok(0) => break,
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

/// Read available plaintext from a rustls connection over its (non-blocking) socket: `Some(n>0)` for
/// plaintext, `Some(0)` for end of stream (clean `close_notify` or a socket EOF), `None` when the
/// socket would block (no more data right now — wait for the next `POLLIN`). A partial TLS record
/// yields `None` rather than blocking.
pub(super) fn read_plaintext<D: rustls::SideData>(
    conn: &mut rustls::ConnectionCommon<D>,
    sock: &mut impl Read,
    buf: &mut [u8],
) -> io::Result<Option<usize>> {
    loop {
        match conn.reader().read(buf) {
            Ok(n) => return Ok(Some(n)),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
            // An unclean peer close (a TCP FIN with no TLS `close_notify`) surfaces here as
            // `UnexpectedEof`; for a byte relay that is simply end-of-stream, the same as a clean
            // close, so treat it as EOF and half-close this direction rather than failing the relay.
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(Some(0)),
            Err(e) => return Err(e),
        }
        match conn.read_tls(sock) {
            Ok(0) => return Ok(Some(0)),
            Ok(_) => {
                conn.process_new_packets().map_err(io::Error::other)?;
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Ok(None),
            Err(e) => return Err(e),
        }
    }
}

/// Everything an established tunnel reports its activity to, gathered so the relay and its decoders
/// pass one value rather than five. They travel together because they answer one question between
/// them — what crossed this tunnel — for three different readers: `sbx net live` (the byte
/// counters), `sbx net logs --with-body` (the transcript), and a secret sighting on the event.
pub(super) struct TunnelObservers<'a> {
    /// Bytes cage → upstream, for the live flow view.
    pub(super) up: Arc<AtomicU64>,
    /// Bytes upstream → cage.
    pub(super) down: Arc<AtomicU64>,
    /// The capture the transcript is filed into, when this launch captures bodies.
    pub(super) capture: Option<&'a CaptureGuard>,
    /// The context a secret sighting is recorded through.
    pub(super) ctx: &'a ProxyCtx,
    /// The log event a sighting amends, or `None` when nothing was logged (tests).
    pub(super) seq: Option<u64>,
}

/// Push one direction's bytes through its decoder and act on both things that can come of it: file
/// the transcript when the capture has just filled, and report a configured secret newly seen
/// crossing. One place, so a call site cannot follow the framing and then forget half of it.
///
/// The transcript is filed whenever a direction reaches its cap, and once more when the tunnel ends
/// (in the capture guard's teardown). Each direction has its own trigger, and each fires at most
/// once: one side of a live stream can fill in seconds while the other trickles for hours, so a
/// single shared trigger would strand whichever filled second. The guard drops a filing that would
/// show what it already showed, which is what keeps the count bounded.
fn follow(
    tee: &mut Option<FrameTee>,
    chunk: &[u8],
    way: SecretWay,
    obs: &TunnelObservers,
) -> Followed {
    let Some(tee) = tee.as_mut() else {
        return Followed::default();
    };
    if tee.push(chunk)
        && let Some(c) = obs.capture
    {
        c.file_frames_snapshot();
    }
    let mut out = Followed {
        seen: false,
        blinded: tee.newly_blinded(),
    };
    for name in tee.sightings() {
        obs.ctx.websocket_secret_seen(obs.seq, &name, way);
        out.seen = true;
    }
    out
}

/// What one pass of a direction's decoder concluded, beyond the bytes it moved.
///
/// Two facts rather than one, because the relay owes each a different answer: a sighting is what
/// `websocket_secret` decides on, and a decoder that stopped is the tunnel losing the control that
/// would make that decision at all.
#[derive(Default)]
struct Followed {
    /// A configured secret was newly seen crossing this direction.
    seen: bool,
    /// The decoder just gave up on the framing while a leak scan was configured — see
    /// [`FrameTee::newly_blinded`].
    blinded: bool,
}

/// The needles a tunnel bound for `dest` scans for, on the same rule the request planes use
/// ([`SecretNeedle::scanned_for`]): every declared secret, and every credential the cage *learned*
/// except on the host it was learned from.
///
/// Scanning the whole set here contradicted that rule on the one path where it costs the most. A
/// tunnel to `chat.example` carries the session token the app obtained from `chat.example` in its
/// very first frame; the tripwire read it as a leak, and under `[network] websocket_secret = block`
/// closed the socket the app had just opened — the app cutting its own session off, reported as an
/// exfiltration attempt. The way back is filtered on the same set, so the credential's own service
/// echoing it is not filed as a secret that "came back" either.
fn tunnel_needles(needles: &[SecretNeedle], dest: &str) -> Vec<SecretNeedle> {
    needles
        .iter()
        .filter(|n| n.scanned_for(dest))
        .cloned()
        .collect()
}

/// Hand the cage's pending bytes — the frames it sent behind its handshake, before the `101` — to
/// the outbound tripwire, and then, only if they are allowed to cross, to the upstream.
///
/// One function because the **order** is the property rather than an ordering detail.
///
/// [`crate::allowlist::WebsocketSecret::Block`] states its guarantee in those terms — "the scan runs
/// on each chunk read from the cage, before that chunk is written on, so a secret whole inside one
/// chunk never crosses" — and the relay loop keeps it for every chunk it reads. On this one chunk it
/// was inverted: the frames were written into the upstream's rustls send buffer first, and what
/// follows a sighting is `send_close_notify` + [`flush_tls`], which drains the already-encrypted
/// application data ahead of the close_notify. The secret was delivered and the tunnel was closed
/// behind it — available exactly once per tunnel, on the ~8 KiB a cage that does not wait for the
/// `101` gets to choose.
///
/// A direction whose decoder has *stopped* is refused on the same terms as a sighting: under `block`
/// a tunnel this posture can no longer police must end rather than relay bytes nothing is watching.
fn seed_outbound_pending(
    to_upstream: &mut impl Write,
    pending: &[u8],
    tee: &mut Option<FrameTee>,
    obs: &TunnelObservers,
    blocking: bool,
) -> io::Result<SeededPending> {
    let followed = follow(tee, pending, SecretWay::Out, obs);
    if blocking && (followed.seen || followed.blinded) {
        return Ok(SeededPending {
            followed,
            crossed: false,
        });
    }
    to_upstream.write_all(pending)?;
    Ok(SeededPending {
        followed,
        crossed: true,
    })
}

/// What became of the bytes the cage sent behind its handshake.
struct SeededPending {
    /// What the decoder concluded about them.
    followed: Followed,
    /// Whether they were written into the upstream. `false` means the outbound gate refused them —
    /// nothing was written, and the caller must close the tunnel without relaying anything.
    crossed: bool,
}

/// Relay an established bidirectional connection (a WebSocket) between the cage `client` and the
/// `upstream`, both TLS-terminated, until each direction closes. The handshake was inspected and
/// allowed; from here every byte is opaque (masked frames), relayed verbatim both ways.
///
/// Single-threaded and **non-blocking**: the two rustls `Connection`s cannot be read and written from
/// two threads without aliasing UB, so one thread multiplexes both directions with `poll`. Each
/// direction reads plaintext from its source and buffers it into the destination's rustls send buffer,
/// which is then drained to the socket; a source is not read while its destination still has unflushed
/// output (`wants_write()`), so the buffering is bounded and neither direction couples head-of-line
/// onto the other — a stalled reader on one side cannot block the other. Idle time is parked in `poll`
/// (never in a read), so a live-but-idle channel is never cut; a dead peer that neither sends nor
/// closes is bounded by the connection cap, as for the L4 splice. Each read-side EOF half-closes only
/// that direction (a `close_notify` to the peer), so the reverse direction drains fully before teardown.
/// The bytes each side already read past its head (`*_pending`) are the tunnel's first frames, not a
/// preamble: they go through the outbound gate before anything is written on, and are seeded into the
/// send buffers only once that gate has let them by.
pub(super) fn relay_websocket(
    mut client: StreamOwned<ServerConnection, UnixStream>,
    client_pending: &[u8],
    mut upstream: UpstreamTls,
    upstream_pending: &[u8],
    deflate: Deflate,
    dest: &str,
    obs: TunnelObservers,
) -> io::Result<()> {
    // Only a body-keeping capture has anything to file for a tunnel, so it is narrowed once, here,
    // rather than re-tested at each use — which would leave two spellings of "the capture" in scope
    // and invite a later reader to reach for the wrong one.
    let obs = TunnelObservers {
        capture: obs.capture.filter(|c| c.keeps_body()),
        ..obs
    };
    let TunnelObservers { up, down, ctx, .. } = &obs;

    // One frame decoder per direction, present when this launch has something to do with the frames:
    // a traffic capture to fill, a configured secret to watch for, or both. They see exactly the
    // bytes the relay moves — starting with the ones each side already read past its handshake head,
    // which are frames like any other and would otherwise be missed. With neither consumer the
    // framing is not followed at all and the tunnel is a plain pipe.
    let capture = obs.capture;
    let (to_upstream, to_client) = match capture {
        Some(c) => {
            let (u, d) = c.ws_sinks();
            (Some(u), Some(d))
        }
        None => (None, None),
    };
    // Each direction is decompressed under the peer that COMPRESSES it: the cage's frames by the
    // client parameters, the upstream's by the server ones.
    let (up_deflate, down_deflate) = match deflate.negotiated {
        true => (
            Some(deflate.client_no_context_takeover),
            Some(deflate.server_no_context_takeover),
        ),
        false => (None, None),
    };
    // Whether a secret leaving through this tunnel closes it, from `[network] websocket_secret`.
    // Read from the config policy rather than the effective one: a `--session` overlay amends the
    // rules and carries every setting through untouched, so the two answer the same and this one
    // costs no clone.
    let blocking = obs.ctx.policy.websocket_secret() == crate::allowlist::WebsocketSecret::Block;
    let mut creds = ctx.credentials.snapshot();
    let needles = tunnel_needles(&creds.needles, dest);
    // Under `block` the framing is followed even with nothing to look for yet, because a decoder
    // cannot join a stream it did not start with and the set this tunnel scans against grows while
    // it is open ([`FrameTee::new`]).
    let mut tee_up = FrameTee::new(to_upstream, &needles, up_deflate, blocking);
    let mut tee_down =
        FrameTee::new(to_client, &needles, down_deflate, blocking).map(FrameTee::of_a_host);
    // The transcript is filed whenever a direction reaches its cap, and once more when the tunnel
    // ends (in the capture guard's teardown). Each direction has its own trigger, and each fires at
    // most once: one side of a live stream can fill in seconds while the other trickles for hours,
    // so a single shared trigger would strand whichever filled second. The guard drops a filing that
    // would show what it already showed, which is what keeps the count bounded.
    // Said on the supervisor's stderr, once per direction: the tunnel's own log event carries secret
    // *sightings*, and "the decoder stopped" is not one — filing it as a sighting would name a
    // credential that was never seen. What the reader needs to know is that from here the transcript
    // and the tripwire cover nothing, on a tunnel that may stay open for hours.
    let report_blind = |way: SecretWay| {
        let direction = match way {
            SecretWay::Out => "cage → upstream",
            SecretWay::Back => "upstream → cage",
        };
        crate::diag::warn(&format!(
            "the WebSocket frame decoder for `{dest}` lost the framing on the {direction} \
             direction: the outbound-secret tripwire and the traffic capture cover nothing further \
             on this tunnel"
        ));
    };
    // The bytes the cage already sent behind its handshake are the tunnel's first frames, not a
    // preamble, so they go through the outbound gate before they are written on — see
    // [`seed_outbound_pending`] for why that order is the property and not an ordering detail.
    let pending_up = {
        let mut upstream_writer = upstream.conn.writer();
        seed_outbound_pending(
            &mut upstream_writer,
            client_pending,
            &mut tee_up,
            &obs,
            blocking,
        )?
    };
    if pending_up.followed.blinded {
        report_blind(SecretWay::Out);
    }
    if !pending_up.crossed {
        client.conn.send_close_notify();
        upstream.conn.send_close_notify();
        let _ = flush_tls(&mut client.conn, &mut client.sock);
        let _ = flush_tls(&mut upstream.conn, &mut upstream.sock);
        return Ok(());
    }
    up.fetch_add(client_pending.len() as u64, Ordering::Relaxed);
    // The way back is recorded and never refused, whatever `websocket_secret` says — the same rule
    // the loop below applies to every later inbound chunk — so these are seeded without a gate.
    client.conn.writer().write_all(upstream_pending)?;
    down.fetch_add(upstream_pending.len() as u64, Ordering::Relaxed);
    if follow(&mut tee_down, upstream_pending, SecretWay::Back, &obs).blinded {
        report_blind(SecretWay::Back);
    }

    client.sock.set_nonblocking(true)?;
    upstream.sock.set_nonblocking(true)?;

    let cfd = client.sock.as_raw_fd();
    let ufd = upstream.sock.as_raw_fd();
    let mut c_read_done = false; // client → upstream: client's read side reached EOF
    let mut u_read_done = false; // upstream → client: upstream's read side reached EOF
    let mut c_gone = false; // the client's socket is closed both ways: nothing more reaches it
    let mut u_gone = false; // the upstream's, likewise
    let mut buf = [0u8; 16 * 1024];

    loop {
        // Drain pending TLS output on both sides.
        flush_tls(&mut client.conn, &mut client.sock)?;
        flush_tls(&mut upstream.conn, &mut upstream.sock)?;

        // A side that is gone sends nothing and takes nothing, so what it had sent is all the tunnel
        // still owes the other. The tunnel ends once that has left.
        if (c_gone && !upstream.conn.wants_write()) || (u_gone && !client.conn.wants_write()) {
            break;
        }

        // Re-read the shared credential set. The request planes do this once per request; a tunnel
        // has one request and may outlive it by hours, so reading it only at the `101` left this
        // transport watching for the values that existed then and for nothing the cage acquired
        // afterwards, which is exactly the credential an agent signs in for and then exfiltrates.
        // The comparison is on the `Arc`, so an unchanged set costs a pointer test per pass.
        let latest = ctx.credentials.snapshot();
        if !Arc::ptr_eq(&latest, &creds) {
            creds = latest;
            let fresh = tunnel_needles(&creds.needles, dest);
            if let Some(tee) = tee_up.as_mut() {
                tee.refresh_needles(&fresh);
            }
            if let Some(tee) = tee_down.as_mut() {
                tee.refresh_needles(&fresh);
            }
        }

        // `progressed` tracks whether a read delivered plaintext this pass. One `read_tls` can decrypt
        // several TLS records into rustls's plaintext buffer at once, but a single `reader().read`
        // returns at most `buf`; the rest sits in rustls, invisible to `poll` (which sees only the
        // socket). So while a read makes progress we loop again instead of parking in `poll` — else a
        // burst larger than `buf` on an otherwise-idle stream would strand its tail until the next
        // socket event (which, on a live long-lived WebSocket, may never come).
        let mut progressed = false;

        // client → upstream: read only while the destination can still accept (is not backpressured).
        if !c_read_done && !u_gone && !upstream.conn.wants_write() {
            match read_plaintext(&mut client.conn, &mut client.sock, &mut buf)? {
                Some(0) => {
                    c_read_done = true;
                    upstream.conn.send_close_notify();
                }
                Some(n) => {
                    // Scanned before it is written on, which is the whole of what `block` can
                    // promise: a secret whole inside this chunk does not reach the upstream at all.
                    // One split across chunks had its first part relayed a turn ago, and closing
                    // now stops the rest — the bound is the read size, not the tunnel.
                    let followed = follow(&mut tee_up, &buf[..n], SecretWay::Out, &obs);
                    if followed.blinded {
                        report_blind(SecretWay::Out);
                    }
                    if (followed.seen || followed.blinded) && blocking {
                        // Closed on both legs rather than dropped: a peer told the tunnel ended
                        // stops, where one left waiting on a socket that answers nothing retries.
                        // The sighting is already on the tunnel's own event, which is where a
                        // reader finds out why it ended.
                        client.conn.send_close_notify();
                        upstream.conn.send_close_notify();
                        let _ = flush_tls(&mut client.conn, &mut client.sock);
                        let _ = flush_tls(&mut upstream.conn, &mut upstream.sock);
                        return Ok(());
                    }
                    upstream.conn.writer().write_all(&buf[..n])?;
                    up.fetch_add(n as u64, Ordering::Relaxed);
                    progressed = true;
                }
                None => {}
            }
        }
        // upstream → client: symmetric.
        if !u_read_done && !c_gone && !client.conn.wants_write() {
            match read_plaintext(&mut upstream.conn, &mut upstream.sock, &mut buf)? {
                Some(0) => {
                    u_read_done = true;
                    client.conn.send_close_notify();
                }
                Some(n) => {
                    // The way back is recorded and never refused, whatever `websocket_secret` says.
                    // A secret arriving *into* the cage is not an exfiltration, and the answer the
                    // request planes give it is redaction rather than refusal — which a relay two
                    // peers agreed the framing of cannot do without rewriting their stream.
                    client.conn.writer().write_all(&buf[..n])?;
                    down.fetch_add(n as u64, Ordering::Relaxed);
                    if follow(&mut tee_down, &buf[..n], SecretWay::Back, &obs).blinded {
                        report_blind(SecretWay::Back);
                    }
                    progressed = true;
                }
                None => {}
            }
        }

        // Push out anything just buffered (a close_notify or relayed plaintext) before parking.
        flush_tls(&mut client.conn, &mut client.sock)?;
        flush_tls(&mut upstream.conn, &mut upstream.sock)?;

        // Done when both directions have closed and no TLS output remains to be written.
        if c_read_done && u_read_done && !client.conn.wants_write() && !upstream.conn.wants_write()
        {
            break;
        }

        // A read delivered data — more may be buffered in rustls; drain it before ever blocking. (When
        // both sources are backpressured/closed, nothing progresses and we fall through to `poll` on
        // `POLLOUT`.)
        if progressed {
            continue;
        }

        let c_reads = !c_read_done && !u_gone && !upstream.conn.wants_write();
        let u_reads = !u_read_done && !c_gone && !client.conn.wants_write();
        let mut fds = [
            watched(
                cfd,
                c_reads,
                client.conn.wants_write(),
                c_read_done && !c_gone,
            ),
            watched(
                ufd,
                u_reads,
                upstream.conn.wants_write(),
                u_read_done && !u_gone,
            ),
        ];
        // Nothing to wait for (each source is backpressured and neither has pending output) — a state
        // the done-check above normally covers; break rather than park on a poll with no interest.
        if fds[0].events == 0 && fds[1].events == 0 {
            break;
        }
        // Indefinite: an idle live channel parks here, not in a read, so it is never cut.
        // SAFETY: `fds` is a live two-element stack array holding the client and upstream
        // descriptors, both open for the length of the tunnel, and the count passed is the array's
        // own — so `poll` writes `revents` only within it.
        let rc = unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, -1) };
        if rc < 0 {
            if io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                continue;
            }
            break;
        }
        // Asked of a side watched for its end alone: one that is still read, or written to, says so
        // through the read or the write.
        let closed = |side: &libc::pollfd| {
            side.events == 0 && side.revents & (libc::POLLHUP | libc::POLLERR | libc::POLLNVAL) != 0
        };
        c_gone |= closed(&fds[0]);
        u_gone |= closed(&fds[1]);
    }
    Ok(())
}

/// What `poll` watches one side of a tunnel for: input when the relay `reads` it, room when it has
/// something to `write` to it, and, with neither, its end when the relay has read all it will send
/// (`ended`).
///
/// `poll` reports a closed socket whatever was asked of it, so a side the relay will do nothing
/// about is left out rather than watched for nothing: it would answer every call at once, and the
/// relay would turn on it without end. That is a side held back until the other drains, whose close
/// the read finds when it resumes. One whose reading is over has no read left to find it by, and it
/// is watched.
fn watched(fd: std::os::fd::RawFd, reads: bool, writes: bool, ended: bool) -> libc::pollfd {
    let mut events = 0;
    if reads {
        events |= libc::POLLIN;
    }
    if writes {
        events |= libc::POLLOUT;
    }
    libc::pollfd {
        fd: if events != 0 || ended { fd } else { -1 },
        events,
        revents: 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sandbox::proxy::wsframe::{NEEDLE_VALUE, frame, needle};

    /// A side the relay neither reads nor writes is watched only once its reading is over: `poll`
    /// answers at once for a closed socket nothing is asked of, so one held back until the other
    /// side drains would keep the relay turning for as long as that takes.
    #[test]
    fn a_side_held_back_is_not_watched() {
        let (held, peer) = std::os::unix::net::UnixStream::pair().unwrap();
        drop(peer);
        let ready = |ended| {
            let mut fds = [watched(held.as_raw_fd(), false, false, ended)];
            // SAFETY: `fds` is a live one-element array, and the count passed is its own.
            unsafe { libc::poll(fds.as_mut_ptr(), 1, 0) }
        };
        assert_eq!(ready(false), 0, "held back: left out");
        assert_eq!(
            ready(true),
            1,
            "read to its end: its close is what is waited for"
        );
    }

    /// The method is part of what makes a head a WebSocket handshake, not an assumption about it.
    ///
    /// RFC 6455 requires `GET`, and the declined-upgrade path frames the upstream's response with
    /// the rules for a `GET`. A `HEAD` carrying the upgrade headers was routed here anyway, and its
    /// bodiless response was then read as though it had the body its `Content-Length` announced —
    /// waiting for bytes that never come, until the read timeout.
    #[test]
    fn only_a_get_carrying_the_upgrade_headers_is_a_websocket_handshake() {
        let head = |method: &str| {
            wire::parse_head(
                format!(
                    "{method} /socket HTTP/1.1\r\nHost: chat.example\r\nUpgrade: websocket\r\n\
                     Connection: Upgrade\r\nSec-WebSocket-Version: 13\r\n\r\n"
                )
                .as_bytes(),
            )
            .expect("a well-formed head")
        };
        assert!(is_websocket_upgrade(&head("GET")));
        // The token is read with its `OWS` taken off and nothing else.
        let upgrade = |value: &str| {
            let text = format!(
                "GET /socket HTTP/1.1\r\nHost: chat.example\r\nUpgrade: {value}\r\n\
                 Connection: Upgrade\r\n\r\n"
            );
            is_websocket_upgrade(&wire::parse_head(text.as_bytes()).expect("a well-formed head"))
        };
        assert!(upgrade("h2c,\twebsocket"));
        assert!(!upgrade("\u{a0}websocket"));
        for method in ["HEAD", "POST", "PUT", "DELETE", "OPTIONS"] {
            assert!(
                !is_websocket_upgrade(&head(method)),
                "`{method}` with the upgrade headers is an ordinary request, not a handshake"
            );
        }
    }

    /// A tunnel must not scan for a credential the cage learned on the very host the tunnel goes to.
    ///
    /// `carries_secret` already waves that case through on the request planes ([`SecretNeedle::scanned_for`]):
    /// re-sending a session token to the service that issued it is the app using its own sign-in.
    /// The tunnel scanned the whole set instead, so under `[network] websocket_secret = block` the
    /// first frame carrying the app's own token closed the socket it had just opened — the app
    /// cutting off its own session, reported as an exfiltration attempt.
    ///
    /// The declared needle and the needle learned on *another* host are asserted kept in the same
    /// breath, so the filter cannot be satisfied by scanning for nothing.
    #[test]
    fn a_tunnel_does_not_scan_for_a_credential_learned_on_its_own_host() {
        const OWN: &str = "SESSION-TOKEN-OWN-HOST-01";
        const OTHER: &str = "SESSION-TOKEN-OTHER-HOST-1";
        let creds = Credentials::new(
            Vec::new(),
            vec![SecretNeedle::named("declared", NEEDLE_VALUE.to_vec())],
            crate::sandbox::redact::MIN_LEN_DEFAULT,
            Vec::new(),
        );
        assert!(
            creds.observe("Authorization", &format!("Bearer {OWN}"), "chat.example"),
            "the needle learned on the tunnel's own host is the premise of this test"
        );
        assert!(
            creds.observe("Authorization", &format!("Bearer {OTHER}"), "other.example"),
            "the needle learned elsewhere is the premise of this test"
        );

        let all = creds.snapshot();
        let kept = tunnel_needles(&all.needles, "chat.example");
        let has =
            |needles: &[SecretNeedle], value: &[u8]| needles.iter().any(|n| n.as_bytes() == value);
        assert!(
            !has(&kept, OWN.as_bytes()),
            "a credential learned on chat.example must not be scanned for on a tunnel to \
             chat.example — the app's own authenticated stream is not a leak"
        );
        assert!(
            has(&kept, OTHER.as_bytes()),
            "a credential learned on another host is exactly what this tripwire exists to catch"
        );
        assert!(
            has(&kept, NEEDLE_VALUE),
            "a declared secret is scanned for everywhere, destination included"
        );
        // The exemption is scoped to the one host: the same tunnel to anywhere else still scans it.
        assert!(
            has(
                &tunnel_needles(&all.needles, "elsewhere.example"),
                OWN.as_bytes()
            ),
            "the exemption must be the host it was learned on and no other"
        );
    }

    /// The handshake forwarded upstream does not promise a body the upgrade never sends.
    ///
    /// A handshake may legally declare framing — `inspect_framing` accepts it and
    /// `an_open_websocket_holds_no_body_budget` pins the shape — but the upgrade path hands the
    /// socket to [`relay_upgrade`] at the `101` and reads no body at all. The reserializer keeps
    /// `Connection`/`Upgrade` on purpose, and it used to keep what sat beside them: the upstream was
    /// told to expect bytes that arrive only after the switch, where they are frames. A strict
    /// server waits for them until its deadline and the exchange ends `502`; a lax one answers
    /// `101` and reads the client's first frames as the body. The rest of the head is untouched:
    /// what the handshake means is carried, what it does not mean is not.
    #[test]
    fn the_forwarded_handshake_promises_no_body() {
        let head = wire::parse_head(
            b"GET /chat HTTP/1.1\r\nHost: chat.example\r\nUpgrade: websocket\r\n\
              Connection: Upgrade\r\nSec-WebSocket-Version: 13\r\n\
              Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
              Transfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\n",
        )
        .expect("a well-formed head");
        let wire = String::from_utf8(reserialize_upgrade(&head, &[], false)).expect("ascii");

        let lower = wire.to_ascii_lowercase();
        assert!(
            !lower.contains("transfer-encoding") && !lower.contains("content-length"),
            "the framing headers must not reach the upstream: {wire}"
        );
        // What the upgrade is made of still travels, or the upstream performs no upgrade at all.
        for kept in [
            "Upgrade: websocket",
            "Connection: Upgrade",
            "Sec-WebSocket-Key",
            "Host: chat.example",
        ] {
            assert!(wire.contains(kept), "`{kept}` must survive: {wire}");
        }
    }

    /// The handshake offers the WebSocket protocol and nothing else. A client that lists another
    /// protocol beside it (`h2c`), on the same line or a second one, would let an upstream that
    /// honours that one switch to it, and the cage would then speak raw HTTP/2 to the origin,
    /// past every rule on path and method.
    #[test]
    fn the_forwarded_handshake_offers_the_websocket_protocol_alone() {
        let head = wire::parse_head(
            b"GET /chat HTTP/1.1\r\nHost: chat.example\r\nUpgrade: h2c, websocket\r\n\
              Upgrade: h2c\r\nConnection: Upgrade, HTTP2-Settings\r\n\
              HTTP2-Settings: AAMAAABkAAQAAP__\r\nSec-WebSocket-Version: 13\r\n\
              Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n",
        )
        .expect("a well-formed head");
        let wire = String::from_utf8(reserialize_upgrade(&head, &[], false)).expect("ascii");
        let upgrades: Vec<&str> = wire
            .lines()
            .filter(|l| l.to_ascii_lowercase().starts_with("upgrade:"))
            .collect();
        assert_eq!(upgrades, ["Upgrade: websocket"], "{wire}");
        assert!(
            !wire.to_ascii_lowercase().contains("http2-settings:"),
            "{wire}"
        );
    }

    /// The `Sec-WebSocket-Accept` a server owes a key, from RFC 6455 §1.3's own example, and a
    /// `101` is taken for a WebSocket only when it switches to that protocol alone and answers the
    /// key the handshake carried.
    #[test]
    fn a_101_is_a_websocket_only_when_it_switches_to_one_and_answers_the_key() {
        let request = wire::parse_head(
            b"GET /chat HTTP/1.1\r\nHost: chat.example\r\nUpgrade: websocket\r\n\
              Connection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n",
        )
        .expect("a well-formed head");
        // Worked out with Python's `hashlib.sha1` and `base64`, as the RFC prints it.
        assert_eq!(
            accept_for("dGhlIHNhbXBsZSBub25jZQ=="),
            "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
        );
        let answer = |upgrade: &str, accept: &str| {
            format!(
                "HTTP/1.1 101 Switching Protocols\r\n{upgrade}Connection: Upgrade\r\n{accept}\r\n"
            )
        };
        let good = "Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n";
        assert!(switched_to_websocket(
            answer("Upgrade: websocket\r\n", good).as_bytes(),
            &request
        ));
        assert!(switched_to_websocket(
            answer("Upgrade: WebSocket\r\n", good).as_bytes(),
            &request
        ));
        for (upgrade, accept) in [
            ("Upgrade: h2c\r\n", good),
            ("Upgrade: h2c, websocket\r\n", good),
            ("Upgrade: websocket\r\nUpgrade: h2c\r\n", good),
            ("", good),
            ("Upgrade: websocket\r\n", ""),
            (
                "Upgrade: websocket\r\n",
                "Sec-WebSocket-Accept: test-accept\r\n",
            ),
            (
                "Upgrade: websocket\r\n",
                "Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\
                 Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n",
            ),
        ] {
            assert!(
                !switched_to_websocket(answer(upgrade, accept).as_bytes(), &request),
                "{upgrade:?} {accept:?}"
            );
        }
        // No key in the handshake, or two: there is nothing one answer could be checked against.
        for keys in ["", "Sec-WebSocket-Key: a\r\nSec-WebSocket-Key: b\r\n"] {
            let request = wire::parse_head(
                format!("GET / HTTP/1.1\r\nHost: h\r\nUpgrade: websocket\r\n{keys}\r\n").as_bytes(),
            )
            .unwrap();
            assert!(!switched_to_websocket(
                answer("Upgrade: websocket\r\n", good).as_bytes(),
                &request
            ));
        }
    }

    /// The credential the client addressed to the **proxy hop** must not reach the origin server.
    ///
    /// `reserialize_request` drops `Proxy-Authorization` on both HTTP/1.1 planes, saying why in as
    /// many words; the upgrade reserializer did not, so a `ws://`/`wss://` handshake handed the
    /// far end a secret that was meant for sbx. `Connection` is asserted to survive in the same
    /// breath, because an upgrade needs it and a blanket hop-by-hop strip would break the feature
    /// this function exists for.
    #[test]
    fn a_websocket_upgrade_does_not_hand_the_proxy_credential_to_the_origin() {
        let head = Head {
            request_line: "GET /chat HTTP/1.1".to_string(),
            headers: vec![
                ("Host".to_string(), "example.com".to_string()),
                ("Upgrade".to_string(), "websocket".to_string()),
                ("Connection".to_string(), "Upgrade".to_string()),
                (
                    "Proxy-Authorization".to_string(),
                    "Basic c2J4OnNlY3JldA==".to_string(),
                ),
            ],
        };
        let wire = String::from_utf8(reserialize_upgrade(&head, &[], false)).expect("ascii");
        assert!(
            !wire.to_ascii_lowercase().contains("proxy-authorization"),
            "the proxy-hop credential was forwarded to the origin:\n{wire}"
        );
        assert!(
            !wire.contains("c2J4OnNlY3JldA=="),
            "the credential value survived under some other spelling:\n{wire}"
        );
        assert!(
            wire.contains("Connection: Upgrade"),
            "the upgrade's own Connection header must survive:\n{wire}"
        );
    }

    /// An upgrade whose response will be scanned for a reflected credential is forwarded asking for
    /// `identity`, exactly as an ordinary request on that host is.
    ///
    /// The mask the declining answer's body passes through strikes out verbatim occurrences, and a
    /// compressed body holds none. This plane copied the client's `Accept-Encoding` upstream, so a
    /// host that declined the upgrade with a gzipped body echoing the injected credential handed it
    /// back to the cage in the clear. The scoping is the other half: a handshake nothing scans keeps
    /// the client's own offer, since no body is read looking for a value.
    #[test]
    fn an_upgrade_whose_response_will_be_scanned_is_asked_for_uncompressed() {
        let head = Head {
            request_line: "GET /socket HTTP/1.1".to_string(),
            headers: vec![
                ("Host".to_string(), "api.example.com".to_string()),
                ("Upgrade".to_string(), "websocket".to_string()),
                ("Connection".to_string(), "Upgrade".to_string()),
                ("Accept-Encoding".to_string(), "gzip, br".to_string()),
                ("Grpc-Accept-Encoding".to_string(), "gzip".to_string()),
                // The same offers under the spelling a server may fold onto the real header.
                ("Accept_Encoding".to_string(), "gzip".to_string()),
                ("Grpc_Accept_Encoding".to_string(), "gzip".to_string()),
            ],
        };
        for scanned in [true, false] {
            let wire = String::from_utf8(reserialize_upgrade(&head, &[], scanned))
                .expect("ascii")
                .to_ascii_lowercase();
            // Matched per line, because `grpc-accept-encoding: identity` contains the other
            // header's spelling as a substring and a `contains` over the whole head would accept
            // either one alone.
            let lines: Vec<&str> = wire.lines().map(str::trim_end).collect();
            if scanned {
                assert!(
                    lines.contains(&"accept-encoding: identity")
                        && lines.contains(&"grpc-accept-encoding: identity"),
                    "a handshake whose answer will be scanned must be asked for uncompressed on \
                     both the HTTP coding and gRPC's own: {lines:?}"
                );
                assert!(
                    !wire.contains("gzip"),
                    "and the client's own offer must not travel beside it: {wire:?}"
                );
            } else {
                assert!(
                    lines.contains(&"accept-encoding: gzip, br")
                        && lines.contains(&"grpc-accept-encoding: gzip"),
                    "a handshake nothing scans keeps the client's own offer: {lines:?}"
                );
            }
            assert!(
                lines.contains(&"connection: upgrade"),
                "the upgrade's own hop headers still survive: {lines:?}"
            );
        }
    }

    /// The frames a cage pipelines behind its handshake are gated BEFORE they are written upstream.
    ///
    /// `WebsocketSecret::Block` states its guarantee as an order — "the scan runs on each chunk read
    /// from the cage, before that chunk is written on, so a secret whole inside one chunk never
    /// crosses" — and the relay loop keeps it for every chunk it reads. On this one chunk the write
    /// came first: the frames were already in the upstream's rustls send buffer, and the `flush_tls`
    /// that follows the close drains encrypted application data ahead of the close_notify, so the
    /// secret was delivered and the tunnel was closed behind it. A cage that does not wait for the
    /// `101` chooses those bytes, so the bypass was available exactly once per tunnel, on the frames
    /// the attacker picks.
    #[test]
    fn frames_pipelined_behind_the_handshake_are_gated_before_they_are_written_upstream() {
        let ctx = ProxyCtx::new(
            Arc::new(Ca::ephemeral().unwrap()),
            crate::allowlist::EgressPolicy::default(),
        )
        .unwrap();
        let obs = TunnelObservers {
            up: Arc::new(AtomicU64::new(0)),
            down: Arc::new(AtomicU64::new(0)),
            capture: None,
            ctx: &ctx,
            seq: None,
        };
        // Exactly what a cage writes in the same `write_all` as its upgrade request head: a masked
        // text frame carrying a declared secret.
        let carrying = frame(0x1, NEEDLE_VALUE, Some([0x37, 0xfa, 0x21, 0x3d]));
        let ordinary = frame(0x1, br#"{"hello":"world"}"#, Some([1, 2, 3, 4]));

        let mut tee = FrameTee::new(None, &[needle()], None, false);
        let mut upstream = Vec::new();
        let seeded = seed_outbound_pending(&mut upstream, &carrying, &mut tee, &obs, true).unwrap();
        assert!(
            seeded.followed.seen,
            "the pipelined frame carries the value the tripwire exists for"
        );
        assert!(!seeded.crossed, "so under `block` it must not cross");
        assert!(
            upstream.is_empty(),
            "not one byte may reach the upstream's send buffer: {upstream:?}"
        );

        // Under `warn` the tunnel stays byte-exact, sighting or not — so this cannot be satisfied by
        // a gate that never writes.
        let mut tee = FrameTee::new(None, &[needle()], None, false);
        let mut upstream = Vec::new();
        let seeded =
            seed_outbound_pending(&mut upstream, &carrying, &mut tee, &obs, false).unwrap();
        assert!(seeded.followed.seen && seeded.crossed);
        assert_eq!(upstream, carrying, "`warn` records and relays");

        // And ordinary pipelined frames cross under `block` too: what closes the tunnel is the
        // sighting, never the pipelining.
        let mut tee = FrameTee::new(None, &[needle()], None, false);
        let mut upstream = Vec::new();
        let seeded = seed_outbound_pending(&mut upstream, &ordinary, &mut tee, &obs, true).unwrap();
        assert!(!seeded.followed.seen && seeded.crossed);
        assert_eq!(upstream, ordinary);

        // A frame marked compressed where no compression was agreed is one the decoder cannot read,
        // nor anything after it: `block` lets nothing cross that it no longer watches.
        let mut unreadable = ordinary.clone();
        unreadable[0] |= 0x40;
        for blocking in [true, false] {
            let mut tee = FrameTee::new(None, &[needle()], None, false);
            let mut upstream = Vec::new();
            let seeded =
                seed_outbound_pending(&mut upstream, &unreadable, &mut tee, &obs, blocking)
                    .unwrap();
            assert!(seeded.followed.blinded && !seeded.followed.seen);
            assert_eq!(seeded.crossed, !blocking);
            let sent = if blocking { &[][..] } else { &unreadable };
            assert_eq!(upstream, sent, "blocking: {blocking}");
        }
    }

    /// Under `block`, the first frame of a compressed message that carries a declared secret is
    /// gated like any chunk: it does not reach the upstream, although the message it opens has not
    /// ended. The frame is compressed the way a `permessage-deflate` client sends it, flushed where
    /// it ends.
    #[test]
    fn a_compressed_frame_carrying_a_secret_is_gated_before_its_message_ends() {
        use miniz_oxide::deflate::core::{CompressorOxide, TDEFLFlush, compress};
        let ctx = ProxyCtx::new(
            Arc::new(Ca::ephemeral().unwrap()),
            crate::allowlist::EgressPolicy::default(),
        )
        .unwrap();
        let obs = TunnelObservers {
            up: Arc::new(AtomicU64::new(0)),
            down: Arc::new(AtomicU64::new(0)),
            capture: None,
            ctx: &ctx,
            seq: None,
        };
        let flags = miniz_oxide::deflate::core::create_comp_flags_from_zip_params(9, -15, 0);
        let mut c = CompressorOxide::new(flags);
        let mut text = b"token=".to_vec();
        text.extend_from_slice(NEEDLE_VALUE);
        let mut body = vec![0u8; text.len() * 2 + 64];
        let (_, consumed, n) = compress(&mut c, &text, &mut body, TDEFLFlush::Sync);
        assert_eq!(consumed, text.len());
        body.truncate(n);
        let mut opening = frame(0x1, &body, Some([0x37, 0xfa, 0x21, 0x3d]));
        opening[0] = 0x41; // RSV1 | text, and not the message's last frame
        assert!(
            !opening
                .windows(NEEDLE_VALUE.len())
                .any(|w| w == NEEDLE_VALUE),
            "the secret must not cross in the clear, else this tests nothing"
        );

        let mut tee = FrameTee::new(None, &[needle()], Some(false), false);
        let mut upstream = Vec::new();
        let seeded = seed_outbound_pending(&mut upstream, &opening, &mut tee, &obs, true).unwrap();
        assert!(
            seeded.followed.seen,
            "the frame's bytes decode to the secret"
        );
        assert!(
            !seeded.crossed && upstream.is_empty(),
            "so under `block` it does not cross"
        );
    }
}

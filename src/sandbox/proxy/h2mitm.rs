//! The HTTP/2 (gRPC) man-in-the-middle path, for a CONNECT to a designated `[network] http2` host.
//!
//! It is a sibling of the synchronous HTTP/1.1 tail of [`handle_client`](super::handle_client), not a rewrite of it: the
//! sync path is untouched. Because the `h2` crate is async (tokio-based), the whole branch runs on a
//! **per-connection current-thread tokio runtime** built and dropped inside [`handle`], so tokio
//! never leaks into sbx's std-thread world.
//!
//! Security parity with the HTTP/1.1 path is the invariant, and it is not a parity maintained by
//! hand: every stream goes through [`decide_https`], the same function the tunnel and the
//! absolute-form forward call, so there is one policy decision rather than three that must be kept
//! in step. This path passes [`AskPosture::RefuseUnsupported`](super::AskPosture), which is the
//! single way it diverges — see the call site for why it cannot park. The `:authority` is
//! re-verified against the CONNECT host **per stream** (h2 lets a client vary it), every stream's
//! connection is the supervisor's as it is on the other planes (a check where the name would be
//! resolved, the connection itself where one is opened, the address guard applied by the supervisor
//! to both), the upstream cert is validated as [`connect_upstream`](super::connect_upstream)
//! validates it, and gRPC is HTTP/2 end-to-end (no downgrade). The secret machinery is replicated
//! too: the outbound tripwire ([`carries_secret`]) refuses a request whose head or trailers carry a
//! configured secret verbatim, matching host-scoped credentials are injected (strip-and-replace)
//! onto the upstream request, and a reflected secret is masked out of the response
//! DATA/headers/trailers for an injection-target host ([`relay_body_redacting`]).

#![allow(
    clippy::expect_used,
    reason = "both `expect`s build a response from a `StatusCode` and a reason token compiled into sbx (`&'static str`: this module's literals and the shared refusal tables' `tag()`s), each a lowercase ASCII word, which is the whole of what `Response::builder` validates"
)]

use super::capture::CapBuf;
use super::inject::{
    CredentialSet, Credentials, HeaderLookup, RequestFacts, ResponseMask,
    pairs_for as injection_values,
};
use super::link::{Asked, Checked};
use super::ssrf::{ConnectRefusal, ip_refusal};
use super::{
    AskPosture, BY_MISMATCH, BY_MISMATCH_MESSAGE, ProxyCtx, RESERVED_MESSAGE, SIGNER_REFUSED,
    SecretNeedle, StatKind, authority_bound_to, carries_secret, decide_https, header_name_eq,
    is_connection_bound_challenge, matching_injection_ids, note_final_status, redact_in_place,
    refused_by_reservation, signer_refusal_message, sni_bound_to, upstream_server_name,
    withheld_by_deny,
};
use crate::allowlist::Rule;
use crate::sandbox::control::{HttpVer, LogVerdict, Proto, RpcKind};
use bytes::Bytes;
use futures_util::stream::{FuturesUnordered, StreamExt};
use http::{Method, Request, Response, StatusCode};
use std::io;
use std::net::IpAddr;
use std::sync::Arc;
use tokio::io::AsyncWriteExt;

/// The most concurrent h2 streams the proxy carries on one tunnel — h2 multiplexes, so the
/// per-connection thread cap no longer bounds request count; this does. Advertised to the client
/// (SETTINGS) and enforced as a backstop when accepting.
const MAX_STREAMS: u32 = 256;
/// The largest decoded header list the proxy accepts on an h2 connection — bounds an HPACK
/// decompression bomb. 64 KiB is ample for gRPC.
///
/// Applied on **both** legs. The cage-facing one is the obvious half, but the proxy is a MITM: it
/// decodes the upstream's response headers too, and a remote server is untrusted here by the same
/// rule that makes its certificate worth validating. `h2::client::handshake` uses h2's own default
/// of `16 << 20` — 16 MiB per connection, kept alive by the tunnel's pool — so leaving the upstream
/// leg unbounded left the larger of the two doors open.
const MAX_HEADER_LIST: u32 = 64 * 1024;
/// The most overhead of small DATA frames an h2 connection may run up before they are read, on
/// either leg ([`small_frames`]). h2 charges a frame what it falls short of 256 bytes by, gives it
/// back once the frame is read, and closes the connection, with every stream on it, when this is
/// spent.
///
/// Flow control counts the bytes a peer sends ahead of its reader, 65,535 on a connection, and not
/// the memory each frame takes however little it carries. This is what lets that whole window
/// arrive in frames of 16 bytes: a gRPC stream of short messages may come in one burst, or go on
/// while a client pauses.
const MOST_SMALL_FRAMES: usize = 65_535 * 16;
/// What h2 allows by itself, and the least a connection gets: a hundred frames of next to nothing.
const LEAST_SMALL_FRAMES: usize = 256 * 100;

/// How long a tunnel that was told it ends may still take to close. The program is asked to
/// acknowledge the end, which one that no longer reads never does.
const LEAVING: std::time::Duration = std::time::Duration::from_secs(1);

/// The overhead of small DATA frames each connection may run up, on a host with `ram` bytes of memory
/// whose proxy serves `max_conns` connections at once.
///
/// What is charged is memory of the host's, outside the cage's own limit, that a cage reaches by
/// opening connections and reading nothing. So the connections of a proxy that serves all it may are
/// held together to the share of the host that request bodies are
/// ([`super::BODY_BUDGET_RAM_SHARE`]), counting two legs for each: a tunnel's streams share one
/// upstream connection, and it opens another only for another credential set or behind an upstream
/// that binds an identity to the connection ([`UpstreamPool`]). The share is of what h2 charges; the
/// frames take more than that, up to between two and three times as much while they arrive.
///
/// A host whose memory is not known gets the most, as bodies do.
pub(super) fn small_frames(max_conns: usize, ram: Option<u64>) -> usize {
    let Some(ram) = ram else {
        return MOST_SMALL_FRAMES;
    };
    let legs = (max_conns as u64).saturating_mul(2).max(1);
    let each = ram / super::BODY_BUDGET_RAM_SHARE / legs;
    usize::try_from(each)
        .unwrap_or(MOST_SMALL_FRAMES)
        .clamp(LEAST_SMALL_FRAMES, MOST_SMALL_FRAMES)
}

/// The HTTP/2 settings of the leg the cage is on.
fn cage_leg(ctx: &ProxyCtx) -> h2::server::Builder {
    let mut leg = h2::server::Builder::new();
    leg.max_concurrent_streams(MAX_STREAMS)
        .max_header_list_size(MAX_HEADER_LIST)
        .data_frame_budget(ctx.small_frames);
    leg
}

/// Entry from the sync [`super::handle_client`]: run the whole HTTP/2 MITM for one CONNECT on a
/// per-connection current-thread runtime, confined here.
pub(super) fn handle(
    client: std::os::unix::net::UnixStream,
    connect_host: &str,
    port: u16,
    ctx: &ProxyCtx,
    who: &super::Who,
) -> io::Result<()> {
    runtime()?.block_on(serve(client, connect_host, port, ctx, who))
}

/// The runtime one tunnel runs on. Dropped when the tunnel ends, which waits for the questions its
/// streams still have in flight to the supervisor ([`answer`]).
fn runtime() -> io::Result<tokio::runtime::Runtime> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
}

/// Accept the tunnel, terminate TLS as h2, then drive stream acceptance and every in-flight
/// stream concurrently. The per-stream futures borrow `ctx`, so they are driven in a
/// [`FuturesUnordered`] here (not spawned) — no `'static` bound, no `Arc<ProxyCtx>` threading.
///
/// What that costs is a real bound rather than a free choice, so it is written down. Everything
/// runs on one current-thread runtime, so a synchronous call inside a stream stalls every sibling
/// stream on this tunnel, and the accept loop with them. Three such calls exist:
///
/// - The signer plugin in [`super::inject::pairs_for`] is IPC to a child process, held under a
///   mutex. Per request, and the one worth naming: a stream needing no signer waits behind one that
///   does. Signing is serialized by that mutex whatever thread it runs on, so moving it off would
///   recover the unrelated streams rather than any throughput.
/// - The credential refresh a `401` triggers ([`super::note_final_status`]) runs a resolver, which
///   is another child process. Rare, and bounded by the refresher's own minimum gap.
/// - A report to the supervisor ([`super::events::Emitter`]): every event a stream reports, the
///   capture its guard files as it drops included ([`super::capture::CaptureGuard`]), waits for
///   room once the supervisor has fallen a full queue behind. That wait is the queue's contract
///   rather than a cost to move: it keeps the proxy's memory bounded without losing an event, and
///   a capture dropped here would leave its logged decision without the status held back for it.
///
/// The first two are not moved off-thread, because `tokio::task::spawn_blocking` wants
/// `Send + 'static` and that is precisely the borrow this shape exists to avoid: buying it means
/// carrying an `Arc<ProxyCtx>` through every stream. A launch whose signer latency is the tunnel's
/// limit would justify paying that, visible as sibling streams whose time to first byte tracks a
/// signer they never invoked.
///
/// The questions a stream puts to the supervisor are the exception, because one of them waits for
/// a dial and a dial may take its whole bound. They need only the link, which is shared for this
/// ([`ProxyCtx::link`]), so they wait on a thread of the runtime's blocking pool ([`answer`]); and a
/// tunnel puts at most one check and one opening to it at a time ([`UpstreamPool`]), the two a
/// connection of this proxy is allowed ([`super::link::Judge`]). A runtime that is dropped waits for
/// its blocking threads, so a tunnel that ends with a question in flight holds its connection until
/// the answer comes.
///
/// Which program holds the connection is a question to the supervisor too, read by every stream a
/// `by` or a `[network.reserve]` concerns. It never waits here: it is put once, when the CONNECT
/// head is read and before this runtime starts ([`super::Who`]), so a stream reads an answer that
/// is already there.
async fn serve(
    client: std::os::unix::net::UnixStream,
    connect_host: &str,
    port: u16,
    ctx: &ProxyCtx,
    who: &super::Who,
) -> io::Result<()> {
    client.set_nonblocking(true)?;
    let mut client = tokio::net::UnixStream::from_std(client)?;
    client
        .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
        .await?;

    let acceptor = tokio_rustls::TlsAcceptor::from(ctx.server_config_h2.clone());
    // Bound the handshake so a client that connects but stalls mid-handshake cannot pin this
    // connection's thread + runtime (the per-socket read/write timeouts the sync path relies on
    // do not apply once the stream is in nonblocking/tokio mode). Established streams are then
    // driven with no overall deadline — a gRPC stream may legitimately be long-lived — while the
    // *connection* carrying none is let go on `ctx.idle`, as [`accept_streams`] explains. What a
    // stream does get is [`CapacityBound`]: no deadline on how long it may run, and a bound on how
    // long either half waits for a peer that grants no flow-control window at all.
    let tls = match tokio::time::timeout(ctx.timeout, acceptor.accept(client)).await {
        Ok(Ok(t)) => t,
        _ => {
            // No common ALPN (an HTTP/1.1-only client reached a designated h2 host), another
            // handshake failure, or a handshake that did not finish within the timeout — nothing
            // to inspect. Pre-stream, so no method/path to log.
            ctx.push_log(
                Proto::Https,
                connect_host,
                port,
                None,
                None,
                LogVerdict::Blocked,
                "http2-handshake",
            );
            return Ok(());
        }
    };
    // rustls fails the handshake only when the client OFFERS an ALPN that does not match; a
    // client that offers no ALPN connects with none negotiated. This branch speaks h2 only, so
    // refuse anything that did not land on h2 (fail-closed — never fall through to HTTP/1.1).
    if tls.get_ref().1.alpn_protocol() != Some(b"h2".as_slice()) {
        ctx.push_log(
            Proto::Https,
            connect_host,
            port,
            None,
            None,
            LogVerdict::Blocked,
            "http2-required",
        );
        return Ok(());
    }
    // Domain-fronting: the SNI (which minted the leaf) must match the CONNECT authority. The
    // per-stream `:authority` is re-checked against the same host below.
    if !sni_bound_to(tls.get_ref().1.server_name(), connect_host) {
        ctx.outcome(
            Proto::Https,
            connect_host,
            port,
            None,
            None,
            StatKind::Blocked,
            "host-mismatch",
        );
        return Ok(());
    }

    let handshake = cage_leg(ctx).handshake::<_, Bytes>(tls);
    let mut conn = match tokio::time::timeout(ctx.timeout, handshake).await {
        Ok(Ok(c)) => c,
        _ => return Ok(()),
    };

    // One pool per tunnel, living exactly as long as the runtime that drives its connections.
    let pool = UpstreamPool::default();
    accept_streams(&mut conn, connect_host, port, ctx, who, &pool).await;
    Ok(())
}

/// Drive one established h2 tunnel: accept its streams and run them concurrently until the client
/// stops, then drain what is still in flight.
///
/// Split out of [`serve`] so it can be driven over an in-memory duplex by a test — everything above
/// it is the TLS the tunnel already terminated.
///
/// A connection carrying **no stream** has an idle bound, exactly as the HTTP/1.1 tunnel bounds the
/// gap between two requests with `ctx.idle`. The no-overall-deadline choice this path documents is
/// about a *stream* that may legitimately be long-lived (a server-streaming RPC), and that argument
/// says nothing about a connection with nothing on it: without the bound a cage could complete
/// `max_connections` tunnels, send nothing further, and pin every host handler thread for the life of
/// the launch — with `ctx.conns` at its cap, so every later connection, to every other allowed host,
/// was answered `503 connection-cap` with no timeout that could ever recover it. The timer is rebuilt
/// each pass, so any activity resets it, and it is inert while a stream is in flight.
///
/// It covers the gap before the *first* stream as well, where the HTTP/1.1 tunnel gives its first
/// head the longer per-request timeout. The two windows are not the same question: there, a head is
/// already being read and the bound is how long that read may take; here the handshake is done and
/// the only question left is whether anything is using the tunnel at all, which is precisely what
/// `[network] idle_timeout` answers.
///
/// A tunnel let go this way is told so first (`GOAWAY`), and stays at work until the program has
/// acknowledged it: a stream the program opened as the end was on its way to it is answered like
/// any other, and one it opens later goes to a new connection, by its own choice. What the program
/// does not acknowledge within [`LEAVING`] is closed on it.
async fn accept_streams<T>(
    conn: &mut h2::server::Connection<T, Bytes>,
    connect_host: &str,
    port: u16,
    ctx: &ProxyCtx,
    who: &super::Who,
    pool: &UpstreamPool,
) where
    T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let mut bound = ctx.idle;
    let mut leaving = false;
    let mut inflight = FuturesUnordered::new();
    loop {
        // Read before the timer is built rather than inside it: the future is pinned across the
        // `select!`, so a borrow of `inflight` taken here would still be live while the accept arm
        // pushes onto it.
        let quiet = inflight.is_empty();
        let idle = async move {
            match quiet {
                true => tokio::time::sleep(bound).await,
                false => std::future::pending::<()>().await,
            }
        };
        tokio::pin!(idle);
        tokio::select! {
            accepted = conn.accept() => match accepted {
                Some(Ok((req, respond))) => {
                    if inflight.len() >= MAX_STREAMS as usize {
                        // Backstop the advertised SETTINGS limit: refuse the excess stream
                        // rather than letting an in-cage client open unbounded work per tunnel.
                        //
                        // Recorded before it is answered. `refuse` only writes the response, and
                        // the log is `refuse_upstream`'s doing, so without this line the one cap an
                        // in-cage client can reach on this plane would leave no trace anywhere — no
                        // stat, no log line, no notice. `Blocked` rather than `Error`: its own
                        // documentation files the splice cap there, and this is that cap's h2 twin,
                        // not a downstream failure.
                        log_excess(&req, connect_host, port, ctx);
                        let _ = refuse(respond, StatusCode::TOO_MANY_REQUESTS, "http2-stream-cap");
                        continue;
                    }
                    inflight.push(stream(req, respond, connect_host, port, ctx, who, pool));
                }
                // Accept error, or the client sent GOAWAY / closed the connection: stop taking
                // new streams, then drain the ones already in flight below.
                Some(Err(e)) => {
                    let dest = format!("{connect_host}:{port}");
                    ctx.closed.say(&e, Peer::Program, &dest);
                    break;
                }
                None => break,
            },
            Some(()) = inflight.next(), if !inflight.is_empty() => {}
            // An established tunnel carrying nothing, for longer than the launch's idle bound, or
            // than one that was told it ends is given to close.
            () = &mut idle => {
                if leaving {
                    break;
                }
                conn.graceful_shutdown();
                leaving = true;
                bound = LEAVING;
            }
        }
    }
    // Drain the in-flight streams, but bounded: once `accept()` has returned (the connection is
    // winding down) the loop above no longer polls `conn`, so a stream still flushing a response
    // larger than the flow-control window would never receive the peer's WINDOW_UPDATE and would
    // hang. Cap the drain by the per-socket timeout, then drop `inflight` (resetting any straggler
    // stream), so a wound-down connection can never pin its thread. (A stream that completes in the
    // main loop leaves nothing to drain — the common case.)
    let _ = tokio::time::timeout(ctx.timeout, async {
        while inflight.next().await.is_some() {}
    })
    .await;
}

/// Record the stream `req` opens as one refused for being past [`MAX_STREAMS`], under the method
/// and the target [`stream`] records a request it refuses before deciding it.
fn log_excess<B>(req: &Request<B>, host: &str, port: u16, ctx: &ProxyCtx) {
    let target = req.uri().path_and_query().map_or("/", |p| p.as_str());
    ctx.push_log(
        Proto::Https,
        host,
        port,
        super::logged_method(req.method().as_str()),
        Some(target),
        LogVerdict::Blocked,
        "http2-stream-cap",
    );
}

/// Handle one h2 stream: decode it, enforce the verdict + SSRF exactly like the HTTP/1.1 path,
/// then relay it to the validated upstream. Every early return has already answered the client
/// with a refusal carrying an `x-sbx-egress-reason`.
#[allow(clippy::too_many_arguments)]
async fn stream(
    req: Request<h2::RecvStream>,
    respond: h2::server::SendResponse<Bytes>,
    connect_host: &str,
    port: u16,
    ctx: &ProxyCtx,
    who: &super::Who,
    pool: &UpstreamPool,
) {
    let method = req.method().clone();
    let path = req
        .uri()
        .path_and_query()
        .map(|p| p.as_str().to_string())
        .unwrap_or_else(|| "/".into());
    // Extended CONNECT (h2 tunneling / WebSocket-over-h2) is a distinct, unredactable capability
    // — refuse it fail-closed in v1 (gRPC is POST).
    if method == Method::CONNECT {
        ctx.push_log(
            Proto::Https,
            connect_host,
            port,
            Some(method.as_str()),
            Some(&path),
            LogVerdict::Blocked,
            "method-not-allowed",
        );
        let _ = refuse(
            respond,
            StatusCode::METHOD_NOT_ALLOWED,
            "method-not-allowed",
        );
        return;
    }
    // A request the policy or the upstream would read as another is not decided, as on the HTTP/1.1
    // planes.
    if let Some(why) = super::refused_request(method.as_str(), &path) {
        ctx.push_log(
            Proto::Https,
            connect_host,
            port,
            super::logged_method(method.as_str()),
            Some(&path),
            LogVerdict::Blocked,
            "bad-request",
        );
        let _ = refuse_with_detail(respond, StatusCode::BAD_REQUEST, "bad-request", why);
        return;
    }
    // Per-stream domain-fronting re-check: a client may send a different `:authority` per stream
    // over one h2 tunnel, so bind every stream to the CONNECT host (== the SNI checked above) and
    // port, through the check the HTTP/1.1 `Host` goes through too.
    if !req
        .uri()
        .authority()
        .is_some_and(|a| authority_bound_to(a.as_str(), connect_host, port))
    {
        ctx.outcome(
            Proto::Https,
            connect_host,
            port,
            Some(method.as_str()),
            Some(&path),
            StatKind::Blocked,
            "host-mismatch",
        );
        let _ = refuse(respond, StatusCode::MISDIRECTED_REQUEST, "host-mismatch");
        return;
    }
    // Outbound secret tripwire (GLOBAL): if the client's decoded request head carries any
    // configured secret value verbatim, refuse it — a secret must not leave the cage, whatever
    // the verdict. Scanned on the client's head *before* sbx's own injection is added, so it can
    // never self-trip on an injected credential (parity with the HTTP/1.1 `carries_secret`).
    //
    // The state read here is the stream's one credential state, carried into [`relay`] rather than
    // read again there: the head is scanned and the credential injected under one resolution, as on
    // the HTTP/1.1 planes, even when a re-resolution lands while the stream waits on the supervisor
    // below. What comes later, the request's trailers and the response, is searched for the values
    // declared since as well. The generation the pool keys this stream's connection by is read with
    // it, for the reason
    // [`Credentials::snapshot_with_generation`](super::Credentials::snapshot_with_generation) gives.
    let (creds, generation) = ctx.credentials.snapshot_with_generation();
    if !creds.needles.is_empty() && head_carries_secret(&req, &creds.needles, connect_host) {
        ctx.outcome(
            Proto::Https,
            connect_host,
            port,
            Some(method.as_str()),
            Some(&path),
            StatKind::Blocked,
            "outbound-secret",
        );
        let _ = refuse(respond, StatusCode::FORBIDDEN, "outbound-secret");
        return;
    }

    // The verdict — literally the same decision the HTTP/1.1 paths reach, through the shared
    // [`decide_https`]: config policy ∪ any `--session` overlay, deny-wins, method/path aware. Only
    // the answer differs, framed here as a status plus the reason token rather than written — the
    // token *is* the answer for a policy refusal, and the prose the other planes add says the same
    // thing about a host the caller named. A signer refusal is the one exception, and carries the
    // plugin's own sentence as a body: see [`refuse_with_detail`].
    //
    // [`AskPosture::RefuseUnsupported`] is where this path genuinely diverges. Parking blocks the
    // caller until a person answers, and every stream of this connection shares one current-thread
    // runtime, so parking one would stall its siblings. An undecided host fails closed under its own
    // reason instead; an explicit `allow` rule for the gRPC endpoint is the intended posture.
    let deciding: Option<Rule> = match decide_https(
        ctx,
        connect_host,
        port,
        &path,
        method.as_str(),
        AskPosture::RefuseUnsupported,
    ) {
        Ok(rule) => rule,
        Err(refusal) => {
            let _ = refuse(respond, refusal.status(), refusal.tag());
            return;
        }
    };
    // As on the HTTP/1.1 planes: a destination reserved for named programs is refused to any other.
    if refused_by_reservation(
        ctx,
        who,
        Proto::Https,
        connect_host,
        port,
        Some(method.as_str()),
        Some(&path),
    ) {
        let _ = refuse_with_detail(
            respond,
            StatusCode::FORBIDDEN,
            BY_MISMATCH,
            RESERVED_MESSAGE,
        );
        return;
    }
    // The allow is recorded only after the upstream connects (in `relay`), matching the
    // HTTP/1.1 path: a request that passes the verdict but then fails SSRF/DNS/upstream is
    // logged (an `Error`/`Blocked` line) but never counted as an allow in `sbx net stats`.

    // Whether the stream may connect, asked of the supervisor where the HTTP/1.1 planes ask it: it
    // decides again, resolves, and applies the SSRF guard against its own deciding rule (a
    // private/metadata address is refused unless the rule names the exact host), and the
    // connection this stream opens later names this check.
    let asked = Asked::inspected(connect_host, port, method.as_str(), &path);
    let checked = match check(ctx, pool, &asked).await {
        Ok(checked) => checked,
        Err(refusal) => {
            // Recorded where the answer came in; only the answer is written here.
            let _ = refuse(respond, refusal.status(), refusal.tag());
            return;
        }
    };

    relay(
        req,
        respond,
        &checked,
        deciding.as_ref(),
        port,
        connect_host,
        method.as_str(),
        &path,
        &creds,
        generation,
        ctx,
        who,
        pool,
    )
    .await;
}

/// The URI the upstream request is rebuilt from, with `:scheme` pinned to what the transport is.
///
/// HTTP/2 carries the scheme as a pseudo-header the client chooses, and this plane is reached only
/// through a `CONNECT` whose TLS sbx terminated — so `https` is a fact about the exchange rather
/// than a claim inside it. It was read (for the tripwire blob) and never checked, and the upstream
/// request is rebuilt from this URI, so `:scheme: http` on an inspected TLS tunnel travelled to the
/// server as written. Nothing opens: policy, certificate and routing are all bound to the `CONNECT`
/// host and port, and the upstream leg is TLS whatever the pseudo-header says. What the server gets
/// is a contradiction, and one that routes on the scheme or builds an absolute URL from it acts on
/// it.
///
/// Re-pinned rather than refused, because a stream that was otherwise permitted should not fail over
/// a value sbx can state correctly. `Err` is for a URI that cannot be rebuilt at all, which is the
/// fail-closed direction for a shape this plane does not produce.
fn upstream_uri(uri: http::Uri) -> Result<http::Uri, http::Error> {
    if uri.scheme() == Some(&http::uri::Scheme::HTTPS) {
        return Ok(uri);
    }
    let mut rebuilt = http::Uri::builder().scheme(http::uri::Scheme::HTTPS);
    if let Some(authority) = uri.authority() {
        rebuilt = rebuilt.authority(authority.clone());
    }
    if let Some(path) = uri.path_and_query() {
        rebuilt = rebuilt.path_and_query(path.clone());
    }
    rebuilt.build()
}

#[allow(clippy::too_many_arguments)]
/// Connect the upstream `checked` cleared over HTTP/2 (validate cert, require ALPN `h2`) and relay
/// the RPC: request headers + body, then the response headers + body + trailers (`grpc-status`).
/// A pre-forward failure answers the client with a `502`. Past the response head, a half that ends
/// before its end ends the other: an upstream's reset is passed on with its reason, and a client that
/// takes its request back has it taken back upstream ([`RelayEnd`]).
async fn relay(
    req: Request<h2::RecvStream>,
    mut respond: h2::server::SendResponse<Bytes>,
    checked: &Checked,
    deciding: Option<&Rule>,
    port: u16,
    host: &str,
    method: &str,
    path: &str,
    creds: &Arc<CredentialSet>,
    generation: u64,
    ctx: &ProxyCtx,
    who: &super::Who,
    pool: &UpstreamPool,
) {
    // The URI the upstream request is rebuilt from, settled before anything is spent on the stream:
    // the signer, the upstream connection, the allow. A URI that cannot be rebuilt is refused as the
    // request it is and counted once, as blocked; settled after the allow, the same stream would be
    // counted allowed and blocked both. It is a backstop rather than a live path: `stream` refuses a
    // request with no `:authority`, and `h2` resets one with a `:scheme` and no `:path` before it is
    // accepted, which leaves no URI this rebuild refuses. `:scheme` is the client's to write and the
    // transport's to be; see [`upstream_uri`].
    let Ok(upstream_uri) = upstream_uri(req.uri().clone()) else {
        ctx.outcome(
            Proto::Https,
            host,
            port,
            Some(method),
            Some(path),
            StatKind::Blocked,
            "bad-request",
        );
        let _ = refuse(respond, StatusCode::BAD_REQUEST, "bad-request");
        return;
    };
    // Asked once for the stream, as on the HTTP/1.1 planes. It decides two things that must agree:
    // whether the response is scanned for a reflected credential, and whether the request asks for a
    // response the scan can read at all (`Accept-Encoding: identity`).
    let mut mask = ResponseMask::of(&ctx.credentials, creds, host);
    let masks_reflection = mask.is_some();
    // The wait either half of this stream gives a peer that grants no window, and what is named if
    // it runs out. Built once so both directions hold the same bound.
    let capacity_bound = CapacityBound {
        within: ctx.timeout,
        dest: Arc::from(format!("{host}:{port}").as_str()),
    };
    // Any host-scoped credential to inject — keyed on the already-verified host and the decrypted
    // path, so it reaches exactly its scoped destination. Runs after the verdict (a denied request
    // never got here). Each is **strip-and-replace**: the client's own copy of that header is
    // dropped and sbx's value is the only one forwarded.
    //
    // Forming the values goes through the same door the other two plans use, so a signer refusal
    // cannot be invisible on this one: it is counted at the same chokepoint and answered with the
    // same status, framed rather than written.
    //
    // Settled here, *before* the upstream is opened and before the allow is recorded, which is
    // where the HTTP/1.1 paths settle it too. Left after the allow, a refused stream would be
    // counted twice, once allowed and once blocked.
    let injected_ids = matching_injection_ids(creds, host, port, path, who, ctx);
    // As on the HTTP/1.1 planes: a credential held for other programs under `by_other = "deny"`
    // refuses the stream rather than letting it leave without the credential.
    if withheld_by_deny(creds, host, port, path, who, ctx) {
        let seq = ctx.outcome(
            Proto::Https,
            host,
            port,
            Some(method),
            Some(path),
            StatKind::Blocked,
            BY_MISMATCH,
        );
        ctx.set_caller(seq, who);
        let _ = refuse_with_detail(
            respond,
            StatusCode::FORBIDDEN,
            BY_MISMATCH,
            BY_MISMATCH_MESSAGE,
        );
        return;
    }
    // What a signer asking for a body digest is told here. A stream that ended with its headers has
    // no body, and the digest of nothing is exact and free. Anything else is **stated as unheld**:
    // this plan relays DATA frames as they arrive, and an h2 request half may legitimately never end
    // (a bidi-streaming RPC), so a digest over it is not a cost sbx declines to pay — it is a fact
    // that does not exist yet at the moment the request must be signed. Saying so lets a scheme that
    // requires the body covered refuse, instead of signing as though there were none.
    let body_facts = creds.wants_body_digest(&injected_ids).map(|algorithm| {
        match req.body().is_end_stream() {
            true => crate::sandbox::signer::BodyFacts::held(&[], algorithm),
            false => crate::sandbox::signer::BodyFacts::unheld(
                "this request's body arrives as HTTP/2 DATA frames, which sbx relays as they come \
                 rather than holding — an HTTP/2 request half may legitimately never end",
            ),
        }
    });
    let injected = match injection_values(
        creds,
        &injected_ids,
        &RequestFacts {
            method,
            host,
            port,
            target: path,
            headers: &H2Headers(req.headers()),
            body: body_facts.as_ref(),
        },
        ctx.signer_feed(),
    ) {
        Ok(pairs) => pairs,
        Err(refusal) => {
            ctx.outcome(
                Proto::Https,
                host,
                port,
                Some(method),
                Some(path),
                StatKind::Blocked,
                SIGNER_REFUSED,
            );
            // Answered with the plugin's own sentence, as both HTTP/1.1 planes answer it, and
            // scrubbed by the same function they share: what reaches the sandbox here is what
            // reaches it there.
            let _ = refuse_with_detail(
                respond,
                StatusCode::FORBIDDEN,
                SIGNER_REFUSED,
                &signer_refusal_message(&refusal, &creds.needles),
            );
            return;
        }
    };

    // Remember any credential the cage sent for itself, on the same terms and in the same place as
    // both HTTP/1.1 planes: after the verdict, after the outbound tripwire, after the injection
    // match. The scan set is shared across every plane, so a token a gRPC client acquired here is
    // one the tripwires cover everywhere afterwards — and one this plane never observed would be a
    // hole in all three.
    let injected_names = super::injected_names(&injected);
    ctx.credentials
        .observe_head(&H2Headers(req.headers()), &injected_names, host);

    // The upstream this stream will ride: one this tunnel already opened for the same credential
    // set, or a new one. HTTP/2 multiplexes, so a connection here is **shared** rather than taken
    // and returned: several streams use it at once and none of them gives it back.
    //
    // Nothing about the decision is reused. The `:authority` re-check, the outbound tripwire, the
    // verdict, and the supervisor's check (its own verdict, the resolution and the address guard)
    // all ran above, per stream, and a stream that any of them refuses never reaches this line.
    // What is reused is the handshake, and only to an address this stream's own connection could
    // have reached.
    let send_req =
        match ready_upstream(pool, &injected_ids, generation, checked, deciding, ctx).await {
            Ok(send) => send,
            // Recorded where the supervisor's answer came in; only the answer is written here.
            Err(Unopened::Refused(refusal)) => {
                let _ = refuse(respond, refusal.status(), refusal.tag());
                return;
            }
            Err(Unopened::Failed(reason)) => {
                refuse_upstream(respond, ctx, host, port, method, path, reason);
                return;
            }
        };

    // The upstream is connected and validated (this is the HTTP/1.1 path's `connect_upstream`
    // success point), so record the allow now — a verdict-passing request that failed to reach
    // here was logged but not counted as an allow. `seq` then carries the response status.
    let seq = ctx.outcome_l7(
        Proto::Https,
        HttpVer::H2,
        // A designated `[network] http2` host is MITM'd as HTTP/2 for gRPC; tag the framing from
        // the request's `Content-Type` (`application/grpc` and friends).
        RpcKind::from_content_type(
            req.headers()
                .get("content-type")
                .and_then(|v| v.to_str().ok())
                .unwrap_or_default(),
        ),
        host,
        port,
        Some(method),
        Some(path),
        StatKind::Allow,
        "allowed",
    );
    ctx.set_caller(seq, who);

    // Register this stream in the live flow registry for as long as it is relayed, exactly where the
    // other three planes register theirs (tunnel.rs, forward.rs, cleartext.rs all take the guard
    // beside their allow) and on the contract [`ProxyCtx::register_flow`] states: after the request
    // is permitted and the upstream is connected. Per stream rather than per tunnel, following the
    // tunneled path — that is what keeps the byte totals attributable to the exchange that moved
    // them, on a transport where one connection carries many.
    //
    // Without it `sbx net live` — the whole point of which is seeing what is moving right now —
    // would be empty for every gRPC tunnel, and its `↑`/`↓` totals zero, while the same transfer to
    // the same host over HTTP/1.1 shows a row with running counts. A long-lived bidirectional
    // stream is the canonical durable row, and it would be the one kind that never appears. This
    // path stays `https`: an h2 stream over the MITM is inspected TLS like any other.
    let flow = ctx.register_flow(host, port, Proto::Https);

    // Open the traffic capture for this stream, when the launch captures. The head recorded is the
    // client's own, rendered from the decoded request *before* the rebuild below adds any injected
    // credential, so a secret cannot reach the capture even in principle. The guard files on drop,
    // so every early return below files what it saw exactly once.
    let capture = ctx.begin_capture(seq, host);
    if let Some(c) = &capture {
        c.set_request(&capture_request_head(&req), &injected);
    }

    // Rebuild the request for the upstream: reuse the decoded method/URI (h2 re-derives the
    // pseudo-headers), copying regular headers minus the connection-specific ones h2 forbids and
    // minus any header sbx is injecting (stripped so its value is the only one upstream).
    let (parts, client_body) = req.into_parts();
    let mut builder = Request::builder()
        .method(parts.method)
        .uri(upstream_uri)
        .version(http::Version::HTTP_2);
    for (name, value) in parts.headers.iter() {
        let n = name.as_str();
        // The strip compares names the way the other three serializers do, through
        // [`header_name_eq`]: case-insensitively **and** treating `_` as `-`. An HTTP/2 name is
        // lowercase already, so case is not what this is for — `_` is. A server that folds
        // `x_api_key` onto `x-api-key` would otherwise receive the caller's spelling beside sbx's,
        // which is the dodge the HTTP/1.1 planes close and this one has to close identically.
        if forbidden_request_header(n) || injected.iter().any(|(h, _)| header_name_eq(h, n)) {
            continue;
        }
        // The client's own content codings go with them when this response will be scanned, so
        // sbx's `identity` below is the only offer the upstream sees. Same rule, same reason and
        // same one question (`masks_reflection`) as the HTTP/1.1 serializer's; a plane that skipped
        // it would relay a compressed body the mask cannot read a value out of.
        //
        // Two headers rather than one, because this is the plane that carries gRPC and gRPC does
        // not use the HTTP content coding: it compresses each MESSAGE under its own negotiation,
        // `grpc-accept-encoding`, inside a body the HTTP layer calls uncompressed. Asking only for
        // `identity` on the HTTP header would leave the mask reading gzip members and finding
        // nothing, on the transport where an injected credential most often travels.
        // Compared like the injected names just above, `_` as `-`: a server that folds
        // `accept_encoding` onto `accept-encoding` would otherwise be offered the client's `gzip`
        // beside sbx's `identity`, and could compress the response the mask has to read.
        if masks_reflection
            && super::IDENTITY_ENCODINGS
                .iter()
                .any(|(name, _)| header_name_eq(name, n))
        {
            continue;
        }
        builder = builder.header(name, value);
    }
    if masks_reflection {
        for (name, value) in super::IDENTITY_ENCODINGS {
            builder = builder.header(name, value);
        }
    }
    for (h, v) in &injected {
        // As bytes: a credential may carry the `obs-text` that [`super::wire::carries_control_byte`]
        // admits and HTTP/1.1 writes verbatim, and only the byte conversion documents accepting it.
        builder = builder.header(h.as_str(), v.as_bytes());
    }
    // The client's own headers were decoded by `h2` and cannot fail to be re-added, so the only way
    // this builder refuses is a header **sbx** is adding whose value cannot be one. It is a backstop
    // rather than a live path — a resolved credential and a signer's value are both refused where
    // they are admitted if they carry a control byte, by the rule this builder applies — and it is
    // named for its cause: reporting it as a malformed request would blame the caller for a header
    // the caller never sent.
    let up_req = match builder.body(()) {
        Ok(r) => r,
        Err(_) => {
            refuse_upstream(
                respond,
                ctx,
                host,
                port,
                method,
                path,
                "injected-header-invalid",
            );
            return;
        }
    };
    // From here the upstream connection is open, so a failure is one that CLOSED — never
    // `upstream-unreachable`, which on every plane means the connection was not made at all. Each
    // leaves its own `error` line beside the allow already recorded, which is the shape the HTTP/1.1
    // path leaves for the same event (an allow whose status never arrives, and an `upstream-closed`
    // naming why).
    let mut send_req = send_req;
    // A request its head ends is sent as one: the end of a message is part of it.
    let request_ends = client_body.is_end_stream();
    let (resp_fut, up_send_body) = match send_req.send_request(up_req, request_ends) {
        Ok(x) => x,
        Err(_) => {
            refuse_upstream(respond, ctx, host, port, method, path, "upstream-closed");
            return;
        }
    };
    // A client that announced `Expect: 100-continue` holds its body back until it is told to go on.
    // The request is permitted and on its way by now, so it is told here, as on the HTTP/1.1
    // planes, and the upstream is not asked the same question ([`forbidden_request_header`]).
    let held_back = |v: &http::HeaderValue| v.as_bytes().eq_ignore_ascii_case(b"100-continue");
    if parts.headers.get_all("expect").iter().any(held_back) {
        let mut go_on = Response::new(());
        *go_on.status_mut() = StatusCode::CONTINUE;
        let _ = respond.send_informational(go_on);
    }
    // Pump the request body (client → upstream) concurrently; it owns only h2 stream state (plus an
    // `Arc` sink), so it is `'static` and spawnable.
    //
    // That concurrency is why the sink is told to expect a source end. The pump can still be running
    // when this exchange is filed — a server that answers and closes without draining the request, a
    // bidi-streaming RPC whose client half stays open — and a body captured mid-pump is a prefix.
    // Marking the source open until the pump reports it exhausted is what keeps that prefix from
    // being stored as if it were the whole body. (Waiting for the pump instead would let a
    // never-draining client hold the response status out of `sbx net logs` indefinitely.)
    let req_sink = capture.as_ref().filter(|c| c.keeps_body()).map(|c| {
        let sink = c.request_body_sink();
        sink.expect_source_end();
        sink
    });
    // What the head was held to, carried into the pump so the trailers of the same request are held
    // to it too: the strip of the names sbx injected, and the tripwire, which by then may know of
    // values declared since. See [`RequestTrailers`].
    let tripped = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let trailer_rules = RequestTrailers {
        injected: injected.iter().map(|(h, _)| h.clone()).collect(),
        creds: Arc::clone(&ctx.credentials),
        dest: host.to_string(),
        tripped: Arc::clone(&tripped),
    };
    // The `up` half of the flow's byte totals. Cloned rather than borrowed because the pump outlives
    // this function on a request half that never ends; a counter the registry has already dropped is
    // simply an atomic nobody reads any more.
    let up_bytes = Arc::clone(&flow.up);
    let up_bound = capacity_bound.clone();
    // Left to run past a response that ends first, since a server may answer before it has read the
    // whole request and go on reading it. A reset of either stream ends it, whichever half met it.
    if request_ends {
        if let Some(sink) = &req_sink {
            sink.mark_source_ended();
        }
    } else {
        let (mut client_body, mut up_send_body) = (client_body, up_send_body);
        tokio::spawn(async move {
            let ended = relay_body(
                &mut client_body,
                &mut up_send_body,
                req_sink,
                Some(trailer_rules),
                up_bytes,
                &up_bound,
                "cage to upstream",
            )
            .await;
            if let Err(end) = ended {
                // A cage that goes without a word has cancelled what it asked for.
                end.pass_on(&mut up_send_body, h2::Reason::CANCEL);
            }
        });
    }

    // Waited for without a deadline, and that is a limit rather than an oversight. An upstream that
    // takes the request and never answers holds this stream and its connection, and there is no
    // bound here to stop it: the two HTTP/1.1 planes lift their own upstream read timeout at exactly
    // this point ([`super::begin_response_stream`]) because a completion API that thinks before its
    // first token is the ordinary case, and putting a deadline here alone would make this plane
    // refuse what the others wait for. What bounds it is that the upstream is one the policy allowed
    // and one this proxy connected to itself, where the peer [`CapacityBound`] answers is a cage
    // process. The connection cap is the ceiling on how many such streams can be held at once.
    //
    // The client can end the wait: a call it cancels is cancelled upstream, and nobody is left to
    // answer. Looked at first, since the pump passes the same reset on and the upstream's half then
    // fails with it, which would read as an upstream that closed.
    let answered = tokio::select! {
        biased;
        _ = std::future::poll_fn(|cx| respond.poll_reset(cx)) => return,
        answered = resp_fut => answered,
    };
    let resp = match answered {
        Ok(r) => r,
        // The pump reset the request because its trailers carried a secret, before any response
        // came: answered as the head's tripwire answers, beside the allow already counted.
        Err(_) if tripped.load(std::sync::atomic::Ordering::SeqCst) => {
            trailers_refused(ctx, host, port, method, path);
            let _ = refuse(respond, StatusCode::FORBIDDEN, "outbound-secret");
            return;
        }
        Err(_) => {
            refuse_upstream(respond, ctx, host, port, method, path, "upstream-closed");
            return;
        }
    };
    let (mut rparts, mut up_body) = resp.into_parts();
    // The h2 response's `:status` is already final, so it goes straight to the decision the two
    // HTTP/1.1 planes reach through their own status-line parse.
    note_final_status(ctx, seq, creds, &injected_ids, rparts.status.as_u16());
    // Stop sharing a connection the upstream has just bound an identity to — see
    // [`binds_identity_to_the_connection`].
    if binds_identity_to_the_connection(&rparts.headers) {
        pool.open
            .borrow_mut()
            .retain(|p| !p.serves(&injected_ids, generation));
    }

    // Capture the response head, rendered from the framed status + headers. Teed ahead of the
    // reflection masking below, like the HTTP/1.1 path: the capture masks its own buffers at filing
    // time, so what is stored is masked either way, and what the cage receives is decided by
    // `mask` alone.
    if let Some(c) = &capture {
        c.push_response(&capture_response_head(rparts.status, &rparts.headers));
    }

    // Response-side leak backstop, scoped to a host an injection targets. It is the HTTP/1.1
    // planes' question asked of the same function (`CredentialSet::masks_reflection_for`), so
    // parity here is structural rather than maintained by hand; the answer was taken once at the
    // head of this stream, because the request head it also decides went out long before this.
    if let Some(mask) = &mut mask {
        mask.catch_up();
        redact_header_map(&mut rparts.headers, mask.needles());
    }

    let mut out = Response::builder().status(rparts.status);
    for (name, value) in rparts.headers.iter() {
        if forbidden_response_header(name.as_str()) {
            continue;
        }
        out = out.header(name, value);
    }
    let head = match out.body(()) {
        Ok(h) => h,
        Err(_) => return,
    };
    // From here the response head is committed; a mid-stream failure resets the stream (no
    // second response can be sent). Relay the response body + trailers (gRPC status), masking a
    // reflected secret out of the DATA and trailers when the host is an injection target.
    //
    // A response its head ends is sent as one. It is how a gRPC server answers a call it refuses at
    // once, the status in the head and no message behind it, and a client given the same head with
    // an empty DATA frame after it looks for the status in trailers that never come.
    let response_ends = up_body.is_end_stream();
    let mut client_send_body = match respond.send_response(head, response_ends) {
        Ok(s) => s,
        Err(_) => return,
    };
    // The response body is relayed inline (awaited here), so its sink is finished by the time the
    // guard files and needs no source-end tracking. Under the headers-only level no sink is handed
    // over at all: an HTTP/2 head is its own frame, so unlike a byte stream there is nothing to read
    // past, and not one body byte is ever buffered.
    let res_sink = capture
        .as_ref()
        .filter(|c| c.keeps_body())
        .map(|c| c.response_sink());
    let ended = if response_ends {
        Ok(())
    } else if let Some(mask) = &mut mask {
        relay_body_redacting(
            &mut up_body,
            &mut client_send_body,
            mask,
            res_sink,
            Arc::clone(&flow.down),
            &capacity_bound,
            "upstream to cage",
        )
        .await
    } else {
        relay_body(
            &mut up_body,
            &mut client_send_body,
            res_sink,
            None,
            Arc::clone(&flow.down),
            &capacity_bound,
            "upstream to cage",
        )
        .await
    };
    if let Err(end) = ended {
        end.pass_on(&mut client_send_body, h2::Reason::INTERNAL_ERROR);
    }
    // The trailers tripped while the response was relayed: the reset ended it, and only the record
    // is left to write. A request whose trailers trip after its response has ended is reset all the
    // same, and goes unrecorded, since this stream has nothing left to record it with.
    if tripped.load(std::sync::atomic::Ordering::SeqCst) {
        trailers_refused(ctx, host, port, method, path);
    }
}

/// Record a request whose trailers carried a secret. A log line and no stat: the stream was
/// already counted as allowed when its upstream connected, and counting it again as blocked
/// would count one stream twice.
fn trailers_refused(ctx: &ProxyCtx, host: &str, port: u16, method: &str, path: &str) {
    ctx.push_log(
        Proto::Https,
        host,
        port,
        Some(method),
        Some(path),
        LogVerdict::Blocked,
        "outbound-secret",
    );
}

/// Render a client HTTP/2 request head as text for the traffic capture.
///
/// HTTP/2 carries a head as HPACK-compressed pseudo-headers, so there is no wire form to copy the
/// way the HTTP/1.1 path copies the client's own bytes — it is rendered here instead. The
/// pseudo-headers keep their real names (`:authority`, never a synthesized `Host:`), so a reader is
/// never shown a fiction of an HTTP/1.1 request that was not sent.
fn capture_request_head<B>(req: &Request<B>) -> Vec<u8> {
    let mut out = format!(
        "{} {} HTTP/2\r\n",
        req.method(),
        req.uri()
            .path_and_query()
            .map(|p| p.as_str())
            .unwrap_or("/")
    );
    if let Some(authority) = req.uri().authority() {
        out.push_str(":authority: ");
        out.push_str(authority.as_str());
        out.push_str("\r\n");
    }
    append_headers(&mut out, req.headers());
    out.into_bytes()
}

/// Render an HTTP/2 response head as text for the traffic capture, terminated by the blank line the
/// capture's response split looks for. HTTP/2 has no reason phrase, so the status line carries the
/// code alone rather than a plausible-looking phrase nothing sent.
fn capture_response_head(status: StatusCode, headers: &http::HeaderMap) -> Vec<u8> {
    let mut out = format!("HTTP/2 {}\r\n", status.as_u16());
    append_headers(&mut out, headers);
    out.into_bytes()
}

/// Append `name: value` lines plus the terminating blank line. A header value is bytes, not text, so
/// a non-UTF-8 one is rendered lossily rather than dropping the header from the capture.
fn append_headers(out: &mut String, headers: &http::HeaderMap) {
    for (name, value) in headers.iter() {
        out.push_str(name.as_str());
        out.push_str(": ");
        out.push_str(&String::from_utf8_lossy(value.as_bytes()));
        out.push_str("\r\n");
    }
    out.push_str("\r\n");
}

/// Why a body relay stopped before its end, which decides what the half it was relaying to is told
/// ([`Self::pass_on`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RelayEnd {
    /// The half it was reading ended before the end of its message, for the reason its peer reset it
    /// with, or `None` when it gave none that says so.
    Source(Option<h2::Reason>),
    /// The half it was writing takes nothing more: its peer reset it, or the connection is gone.
    Destination,
    /// The peer it was writing to granted no flow-control capacity within its [`CapacityBound`], and
    /// sbx ends the stream. Told apart from the two above because it is sbx's own act.
    CapacityStalled,
}

impl RelayEnd {
    /// An error met reading the source.
    ///
    /// A `NO_ERROR` is what a server resets a request with once it has answered it whole, and h2
    /// reports the end of that answer rather than the reset. Met here it cut a message short, and a
    /// client given it would take what it has for the whole.
    fn source(e: h2::Error) -> Self {
        Self::Source(e.reason().filter(|reason| *reason != h2::Reason::NO_ERROR))
    }

    /// An error met writing to the destination.
    fn destination(_: h2::Error) -> Self {
        Self::Destination
    }

    /// Reset `dst`, the half that was being written, so its peer learns that the message it is
    /// reading has no end. h2 resets a stream by itself only when nothing holds it any more, and the
    /// other direction of the same exchange holds it. The source's own reason is passed on, since a
    /// client decides by it whether the call may be sent again, and `unsaid` where it gave none.
    fn pass_on(self, dst: &mut h2::SendStream<Bytes>, unsaid: h2::Reason) {
        match self {
            Self::Source(reason) => dst.send_reset(reason.unwrap_or(unsaid)),
            Self::CapacityStalled => dst.send_reset(h2::Reason::CANCEL),
            Self::Destination => {}
        }
    }
}

/// How long a relay waits for its peer to grant flow-control capacity, and the destination named
/// if that wait runs out.
///
/// The two synchronous planes hold a peer to the upstream timeout, a fixed 30 seconds
/// ([`UPSTREAM_TIMEOUT`](super::ctx::UPSTREAM_TIMEOUT)), for every read and every write,
/// through `SO_RCVTIMEO`/`SO_SNDTIMEO` on the client socket. This plane puts the same socket in
/// nonblocking mode and hands it to tokio, which drops those bounds, and the tunnel's idle timer is
/// armed only while no stream is open. So without this an established stream would have no bound of
/// any kind, and a cage that advertises `SETTINGS_INITIAL_WINDOW_SIZE = 0` and never reads would
/// hold a host thread and an upstream connection for the life of the launch.
///
/// This is that socket bound restored on the one plane that drops it, and it is deliberately not a
/// deadline on the *stream*: a gRPC call may legitimately run for hours, and the module header
/// rules a stream deadline out for exactly that reason. What is bounded is a peer that grants
/// nothing at all, which is a peer that is not reading. A stream that moves never reaches it.
#[derive(Clone)]
struct CapacityBound {
    /// The wait a peer gets: [`ProxyCtx::timeout`], the fixed upstream timeout.
    within: std::time::Duration,
    /// `host:port`, for the report the expiry writes.
    dest: Arc<str>,
}

impl CapacityBound {
    /// Wait for `f` within this bound, reporting an expiry as the [`RelayEnd`] every relay here
    /// propagates. The stream is reset on that error ([`RelayEnd::pass_on`]), which is the answer a
    /// peer that is not reading has earned.
    ///
    /// Said on the supervisor's stderr as it happens: the stream's own log event was written when
    /// the request was allowed and is not amended by a relay, and an sbx-initiated reset that says
    /// nothing anywhere is indistinguishable from the peer having reset the stream itself.
    async fn hold<T>(
        &self,
        way: &'static str,
        f: impl std::future::Future<Output = T>,
    ) -> Result<T, RelayEnd> {
        match tokio::time::timeout(self.within, f).await {
            Ok(v) => Ok(v),
            Err(_) => {
                crate::diag::warn(&format!(
                    "an HTTP/2 stream to `{}` granted no flow-control window on the {way} \
                     direction within the {:?} egress timeout: the stream was reset",
                    self.dest, self.within
                ));
                Err(RelayEnd::CapacityStalled)
            }
        }
    }
}

/// Send `chunk` downstream under HTTP/2 flow control, in as many DATA frames as the peer's window
/// grants.
///
/// **What was granted, not what was asked for** — and that is the difference between relaying and
/// deadlocking. h2 assigns at most the peer's stream window (`try_assign_capacity` bounds the
/// assignment by `window_size - available`), so a peer whose `SETTINGS_INITIAL_WINDOW_SIZE` is below
/// the size of one relayed chunk makes `capacity()` plateau there. Waiting for
/// `capacity() >= chunk.len()` then waits forever: the proxy will not send until it can send the
/// whole chunk, and the peer will not enlarge the window until it has read something — which it
/// cannot, because nothing was sent. Both directions used that spelling, and a cage picks its own
/// initial window, so an in-cage client advertising a small one wedged the stream and held the
/// tunnel's thread and its upstream connection with it.
///
/// [`RelayEnd::Destination`] means the downstream reset or closed and relaying should stop.
async fn send_granted(
    dst: &mut h2::SendStream<Bytes>,
    mut chunk: Bytes,
    bound: &CapacityBound,
    way: &'static str,
) -> Result<(), RelayEnd> {
    while !chunk.is_empty() {
        dst.reserve_capacity(chunk.len());
        let granted = match dst.capacity() {
            // Bounded, because this is the wait a peer that never reads never ends — see
            // [`CapacityBound`]. Each grant restarts it, so a slow but moving stream is not cut.
            0 => match bound
                .hold(way, std::future::poll_fn(|cx| dst.poll_capacity(cx)))
                .await?
            {
                Some(Ok(n)) if n > 0 => n,
                Some(Ok(_)) => continue,
                Some(Err(e)) => return Err(RelayEnd::destination(e)),
                None => return Err(RelayEnd::Destination),
            },
            n => n,
        };
        let take = granted.min(chunk.len());
        let piece = chunk.split_to(take);
        dst.send_data(piece, false).map_err(RelayEnd::destination)?;
    }
    Ok(())
}

/// The next DATA frame of `src`, `None` once it has no more.
///
/// `dst` is watched while none arrives, because a relay whose source says nothing has no other way
/// to learn that nobody reads it any more: a call the client cancels while the upstream thinks, or
/// a request an upstream stops reading while the client keeps its half open.
async fn next_frame(
    src: &mut h2::RecvStream,
    dst: &mut h2::SendStream<Bytes>,
) -> Result<Option<Bytes>, RelayEnd> {
    tokio::select! {
        biased;
        frame = src.data() => frame.transpose().map_err(RelayEnd::source),
        _ = std::future::poll_fn(|cx| dst.poll_reset(cx)) => Err(RelayEnd::Destination),
    }
}

/// What the request direction of [`relay_body`] holds its trailers to: the strip and the tripwire
/// its head passed.
///
/// Trailers are a field section like the head, delivered whole and bounded by [`MAX_HEADER_LIST`],
/// so the reason the request body goes unscanned (a block on it would have to hold it) does not
/// reach them. No other plane forwards them at all: the HTTP/1.1 planes re-frame a request without
/// its trailers.
struct RequestTrailers {
    /// The names sbx injected into the head, which the trailers may not carry either.
    injected: Vec<String>,
    /// The live credentials, whose needles are read when the trailers come: a request can run for
    /// hours past its head.
    creds: Arc<Credentials>,
    /// The host the request is bound for, which decides which needles apply.
    dest: String,
    /// Set when the trailers carried a secret and the request was reset rather than finished. The
    /// pump runs apart from the stream and cannot reach the log, so [`relay`] records it.
    tripped: Arc<std::sync::atomic::AtomicBool>,
}

/// Relay one h2 body (DATA frames + trailers) from `src` to `dst`, honoring flow control. Used
/// for both the request (client → upstream) and the response (upstream → client). The trailers
/// carry the gRPC status, so they are forwarded when present, else the stream is ended with an
/// empty final DATA frame.
///
/// `cap` is the traffic capture's sink for this direction, when the launch captures bodies: each
/// frame is copied into it as it is relayed (bounded by the sink's own cap, so a large body costs a
/// fixed amount). The source is reported exhausted only when the DATA loop ends of its own accord —
/// never on the error or downstream-reset exits, where what was captured really is a prefix.
///
/// `bytes` is this direction's half of the live flow's totals, the row `sbx net live` renders.
///
/// Counted as each frame is *read*, which is what the HTTP/1.1 planes' `CountingReader` counts, so
/// the two transports answer the same question the same way.
async fn relay_body(
    src: &mut h2::RecvStream,
    dst: &mut h2::SendStream<Bytes>,
    cap: Option<Arc<CapBuf>>,
    request: Option<RequestTrailers>,
    bytes: Arc<std::sync::atomic::AtomicU64>,
    bound: &CapacityBound,
    way: &'static str,
) -> Result<(), RelayEnd> {
    while let Some(chunk) = next_frame(src, dst).await? {
        let len = chunk.len();
        bytes.fetch_add(len as u64, std::sync::atomic::Ordering::Relaxed);
        if let Some(cap) = &cap {
            cap.push(&chunk);
        }
        let forwarded = send_granted(dst, chunk, bound, way).await;
        // Return the consumed window to the sender so it can keep sending, whether or not the
        // frame went on. Its size was drawn from the connection's window as well as the stream's,
        // which every stream of the connection shares, and what a stream took and never released
        // h2 gives back only once nothing holds the stream any more: the other half of the
        // exchange can hold it for as long as it runs.
        let _ = src.flow_control().release_capacity(len);
        forwarded?;
    }
    // The DATA stream ended on its own: everything this direction will ever carry has been captured.
    if let Some(cap) = &cap {
        cap.mark_source_ended();
    }
    match src.trailers().await.map_err(RelayEnd::source)? {
        Some(trailers) => {
            // The request head's tripwire, asked of its trailers before anything of them is sent.
            // Blocked rather than stripped, as the head is: a request trying to carry a secret out
            // is not one to clean up and finish. Its head and body have already gone, so what is
            // withheld is its end: the upstream half is reset and the trailers never leave.
            if let Some(rules) = &request
                && trailers_carry_secret(&trailers, &rules.creds.snapshot().needles, &rules.dest)
            {
                rules
                    .tripped
                    .store(true, std::sync::atomic::Ordering::SeqCst);
                dst.send_reset(h2::Reason::CANCEL);
                return Ok(());
            }
            // The request head's strip, applied to the trailers of the same request. `Some` marks
            // the **request** direction and carries the names sbx injected.
            //
            // The head rebuild drops a connection-specific header and every name sbx is about to
            // inject, "so the injected value is the only one the upstream sees". Trailers went
            // through untouched, so a cage could put its own `authorization` after the body instead
            // of before it and have it reach the upstream beside sbx's — and this plane exists for
            // gRPC, where trailers are ordinary traffic rather than an exotic corner. The HTTP/1.1
            // planes never had the hole: they de-chunk and re-frame, so no trailer is forwarded at
            // all.
            //
            // The response direction passes `None`: nothing is injected that way, so what it has
            // to drop is the connection-specific set alone. A reflected secret in a response
            // trailer is `relay_body_redacting`'s to mask, which is a different question.
            let injected = request.as_ref().map(|rules| rules.injected.as_slice());
            dst.send_trailers(strip_trailers(trailers, injected))
        }
        None => dst.send_data(Bytes::new(), true),
    }
    .map_err(RelayEnd::destination)
}

/// Hold a direction's trailers to the same strip its head passed: no connection-specific header,
/// and — on the request side — none of the names sbx injected.
///
/// Both directions, because the head of each is filtered. A request's trailers going through
/// untouched would let a cage put its own `authorization` after the body instead of before it,
/// beside sbx's; a response's going through untouched would let an upstream put a
/// connection-specific field where RFC 9113 §8.2.2 forbids one, on the plane that carries gRPC and
/// where trailers are ordinary traffic. The second is not known to open anything — the only reader
/// is the cage's own client, and a peer that can send trailers can already reset the stream — but a
/// head and its trailers filtered by different rules is a difference with no reason behind it, and
/// it is the shape a later change reads as deliberate.
///
/// Split out of [`relay_body`] because it is the decision rather than the plumbing, and because the
/// pump around it needs a live h2 stream pair while this needs nothing.
///
/// `HeaderMap` has no `retain`, so the kept set is rebuilt. Its `into_iter` reports the name only
/// once per run of repeats, yielding `None` for the rest — `last` carries it, so a repeated header
/// is judged by the name it belongs to instead of being dropped for having none.
fn strip_trailers(trailers: http::HeaderMap, injected: Option<&[String]>) -> http::HeaderMap {
    let mut kept = http::HeaderMap::with_capacity(trailers.len());
    let mut last: Option<http::header::HeaderName> = None;
    for (name, value) in trailers {
        let Some(name) = name.or_else(|| last.clone()) else {
            continue;
        };
        let n = name.as_str();
        let forbidden = match injected {
            Some(names) => {
                forbidden_request_header(n) || names.iter().any(|h| header_name_eq(h, n))
            }
            None => forbidden_response_header(n),
        };
        if !forbidden {
            kept.append(name.clone(), value);
        }
        last = Some(name);
    }
    kept
}

/// Relay a response body like [`relay_body`], but mask every configured secret value out of each
/// DATA frame (and the trailers) with an equal-length run of `*` — the streaming response-side
/// leak backstop, used only for a response from an injection-target host.
///
/// Each frame is redacted **independently and emitted whole** — deliberately NOT carrying bytes
/// across frames, where the HTTP/1.1 twin ([`super::pump_redacting`]) does carry a tail across reads. The
/// two planes answer differently because what a withheld byte costs is not the same on them.
///
/// On HTTP/1.1 a response is one message the client reads to its end, so holding a tail costs
/// latency and the tail is always released by the next read or by the end of the body. On HTTP/2 the
/// client may have to act on a complete response message before it sends its next request (gRPC
/// reflection, any client-streaming or bidirectional RPC), and there the tail is released by a next
/// frame that will never be sent: a stall with no end. Holding nothing past a line ending, as the
/// other plane does, does not make that safe either: a gRPC message is binary, and ends on one only
/// by accident.
///
/// The residual is therefore a secret split across two DATA frames (a 16 KiB boundary), which is
/// then not masked — rare, and the same best-effort class as the gzip-compressed-body limit; the
/// real controls are the empty netns, the allowlist, the per-host `to` scoping, and the outbound
/// tripwire. Equal-length masking keeps every byte count intact.
async fn relay_body_redacting(
    src: &mut h2::RecvStream,
    dst: &mut h2::SendStream<Bytes>,
    mask: &mut ResponseMask,
    cap: Option<Arc<CapBuf>>,
    bytes: Arc<std::sync::atomic::AtomicU64>,
    bound: &CapacityBound,
    way: &'static str,
) -> Result<(), RelayEnd> {
    while let Some(chunk) = next_frame(src, dst).await? {
        let len = chunk.len();
        bytes.fetch_add(len as u64, std::sync::atomic::Ordering::Relaxed);
        // Captured before the masking, like the HTTP/1.1 path: the capture is masked when it is
        // filed, over whole buffers rather than per frame.
        if let Some(cap) = &cap {
            cap.push(&chunk);
        }
        // Copy only a frame that has something to change. `redact_in_place` writes into an owned
        // buffer, so a frame with no occurrence in it was copied whole — a 16 KiB memcpy per DATA
        // frame — only to be handed back unaltered. The scan that decides is one pass of the
        // prebuilt searchers, and the no-match frame, which is nearly every frame (the premise of a
        // reflection backstop is that reflection is rare), relays exactly as the unmasked path
        // relays it: the `Bytes` split under flow control, no copy at all.
        mask.catch_up();
        let found = |n: &SecretNeedle| n.find_in_stream(&chunk, 0).is_some();
        let sent = if mask.needles().any(found) {
            let mut buf = chunk.to_vec();
            redact_in_place(&mut buf, mask.needles());
            send_granted(dst, Bytes::from(buf), bound, way).await
        } else {
            send_granted(dst, chunk, bound, way).await
        };
        // Return the consumed receive-window for the original chunk so the sender keeps sending,
        // whether or not the frame went on, for the reason [`relay_body`] gives.
        let _ = src.flow_control().release_capacity(len);
        sent?;
    }
    if let Some(cap) = &cap {
        cap.mark_source_ended();
    }
    match src.trailers().await.map_err(RelayEnd::source)? {
        Some(trailers) => {
            let mut trailers = strip_trailers(trailers, None);
            mask.catch_up();
            redact_header_map(&mut trailers, mask.needles());
            dst.send_trailers(trailers)
        }
        None => dst.send_data(Bytes::new(), true),
    }
    .map_err(RelayEnd::destination)
}

/// Whether the client's decoded request head carries any configured secret value verbatim — the
/// outbound leak tripwire, HTTP/2 form. Reconstructs a byte blob of the request line's three
/// pseudo-headers plus each `name: value` header line, and reuses the HTTP/1.1 [`carries_secret`]
/// scan. Scanned before sbx's own injection is added, so an injected credential can never
/// self-trip it.
///
/// **The pseudo-headers are read through their own accessors, and that is the whole reason this
/// function exists rather than a loop over `headers()`.** In HTTP/2 `:method`, `:scheme` and
/// `:authority` are not members of [`http::HeaderMap`] — the `http` crate lifts each onto
/// [`Request`] itself — so a blob built from `headers()` alone leaves all three unscanned, while
/// the HTTP/1.1 scan reads them as ordinary bytes of the raw head it is handed. Of the three
/// `:method` is the widest channel: an HTTP/2 method is an RFC 9110 token, and that charset is
/// letters, digits and sixteen punctuation marks, which admits a hex digest or a `ghp_`-style
/// token whole. (The charset is not spelled out here: it contains a backtick, and the guard that
/// checks every ``sbx <verb>`` this tree quotes pairs backticks across the whole file, so one
/// inside a span silently re-pairs every span after it.)
fn head_carries_secret(
    req: &Request<h2::RecvStream>,
    needles: &[SecretNeedle],
    dest: &str,
) -> bool {
    let mut blob = Vec::new();
    blob.extend_from_slice(req.method().as_str().as_bytes());
    blob.push(b' ');
    if let Some(scheme) = req.uri().scheme_str() {
        blob.extend_from_slice(scheme.as_bytes());
        blob.extend_from_slice(b"://");
    }
    if let Some(authority) = req.uri().authority() {
        blob.extend_from_slice(authority.as_str().as_bytes());
    }
    if let Some(pq) = req.uri().path_and_query() {
        blob.extend_from_slice(pq.as_str().as_bytes());
    }
    blob.push(b'\n');
    push_fields(&mut blob, req.headers());
    carries_secret(&blob, needles, dest)
}

/// Whether a request's trailers carry a secret value verbatim on their way to `dest`: the head's
/// tripwire ([`head_carries_secret`]) asked of the field section that follows the body, over the
/// same rendering of its fields.
fn trailers_carry_secret(trailers: &http::HeaderMap, needles: &[SecretNeedle], dest: &str) -> bool {
    if needles.is_empty() {
        return false;
    }
    let mut blob = Vec::new();
    push_fields(&mut blob, trailers);
    carries_secret(&blob, needles, dest)
}

/// Append each field of `fields` to `blob` as `name: value`, one per line: the form both tripwires
/// of this plane scan.
fn push_fields(blob: &mut Vec<u8>, fields: &http::HeaderMap) {
    for (name, value) in fields.iter() {
        blob.extend_from_slice(name.as_str().as_bytes());
        blob.extend_from_slice(b": ");
        blob.extend_from_slice(value.as_bytes());
        blob.push(b'\n');
    }
}

/// Mask every configured secret value out of each header value in `headers` (an equal-length run
/// of `*`, so it stays a valid header value) — for a reflected secret in a response header or
/// trailer of an injection-target host.
fn redact_header_map<'a>(
    headers: &mut http::HeaderMap,
    needles: impl IntoIterator<Item = &'a SecretNeedle> + Clone,
) {
    for value in headers.values_mut() {
        // A value carrying nothing to mask is left exactly as it arrived: the copy and the
        // `HeaderValue` round trip below are the price of changing a value, and almost no value of
        // almost any response has to change.
        if !needles
            .clone()
            .into_iter()
            .any(|n| n.find_in(value.as_bytes(), 0).is_some())
        {
            continue;
        }
        let mut bytes = value.as_bytes().to_vec();
        redact_in_place(&mut bytes, needles.clone());
        if let Ok(v) = http::HeaderValue::from_bytes(&bytes) {
            *value = v;
        }
    }
}

/// The most connections one tunnel keeps. The key is the injected credential set, which follows
/// from the **path**, and the path is the caller's to choose: with several path-scoped credentials a
/// stream can ask for a combination no earlier one used, and each combination is a live connection.
/// Far above any real policy's distinct sets, and past it a stream still gets its connection, the
/// tunnel simply stops keeping it — the same stance the leaf cache takes.
const MAX_POOLED: usize = 8;

/// The upstream side of one tunnel: the connections it has opened, shared by the streams riding
/// it, and its turns at asking the supervisor for them.
///
/// HTTP/2 multiplexes, so this is not the HTTP/1.1 pool's take-and-return: a connection is handed to
/// every stream that may use it, all at once, and none of them gives it back. It lives exactly as
/// long as the tunnel, because the runtime driving it is the tunnel's own.
///
/// **Keyed by the injected credential set**, which is the whole of the HTTP/1.1 pool's key that is
/// left once the host and port are fixed by the CONNECT. It is also the half that matters: a
/// connection that carried a credential is never offered to a stream that does not receive the same
/// one. Each connection keeps the address it reached, so it is offered only to a stream whose own
/// connection could reach that address ([`pooled`]).
///
/// **One check and one opening at a time.** A connection of this proxy asks the supervisor one
/// question at a time, and the supervisor answers at most twice the connection bound at once; a
/// tunnel carries up to [`MAX_STREAMS`] streams, so its streams take turns rather than filling the
/// supervisor for every other connection. Two turns rather than one, so a stream the pool serves,
/// which only needs its check, never waits behind another stream's opening; and the opening turn
/// covers the whole of it, handshakes included, so streams that arrive together share the one
/// connection the first of them opens instead of each asking for its own.
#[derive(Default)]
struct UpstreamPool {
    // A `RefCell` rather than a lock: every stream of a tunnel runs on that tunnel's single
    // current-thread runtime. No borrow is ever held across an await.
    open: std::cell::RefCell<Vec<Pooled>>,
    /// The turn at asking whether a stream may connect.
    checking: futures_util::lock::Mutex<()>,
    /// The turn at opening a connection: asking the supervisor for it and completing its
    /// handshakes.
    opening: futures_util::lock::Mutex<()>,
}

/// A connection a tunnel keeps: the credential set it was opened for and that set's generation,
/// the address it reached, and the handle its streams are sent on.
struct Pooled {
    ids: Vec<usize>,
    /// The credential generation the set was resolved under. The positions in `ids` are equal
    /// across a re-resolution, so without it a connection that carried one value would stay on
    /// offer to a stream carrying the value that replaced it, which the HTTP/1.1 pool keys out the
    /// same way.
    generation: u64,
    peer: IpAddr,
    send: h2::client::SendRequest<Bytes>,
}

impl Pooled {
    /// Whether this connection was opened for the credential set `ids` under `generation`: the key
    /// a stream is offered it by, and the one it is let go by.
    fn serves(&self, ids: &[usize], generation: u64) -> bool {
        self.ids == ids && self.generation == generation
    }
}

/// Why a stream has no upstream connection. The supervisor's refusals are recorded where its answer
/// came in; a failure of this proxy's own (the handshakes) is the caller's to record.
enum Unopened {
    Refused(ConnectRefusal),
    Failed(&'static str),
}

/// A connection ready to carry this stream: the tunnel's, if it has one for this credential set to
/// an address this stream may reach, else a new one. A new one is opened under the tunnel's opening
/// turn, and the pool is read again once the turn is had: the stream that held it may have just
/// opened what this one needs.
///
/// A pooled connection the far side closed while it sat idle only reveals that here — and here is
/// **before** the request is handed over, because `ready` resolves on the connection and
/// `send_request` is a separate step. So a stale one costs this stream nothing but the handshake it
/// was trying to avoid, and there is no re-sendability to establish first. That is the whole of why
/// this pool is simpler than the HTTP/1.1 one, where a body already streamed away cannot be replayed
/// and the request must therefore qualify before it may take a parked connection at all.
async fn ready_upstream(
    pool: &UpstreamPool,
    ids: &[usize],
    generation: u64,
    checked: &Checked,
    deciding: Option<&Rule>,
    ctx: &ProxyCtx,
) -> Result<h2::client::SendRequest<Bytes>, Unopened> {
    // `[network] pool = false` means what it says on this plane too: a launch that asked for no
    // upstream reuse gets a connection per stream. The opening turn is taken all the same, because
    // it is not about sharing: it holds the tunnel to one opening at a time, which is what the
    // supervisor sizes its room for questions on.
    if ctx.pool.is_none() {
        let _turn = pool.opening.lock().await;
        return open_upstream(checked, ctx).await.map(|(send, _)| send);
    }
    let host = checked.asked.host.as_str();
    if let Some(send) = pooled(pool, ids, generation, host, deciding).await {
        return Ok(send);
    }
    let _turn = pool.opening.lock().await;
    if let Some(send) = pooled(pool, ids, generation, host, deciding).await {
        return Ok(send);
    }
    let (send, peer) = open_upstream(checked, ctx).await?;
    // A connection whose address cannot be read carries its stream and is not kept: no later
    // stream could be shown it may reach it.
    if let Some(peer) = peer {
        let mut open = pool.open.borrow_mut();
        if open.len() < MAX_POOLED {
            open.push(Pooled {
                ids: ids.to_vec(),
                generation,
                peer,
                send: send.clone(),
            });
        }
    }
    Ok(send)
}

/// The tunnel's connection for the credential set `ids` under `generation`, ready for a stream to
/// `host` its policy
/// permitted by `deciding`: one whose address passes the guard this stream's own connection would,
/// so a connection opened under a rule naming the host exactly is not handed to a stream a wildcard
/// admitted. A kept connection that turns out closed is let go.
async fn pooled(
    pool: &UpstreamPool,
    ids: &[usize],
    generation: u64,
    host: &str,
    deciding: Option<&Rule>,
) -> Option<h2::client::SendRequest<Bytes>> {
    // Cloned out, and the borrow dropped, before anything is awaited.
    let send = pool
        .open
        .borrow()
        .iter()
        .find(|p| p.serves(ids, generation) && ip_refusal(p.peer, host, deciding).is_none())
        .map(|p| p.send.clone())?;
    match send.ready().await {
        Ok(ready) => Some(ready),
        Err(_) => {
            pool.open
                .borrow_mut()
                .retain(|p| !p.serves(ids, generation));
            None
        }
    }
}

/// Open one validated HTTP/2 connection for the stream `checked` cleared, ready to carry it, and
/// the address it reached. The TCP connection is the supervisor's, to an address its guard
/// approved; this proxy completes the handshakes over it ([`handshaken`]). A handshake that fails
/// moves on to the host's next address, as a dial that fails does: the supervisor says at which of
/// how many addresses it connected, and is asked again from the one after. The failure reported is
/// the last one.
async fn open_upstream(
    checked: &Checked,
    ctx: &ProxyCtx,
) -> Result<(h2::client::SendRequest<Bytes>, Option<IpAddr>), Unopened> {
    let mut from = 0;
    loop {
        let (link, asked, id) = (Arc::clone(&ctx.link), checked.asked.clone(), checked.id);
        let (tcp, at, of) = answer(ctx, &checked.asked, move || {
            link.connect(&asked, Some(id), from)
        })
        .await
        .map_err(Unopened::Refused)?;
        let peer = tcp.peer_addr().ok().map(|addr| addr.ip());
        match handshaken(tcp, &checked.asked, ctx).await {
            Ok(send) => return Ok((send, peer)),
            Err(_) if at + 1 < of => from = at + 1,
            Err(reason) => return Err(Unopened::Failed(reason)),
        }
    }
}

/// Ask the supervisor whether the stream `asked` may connect, once the tunnel's checking turn is
/// this stream's: the check the connection it opens will name, or why it may not.
async fn check(
    ctx: &ProxyCtx,
    pool: &UpstreamPool,
    asked: &Asked,
) -> Result<Checked, ConnectRefusal> {
    let _turn = pool.checking.lock().await;
    let (link, question) = (Arc::clone(&ctx.link), asked.clone());
    answer(ctx, asked, move || link.check(&question)).await
}

/// The supervisor's answer to a question `ask` puts about the request `asked`, waited for on a
/// thread of the runtime's blocking pool so the tunnel's other streams go on meanwhile. A refusal
/// is recorded where every plane's is ([`ProxyCtx::answered`]); a question whose thread could not
/// give an answer (it panicked, or the runtime is shutting down) is one that did not reach the
/// host.
async fn answer<T: Send + 'static>(
    ctx: &ProxyCtx,
    asked: &Asked,
    ask: impl FnOnce() -> Result<T, ConnectRefusal> + Send + 'static,
) -> Result<T, ConnectRefusal> {
    let answer = tokio::task::spawn_blocking(ask)
        .await
        .unwrap_or(Err(ConnectRefusal::Unreachable));
    ctx.answered(asked, answer)
}

/// The HTTP/2 session to `host` over the supervisor's connection `tcp`, ready for a stream:
/// terminate TLS with the certificate validated and ALPN `h2` required, then run the client
/// handshake. `Err` carries the reason token, so a caller answers the same refusal whether the
/// connection was opened for this stream or for the one before it.
async fn handshaken(
    tcp: std::net::TcpStream,
    asked: &Asked,
    ctx: &ProxyCtx,
) -> Result<h2::client::SendRequest<Bytes>, &'static str> {
    // Nagle off, as on the HTTP/1.1 paths: h2 writes headers and DATA as separate frames, so the
    // coalescing Nagle waits for is latency this plane adds per stream.
    let _ = tcp.set_nodelay(true);
    // A connection this runtime cannot drive is one this stream did not reach.
    let tcp = tcp
        .set_nonblocking(true)
        .and_then(|()| tokio::net::TcpStream::from_std(tcp))
        .map_err(|_| "upstream-unreachable")?;
    let name = upstream_server_name(&asked.host).map_err(|_| "upstream-cert-rejected")?;
    let connector = tokio_rustls::TlsConnector::from(ctx.upstream_h2.clone());
    let upstream_tls = match tokio::time::timeout(ctx.timeout, connector.connect(name, tcp)).await {
        Ok(Ok(t)) => t,
        // A forged / self-signed / otherwise-untrusted upstream fails validation here — never
        // downgraded, exactly like the HTTP/1.1 `connect_upstream`. One failure among these is not
        // about the certificate at all, so it is not reported as one: see [`handshake_reason`].
        Ok(Err(e)) => return Err(handshake_reason(&e)),
        Err(_) => return Err("upstream-cert-rejected"),
    };
    if upstream_tls.get_ref().1.alpn_protocol() != Some(b"h2".as_slice()) {
        // gRPC is HTTP/2 end-to-end; the proxy does not translate to HTTP/1.1. Fail closed.
        return Err("upstream-http2-unsupported");
    }
    let (send_req, connection) = h2::client::Builder::new()
        .max_header_list_size(MAX_HEADER_LIST)
        .data_frame_budget(ctx.small_frames)
        // The same both-legs rule `MAX_HEADER_LIST` states, applied to the two settings that bound
        // how much *state* a remote server can make the host hold. The proxy is a MITM and a remote
        // server is untrusted here by the same rule that makes its certificate worth validating.
        //
        // Server push is the one that matters. h2 sends no `SETTINGS_ENABLE_PUSH` of its own and
        // the default is on, so without this an allowlisted upstream could emit PUSH_PROMISE frames
        // on a stream that never ends — which is the shape this plane exists for, a
        // server-streaming RPC. Nothing here ever drains `ResponseFuture::push_promises`, and a
        // reserved stream is explicitly outside the concurrency budget, so each promise's decoded
        // head — up to the full `MAX_HEADER_LIST`, from a couple of HPACK indexed bytes on the wire
        // — would be retained for the life of the tunnel. That growth would land in the supervisor,
        // which is deliberately outside the cage's cgroup, so the cage's `MemoryMax` does not
        // contain it. Refused, the upstream's own stack will not send one at all, and h2 answers a
        // PUSH_PROMISE that arrives anyway with a connection PROTOCOL_ERROR.
        //
        // The stream budget is the ordinary half: the cage-facing server advertises `MAX_STREAMS`,
        // and a leg that advertised nothing would let the peer open as many as it likes.
        .enable_push(false)
        .max_concurrent_streams(MAX_STREAMS)
        .handshake::<_, Bytes>(upstream_tls)
        .await
        // ALPN has already settled on `h2` above, and all this handshake puts on the wire is the
        // client preface, so what fails here is the connection closing under that write rather
        // than a host that does not speak HTTP/2: named as the close it is, as `ready` names its
        // own.
        .map_err(|_| "upstream-closed")?;
    // The connection driver owns only the TLS stream + h2 state (it does not borrow `ctx`), so it is
    // `'static` and can be spawned on this tunnel's runtime; it is cancelled when the runtime is
    // dropped, which is what bounds a pooled connection's life to its tunnel.
    let dest = format!("{}:{}", asked.host, asked.port);
    let closed = ctx.closed.clone();
    tokio::spawn(async move {
        if let Err(e) = connection.await {
            closed.say(&e, Peer::Server, &dest);
        }
    });
    send_req.ready().await.map_err(|_| "upstream-closed")
}

/// The two ends an h2 tunnel to one destination relays between, each on a connection of its own.
#[derive(Clone, Copy)]
enum Peer {
    Program,
    Server,
}

/// The connections sbx has said it closed: each peer and reason once for a launch. A cage opens
/// connections and ends them on what it likes as fast as it can write, so a line for each would be
/// its to print on the user's terminal.
#[derive(Clone, Default)]
pub(super) struct Closed(Arc<std::sync::atomic::AtomicU32>);

impl Closed {
    /// Say that the connection to `peer`, for `dest`, that ended on `e` is one sbx closed, if it is
    /// ([`closed_by_sbx`]) and none has been said for that peer and reason.
    fn say(&self, e: &h2::Error, peer: Peer, dest: &str) {
        if let Some((reason, said)) = closed_by_sbx(e, peer, dest)
            && self.first(peer, reason)
        {
            crate::diag::warn(&said);
        }
    }

    /// Whether this is the first connection to `peer` closed for `reason`, which it then is not.
    fn first(&self, peer: Peer, reason: h2::Reason) -> bool {
        // One bit for each of the reasons HTTP/2 names (0 to 13), any other sharing the last, and
        // sixteen for each peer.
        let bit = 1 << (u32::from(reason).min(15) + 16 * peer as u32);
        self.0.fetch_or(bit, std::sync::atomic::Ordering::Relaxed) & bit == 0
    }
}

/// What is said of the connection to `peer`, for `dest`, that ended on `e`, and the reason it gives,
/// where the end is sbx's own act: h2 closed it over what the peer sent. Nothing else would tell it
/// from a peer that goes away: the upstream's streams are answered or reset the same, and a program
/// that is still writing may lose its connection before it reads the reason. `None` for an end that
/// is the peer's, or the network's.
fn closed_by_sbx(e: &h2::Error, peer: Peer, dest: &str) -> Option<(h2::Reason, String)> {
    let reason = e.reason().filter(|_| e.is_library() && e.is_go_away())?;
    let (whose, sent) = match peer {
        Peer::Program => ("a program's HTTP/2 connection", "the program sent"),
        Peer::Server => ("the HTTP/2 connection", "the server sent"),
    };
    let said = format!(
        "sbx closed {whose} to `{dest}`, with every request on it, over what {sent}: {reason} \
         ({reason:?}) — said once a session for this reason"
    );
    Some((reason, said))
}

/// Whether a response binds an authenticated identity to the **connection** rather than to the
/// request: an `NTLM` or `Negotiate` challenge. The HTTP/1.1 pool refuses to park such a connection
/// for the same reason this one stops sharing it — handing it to a later stream would hand that
/// stream an identity it never asked for and cannot see.
///
/// Which schemes those are is [`is_connection_bound_challenge`]'s to say, so the two pools cannot
/// come to disagree about it; what is decided here is only that an HTTP/2 challenge is read out of
/// an HPACK header map rather than off a parsed head.
///
/// The streams already riding it are not recalled, which is inherent to multiplexing and true of any
/// HTTP/2 client. What this stops is every stream after.
fn binds_identity_to_the_connection(headers: &http::HeaderMap) -> bool {
    headers
        .get_all("www-authenticate")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .any(is_connection_bound_challenge)
}

/// Refuse a stream over its upstream: the client gets the `502` and its reason, and the exchange
/// leaves an `error` line behind.
///
/// The line is the point. Its HTTP/1.1 twin ([`refuse_upstream`](super::refuse_upstream)) writes one
/// at the same place in its own sequence, and without it a stream that policy allowed but that never
/// reached its host was reported nowhere at all — neither counted (the allow is recorded only once
/// the upstream is up) nor logged.
///
/// What a reader ends up with therefore depends on where the failure fell, and both shapes match the
/// HTTP/1.1 path. Before the allow: one `error` line and nothing else, the stream never having been
/// an allow. After it: the allow stands, its status never arrives, and the `error` beside it says
/// why — an upstream that was reached and then closed is a different event from one that was never
/// reached, and the reasons keep them apart.
fn refuse_upstream(
    respond: h2::server::SendResponse<Bytes>,
    ctx: &ProxyCtx,
    host: &str,
    port: u16,
    method: &str,
    path: &str,
    reason: &'static str,
) {
    ctx.push_log(
        Proto::Https,
        host,
        port,
        Some(method),
        Some(path),
        LogVerdict::Error,
        reason,
    );
    let _ = refuse(respond, StatusCode::BAD_GATEWAY, reason);
}

/// Which reason a failed upstream TLS handshake carries.
///
/// Nearly all of them are what they look like: an untrusted, expired or misnamed certificate. One is
/// not. This plane offers only `h2`, so a peer that will not speak HTTP/2 has no protocol in common
/// and ends the handshake with a `no_application_protocol` alert — a working, correctly certified
/// server that simply does not do gRPC. Reporting that as a rejected certificate points the reader
/// at the one thing that is not wrong, so it is named for what it is.
fn handshake_reason(e: &io::Error) -> &'static str {
    match e.get_ref().and_then(|e| e.downcast_ref::<rustls::Error>()) {
        Some(rustls::Error::AlertReceived(rustls::AlertDescription::NoApplicationProtocol)) => {
            "upstream-http2-unsupported"
        }
        _ => "upstream-cert-rejected",
    }
}

/// Answer the client on this stream with a header-only refusal carrying the reason category (as
/// `x-sbx-egress-reason`), ending the stream. A gRPC client maps the non-`200` status to an RPC
/// error; the header names the exact category for a raw-HTTP client.
fn refuse(
    mut respond: h2::server::SendResponse<Bytes>,
    status: StatusCode,
    reason: &'static str,
) -> Result<(), h2::Error> {
    let resp = Response::builder()
        .status(status)
        .header("x-sbx-egress-reason", reason)
        .body(())
        .expect("a static status + ASCII reason is always a valid response");
    respond.send_response(resp, true)?;
    Ok(())
}

/// Refuse a stream **with prose**, in the body shape the HTTP/1.1 planes write.
///
/// The exception to this path's framing, and the exception is the point. Every other refusal here
/// answers with a status and a reason token because the token *is* the answer: `denied`, `ssrf`,
/// `not-upgradable` say the whole of what happened, and the prose the HTTP/1.1 planes add is
/// derived from that token plus a host the caller already named.
///
/// A signer refusal is not like that. Its content is the plugin's own sentence about why it would
/// not form this credential, which no token encodes and nothing else carries to the caller: the
/// `signer` feed is the operator's, not the sandbox's. Framed without it, an h2 caller is told a
/// request was refused and given no way to learn what to change, where an HTTP/1.1 caller is told
/// exactly. That is the asymmetry this closes, and it closes it without overturning the framing
/// choice for the refusals whose answer really is one word.
fn refuse_with_detail(
    mut respond: h2::server::SendResponse<Bytes>,
    status: StatusCode,
    reason: &'static str,
    detail: &str,
) -> Result<(), h2::Error> {
    let body = Bytes::from(super::refusal_body(detail));
    let resp = Response::builder()
        .status(status)
        .header("x-sbx-egress-reason", reason)
        .header("content-type", "text/plain")
        .header("content-length", body.len())
        .body(())
        .expect("a static status + ASCII reason is always a valid response");
    let mut stream = respond.send_response(resp, false)?;
    stream.send_data(body, true)?;
    Ok(())
}

/// This path's header representation, offered to a signer under the shape every path offers.
///
/// A wrapper rather than an `impl` on `HeaderMap` itself, because the trait belongs to the
/// injection layer and the map to `http`: neither is ours to give the other.
struct H2Headers<'a>(&'a http::HeaderMap);

impl HeaderLookup for H2Headers<'_> {
    fn get(&self, name: &str) -> Option<&str> {
        // A header whose bytes are not text is not one a signer can be shown: it would have to be
        // spelled to reach a JSON line, and a spelling sbx invented is not what the cage sent.
        self.0.get(name).and_then(|v| v.to_str().ok())
    }

    fn for_each(&self, name: &str, f: &mut dyn FnMut(&str)) {
        for value in self.0.get_all(name) {
            // Same rule as `get`: bytes that are not text are not a value sbx can hand on.
            if let Ok(text) = value.to_str() {
                f(text);
            }
        }
    }
}

/// Request headers this plane does not forward: the connection-specific ones HTTP/2 forbids
/// (RFC 9113 §8.2.2), plus `host` (h2 carries the authority as the `:authority` pseudo-header), plus
/// `proxy-authorization`. `te` is deliberately kept — gRPC requires `te: trailers`, which h2 permits.
///
/// `proxy-authorization` is the odd one out and is here on its own reasoning, not the RFC's: it is a
/// credential the client addressed to the **proxy hop**, so handing it to the origin server gives
/// that server a secret meant for sbx. `reserialize_request` says exactly this and drops it on both
/// HTTP/1.1 planes; this plane and the WebSocket upgrade were forwarding it.
fn forbidden_request_header(name: &str) -> bool {
    matches!(
        name,
        "host"
            | "connection"
            | "keep-alive"
            | "proxy-connection"
            | "proxy-authorization"
            | "transfer-encoding"
            | "upgrade"
            // Answered to the client by [`relay`] itself, as on the HTTP/1.1 planes.
            | "expect"
    )
}

/// The headers an upstream's response head and trailers do not keep: the connection-specific ones
/// HTTP/2 forbids, and the one sbx names its own refusals by, for the reason
/// [`super::wire::without_refusal_reason`] gives.
fn forbidden_response_header(name: &str) -> bool {
    matches!(
        name,
        "connection" | "keep-alive" | "proxy-connection" | "transfer-encoding" | "upgrade"
    ) || name == super::wire::REFUSAL_REASON
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncReadExt as _;
    // Named here rather than per-test because the shared verdict harness carries them in its
    // signature; the tests below still spell their own policy imports where they build one.
    use crate::allowlist::EgressPolicy;
    use crate::sandbox::egress_stats::Counts;
    use crate::testutil::{beside, refusing_at, unanswering_at};

    /// A header this plane drops from a client is one the HTTP/2 crate refuses on a request it is
    /// asked to send, the authority it writes itself (`host`), or the hop's own credential
    /// (`proxy-authorization`), so a declaration that injected one would fail the request, retarget
    /// it or address the wrong hop: each is a header no declaration may set
    /// ([`crate::plugins::signer::is_never_set`]).
    #[test]
    fn a_header_this_plane_drops_from_a_client_is_one_no_declaration_sets() {
        for name in [
            "host",
            "connection",
            "keep-alive",
            "proxy-connection",
            "proxy-authorization",
            "transfer-encoding",
            "upgrade",
            "expect",
        ] {
            assert!(forbidden_request_header(name), "`{name}` is dropped");
            assert!(
                crate::plugins::signer::is_never_set(name),
                "`{name}` is dropped from a client here but a declaration may set it"
            );
        }
        for name in ["te", "trailer", "content-length"] {
            assert!(!forbidden_request_header(name), "`{name}` is forwarded");
        }
    }

    /// A tunnel to an `http2` host whose TLS handshake never completes is logged once, under
    /// `http2-handshake`, whichever way it failed: no common ALPN, a client refusing the minted
    /// certificate, closing partway, or sending nothing until the socket timeout. The guide lists
    /// the four, and this is what holds the list to the code.
    #[test]
    fn every_way_an_h2_handshake_fails_is_logged_as_http2_handshake() {
        use std::io::Read as _;
        for end in [
            "offers only http/1.1",
            "refuses the leaf",
            "closes partway",
            "sends nothing",
        ] {
            let log = Arc::new(crate::sandbox::control::LogRing::new(
                crate::sandbox::control::LOG_RING_CAP,
            ));
            let ca = Arc::new(super::super::Ca::ephemeral().unwrap());
            let ca_der = ca.ca_cert_der();
            let ctx = Arc::new(
                ProxyCtx::new(
                    ca,
                    EgressPolicy::new(
                        vec![crate::allowlist::classify("grpc.test:*").unwrap()],
                        vec![],
                    ),
                )
                .unwrap()
                .with_timeout(std::time::Duration::from_millis(300))
                .with_events(crate::sandbox::proxy::events::for_log(log.clone(), None))
                .unwrap(),
            );
            let (mut test_end, cage_end) = std::os::unix::net::UnixStream::pair().unwrap();
            test_end
                .set_read_timeout(Some(std::time::Duration::from_secs(10)))
                .unwrap();
            let served = {
                let c = ctx.clone();
                std::thread::spawn(move || {
                    handle(cage_end, "grpc.test", 443, &c, &super::super::Who::nobody())
                })
            };
            let established = b"HTTP/1.1 200 Connection established\r\n\r\n";
            let mut reply = vec![0u8; established.len()];
            test_end.read_exact(&mut reply).unwrap();
            assert_eq!(reply, established);
            // The client that offers only `http/1.1` trusts the sbx CA, so its handshake can fail
            // on nothing but the protocol. The others have no sbx CA in their trust store, so the
            // minted leaf is one they refuse.
            let mut roots = rustls::RootCertStore::empty();
            if end == "offers only http/1.1" {
                roots.add(ca_der).unwrap();
            }
            let mut config = super::super::ca::client_tls(roots);
            config.alpn_protocols = if end == "offers only http/1.1" {
                vec![b"http/1.1".to_vec()]
            } else {
                vec![b"h2".to_vec()]
            };
            let mut conn = rustls::ClientConnection::new(
                Arc::new(config),
                rustls::pki_types::ServerName::try_from("grpc.test").unwrap(),
            )
            .unwrap();
            match end {
                "offers only http/1.1" | "refuses the leaf" => {
                    while conn.is_handshaking() {
                        if conn.complete_io(&mut test_end).is_err() {
                            break;
                        }
                    }
                }
                "closes partway" => {
                    conn.write_tls(&mut test_end).unwrap();
                    let mut answer = [0u8; 512];
                    assert!(test_end.read(&mut answer).unwrap() > 0, "the proxy answers");
                    test_end.shutdown(std::net::Shutdown::Write).unwrap();
                }
                _ => {}
            }
            // The socket stays open until the proxy is done, so only the proxy ends the connection.
            served.join().unwrap().unwrap();
            drop(test_end);
            ctx.events.as_ref().unwrap().flush();
            let events = log.snapshot(None, None, false).events;
            assert_eq!(events.len(), 1, "{end}: one attempt, one line: {events:?}");
            assert_eq!(events[0].reason, "http2-handshake", "{end}: {events:?}");
            assert_eq!(
                events[0].verdict,
                crate::sandbox::control::LogVerdict::Blocked,
                "{end}"
            );
            assert_eq!(events[0].host, "grpc.test", "{end}");
        }
    }

    /// The scheme the upstream is told is the one the transport is, not the one the cage wrote.
    ///
    /// This plane is reached only through a `CONNECT` whose TLS sbx terminated, so `https` is a
    /// fact about the exchange. The upstream request is rebuilt from the stream's URI, so an
    /// unchecked `:scheme: http` would travel to the server as written, on a connection that is
    /// not. Nothing would open — host, port, certificate and policy are all bound to the `CONNECT`
    /// — but a server routing on the scheme would be handed a contradiction. The authority and the
    /// path are untouched: they are matched and bound elsewhere, and rewriting them here would move
    /// a decision into a rebuild.
    #[test]
    fn the_upstream_is_told_the_scheme_the_transport_is() {
        let pinned = |raw: &str| {
            super::upstream_uri(raw.parse::<http::Uri>().expect("a well-formed URI"))
                .expect("a URI this plane can rebuild")
        };

        let rewritten = pinned("http://grpc.example.com/v1/Echo?x=1");
        assert_eq!(rewritten.scheme_str(), Some("https"));
        assert_eq!(
            rewritten.authority().map(http::uri::Authority::as_str),
            Some("grpc.example.com"),
            "the authority is bound elsewhere and is not this rebuild's to change"
        );
        assert_eq!(
            rewritten.path_and_query().map(|p| p.as_str()),
            Some("/v1/Echo?x=1")
        );

        // Already right: returned as it stands, so the ordinary stream is not rebuilt at all.
        let untouched = pinned("https://grpc.example.com/v1/Echo");
        assert_eq!(untouched.to_string(), "https://grpc.example.com/v1/Echo");

        // And a scheme nobody sends over an inspected tunnel is still pinned rather than passed on.
        assert_eq!(
            pinned("ws://grpc.example.com/socket").scheme_str(),
            Some("https")
        );

        // A URI with no authority cannot be rebuilt into one, and is refused rather than forwarded
        // under a scheme it does not carry. Unreachable on this plane — `:authority` is mandatory in
        // HTTP/2 and is bound to the CONNECT target above — so this pins the fail-closed branch
        // rather than a case the plane produces.
        assert!(super::upstream_uri("http:".parse::<http::Uri>().expect("a URI")).is_err());
    }

    /// The h2 plane drops the proxy-hop credential too, and keeps what gRPC needs.
    ///
    /// `forbidden_request_header` is the h2 rebuild's only filter, so a header absent from it is
    /// forwarded to the origin. For `proxy-authorization`, that would hand the far end a secret the
    /// client addressed to sbx — while both HTTP/1.1 planes drop it. `te` is asserted in the same
    /// test because gRPC requires `te: trailers` and a careless widening of this list would take it
    /// out.
    #[test]
    fn the_proxy_credential_is_not_forwarded_and_grpc_keeps_its_te() {
        assert!(forbidden_request_header("proxy-authorization"));
        assert!(
            !forbidden_request_header("te"),
            "gRPC requires `te: trailers`, which h2 permits"
        );
        assert!(
            !forbidden_request_header("authorization"),
            "the origin's own credential is not the proxy hop's and must still be forwarded"
        );
    }

    /// A peer whose stream window is smaller than one relayed chunk must still be relayed to.
    ///
    /// h2 assigns at most the peer's window, so `capacity()` plateaus there. A relay that waited
    /// for `capacity() >= chunk.len()` before sending anything would wait for what never arrives:
    /// the proxy will not send until it can send the whole chunk, and the peer will not enlarge the
    /// window until it has read something, which it cannot because nothing was sent. A cage picks
    /// its own `SETTINGS_INITIAL_WINDOW_SIZE`, so an in-cage client advertising a small one would
    /// wedge the stream and hold the tunnel's thread and its upstream connection with it.
    ///
    /// Driven over an in-memory duplex against a real h2 client, so what is exercised is h2's own
    /// capacity assignment rather than a model of it. Such a relay stalls rather than answering
    /// wrongly, so the timeout is the assertion.
    #[test]
    fn a_body_larger_than_the_peers_window_is_relayed_in_pieces_rather_than_deadlocking() {
        // A window well under the payload, and under h2's 16 KiB default frame size.
        const WINDOW: u32 = 1024;
        const PAYLOAD: usize = 8 * 1024;
        // Far above anything this exchange waits for: the peer here reads, so the capacity bound is
        // never what answers, and a test that let it answer would pass for the wrong reason.
        let bound = CapacityBound {
            within: std::time::Duration::from_secs(30),
            dest: Arc::from("peer.test:443"),
        };

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let ((), received) = rt.block_on(async {
            let (client_io, server_io) = tokio::io::duplex(64 * 1024);

            // The cage's leg: a client that advertises a small window and drains what arrives.
            // Reading is what returns window to the sender, so without it nothing can progress
            // however the send side is written — which is the point.
            let client = async {
                let (mut send, conn) = h2::client::Builder::new()
                    .initial_window_size(WINDOW)
                    .handshake::<_, Bytes>(client_io)
                    .await
                    .unwrap();
                let driver = tokio::spawn(async move {
                    let _ = conn.await;
                });
                let (response, _) = send
                    .send_request(Request::builder().body(()).unwrap(), true)
                    .unwrap();
                let mut body = response.await.unwrap().into_body();
                let mut total = 0;
                while let Some(chunk) = body.data().await {
                    let chunk = chunk.unwrap();
                    total += chunk.len();
                    let _ = body.flow_control().release_capacity(chunk.len());
                }
                driver.abort();
                total
            };

            // The proxy's leg: the function under test, handed a chunk far larger than that window.
            // The connection has to be polled *while* the send awaits capacity, or nothing is
            // written and the stall would be the harness's rather than the code's.
            let proxy = async {
                let mut conn = h2::server::handshake(server_io).await.unwrap();
                let (_req, mut respond) = conn.accept().await.unwrap().unwrap();
                let mut stream = respond
                    .send_response(http::Response::new(()), false)
                    .unwrap();
                {
                    let driver = async { while let Some(Ok(_)) = conn.accept().await {} };
                    tokio::pin!(driver);
                    tokio::select! {
                        r = send_granted(&mut stream, Bytes::from(vec![b'x'; PAYLOAD]), &bound, "test") => r.unwrap(),
                        () = &mut driver => panic!("the connection ended before the body was sent"),
                    }
                }
                let _ = stream.send_data(Bytes::new(), true);
                while let Some(Ok(_)) = conn.accept().await {}
            };

            tokio::time::timeout(std::time::Duration::from_secs(30), async {
                tokio::join!(proxy, client)
            })
            .await
            .expect("the relay stalled: the send is waiting for a window the peer cannot grant")
        });

        assert_eq!(
            received, PAYLOAD,
            "every byte of the chunk arrives, in as many frames as the window takes"
        );
    }

    /// The companion to the test above, on the peer that never grants anything at all. A client
    /// advertising `SETTINGS_INITIAL_WINDOW_SIZE = 0` and reading nothing leaves `poll_capacity`
    /// with nothing to answer, for as long as it likes: the socket bounds the synchronous planes
    /// hold no longer apply once the stream is in tokio's hands, and the tunnel's idle timer is
    /// armed only while no stream is open. So this send is the last bound there is, and without one
    /// a single stream pins a host thread and its upstream connection for the life of the launch.
    ///
    /// The client is driven but never reads, so the stall is the peer's and not the harness's, and
    /// the assertion is the deadline: the send must answer on its own bound, well inside it.
    #[test]
    fn a_peer_that_grants_no_capacity_does_not_park_the_send_for_ever() {
        use std::time::Duration;
        const PAYLOAD: usize = 8 * 1024;
        let bound = CapacityBound {
            within: Duration::from_millis(200),
            dest: Arc::from("peer.test:443"),
        };

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let answered = rt.block_on(async {
            let (client_io, server_io) = tokio::io::duplex(64 * 1024);

            // The cage's leg: a client whose window is shut and which never reads a byte, so no
            // WINDOW_UPDATE is ever sent. Its connection is still driven, or the response head
            // itself would never arrive and the stall would be the harness's.
            let client = tokio::spawn(async move {
                let (mut send, conn) = h2::client::Builder::new()
                    .initial_window_size(0)
                    .handshake::<_, Bytes>(client_io)
                    .await
                    .unwrap();
                let driver = tokio::spawn(async move {
                    let _ = conn.await;
                });
                let (response, _) = send
                    .send_request(Request::builder().body(()).unwrap(), true)
                    .unwrap();
                let _held = response.await.unwrap();
                tokio::time::sleep(Duration::from_secs(60)).await;
                driver.abort();
            });

            let proxy = async {
                let mut conn = h2::server::handshake(server_io).await.unwrap();
                let (_req, mut respond) = conn.accept().await.unwrap().unwrap();
                let mut stream = respond
                    .send_response(http::Response::new(()), false)
                    .unwrap();
                let driver = async { while let Some(Ok(_)) = conn.accept().await {} };
                tokio::pin!(driver);
                tokio::select! {
                    r = send_granted(&mut stream, Bytes::from(vec![b'x'; PAYLOAD]), &bound, "test") => r,
                    () = &mut driver => panic!("the connection ended before the send answered"),
                }
            };
            let answered = tokio::time::timeout(Duration::from_secs(5), proxy).await;
            client.abort();
            answered
        });

        let answered = answered
            .expect("the send parked on a window the peer never grants: this stream holds its host thread until the launch ends");
        assert!(
            answered.is_err(),
            "a send that gave up on its bound reports it, so the stream is reset rather than \
             quietly relaying nothing: {answered:?}"
        );
    }

    /// A frame the relay took and could not forward still gives its window back.
    ///
    /// A DATA frame's size is drawn from its connection's window as well as its stream's, and the
    /// connection's is the one every stream of the tunnel shares. A relay that returns a frame's
    /// window only once the frame is forwarded leaves a failed send's bytes (a peer granting
    /// nothing until the bound runs out, a reset) withheld. h2 gives back what a dropped stream
    /// never released only once nothing holds the stream any more, and the other half of the
    /// exchange holds it for as long as it runs, so each such stream shrinks the window every
    /// stream of the connection sends on.
    ///
    /// Both relays, since both return the window after a send that can fail, and both ways a
    /// send ends early: a peer that grants nothing until the bound runs out, and one that resets the
    /// stream. The cage's stream is held open
    /// throughout, as the live response half of an exchange holds it.
    #[test]
    fn a_frame_the_relay_could_not_forward_still_returns_its_window() {
        use std::time::Duration;
        // Just under the default 65 535-byte window, which the client sends in 16 KiB frames.
        const SENT: usize = 64_000;
        const WINDOW: usize = 65_535;

        for (redacting, resets) in [(false, false), (true, false), (false, true), (true, true)] {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            let regained = rt.block_on(async {
                let (cage_io, proxy_io) = tokio::io::duplex(1 << 20);
                let (up_io, server_io) = tokio::io::duplex(1 << 20);

                // The upstream: every stream's window shut, nothing ever read, and each stream
                // either held so or reset.
                tokio::spawn(async move {
                    let mut conn = h2::server::Builder::new()
                        .initial_window_size(0)
                        .handshake::<_, Bytes>(server_io)
                        .await
                        .unwrap();
                    let mut held = Vec::new();
                    while let Some(Ok((req, mut respond))) = conn.accept().await {
                        if resets {
                            respond.send_reset(h2::Reason::CANCEL);
                        }
                        held.push((req, respond));
                    }
                });
                let (mut up_send, up_conn) = h2::client::handshake(up_io).await.unwrap();
                tokio::spawn(async move {
                    let _ = up_conn.await;
                });
                let (_up_response, mut dst) = up_send
                    .send_request(Request::builder().body(()).unwrap(), false)
                    .unwrap();
                // A reset the relay is to meet is one it meets: seen here first, so the bound below
                // cannot run out ahead of it however the two are scheduled.
                if resets {
                    let _ = std::future::poll_fn(|cx| dst.poll_reset(cx)).await;
                }

                // The cage: one stream carrying a body, then a second to read the window from.
                let (cage, proxy) = tokio::join!(
                    h2::client::handshake(cage_io),
                    h2::server::handshake(proxy_io)
                );
                let (mut cage_send, cage_conn) = cage.unwrap();
                tokio::spawn(async move {
                    let _ = cage_conn.await;
                });
                let mut proxy_conn = proxy.unwrap();
                let (_carried_response, mut carried) = cage_send
                    .send_request(Request::builder().body(()).unwrap(), false)
                    .unwrap();
                send_under_flow_control(&mut carried, Bytes::from(vec![b'x'; SENT]), false).await;
                let (req, _held) = proxy_conn.accept().await.unwrap().unwrap();
                // Every stream accepted from here on is held, or dropping it would reset the probe.
                tokio::spawn(async move {
                    let mut held = Vec::new();
                    while let Some(Ok(stream)) = proxy_conn.accept().await {
                        held.push(stream);
                    }
                });

                let bound = CapacityBound {
                    within: match resets {
                        true => Duration::from_secs(30),
                        false => Duration::from_millis(100),
                    },
                    dest: Arc::from("upstream.test:443"),
                };
                let counted = Arc::new(std::sync::atomic::AtomicU64::new(0));
                let mut src = req.into_body();
                let ended = match redacting {
                    true => {
                        let mut mask = ResponseMask::against(&[]);
                        relay_body_redacting(
                            &mut src, &mut dst, &mut mask, None, counted, &bound, "test",
                        )
                        .await
                    }
                    false => {
                        relay_body(&mut src, &mut dst, None, None, counted, &bound, "test").await
                    }
                };
                drop((src, dst));
                assert_eq!(
                    ended,
                    Err(match resets {
                        true => RelayEnd::Destination,
                        false => RelayEnd::CapacityStalled,
                    }),
                    "precondition: the send ended early (redacting: {redacting})"
                );

                let (_probe_response, mut probe) = cage_send
                    .send_request(Request::builder().body(()).unwrap(), false)
                    .unwrap();
                probe.reserve_capacity(WINDOW);
                let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
                while probe.capacity() < WINDOW {
                    let grew = tokio::time::timeout_at(
                        deadline,
                        std::future::poll_fn(|cx| probe.poll_capacity(cx)),
                    )
                    .await;
                    if !matches!(grew, Ok(Some(Ok(_)))) {
                        break;
                    }
                }
                probe.capacity()
            });
            assert_eq!(
                regained, WINDOW,
                "the connection's whole window is back for the cage's other streams \
                 (redacting: {redacting}, resets: {resets})"
            );
        }
    }

    /// A secret the cage writes into the method, the path or the query of a stream trips the
    /// outbound tripwire, exactly as one in a header does.
    ///
    /// The HTTP/1.1 tripwire is handed the raw head, whose first line carries all three, while this
    /// one builds the text it scans, and `headers()` holds no pseudo-header in HTTP/2. An RFC 9110
    /// method token accepts the charset a hex digest or a `ghp_`-style token is made of, so each is
    /// a channel out on the plane whose only content control is this scan.
    ///
    /// The refusal is reached through the real [`stream`] path rather than by calling the predicate
    /// directly.
    #[test]
    fn a_secret_carried_in_the_h2_method_is_refused_like_one_in_a_header() {
        use crate::allowlist::{EgressPolicy, classify};
        use crate::sandbox::control::{LOG_RING_CAP, LogRing};
        use crate::sandbox::proxy::{Credentials, SecretNeedle};

        // A value that is both a credential and a valid method token.
        const SECRET: &str = "ghp_0123456789abcdefghijklmnopqrstuvwx";

        let (svc, hidden) = ("/pkg.Svc/Method", "*".repeat(SECRET.len()));
        for (place, method, target, header) in [
            ("a header", "POST", svc.to_string(), Some(SECRET)),
            ("the method", SECRET, svc.to_string(), None),
            ("the path", "POST", format!("/v1/{SECRET}/list"), None),
            ("the query", "POST", format!("{svc}?key={SECRET}"), None),
        ] {
            let log = Arc::new(LogRing::new(LOG_RING_CAP));
            let ctx = ProxyCtx::new(
                Arc::new(super::super::Ca::ephemeral().unwrap()),
                EgressPolicy::new(vec![classify("grpc.test:*").unwrap()], vec![]),
            )
            .unwrap()
            .with_events(crate::sandbox::proxy::events::for_log(
                Arc::clone(&log),
                None,
            ))
            .unwrap()
            .with_shared_credentials(Arc::new(Credentials::new(
                Vec::new(),
                vec![SecretNeedle::named("token", SECRET.as_bytes().to_vec())],
                crate::sandbox::redact::MIN_LEN_DEFAULT,
                Vec::new(),
            )));
            let mut request = Request::builder()
                .method(method)
                .uri(format!("https://grpc.test{target}"))
                .header("content-type", "application/grpc");
            if let Some(value) = header {
                request = request.header("x-leak", value);
            }
            let (status, reason) = one_stream(&ctx, request.body(()).unwrap());
            assert_eq!(
                (status, reason.as_str()),
                (StatusCode::FORBIDDEN, "outbound-secret"),
                "a secret in {place} is refused"
            );
            let events = log.snapshot(None, None, false).events;
            let told: Vec<_> = events
                .iter()
                .map(|e| (e.method.as_deref(), e.path.as_deref(), e.reason.as_str()))
                .collect();
            let (method, target) = (
                method.replace(SECRET, &hidden),
                target.replace(SECRET, &hidden),
            );
            assert_eq!(
                told,
                [(Some(&*method), Some(&*target), "outbound-secret")],
                "the record of the refusal shows no secret"
            );
        }
    }

    /// An SSRF refusal on the HTTP/2 path must be *accounted for* the way the HTTP/1.1 one is, not
    /// merely written into the log: the `blocked` bucket `sbx net stats` reports, and — because
    /// [`ProxyCtx::outcome`] is the one chokepoint that announces a refusal — the desktop notice
    /// too. A guard that turns a request down without counting it is the single refusal no reader
    /// of sbx can see, which is the opposite of what a guard is for.
    ///
    /// [`stream`] is driven over an in-memory duplex, so this is the real request path
    /// (`:authority` re-check → verdict → resolve → guard); only the TLS the tunnel already
    /// terminated is absent.
    #[test]
    fn an_h2_stream_the_ssrf_guard_refuses_is_counted_like_the_http1_one() {
        use crate::allowlist::{EgressPolicy, classify};
        use crate::sandbox::control::{LOG_RING_CAP, LogRing};
        use crate::sandbox::egress_stats::{Counts, EgressStats};
        use crate::testutil::TmpDir;

        let dir = TmpDir::new();
        let stats = Arc::new(EgressStats::new(
            dir.join("stats"),
            std::path::Path::new("/t"),
            None,
        ));
        let log = Arc::new(LogRing::new(LOG_RING_CAP));
        let events =
            crate::sandbox::proxy::events::for_log(Arc::clone(&log), Some(Arc::clone(&stats)));
        let ctx = ProxyCtx::new(
            Arc::new(super::super::Ca::ephemeral().unwrap()),
            EgressPolicy::new(vec![classify("grpc.test:*").unwrap()], vec![]),
        )
        .unwrap()
        .with_events(events.clone())
        .unwrap()
        // the cloud-metadata address: refused whatever the rule, this exact-host one included
        .with_resolver(Box::new(|_| Ok(vec![IpAddr::from([169, 254, 169, 254])])));

        let (status, _) = one_stream(&ctx, grpc_request(&[]));

        assert_eq!(status, StatusCode::FORBIDDEN, "the stream is refused");
        events.flush();
        assert_eq!(
            stats
                .snapshot()
                .get("grpc.test")
                .copied()
                .unwrap_or_default(),
            Counts {
                blocked: 1,
                ..Default::default()
            },
            "an SSRF block counts in the `blocked` bucket, exactly as it does on HTTP/1.1"
        );
        let events = log.snapshot(None, None, false).events;
        assert_eq!(events.len(), 1, "one event for one decision: {events:?}");
        assert_eq!(
            (
                events[0].host.as_str(),
                events[0].verdict,
                events[0].reason.as_str()
            ),
            ("grpc.test", LogVerdict::Blocked, "ssrf-blocked")
        );
    }

    /// Drive ONE h2 stream through the real handler over an in-memory duplex and read back BOTH
    /// halves of the decision: what the client was told (the status and the `x-sbx-egress-reason`
    /// token) and what the proxy recorded (the host's stats bucket, and the log events). A verdict
    /// is settled from the policy alone, so a refusal that reaches the supervisor's check ran too
    /// late; the supervisor decides before it resolves, and answers a resolver that panics as a host
    /// it could not reach, so such a refusal comes back under the supervisor's token rather than
    /// its own, and the token is what these tests read. The resolver PANICS all the same, so one
    /// that is reached says so.
    fn h2_verdict(
        policy: EgressPolicy,
        method: Method,
        uri: &str,
    ) -> (
        StatusCode,
        String,
        Counts,
        Vec<(String, LogVerdict, String)>,
    ) {
        use crate::sandbox::control::{LOG_RING_CAP, LogRing};
        use crate::sandbox::egress_stats::EgressStats;
        use crate::testutil::TmpDir;

        let dir = TmpDir::new();
        let stats = Arc::new(EgressStats::new(
            dir.join("stats"),
            std::path::Path::new("/t"),
            None,
        ));
        let log = Arc::new(LogRing::new(LOG_RING_CAP));
        let events =
            crate::sandbox::proxy::events::for_log(Arc::clone(&log), Some(Arc::clone(&stats)));
        let ctx = ProxyCtx::new(Arc::new(super::super::Ca::ephemeral().unwrap()), policy)
            .unwrap()
            .with_events(events.clone())
            .unwrap()
            .with_resolver(Box::new(|_| {
                panic!("a verdict refusal must be decided before any name is resolved")
            }));

        let request = Request::builder()
            .method(method)
            .uri(uri)
            .header("content-type", "application/grpc")
            .body(())
            .unwrap();
        // That it is answered at all is the assertion for the `ask` case: a verdict that parked
        // would leave the client with nothing.
        let (status, reason) = one_stream(&ctx, request);

        events.flush();
        let counts = stats
            .snapshot()
            .get("grpc.test")
            .copied()
            .unwrap_or_default();
        let events = log
            .snapshot(None, None, false)
            .events
            .into_iter()
            .map(|e| (e.host, e.verdict, e.reason))
            .collect();
        (status, reason, counts, events)
    }

    /// The `deny` bucket every verdict refusal on this path must land in, and the one log event it
    /// must emit. Shared by the three denial shapes below, which differ only in their reason.
    fn one_denial(reason: &str) -> (Counts, Vec<(String, LogVerdict, String)>) {
        (
            Counts {
                deny: 1,
                ..Default::default()
            },
            vec![(
                "grpc.test".to_string(),
                LogVerdict::Deny,
                reason.to_string(),
            )],
        )
    }

    /// A deny rule refuses an h2 stream as `denied-by-rule`. The policy allows by default, so
    /// nothing but the rule itself can produce this — which is what makes it the arm rather than
    /// the fallback below.
    #[test]
    fn an_h2_stream_a_deny_rule_blocks_is_told_denied_by_rule() {
        use crate::allowlist::{DefaultAction, EgressPolicy, classify};

        let (status, reason, counts, events) = h2_verdict(
            EgressPolicy::new(vec![], vec![classify("grpc.test:*").unwrap()])
                .with_default(DefaultAction::Allow),
            Method::POST,
            "https://grpc.test/pkg.Svc/Method",
        );
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(reason, "denied-by-rule");
        assert_eq!((counts, events), one_denial("denied-by-rule"));
    }

    /// A host the policy opens for reading only refuses a gRPC call — which is always a `POST` — as
    /// `denied-method`, not as a closed host. The distinction is the whole point: the agent can tell
    /// "this host, but not this verb" from "not this host at all", whichever protocol it spoke.
    #[test]
    fn an_h2_stream_outside_the_allow_set_is_told_denied_method() {
        use crate::allowlist::{EgressPolicy, classify};

        let (status, reason, counts, events) = h2_verdict(
            EgressPolicy::new(vec![classify("{GET} grpc.test:*").unwrap()], vec![]),
            Method::POST,
            "https://grpc.test/pkg.Svc/Method",
        );
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(reason, "denied-method");
        assert_eq!((counts, events), one_denial("denied-method"));
    }

    /// No rule names the host: `denied-default`, the shape `sbx net learn` reads back to synthesize
    /// a rule.
    #[test]
    fn an_h2_stream_to_an_unnamed_host_is_told_denied_default() {
        use crate::allowlist::{EgressPolicy, classify};

        let (status, reason, counts, events) = h2_verdict(
            EgressPolicy::new(vec![classify("other.test:*").unwrap()], vec![]),
            Method::POST,
            "https://grpc.test/pkg.Svc/Method",
        );
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(reason, "denied-default");
        assert_eq!((counts, events), one_denial("denied-default"));
    }

    /// The one arm this path does NOT share with the HTTP/1.1 verdict: under an `ask` posture an
    /// undecided host is refused, never parked. Every stream of an h2 connection is multiplexed on
    /// one current-thread runtime, so blocking this one for a live decision would stall its
    /// siblings. It fails closed under its own reason, so the refusal reads as the documented
    /// limitation it is rather than as an ordinary deny — and the exchange still completes, which
    /// the harness's timeout is what proves.
    #[test]
    fn an_h2_stream_under_an_ask_posture_is_refused_rather_than_parked() {
        use crate::allowlist::{DefaultAction, EgressPolicy};

        let (status, reason, counts, events) = h2_verdict(
            EgressPolicy::default().with_default(DefaultAction::Ask),
            Method::POST,
            "https://grpc.test/pkg.Svc/Method",
        );
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(reason, "http2-ask-unsupported");
        assert_eq!((counts, events), one_denial("http2-ask-unsupported"));
    }

    /// A response's trailers are stripped like its head, which is what the request side already did.
    ///
    /// The head of each direction is filtered and only one of the two sets of trailers was: the
    /// response's went through untouched, so an upstream could put a connection-specific field where
    /// RFC 9113 §8.2.2 forbids one, on the plane that carries gRPC. Nothing was shown to open by it —
    /// the only reader is the cage's own client, and a peer that can send trailers can already reset
    /// the stream — but a head and its trailers filtered by different rules is a difference with
    /// nothing behind it. Nothing is injected toward the client, so the response side drops the
    /// connection-specific set and nothing else: `grpc-status` and the message are ordinary traffic.
    #[test]
    fn a_responses_trailers_are_stripped_like_its_head() {
        let mut trailers = http::HeaderMap::new();
        trailers.append("grpc-status", "0".parse().unwrap());
        trailers.append("grpc-message", "ok".parse().unwrap());
        for forbidden in ["transfer-encoding", "connection", "keep-alive", "upgrade"] {
            trailers.append(forbidden, "x".parse().unwrap());
        }
        trailers.append("proxy-connection", "keep-alive".parse().unwrap());

        let kept = strip_trailers(trailers, None);

        assert_eq!(kept.get("grpc-status").unwrap(), "0");
        assert_eq!(kept.get("grpc-message").unwrap(), "ok");
        for gone in [
            "transfer-encoding",
            "connection",
            "keep-alive",
            "upgrade",
            "proxy-connection",
        ] {
            assert!(
                kept.get(gone).is_none(),
                "`{gone}` is connection-specific and must not reach the cage in a trailer"
            );
        }
    }

    /// A request's trailers are held to the same strip its head passed.
    ///
    /// The head rebuild drops a connection-specific header and every name sbx injects, "so the
    /// injected value is the only one the upstream sees". Trailers forwarded untouched would let a
    /// cage send its own `authorization` *after* the body instead of before it and have it reach
    /// the upstream beside sbx's — and this plane exists for gRPC, where trailers are ordinary
    /// traffic. The HTTP/1.1 planes need no such strip: they de-chunk and re-frame, forwarding no
    /// trailer at all.
    #[test]
    fn a_requests_trailers_are_stripped_like_its_head() {
        let injected = vec!["Authorization".to_string(), "X-Api-Key".to_string()];
        let mut trailers = http::HeaderMap::new();
        trailers.append("grpc-status", "0".parse().unwrap());
        // The cage's own copy of a header sbx injects — the whole point of the strip.
        trailers.append("authorization", "Bearer attacker".parse().unwrap());
        // The `_`-for-`-` dodge the head closes through `header_name_eq`, closed identically here.
        trailers.append("x_api_key", "attacker".parse().unwrap());
        // A connection-specific header, which HTTP/2 forbids in a trailer as in a head.
        trailers.append("transfer-encoding", "chunked".parse().unwrap());
        // An ordinary repeated trailer: `HeaderMap`'s iterator names it once for the run, so this
        // is what a naive rebuild drops.
        trailers.append("grpc-message", "a".parse().unwrap());
        trailers.append("grpc-message", "b".parse().unwrap());

        let kept = strip_trailers(trailers, Some(&injected));

        assert_eq!(kept.get("grpc-status").unwrap(), "0");
        assert!(
            kept.get("authorization").is_none(),
            "the cage's own copy of an injected header must not reach the upstream"
        );
        assert!(kept.get("x_api_key").is_none(), "nor its `_` spelling");
        assert!(kept.get("transfer-encoding").is_none());
        assert_eq!(
            kept.get_all("grpc-message")
                .iter()
                .map(|v| v.to_str().unwrap())
                .collect::<Vec<_>>(),
            vec!["a", "b"],
            "a repeated trailer keeps every value, name-once iteration notwithstanding"
        );
    }

    #[test]
    fn redact_header_map_masks_a_reflected_secret_in_a_header_value() {
        // The response-header redaction path (a secret reflected in an h2 response header/trailer)
        // — exercised by neither the live nor the committed e2e (grpcb.in echoes into the body),
        // so pin it here: a masked value keeps its length (equal-length `*`) and a header with no
        // secret is untouched.
        let needles = vec![SecretNeedle::named("test-secret", b"topsecret".to_vec())];
        let mut headers = http::HeaderMap::new();
        headers.insert("x-echo", "before-topsecret-after".parse().unwrap());
        headers.insert("x-clean", "nothing to see".parse().unwrap());
        redact_header_map(&mut headers, &needles);
        assert_eq!(headers["x-echo"], "before-*********-after");
        assert_eq!(headers["x-clean"], "nothing to see");
    }

    /// An HTTP/2 head has no wire form to copy, so the capture renders it. The rendering must show
    /// the pseudo-headers under their real names: presenting `:authority` as an HTTP/1.1 `Host:`
    /// would be a fiction the reader cannot detect, and the point of a capture is that what it shows
    /// is what crossed.
    #[test]
    fn a_captured_h2_request_head_shows_the_pseudo_headers_as_themselves() {
        let req = Request::builder()
            .method(Method::POST)
            .uri("https://api.example.com/pkg.Svc/Method?x=1")
            .header("content-type", "application/grpc")
            .header("te", "trailers")
            .body(())
            .unwrap();
        let rendered = String::from_utf8(capture_request_head(&req)).unwrap();
        assert_eq!(
            rendered,
            "POST /pkg.Svc/Method?x=1 HTTP/2\r\n\
             :authority: api.example.com\r\n\
             content-type: application/grpc\r\n\
             te: trailers\r\n\r\n"
        );
        assert!(
            !rendered.to_ascii_lowercase().contains("host:"),
            "no synthesized Host: header may appear: {rendered:?}"
        );
    }

    /// The response head carries the status code with no reason phrase, because HTTP/2 has none —
    /// and it ends on the blank line the capture's head/body split looks for.
    #[test]
    fn a_captured_h2_response_head_has_no_invented_reason_phrase() {
        let mut headers = http::HeaderMap::new();
        headers.insert("content-type", "application/grpc".parse().unwrap());
        let rendered = String::from_utf8(capture_response_head(StatusCode::OK, &headers)).unwrap();
        assert_eq!(
            rendered,
            "HTTP/2 200\r\ncontent-type: application/grpc\r\n\r\n"
        );
        assert!(
            !rendered.contains("OK\r\n"),
            "HTTP/2 sends no reason phrase, so none is shown: {rendered:?}"
        );
    }

    // ------------------------------------------------------------------------------------------
    // A real upstream on this plane.
    //
    // Every test above refuses *before* the upstream is opened, so none of them ever reached the
    // relay itself: the connect, the upstream TLS negotiating ALPN `h2`, the client handshake, the
    // request rebuilt from the decoded head, and the response head + DATA + trailers coming back.
    // The harness below is the first thing here to drive an h2 stream to a real HTTP/2 server, and
    // it is assembled from the same pieces the HTTP/1.1 tests use (an ephemeral CA minting a leaf
    // per SNI, a loopback listener, a resolver pinned to 127.0.0.1 — allowed only because the
    // deciding rule names the exact host).
    // ------------------------------------------------------------------------------------------

    /// Reads the live flow view as it stands, for [`H2Trace::flows`].
    type FlowsView = Box<dyn Fn() -> Vec<crate::sandbox::control::FlowSnapshot> + Send>;

    /// Where an exchange got to, recorded from both ends.
    ///
    /// An in-memory h2 exchange either completes in microseconds or does not complete at all, and
    /// from the client leg alone "the upstream was never reached", "its handshake never ended" and
    /// "it never answered" are the same silence. Each milestone is bumped where it happens, so
    /// one run localizes a stall instead of leaving it to be guessed at.
    #[derive(Default)]
    struct H2Trace {
        /// the test upstream accepted a TCP connection
        upstream_tcp: std::sync::atomic::AtomicUsize,
        /// ...and finished TLS, negotiating this ALPN protocol (empty string = none) — one per connection
        upstream_alpn: std::sync::Mutex<Vec<String>>,
        /// ...and every request head it received, with the body that followed
        seen: std::sync::Mutex<Vec<SeenRequest>>,
        /// how many PUSH_PROMISEs the test upstream got to send...
        pushes_accepted: std::sync::atomic::AtomicUsize,
        /// ...and how many its own h2 stack refused because the proxy disabled server push
        pushes_refused: std::sync::atomic::AtomicUsize,
        /// How a test reads the live flow view, and the rows it held the moment each request head
        /// reached the upstream.
        ///
        /// A flow is closed when its stream ends, so a row that existed only while the stream was
        /// open cannot be read after the exchange returns. The upstream receiving a head is proof
        /// the proxy had already opened the flow — the opening sits between the allow and the
        /// forward — so this is the one deterministic window onto the live view. The reader has the
        /// proxy report its counts and waits for them to be applied, rather than waiting on a tick.
        flows: std::sync::Mutex<Option<FlowsView>>,
        flows_when_forwarded: std::sync::Mutex<Vec<crate::sandbox::control::FlowSnapshot>>,
    }

    impl H2Trace {
        /// The three-point trace, for the panic message of an exchange that did not finish.
        fn render(&self) -> String {
            use std::sync::atomic::Ordering;
            format!(
                "upstream: tcp={} alpn={:?} heads={}",
                self.upstream_tcp.load(Ordering::Relaxed),
                self.upstream_alpn.lock().unwrap(),
                self.seen.lock().unwrap().len(),
            )
        }

        fn seen_one(&self) -> SeenRequest {
            let seen = self.seen.lock().unwrap();
            assert_eq!(seen.len(), 1, "one request reached the upstream: {seen:?}");
            seen[0].clone()
        }
    }

    /// One request as the test upstream received it — what the proxy actually put on the wire,
    /// which is the only trustworthy account of what it forwarded.
    #[derive(Debug, Default, Clone)]
    struct SeenRequest {
        method: String,
        /// the `:authority` pseudo-header, which `http` carries on the URI rather than in the map
        authority: String,
        path: String,
        headers: Vec<(String, String)>,
        body: Vec<u8>,
        /// the trailers that ended the request, empty when it ended otherwise
        trailers: Vec<(String, String)>,
        /// whether the head ended the request
        head_only: bool,
    }

    impl SeenRequest {
        fn header(&self, name: &str) -> Option<&str> {
            self.headers
                .iter()
                .find(|(n, _)| n == name)
                .map(|(_, v)| v.as_str())
        }
    }

    /// What the test upstream answers on every stream it accepts.
    #[derive(Clone)]
    struct UpstreamReply {
        /// Whether to answer at all: `false` takes the request and then drops the stream, which is
        /// how a server that dies mid-call looks from here.
        answers: bool,
        status: StatusCode,
        headers: Vec<(String, String)>,
        body: Vec<u8>,
        trailers: Vec<(String, String)>,
        /// How many PUSH_PROMISEs to offer on the stream before answering — the shape a hostile
        /// allowlisted upstream uses to make the host hold state it never asked for.
        pushes: usize,
    }

    impl UpstreamReply {
        /// The gRPC shape: a `200`, one message, and the `grpc-status` trailer that carries the
        /// call's real outcome — the response half this plane exists to relay intact.
        fn grpc(body: &str) -> Self {
            UpstreamReply {
                answers: true,
                status: StatusCode::OK,
                headers: vec![("content-type".into(), "application/grpc".into())],
                body: body.as_bytes().to_vec(),
                trailers: vec![("grpc-status".into(), "0".into())],
                pushes: 0,
            }
        }

        /// A server that takes the request and then goes away without answering.
        fn silence() -> Self {
            UpstreamReply {
                answers: false,
                ..UpstreamReply::grpc("")
            }
        }
    }

    /// What the client received back through the proxy.
    #[derive(Debug)]
    struct H2Answer {
        status: StatusCode,
        headers: Vec<(String, String)>,
        body: Vec<u8>,
        trailers: Vec<(String, String)>,
        /// whether the head ended the response
        head_only: bool,
    }

    impl H2Answer {
        fn header(&self, name: &str) -> Option<&str> {
            self.headers
                .iter()
                .find(|(n, _)| n == name)
                .map(|(_, v)| v.as_str())
        }

        fn trailer(&self, name: &str) -> Option<&str> {
            self.trailers
                .iter()
                .find(|(n, _)| n == name)
                .map(|(_, v)| v.as_str())
        }

        fn text(&self) -> String {
            String::from_utf8_lossy(&self.body).into_owned()
        }
    }

    fn header_pairs(map: &http::HeaderMap) -> Vec<(String, String)> {
        map.iter()
            .map(|(n, v)| {
                (
                    n.as_str().to_string(),
                    String::from_utf8_lossy(v.as_bytes()).into_owned(),
                )
            })
            .collect()
    }

    /// The proxy's upstream config, trusting only the test upstream's CA and offering ALPN `h2`
    /// (without it the proxy fails closed on `upstream-http2-unsupported`, which is the intent).
    fn trusting_h2(
        upstream_ca: rustls::pki_types::CertificateDer<'static>,
    ) -> Arc<rustls::ClientConfig> {
        let mut roots = rustls::RootCertStore::empty();
        roots.add(upstream_ca).unwrap();
        let mut cfg = super::super::ca::client_tls(roots);
        cfg.alpn_protocols = vec![b"h2".to_vec()];
        Arc::new(cfg)
    }

    /// A context that allows `grpc.test` on any port and trusts only the test upstream's CA.
    ///
    /// The stats and log handles come back with it because on this plane what was *recorded* is
    /// half of what a relay has to get right — a forward nothing counted is the refusal's mirror
    /// image. The [`TmpDir`](crate::testutil::TmpDir) is returned so the stats file outlives it.
    fn relaying_ctx(
        upstream_ca: rustls::pki_types::CertificateDer<'static>,
    ) -> (
        ProxyCtx,
        Arc<crate::sandbox::egress_stats::EgressStats>,
        Arc<crate::sandbox::control::LogRing>,
        crate::testutil::TmpDir,
    ) {
        use crate::allowlist::classify;

        relaying_ctx_under(
            upstream_ca,
            EgressPolicy::new(vec![classify("grpc.test:*").unwrap()], vec![]),
        )
    }

    /// [`relaying_ctx`] under `policy`.
    fn relaying_ctx_under(
        upstream_ca: rustls::pki_types::CertificateDer<'static>,
        policy: EgressPolicy,
    ) -> (
        ProxyCtx,
        Arc<crate::sandbox::egress_stats::EgressStats>,
        Arc<crate::sandbox::control::LogRing>,
        crate::testutil::TmpDir,
    ) {
        use crate::sandbox::control::{LOG_RING_CAP, LogRing};
        use crate::sandbox::egress_stats::EgressStats;
        use crate::testutil::TmpDir;

        let dir = TmpDir::new();
        let stats = Arc::new(EgressStats::new(
            dir.join("stats"),
            std::path::Path::new("/t"),
            None,
        ));
        let log = Arc::new(LogRing::new(LOG_RING_CAP));
        let mut ctx = ProxyCtx::new(Arc::new(super::super::Ca::ephemeral().unwrap()), policy)
            .unwrap()
            .with_events(crate::sandbox::proxy::events::for_log(
                Arc::clone(&log),
                Some(Arc::clone(&stats)),
            ))
            .unwrap()
            // loopback, permitted only because the deciding rule names this exact host
            .with_resolver(Box::new(|_| Ok(vec![IpAddr::from([127, 0, 0, 1])])));
        ctx.upstream_h2 = trusting_h2(upstream_ca);
        (ctx, stats, log, dir)
    }

    /// A gRPC request to the harness's host, carrying whatever extra headers a test needs.
    fn grpc_request(extra: &[(&str, &str)]) -> Request<()> {
        let mut req = Request::builder()
            .method(Method::POST)
            .uri("https://grpc.test/pkg.Svc/Method")
            .header("content-type", "application/grpc")
            .header("te", "trailers");
        for (name, value) in extra {
            req = req.header(*name, *value);
        }
        req.body(()).unwrap()
    }

    /// Send a body under h2 flow control, ending the stream if asked.
    ///
    /// `reserve_capacity` is a request and `poll_capacity` is the answer: what may be written is
    /// what was **granted**, never what was asked for, and writing past the grant overruns the
    /// peer's window.
    async fn send_under_flow_control(send: &mut h2::SendStream<Bytes>, mut data: Bytes, end: bool) {
        while !data.is_empty() {
            send.reserve_capacity(data.len());
            let granted = match std::future::poll_fn(|cx| send.poll_capacity(cx)).await {
                Some(Ok(n)) if n > 0 => n,
                Some(Ok(_)) => continue,
                _ => return,
            };
            let chunk = data.split_to(granted.min(data.len()));
            if send.send_data(chunk, data.is_empty() && end).is_err() {
                return;
            }
        }
    }

    /// One stream on the test upstream: record what arrived, then answer.
    async fn upstream_stream(
        req: Request<h2::RecvStream>,
        mut respond: h2::server::SendResponse<Bytes>,
        reply: UpstreamReply,
        trace: Arc<H2Trace>,
    ) {
        let (parts, mut src) = req.into_parts();
        let mut seen = SeenRequest {
            method: parts.method.to_string(),
            authority: parts
                .uri
                .authority()
                .map(|a| a.as_str().to_string())
                .unwrap_or_default(),
            path: parts
                .uri
                .path_and_query()
                .map(|p| p.as_str().to_string())
                .unwrap_or_default(),
            headers: header_pairs(&parts.headers),
            head_only: src.is_end_stream(),
            ..SeenRequest::default()
        };
        let mut ended = true;
        while let Some(chunk) = src.data().await {
            let Ok(chunk) = chunk else {
                ended = false;
                break;
            };
            seen.body.extend_from_slice(&chunk);
            let _ = src.flow_control().release_capacity(chunk.len());
        }
        if ended && let Ok(Some(trailers)) = src.trailers().await {
            seen.trailers = header_pairs(&trailers);
        }
        trace.seen.lock().unwrap().push(seen);
        // Read the live view here and nowhere else: the proxy registers the stream's flow between
        // the allow and the forward, so a head that has arrived is a row that is up right now.
        if let Some(view) = trace.flows.lock().unwrap().as_ref() {
            trace.flows_when_forwarded.lock().unwrap().extend(view());
        }
        // Offered before the response, as RFC 9113 §8.4 requires. A peer that disabled server push
        // makes h2 refuse this locally, which is exactly what is being asserted.
        for _ in 0..reply.pushes {
            let promised = Request::builder()
                .method(Method::GET)
                .uri("https://grpc.test/pushed")
                .body(())
                .expect("a static pushed request");
            match respond.push_request(promised) {
                Ok(_) => &trace.pushes_accepted,
                Err(_) => &trace.pushes_refused,
            }
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }

        if !reply.answers {
            // Dropping the responder resets the stream, which is what the proxy sees when a server
            // takes a call and then dies.
            return;
        }
        let mut head = Response::builder().status(reply.status);
        for (n, v) in &reply.headers {
            head = head.header(n.as_str(), v.as_str());
        }
        let ends_with_the_head = reply.body.is_empty() && reply.trailers.is_empty();
        let Ok(head) = head.body(()) else { return };
        let Ok(mut send) = respond.send_response(head, ends_with_the_head) else {
            return;
        };
        if !reply.body.is_empty() {
            let end = reply.trailers.is_empty();
            send_under_flow_control(&mut send, Bytes::from(reply.body.clone()), end).await;
        }
        if !reply.trailers.is_empty() {
            let mut trailers = http::HeaderMap::new();
            for (n, v) in &reply.trailers {
                if let (Ok(n), Ok(v)) = (
                    n.parse::<http::HeaderName>(),
                    v.parse::<http::HeaderValue>(),
                ) {
                    trailers.insert(n, v);
                }
            }
            let _ = send.send_trailers(trailers);
        }
    }

    /// One connection on the test upstream: TLS, then h2, then its streams — driven with the same
    /// select-and-drive shape [`serve`] uses, since a response is only written while the connection
    /// itself is being polled.
    async fn upstream_conn(
        sock: tokio::net::TcpStream,
        acceptor: tokio_rustls::TlsAcceptor,
        reply: UpstreamReply,
        trace: Arc<H2Trace>,
    ) {
        let Ok(tls) = acceptor.accept(sock).await else {
            return;
        };
        trace.upstream_alpn.lock().unwrap().push(
            tls.get_ref()
                .1
                .alpn_protocol()
                .map(|p| String::from_utf8_lossy(p).into_owned())
                .unwrap_or_default(),
        );
        let Ok(mut conn) = h2::server::handshake(tls).await else {
            return;
        };
        let mut inflight = FuturesUnordered::new();
        loop {
            tokio::select! {
                accepted = conn.accept() => match accepted {
                    Some(Ok((req, respond))) => inflight.push(upstream_stream(
                        req,
                        respond,
                        reply.clone(),
                        Arc::clone(&trace),
                    )),
                    _ => break,
                },
                Some(()) = inflight.next(), if !inflight.is_empty() => {}
            }
        }
        while inflight.next().await.is_some() {}
    }

    /// A loopback HTTP/2 TLS upstream serving `conns` connections. The streams of one tunnel share
    /// its pooled connections, so this counts connections and not streams.
    ///
    /// It runs on **its own OS thread with its own runtime**: the proxy's leg is a current-thread
    /// runtime, and an upstream sharing it would be one blocking call away from starving the very
    /// timers meant to bound the exchange. The thread ends on its own: a connection that does not
    /// come is given up on ([`accepted`]), and the ones that came close with the proxy's runtime.
    fn spawn_h2_upstream(
        conns: usize,
        alpn: Vec<Vec<u8>>,
        reply: UpstreamReply,
        trace: Arc<H2Trace>,
    ) -> (
        std::net::SocketAddr,
        rustls::pki_types::CertificateDer<'static>,
    ) {
        let ca = Arc::new(super::super::Ca::ephemeral().unwrap());
        let ca_der = ca.ca_cert_der();
        let mut cfg = super::super::ca::server_tls(ca);
        cfg.alpn_protocols = alpn;
        (spawn_h2_upstream_under(cfg, conns, reply, trace), ca_der)
    }

    /// A [`spawn_h2_upstream`] that answers a gRPC call over `conns` connections, and the port it
    /// serves on.
    fn h2_upstream(
        conns: usize,
        trace: &Arc<H2Trace>,
    ) -> (
        (
            std::net::SocketAddr,
            rustls::pki_types::CertificateDer<'static>,
        ),
        u16,
    ) {
        let up = spawn_h2_upstream(
            conns,
            vec![b"h2".to_vec()],
            UpstreamReply::grpc("PONG"),
            Arc::clone(trace),
        );
        let port = up.0.port();
        (up, port)
    }

    /// The next connection to `listener`, or `None` past a bound no exchange of these tests lasts
    /// ([`beside_a_tunnel`]): a test that opens fewer connections than its upstream serves would
    /// otherwise leave the upstream's thread waiting for as long as the tests run.
    async fn accepted(listener: &tokio::net::TcpListener) -> Option<tokio::net::TcpStream> {
        let limit = std::time::Duration::from_secs(60);
        let came = tokio::time::timeout(limit, listener.accept()).await;
        Some(came.ok()?.ok()?.0)
    }

    /// [`spawn_h2_upstream`] under a TLS configuration the test wrote.
    fn spawn_h2_upstream_under(
        cfg: rustls::ServerConfig,
        conns: usize,
        reply: UpstreamReply,
        trace: Arc<H2Trace>,
    ) -> std::net::SocketAddr {
        use std::sync::atomic::Ordering;

        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(cfg));
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        listener.set_nonblocking(true).unwrap();
        std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            rt.block_on(async move {
                let listener = tokio::net::TcpListener::from_std(listener).unwrap();
                let mut live = Vec::new();
                for _ in 0..conns {
                    let Some(sock) = accepted(&listener).await else {
                        break;
                    };
                    trace.upstream_tcp.fetch_add(1, Ordering::Relaxed);
                    live.push(tokio::spawn(upstream_conn(
                        sock,
                        acceptor.clone(),
                        reply.clone(),
                        Arc::clone(&trace),
                    )));
                }
                for task in live {
                    let _ = task.await;
                }
            });
        });
        addr
    }

    /// A loopback HTTP/2 TLS upstream for one stream, which `answer` holds to do as it likes with:
    /// the shape of a test about how a stream ends, where [`spawn_h2_upstream`] only answers whole.
    /// `window` is the window it grants each stream.
    fn spawn_h2_upstream_answering<F>(
        window: u32,
        answer: impl FnOnce(h2::RecvStream, h2::server::SendResponse<Bytes>) -> F + Send + 'static,
    ) -> (
        std::net::SocketAddr,
        rustls::pki_types::CertificateDer<'static>,
    )
    where
        F: std::future::Future<Output = ()>,
    {
        let ca = Arc::new(super::super::Ca::ephemeral().unwrap());
        let ca_der = ca.ca_cert_der();
        let mut cfg = super::super::ca::server_tls(ca);
        cfg.alpn_protocols = vec![b"h2".to_vec()];
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(cfg));
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        listener.set_nonblocking(true).unwrap();
        std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            rt.block_on(async move {
                let listener = tokio::net::TcpListener::from_std(listener).unwrap();
                let Some(sock) = accepted(&listener).await else {
                    return;
                };
                let tls = acceptor.accept(sock).await.unwrap();
                let mut conn = h2::server::Builder::new()
                    .initial_window_size(window)
                    // What holds small frames back is to be the proxy's limit, never this one's.
                    .data_frame_budget(NO_LIMIT)
                    .handshake::<_, Bytes>(tls)
                    .await
                    .unwrap();
                let (req, respond) = conn.accept().await.unwrap().unwrap();
                let answering = answer(req.into_body(), respond);
                tokio::pin!(answering);
                tokio::select! {
                    () = &mut answering => while let Some(Ok(_)) = conn.accept().await {},
                    _ = async { while let Some(Ok(_)) = conn.accept().await {} } => answering.await,
                }
            });
        });
        (addr, ca_der)
    }

    /// No limit on what small frames may take, for a stand-in that is not what a test is about.
    const NO_LIMIT: usize = usize::MAX / 2;

    /// The proxy's end of a tunnel to `host:port` over `io`, run as [`serve`] runs it past the TLS,
    /// until it ends.
    async fn tunnelled(
        io: tokio::io::DuplexStream,
        ctx: &ProxyCtx,
        who: &super::super::Who,
        host: &str,
        port: u16,
    ) {
        let mut conn = cage_leg(ctx).handshake(io).await.unwrap();
        // One pool per tunnel, exactly as `serve` holds it.
        let pool = UpstreamPool::default();
        accept_streams(&mut conn, host, port, ctx, who, &pool).await;
    }

    /// Run `client` on its end of a tunnel to `host:port` ([`tunnelled`]), and have its outcome.
    /// `None` when it has none after twenty seconds, so a regression that stalls an exchange fails
    /// its test instead of hanging the suite.
    ///
    /// A tunnel that ends first leaves the client to find out, as it would a cage.
    fn beside_a_tunnel<T, F>(
        ctx: &ProxyCtx,
        who: &super::super::Who,
        host: &str,
        port: u16,
        client: impl FnOnce(tokio::io::DuplexStream) -> F,
    ) -> Option<T>
    where
        F: std::future::Future<Output = T>,
    {
        let _settle = super::super::events::Settle(ctx.events.clone());
        runtime().unwrap().block_on(async {
            // Wide enough that the duplex is never the bottleneck: what is being exercised is the
            // proxy, not a buffer between two halves of the same test.
            let (near, far) = tokio::io::duplex(1024 * 1024);
            let client = client(near);
            let proxy = tunnelled(far, ctx, who, host, port);
            tokio::pin!(client);
            let both = async {
                tokio::select! {
                    out = &mut client => out,
                    () = proxy => client.await,
                }
            };
            tokio::time::timeout(std::time::Duration::from_secs(20), both)
                .await
                .ok()
        })
    }

    /// Drive one stream through the real handler as [`through_h2_proxy_sending`] does, with a
    /// `client` that holds both halves of it, and the task that drives its connection: aborted, the
    /// connection is gone.
    fn holding_an_h2_stream<T, F>(
        ctx: &ProxyCtx,
        port: u16,
        client: impl FnOnce(
            h2::client::ResponseFuture,
            h2::SendStream<Bytes>,
            tokio::task::JoinHandle<()>,
        ) -> F,
    ) -> T
    where
        F: std::future::Future<Output = T>,
    {
        holding_an_h2_stream_granting(ctx, port, 65_535, client)
    }

    /// [`holding_an_h2_stream`], with a client that grants its stream `window` bytes.
    fn holding_an_h2_stream_granting<T, F>(
        ctx: &ProxyCtx,
        port: u16,
        window: u32,
        client: impl FnOnce(
            h2::client::ResponseFuture,
            h2::SendStream<Bytes>,
            tokio::task::JoinHandle<()>,
        ) -> F,
    ) -> T
    where
        F: std::future::Future<Output = T>,
    {
        holding_the_h2_stream_of(grpc_request(&[]), ctx, port, window, client)
    }

    /// [`holding_an_h2_stream_granting`], for the stream `request` opens.
    fn holding_the_h2_stream_of<T, F>(
        request: Request<()>,
        ctx: &ProxyCtx,
        port: u16,
        window: u32,
        client: impl FnOnce(
            h2::client::ResponseFuture,
            h2::SendStream<Bytes>,
            tokio::task::JoinHandle<()>,
        ) -> F,
    ) -> T
    where
        F: std::future::Future<Output = T>,
    {
        let who = super::super::Who::nobody();
        beside_a_tunnel(ctx, &who, "grpc.test", port, |near| async move {
            let (mut send, conn) = h2::client::Builder::new()
                .initial_window_size(window)
                .data_frame_budget(NO_LIMIT)
                .handshake::<_, Bytes>(near)
                .await
                .unwrap();
            let driven = tokio::spawn(async move {
                let _ = conn.await;
            });
            let (answer, body) = send.send_request(request, false).unwrap();
            client(answer, body, driven).await
        })
        .expect("an end of the stream was never told to the other side")
    }

    /// Sends `count` DATA frames of `size` bytes, as fast as the peer's window lets it, and says
    /// whether the peer took them all.
    async fn send_small(send: &mut h2::SendStream<Bytes>, count: usize, size: usize) -> bool {
        for _ in 0..count {
            send_under_flow_control(send, Bytes::from(vec![b'x'; size]), false).await;
        }
        std::future::poll_fn(|cx| match send.poll_reset(cx) {
            std::task::Poll::Ready(_) => std::task::Poll::Ready(false),
            std::task::Poll::Pending => std::task::Poll::Ready(true),
        })
        .await
    }

    /// Reads a message to its end: how many bytes came, and whether it ended whole.
    async fn read_whole(body: &mut h2::RecvStream) -> (usize, bool) {
        let mut read = 0;
        while let Some(chunk) = body.data().await {
            let Ok(chunk) = chunk else {
                return (read, false);
            };
            read += chunk.len();
            let _ = body.flow_control().release_capacity(chunk.len());
        }
        (read, body.trailers().await.is_ok())
    }

    /// The overhead one connection may run up is its part of the host's memory, whatever the number of
    /// connections, between what h2 allows by itself and what a window of short messages takes.
    #[test]
    fn small_frames_are_held_to_a_share_of_the_host() {
        const GIB: u64 = 1 << 30;
        assert_eq!(small_frames(512, Some(64 * GIB)), MOST_SMALL_FRAMES);
        assert_eq!(small_frames(512, Some(16 * GIB)), MOST_SMALL_FRAMES);
        assert_eq!(small_frames(512, Some(8 * GIB)), 512 * 1024);
        assert_eq!(small_frames(4096, Some(16 * GIB)), 128 * 1024);
        assert_eq!(small_frames(512, Some(GIB / 4)), LEAST_SMALL_FRAMES);
        assert_eq!(small_frames(512, None), MOST_SMALL_FRAMES);
        for odd in [0, usize::MAX] {
            assert!(small_frames(odd, Some(GIB)) >= LEAST_SMALL_FRAMES);
        }
    }

    /// A context is built with what the launch asked for, on the host the supervisor read.
    #[test]
    fn a_context_holds_small_frames_to_the_connections_it_serves() {
        use super::super::link::{Judge, joined};
        let of = |conns, ram| {
            let policy = EgressPolicy::default().with_max_connections(conns);
            let judge = Arc::new(Judge::new(&policy.encode().unwrap()).unwrap());
            let (link, _supervisor) = joined(judge, None, None);
            let ca = Arc::new(super::super::Ca::ephemeral().unwrap());
            ProxyCtx::linked(ca, policy, link, ram)
                .unwrap()
                .small_frames
        };
        const GIB: u64 = 1 << 30;
        assert_eq!(of(None, Some(8 * GIB)), 512 * 1024);
        assert_eq!(of(Some(1024), Some(8 * GIB)), 256 * 1024);
        assert_eq!(of(None, Some(4 * GIB)), 256 * 1024);
        assert_eq!(of(None, None), MOST_SMALL_FRAMES);
    }

    /// A window of 16-byte messages, sent ahead of a reader that grants a sixty-fourth of it and
    /// reads nothing until they are out, so nearly all of them wait in the proxy. Each way, since
    /// either side of a gRPC call may stream. The ceiling is set here: a machine with little memory
    /// has a lower one.
    #[test]
    fn a_stream_of_small_messages_runs_a_window_ahead_of_its_reader() {
        const SIZE: usize = 16;
        const COUNT: usize = 65_535 / SIZE;
        const GRANTED: u32 = 1024;
        const WHOLE: (usize, bool) = (COUNT * SIZE, true);
        let status = || {
            let mut trailers = http::HeaderMap::new();
            trailers.insert("grpc-status", "0".parse().unwrap());
            trailers
        };

        // The answer: the client reads nothing until the upstream has sent all of it.
        let (sent, all_sent) = tokio::sync::oneshot::channel();
        let (addr, upstream_ca) =
            spawn_h2_upstream_answering(65_535, move |_body, mut respond| async move {
                let mut send = respond.send_response(Response::new(()), false).unwrap();
                let _ = sent.send(send_small(&mut send, COUNT, SIZE).await);
                let _ = send.send_trailers(status());
            });
        let (mut ctx, _stats, _log, _dir) = relaying_ctx(upstream_ca);
        ctx.small_frames = MOST_SMALL_FRAMES;
        let got = holding_an_h2_stream_granting(
            &ctx,
            addr.port(),
            GRANTED,
            |answer, _body, _conn| async move {
                let mut body = answer.await.unwrap().into_body();
                let all = all_sent.await.unwrap();
                (all, read_whole(&mut body).await)
            },
        );
        assert_eq!(got, (true, WHOLE), "upstream to cage");

        // The request: the upstream reads nothing until the client has sent all of it.
        let (sent, all_sent) = tokio::sync::oneshot::channel();
        let (addr, upstream_ca) =
            spawn_h2_upstream_answering(GRANTED, move |mut body, mut respond| async move {
                let all = all_sent.await.unwrap_or(false);
                let (read, whole) = read_whole(&mut body).await;
                let answer = Response::builder().header("got", format!("{all} {read} {whole}"));
                let _ = respond.send_response(answer.body(()).unwrap(), true);
            });
        let (mut ctx, _stats, _log, _dir) = relaying_ctx(upstream_ca);
        ctx.small_frames = MOST_SMALL_FRAMES;
        let got = in_a_tunnel(
            &Arc::new(ctx),
            addr.port(),
            "grpc.test",
            |mut send| async move {
                let (answer, mut body) = send.send_request(grpc_request(&[]), false).unwrap();
                let _ = sent.send(send_small(&mut body, COUNT, SIZE).await);
                let _ = body.send_trailers(status());
                let answer = answer.await.map_err(|e| e.to_string())?;
                Ok::<_, String>(answer.headers()["got"].to_str().unwrap().to_string())
            },
        );
        let whole = format!("true {} true", WHOLE.0);
        assert_eq!(got, Some(Ok(whole)), "cage to upstream");
    }

    /// Smaller frames still, that nobody reads, are what the proxy does not hold for a peer, on
    /// either leg: their connection is closed, and sbx says that it closed it.
    ///
    /// Each in a process of its own, whose errors are read once it has ended.
    #[test]
    fn a_window_of_one_byte_frames_nobody_reads_ends_its_connection() {
        for (entry, said) in [
            (
                concat!(
                    module_path!(),
                    "::the_proxy_behind_a_window_of_one_byte_frames"
                ),
                "sbx closed the HTTP/2 connection to `grpc.test:",
            ),
            (
                concat!(
                    module_path!(),
                    "::the_proxy_before_a_window_of_one_byte_frames"
                ),
                "sbx closed a program's HTTP/2 connection to `grpc.test:",
            ),
        ] {
            let ran = crate::testutil::run_alone(entry);
            assert!(ran.ended_well(), "{}{}", ran.stdout, ran.stderr);
            let lines = closed_lines(&ran.stderr);
            assert_eq!(lines.len(), 1, "{entry}: {}", ran.stderr);
            assert!(
                lines[0].contains(said) && lines[0].contains("(ENHANCE_YOUR_CALM)"),
                "{}",
                lines[0]
            );
        }
    }

    /// The lines of `stderr` that say sbx closed a connection.
    fn closed_lines(stderr: &str) -> Vec<&str> {
        let said = |line: &&str| line.contains("sbx closed ");
        stderr.lines().filter(said).collect()
    }

    /// What a cage can end its connections on, as often as it likes, is said once for each reason
    /// and not for each connection, and one reason does not use up the line of another.
    #[test]
    fn connections_closed_for_one_reason_are_said_once() {
        let ran =
            crate::testutil::run_alone(concat!(module_path!(), "::a_cage_that_breaks_http2_often"));
        assert!(ran.ended_well(), "{}{}", ran.stdout, ran.stderr);
        let lines = closed_lines(&ran.stderr);
        assert_eq!(lines.len(), 2, "{}", ran.stderr);
        assert!(
            lines[0].contains("(PROTOCOL_ERROR)") && lines[1].contains("(FRAME_SIZE_ERROR)"),
            "{lines:?}"
        );
    }

    /// Each peer has a line of its own for each reason, whatever number the reason is.
    #[test]
    fn a_connection_closed_is_first_for_its_peer_and_reason() {
        let closed = Closed::default();
        for reason in [0, 11, 13, u32::MAX] {
            for peer in [Peer::Program, Peer::Server] {
                assert!(closed.first(peer, reason.into()), "{reason}");
                assert!(!closed.first(peer, reason.into()), "{reason}");
            }
        }
    }

    /// The connections [`connections_closed_for_one_reason_are_said_once`] counts the lines of, in
    /// the process it reads; anywhere else it does nothing.
    #[test]
    #[ignore = "run alone by the test that reads what it said"]
    fn a_cage_that_breaks_http2_often() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        crate::testutil::when_run_alone(|_| {
            let ca = Arc::new(super::super::Ca::ephemeral().unwrap());
            let ctx = ProxyCtx::new(ca, EgressPolicy::default()).unwrap();
            // A DATA frame on no stream, and one longer than sbx takes.
            let on_no_stream = [0, 0, 1, 0, 0, 0, 0, 0, 0, b'x'];
            let too_long = [0, 0x80, 0, 0, 0, 0, 0, 0, 1, b'x'];
            for frame in [on_no_stream, on_no_stream, too_long, too_long] {
                let (mut near, far) = tokio::io::duplex(64 * 1024);
                runtime()?.block_on(async {
                    let client = async {
                        // The preface, and SETTINGS that ask for nothing.
                        near.write_all(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n").await?;
                        near.write_all(&[0, 0, 0, 4, 0, 0, 0, 0, 0]).await?;
                        near.write_all(&frame).await?;
                        near.read_to_end(&mut Vec::new()).await
                    };
                    let who = super::super::Who::nobody();
                    tokio::join!(client, tunnelled(far, &ctx, &who, "grpc.test", 443)).0
                })?;
            }
            Ok(())
        });
    }

    /// The frames of a program, before an upstream that takes none of them, in the process
    /// [`a_window_of_one_byte_frames_nobody_reads_ends_its_connection`] reads; anywhere else it does
    /// nothing.
    #[test]
    #[ignore = "run alone by the test that reads what it said"]
    fn the_proxy_before_a_window_of_one_byte_frames() {
        crate::testutil::when_run_alone(|_| {
            let (addr, upstream_ca) =
                spawn_h2_upstream_answering(1024, |body, mut respond| async move {
                    let _ = std::future::poll_fn(|cx| respond.poll_reset(cx)).await;
                    drop(body);
                });
            let (mut ctx, _stats, _log, _dir) = relaying_ctx(upstream_ca);
            ctx.small_frames = MOST_SMALL_FRAMES;
            let ended = in_a_tunnel(
                &Arc::new(ctx),
                addr.port(),
                "grpc.test",
                |mut send| async move {
                    let (answer, mut body) = send.send_request(grpc_request(&[]), false).unwrap();
                    send_small(&mut body, 65_535, 1).await;
                    let _ = body.send_trailers(http::HeaderMap::new());
                    tokio::time::timeout(std::time::Duration::from_secs(20), answer).await
                },
            );
            let ended = ended.unwrap().expect("the proxy held them all");
            assert!(ended.is_err(), "{ended:?}");
            Ok(())
        });
    }

    /// The frames of an upstream, behind a client that reads none of them, in the process
    /// [`a_window_of_one_byte_frames_nobody_reads_ends_its_connection`] reads; anywhere else it does
    /// nothing.
    #[test]
    #[ignore = "run alone by the test that reads what it said"]
    fn the_proxy_behind_a_window_of_one_byte_frames() {
        crate::testutil::when_run_alone(|_| {
            let (sent, all_sent) = tokio::sync::oneshot::channel();
            let (addr, upstream_ca) =
                spawn_h2_upstream_answering(65_535, move |_body, mut respond| async move {
                    let mut send = respond.send_response(Response::new(()), false).unwrap();
                    send_small(&mut send, 65_535, 1).await;
                    let _ = send.send_trailers(http::HeaderMap::new());
                    let _ = sent.send(());
                });
            let (ctx, _stats, _log, _dir) = relaying_ctx(upstream_ca);
            let port = addr.port();
            let whole = holding_an_h2_stream_granting(
                &ctx,
                port,
                1024,
                |answer, _body, _conn| async move {
                    all_sent.await.unwrap();
                    // The end of the connection may overtake the head of the answer.
                    match answer.await {
                        Ok(answer) => read_whole(&mut answer.into_body()).await.1,
                        Err(_) => false,
                    }
                },
            );
            assert!(!whole, "the proxy held a whole window of one-byte frames");
            Ok(())
        });
    }

    /// Only an end that is sbx's own act is said to be: not one the upstream decides, nor a
    /// connection that is lost.
    #[test]
    fn an_upstream_that_ends_its_connection_is_not_said_to_be_closed_by_sbx() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        for lost in [false, true] {
            let ended = rt.block_on(async {
                let (near, far) = tokio::io::duplex(1024 * 1024);
                let (client, server) =
                    tokio::join!(h2::client::handshake(near), h2::server::handshake(far));
                let ((_send, conn), mut server): (
                    (h2::client::SendRequest<Bytes>, _),
                    h2::server::Connection<_, Bytes>,
                ) = (client.unwrap(), server.unwrap());
                if lost {
                    drop(server);
                    return conn.await;
                }
                server.abrupt_shutdown(h2::Reason::ENHANCE_YOUR_CALM);
                tokio::join!(conn, server.accept()).0
            });
            if let Err(e) = &ended {
                let said = closed_by_sbx(e, Peer::Server, "grpc.test:443");
                assert_eq!(said, None, "{e}");
            }
            assert!(lost || ended.is_err(), "the upstream's reason is an error");
        }
    }

    /// The reason a stream was reset for, as the half `send` of it learns it, or `None` when it is
    /// told nothing within ten seconds.
    async fn told(
        reset: impl FnMut(&mut std::task::Context<'_>) -> std::task::Poll<Result<h2::Reason, h2::Error>>,
    ) -> Option<h2::Reason> {
        tokio::time::timeout(
            std::time::Duration::from_secs(10),
            std::future::poll_fn(reset),
        )
        .await
        .ok()?
        .ok()
    }

    /// A call the client cancels is cancelled upstream, before the answer has begun and once it is
    /// being relayed. The upstream says nothing at the time, which is when nothing but the reset
    /// tells the relay: held until the upstream's next frame, the stream and the call behind it last
    /// for as long as the upstream is silent. A request already sent whole has no half left whose end
    /// would tell it. A client that goes, or that resets the call without a reason, has cancelled it
    /// too. The record keeps the allow alone, since the upstream did not fail.
    #[test]
    fn a_call_the_client_cancels_is_cancelled_upstream() {
        let ways = [
            Some(h2::Reason::CANCEL),
            Some(h2::Reason::NO_ERROR),
            // Its connection gone, which gives no reason.
            None,
        ];
        for (answering, asked_whole, reset) in ways.into_iter().flat_map(|reset| {
            [(false, false), (true, false), (false, true), (true, true)]
                .map(|(answering, asked_whole)| (answering, asked_whole, reset))
        }) {
            let (tell, learnt) = std::sync::mpsc::channel();
            let (arrived, has_arrived) = tokio::sync::oneshot::channel();
            let (addr, upstream_ca) =
                spawn_h2_upstream_answering(65_535, move |mut body, mut respond| async move {
                    if asked_whole {
                        while body.data().await.is_some() {}
                    }
                    arrived.send(()).unwrap();
                    let reason = if answering {
                        let mut send = respond.send_response(Response::new(()), false).unwrap();
                        send.send_data(Bytes::from_static(b"PART"), false).unwrap();
                        told(|cx| send.poll_reset(cx)).await
                    } else {
                        told(|cx| respond.poll_reset(cx)).await
                    };
                    tell.send(reason).unwrap();
                });
            let (ctx, _stats, log, _dir) = relaying_ctx(upstream_ca);
            let reason =
                holding_an_h2_stream(&ctx, addr.port(), |answer, mut body, conn| async move {
                    if asked_whole {
                        body.send_data(Bytes::new(), true).unwrap();
                    }
                    has_arrived.await.unwrap();
                    let held = if answering {
                        let mut recv = answer.await.unwrap().into_body();
                        assert_eq!(recv.data().await.unwrap().unwrap(), "PART");
                        Ok(recv)
                    } else {
                        Err(answer)
                    };
                    match reset {
                        Some(reason) => body.send_reset(reason),
                        None => conn.abort(),
                    }
                    let reason = tokio::task::spawn_blocking(move || learnt.recv().unwrap())
                        .await
                        .unwrap();
                    drop(held);
                    reason
                });
            assert_eq!(
                reason,
                Some(h2::Reason::CANCEL),
                "answering: {answering}, asked whole: {asked_whole}, reset: {reset:?}"
            );
            assert_eq!(
                log.snapshot(None, None, false)
                    .events
                    .iter()
                    .map(|e| e.reason.as_str())
                    .collect::<Vec<_>>(),
                ["allowed"],
                "answering: {answering}, asked whole: {asked_whole}, reset: {reset:?}"
            );
        }
    }

    /// An upstream that resets a call while it answers resets it for the client, with its reason:
    /// what the client has is not the whole answer, and the reason is what it decides by whether to
    /// call again. The client keeps its own half open and says nothing, as in a bidirectional call,
    /// which is what held the stream in place of the reset. An upstream that ends its answer first
    /// is no such case, and the client reads the end.
    #[test]
    fn an_upstream_that_resets_a_call_midway_resets_it_for_the_client() {
        for (ends, sent, expected) in [
            (
                false,
                Some(h2::Reason::REFUSED_STREAM),
                Err(Some(h2::Reason::REFUSED_STREAM)),
            ),
            (
                false,
                Some(h2::Reason::NO_ERROR),
                Err(Some(h2::Reason::INTERNAL_ERROR)),
            ),
            // Its request half dropped once the answer is whole, which h2 tells by a `NO_ERROR`.
            (true, None, Ok(b"PART".to_vec())),
        ] {
            let (seen, was_seen) = tokio::sync::oneshot::channel();
            let (addr, upstream_ca) =
                spawn_h2_upstream_answering(65_535, move |_body, mut respond| async move {
                    let mut send = respond.send_response(Response::new(()), false).unwrap();
                    send.send_data(Bytes::from_static(b"PART"), ends).unwrap();
                    // Not before the client has the part: a reset takes back what is still queued.
                    was_seen.await.unwrap();
                    if let Some(reason) = sent {
                        send.send_reset(reason);
                    }
                });
            let (ctx, _stats, _log, _dir) = relaying_ctx(upstream_ca);
            let got = holding_an_h2_stream(&ctx, addr.port(), |answer, held, _conn| async move {
                let mut recv = answer.await.unwrap().into_body();
                let mut got = recv.data().await.unwrap().unwrap().to_vec();
                seen.send(()).unwrap();
                let got = loop {
                    match recv.data().await {
                        Some(Ok(more)) => got.extend_from_slice(&more),
                        Some(Err(e)) => break Err(e.reason()),
                        None => break Ok(got),
                    }
                };
                drop(held);
                got
            });
            assert_eq!(got, expected, "ends: {ends}, reset: {sent:?}");
        }
    }

    /// A side that grants no window until the bound runs out has the stream reset on both sides, as
    /// the report on it says: an upstream that reads nothing of the request, whose client gets the
    /// refusal an upstream that closes gives, and a client that reads nothing of the answer.
    #[test]
    fn a_stream_that_runs_out_its_window_bound_is_reset_on_both_sides() {
        // Past the default window, which is what the request is sent on until the upstream's own
        // window reaches the relay.
        const BODY: usize = 100_000;
        for upstream_stalls in [true, false] {
            let (tell, learnt) = std::sync::mpsc::channel();
            let window = if upstream_stalls { 0 } else { 65_535 };
            let (addr, upstream_ca) =
                spawn_h2_upstream_answering(window, move |_body, mut respond| async move {
                    let reason = if upstream_stalls {
                        told(|cx| respond.poll_reset(cx)).await
                    } else {
                        let mut send = respond.send_response(Response::new(()), false).unwrap();
                        send.send_data(Bytes::from(vec![b'x'; BODY]), false)
                            .unwrap();
                        told(|cx| send.poll_reset(cx)).await
                    };
                    tell.send(reason).unwrap();
                });
            let (ctx, _stats, _log, _dir) = relaying_ctx(upstream_ca);
            let ctx = ctx.with_timeout(std::time::Duration::from_millis(500));
            let (client, upstream) =
                holding_an_h2_stream(&ctx, addr.port(), |answer, mut body, _conn| async move {
                    let client = if upstream_stalls {
                        body.send_data(Bytes::from(vec![b'x'; BODY]), false)
                            .unwrap();
                        Ok(answer.await.unwrap().status())
                    } else {
                        // Held and never read, so its window is never given back.
                        let _unread = answer.await.unwrap();
                        Err(told(|cx| body.poll_reset(cx)).await)
                    };
                    let upstream = tokio::task::spawn_blocking(move || learnt.recv().unwrap())
                        .await
                        .unwrap();
                    (client, upstream)
                });
            assert_eq!(upstream, Some(h2::Reason::CANCEL), "{upstream_stalls}");
            assert_eq!(
                client,
                match upstream_stalls {
                    true => Ok(StatusCode::BAD_GATEWAY),
                    false => Err(Some(h2::Reason::CANCEL)),
                }
            );
        }
    }

    /// One exchange, for the tests that send a single stream.
    fn through_h2_proxy(
        ctx: &ProxyCtx,
        connect_host: &str,
        port: u16,
        request: Request<()>,
        body: Option<Vec<u8>>,
        trace: &H2Trace,
    ) -> H2Answer {
        let mut answers =
            through_h2_proxy_streams(ctx, connect_host, port, vec![(request, body)], trace);
        answers.remove(0)
    }

    /// The status and the reason token `request` is answered with, alone in a tunnel to
    /// `grpc.test:443`.
    fn one_stream(ctx: &ProxyCtx, request: Request<()>) -> (StatusCode, String) {
        let trace = H2Trace::default();
        let answer = through_h2_proxy(ctx, "grpc.test", 443, request, None, &trace);
        let reason = answer.header("x-sbx-egress-reason").unwrap_or_default();
        (answer.status, reason.to_string())
    }

    /// Several streams over **one** tunnel, answered in order — the shape a multiplexing client
    /// actually has, and a way to see what the tunnel's upstream pool does one stream at a time.
    ///
    /// Both legs run through the real handler and on to whatever upstream `ctx` points at
    /// ([`beside_a_tunnel`]).
    fn through_h2_proxy_streams(
        ctx: &ProxyCtx,
        connect_host: &str,
        port: u16,
        requests: Vec<(Request<()>, Option<Vec<u8>>)>,
        trace: &H2Trace,
    ) -> Vec<H2Answer> {
        let outgoing = requests
            .into_iter()
            .map(|(request, body)| Outgoing {
                request,
                body,
                trailers: None,
            })
            .collect();
        through_h2_proxy_sending(ctx, connect_host, port, outgoing, trace)
    }

    /// One stream a test client sends: its head, then the body and the trailers that end it, when
    /// it has either.
    struct Outgoing {
        request: Request<()>,
        body: Option<Vec<u8>>,
        trailers: Option<http::HeaderMap>,
    }

    /// [`through_h2_proxy_streams`], for streams that may end with trailers.
    fn through_h2_proxy_sending(
        ctx: &ProxyCtx,
        connect_host: &str,
        port: u16,
        requests: Vec<Outgoing>,
        trace: &H2Trace,
    ) -> Vec<H2Answer> {
        let nobody = super::super::Who::nobody();
        through_h2_proxy_as(ctx, &nobody, connect_host, port, requests, trace)
    }

    /// [`through_h2_proxy_sending`], over a connection the supervisor names `who` for.
    fn through_h2_proxy_as(
        ctx: &ProxyCtx,
        who: &super::super::Who,
        connect_host: &str,
        port: u16,
        requests: Vec<Outgoing>,
        trace: &H2Trace,
    ) -> Vec<H2Answer> {
        let answers = beside_a_tunnel(ctx, who, connect_host, port, |near| async move {
            let (mut send, conn) = h2::client::handshake(near).await.unwrap();
            let driver = tokio::spawn(async move {
                let _ = conn.await;
            });
            let mut answers = Vec::new();
            for Outgoing {
                request,
                body,
                trailers,
            } in requests
            {
                let ends_with_the_head = body.is_none() && trailers.is_none();
                let (resp_fut, mut send_body) =
                    send.send_request(request, ends_with_the_head).unwrap();
                if let Some(b) = body {
                    let end = trailers.is_none();
                    send_under_flow_control(&mut send_body, Bytes::from(b), end).await;
                }
                if let Some(t) = trailers {
                    send_body.send_trailers(t).unwrap();
                }
                let (parts, mut recv) = resp_fut.await.unwrap().into_parts();
                let head_only = recv.is_end_stream();
                let mut data = Vec::new();
                while let Some(chunk) = recv.data().await {
                    let chunk = chunk.unwrap();
                    data.extend_from_slice(&chunk);
                    // Return the window as it is consumed, or a response larger than the
                    // initial one stalls halfway through.
                    let _ = recv.flow_control().release_capacity(chunk.len());
                }
                let trailers = recv.trailers().await.unwrap();
                answers.push(H2Answer {
                    status: parts.status,
                    headers: header_pairs(&parts.headers),
                    body: data,
                    trailers: trailers.as_ref().map(header_pairs).unwrap_or_default(),
                    head_only,
                });
            }
            driver.abort();
            answers
        });
        answers.unwrap_or_else(|| panic!("the h2 exchange stalled — {}", trace.render()))
    }

    /// The third plane's share of the observed-credential scan set. A gRPC client that authenticates
    /// with a token of its own teaches sbx that token here, exactly as the two HTTP/1.1 planes do,
    /// and the set is shared — so a plane that never observed would be a hole in all three rather
    /// than in one.
    #[test]
    fn a_grpc_client_s_own_credential_joins_the_shared_scan_set() {
        let trace = Arc::new(H2Trace::default());
        let (addr, upstream_ca) = spawn_h2_upstream(
            2,
            vec![b"h2".to_vec()],
            UpstreamReply::grpc("PONG"),
            Arc::clone(&trace),
        );
        let (ctx, _stats, _log, _dir) = relaying_ctx(upstream_ca);
        let credentials = ctx.credentials.clone();
        let answers = through_h2_proxy_streams(
            &ctx,
            "grpc.test",
            addr.port(),
            vec![(
                grpc_request(&[("authorization", "Bearer grpc-acquired-by-the-client")]),
                None,
            )],
            &trace,
        );
        assert!(
            answers.iter().all(|a| a.status == StatusCode::OK),
            "the request that teaches the value is not itself refused: {}",
            trace.render()
        );
        let set = credentials.snapshot();
        assert!(
            set.needles
                .iter()
                .any(|n| n.as_bytes() == b"grpc-acquired-by-the-client"),
            "the credential the cage sent must join the scan set"
        );
    }

    /// Two streams of one tunnel that receive the same credential share one upstream connection;
    /// two that receive different ones do not.
    ///
    /// The first half is the point of the pool: HTTP/2 multiplexes, so a client that opens one
    /// tunnel and many streams was paying a TCP connection, a TLS handshake and an h2 handshake for
    /// every one of them.
    ///
    /// **The second half is the reason the pool is keyed the way it is**, and it is the half worth
    /// breaking the test over: a connection that carried a credential must never be offered to a
    /// stream that does not receive the same one. Everything else a stream is checked for happens
    /// before the pool is consulted at all, per stream, so reuse cannot skip it: the `:authority`
    /// re-check, the outbound tripwire, the verdict, the resolution and the address guard.
    #[test]
    fn streams_share_an_upstream_only_with_the_credential_set_they_share() {
        use crate::allowlist::classify;
        use crate::sandbox::proxy::HeaderInjection;
        use std::sync::atomic::Ordering;

        let plain = || {
            Request::builder()
                .method(Method::POST)
                .uri("https://grpc.test/pkg.Svc/Method")
                .header("content-type", "application/grpc")
                .body(())
                .unwrap()
        };
        let scoped = || {
            Request::builder()
                .method(Method::POST)
                .uri("https://grpc.test/pkg.Svc/Secret")
                .header("content-type", "application/grpc")
                .body(())
                .unwrap()
        };

        // Same credential set (neither stream matches the injection): one connection for both.
        let trace = Arc::new(H2Trace::default());
        let (addr, upstream_ca) = spawn_h2_upstream(
            4,
            vec![b"h2".to_vec()],
            UpstreamReply::grpc("PONG"),
            Arc::clone(&trace),
        );
        let (ctx, _stats, _log, _dir) = relaying_ctx(upstream_ca);
        let ctx = ctx.with_injections(vec![HeaderInjection::fixed(
            classify("grpc.test:*/pkg.Svc/Secret").unwrap(),
            "authorization".to_string(),
            "Bearer sbx-issued".to_string(),
        )]);
        let answers = through_h2_proxy_streams(
            &ctx,
            "grpc.test",
            addr.port(),
            vec![(plain(), None), (plain(), None)],
            &trace,
        );
        assert!(answers.iter().all(|a| a.status == StatusCode::OK));
        assert_eq!(
            trace.upstream_tcp.load(Ordering::Relaxed),
            1,
            "two streams receiving the same credentials ride one connection: {}",
            trace.render()
        );

        // Different credential sets: the injected stream must not ride the other's connection.
        let trace = Arc::new(H2Trace::default());
        let (addr, upstream_ca) = spawn_h2_upstream(
            4,
            vec![b"h2".to_vec()],
            UpstreamReply::grpc("PONG"),
            Arc::clone(&trace),
        );
        let (ctx, _stats, _log, _dir) = relaying_ctx(upstream_ca);
        let ctx = ctx.with_injections(vec![HeaderInjection::fixed(
            classify("grpc.test:*/pkg.Svc/Secret").unwrap(),
            "authorization".to_string(),
            "Bearer sbx-issued".to_string(),
        )]);
        let answers = through_h2_proxy_streams(
            &ctx,
            "grpc.test",
            addr.port(),
            vec![(plain(), None), (scoped(), None)],
            &trace,
        );
        assert!(answers.iter().all(|a| a.status == StatusCode::OK));
        assert_eq!(
            trace.upstream_tcp.load(Ordering::Relaxed),
            2,
            "a stream carrying a credential opens its own: {}",
            trace.render()
        );
        let seen = trace.seen.lock().unwrap();
        assert_eq!(seen.len(), 2);
        let credentialed: Vec<&SeenRequest> = seen
            .iter()
            .filter(|r| r.header("authorization").is_some())
            .collect();
        assert_eq!(
            credentialed.len(),
            1,
            "exactly one of the two carried the credential: {seen:?}"
        );
        assert_eq!(credentialed[0].path, "/pkg.Svc/Secret");
        drop(seen);

        // ...and `[network] pool = false` means what it says here too: no reuse, one connection per
        // stream, exactly as before the pool existed.
        let trace = Arc::new(H2Trace::default());
        let (addr, upstream_ca) = spawn_h2_upstream(
            4,
            vec![b"h2".to_vec()],
            UpstreamReply::grpc("PONG"),
            Arc::clone(&trace),
        );
        let dir = crate::testutil::TmpDir::new();
        let mut ctx = ProxyCtx::new(
            Arc::new(super::super::Ca::ephemeral().unwrap()),
            EgressPolicy::new(vec![classify("grpc.test:*").unwrap()], vec![]).with_pool(false),
        )
        .unwrap()
        .with_resolver(Box::new(|_| Ok(vec![IpAddr::from([127, 0, 0, 1])])));
        ctx.upstream_h2 = trusting_h2(upstream_ca);
        let _keep = dir;
        let answers = through_h2_proxy_streams(
            &ctx,
            "grpc.test",
            addr.port(),
            vec![(plain(), None), (plain(), None)],
            &trace,
        );
        assert!(answers.iter().all(|a| a.status == StatusCode::OK));
        assert_eq!(
            trace.upstream_tcp.load(Ordering::Relaxed),
            2,
            "a launch that asked for no reuse gets none: {}",
            trace.render()
        );
    }

    /// A connection the upstream binds an identity to stops being shared.
    ///
    /// `NTLM` and `Negotiate` authenticate the *connection*, not the request, so a later stream
    /// riding it would inherit an identity it never asked for and cannot see. The HTTP/1.1 pool
    /// refuses to park such a connection; this one stops offering it. The streams already on it are
    /// not recalled, which is inherent to multiplexing.
    #[test]
    fn a_connection_the_upstream_binds_an_identity_to_stops_being_shared() {
        use std::sync::atomic::Ordering;

        let trace = Arc::new(H2Trace::default());
        let (addr, upstream_ca) = spawn_h2_upstream(
            4,
            vec![b"h2".to_vec()],
            UpstreamReply {
                answers: true,
                status: StatusCode::UNAUTHORIZED,
                headers: vec![("www-authenticate".into(), "Negotiate".into())],
                body: Vec::new(),
                trailers: Vec::new(),
                pushes: 0,
            },
            Arc::clone(&trace),
        );
        let (ctx, _stats, _log, _dir) = relaying_ctx(upstream_ca);
        let answers = through_h2_proxy_streams(
            &ctx,
            "grpc.test",
            addr.port(),
            vec![(grpc_request(&[]), None), (grpc_request(&[]), None)],
            &trace,
        );
        assert!(answers.iter().all(|a| a.status == StatusCode::UNAUTHORIZED));
        assert_eq!(
            trace.upstream_tcp.load(Ordering::Relaxed),
            2,
            "the second stream must not ride the connection the challenge was bound to: {}",
            trace.render()
        );
    }

    /// The happy path: an allowed gRPC stream is relayed to a real HTTP/2 upstream and its whole
    /// answer comes back — head, message, and the `grpc-status` trailer that carries the call's
    /// actual result. It exercises the relay end to end: the upstream TLS with ALPN `h2`, the
    /// request rebuilt from the decoded head, and both body directions under flow control.
    #[test]
    fn an_allowed_h2_stream_is_relayed_to_a_real_upstream_and_the_whole_answer_returns() {
        use crate::sandbox::control::{HttpVer, LogVerdict, RpcKind};

        let trace = Arc::new(H2Trace::default());
        let (addr, upstream_ca) = spawn_h2_upstream(
            1,
            vec![b"h2".to_vec()],
            UpstreamReply::grpc("PONG"),
            Arc::clone(&trace),
        );
        let (ctx, stats, log, _dir) = relaying_ctx(upstream_ca);

        let answer = through_h2_proxy(
            &ctx,
            "grpc.test",
            addr.port(),
            grpc_request(&[]),
            Some(b"PING".to_vec()),
            &trace,
        );

        assert_eq!(answer.status, StatusCode::OK);
        assert_eq!(answer.header("content-type"), Some("application/grpc"));
        assert_eq!(answer.text(), "PONG", "the response message crossed back");
        assert_eq!(
            answer.trailer("grpc-status"),
            Some("0"),
            "the trailer carrying the RPC's outcome crossed back: {answer:?}"
        );

        // What the upstream actually received, which is the only trustworthy account of what was
        // forwarded: the request half, rebuilt from the decoded head and still bound to its host.
        let seen = trace.seen_one();
        assert_eq!(seen.method, "POST");
        assert_eq!(seen.path, "/pkg.Svc/Method");
        assert_eq!(seen.authority, "grpc.test");
        assert_eq!(seen.header("content-type"), Some("application/grpc"));
        assert_eq!(seen.header("te"), Some("trailers"));
        assert_eq!(seen.body, b"PING", "the request body crossed too");

        assert_eq!(
            *trace.upstream_alpn.lock().unwrap(),
            vec!["h2".to_string()],
            "the upstream leg is HTTP/2 end to end, never downgraded"
        );

        // The allow is recorded only once the upstream is connected, and the response status is
        // amended onto that same event when the head returns.
        ctx.events.as_ref().unwrap().flush();
        assert_eq!(stats.snapshot()["grpc.test"].allow, 1);
        let events = log.snapshot(None, None, false).events;
        assert_eq!(
            events.len(),
            1,
            "one event for one relayed stream: {events:?}"
        );
        assert_eq!(events[0].verdict, LogVerdict::Allow);
        assert_eq!(events[0].reason, "allowed");
        assert_eq!(events[0].method.as_deref(), Some("POST"));
        assert_eq!(events[0].path.as_deref(), Some("/pkg.Svc/Method"));
        assert_eq!(events[0].http_ver, HttpVer::H2);
        assert_eq!(events[0].rpc, RpcKind::Grpc);
        assert_eq!(events[0].status, Some(200));
    }

    /// Credential injection is **strip-and-replace** here too, and now proved from the upstream's
    /// own account of what arrived rather than from the proxy's account of what it sent. The client
    /// carries its own `authorization`; exactly one reaches the upstream and it is sbx's, so a
    /// process in the cage cannot smuggle a header of its own past the credential it never held.
    #[test]
    fn an_injected_credential_replaces_the_clients_own_copy_on_the_h2_plane() {
        use crate::allowlist::classify;
        use crate::sandbox::proxy::HeaderInjection;

        let trace = Arc::new(H2Trace::default());
        let (addr, upstream_ca) = spawn_h2_upstream(
            1,
            vec![b"h2".to_vec()],
            UpstreamReply::grpc("PONG"),
            Arc::clone(&trace),
        );
        let (ctx, _stats, _log, _dir) = relaying_ctx(upstream_ca);
        let ctx = ctx.with_injections(vec![HeaderInjection::fixed(
            classify("grpc.test:*").unwrap(),
            "authorization".to_string(),
            "Bearer sbx-issued".to_string(),
        )]);

        let answer = through_h2_proxy(
            &ctx,
            "grpc.test",
            addr.port(),
            grpc_request(&[("authorization", "Bearer client-own-placeholder")]),
            None,
            &trace,
        );
        assert_eq!(answer.status, StatusCode::OK, "the stream was relayed");
        // What did not leave is no credential the cage was given elsewhere.
        let set = ctx.credentials.snapshot();
        assert!(
            set.needles
                .iter()
                .all(|n| n.as_bytes() != b"client-own-placeholder"),
            "a value that did not leave was learned"
        );

        let seen = trace.seen_one();
        let authorizations: Vec<&(String, String)> = seen
            .headers
            .iter()
            .filter(|(n, _)| n == "authorization")
            .collect();
        assert_eq!(
            authorizations.len(),
            1,
            "exactly one authorization reaches the upstream: {seen:?}"
        );
        assert_eq!(
            authorizations[0].1, "Bearer sbx-issued",
            "sbx's value is the one that crossed"
        );
        assert!(
            !seen.headers.iter().any(|(_, v)| v.contains("client-own")),
            "no copy of the client's value survives anywhere: {seen:?}"
        );
        assert_eq!(
            seen.header("content-type"),
            Some("application/grpc"),
            "the client's other headers are carried through untouched"
        );
    }

    /// Of two credentials that write one header, the upstream receives the one for the narrower
    /// destination, and no second copy: two of `authorization` would have it refuse the request or
    /// choose between them.
    #[test]
    fn two_credentials_for_one_header_reach_the_upstream_as_one_on_the_h2_plane() {
        use crate::allowlist::classify;
        use crate::sandbox::proxy::HeaderInjection;

        let trace = Arc::new(H2Trace::default());
        let (addr, upstream_ca) = spawn_h2_upstream(
            1,
            vec![b"h2".to_vec()],
            UpstreamReply::grpc("PONG"),
            Arc::clone(&trace),
        );
        let (ctx, _stats, _log, _dir) = relaying_ctx(upstream_ca);
        let credential = |to: &str, name: &str, value: &str| {
            HeaderInjection::fixed(classify(to).unwrap(), name.to_string(), value.to_string())
        };
        let ctx = ctx.with_injections(vec![
            credential("grpc.test:*/pkg.Svc/*", "Authorization", "Bearer narrow"),
            credential("grpc.test:*", "authorization", "Bearer wide"),
        ]);

        let answer = through_h2_proxy(
            &ctx,
            "grpc.test",
            addr.port(),
            grpc_request(&[]),
            None,
            &trace,
        );
        assert_eq!(answer.status, StatusCode::OK, "the stream was relayed");

        let seen = trace.seen_one();
        let received: Vec<&str> = seen
            .headers
            .iter()
            .filter(|(n, _)| n == "authorization")
            .map(|(_, v)| v.as_str())
            .collect();
        assert_eq!(received, ["Bearer narrow"], "{seen:?}");
    }

    /// A credential whose value is not ASCII reaches the upstream byte for byte. The HTTP/1.1 planes
    /// write such a value verbatim, so refusing it here would make one secret work on one plane and
    /// fail on the other.
    #[test]
    fn an_injected_credential_that_is_not_ascii_crosses_the_h2_plane_unchanged() {
        use crate::allowlist::classify;
        use crate::sandbox::proxy::HeaderInjection;

        let trace = Arc::new(H2Trace::default());
        let (addr, upstream_ca) = spawn_h2_upstream(
            1,
            vec![b"h2".to_vec()],
            UpstreamReply::grpc("PONG"),
            Arc::clone(&trace),
        );
        let (ctx, _stats, _log, _dir) = relaying_ctx(upstream_ca);
        let ctx = ctx.with_injections(vec![HeaderInjection::fixed(
            classify("grpc.test:*").unwrap(),
            "authorization".to_string(),
            "Bearer clé-privée".to_string(),
        )]);

        let answer = through_h2_proxy(
            &ctx,
            "grpc.test",
            addr.port(),
            grpc_request(&[]),
            None,
            &trace,
        );
        assert_eq!(answer.status, StatusCode::OK, "the stream was relayed");
        assert_eq!(
            trace.seen_one().header("authorization"),
            Some("Bearer clé-privée")
        );
    }

    /// What is held for named programs is held on this plane too: a destination reserved for them
    /// is refused to any other, and so is one whose credential is theirs under `by_other = "deny"`.
    /// Under `bare` the other program's request leaves, without the credential. The line of each
    /// names the program.
    #[test]
    fn a_program_that_is_not_named_gets_neither_the_destination_nor_the_credential() {
        use super::super::tests::named;
        use crate::allowlist::{Reservation, classify};
        use crate::config::ByOther;
        use crate::sandbox::control::LogVerdict;
        use crate::sandbox::proxy::{HeaderInjection, Who};
        use std::sync::atomic::Ordering;

        let gh = vec!["gh".to_string()];
        let dest = || classify("grpc.test:*").unwrap();
        for (held, program, relayed, credential) in [
            ("the destination", "/usr/bin/gh", true, None),
            ("the destination", "/usr/bin/curl", false, None),
            ("deny", "/usr/bin/gh", true, Some("Bearer sbx-issued")),
            ("deny", "/usr/bin/curl", false, None),
            ("bare", "/usr/bin/gh", true, Some("Bearer sbx-issued")),
            ("bare", "/usr/bin/curl", true, None),
        ] {
            let case = format!("{held}, asked by {program}");
            let trace = Arc::new(H2Trace::default());
            let (addr, upstream_ca) = spawn_h2_upstream(
                1,
                vec![b"h2".to_vec()],
                UpstreamReply::grpc("PONG"),
                Arc::clone(&trace),
            );
            let policy = EgressPolicy::new(vec![dest()], vec![]);
            let (policy, by_other) = match held {
                "the destination" => {
                    let reserved = Reservation::new(dest(), gh.clone()).unwrap();
                    (policy.with_reserved(vec![reserved]), None)
                }
                "deny" => (policy, Some(ByOther::Deny)),
                _ => (policy, Some(ByOther::Bare)),
            };
            let (mut ctx, _stats, log, _dir) = relaying_ctx_under(upstream_ca, policy);
            if let Some(by_other) = by_other {
                let value = "Bearer sbx-issued".to_string();
                let fixed = HeaderInjection::fixed(dest(), "authorization".to_string(), value);
                ctx = ctx.with_injections(vec![fixed.for_programs(&gh, by_other)]);
            }
            let request = Outgoing {
                request: grpc_request(&[]),
                body: None,
                trailers: None,
            };
            let who = Who::named_as(named(program));
            let port = addr.port();
            let answer =
                through_h2_proxy_as(&ctx, &who, "grpc.test", port, vec![request], &trace).remove(0);

            ctx.events.as_ref().unwrap().flush();
            let events = log.snapshot(None, None, false).events;
            let told: Vec<_> = (events.iter())
                .map(|e| (e.verdict, &*e.reason, e.caller.as_deref()))
                .collect();
            if relayed {
                assert_eq!(answer.status, StatusCode::OK, "{case}");
                let seen = trace.seen_one();
                assert_eq!(seen.header("authorization"), credential, "{case}");
                let allow = (LogVerdict::Allow, "allowed", Some(program));
                assert_eq!(told, [allow], "{case}");
            } else {
                assert_eq!(answer.status, StatusCode::FORBIDDEN, "{case}");
                let reason = answer.header("x-sbx-egress-reason");
                assert_eq!(reason, Some(BY_MISMATCH), "{case}");
                let refusal = (LogVerdict::Blocked, BY_MISMATCH, Some(program));
                assert_eq!(told, [refusal], "{case}");
                let dialed = trace.upstream_tcp.load(Ordering::Relaxed);
                assert_eq!(dialed, 0, "{case}: the upstream is not asked");
            }
        }
    }

    /// The `Accept-Encoding` rule, on this plane, from the upstream's own account of what arrived.
    /// The mask that scans a response for a reflected credential reads bytes, so the exchange it
    /// will scan is asked for `identity` and the client's own offer does not travel beside it. The
    /// HTTP/1.1 planes strip and replace it in `reserialize_request`; this plane rebuilds its head
    /// instead, and a rule applied on one of the two is a plane relaying compressed bytes nothing
    /// can read.
    #[test]
    fn a_scanned_h2_response_is_asked_for_uncompressed() {
        use crate::allowlist::classify;
        use crate::sandbox::proxy::HeaderInjection;

        for target in ["grpc.test:*", "other.test:*"] {
            let scanned = target == "grpc.test:*";
            let trace = Arc::new(H2Trace::default());
            let (addr, upstream_ca) = spawn_h2_upstream(
                1,
                vec![b"h2".to_vec()],
                UpstreamReply::grpc("PONG"),
                Arc::clone(&trace),
            );
            let (ctx, _stats, _log, _dir) = relaying_ctx(upstream_ca);
            let ctx = ctx
                .with_injections(vec![HeaderInjection::fixed(
                    classify(target).unwrap(),
                    "authorization".to_string(),
                    "Bearer topsecret".to_string(),
                )])
                .with_redactions(vec![SecretNeedle::named(
                    "test-secret",
                    b"topsecret".to_vec(),
                )]);

            let answer = through_h2_proxy(
                &ctx,
                "grpc.test",
                addr.port(),
                grpc_request(&[
                    ("accept-encoding", "gzip, br"),
                    ("grpc-accept-encoding", "gzip"),
                    // The same offers under the spelling a server may fold onto the real one.
                    ("accept_encoding", "gzip"),
                    ("grpc_accept_encoding", "gzip"),
                ]),
                None,
                &trace,
            );
            assert_eq!(answer.status, StatusCode::OK, "the stream was relayed");

            let seen = trace.seen_one();
            let seen_values = |name: &str| -> Vec<String> {
                seen.headers
                    .iter()
                    .filter(|(n, _)| n == name)
                    .map(|(_, v)| v.clone())
                    .collect()
            };
            match scanned {
                true => {
                    assert_eq!(
                        seen_values("accept-encoding"),
                        vec!["identity"],
                        "a response that will be scanned is asked for uncompressed, once: {seen:?}"
                    );
                    // gRPC compresses per message under its own negotiation, which the HTTP
                    // content coding says nothing about: a `gzip` here would hand the mask
                    // compressed messages inside an uncompressed body.
                    assert_eq!(
                        seen_values("grpc-accept-encoding"),
                        vec!["identity"],
                        "and its gRPC twin is asked for the same, or the mask reads nothing on \
                         the plane that carries gRPC: {seen:?}"
                    );
                    for folded in ["accept_encoding", "grpc_accept_encoding"] {
                        assert!(
                            seen_values(folded).is_empty(),
                            "`{folded}` is the client's offer under a spelling a server may \
                             fold onto the real header, and it reached the upstream: {seen:?}"
                        );
                    }
                }
                false => {
                    assert_eq!(
                        seen_values("accept-encoding"),
                        vec!["gzip, br"],
                        "a response nothing scans keeps the client's own offer: {seen:?}"
                    );
                    assert_eq!(
                        seen_values("grpc-accept-encoding"),
                        vec!["gzip"],
                        "on both headers: {seen:?}"
                    );
                    assert_eq!(
                        seen_values("accept_encoding"),
                        vec!["gzip"],
                        "and in every spelling: {seen:?}"
                    );
                }
            }
        }
    }

    /// A `401` from an injection target re-resolves the credential on this plane too.
    ///
    /// Both HTTP/1.1 planes have done this since the refresher existed, beside their own
    /// `set_status`. This one recorded the status and stopped there, so a token that went stale
    /// mid-session stayed stale for every later h2 stream while the very same credential refreshed
    /// on the other two. The refused stream itself is already lost — its head reached the cage
    /// before the status was read — so what is asserted is the credential state, which is what the
    /// *next* stream would carry.
    ///
    /// The two negative arms are what keep the gate from being satisfied by refreshing on
    /// everything: a `200` says nothing about the credential, and a `401` from a host sbx injects
    /// nothing into must never let an in-cage agent spend a resolver run.
    #[test]
    fn a_401_from_an_injection_target_re_resolves_the_credential_on_the_h2_plane() {
        use crate::allowlist::classify;
        use crate::sandbox::proxy::{CredentialRefresh, Credentials, HeaderInjection};
        use std::sync::atomic::{AtomicUsize, Ordering};

        // One exchange against an upstream answering `status`, with a refresher wired and a fixed
        // `authorization` injection scoped to `inject_host`. Reports how often the resolver ran and
        // what the credential holds afterwards.
        fn run(status: StatusCode, inject_host: &str) -> (usize, String) {
            let trace = Arc::new(H2Trace::default());
            let (addr, upstream_ca) = spawn_h2_upstream(
                1,
                vec![b"h2".to_vec()],
                UpstreamReply {
                    status,
                    ..UpstreamReply::grpc("")
                },
                Arc::clone(&trace),
            );
            let credentials = Arc::new(Credentials::new(
                vec![HeaderInjection::fixed(
                    classify(inject_host).unwrap(),
                    "authorization".to_string(),
                    "Bearer stale".to_string(),
                )],
                Vec::new(),
                crate::sandbox::redact::MIN_LEN_DEFAULT,
                Vec::new(),
            ));
            let calls = Arc::new(AtomicUsize::new(0));
            let seen = Arc::clone(&calls);
            let scope = inject_host.to_string();
            // The supervisor's copy, apart from the proxy's: what the test reads afterwards is what
            // the proxy installed from the set it was handed back.
            let refresh = Arc::new(CredentialRefresh::answering(
                Arc::new(Credentials::decode(credentials.encode().unwrap()).unwrap()),
                move |_| {
                    seen.fetch_add(1, Ordering::SeqCst);
                    Ok((
                        vec![HeaderInjection::fixed(
                            classify(&scope).unwrap(),
                            "authorization".to_string(),
                            "Bearer refreshed".to_string(),
                        )],
                        Vec::new(),
                    ))
                },
            ));
            let (ctx, _stats, _log, _dir) = relaying_ctx(upstream_ca);
            let ctx = ctx
                .with_shared_credentials(Arc::clone(&credentials))
                .with_refresh(refresh);

            let answer = through_h2_proxy(
                &ctx,
                "grpc.test",
                addr.port(),
                grpc_request(&[]),
                None,
                &trace,
            );
            assert_eq!(
                answer.status, status,
                "the upstream's own status reached the cage"
            );
            let value = credentials.snapshot().injections[0].value().to_string();
            (calls.load(Ordering::SeqCst), value)
        }

        assert_eq!(
            run(StatusCode::UNAUTHORIZED, "grpc.test:*"),
            (1, "Bearer refreshed".to_string()),
            "a 401 from the injection target must re-resolve exactly once"
        );
        assert_eq!(
            run(StatusCode::OK, "grpc.test:*"),
            (0, "Bearer stale".to_string()),
            "a successful response is not a signal about the credential"
        );
        assert_eq!(
            run(StatusCode::UNAUTHORIZED, "other.test:*"),
            (0, "Bearer stale".to_string()),
            "a 401 from a host sbx injects nothing into must not reach the resolver"
        );
    }

    /// A credential given up is noted on the stream that was refused, as on the two HTTP/1.1
    /// planes.
    #[test]
    fn a_401_that_gives_the_credential_up_is_noted_on_its_stream() {
        use crate::sandbox::proxy::{CredentialRefresh, Credentials, HeaderInjection};
        let trace = Arc::new(H2Trace::default());
        let reply = UpstreamReply {
            status: StatusCode::UNAUTHORIZED,
            ..UpstreamReply::grpc("")
        };
        let (addr, upstream_ca) =
            spawn_h2_upstream(1, vec![b"h2".to_vec()], reply, Arc::clone(&trace));
        let holding = || {
            let rule = crate::allowlist::classify("grpc.test:*").unwrap();
            vec![HeaderInjection::fixed(
                rule,
                "authorization",
                "Bearer stale",
            )]
        };
        let credentials = || {
            let floor = crate::sandbox::redact::MIN_LEN_DEFAULT;
            Arc::new(Credentials::new(holding(), Vec::new(), floor, Vec::new()))
        };
        let source = move |_: &[HeaderInjection]| Ok((holding(), Vec::new()));
        let refresh = CredentialRefresh::answering(credentials(), source);
        let (ctx, _stats, log, _dir) = relaying_ctx(upstream_ca);
        let ctx = ctx
            .with_shared_credentials(credentials())
            .with_refresh(Arc::new(refresh));
        let port = addr.port();
        let request = grpc_request(&[]);
        let answer = through_h2_proxy(&ctx, "grpc.test", port, request, None, &trace);
        assert_eq!(answer.status, StatusCode::UNAUTHORIZED);
        drop(crate::sandbox::proxy::events::Settle(ctx.events.clone()));
        let events = log.snapshot(None, None, false).events;
        let noted: Vec<_> = events.iter().map(|e| e.credential_not_renewed).collect();
        assert_eq!(noted, [true], "{events:?}");
    }

    /// One credential state serves a whole h2 stream, as one serves a whole HTTP/1.1 exchange.
    ///
    /// The tripwire scans a stream's head under the state taken when the stream arrived, and the
    /// relay read the state again after the supervisor's check. A re-resolution landing while the
    /// stream waited on that check — a `401` on a sibling stream is the ordinary way — split one
    /// stream across two resolutions: scanned under one, injected and masked under the other, which
    /// is what `Credentials::snapshot` is taken once to rule out, and what the three HTTP/1.1 planes
    /// rule out by taking theirs once.
    ///
    /// The supervisor's resolver installs the new state here, so it lands inside that window.
    #[test]
    fn a_re_resolution_during_the_supervisors_check_does_not_split_the_stream() {
        use crate::allowlist::classify;
        use crate::sandbox::proxy::inject::CredentialSet;
        use crate::sandbox::proxy::{Credentials, HeaderInjection};
        use std::sync::atomic::{AtomicUsize, Ordering};

        let bearer = |value: &str| {
            vec![HeaderInjection::fixed(
                classify("grpc.test:*").unwrap(),
                "authorization".to_string(),
                value.to_string(),
            )]
        };
        let trace = Arc::new(H2Trace::default());
        let (addr, upstream_ca) = spawn_h2_upstream(
            1,
            vec![b"h2".to_vec()],
            UpstreamReply::grpc(""),
            Arc::clone(&trace),
        );
        let credentials = Arc::new(Credentials::new(
            bearer("Bearer admitted"),
            Vec::new(),
            crate::sandbox::redact::MIN_LEN_DEFAULT,
            Vec::new(),
        ));
        let resolved = Arc::new(AtomicUsize::new(0));
        let (installs, count) = (Arc::clone(&credentials), Arc::clone(&resolved));
        let (ctx, _stats, _log, _dir) = relaying_ctx(upstream_ca);
        let ctx = ctx
            .with_shared_credentials(Arc::clone(&credentials))
            .with_resolver(Box::new(move |_| {
                count.fetch_add(1, Ordering::SeqCst);
                installs.replace(CredentialSet {
                    injections: bearer("Bearer re-resolved"),
                    needles: Vec::new(),
                });
                Ok(vec![IpAddr::from([127, 0, 0, 1])])
            }));

        let answer = through_h2_proxy(
            &ctx,
            "grpc.test",
            addr.port(),
            grpc_request(&[]),
            None,
            &trace,
        );
        assert_eq!(
            answer.status,
            StatusCode::OK,
            "the stream was relayed: {}",
            trace.render()
        );
        assert!(
            resolved.load(Ordering::SeqCst) > 0,
            "precondition: the supervisor resolved the host for this stream"
        );
        assert_eq!(
            credentials.snapshot().injections[0].value(),
            "Bearer re-resolved",
            "precondition: the new state was installed while the stream ran"
        );
        let seen = trace.seen_one();
        assert_eq!(
            seen.header("authorization"),
            Some("Bearer admitted"),
            "the stream injects from the state its head was scanned under: {seen:?}"
        );
    }

    /// A late `401` on this plane says nothing about the value in force, as on the two HTTP/1.1
    /// ones: the stream it answers carried the one a re-resolution has replaced since.
    #[test]
    fn a_late_refusal_of_a_replaced_value_asks_for_nothing_on_the_h2_plane() {
        use crate::sandbox::proxy::inject::CredentialSet;
        use crate::sandbox::proxy::{CredentialRefresh, Credentials, HeaderInjection};
        use std::sync::atomic::{AtomicUsize, Ordering};

        let bearer = |value: &str| {
            let rule = crate::allowlist::classify("grpc.test:*").unwrap();
            vec![HeaderInjection::fixed(rule, "authorization", value)]
        };
        let trace = Arc::new(H2Trace::default());
        let refuses = UpstreamReply {
            status: StatusCode::UNAUTHORIZED,
            ..UpstreamReply::grpc("")
        };
        let (addr, upstream_ca) =
            spawn_h2_upstream(1, vec![b"h2".to_vec()], refuses, Arc::clone(&trace));
        let held = || {
            let floor = crate::sandbox::redact::MIN_LEN_DEFAULT;
            Arc::new(Credentials::new(
                bearer("Bearer before"),
                Vec::new(),
                floor,
                Vec::new(),
            ))
        };
        let calls = Arc::new(AtomicUsize::new(0));
        let asked = Arc::clone(&calls);
        let refresh = CredentialRefresh::answering(held(), move |_| {
            asked.fetch_add(1, Ordering::SeqCst);
            Ok((bearer("Bearer refreshed"), Vec::new()))
        });
        let credentials = held();
        let installs = Arc::clone(&credentials);
        let (ctx, _stats, _log, _dir) = relaying_ctx(upstream_ca);
        let ctx = ctx
            .with_shared_credentials(Arc::clone(&credentials))
            .with_refresh(Arc::new(refresh))
            .with_resolver(Box::new(move |_| {
                installs.replace(CredentialSet {
                    injections: bearer("Bearer after"),
                    needles: Vec::new(),
                });
                Ok(vec![IpAddr::from([127, 0, 0, 1])])
            }));

        let request = grpc_request(&[]);
        let answer = through_h2_proxy(&ctx, "grpc.test", addr.port(), request, None, &trace);
        assert_eq!(answer.status, StatusCode::UNAUTHORIZED);
        let carried = trace.seen_one();
        assert_eq!(carried.header("authorization"), Some("Bearer before"));
        assert_eq!(calls.load(Ordering::SeqCst), 0, "nothing to ask about");
        let set = credentials.snapshot();
        assert_eq!(set.injections[0].value(), "Bearer after");
    }

    /// Two streams of one tunnel that carry different values of the same credential do not share
    /// an upstream connection, a re-resolution between them notwithstanding.
    ///
    /// Positions are equal across a re-resolution, so a pool keyed by injection positions alone
    /// offers the connection that carried the old value to the stream carrying the new one. A
    /// generation read apart from the stream's snapshot does no better: the supervisor's resolver
    /// installs the new state during the first stream's check, after its snapshot, and a generation
    /// read then is the one the second stream reads too.
    #[test]
    fn streams_carrying_two_values_of_one_credential_do_not_share_an_upstream() {
        use crate::allowlist::classify;
        use crate::sandbox::proxy::inject::CredentialSet;
        use crate::sandbox::proxy::{Credentials, HeaderInjection};
        use std::sync::atomic::{AtomicBool, Ordering};

        let bearer = |value: &str| {
            vec![HeaderInjection::fixed(
                classify("grpc.test:*").unwrap(),
                "authorization".to_string(),
                value.to_string(),
            )]
        };
        let trace = Arc::new(H2Trace::default());
        let (addr, upstream_ca) = spawn_h2_upstream(
            2,
            vec![b"h2".to_vec()],
            UpstreamReply::grpc(""),
            Arc::clone(&trace),
        );
        let credentials = Arc::new(Credentials::new(
            bearer("Bearer before"),
            Vec::new(),
            crate::sandbox::redact::MIN_LEN_DEFAULT,
            Vec::new(),
        ));
        let (installs, first) = (Arc::clone(&credentials), AtomicBool::new(true));
        let (ctx, _stats, _log, _dir) = relaying_ctx(upstream_ca);
        let ctx = ctx
            .with_shared_credentials(Arc::clone(&credentials))
            .with_resolver(Box::new(move |_| {
                if first.swap(false, Ordering::SeqCst) {
                    installs.replace(CredentialSet {
                        injections: bearer("Bearer after"),
                        needles: Vec::new(),
                    });
                }
                Ok(vec![IpAddr::from([127, 0, 0, 1])])
            }));

        let answers = through_h2_proxy_streams(
            &ctx,
            "grpc.test",
            addr.port(),
            vec![(grpc_request(&[]), None), (grpc_request(&[]), None)],
            &trace,
        );
        assert!(
            answers.iter().all(|a| a.status == StatusCode::OK),
            "both streams were relayed: {}",
            trace.render()
        );
        let carried: Vec<Option<String>> = trace
            .seen
            .lock()
            .unwrap()
            .iter()
            .map(|s| s.header("authorization").map(str::to_string))
            .collect();
        assert_eq!(
            carried,
            vec![
                Some("Bearer before".to_string()),
                Some("Bearer after".to_string())
            ],
            "precondition: the streams carry the two values"
        );
        assert_eq!(
            trace.upstream_tcp.load(Ordering::Relaxed),
            2,
            "a connection that carried one value is not offered to a stream carrying another"
        );
    }

    /// A request's trailers are held to its head's tripwire: a secret in them never reaches the
    /// upstream, and the request is refused as one carrying the secret in its head is.
    ///
    /// Trailers are a field section like the head, delivered whole, so the reason the body goes
    /// unscanned does not reach them; and the HTTP/1.1 planes forward none at all, which left this
    /// plane's trailers the one field section of a request that crossed sbx unscanned.
    ///
    /// The clean arm passes on the code before the scan too. It is there so the scan stays a
    /// tripwire: dropping every request trailer would also keep the secret in, and would break the
    /// forwarding of the ones that carry none.
    #[test]
    fn a_secret_in_a_requests_trailers_never_reaches_the_upstream() {
        use crate::sandbox::proxy::{Credentials, HeaderInjection};

        const SECRET: &str = "sk-live-carried-in-a-trailer";
        let run = |name: &'static str, value: &'static str| {
            let trace = Arc::new(H2Trace::default());
            let (addr, upstream_ca) = spawn_h2_upstream(
                1,
                vec![b"h2".to_vec()],
                UpstreamReply::grpc(""),
                Arc::clone(&trace),
            );
            let (ctx, stats, log, _dir) = relaying_ctx(upstream_ca);
            let injected = HeaderInjection::fixed(
                crate::allowlist::classify("grpc.test:*").unwrap(),
                "x-api-key".to_string(),
                "sbx-issued".to_string(),
            );
            let ctx = ctx.with_shared_credentials(Arc::new(Credentials::new(
                vec![injected],
                vec![SecretNeedle::named("declared", SECRET.as_bytes().to_vec())],
                crate::sandbox::redact::MIN_LEN_DEFAULT,
                Vec::new(),
            )));
            let mut trailers = http::HeaderMap::new();
            trailers.insert(name, value.parse().unwrap());
            // The cage's own copy of the header sbx injects.
            trailers.insert("x-api-key", "the-cages".parse().unwrap());
            let answer = through_h2_proxy_sending(
                &ctx,
                "grpc.test",
                addr.port(),
                vec![Outgoing {
                    request: grpc_request(&[]),
                    body: None,
                    trailers: Some(trailers),
                }],
                &trace,
            )
            .remove(0);
            ctx.events.as_ref().unwrap().flush();
            let seen = trace.seen.lock().unwrap().clone();
            let events: Vec<(LogVerdict, String)> = log
                .snapshot(None, None, false)
                .events
                .iter()
                .map(|e| (e.verdict, e.reason.clone()))
                .collect();
            let counts = stats
                .snapshot()
                .get("grpc.test")
                .copied()
                .unwrap_or_default();
            (answer, seen, events, counts)
        };

        let (answer, seen, events, counts) = run("x-carried", SECRET);
        assert!(
            seen.iter()
                .all(|s| s.trailers.iter().all(|(_, v)| !v.contains(SECRET))),
            "a trailer carrying a declared secret must never reach the upstream: {seen:?}"
        );
        assert_eq!(
            (answer.status, answer.header("x-sbx-egress-reason")),
            (StatusCode::FORBIDDEN, Some("outbound-secret")),
            "refused as the head's tripwire refuses"
        );
        assert_eq!(
            events,
            vec![
                (LogVerdict::Allow, "allowed".to_string()),
                (LogVerdict::Blocked, "outbound-secret".to_string()),
            ],
            "recorded beside the allow its upstream connection already counted"
        );
        assert_eq!(
            counts,
            Counts {
                allow: 1,
                ..Default::default()
            },
            "one stream, counted once"
        );

        let (answer, seen, _, _) = run("x-checksum", "abc123");
        assert_eq!(answer.status, StatusCode::OK, "a clean trailer is relayed");
        assert_eq!(
            seen.iter().map(|s| s.trailers.clone()).collect::<Vec<_>>(),
            vec![vec![("x-checksum".to_string(), "abc123".to_string())]],
            "and reaches the upstream, without the cage's copy of an injected header"
        );
    }

    /// The live state of a proxy whose one declared credential, for `grpc.test`, is `value`.
    fn holding(value: &str) -> Arc<Credentials> {
        let set = declared(value);
        Arc::new(Credentials::new(
            set.injections,
            set.needles,
            crate::sandbox::redact::MIN_LEN_DEFAULT,
            Vec::new(),
        ))
    }

    /// What a re-resolution of [`holding`]'s credential to `value` installs.
    fn declared(value: &str) -> CredentialSet {
        CredentialSet {
            injections: vec![crate::sandbox::proxy::HeaderInjection::fixed(
                crate::allowlist::classify("grpc.test:*").unwrap(),
                "authorization",
                format!("Bearer {value}"),
            )],
            needles: vec![SecretNeedle::named("declared", value.as_bytes().to_vec())],
        }
    }

    /// The authority decides where a request goes, and a `host` beside it that says otherwise goes
    /// nowhere: a server that reads `host` first would serve the site it names, under the verdict
    /// given for another.
    #[test]
    fn a_host_beside_the_authority_is_not_forwarded() {
        let trace = Arc::new(H2Trace::default());
        let alpn = vec![b"h2".to_vec()];
        let reply = UpstreamReply::grpc("pong");
        let (addr, upstream_ca) = spawn_h2_upstream(1, alpn, reply, Arc::clone(&trace));
        let (ctx, _stats, _log, _dir) = relaying_ctx(upstream_ca);
        let call = grpc_request(&[("host", "other.test")]);
        let answer = through_h2_proxy(&ctx, "grpc.test", addr.port(), call, None, &trace);
        assert_eq!(answer.status, StatusCode::OK);
        let seen = trace.seen_one();
        assert_eq!((&*seen.authority, seen.header("host")), ("grpc.test", None));
    }

    /// A client that holds its body back until it is told to go on is told once its request is
    /// permitted and on its way, and the upstream is not asked the same question. One that said
    /// nothing of the kind hears only the answer.
    #[test]
    fn a_client_that_waits_to_be_told_to_go_on_is_told() {
        for (expects, told) in [
            (Some("100-continue"), Some(StatusCode::CONTINUE)),
            (Some("100-Continue"), Some(StatusCode::CONTINUE)),
            (Some("something-else"), None),
            (None, None),
        ] {
            let trace = Arc::new(H2Trace::default());
            let alpn = vec![b"h2".to_vec()];
            let (addr, upstream_ca) =
                spawn_h2_upstream(1, alpn, UpstreamReply::grpc("pong"), Arc::clone(&trace));
            let (ctx, _stats, _log, _dir) = relaying_ctx(upstream_ca);
            let extra: Vec<_> = expects.iter().map(|value| ("expect", *value)).collect();
            let (interim, status) = holding_the_h2_stream_of(
                grpc_request(&extra),
                &ctx,
                addr.port(),
                65_535,
                |mut answer, mut body, _driven| async move {
                    if told.is_none() {
                        body.send_data(Bytes::from_static(b"ping"), true).unwrap();
                    }
                    let interim = std::future::poll_fn(|cx| answer.poll_informational(cx)).await;
                    if told.is_some() {
                        body.send_data(Bytes::from_static(b"ping"), true).unwrap();
                    }
                    (interim, answer.await.unwrap().status())
                },
            );
            let interim = interim.map(|told| told.unwrap().status());
            assert_eq!((interim, status), (told, StatusCode::OK), "{expects:?}");
            let seen = trace.seen.lock().unwrap();
            assert_eq!(seen.len(), 1, "{expects:?}");
            assert!(
                !seen[0].headers.iter().any(|(name, _)| name == "expect"),
                "{expects:?}"
            );
        }
    }

    /// A stream past the cap is recorded as a request refused before it is decided is: with its
    /// query, and without a method where the one it wrote is the log's name for a WebSocket.
    #[test]
    fn a_stream_past_the_cap_is_recorded_under_what_it_asked_for() {
        use crate::sandbox::control::{LOG_RING_CAP, LogRing};
        let log = Arc::new(LogRing::new(LOG_RING_CAP));
        let ca = Arc::new(super::super::Ca::ephemeral().unwrap());
        let ctx = ProxyCtx::new(ca, EgressPolicy::default())
            .unwrap()
            .with_events(crate::sandbox::proxy::events::for_log(log.clone(), None))
            .unwrap();
        for method in ["POST", "WS"] {
            let req = Request::builder()
                .method(method)
                .uri("https://grpc.test/pkg.Svc/Method?a=1")
                .body(())
                .unwrap();
            log_excess(&req, "grpc.test", 443, &ctx);
        }
        drop(crate::sandbox::proxy::events::Settle(ctx.events.clone()));
        let events = log.snapshot(None, None, false).events;
        let recorded: Vec<_> = events
            .iter()
            .map(|e| (e.method.as_deref(), e.path.as_deref(), e.reason.as_str()))
            .collect();
        let target = Some("/pkg.Svc/Method?a=1");
        assert_eq!(
            recorded,
            [
                (Some("POST"), target, "http2-stream-cap"),
                (None, target, "http2-stream-cap"),
            ]
        );
    }

    /// A request's trailers are held to the values declared by the time they come, and not only to
    /// those its head was scanned for: a stream can run for hours between the two. Here the second
    /// value is installed by the supervisor's resolver, after the head was scanned.
    #[test]
    fn a_requests_trailers_are_searched_for_a_value_declared_since_its_head() {
        for carried in ["declared-value-1", "declared-value-2"] {
            let trace = Arc::new(H2Trace::default());
            let alpn = vec![b"h2".to_vec()];
            let (addr, upstream_ca) =
                spawn_h2_upstream(1, alpn, UpstreamReply::grpc(""), Arc::clone(&trace));
            let live = holding("declared-value-1");
            let installs = Arc::clone(&live);
            let (ctx, _stats, _log, _dir) = relaying_ctx(upstream_ca);
            let ctx = ctx
                .with_shared_credentials(live)
                .with_resolver(Box::new(move |_| {
                    installs.replace(declared("declared-value-2"));
                    Ok(vec![IpAddr::from([127, 0, 0, 1])])
                }));
            let mut trailers = http::HeaderMap::new();
            trailers.insert("x-carried", carried.parse().unwrap());
            let sent = Outgoing {
                request: grpc_request(&[]),
                body: None,
                trailers: Some(trailers),
            };
            let answer =
                through_h2_proxy_sending(&ctx, "grpc.test", addr.port(), vec![sent], &trace)
                    .remove(0);
            assert_eq!(
                (answer.status, answer.header("x-sbx-egress-reason")),
                (StatusCode::FORBIDDEN, Some("outbound-secret")),
                "{carried}"
            );
        }
    }

    /// A response is masked against the values declared by the time each part of it comes: its
    /// head, each frame and its trailers. The credential is replaced before each of them, by the
    /// server, which then sends back every value so far, and goes on once the client has what it
    /// sent.
    #[test]
    fn each_part_of_a_response_is_masked_against_the_values_declared_since() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let live = holding("declared-value-1");
        let installs = Arc::clone(&live);
        let had = Arc::new(AtomicUsize::new(0));
        let received = Arc::clone(&had);
        let (addr, upstream_ca) = spawn_h2_upstream_answering(65_535, move |_, mut respond| {
            let next = move |n: usize| {
                installs.replace(declared(&format!("declared-value-{n}")));
                let so_far: Vec<String> = (1..=n).map(|n| format!("declared-value-{n}")).collect();
                so_far.join(" ")
            };
            let had = async move |parts: usize| {
                while received.load(Ordering::SeqCst) < parts {
                    tokio::time::sleep(std::time::Duration::from_millis(1)).await;
                }
            };
            async move {
                let head = Response::builder()
                    .header("x-echo", next(2))
                    .body(())
                    .unwrap();
                let mut body = respond.send_response(head, false).unwrap();
                had(1).await;
                body.send_data(Bytes::from(next(3)), false).unwrap();
                had(2).await;
                let mut trailers = http::HeaderMap::new();
                trailers.insert("x-echoed", next(4).parse().unwrap());
                body.send_trailers(trailers).unwrap();
            }
        });
        let (ctx, _stats, _log, _dir) = relaying_ctx(upstream_ca);
        let ctx = ctx.with_shared_credentials(live);
        let (head, body, trailers) =
            holding_an_h2_stream(&ctx, addr.port(), |answer, mut sent, _driven| async move {
                sent.send_data(Bytes::new(), true).unwrap();
                let (head, mut body) = answer.await.unwrap().into_parts();
                had.fetch_add(1, Ordering::SeqCst);
                let mut got = Vec::new();
                while let Some(frame) = body.data().await {
                    got.extend_from_slice(&frame.unwrap());
                    had.fetch_add(1, Ordering::SeqCst);
                }
                (head.headers, got, body.trailers().await.unwrap().unwrap())
            });
        let masked = |n: usize| vec!["*".repeat("declared-value-1".len()); n].join(" ");
        assert_eq!(head["x-echo"], masked(2).as_str());
        assert_eq!(String::from_utf8_lossy(&body), masked(3));
        assert_eq!(trailers["x-echoed"], masked(4).as_str());
    }

    /// The strip has to cover the *spellings* of the injected header, not just its name, and this
    /// plane did not: it compared names case-insensitively where the other three fold `_` onto `-`
    /// as well. HTTP/2 names are lowercase already, so case was never what that rule was for —
    /// `_` was. A server that folds `x_api_key` onto `x-api-key`, which is why the rule exists at
    /// all, received the caller's spelling sitting beside sbx's.
    ///
    /// Read from what the upstream got: two headers arrived, one of them the caller's.
    #[test]
    fn an_alternate_spelling_of_the_injected_header_is_stripped_like_the_plain_one() {
        use crate::allowlist::classify;
        use crate::sandbox::proxy::HeaderInjection;

        let trace = Arc::new(H2Trace::default());
        let (addr, upstream_ca) = spawn_h2_upstream(
            1,
            vec![b"h2".to_vec()],
            UpstreamReply::grpc("PONG"),
            Arc::clone(&trace),
        );
        let (ctx, _stats, _log, _dir) = relaying_ctx(upstream_ca);
        let ctx = ctx.with_injections(vec![HeaderInjection::fixed(
            classify("grpc.test:*").unwrap(),
            "x-api-key".to_string(),
            "sbx-issued".to_string(),
        )]);

        let answer = through_h2_proxy(
            &ctx,
            "grpc.test",
            addr.port(),
            grpc_request(&[
                ("x-api-key", "client-plain"),
                ("x_api_key", "client-underscored"),
            ]),
            None,
            &trace,
        );
        assert_eq!(answer.status, StatusCode::OK, "the stream was relayed");

        let seen = trace.seen_one();
        let credentials: Vec<&(String, String)> = seen
            .headers
            .iter()
            .filter(|(n, _)| n == "x-api-key" || n == "x_api_key")
            .collect();
        assert_eq!(
            credentials.len(),
            1,
            "one credential header reaches the upstream, whatever the caller spelled: {seen:?}"
        );
        assert_eq!(
            (credentials[0].0.as_str(), credentials[0].1.as_str()),
            ("x-api-key", "sbx-issued")
        );
        assert!(
            !seen.headers.iter().any(|(_, v)| v.starts_with("client-")),
            "neither spelling's value survives: {seen:?}"
        );
    }

    /// The response-side leak backstop, end to end: a host an injection targets reflects the
    /// credential back in a header, in the DATA, and in a trailer, and all three reach the cage
    /// masked. The three sinks are separate code paths, which the header-masking helper exercised
    /// in isolation would not show, and a response body is masked frame by frame as it streams.
    #[test]
    fn a_secret_reflected_in_a_header_body_or_trailer_is_masked_before_it_re_enters_the_cage() {
        use crate::allowlist::classify;
        use crate::sandbox::proxy::HeaderInjection;

        let trace = Arc::new(H2Trace::default());
        let (addr, upstream_ca) = spawn_h2_upstream(
            1,
            vec![b"h2".to_vec()],
            UpstreamReply {
                answers: true,
                status: StatusCode::OK,
                headers: vec![
                    ("content-type".into(), "application/grpc".into()),
                    ("x-echo".into(), "before-topsecret-after".into()),
                    ("x-clean".into(), "nothing to see".into()),
                ],
                body: b"msg:topsecret;".to_vec(),
                trailers: vec![
                    ("grpc-status".into(), "0".into()),
                    ("x-echoed".into(), "topsecret".into()),
                ],
                pushes: 0,
            },
            Arc::clone(&trace),
        );
        let (ctx, _stats, _log, _dir) = relaying_ctx(upstream_ca);
        let ctx = ctx
            .with_injections(vec![HeaderInjection::fixed(
                classify("grpc.test:*").unwrap(),
                "authorization".to_string(),
                "Bearer topsecret".to_string(),
            )])
            .with_redactions(vec![SecretNeedle::named(
                "test-secret",
                b"topsecret".to_vec(),
            )]);

        let answer = through_h2_proxy(
            &ctx,
            "grpc.test",
            addr.port(),
            grpc_request(&[]),
            None,
            &trace,
        );

        assert_eq!(answer.status, StatusCode::OK);
        // Masked in place and at equal length, so every byte count the caller sees stays true.
        assert_eq!(answer.header("x-echo"), Some("before-*********-after"));
        assert_eq!(answer.text(), "msg:*********;");
        assert_eq!(answer.trailer("x-echoed"), Some("*********"));
        // ...and only the secret: the rest of the response is untouched.
        assert_eq!(answer.header("x-clean"), Some("nothing to see"));
        assert_eq!(answer.trailer("grpc-status"), Some("0"));
        // The upstream did receive the real credential — the masking is on the way back, not a
        // failure to inject.
        assert_eq!(
            trace.seen_one().header("authorization"),
            Some("Bearer topsecret")
        );
    }

    /// A message its head ends is relayed as one, both ways. A gRPC server refuses a call at once
    /// with a head that carries the status and ends the stream; ended by an empty DATA frame
    /// instead, the same head reaches a gRPC client as a response whose trailers are missing, and
    /// the status it carries is never read. A message with a body keeps its head apart from its end.
    #[test]
    fn a_message_its_head_ends_is_relayed_as_one() {
        for bare in [true, false] {
            let trace = Arc::new(H2Trace::default());
            let mut reply = UpstreamReply::grpc(if bare { "" } else { "PONG" });
            if bare {
                reply.headers.push(("grpc-status".into(), "5".into()));
                reply.trailers.clear();
            }
            let (addr, upstream_ca) =
                spawn_h2_upstream(1, vec![b"h2".to_vec()], reply, Arc::clone(&trace));
            let (ctx, _stats, _log, _dir) = relaying_ctx(upstream_ca);
            let answer = through_h2_proxy(
                &ctx,
                "grpc.test",
                addr.port(),
                grpc_request(&[]),
                (!bare).then(|| b"PING".to_vec()),
                &trace,
            );
            let status = if bare {
                answer.header("grpc-status")
            } else {
                answer.trailer("grpc-status")
            };
            assert_eq!(status, Some(if bare { "5" } else { "0" }));
            assert_eq!(
                (trace.seen_one().head_only, answer.head_only),
                (bare, bare),
                "the request, then the response"
            );
        }
    }

    /// The header sbx names its own refusals by is dropped from what an upstream sends, in the head
    /// and in the trailers, whether or not the response is masked: the two relays end a body
    /// apart, and each holds its trailers to the strip the head passed.
    #[test]
    fn an_upstreams_own_refusal_reason_reaches_the_cage_in_neither_head_nor_trailers() {
        use crate::allowlist::classify;
        use crate::sandbox::proxy::HeaderInjection;

        for masked in [false, true] {
            let trace = Arc::new(H2Trace::default());
            let (addr, upstream_ca) = spawn_h2_upstream(
                1,
                vec![b"h2".to_vec()],
                UpstreamReply {
                    status: StatusCode::FORBIDDEN,
                    headers: vec![("x-sbx-egress-reason".into(), "denied-default".into())],
                    trailers: vec![
                        ("grpc-status".into(), "7".into()),
                        ("x-sbx-egress-reason".into(), "denied-default".into()),
                    ],
                    ..UpstreamReply::grpc("mine")
                },
                Arc::clone(&trace),
            );
            let (ctx, _stats, _log, _dir) = relaying_ctx(upstream_ca);
            let ctx = match masked {
                false => ctx,
                true => ctx
                    .with_injections(vec![HeaderInjection::fixed(
                        classify("grpc.test:*").unwrap(),
                        "authorization".to_string(),
                        "Bearer topsecret".to_string(),
                    )])
                    .with_redactions(vec![SecretNeedle::named(
                        "test-secret",
                        b"topsecret".to_vec(),
                    )]),
            };
            let answer = through_h2_proxy(
                &ctx,
                "grpc.test",
                addr.port(),
                grpc_request(&[]),
                None,
                &trace,
            );
            assert_eq!(answer.status, StatusCode::FORBIDDEN, "masked: {masked}");
            assert_eq!(answer.trailer("grpc-status"), Some("7"), "masked: {masked}");
            assert_eq!(
                (
                    answer.header("x-sbx-egress-reason"),
                    answer.trailer("x-sbx-egress-reason")
                ),
                (None, None),
                "masked: {masked}"
            );
        }
    }

    /// The certificate a test upstream answers with.
    #[derive(Clone, Copy)]
    enum Presents {
        /// The one for its name, by the authority the proxy trusts.
        ItsOwn,
        /// The one for its name, by an authority the proxy does not know.
        AnUnknownAuthority,
        /// One the trusted authority signed for another name.
        AnotherName,
    }

    /// One stream whose upstream cannot be opened, driven for real: what the client was told (status
    /// and reason token) and what was recorded (the log events, and the allow count). `alpn` is what
    /// the test upstream offers, `presents` which certificate it answers with, and
    /// `listening` whether anything is behind the port at all.
    fn refused_upstream(
        alpn: Vec<Vec<u8>>,
        presents: Presents,
        listening: bool,
    ) -> (
        StatusCode,
        String,
        Vec<(crate::sandbox::control::LogVerdict, String)>,
        u64,
        Arc<H2Trace>,
    ) {
        let trace = Arc::new(H2Trace::default());
        // Held until the answer is read, so no other test listens at the port in the meantime.
        let (_refusing, port, upstream_ca) = match listening {
            true => {
                let ca = super::super::Ca::ephemeral().unwrap();
                let name = match presents {
                    Presents::AnotherName => "other.test",
                    Presents::ItsOwn | Presents::AnUnknownAuthority => "grpc.test",
                };
                let mut cfg = super::super::ca::server_tls_for(&ca, name);
                cfg.alpn_protocols = alpn;
                let reply = UpstreamReply::grpc("PONG");
                let addr = spawn_h2_upstream_under(cfg, 1, reply, Arc::clone(&trace));
                (None, addr.port(), ca.ca_cert_der())
            }
            false => {
                let (held, port) = crate::testutil::refusing_port();
                let ca = super::super::Ca::ephemeral().unwrap();
                (Some(held), port, ca.ca_cert_der())
            }
        };
        let trusted_ca = match presents {
            Presents::ItsOwn | Presents::AnotherName => upstream_ca,
            // A different CA entirely: the upstream's certificate is real, just not one this
            // proxy has any reason to accept.
            Presents::AnUnknownAuthority => super::super::Ca::ephemeral().unwrap().ca_cert_der(),
        };
        let (ctx, stats, log, _dir) = relaying_ctx(trusted_ca);

        let answer = through_h2_proxy(&ctx, "grpc.test", port, grpc_request(&[]), None, &trace);
        let events = log
            .snapshot(None, None, false)
            .events
            .into_iter()
            .map(|e| (e.verdict, e.reason))
            .collect();
        let allow = stats
            .snapshot()
            .get("grpc.test")
            .copied()
            .unwrap_or_default()
            .allow;
        (
            answer.status,
            answer
                .header("x-sbx-egress-reason")
                .unwrap_or_default()
                .to_string(),
            events,
            allow,
            trace,
        )
    }

    /// A stream that policy allowed but that never reached its host must leave a trace. The allow
    /// is recorded only when the upstream is up, so a refusal that answered the client without
    /// logging would leave none, and the one thing a reader could look for would be absent. Each of
    /// the five failures surfaces exactly once, as an `error` carrying its own reason.
    ///
    /// The two HTTP/2 ones are the reason this matters beyond bookkeeping. A peer that will not
    /// speak `h2` is a working, correctly certified server that simply does not do gRPC, and it can
    /// say so in two places — by refusing the ALPN outright (a `no_application_protocol` alert
    /// during the handshake) or by ignoring ALPN and negotiating nothing. Both are the same fact
    /// about the upstream, and both say so; reporting the first as a rejected certificate would
    /// point the reader at the one thing that is not wrong.
    #[test]
    fn each_way_an_h2_upstream_can_fail_to_open_is_answered_and_recorded_as_itself() {
        use crate::sandbox::control::LogVerdict;
        use std::sync::atomic::Ordering;

        for (case, alpn, presents, listening, expected, reached_tcp) in [
            (
                "nothing is listening",
                vec![b"h2".to_vec()],
                Presents::ItsOwn,
                false,
                "upstream-unreachable",
                0,
            ),
            (
                "the certificate is not one this proxy trusts",
                vec![b"h2".to_vec()],
                Presents::AnUnknownAuthority,
                true,
                "upstream-cert-rejected",
                1,
            ),
            (
                "the certificate is for another name",
                vec![b"h2".to_vec()],
                Presents::AnotherName,
                true,
                "upstream-cert-rejected",
                1,
            ),
            (
                "the upstream refuses the ALPN offer",
                vec![b"http/1.1".to_vec()],
                Presents::ItsOwn,
                true,
                "upstream-http2-unsupported",
                1,
            ),
            (
                "the upstream ignores ALPN and negotiates nothing",
                vec![],
                Presents::ItsOwn,
                true,
                "upstream-http2-unsupported",
                1,
            ),
        ] {
            let (status, reason, events, allow, trace) =
                refused_upstream(alpn, presents, listening);
            assert_eq!(status, StatusCode::BAD_GATEWAY, "{case}");
            assert_eq!(reason, expected, "what the client is told when {case}");
            assert_eq!(
                events,
                vec![(LogVerdict::Error, expected.to_string())],
                "one error line, carrying the same reason, when {case}"
            );
            assert_eq!(
                allow, 0,
                "a stream that never reached its host is not an allow ({case})"
            );
            // The reason token alone would still read right if the failure happened somewhere else
            // entirely, so pin where each case actually got to.
            assert_eq!(
                trace.upstream_tcp.load(Ordering::Relaxed),
                reached_tcp,
                "where the exchange reached when {case} — {}",
                trace.render()
            );
        }
    }

    /// The other side of the same coin: an upstream that is reached, takes the call, and then goes
    /// away without answering. The allow is already recorded by then, so this stream reads as an
    /// allow whose status never arrived with an `upstream-closed` beside it — the shape the
    /// HTTP/1.1 path leaves for the same event, and the reason that keeps "reached and then lost"
    /// apart from "never reached". Answering `upstream-unreachable` would say the connection was
    /// never made when it plainly was.
    #[test]
    fn an_upstream_that_takes_the_call_and_goes_away_is_reported_as_closed_not_unreachable() {
        use crate::sandbox::control::LogVerdict;

        let trace = Arc::new(H2Trace::default());
        let (addr, upstream_ca) = spawn_h2_upstream(
            1,
            vec![b"h2".to_vec()],
            UpstreamReply::silence(),
            Arc::clone(&trace),
        );
        let (ctx, stats, log, _dir) = relaying_ctx(upstream_ca);

        let answer = through_h2_proxy(
            &ctx,
            "grpc.test",
            addr.port(),
            grpc_request(&[]),
            None,
            &trace,
        );
        assert_eq!(answer.status, StatusCode::BAD_GATEWAY);
        assert_eq!(
            answer.header("x-sbx-egress-reason"),
            Some("upstream-closed")
        );
        assert_eq!(
            trace.seen.lock().unwrap().len(),
            1,
            "the request did reach the upstream: {}",
            trace.render()
        );

        // The allow stands, because the request was forwarded; what never came is its status.
        ctx.events.as_ref().unwrap().flush();
        assert_eq!(stats.snapshot()["grpc.test"].allow, 1);
        let events: Vec<(LogVerdict, String, Option<u16>)> = log
            .snapshot(None, None, false)
            .events
            .into_iter()
            .map(|e| (e.verdict, e.reason, e.status))
            .collect();
        assert_eq!(
            events,
            vec![
                (LogVerdict::Allow, "allowed".to_string(), None),
                (LogVerdict::Error, "upstream-closed".to_string(), None),
            ]
        );
    }

    /// The upstream leg refuses server push, so an allowlisted host cannot make the supervisor hold
    /// state it never asked for.
    ///
    /// h2 sends no `SETTINGS_ENABLE_PUSH` of its own and its default is on, so this leg advertised
    /// push enabled with no concurrency budget beside it. Nothing here drains
    /// `ResponseFuture::push_promises`, so every PUSH_PROMISE a compromised (or attacker-owned,
    /// wildcard-matched) gRPC host emitted on a long-lived server-streaming call reserved a stream
    /// and retained its decoded head — up to the whole 64 KiB `MAX_HEADER_LIST`, from a handful of
    /// HPACK indexed bytes on the wire — for the life of the tunnel. It grows in the sbx supervisor,
    /// which holds the CA key and every other connection's state and sits outside the cage's cgroup.
    ///
    /// Asserted from the upstream's own h2 stack: it is the peer's SETTINGS that decides whether a
    /// push may be sent at all, so a refusal there is proof the proxy advertised the setting.
    #[test]
    fn the_upstream_leg_refuses_a_server_push_it_would_otherwise_have_to_hold() {
        use std::sync::atomic::Ordering;

        let trace = Arc::new(H2Trace::default());
        let (addr, upstream_ca) = spawn_h2_upstream(
            1,
            vec![b"h2".to_vec()],
            UpstreamReply {
                pushes: 3,
                ..UpstreamReply::grpc("PONG")
            },
            Arc::clone(&trace),
        );
        let (ctx, _stats, _log, _dir) = relaying_ctx(upstream_ca);

        let answer = through_h2_proxy(
            &ctx,
            "grpc.test",
            addr.port(),
            grpc_request(&[]),
            None,
            &trace,
        );

        assert_eq!(
            answer.status,
            StatusCode::OK,
            "the ordinary answer still crosses: {}",
            trace.render()
        );
        assert_eq!(
            (
                trace.pushes_accepted.load(Ordering::Relaxed),
                trace.pushes_refused.load(Ordering::Relaxed),
            ),
            (0, 3),
            "every push the upstream offered must be refused before it reaches the host"
        );
    }

    /// An established h2 tunnel carrying **no stream** is let go on the launch's idle bound.
    ///
    /// `serve` retires the per-socket timeouts when it hands the stream to tokio, and bounds only
    /// the TLS accept and the h2 handshake after that. The no-overall-deadline choice documented
    /// beside them is about a *stream* that may legitimately be long-lived; it says nothing about a
    /// connection with nothing on it, which takes the bound the HTTP/1.1 tunnel puts on the gap
    /// between two requests, the same `ctx.idle`. Without it a cage could complete
    /// `max_connections` tunnels, send nothing further, and pin every host handler thread — with
    /// `ctx.conns` stuck at its ceiling, so ordinary egress to every other allowed host would be
    /// answered `503 connection-cap` with no timeout that could ever recover it.
    ///
    /// The bound is the assertion: with none, the accept loop never returns and the join below
    /// elapses.
    #[test]
    fn an_h2_tunnel_carrying_no_stream_is_let_go_on_the_idle_bound() {
        use crate::allowlist::classify;
        use std::time::Duration;

        let ctx = ProxyCtx::new(
            Arc::new(super::super::Ca::ephemeral().unwrap()),
            EgressPolicy::new(vec![classify("grpc.test:*").unwrap()], vec![])
                .with_idle_timeout(Some(Duration::from_millis(200))),
        )
        .unwrap();

        runtime().unwrap().block_on(async {
            let (near, far) = tokio::io::duplex(16 * 1024);
            // The cage's leg: complete the preface, then send nothing ever again. The request
            // handle is held for the whole exchange, so nothing closes this side — which is the
            // whole point: the connection is alive, idle, and abandoned.
            let client = async {
                let (keep_open, conn) = h2::client::handshake(near).await.unwrap();
                let _ = conn.await;
                let told = keep_open.ready().await.expect_err("the tunnel ended");
                assert!(
                    told.is_go_away() && told.reason() == Some(h2::Reason::NO_ERROR),
                    "the program is told the tunnel ends, and that nothing is wrong: {told:?}"
                );
            };
            let who = super::super::Who::nobody();
            let proxy = tunnelled(far, &ctx, &who, "grpc.test", 443);
            tokio::time::timeout(Duration::from_secs(10), async {
                tokio::join!(proxy, client)
            })
            .await
            .expect(
                "an h2 tunnel carrying no stream must be let go on the idle bound; held, it \
                 pins its host thread and its connection slot for the life of the launch",
            );
        });
    }

    /// A program that reads nothing acknowledges no end: its tunnel is closed on it all the same.
    #[test]
    fn an_h2_tunnel_whose_program_reads_nothing_is_still_let_go() {
        use std::time::Duration;
        let policy = EgressPolicy::new(vec![], vec![]);
        let policy = policy.with_idle_timeout(Some(Duration::from_millis(50)));
        let ca = Arc::new(super::super::Ca::ephemeral().unwrap());
        let ctx = ProxyCtx::new(ca, policy).unwrap();
        runtime().unwrap().block_on(async {
            let (mut near, far) = tokio::io::duplex(16 * 1024);
            // The opening of a connection and its empty SETTINGS, then silence.
            let opening = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\0\0\0\x04\0\0\0\0\0";
            near.write_all(opening).await.unwrap();
            let who = super::super::Who::nobody();
            let ended = tunnelled(far, &ctx, &who, "grpc.test", 443);
            tokio::time::timeout(Duration::from_secs(20), ended)
                .await
                .expect("a tunnel whose end is not acknowledged is closed on its program");
            drop(near);
        });
    }

    /// The first frame of `kind` that `from` sends, the ones before it carried to `to`. Empty when
    /// `from` ends without one.
    async fn carried_up_to(
        kind: u8,
        from: &mut (impl tokio::io::AsyncRead + Unpin),
        to: &mut (impl tokio::io::AsyncWrite + Unpin),
    ) -> Vec<u8> {
        loop {
            let mut frame = vec![0; 9];
            if from.read_exact(&mut frame).await.is_err() {
                return Vec::new();
            }
            let length = u32::from_be_bytes([0, frame[0], frame[1], frame[2]]) as usize;
            frame.resize(9 + length, 0);
            from.read_exact(&mut frame[9..]).await.unwrap();
            if frame[3] == kind {
                return frame;
            }
            to.write_all(&frame).await.unwrap();
        }
    }

    /// A call the program sent before it read that its idle tunnel ends is answered: the end is
    /// held back here until the call has reached the proxy.
    #[test]
    fn a_call_that_crosses_the_end_of_an_idle_tunnel_is_answered() {
        const HEADERS: u8 = 1;
        const GO_AWAY: u8 = 7;
        let (addr, upstream_ca) =
            spawn_h2_upstream_answering(65_535, |_body, mut respond| async move {
                let _ = respond.send_response(Response::new(()), true);
            });
        let allowed = crate::allowlist::classify("grpc.test:*").unwrap();
        let idle = Some(std::time::Duration::from_millis(50));
        let policy = EgressPolicy::new(vec![allowed], vec![]).with_idle_timeout(idle);
        let (ctx, _stats, _log, _dir) = relaying_ctx_under(upstream_ca, policy);
        let who = super::super::Who::nobody();
        let answered = beside_a_tunnel(&ctx, &who, "grpc.test", addr.port(), |io| async move {
            let (near, between) = tokio::io::duplex(64 * 1024);
            let (mut from_proxy, mut to_proxy) = tokio::io::split(io);
            let (mut from_client, mut to_client) = tokio::io::split(between);
            let (ends, sent) = (tokio::sync::Notify::new(), tokio::sync::Notify::new());
            let outward = async {
                let mut opening = [0; 24];
                from_client.read_exact(&mut opening).await.unwrap();
                to_proxy.write_all(&opening).await.unwrap();
                let call = carried_up_to(HEADERS, &mut from_client, &mut to_proxy).await;
                to_proxy.write_all(&call).await.unwrap();
                sent.notify_one();
                let _ = tokio::io::copy(&mut from_client, &mut to_proxy).await;
            };
            let inward = async {
                let end = carried_up_to(GO_AWAY, &mut from_proxy, &mut to_client).await;
                ends.notify_one();
                sent.notified().await;
                to_client.write_all(&end).await.unwrap();
                let _ = tokio::io::copy(&mut from_proxy, &mut to_client).await;
            };
            let client = async {
                let (mut calls, conn) = h2::client::handshake(near).await.unwrap();
                let call = async {
                    ends.notified().await;
                    let mut call = grpc_request(&[]);
                    *call.uri_mut() = format!("https://grpc.test:{}/pkg.Svc/Method", addr.port())
                        .parse()
                        .unwrap();
                    let (answer, _) = calls.send_request(call, true).unwrap();
                    answer.await.map(|answer| answer.status())
                };
                tokio::pin!(call);
                tokio::select! {
                    answer = &mut call => answer,
                    _ = conn => call.await,
                }
            };
            tokio::select! {
                answer = client => answer.map_err(|e| e.to_string()),
                _ = async { tokio::join!(outward, inward) } => Err("the relay ended".into()),
            }
        });
        assert_eq!(answered, Some(Ok(StatusCode::OK)));
    }

    /// The idle bound is for a tunnel that carries nothing. While a call is open the tunnel stays,
    /// however long the upstream takes to answer it, and the answer is delivered.
    #[test]
    fn a_call_longer_than_the_idle_bound_keeps_its_tunnel() {
        // Long enough for the call to be taken before it: it runs from the start of the tunnel.
        let idle = std::time::Duration::from_millis(500);
        let (addr, upstream_ca) =
            spawn_h2_upstream_answering(65_535, move |_body, mut respond| async move {
                tokio::time::sleep(idle * 5).await;
                let _ = respond.send_response(Response::new(()), true);
            });
        let allowed = crate::allowlist::classify("grpc.test:*").unwrap();
        let policy = EgressPolicy::new(vec![allowed], vec![]).with_idle_timeout(Some(idle));
        let (ctx, _stats, _log, _dir) = relaying_ctx_under(upstream_ca, policy);
        let trace = H2Trace::default();
        let call = grpc_request(&[]);
        let answer = through_h2_proxy(&ctx, "grpc.test", addr.port(), call, None, &trace);
        assert_eq!(answer.status, StatusCode::OK);
    }

    /// A context whose supervisor takes a question and answers none: the sender lets every one go
    /// once dropped, and the other value is notified of each.
    fn unanswered() -> (
        ProxyCtx,
        Arc<crate::sandbox::control::LogRing>,
        std::sync::mpsc::Sender<()>,
        Arc<tokio::sync::Notify>,
    ) {
        use crate::sandbox::control::{LOG_RING_CAP, LogRing};
        let (held, holds) = std::sync::mpsc::channel::<()>();
        let holds = std::sync::Mutex::new(holds);
        let asked = Arc::new(tokio::sync::Notify::new());
        let log = Arc::new(LogRing::new(LOG_RING_CAP));
        let allowed = crate::allowlist::classify("grpc.test:*").unwrap();
        let ctx = ProxyCtx::new(
            Arc::new(super::super::Ca::ephemeral().unwrap()),
            EgressPolicy::new(vec![allowed], vec![]),
        )
        .unwrap()
        .with_events(crate::sandbox::proxy::events::for_log(log.clone(), None))
        .unwrap()
        .with_resolver(Box::new({
            let asked = Arc::clone(&asked);
            move |_| {
                asked.notify_one();
                let _ = holds.lock().unwrap().recv();
                Err(io::Error::other("nothing resolves here"))
            }
        }));
        (ctx, log, held, asked)
    }

    /// The calls a tunnel works on are bounded whatever its program does with them. HTTP/2 stops
    /// counting a call its client reset, so a program may open and reset them without end while the
    /// proxy is still at work on each: the one past the bound is refused, and recorded.
    #[test]
    fn calls_their_program_reset_count_against_the_bound_of_a_tunnel() {
        let (ctx, log, held, _) = unanswered();
        let nobody = super::super::Who::nobody();
        let refused = beside_a_tunnel(&ctx, &nobody, "grpc.test", 443, |near| async move {
            let (mut send, mut conn) = h2::client::handshake(near).await.unwrap();
            let mut pings = conn.ping_pong().unwrap();
            let driver = tokio::spawn(async move {
                let _ = conn.await;
            });
            let mut call = |nth: u32| {
                let request = Request::builder()
                    .method(Method::POST)
                    .uri(format!("https://grpc.test/{nth}"))
                    .body(())
                    .unwrap();
                send.send_request(request, false).unwrap()
            };
            // In small lots the proxy has taken before they are reset: HTTP/2 closes a connection
            // that resets many calls nobody has taken yet.
            const LOT: u32 = 8;
            for lot in 0..MAX_STREAMS / LOT {
                let opened: Vec<_> = (0..LOT).map(|nth| call(lot * LOT + nth)).collect();
                pings.ping(h2::Ping::opaque()).await.unwrap();
                drop(opened);
                pings.ping(h2::Ping::opaque()).await.unwrap();
            }
            let (answer, _body) = call(MAX_STREAMS);
            let answer = answer.await.unwrap();
            let reason = answer.headers().get("x-sbx-egress-reason").cloned();
            driver.abort();
            drop(held);
            (answer.status(), reason)
        });
        let (status, reason) = refused.expect("the call past the bound is answered");
        assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(reason.unwrap(), "http2-stream-cap");
        let events = log.snapshot(None, None, false).events;
        let told: Vec<_> = events
            .iter()
            .filter(|event| event.verdict == LogVerdict::Blocked)
            .map(|event| (event.path.as_deref(), event.reason.as_str()))
            .collect();
        assert_eq!(told, [(Some("/256"), "http2-stream-cap")]);
    }

    /// A tunnel whose program has gone ends within the time a socket waits, whatever the calls left
    /// on it wait for: here an answer of the supervisor's that does not come.
    #[test]
    fn a_tunnel_its_program_left_ends_within_its_bound() {
        use std::time::Duration;
        let (ctx, _log, held, asked) = unanswered();
        let ctx = ctx.with_timeout(Duration::from_millis(200));
        let nobody = super::super::Who::nobody();
        let ended = runtime().unwrap().block_on(async {
            let (near, far) = tokio::io::duplex(16 * 1024);
            let client = async {
                let (mut send, conn) = h2::client::handshake(near).await.unwrap();
                let driver = tokio::spawn(async move {
                    let _ = conn.await;
                });
                let _call = send.send_request(grpc_request(&[]), false).unwrap();
                asked.notified().await;
                driver.abort();
            };
            let proxy = tunnelled(far, &ctx, &nobody, "grpc.test", 443);
            let both = async { tokio::join!(client, proxy) };
            let ended = tokio::time::timeout(Duration::from_secs(10), both).await;
            // Before the runtime ends, which waits for the question.
            drop(held);
            ended.is_ok()
        });
        assert!(ended, "the tunnel outlives its program");
    }

    /// The tunnel keeps a connection for each credential set its calls carry, up to its bound. Past
    /// it a call still has its connection, and the next one under the same set opens another.
    #[test]
    fn a_tunnel_keeps_the_connections_of_so_many_credential_sets() {
        use crate::sandbox::proxy::HeaderInjection;
        use std::sync::atomic::Ordering;
        let trace = Arc::new(H2Trace::default());
        let (addr, upstream_ca) = spawn_h2_upstream(
            2 * MAX_POOLED,
            vec![b"h2".to_vec()],
            UpstreamReply::grpc("PONG"),
            Arc::clone(&trace),
        );
        let (ctx, _stats, _log, _dir) = relaying_ctx(upstream_ca);
        let scoped = (0..=MAX_POOLED).map(|nth| {
            let rule = crate::allowlist::classify(&format!("grpc.test:*/{nth}")).unwrap();
            HeaderInjection::fixed(rule, "authorization".to_string(), format!("Bearer {nth}"))
        });
        let ctx = ctx.with_injections(scoped.collect());
        // Each set once, then again the last one, the last one kept, and the first.
        let paths = (0..=MAX_POOLED).chain([MAX_POOLED, MAX_POOLED - 1, 0]);
        let calls = paths.map(|nth| {
            let call = Request::builder()
                .method(Method::POST)
                .uri(format!("https://grpc.test/{nth}"))
                .body(())
                .unwrap();
            (call, None)
        });
        let port = addr.port();
        let answers = through_h2_proxy_streams(&ctx, "grpc.test", port, calls.collect(), &trace);
        assert!(answers.iter().all(|answer| answer.status == StatusCode::OK));
        assert_eq!(
            trace.upstream_tcp.load(Ordering::Relaxed),
            MAX_POOLED + 2,
            "one for each set, and another for the set past the bound"
        );
    }

    /// The settings a peer announces first, by number.
    async fn announced(mut from: impl tokio::io::AsyncRead + Unpin) -> Vec<(u16, u32)> {
        use tokio::io::AsyncReadExt;
        let mut head = [0; 9];
        from.read_exact(&mut head).await.unwrap();
        assert_eq!(head[3], 4, "a SETTINGS frame");
        let mut settings = vec![0; usize::from(u16::from_be_bytes([head[1], head[2]]))];
        from.read_exact(&mut settings).await.unwrap();
        let of = |s: &[u8]| {
            (
                u16::from_be_bytes([s[0], s[1]]),
                u32::from_be_bytes([s[2], s[3], s[4], s[5]]),
            )
        };
        settings.chunks(6).map(of).collect()
    }

    /// Both legs announce the calls they take at once (3) and the decoded head they accept (6),
    /// since the cage and the server are each as free as the other to send more; and the server is
    /// told to push nothing (2).
    #[test]
    fn both_legs_announce_what_they_take() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
        let ca = Arc::new(super::super::Ca::ephemeral().unwrap());
        let (ctx, _stats, _log, _dir) = relaying_ctx(ca.ca_cert_der());
        let mut server = super::super::ca::server_tls(ca);
        server.alpn_protocols = vec![b"h2".to_vec()];
        let (to_cage, to_server) = runtime().unwrap().block_on(async {
            let (mut near, far) = tokio::io::duplex(16 * 1024);
            let cage = async {
                near.write_all(PREFACE).await.unwrap();
                announced(&mut near).await
            };
            let (_leg, to_cage) = tokio::join!(cage_leg(&ctx).handshake::<_, Bytes>(far), cage);

            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            let dialled = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
            let server = async {
                let (sock, _) = listener.accept().await.unwrap();
                let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server));
                let mut tls = acceptor.accept(sock).await.unwrap();
                let mut preface = [0; PREFACE.len()];
                tls.read_exact(&mut preface).await.unwrap();
                assert_eq!(preface, PREFACE);
                announced(&mut tls).await
            };
            let asked = Asked::inspected("grpc.test", port, "POST", "/");
            let (sent, to_server) = tokio::join!(handshaken(dialled, &asked, &ctx), server);
            assert!(sent.is_ok(), "{:?}", sent.err());
            (to_cage, to_server)
        });
        assert_eq!(to_cage, [(3, 256), (6, 65_536)]);
        assert_eq!(to_server, [(2, 0), (3, 256), (6, 65_536)]);
    }

    /// A `CONNECT` inside a stream would open a tunnel nothing reads, so it is refused, to the very
    /// host the policy allows, and recorded.
    #[test]
    fn a_tunnel_asked_for_inside_a_stream_is_refused() {
        let (status, reason, events) =
            answered_under("grpc.test:*", Method::CONNECT, "grpc.test:443");
        assert_eq!(
            (status, reason.as_str()),
            (StatusCode::METHOD_NOT_ALLOWED, "method-not-allowed")
        );
        let told: Vec<_> = events
            .iter()
            .map(|e| (e.verdict, e.method.as_deref(), e.reason.as_str()))
            .collect();
        assert_eq!(
            told,
            [(LogVerdict::Blocked, Some("CONNECT"), "method-not-allowed")]
        );
    }

    /// The status and the reason one stream for `uri` is answered with, inside a tunnel opened to
    /// `grpc.test`, which the policy allows. The resolver answers the cloud-metadata address, which the
    /// address guard always refuses, so a stream that passes every check before it comes back
    /// `403 ssrf-blocked`.
    fn answered(uri: &str) -> (StatusCode, String) {
        let (status, reason, _) = answered_under("grpc.test:*", Method::POST, uri);
        (status, reason)
    }

    /// [`answered`], for a stream of `method` under the one allow rule `rule`, and what the log
    /// holds of it.
    fn answered_under(
        rule: &str,
        method: Method,
        uri: &str,
    ) -> (StatusCode, String, Vec<crate::sandbox::control::LogEvent>) {
        let request = Request::builder()
            .method(method)
            .uri(uri)
            .header("content-type", "application/grpc");
        answered_to(rule, request.body(()).unwrap())
    }

    /// [`answered_under`], for the stream `request` opens.
    fn answered_to(
        rule: &str,
        request: Request<()>,
    ) -> (StatusCode, String, Vec<crate::sandbox::control::LogEvent>) {
        use crate::allowlist::classify;
        use crate::sandbox::control::{LOG_RING_CAP, LogRing};

        let log = Arc::new(LogRing::new(LOG_RING_CAP));

        let ctx = ProxyCtx::new(
            Arc::new(super::super::Ca::ephemeral().unwrap()),
            EgressPolicy::new(vec![classify(rule).unwrap()], vec![]),
        )
        .unwrap()
        .with_events(crate::sandbox::proxy::events::for_log(log.clone(), None))
        .unwrap()
        // the cloud-metadata address: refused by the address guard whatever the rule says
        .with_resolver(Box::new(|_| Ok(vec![IpAddr::from([169, 254, 169, 254])])));

        let (status, reason) = one_stream(&ctx, request);
        (status, reason, log.snapshot(None, None, false).events)
    }

    /// A stream whose `:path` a server may read otherwise than the policy does is refused as a request
    /// line carrying it is on the HTTP/1.1 planes ([`super::super::refused_target`]).
    #[test]
    fn a_stream_target_read_two_ways_is_refused_before_any_verdict() {
        for uri in [
            "https://grpc.test/public/..\\admin",
            "https://grpc.test/admin//../users",
        ] {
            assert_eq!(
                answered(uri),
                (StatusCode::BAD_REQUEST, "bad-request".to_string()),
                "{uri}"
            );
        }
        for uri in [
            "https://grpc.test/public/../admin",
            "https://grpc.test/public?at=c:\\x",
        ] {
            assert_eq!(
                answered(uri),
                (StatusCode::FORBIDDEN, "ssrf-blocked".to_string()),
                "{uri}"
            );
        }
    }

    /// A stream whose method is the word the rules give a WebSocket is refused as it is on the
    /// HTTP/1.1 planes ([`super::super::refused_request`]), not decided as the WebSocket it does not
    /// open.
    #[test]
    fn a_stream_whose_method_is_ws_is_refused_before_any_verdict() {
        for method in ["WS", "ws"] {
            let method = Method::from_bytes(method.as_bytes()).unwrap();
            let (status, reason, logged) =
                answered_under("{WS} grpc.test:*", method, "https://grpc.test/x");
            assert_eq!(
                (status, reason.as_str()),
                (StatusCode::BAD_REQUEST, "bad-request")
            );
            assert!(
                matches!(&logged[..], [line] if !line.is_ws()),
                "the log shows no WebSocket: {logged:?}"
            );
        }
    }

    /// The `:authority` sbx authorizes has to be the `:authority` sbx forwards.
    ///
    /// The gate reduced it to `Authority::host()`, which drops the userinfo and the port both, while
    /// the upstream request is rebuilt from the decoded URI and h2 re-emits the authority whole. So
    /// `victim.example@grpc.test` passed a host-only comparison and then crossed to the origin with
    /// the userinfo still on it, for any edge that keys on the raw bytes or reads the segment before
    /// the `@` — and RFC 9113 §8.3.1 makes a `:authority` carrying userinfo malformed for an
    /// intermediary to relay at all. The HTTP/1.1 `Host` is read through the same check,
    /// `authority_bound_to`, which is the parity the module header claims.
    ///
    /// Teeth: the resolver answers the cloud-metadata address, which the SSRF guard always refuses.
    /// A stream that slips past the authority gate therefore comes back `403 ssrf-blocked` — a
    /// different answer from the `421 host-mismatch` under test, so neither failure can be mistaken
    /// for the other, and the last case proves the gate still admits the tunnel's own authority.
    #[test]
    fn a_stream_authority_carrying_userinfo_or_another_port_is_refused_as_host_mismatch() {
        for uri in [
            // The userinfo dodge: everything before the `@` is what `host()` throws away and what
            // the rebuilt request still carries.
            "https://internal-admin.corp.example@grpc.test/pkg.Svc/Method",
            // ...and a port that is not the one the tunnel was opened to, dropped by the same call
            // and forwarded to any `host:port`-matching router on the far side.
            "https://grpc.test:8080/pkg.Svc/Method",
        ] {
            assert_eq!(
                answered(uri),
                (StatusCode::MISDIRECTED_REQUEST, "host-mismatch".to_string()),
                "`{uri}` is not the authority this tunnel was opened for"
            );
        }

        assert_eq!(
            answered("https://grpc.test/pkg.Svc/Method"),
            (StatusCode::FORBIDDEN, "ssrf-blocked".to_string()),
            "the tunnel's own authority must still pass the gate and reach the address guard"
        );
    }

    /// A stream that names no authority is refused like one that names another, whatever its `host`
    /// field says: the field is not what the check reads, nor what the request sent on is built
    /// from. Such a stream is what a client relaying an HTTP/1.1 request opens.
    #[test]
    fn a_stream_that_names_no_authority_is_refused_as_host_mismatch() {
        for named in [None, Some("grpc.test")] {
            let mut request = Request::builder()
                .version(http::Version::HTTP_11)
                .method(Method::POST)
                .uri("/pkg.Svc/Method");
            if let Some(host) = named {
                request = request.header("host", host);
            }
            let (status, reason, _) = answered_to("grpc.test:*", request.body(()).unwrap());
            assert_eq!(
                (status, &*reason),
                (StatusCode::MISDIRECTED_REQUEST, "host-mismatch"),
                "{named:?}"
            );
        }
    }

    /// Opens a tunnel to `grpc.test:port` through [`handle`], its entry, under the server name `sni`,
    /// and runs `client` on it. `None` when the tunnel closed before it took a stream. The tunnel has
    /// ended by the time this returns.
    fn in_a_tunnel<T, F>(
        ctx: &Arc<ProxyCtx>,
        port: u16,
        sni: &str,
        client: impl FnOnce(h2::client::SendRequest<Bytes>) -> F,
    ) -> Option<T>
    where
        F: std::future::Future<Output = T>,
    {
        in_a_tunnel_offering(vec![b"h2".to_vec()], ctx, port, sni, client)
    }

    /// [`in_a_tunnel`], with a client whose handshake offers the protocols `alpn`.
    fn in_a_tunnel_offering<T, F>(
        alpn: Vec<Vec<u8>>,
        ctx: &Arc<ProxyCtx>,
        port: u16,
        sni: &str,
        client: impl FnOnce(h2::client::SendRequest<Bytes>) -> F,
    ) -> Option<T>
    where
        F: std::future::Future<Output = T>,
    {
        use tokio::io::AsyncReadExt;
        let (near, proxied) = std::os::unix::net::UnixStream::pair().unwrap();
        let tunnel = {
            let ctx = Arc::clone(ctx);
            std::thread::spawn(move || {
                handle(
                    proxied,
                    "grpc.test",
                    port,
                    &ctx,
                    &super::super::Who::nobody(),
                )
            })
        };
        let mut roots = rustls::RootCertStore::empty();
        roots.add(ctx.ca.ca_cert_der()).unwrap();
        let mut tls = super::super::ca::client_tls(roots);
        tls.alpn_protocols = alpn;
        let name = rustls::pki_types::ServerName::try_from(sni.to_string()).unwrap();
        let out = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(async {
                near.set_nonblocking(true).unwrap();
                let mut near = tokio::net::UnixStream::from_std(near).unwrap();
                let mut established = [0; b"HTTP/1.1 200 Connection established\r\n\r\n".len()];
                near.read_exact(&mut established).await.unwrap();
                let tls = tokio_rustls::TlsConnector::from(Arc::new(tls))
                    .connect(name, near)
                    .await
                    .ok()?;
                let (send, conn) = h2::client::handshake(tls).await.ok()?;
                let driver = tokio::spawn(async move {
                    let _ = conn.await;
                });
                let out = client(send).await;
                driver.abort();
                Some(out)
            });
        // The client end is gone with the runtime, so the tunnel has ended and every record it
        // queued can be waited for.
        tunnel.join().unwrap().unwrap();
        out
    }

    /// The server name the client's handshake sends is bound to the CONNECT here as on the HTTP/1.1
    /// plane, by the one check both call (`sni_bound_to`), and read in [`serve`], past the handshake
    /// the other tests on this plane start after. A name that is not the tunnel's host is recorded
    /// `host-mismatch` and the connection closed before any stream is read; the host itself, in any
    /// case and with a trailing dot, reaches the policy.
    ///
    /// Teeth: the resolver answers the cloud-metadata address, which the SSRF guard always refuses,
    /// so a stream let past the check comes back `403 ssrf-blocked` rather than no answer at all.
    #[test]
    fn a_server_name_other_than_the_connect_host_is_refused_before_any_stream() {
        use crate::allowlist::classify;
        use crate::sandbox::control::{LOG_RING_CAP, LogRing};
        use std::time::Duration;

        let ca = Arc::new(super::super::Ca::ephemeral().unwrap());
        let answered = |sni: &str| {
            let log = Arc::new(LogRing::new(LOG_RING_CAP));
            let ctx = Arc::new(
                ProxyCtx::new(
                    Arc::clone(&ca),
                    EgressPolicy::new(vec![classify("grpc.test:*").unwrap()], vec![]),
                )
                .unwrap()
                .with_events(crate::sandbox::proxy::events::for_log(
                    Arc::clone(&log),
                    None,
                ))
                .unwrap()
                // the cloud-metadata address: refused by the address guard whatever the rule says
                .with_resolver(Box::new(|_| Ok(vec![IpAddr::from([169, 254, 169, 254])]))),
            );
            let answer = in_a_tunnel(&ctx, 443, sni, |mut send| async move {
                let (resp, _body) = send.send_request(grpc_request(&[]), true).ok()?;
                let resp = tokio::time::timeout(Duration::from_secs(30), resp)
                    .await
                    .expect("the tunnel answers or closes")
                    .ok()?;
                let reason = resp
                    .headers()
                    .get("x-sbx-egress-reason")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or_default()
                    .to_string();
                Some((resp.status(), reason))
            })
            .flatten();
            drop(super::super::events::Settle(ctx.events.clone()));
            let reasons: Vec<String> = log
                .snapshot(None, None, false)
                .events
                .into_iter()
                .map(|event| event.reason)
                .collect();
            (answer, reasons)
        };

        for sni in [
            "evil.test",
            "grpc.tes",
            "xgrpc.test",
            "rpc.test",
            "test",
            "api.grpc.test",
            "grpc.test.evil",
        ] {
            assert_eq!(
                answered(sni),
                (None, vec!["host-mismatch".to_string()]),
                "`{sni}` is not the host this tunnel was opened to"
            );
        }
        for sni in ["grpc.test", "GRPC.Test", "grpc.test."] {
            assert_eq!(
                answered(sni),
                (
                    Some((StatusCode::FORBIDDEN, "ssrf-blocked".to_string())),
                    vec!["ssrf-blocked".to_string()]
                ),
                "`{sni}` names the host this tunnel was opened to"
            );
        }
    }

    /// A client that offers no protocol completes its handshake with none agreed on, and is let go
    /// there and recorded: nothing on this plane reads HTTP/1.1, and bytes it sends are not read as
    /// HTTP/2 on its word alone. The stream it opens all the same has no answer.
    #[test]
    fn a_client_that_agrees_on_no_protocol_is_let_go() {
        use crate::sandbox::control::{LOG_RING_CAP, LogRing};
        let log = Arc::new(LogRing::new(LOG_RING_CAP));
        let allowed = crate::allowlist::classify("grpc.test:*").unwrap();
        let ctx = ProxyCtx::new(
            Arc::new(super::super::Ca::ephemeral().unwrap()),
            EgressPolicy::new(vec![allowed], vec![]),
        )
        .unwrap()
        .with_events(crate::sandbox::proxy::events::for_log(log.clone(), None))
        .unwrap()
        // the cloud-metadata address: refused by the address guard whatever the rule says
        .with_resolver(Box::new(|_| Ok(vec![IpAddr::from([169, 254, 169, 254])])));
        let ctx = Arc::new(ctx);
        let call = |mut send: h2::client::SendRequest<Bytes>| async move {
            let (answer, _body) = send.send_request(grpc_request(&[]), true).ok()?;
            answer.await.ok().map(|answer| answer.status())
        };
        let answer = in_a_tunnel_offering(vec![], &ctx, 443, "grpc.test", call);
        assert_eq!(answer.flatten(), None);
        ctx.events.as_ref().unwrap().flush();
        let events = log.snapshot(None, None, false).events;
        let told: Vec<_> = events
            .iter()
            .map(|e| (e.verdict, e.reason.as_str()))
            .collect();
        assert_eq!(told, [(LogVerdict::Blocked, "http2-required")]);
    }

    /// A relayed gRPC stream appears in the live flow view while it is open, with its byte totals.
    ///
    /// Every other plane takes the guard beside its allow (tunnel.rs, forward.rs, cleartext.rs);
    /// this one never did, so `sbx net live` — whose whole purpose is showing what is moving right
    /// now — was empty for every gRPC tunnel and its `↑`/`↓` totals zero, while the identical
    /// transfer to the same host over HTTP/1.1 showed a row with running counts. A long-lived
    /// bidirectional stream is the canonical durable row and was the one kind that never appeared.
    ///
    /// The row is read at the only deterministic moment it exists: a flow is deregistered when its
    /// stream ends, and the registration sits between the allow and the forward, so the upstream
    /// receiving the request head is proof the row was up.
    #[test]
    fn a_relayed_h2_stream_registers_a_live_flow_with_its_byte_totals() {
        use crate::sandbox::control::FlowRegistry;

        let trace = Arc::new(H2Trace::default());
        let (addr, upstream_ca) = spawn_h2_upstream(
            1,
            vec![b"h2".to_vec()],
            UpstreamReply::grpc("PONG"),
            Arc::clone(&trace),
        );
        let (ctx, _stats, _log, _dir) = relaying_ctx(upstream_ca);
        let flows = Arc::new(FlowRegistry::new());
        let events = crate::sandbox::proxy::events::spawn(crate::sandbox::proxy::events::Sinks {
            flows: Some(Arc::clone(&flows)),
            ..crate::sandbox::proxy::events::Sinks::default()
        })
        .unwrap();
        let ctx = ctx.with_events(events.clone()).unwrap();
        let live = Arc::clone(ctx.flows.as_ref().expect("a live view"));
        let registry = Arc::clone(&flows);
        *trace.flows.lock().unwrap() = Some(Box::new(move || {
            live.report();
            events.flush();
            registry.snapshot()
        }));

        let answer = through_h2_proxy(
            &ctx,
            "grpc.test",
            addr.port(),
            grpc_request(&[]),
            Some(b"PING".to_vec()),
            &trace,
        );
        assert_eq!(answer.status, StatusCode::OK, "{}", trace.render());

        let rows = trace.flows_when_forwarded.lock().unwrap().clone();
        assert_eq!(rows.len(), 1, "one open stream, one live row: {rows:?}");
        assert_eq!(
            (rows[0].host.as_str(), rows[0].port, rows[0].proto),
            ("grpc.test", addr.port(), Proto::Https),
            "the row names the destination and the inspected-TLS transport it rides"
        );
        assert!(
            rows[0].up >= 4,
            "the request body is counted into the flow as it is relayed: {rows:?}"
        );
        assert!(
            flows.snapshot().is_empty(),
            "and the row is gone once the stream closes"
        );
    }

    /// The status of the stream `request` opens on `send`, once its answer is read to its end.
    async fn status_of(send: h2::client::SendRequest<Bytes>, request: Request<()>) -> StatusCode {
        let mut send = send.ready().await.unwrap();
        let (answer, _) = send.send_request(request, true).unwrap();
        let (parts, mut recv) = answer.await.unwrap().into_parts();
        while let Some(chunk) = recv.data().await {
            let _ = recv.flow_control().release_capacity(chunk.unwrap().len());
        }
        let _ = recv.trailers().await;
        parts.status
    }

    /// Several streams over one tunnel, all sent at once whether or not the ones before them were
    /// answered, and read back as their statuses. The shape in which the streams of a tunnel
    /// overlap, which [`through_h2_proxy_streams`] never produces since it waits for each answer
    /// before sending the next request.
    fn through_h2_proxy_at_once(
        ctx: &ProxyCtx,
        connect_host: &str,
        port: u16,
        requests: Vec<Request<()>>,
    ) -> Vec<StatusCode> {
        let who = super::super::Who::nobody();
        beside_a_tunnel(ctx, &who, connect_host, port, |near| async move {
            let (send, conn) = h2::client::handshake(near).await.unwrap();
            let driver = tokio::spawn(async move {
                let _ = conn.await;
            });
            let streams: Vec<_> = requests
                .into_iter()
                .map(|request| tokio::spawn(status_of(send.clone(), request)))
                .collect();
            let mut statuses = Vec::new();
            for stream in streams {
                statuses.push(stream.await.unwrap());
            }
            driver.abort();
            statuses
        })
        .expect("the h2 exchange stalled")
    }

    /// Streams of one tunnel that arrive together share the one connection the first of them opens,
    /// when the launch reuses connections, and each opens its own when it does not. The host's first
    /// address never answers, so the first opening waits out the dial bound while the others wait
    /// for their turn: the overlap the opening turn is there for, and the pool is read again once
    /// it is theirs.
    #[test]
    fn streams_that_arrive_together_share_the_first_opening_when_connections_are_reused() {
        use crate::allowlist::classify;
        use std::sync::atomic::Ordering;
        use std::time::Duration;
        let trace = Arc::new(H2Trace::default());
        let ((addr, upstream_ca), _stalled) =
            beside(&[[127, 0, 0, 2]], || h2_upstream(8, &trace), unanswering_at);
        for (reuse, connections) in [(true, 1), (false, 3)] {
            let mut ctx = ProxyCtx::new(
                Arc::new(super::super::Ca::ephemeral().unwrap()),
                EgressPolicy::new(vec![classify("grpc.test:*").unwrap()], vec![]).with_pool(reuse),
            )
            .unwrap()
            .with_resolver(Box::new(|_| {
                Ok(vec![
                    IpAddr::from([127, 0, 0, 2]),
                    IpAddr::from([127, 0, 0, 1]),
                ])
            }));
            ctx.upstream_h2 = trusting_h2(upstream_ca.clone());
            // The dial alone: the proxy's own bound holds the handshakes too, which a busy machine
            // may take longer over.
            let judge = ctx.link.judge().unwrap();
            judge.set_timeout(Duration::from_millis(200));
            let before = trace.upstream_tcp.load(Ordering::SeqCst);
            let statuses = through_h2_proxy_at_once(
                &ctx,
                "grpc.test",
                addr.port(),
                (0..3).map(|_| grpc_request(&[])).collect(),
            );
            assert_eq!(statuses, [StatusCode::OK; 3], "pool = {reuse}");
            assert_eq!(
                trace.upstream_tcp.load(Ordering::SeqCst) - before,
                connections,
                "pool = {reuse}"
            );
        }
    }

    /// A stream the tunnel's pool serves does not wait for another stream's opening: the check it
    /// needs has a turn of its own. The first stream opens a connection and it is kept; the second
    /// receives a credential the first did not, so it opens its own, and waits on a dial to an
    /// address that does not answer; the third, sent once that dial is under way, rides the kept
    /// connection to its answer, and the address is let go only after.
    #[test]
    fn a_stream_the_pool_serves_does_not_wait_for_another_streams_opening() {
        use crate::allowlist::classify;
        use crate::sandbox::proxy::HeaderInjection;
        let request = |path: &str| {
            Request::builder()
                .method(Method::POST)
                .uri(format!("https://grpc.test{path}"))
                .header("content-type", "application/grpc")
                .body(())
                .unwrap()
        };
        let trace = Arc::new(H2Trace::default());
        let ((addr, upstream_ca), stalled) =
            beside(&[[127, 0, 0, 2]], || h2_upstream(2, &trace), unanswering_at);
        let (ctx, _stats, _log, _dir) = relaying_ctx(upstream_ca);
        let ctx = ctx.with_injections(vec![HeaderInjection::fixed(
            classify("grpc.test:*/pkg.Svc/Secret").unwrap(),
            "authorization".to_string(),
            "Bearer sbx-issued".to_string(),
        )]);
        let judge = ctx.link.judge().unwrap();
        let who = super::super::Who::nobody();
        beside_a_tunnel(&ctx, &who, "grpc.test", addr.port(), |near| async move {
            let (send, conn) = h2::client::handshake(near).await.unwrap();
            let driver = tokio::spawn(async move {
                let _ = conn.await;
            });
            let first = status_of(send.clone(), request("/pkg.Svc/Method")).await;
            assert_eq!(first, StatusCode::OK, "the stream whose connection is kept");

            let silent = IpAddr::from([127, 0, 0, 2]);
            judge.set_resolver(Arc::new(move |_| {
                Ok(vec![silent, IpAddr::from([127, 0, 0, 1])])
            }));
            let opening = tokio::spawn(status_of(send.clone(), request("/pkg.Svc/Secret")));
            while !judge.dialed().contains(&silent) {
                tokio::time::sleep(std::time::Duration::from_millis(1)).await;
            }
            let third = status_of(send.clone(), request("/pkg.Svc/Method")).await;
            assert_eq!(
                third,
                StatusCode::OK,
                "the stream the kept connection serves"
            );
            assert!(!opening.is_finished(), "the second was still opening");

            // Refused from here on, the second stream's dial moves on to the next address.
            drop(stalled);
            assert_eq!(opening.await.unwrap(), StatusCode::OK);
            driver.abort();
        })
        .unwrap_or_else(|| panic!("the h2 exchange stalled: {}", trace.render()));
    }

    /// A tunnel puts at most one check and one opening to the supervisor at a time, which is what
    /// the supervisor's bound allows a connection of this proxy. With a judge answering two
    /// questions at once, three streams whose checks are slow and whose first opening waits out a
    /// dial all get their answer, and none is refused busy.
    #[test]
    fn a_tunnel_asks_the_supervisor_one_check_and_one_opening_at_a_time() {
        use crate::allowlist::classify;
        use std::time::Duration;
        let trace = Arc::new(H2Trace::default());
        let ((addr, upstream_ca), _stalled) =
            beside(&[[127, 0, 0, 2]], || h2_upstream(8, &trace), unanswering_at);
        let policy = EgressPolicy::new(vec![classify("grpc.test:*").unwrap()], vec![]);
        let judge = super::super::link::Judge::new(&policy.encode().unwrap())
            .unwrap()
            .with_cap(2);
        judge.set_resolver(Arc::new(|_| {
            std::thread::sleep(Duration::from_millis(50));
            Ok(vec![
                IpAddr::from([127, 0, 0, 2]),
                IpAddr::from([127, 0, 0, 1]),
            ])
        }));
        judge.set_timeout(Duration::from_millis(200));
        let (link, _) = super::super::link::joined(Arc::new(judge), None, None);
        let (ctx, _stats, log, _dir) = relaying_ctx(upstream_ca);
        let ctx = ctx.with_control(link);
        let statuses = through_h2_proxy_at_once(
            &ctx,
            "grpc.test",
            addr.port(),
            (0..3).map(|_| grpc_request(&[])).collect(),
        );
        assert_eq!(statuses, [StatusCode::OK; 3], "{}", trace.render());
        assert!(
            log.snapshot(None, None, false)
                .events
                .iter()
                .all(|e| e.reason != "supervisor-busy")
        );
    }

    /// The supervisor's copy of the policy is the last word on a stream's connection too: one that
    /// is ahead of the proxy's (a `--session` deny sent and not yet installed) refuses a stream the
    /// proxy admitted, under its own reason and counted as a denial, before the credentials the
    /// stream carries are learned and before the upstream is reached.
    #[test]
    fn a_stream_the_supervisors_copy_refuses_is_refused_before_anything_else() {
        use crate::allowlist::classify;
        use std::sync::atomic::Ordering;
        let trace = Arc::new(H2Trace::default());
        let (addr, upstream_ca) = spawn_h2_upstream(
            1,
            vec![b"h2".to_vec()],
            UpstreamReply::grpc("PONG"),
            Arc::clone(&trace),
        );
        let (ctx, stats, log, _dir) = relaying_ctx(upstream_ca);
        ctx.link.judge().unwrap().sent(
            1,
            &super::super::link::Overlay {
                deny: vec![classify("grpc.test:*").unwrap()].into(),
                ..super::super::link::Overlay::default()
            },
        );
        let answer = through_h2_proxy(
            &ctx,
            "grpc.test",
            addr.port(),
            grpc_request(&[("authorization", "Bearer learned-only-once-cleared")]),
            None,
            &trace,
        );
        assert_eq!(answer.status, StatusCode::FORBIDDEN, "{}", trace.render());
        assert_eq!(
            answer.header("x-sbx-egress-reason"),
            Some("supervisor-denied")
        );
        assert_eq!(
            stats
                .snapshot()
                .get("grpc.test")
                .copied()
                .unwrap_or_default(),
            Counts {
                deny: 1,
                ..Default::default()
            }
        );
        assert_eq!(
            log.snapshot(None, None, false)
                .events
                .iter()
                .map(|e| (e.verdict, e.reason.as_str()))
                .collect::<Vec<_>>(),
            [(LogVerdict::Deny, "supervisor-denied")]
        );
        assert!(
            !ctx.credentials
                .snapshot()
                .needles
                .iter()
                .any(|n| n.as_bytes() == b"learned-only-once-cleared"),
            "a stream refused at its check teaches nothing"
        );
        assert_eq!(trace.upstream_tcp.load(Ordering::Relaxed), 0);
    }

    /// A host whose first address takes the connection and then fails the TLS handshake is reached
    /// at its second on this plane too, and resolved once: the supervisor opens the connections and
    /// the proxy completes the handshakes, so a failed one asks again from the next address of the
    /// list the stream's check kept, and leaves nothing behind.
    #[test]
    fn a_host_whose_first_address_fails_its_handshake_is_reached_at_its_second() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let trace = Arc::new(H2Trace::default());
        let ((addr, upstream_ca), refusers) =
            super::super::tests::refusing_tls_beside(&[[127, 0, 0, 2]], || h2_upstream(1, &trace));
        let not_tls = refusers[0].clone();
        let resolved = Arc::new(AtomicUsize::new(0));
        let counted = Arc::clone(&resolved);
        let (ctx, _stats, log, _dir) = relaying_ctx(upstream_ca);
        let ctx = ctx.with_resolver(Box::new(move |_| {
            counted.fetch_add(1, Ordering::SeqCst);
            Ok(vec![
                IpAddr::from([127, 0, 0, 2]),
                IpAddr::from([127, 0, 0, 1]),
            ])
        }));
        let answer = through_h2_proxy(
            &ctx,
            "grpc.test",
            addr.port(),
            grpc_request(&[]),
            None,
            &trace,
        );
        assert_eq!(answer.status, StatusCode::OK, "{}", trace.render());
        assert_eq!(not_tls.load(Ordering::SeqCst), 1);
        assert_eq!(trace.upstream_tcp.load(Ordering::Relaxed), 1);
        assert_eq!(resolved.load(Ordering::SeqCst), 1);
        assert_eq!(
            log.snapshot(None, None, false)
                .events
                .iter()
                .map(|e| (e.verdict, e.reason.as_str()))
                .collect::<Vec<_>>(),
            [(LogVerdict::Allow, "allowed")]
        );
    }

    /// A stream no address serves is refused once, under the last failure, whichever kind it was:
    /// the handshakes that failed before the last address leave nothing behind.
    #[test]
    fn a_stream_no_address_serves_leaves_one_line_naming_the_last_failure() {
        let trace = Arc::new(H2Trace::default());
        // Only its port is used: no address below is the upstream's. A dial to 127.0.0.4 is
        // refused.
        let (((addr, upstream_ca), _refusing), _refusers) =
            super::super::tests::refusing_tls_beside(&[[127, 0, 0, 2], [127, 0, 0, 3]], || {
                let up = beside(&[[127, 0, 0, 4]], || h2_upstream(1, &trace), refusing_at);
                let port = up.0.0.port();
                (up, port)
            });
        for (last, reason) in [
            ([127, 0, 0, 3], "upstream-cert-rejected"),
            ([127, 0, 0, 4], "upstream-unreachable"),
        ] {
            let (ctx, _stats, log, _dir) = relaying_ctx(upstream_ca.clone());
            let ctx = ctx.with_resolver(Box::new(move |_| {
                Ok(vec![IpAddr::from([127, 0, 0, 2]), IpAddr::from(last)])
            }));
            let answer = through_h2_proxy(
                &ctx,
                "grpc.test",
                addr.port(),
                grpc_request(&[]),
                None,
                &trace,
            );
            assert_eq!(answer.status, StatusCode::BAD_GATEWAY, "{reason}");
            assert_eq!(answer.header("x-sbx-egress-reason"), Some(reason));
            assert_eq!(
                log.snapshot(None, None, false)
                    .events
                    .iter()
                    .map(|e| (e.verdict, e.reason.as_str()))
                    .collect::<Vec<_>>(),
                [(LogVerdict::Error, reason)]
            );
        }
    }

    /// A kept connection is handed only to a stream whose own connection could reach the address it
    /// is connected to. The first stream is admitted by a rule naming the host, which opens a
    /// private address, and leaves its connection kept; the second is admitted by a wildcard, which
    /// does not, while the host now resolves to a public address. The second passes the
    /// supervisor's check, and must not ride the connection the first left.
    #[test]
    fn a_kept_connection_to_an_address_the_stream_may_not_reach_is_not_shared() {
        use crate::allowlist::classify;
        use std::sync::atomic::{AtomicUsize, Ordering};
        let trace = Arc::new(H2Trace::default());
        let (addr, upstream_ca) = spawn_h2_upstream(
            2,
            vec![b"h2".to_vec()],
            UpstreamReply::grpc("PONG"),
            Arc::clone(&trace),
        );
        let (ctx, _stats, _log, _dir) = relaying_ctx_under(
            upstream_ca,
            EgressPolicy::new(
                vec![
                    classify("{GET} grpc.test:*").unwrap(),
                    classify("*.test:*").unwrap(),
                ],
                vec![],
            ),
        );
        let resolved = AtomicUsize::new(0);
        let ctx = ctx.with_resolver(Box::new(move |_| {
            Ok(vec![if resolved.fetch_add(1, Ordering::SeqCst) == 0 {
                IpAddr::from([127, 0, 0, 1])
            } else {
                IpAddr::from([1, 2, 3, 4])
            }])
        }));
        let get = Request::builder()
            .method(Method::GET)
            .uri("https://grpc.test/pkg.Svc/Method")
            .header("content-type", "application/grpc")
            .body(())
            .unwrap();
        let answers = through_h2_proxy_streams(
            &ctx,
            "grpc.test",
            addr.port(),
            vec![(get, None), (grpc_request(&[]), None)],
            &trace,
        );
        assert_eq!(answers[0].status, StatusCode::OK, "{}", trace.render());
        assert_eq!(answers[1].status, StatusCode::BAD_GATEWAY);
        assert_eq!(
            trace.seen.lock().unwrap().len(),
            1,
            "the second stream never reached the connection the first left"
        );
        assert_eq!(
            ctx.link.judge().unwrap().dialed(),
            [IpAddr::from([127, 0, 0, 1]), IpAddr::from([1, 2, 3, 4])],
            "it asked for a connection of its own, to the address it may reach"
        );
    }

    /// A tunnel that ends with a question in flight holds on until the supervisor has answered it:
    /// the runtime it ran on waits for the question when it is dropped, so a connection this proxy
    /// no longer counts has nothing left in the supervisor's count either.
    #[test]
    fn a_tunnel_that_ends_mid_question_waits_for_the_answer() {
        use crate::allowlist::classify;
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::time::Duration;
        let answered = Arc::new(AtomicBool::new(false));
        let seen = Arc::clone(&answered);
        let ctx = ProxyCtx::new(
            Arc::new(super::super::Ca::ephemeral().unwrap()),
            EgressPolicy::new(vec![classify("grpc.test:*").unwrap()], vec![]),
        )
        .unwrap()
        .with_resolver(Box::new(move |_| {
            std::thread::sleep(Duration::from_millis(300));
            seen.store(true, Ordering::SeqCst);
            Ok(vec![IpAddr::from([127, 0, 0, 1])])
        }));
        let pool = UpstreamPool::default();
        let asked = Asked::inspected("grpc.test", 443, "POST", "/");
        let rt = runtime().unwrap();
        let ended = rt.block_on(async {
            tokio::time::timeout(Duration::from_millis(20), check(&ctx, &pool, &asked)).await
        });
        assert!(ended.is_err(), "the tunnel ended while its check was out");
        drop(rt);
        assert!(answered.load(Ordering::SeqCst));
    }

    /// A question whose thread gives no answer (it panicked, or the runtime is going away) is one
    /// that did not reach the host: refused as unreachable, and recorded once.
    #[test]
    fn a_question_whose_thread_gives_no_answer_is_one_unreachable_line() {
        let ca = super::super::Ca::ephemeral().unwrap().ca_cert_der();
        let (ctx, _stats, log, _dir) = relaying_ctx(ca);
        let asked = Asked::inspected("grpc.test", 443, "POST", "/");
        let got = runtime()
            .unwrap()
            .block_on(answer(&ctx, &asked, || -> Result<(), _> {
                panic!("a question that gives no answer")
            }));
        assert_eq!(got, Err(ConnectRefusal::Unreachable));
        ctx.events.as_ref().unwrap().flush();
        assert_eq!(
            log.snapshot(None, None, false)
                .events
                .iter()
                .map(|e| (e.verdict, e.reason.as_str()))
                .collect::<Vec<_>>(),
            [(LogVerdict::Error, "upstream-unreachable")]
        );
    }
}

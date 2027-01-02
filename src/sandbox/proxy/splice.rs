//! The raw L4 (`tcp://`) splice: a tunnel sbx opens and does not read.
//!
//! A `tcp://` allow rule opts a host:port out of inspection entirely, which is what carries a
//! database wire or an ssh session. It keeps the controls a raw stream can carry — the allowlist,
//! host-side DNS, the SSRF guard, the open-splice cap — and loses everything that needs an HTTP head.

use super::*;

/// The most raw L4 (`tcp://`) splices open at once. Each one pins a host thread (and ~6 fds) for the
/// connection's lifetime — there is no per-request turnaround as on the inspected L7 path — so an
/// in-cage agent opening many would otherwise exhaust host threads. A new splice beyond this is
/// refused (a `503` `splice-cap`, pre-200, so the client sees a clean reason) rather than queued.
/// Generous for any realistic interactive use (SSH / database sessions), far below a thread bomb.
pub(super) const MAX_CONCURRENT_SPLICES: usize = 128;

/// An RAII counter guard for the open-splice tally: it increments [`ProxyCtx::splices`] on
/// construction and decrements on drop, so every `splice_l4` exit (including the over-cap refusal and
/// every error path) releases its slot. [`Self::count`] reports the post-increment value, which the
/// caller checks against [`MAX_CONCURRENT_SPLICES`].
pub(super) struct SpliceGuard<'a> {
    counter: &'a AtomicUsize,
    count: usize,
}

impl<'a> SpliceGuard<'a> {
    pub(super) fn new(counter: &'a AtomicUsize) -> Self {
        let count = counter.fetch_add(1, Ordering::SeqCst) + 1;
        SpliceGuard { counter, count }
    }

    pub(super) fn count(&self) -> usize {
        self.count
    }
}

impl Drop for SpliceGuard<'_> {
    fn drop(&mut self) {
        self.counter.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Handle a raw L4 (`tcp://`) splice: a `tcp://` allow rule opted this host:port into an uninspected
/// tunnel ([`EgressPolicy::l4_decision`](crate::allowlist::EgressPolicy::l4_decision)). The
/// connection keeps the controls a raw stream can carry: the host:port allowlist (already matched,
/// and matched again by the supervisor before it opens the connection), host-side DNS, the
/// open-splice cap, and the SSRF guard. It **loses** TLS termination, path/method matching,
/// Host/SNI anti-fronting, and secret
/// redaction (there is no HTTP head to inspect). Failures before the tunnel is accepted are reported
/// as plain-HTTP refusals (the client is still speaking the CONNECT protocol); once `200` is sent the
/// bytes are raw and a mid-stream error simply tears the tunnel down.
pub(super) fn splice_l4(
    mut client: UnixStream,
    connect_host: &str,
    port: u16,
    ctx: &ProxyCtx,
    who: &Who,
) -> io::Result<()> {
    // A destination reserved for named programs (`[network.reserve]`) is refused to any other
    // before a slot is taken, as on the inspected planes. A splice has no head, so no method or path
    // to name.
    if refused_by_reservation(
        ctx,
        who,
        crate::sandbox::control::Proto::Tcp,
        connect_host,
        port,
        None,
        None,
    ) {
        return write_refusal(&mut client, "403 Forbidden", BY_MISMATCH, RESERVED_MESSAGE);
    }
    // Reserve a splice slot up front; the guard releases it on every return below.
    let guard = SpliceGuard::new(&ctx.splices);
    if guard.count() > MAX_CONCURRENT_SPLICES {
        // A raw splice has no HTTP head, so there is no method/path to log.
        ctx.outcome(
            crate::sandbox::control::Proto::Tcp,
            connect_host,
            port,
            None,
            None,
            StatKind::Blocked,
            "splice-cap",
        );
        return write_refusal(
            &mut client,
            "503 Service Unavailable",
            "splice-cap",
            "too many concurrent raw (tcp://) tunnels are open; retry when one closes",
        );
    }

    // The raw upstream, which the supervisor opens: it decides the splice again from its own copy of
    // the policy, resolves a hostname (an IP-literal target, which a splice alone accepts since it
    // needs no SNI, is used as it is), applies the SSRF guard against its deciding rule (a
    // private/metadata address is refused unless the rule names this exact host), and dials. No
    // check comes first: nothing happens between the two on this path. No TLS and no certificate
    // validation either: a raw splice is uninspected by design, and the empty netns + the allowlist
    // are the boundary. A refusal is recorded where the answer comes in, and is a clean refusal here
    // rather than a dropped connection.
    let upstream = match ctx.connect(&super::link::Asked::splice(connect_host, port), None, 0) {
        Ok((stream, _, _)) => stream,
        Err(refusal) => {
            return write_refusal(
                &mut client,
                refusal.status_line(),
                refusal.tag(),
                &refusal.message(connect_host, port),
            );
        }
    };

    // Recorded once the upstream is open and before the client is told: the allow is what was
    // decided and dialed, and a client gone before its `200` arrived left a connection made on its
    // behalf that the log would otherwise never show.
    let allow_seq = ctx.outcome(
        crate::sandbox::control::Proto::Tcp,
        connect_host,
        port,
        None,
        None,
        StatKind::Allow,
        "allowed",
    );
    ctx.set_caller(allow_seq, who);
    // Accept the tunnel — from here every byte is raw and uninspected.
    write_all_str(&mut client, "HTTP/1.1 200 Connection established\r\n\r\n")?;
    // Register the raw tunnel for `sbx net live` for its whole lifetime: `splice_copy` joins both
    // directions before returning, so this guard (dropped after it) stays registered until the tunnel
    // fully closes. A splice is uninspected, so the byte counters reflect raw ciphertext volume.
    let flow = ctx.register_flow(connect_host, port, crate::sandbox::control::Proto::Tcp);
    splice_copy(client, upstream, flow.up.clone(), flow.down.clone())
}

/// Splice a raw TCP tunnel: copy bytes both directions between the cage `client` and the
/// `upstream`. The per-connection read/write timeouts are cleared first, so an idle long-lived
/// tunnel (an interactive SSH session, say) is not killed mid-session.
///
/// The two directions do not end alike, and each way costs something:
///
/// * **client → upstream** runs in a spawned thread. When the client stops sending, the upstream's
///   write half is closed and nothing else: the upstream sees end of input and may still answer,
///   which is what a half-close is for. Until it answers or closes, this thread's own copy stays in
///   its read, and the tunnel holds its thread and its splice slot for as long as the upstream is
///   silent.
/// * **upstream → client** runs in this thread and decides. When it ends, both sockets are shut
///   down fully so the spawned copy's blocked read returns and the join always completes. The cost
///   is a client still sending to an upstream that half-closed: what it sends after that is cut,
///   the rule [`crate::sandbox::forward`]'s bridge follows for the same reason.
pub(super) fn splice_copy(
    client: UnixStream,
    upstream: TcpStream,
    up: Arc<AtomicU64>,
    down: Arc<AtomicU64>,
) -> io::Result<()> {
    splice_copy_with(std::thread::Builder::new(), client, upstream, up, down)
}

/// [`splice_copy`], with the builder of the second direction's thread passed in, so a test can ask
/// for one the host is certain to refuse.
///
/// A refused thread ends the tunnel: the `200` is already sent, so there is no refusal left to
/// write, and both sockets are shut down rather than left to a copy in one direction only.
pub(super) fn splice_copy_with(
    builder: std::thread::Builder,
    client: UnixStream,
    upstream: TcpStream,
    up: Arc<AtomicU64>,
    down: Arc<AtomicU64>,
) -> io::Result<()> {
    // A raw tunnel may idle indefinitely between bursts, so drop the per-connection timeouts the
    // serve loop set (they exist to bound a slow HTTP head, not a long-lived stream). Set on the
    // originals before cloning, since the timeout is a socket-level option shared by the dups.
    let _ = client.set_read_timeout(None);
    let _ = client.set_write_timeout(None);
    let _ = upstream.set_read_timeout(None);
    let _ = upstream.set_write_timeout(None);

    // Two handles per socket (read + write), plus one each to force a full teardown after the first
    // direction ends. `try_clone` dups the fd, so every handle refers to the same socket.
    let mut client_wr = client.try_clone()?;
    let client_shut = client.try_clone()?;
    let mut client_rd = client;
    let mut up_rd = upstream.try_clone()?;
    let up_shut = upstream.try_clone()?;
    let mut up_wr = upstream;

    let copy_up = move || {
        // Count client→upstream bytes (`up`). The counting writer is temporary, so `up_wr` is free to
        // shut down after the copy. On a raw splice these are ciphertext bytes (the tunnel is opaque).
        let _ = io::copy(&mut client_rd, &mut CountingWriter::new(&mut up_wr, up));
        // client → upstream finished: half-close the upstream's write so it observes EOF.
        let _ = up_wr.shutdown(std::net::Shutdown::Write);
    };
    let spawned = crate::sandbox::conncap::spawn_joinable(builder, "egress proxy tunnel", copy_up);
    let Some(t) = spawned else {
        let _ = client_shut.shutdown(std::net::Shutdown::Both);
        let _ = up_shut.shutdown(std::net::Shutdown::Both);
        return Err(io::Error::other(
            "no thread for the tunnel's client-to-upstream direction",
        ));
    };
    // Count upstream→client bytes (`down`) through the counting reader (temporary, so `up_rd` remains
    // usable — though it is not needed after this copy).
    let _ = io::copy(&mut CountingReader::new(&mut up_rd, down), &mut client_wr);
    // upstream → client finished: half-close the client's write, then force both sockets fully down
    // so the spawned thread's blocked read returns and the join below always completes.
    let _ = client_wr.shutdown(std::net::Shutdown::Write);
    let _ = client_shut.shutdown(std::net::Shutdown::Both);
    let _ = up_shut.shutdown(std::net::Shutdown::Both);
    let _ = t.join();
    Ok(())
}

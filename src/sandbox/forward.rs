//! Loopback port forwarding — host → cage, the reverse of [`super::egress`].
//!
//! [`super::egress`] bridges the cage's loopback *out* to a host filtering proxy over a bound
//! Unix socket; this module bridges a host loopback TCP port *into* the cage so a host process
//! (a browser chasing an OAuth `localhost:<port>` callback, or a developer opening a cage-run
//! dev server) can reach a service the agent started inside the empty-netns cage.
//!
//! A forward has **two** ports: the one bound on the host, and the one the caged service listens
//! on. `forward = [9119]` makes them equal; `forward = ["9200:9119"]` moves the host side alone,
//! which is how a host-port collision is resolved without touching the app. The cage side is the
//! forward's identity — it names which in-cage service is being published — so it keys the merge
//! and names the socket, and a higher layer restating it moves the host port rather than opening a
//! second hole. See [`ForwardPort`] for what that costs an OAuth callback, whose host port is fixed
//! by its provider and must not be moved.
//!
//! The shape is the egress forwarder's mirror, with the listener and the dialer swapped:
//!
//! - the host binds a `TcpListener` on `127.0.0.1:<host port>` (and on `[::1]:<host port>`, when
//!   the host has IPv6 loopback, so a `localhost` callback the browser sends over IPv6 is caught
//!   too) for each declared forward — loopback only, never an external interface, and
//!   **fail-closed on collision** on either address: sbx does not pick an ephemeral substitute,
//!   because it cannot know what the caller published, so a port already in use aborts the launch
//!   with a message pointing at the remap form;
//! - a per-launch host directory is bound read-write into the cage at `/tmp/sbx-forward`, so the
//!   in-cage forwarder can create its per-port Unix socket there and the host sees the same inode;
//! - inside the cage a `socat UNIX-LISTEN:<cage path>,fork TCP-CONNECT:127.0.0.1:<cage port>`
//!   forwarder accepts a Unix connection (from the host, for each accepted TCP conn) and bridges it
//!   to the cage's own loopback — where the agent's service listens;
//! - on the host, each accepted TCP connection is pumped to the matching Unix socket in a
//!   bidirectional copy, so bytes flow browser ↔ cage service through the one shared inode.
//!
//! Teardown is deterministic: the accept loops poll a shared shutdown flag (each listener is
//! non-blocking), so dropping the [`Forwarder`] guard stops them, closes the listeners, and frees
//! the host ports before the drop returns — a later launch (e.g. a sequential `sbx upgrade` group)
//! can rebind the same port.
//!
//! Security does not rest on the forwarder: it is a deliberately-declared, loopback-only,
//! trusted-only inbound hole (see `forward` in the config), not a widening of egress. The empty
//! netns and the egress allowlist are unchanged — the forward is orthogonal to them. Under
//! `network = "shared"` the cage shares the host netns, so a cage service on `127.0.0.1:<port>`
//! is already on host loopback and this forwarder is a redundant no-op (the launcher skips it
//! with a note).

use super::binds::ExtraBind;
use super::launchdir::{LiveDir, fresh_dir};
use super::locks::locked;
use crate::config::ForwardPort;
use crate::store::Layout;
use std::ffi::OsString;
use std::io;
use std::net::{Shutdown, TcpListener, TcpStream};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{DirBuilderExt, FileTypeExt};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::JoinHandle;

/// Where the per-launch host directory appears in the cage. Under the `/tmp` tmpfs (a writable
/// mountpoint — a bind onto the read-only root would fail), and a single dir carries every
/// per-port socket the in-cage forwarder creates, so one `ExtraBind` covers all ports.
const CAGE_FORWARD_DIR: &str = "/tmp/sbx-forward";

/// A cap on live host→cage connections per listener, matching [`super::proxy::serve`]'s shape: a
/// connection beyond the cap is refused (fail-closed) rather than allowed to pin a thread.
///
/// What it counts is connections, and a connection is two threads: the one
/// [`super::conncap::spawn_conn`] starts, and the inner copy [`bridge`] spawns beside it so a peer
/// that only ever reads cannot wedge the other direction. Each listener carries its own count,
/// since [`accept_loop`] builds a [`super::conncap::ConnCap`] of its own, so a forward that binds
/// both `127.0.0.1` and `[::1]` admits this many on each.
const MAX_CONCURRENT_CONNS: usize = 512;

/// The longest an accept loop waits in `poll(2)` before re-reading the shutdown flag, in
/// milliseconds.
///
/// It bounds **teardown only**. The wait ends as soon as the listener has a connection, so this
/// number never reaches a peer: it says how long after dropping the guard a loop may still be
/// parked before it notices and frees its port. Large enough that an idle port costs nothing —
/// an idle listener wakes 50 times a second and does nothing else.
///
/// It used to be a `thread::sleep` between non-blocking `accept()` calls, and then it bounded
/// latency as well: nothing woke the loop when a connection arrived, so a peer that opened one
/// just after a nap waited out the remainder before its first byte moved. Measured on the
/// sequential arrivals an interactive caller makes — a browser, a `curl` — that was the whole
/// interval on every connection rather than half of it on some, because the loop napped after
/// serving each one and the next connection landed inside that nap.
const ACCEPT_POLL_MS: libc::c_int = 20;

/// A running forward session's host-side resources: the per-launch directory (whose socket files
/// the in-cage forwarder creates) and the accept-loop threads. Dropping the guard signals the loops
/// to stop, joins them (so their listeners close and the host ports are freed), then removes the
/// directory with whatever the cage left in it, a directory it made read-only included, the way
/// [`fresh_dir`] empties one.
pub(crate) struct Forwarder {
    dir: PathBuf,
    shutdown: Arc<AtomicBool>,
    accepts: Vec<JoinHandle<()>>,
    /// This process's hold on `dir`, given back once `Drop` has removed it: a field drops after
    /// the body of `Drop::drop`.
    _live: LiveDir,
}

impl Drop for Forwarder {
    fn drop(&mut self) {
        // Signal every accept loop to stop, then join them: each notices the flag within one poll
        // interval, returns, and drops its listener — so the host ports are provably free once this
        // returns (a sequential re-launch can rebind them). Only then remove the per-launch dir, by
        // the forced removal: the cage may have left a read-only directory inside it.
        self.shutdown.store(true, Ordering::Relaxed);
        for h in self.accepts.drain(..) {
            let _ = h.join();
        }
        let _ = super::gc::force_remove_dir_all(&self.dir);
    }
}

/// What a forward-bearing launch injects into the cage: the directory bind (so the in-cage
/// forwarder can create its per-port sockets) and the per-port forwards the wrapper script
/// starts.
pub(crate) struct Wiring {
    pub(crate) binds: Vec<ExtraBind>,
    pub(crate) forwards: Vec<Forward>,
}

/// One declared forward: the cage loopback port (where the agent's service listens) and the
/// in-cage path of the Unix socket the host pumps into. The host port is not named here because
/// nothing inside the cage can observe it — the cage side of a forward is the same whether the
/// host bound the same port or another one.
#[derive(Clone)]
pub(crate) struct Forward {
    pub(crate) cage_port: u16,
    pub(crate) cage_uds: PathBuf,
}

/// Whether a launch under `network` relays its `forward` ports. Under `network = "shared"` the
/// cage's loopback is the host's, and nothing is bound for them.
pub(super) fn relays(network: &crate::config::NetworkPolicy) -> bool {
    !matches!(network, crate::config::NetworkPolicy::Shared)
}

/// Why `ports` cannot all be bound, when two of them claim one host port.
///
/// The bind error alone would blame the host ("already in use — another login, or a host service on
/// :9200") for what is sbx's own configuration double-booking a port, so the two cage ports that
/// collided are named and the caller knows which entry to change. Resolution keys forwards by cage
/// port, so this is reachable only across *different* cage ports, never from a duplicate of one.
pub(super) fn claimed_twice(ports: &[ForwardPort]) -> Option<String> {
    let mut claimed = std::collections::HashMap::with_capacity(ports.len());
    ports.iter().find_map(|second| {
        let first = *claimed.entry(second.host).or_insert(second.cage);
        (first != second.cage).then(|| {
            format!(
                "`forward` claims host port {host} twice — for cage port {first} and for cage \
                 port {second}. One host port reaches one cage port; give each its own.",
                host = second.host,
                second = second.cage,
            )
        })
    })
}

/// Start the host listeners for `ports` and return the cage wiring plus a guard owning the on-disk
/// dir and the accept threads. Each listener is bound before this returns, so the host port answers
/// (its backlog queues connections) from the moment the launch is up — never a first-request race
/// (mirrors [`super::egress::start`]). The primary `127.0.0.1` bind fails the launch **closed** with
/// a message naming the port when it is already in use: sbx does not pick an ephemeral substitute,
/// because nothing tells it what the caller published — an OAuth redirect URL is fixed by its
/// provider, and a moved dev-server port is one the caller must be told about. Moving off a taken
/// host port is the remap form's job, and the message says so. The `[::1]` bind catches a
/// `localhost` callback the browser sends over IPv6; a host without IPv6 loopback keeps the v4 path
/// alone, and a `[::1]` port another process holds fails the launch closed like a taken v4 one.
///
/// A failure part-way through leaves nothing running: the [`Forwarder`] guard is constructed before
/// the first bind and every listener is registered in it as it is spawned, so an error returns by
/// dropping the guard — which is the same teardown a successful launch gets.
pub(crate) fn start(
    layout: &Layout,
    mut ports: Vec<ForwardPort>,
) -> io::Result<(Forwarder, Wiring)> {
    crate::store::ensure(layout)?;
    // Canonical order only. Reducing two entries that share a cage port is resolution's job (it
    // keys them and keeps the last), so by the time a list reaches here every cage port is already
    // distinct and there is nothing left to collapse.
    ports.sort_unstable_by_key(|f| (f.cage, f.host));
    // Port 0 is no port: bound on the host it hands out an ephemeral one, the substitute this
    // module refuses to pick, and on the cage side it names no service. Resolution drops such an
    // entry with a warning (`parse_forward_entry`); refused here as well, since a `ForwardPort` can
    // be built without passing through it.
    if let Some(zero) = ports.iter().find(|f| f.host == 0 || f.cage == 0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("`forward` entry `{zero}` names port 0, which is not a port"),
        ));
    }
    // Two forwards claiming one host port cannot both be bound: said ahead of the bind.
    if let Some(why) = claimed_twice(&ports) {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, why));
    }

    let parent = forward_dir(layout.data_dir());
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&parent)?;
    let dir = parent.join(dir_name(std::process::id()));
    let live = LiveDir::take(&dir)?;
    fresh_dir(&dir)?;

    let shutdown = Arc::new(AtomicBool::new(false));
    // The guard owns the partial state from here on, before the first bind can fail. Every listener
    // is registered in it as it is spawned, so an error on a later port drops the guard on the way
    // out — which stops and joins the accept loops already running, closes their listeners (freeing
    // the host ports) and removes the directory. Built at the end of the loop instead, an early
    // return left those threads detached and their ports bound for the life of the process: a
    // multi-app run (`sbx upgrade`) continues past a failed launch, so the next app to declare that
    // port was refused by sbx's own listener under a message blaming "another login, or a host
    // service".
    let mut guard = Forwarder {
        dir: dir.clone(),
        shutdown: shutdown.clone(),
        accepts: Vec::new(),
        _live: live,
    };
    let mut forwards = Vec::with_capacity(ports.len());

    for &fwd in &ports {
        // The host-side socket every listener for this forward bridges into; the in-cage forwarder
        // binds it through the shared dir, and the host connects to the same inode. Named by the
        // **cage** port, which is what identifies a forward — so two entries can never name one
        // socket, and the name matches the `TCP-CONNECT` the in-cage `socat` is given.
        let host_sock = dir.join(socket_name(fwd.cage));

        // v4 loopback is mandatory — `127.0.0.1`, never the wildcard, so the port is never exposed
        // on an external interface. Fail-closed on any bind error, naming the port and both likely
        // causes (already in use, or a privileged port needing capabilities we do not hold), plus
        // the way out: the remap form moves the host side without touching the caged service.
        let host = fwd.host;
        let v4 = TcpListener::bind(("127.0.0.1", host)).map_err(|e| {
            io::Error::new(
                e.kind(),
                format!(
                    "cannot bind host port {host} for forward ({e}) — it is already in use \
                     (another login, or a host service on :{host}), or binding it needs \
                     privilege. To reach the cage's :{cage} from a free host port instead, \
                     forward `<port>:{cage}`",
                    cage = fwd.cage,
                ),
            )
        })?;
        guard
            .accepts
            .push(spawn_accept(v4, host_sock.clone(), shutdown.clone())?);

        // v6 loopback (`::1`): many hosts resolve `localhost` to `::1` first, so binding it too
        // catches an IPv6 callback. Skipped only on a host without IPv6 loopback, where no
        // `localhost` connection can go that way. Anything else fails closed like the v4 bind: a
        // `[::1]:<port>` another process holds would receive every connection a browser sends to
        // `localhost` over IPv6, an OAuth callback's code among them, while the forward reads as up.
        match TcpListener::bind(("::1", host)) {
            Ok(v6) => guard
                .accepts
                .push(spawn_accept(v6, host_sock.clone(), shutdown.clone())?),
            Err(e) if no_ipv6_loopback(&e) => {}
            Err(e) => {
                // The cause is named only when the errno says it; any other failure is quoted as
                // itself.
                let held = match e.kind() {
                    io::ErrorKind::AddrInUse => {
                        " — another process holds it there, and a `localhost` connection a \
                         browser sends over IPv6 would reach it instead of the cage"
                    }
                    _ => "",
                };
                return Err(io::Error::new(
                    e.kind(),
                    format!(
                        "cannot bind host port {host} on `[::1]` for forward ({e}){held}. To \
                         reach the cage's :{cage} from a free host port instead, forward \
                         `<port>:{cage}`",
                        cage = fwd.cage,
                    ),
                ));
            }
        }

        forwards.push(Forward {
            cage_port: fwd.cage,
            cage_uds: PathBuf::from(format!("{CAGE_FORWARD_DIR}/p-{}.sock", fwd.cage)),
        });
    }

    // One bind carries the whole per-launch dir; the in-cage forwarder creates its per-port socket
    // files inside it, and the host connects to the same inode. Writable so the cage can create and
    // unlink its sockets — which is why the host resolves one of those names exactly once, in
    // `dial_cage_socket`, rather than on every connection.
    let binds = vec![ExtraBind {
        src: dir,
        dest: PathBuf::from(CAGE_FORWARD_DIR),
        writable: true,
    }];

    Ok((guard, Wiring { binds, forwards }))
}

/// Whether a failed `[::1]` bind means the host has no IPv6 loopback to bind, rather than that the
/// port is held there: the address is not configured (`EADDRNOTAVAIL`), or the family is not built
/// in (`EAFNOSUPPORT`).
fn no_ipv6_loopback(e: &io::Error) -> bool {
    matches!(
        e.raw_os_error(),
        Some(libc::EADDRNOTAVAIL | libc::EAFNOSUPPORT)
    )
}

/// The directory the forward directory of each launch is made in.
pub(super) fn forward_dir(data_dir: &Path) -> PathBuf {
    data_dir.join("forward")
}

/// The name of the socket of the forward of `cage_port`, in the directory of its launch.
pub(super) fn socket_name(cage_port: u16) -> String {
    format!("p-{cage_port}.sock")
}

/// The name of the forward directory of the process `pid`: `fwd-<pid>`.
///
/// Its width is part of two contracts. `sbx gc` reads the pid off it to sweep a dead launch's
/// directory, and the data-directory cap reserves room for the socket inside it
/// ([`crate::store::Layout`]'s longest socket suffix): a wider name would overrun `sun_path` under a
/// data directory the cap accepts.
pub(crate) fn dir_name(pid: u32) -> String {
    format!("fwd-{pid}")
}

/// Put `listener` into non-blocking mode and spawn its accept loop. Non-blocking so the loop can
/// poll the shutdown flag between accepts and exit promptly when the guard drops.
///
/// Either step failing is an error, which fails the launch through the guard like a refused bind.
/// Left blocking, the loop would sit in `accept` and never read the flag, and the guard's join
/// would wait on it for good; a thread the host refuses panicked in `std::thread::spawn`.
fn spawn_accept(
    listener: TcpListener,
    sock: PathBuf,
    shutdown: Arc<AtomicBool>,
) -> io::Result<JoinHandle<()>> {
    // Named like every other refusal of `start`, which carries the port: the bare error would read
    // `sbx: Cannot allocate memory` with nothing to say which forward it stopped.
    let at = listener.local_addr();
    spawn_accept_with(std::thread::Builder::new(), listener, sock, shutdown).map_err(|e| {
        let what = match at {
            Ok(addr) => format!("cannot serve host port {} on {}", addr.port(), addr.ip()),
            Err(_) => "cannot serve a host port".to_string(),
        };
        io::Error::new(e.kind(), format!("{what} for forward ({e})"))
    })
}

/// [`spawn_accept`], with the builder of the loop's thread passed in, so a test can ask for one
/// the host is certain to refuse.
fn spawn_accept_with(
    builder: std::thread::Builder,
    listener: TcpListener,
    sock: PathBuf,
    shutdown: Arc<AtomicBool>,
) -> io::Result<JoinHandle<()>> {
    listener.set_nonblocking(true)?;
    builder.spawn(move || accept_loop(listener, sock, shutdown, MAX_CONCURRENT_CONNS))
}

/// Per-listener accept loop: for each accepted host TCP connection, connect to the in-cage
/// forwarder's Unix socket and pump bytes both ways in a fresh thread. The listener is non-blocking,
/// so the loop polls the `shutdown` flag and returns when the guard signals teardown (dropping the
/// listener, freeing the port). The in-cage socket may not exist yet when the host accepts (the cage
/// forwarder binds it after the cage starts); a connect then fails and the connection is dropped —
/// the browser retries, and a dev server is up long before the user curls. Any other connection
/// that could not be bridged is said on stderr ([`bridge_failure`]).
///
/// The ceiling and the accept-error policy are [`super::conncap`]'s, not this loop's own: the slot
/// is taken by the operation that tests it ([`super::conncap::ConnCap::take`]), and an accept that
/// fails for anything but "nothing pending" names this plane and pauses
/// ([`super::conncap::accept_backoff`]) instead of being folded into the idle case, where a listener
/// that had stopped accepting read as an idle port for the rest of the session. `most` is that
/// ceiling, [`MAX_CONCURRENT_CONNS`] outside a test.
fn accept_loop(listener: TcpListener, sock: PathBuf, shutdown: Arc<AtomicBool>, most: usize) {
    let cap = super::conncap::ConnCap::new(most);
    let port = listener.local_addr().map(|a| a.port()).unwrap_or_default();
    // Shared by this listener's connections, each on its own thread, so a run of failures is said
    // once per interval rather than once per connection.
    let failures = Arc::new(std::sync::Mutex::new(super::conncap::Refusals::new()));
    loop {
        if shutdown.load(Ordering::Relaxed) {
            return;
        }
        let stream = match listener.accept() {
            Ok((s, _)) => s,
            // The listener is non-blocking, so "nothing pending" is the ordinary idle state: wait
            // on the listener itself, then re-read the shutdown flag. It is matched first because
            // it is the only error this loop is entitled to swallow.
            //
            // Waiting in `poll` rather than in `sleep` is what keeps the interval off the peer's
            // path: it returns the moment the listener has a connection, so the timeout bounds
            // teardown alone (see [`ACCEPT_POLL_MS`]). The same shape `fs_watch`'s event loop
            // uses, and for the same reason — wake on the event, not on the clock.
            //
            // Its result is deliberately not inspected. A timeout, an `EINTR` and a readable
            // listener all lead to the same next step, and an error condition on the listener is
            // left to the `accept` below to report through [`super::conncap::accept_backoff`], so
            // this stays one place where an accept failure is named rather than two.
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                let mut pfd = libc::pollfd {
                    fd: listener.as_raw_fd(),
                    events: libc::POLLIN,
                    revents: 0,
                };
                // SAFETY: one valid `pollfd` naming the listener this loop owns, waited for a
                // bounded time; `poll` writes only `revents`.
                unsafe { libc::poll(&mut pfd, 1, ACCEPT_POLL_MS) };
                continue;
            }
            // Anything else is a real failure — host fd exhaustion (`EMFILE`) above all, which is
            // when a machine can least afford a spinning thread. Every other plane in this tree
            // says so on stderr; a silent one leaves a forward that answers TCP and carries nothing
            // with no diagnosis anywhere.
            Err(e) => {
                super::conncap::accept_backoff("forward", &e);
                continue;
            }
        };
        // The accepted stream inherits nothing from the non-blocking listener on Linux, but make it
        // explicit: the bridge uses a simple blocking read/write loop.
        let _ = stream.set_nonblocking(false);
        // Nagle off, for the reason every leg of the egress plane already states: a server answers
        // with a head then a body, and Nagle holds the second write until the first is acknowledged.
        // On a connection that stays open the wait is a delayed ACK — tens of milliseconds per
        // response, on a loopback hop with no congestion for Nagle to protect anyone from. This is
        // the leg the browser reads, so the stall lands on the interactive path.
        let _ = stream.set_nodelay(true);
        // Past the ceiling the stream is dropped, which closes it (fail-closed) rather than pinning
        // another thread.
        let Some(slot) = cap.take() else { continue };
        let sock = sock.clone();
        let failures = Arc::clone(&failures);
        super::conncap::spawn_conn("forward", move || {
            let _slot = slot;
            let bridged = bridge(stream, &sock);
            if let Some(line) = bridge_failure(&failures, port, bridged, std::time::Instant::now())
            {
                crate::diag::error(&line);
            }
        });
    }
}

/// Whether a connection that could not be bridged is let go in silence: only when the in-cage
/// forwarder has not bound its socket yet (`NotFound`), the ordinary state of a cage still starting,
/// which a client's retry outlives.
///
/// Anything else is said, because each is a forward that answers TCP and carries nothing: a socket
/// left by a forwarder that has died (`ConnectionRefused`), something else the cage put at the name,
/// a forwarder that took no connection within the dial's deadline, or a host out of descriptors to
/// copy with. Dropped with the rest, the forward read as up while every byte sent to it was lost.
fn goes_unsaid(e: &io::Error) -> bool {
    e.kind() == io::ErrorKind::NotFound
}

/// What to say about one connection on host `port` that [`bridge`] ended with `bridged` at `now`,
/// under `failures`, the listener's count. A failure [`goes_unsaid`] or not is let go; any other
/// is said when a line is due, the line covering every failure since the last one. A connection
/// bridged says what a run of failures left unsaid, if any, so the end of a run is not lost.
fn bridge_failure(
    failures: &std::sync::Mutex<super::conncap::Refusals>,
    port: u16,
    bridged: io::Result<()>,
    now: std::time::Instant,
) -> Option<String> {
    let mut count = locked(failures);
    let (n, why) = match bridged {
        Ok(()) => (count.served()?, String::new()),
        Err(e) if goes_unsaid(&e) => return None,
        Err(e) => (count.refused(now)?, format!(" ({e})")),
    };
    let which = match n {
        1 => "a connection".to_string(),
        n => format!("{n} connections, counted since the last such line,"),
    };
    Some(format!(
        "sbx: forward :{port}: {which} could not be bridged into the cage{why}"
    ))
}

/// Pump one TCP connection to the in-cage forwarder's Unix socket, both ways.
///
/// The cage side is reached through [`dial_cage_socket`], never by dialing the path directly: the
/// name lives in a directory the cage can write. The copying itself is [`pump_tcp_uds`].
fn bridge(client: TcpStream, sock: &Path) -> io::Result<()> {
    let uds = dial_cage_socket(sock)?;
    pump_tcp_uds(client, uds)
}

/// Copy a TCP connection and a Unix-socket connection into each other until one side ends, then
/// tear both sockets down so neither copy can hang. The shape is the proxy's raw tunnel
/// (`proxy::splice::splice_copy`), and for the same reason.
///
/// The half-close each direction sends on EOF is what a well-behaved peer needs, and it is not
/// enough on its own: this used to spawn both copies and join both, so the bridge returned only
/// when *both* directions had ended. A cage service that goes away (socat dies with the cage) EOFs
/// the cage→host direction while a host client that is merely idle — a browser holding a keep-alive
/// connection — sends nothing and closes nothing, so the host→cage copy stayed blocked in `read`
/// forever, pinning its thread and, through the [`super::conncap::ConnSlot`] `accept_loop` holds
/// for it, one of the [`MAX_CONCURRENT_CONNS`] slots for the life of the process.
///
/// So the cage→host direction runs inline and decides: when it ends, both sockets are shut down
/// `Both`, which returns the spawned copy's blocked read and makes the join always complete.
///
/// Shared with [`super::nettap`], whose captured connections have exactly this shape — a cage-side
/// TCP stream and a host-side Unix socket to the proxy — so the teardown rule keeps one spelling.
pub(super) fn pump_tcp_uds(client: TcpStream, uds: UnixStream) -> io::Result<()> {
    pump_tcp_uds_with(std::thread::Builder::new(), client, uds)
}

/// [`pump_tcp_uds`], with the builder of the host-to-cage direction's thread passed in, so a test
/// can ask for one the host is certain to refuse.
///
/// A refused thread ends the connection, both sockets shut down rather than left to a copy in one
/// direction only, and is an error: the bare `std::thread::spawn` panicked there instead.
fn pump_tcp_uds_with(
    builder: std::thread::Builder,
    client: TcpStream,
    uds: UnixStream,
) -> io::Result<()> {
    // Two handles per socket (read + write), plus one each to force the teardown after the inline
    // copy ends. `try_clone` dups the fd, so every handle refers to the same socket.
    let mut client_rd = client.try_clone()?;
    let client_shut = client.try_clone()?;
    let mut client_wr = client;
    let mut uds_wr = uds.try_clone()?;
    let uds_shut = uds.try_clone()?;
    let mut uds_rd = uds;

    let copy_in = move || {
        let _ = std::io::copy(&mut client_rd, &mut uds_wr);
        // The browser half closed (or the TCP conn ended) → tell the cage forwarder by shutting
        // the UDS write half, so it sees EOF and stops responding; the inline copy then reads 0.
        let _ = uds_wr.shutdown(Shutdown::Write);
    };
    let Some(t) = super::conncap::spawn_joinable(builder, "forward", copy_in) else {
        let _ = client_shut.shutdown(Shutdown::Both);
        let _ = uds_shut.shutdown(Shutdown::Both);
        return Err(io::Error::other(
            "no thread for the connection's host-to-cage direction",
        ));
    };
    let _ = std::io::copy(&mut uds_rd, &mut client_wr);
    // The cage half closed → tell the browser by shutting the TCP write half, then force both
    // sockets fully down so the spawned copy's read returns and the join below always completes.
    let _ = client_wr.shutdown(Shutdown::Write);
    let _ = client_shut.shutdown(Shutdown::Both);
    let _ = uds_shut.shutdown(Shutdown::Both);
    let _ = t.join();
    Ok(())
}

/// Connect to a socket whose name the cage owns, refusing to follow a name the cage has replaced.
/// The in-cage forwarder's sockets are dialed through it, and so is the private bus the
/// notifications relay attaches to ([`super::notify_relay`]), whose socket sits in a directory
/// bound read-write the same way.
///
/// The per-launch directory is bound into the cage **read-write** — the in-cage `socat` has to
/// create and unlink its own sockets there — so every name inside it belongs to the workload, and
/// the host dials one of those names once per accepted connection. A path-based `connect(2)`
/// resolves symlinks in the **host's** mount namespace, so `unlink p-9119.sock; ln -s
/// /var/run/docker.sock p-9119.sock` would splice a host client into a host daemon of the cage's
/// choosing: not an exfiltration channel back into the cage (its netns is empty, so it cannot dial
/// the forward itself), but a confused deputy — the host client's bytes reach a service it never
/// asked for, and the forward's one guarantee, that this port reaches the caged service, is gone.
/// The targets need no guessing either: a bind mount shows its source in the cage's own
/// `/proc/self/mountinfo`.
///
/// Re-checking the name before each dial would only narrow the window, since the cage can swap it
/// back and forth as fast as it likes. So the name is resolved **once** and the connection is made
/// to what that resolution pinned. `O_PATH` opens the entry without opening what it holds — a
/// socket cannot be opened for I/O at all — and `O_NOFOLLOW` beside it makes the descriptor refer
/// to a symlink *itself* rather than to its target, so reading the type off that descriptor refuses
/// a link, a regular file, a fifo or a directory left at the name instead of dialing through it.
/// Only a real socket gets past, and the connect then names the pinned inode through
/// `/proc/self/fd`, so what the cage does to the name afterwards cannot move the connection.
///
/// A missing socket keeps its old meaning — the cage forwarder may simply not have bound it yet,
/// and the caller drops that connection for the client to retry.
///
/// The connect itself waits at most [`DIAL_DEADLINE`]. A listener whose backlog is full puts a
/// stream connect to sleep until it drains, and one at a name the cage chose may never drain: the
/// cage can bind it, fill it and stop accepting, which held the dialing host thread — and a
/// teardown joining it — for good.
pub(crate) fn dial_cage_socket(sock: &Path) -> io::Result<UnixStream> {
    dial_held(&hold_cage_socket(sock)?)
}

/// The socket at `sock` as it is now, held by a descriptor that opens nothing: the half of
/// [`dial_cage_socket`] that reads the name, and the only one.
fn hold_cage_socket(sock: &Path) -> io::Result<std::fs::File> {
    // Opened by the syscall rather than through `OpenOptions::custom_flags`, which cannot carry
    // `O_PATH` on the target this binary ships as. `OpenOptions` masks the custom flags with
    // `!O_ACCMODE` so they cannot disturb the access mode Rust set; glibc spells `O_ACCMODE` `3`,
    // and musl spells it `0o10000003`, because musl defines `O_SEARCH` as `O_PATH` and folds it into
    // the access mode. Under musl the mask therefore ate the one flag this open exists for: the
    // kernel then met a socket without it, `open(2)` answers that with `ENXIO`, and every forwarded
    // connection was accepted and closed with the error swallowed at the call site. A host-target
    // test run cannot see it — the same source is correct against glibc — so the flags are passed
    // as written, where no library may reinterpret them.
    let c_sock = std::ffi::CString::new(sock.as_os_str().as_encoded_bytes()).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            // Under the data directory the environment places, so its name is written out.
            format!(
                "`{}` cannot name a socket to dial — the path holds a NUL byte",
                crate::diag::visible_path(sock)
            ),
        )
    })?;
    // SAFETY: c_sock is a live NUL-terminated path for the duration of the call.
    let fd = unsafe {
        libc::open(
            c_sock.as_ptr(),
            libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: fd is a fresh owned descriptor; the File takes sole ownership and closes it.
    let pinned = unsafe { <std::fs::File as std::os::fd::FromRawFd>::from_raw_fd(fd) };
    if !pinned.metadata()?.file_type().is_socket() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            // Under the data directory the environment places, so its name is written out.
            format!(
                "`{}` is not a socket: the cage left something else at that name, and nothing \
                 is dialed through it until a socket is back",
                crate::diag::visible_path(sock)
            ),
        ));
    }
    Ok(pinned)
}

/// Connect to the socket [`hold_cage_socket`] held, whatever its name leads to now.
fn dial_held(pinned: &std::fs::File) -> io::Result<UnixStream> {
    let stream = super::broker::connect_unix_within(
        Path::new(&format!("/proc/self/fd/{}", pinned.as_raw_fd())),
        DIAL_DEADLINE,
    )?;
    // The bound was for the connect alone: what is written afterwards blocks as before.
    stream.set_write_timeout(None)?;
    Ok(stream)
}

/// The longest [`dial_cage_socket`] waits for the cage's listener to take a connection. A listener
/// that accepts at all takes one far sooner; past this the cage is not serving the name.
const DIAL_DEADLINE: std::time::Duration = std::time::Duration::from_secs(5);

/// Wrap `cmd` so the cage starts the in-cage forwarders before running it: a static bash that
/// backgrounds one `socat UNIX-LISTEN → TCP-CONNECT` per declared port (stdio detached so it
/// never touches the terminal), then `exec`s the real command — which therefore stays the cage's
/// main process, leaving an interactive `sbx run`'s pty job control unchanged. The command rides `"$@"`
/// positionally, so nothing the agent controls is ever interpolated into the script (no shell
/// injection, non-UTF-8 argv preserved); only sbx-owned ASCII — the socat store path, the
/// `/tmp/sbx-forward` socket paths, and the port numbers — goes into the script string. Mirrors
/// [`super::egress::wrap_command`].
pub(crate) fn wrap_command(
    socat: &Path,
    bash: &Path,
    forwards: &[Forward],
    cmd: Vec<OsString>,
) -> Vec<OsString> {
    let mut preamble = String::new();
    for f in forwards {
        preamble.push_str(&format!(
            "{socat} {half_closed} UNIX-LISTEN:{uds},fork TCP-CONNECT:127.0.0.1:{port},nodelay \
             </dev/null >/dev/null 2>&1 & ",
            socat = socat.to_string_lossy(),
            half_closed = super::egress::HALF_CLOSED,
            uds = f.cage_uds.display(),
            port = f.cage_port,
        ));
    }
    // Share the `bash -c '<preamble> exec -- "$@"'` assembly with the egress forwarder — same
    // positional-argv, exec-the-command shape, only the socat preamble differs.
    super::egress::wrap_background(bash, &preamble, "sbx-forward", cmd)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::TmpDir;
    use std::io::{Read, Write};
    use std::time::Duration;

    /// A connection made before the in-cage forwarder has bound its socket goes unsaid, since the
    /// client's retry outlives it; one that meets a dead forwarder's socket, something else at the
    /// name, or a forwarder that never takes it is said, being a forward that carries nothing.
    #[test]
    fn only_a_forwarder_not_bound_yet_goes_unsaid() {
        let kind = |k| io::Error::new(k, "x");
        assert!(goes_unsaid(&kind(io::ErrorKind::NotFound)));
        for k in [
            io::ErrorKind::ConnectionRefused,
            io::ErrorKind::InvalidInput,
            io::ErrorKind::TimedOut,
            io::ErrorKind::Other,
        ] {
            assert!(!goes_unsaid(&kind(k)), "{k:?}");
        }
    }

    /// A connection that could not be bridged is said once per interval for a listener, the line
    /// counting the failures it covers; one bridged, or one the forwarder was not bound for yet,
    /// is not.
    #[test]
    fn a_run_of_bridge_failures_is_said_once_per_interval() {
        let failures = std::sync::Mutex::new(super::super::conncap::Refusals::new());
        let refused = || Err(io::Error::from(io::ErrorKind::ConnectionRefused));
        let t0 = std::time::Instant::now();
        assert_eq!(bridge_failure(&failures, 9119, Ok(()), t0), None);
        assert_eq!(
            bridge_failure(
                &failures,
                9119,
                Err(io::Error::from(io::ErrorKind::NotFound)),
                t0
            ),
            None
        );
        let first = bridge_failure(&failures, 9119, refused(), t0).expect("the first is said");
        assert!(
            first.starts_with(
                "sbx: forward :9119: a connection could not be bridged into the cage ("
            ),
            "{first}"
        );
        assert_eq!(bridge_failure(&failures, 9119, refused(), t0), None);
        let later = t0 + super::super::conncap::REFUSALS_EVERY;
        let line = bridge_failure(&failures, 9119, refused(), later).expect("the next interval");
        assert!(line.contains(": 2 connections, counted since"), "{line}");
        // A failure counted and not yet said is said by the next connection bridged.
        assert_eq!(bridge_failure(&failures, 9119, refused(), later), None);
        assert_eq!(
            bridge_failure(&failures, 9119, Ok(()), later).as_deref(),
            Some("sbx: forward :9119: a connection could not be bridged into the cage")
        );
        assert_eq!(bridge_failure(&failures, 9119, Ok(()), later), None);
    }

    /// An accept loop the host refuses a thread for is an error, so the launch fails through its
    /// guard rather than panicking with a port bound and nothing serving it.
    #[test]
    fn an_accept_loop_without_its_thread_is_an_error() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let refused = spawn_accept_with(
            std::thread::Builder::new().stack_size(usize::MAX / 8),
            listener,
            PathBuf::from("/nonexistent"),
            Arc::new(AtomicBool::new(true)),
        );
        assert!(refused.is_err());
    }

    /// A connection whose host-to-cage thread the host refuses ends as an error, both its sockets
    /// shut down, rather than panicking or leaving one direction copying alone. The refusal is a
    /// stack no host can reserve.
    #[test]
    fn a_connection_without_its_second_thread_ends_as_an_error() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let mut browser = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (client, _) = listener.accept().unwrap();
        let (uds, mut cage) = UnixStream::pair().unwrap();
        let (done_tx, done_rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let ended = pump_tcp_uds_with(
                std::thread::Builder::new().stack_size(usize::MAX / 8),
                client,
                uds,
            );
            let _ = done_tx.send(ended.is_err());
        });
        assert_eq!(
            done_rx.recv_timeout(Duration::from_secs(10)),
            Ok(true),
            "a connection without its second direction ends, as an error"
        );
        browser
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        cage.set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        let mut buf = [0u8; 1];
        assert_eq!(browser.read(&mut buf).expect("the end, not a timeout"), 0);
        assert_eq!(cage.read(&mut buf).expect("the end, not a timeout"), 0);
    }

    /// Starts a forwarder on ports the OS has just handed out. A port is chosen by binding and
    /// releasing it, so between the release and the forwarder's own bind there is a window
    /// anything else on the machine can win — including a sibling test, since the binary runs them
    /// in parallel. Losing that race says nothing about what any of these tests assert, so a taken
    /// port is retried with a fresh set; a bind that fails for any other reason still fails.
    fn start_on_free_ports(
        layout: &Layout,
        count: usize,
        wire: impl Fn(&[u16]) -> Vec<ForwardPort>,
    ) -> (Forwarder, Wiring, Vec<u16>) {
        let mut left = 5;
        loop {
            let held: Vec<TcpListener> = (0..count)
                .map(|_| TcpListener::bind(("127.0.0.1", 0)).expect("an ephemeral port"))
                .collect();
            let picked: Vec<u16> = held
                .iter()
                .map(|l| l.local_addr().expect("the bound address").port())
                .collect();
            drop(held);

            match start(layout, wire(&picked)) {
                Ok((guard, wiring)) => break (guard, wiring, picked),
                Err(e) if e.kind() == io::ErrorKind::AddrInUse && left > 0 => left -= 1,
                Err(e) => panic!("start binds the ports it was given: {e:?}"),
            }
        }
    }

    /// `start` binds a host loopback listener and a per-launch dir per port, and returns exactly
    /// one writable `ExtraBind` at the cage forward dir plus one forward per declared entry.
    #[test]
    fn start_binds_host_listeners_and_wires_the_cage() {
        let data = TmpDir::new();
        let layout = Layout::under(data.path());
        let (guard, wiring, picked) =
            start_on_free_ports(&layout, 1, |p| vec![ForwardPort::same(p[0])]);
        let port = picked[0];
        // One directory bind, writable, at the fixed cage path — it carries every per-port socket.
        assert_eq!(wiring.binds.len(), 1);
        assert_eq!(wiring.binds[0].dest, PathBuf::from(CAGE_FORWARD_DIR));
        assert!(wiring.binds[0].writable, "the forward dir must be writable");
        // One forward, cage port == host port, cage socket under the dir.
        assert_eq!(wiring.forwards.len(), 1);
        assert_eq!(wiring.forwards[0].cage_port, port);
        assert_eq!(
            wiring.forwards[0].cage_uds,
            PathBuf::from(format!("{CAGE_FORWARD_DIR}/p-{port}.sock"))
        );
        // The host listener is live: a fresh bind on the same port must now fail.
        assert!(
            TcpListener::bind(("127.0.0.1", port)).is_err(),
            "the port must be held by the running forwarder"
        );
        // It is held on `127.0.0.1` alone. Every other address of `127.0.0.0/8` is this machine's
        // too, so one that answers is a listener on more than it: on every interface.
        let elsewhere = TcpStream::connect(("127.0.0.2", port));
        assert_eq!(
            elsewhere
                .expect_err("the port is open past the loopback")
                .kind(),
            io::ErrorKind::ConnectionRefused
        );
        drop(guard);
    }

    /// Dropping the guard frees the host port — the accept loops stop and their listeners close, so
    /// a sequential re-launch (an `sbx upgrade` group) can rebind the same port. This is the RAII
    /// property the guard promises; a leaked listener would make the rebind fail.
    #[test]
    fn a_dropped_guard_frees_the_host_port() {
        let data = TmpDir::new();
        let layout = Layout::under(data.path());
        let (guard, _wiring, picked) =
            start_on_free_ports(&layout, 1, |p| vec![ForwardPort::same(p[0])]);
        let port = picked[0];
        assert!(
            TcpListener::bind(("127.0.0.1", port)).is_err(),
            "the port is held while the guard lives"
        );
        drop(guard);
        // After drop the accept loops have been joined and their listeners closed, so the port is
        // free. Retry briefly to absorb the kernel's TIME_WAIT-free close of a never-connected
        // listener (which is immediate, but be robust to scheduling).
        let mut freed = false;
        for _ in 0..50 {
            if TcpListener::bind(("127.0.0.1", port)).is_ok() {
                freed = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(freed, "dropping the guard must free the host port");
    }

    /// A host port free on `127.0.0.1` and held on `[::1]` by another process fails the launch
    /// closed, naming `[::1]`: half bound, the forward would read as up while a `localhost`
    /// connection over IPv6 reached that process instead of the cage.
    #[test]
    fn a_port_held_on_ipv6_loopback_fails_closed() {
        let data = TmpDir::new();
        let layout = Layout::under(data.path());
        let mut left = 5;
        loop {
            let held = match TcpListener::bind(("::1", 0)) {
                Ok(held) => held,
                Err(e) => {
                    skip_incapable!("no IPv6 loopback on this host ({e})");
                    return;
                }
            };
            let port = held.local_addr().unwrap().port();
            match start(&layout, vec![ForwardPort::same(port)]) {
                Ok(_) => panic!("a port held on `[::1]` must fail closed, not succeed"),
                Err(e) => {
                    let msg = e.to_string();
                    // The v4 side was won by something else between the two binds: not what this
                    // asserts, so try another port.
                    if !msg.contains("[::1]") && left > 0 {
                        left -= 1;
                        continue;
                    }
                    assert!(
                        msg.contains(&format!("cannot bind host port {port} on `[::1]`")),
                        "the refusal must name the IPv6 side: {msg}"
                    );
                    assert!(msg.contains(&format!("forward `<port>:{port}`")), "{msg}");
                    break;
                }
            }
        }
        assert_eq!(
            std::fs::read_dir(layout.data_dir().join("forward"))
                .expect("the forward directory")
                .count(),
            0,
            "the refused launch leaves nothing behind"
        );
    }

    /// A forward that names port 0 on either side is refused before anything is bound or any
    /// forward directory made: bound on the host, 0 would hand out an ephemeral substitute.
    #[test]
    fn a_forward_naming_port_zero_is_refused_before_anything_is_bound() {
        let data = TmpDir::new();
        let layout = Layout::under(data.path());
        for fwd in [
            ForwardPort::same(0),
            ForwardPort {
                host: 0,
                cage: 9119,
            },
            ForwardPort {
                host: 9119,
                cage: 0,
            },
        ] {
            let e = start(&layout, vec![fwd]).err().expect("port 0 is refused");
            assert_eq!(e.kind(), io::ErrorKind::InvalidInput, "{e}");
            assert!(e.to_string().contains("port 0"), "{e}");
        }
        assert!(
            !layout.data_dir().join("forward").exists(),
            "nothing is made for a refused forward"
        );
    }

    /// A port already in use fails the launch **closed** — `start` returns an error naming the port,
    /// never an ephemeral substitute (the OAuth redirect URL is fixed).
    #[test]
    fn a_port_collision_fails_closed_naming_the_port() {
        let data = TmpDir::new();
        let layout = Layout::under(data.path());
        // Hold a port, then ask `start` for the same one.
        let held = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = held.local_addr().unwrap().port();

        let msg = match start(&layout, vec![ForwardPort::same(port)]) {
            Ok(_) => panic!("a taken port must fail closed, not succeed"),
            Err(e) => e.to_string(),
        };
        assert!(
            msg.contains(&port.to_string()) && msg.contains("already in use"),
            "the collision error must name the port: {msg}"
        );
        // The message must also name the way out, because the way out is the whole reason a caller
        // reads it: the cage port stays where the service listens, only the host side moves.
        assert!(
            msg.contains(&format!("forward `<port>:{port}`")),
            "the collision error must point at the remap form: {msg}"
        );
        drop(held);
    }

    /// A remap binds the **host** side and connects the **cage** side: the listener answers on the
    /// host port the caller chose, while the cage wiring — the socat's `TCP-CONNECT` port and the
    /// socket both sides share — stays on the port the caged service actually listens on. Getting
    /// this backwards is the whole failure mode the remap exists to avoid, and it is invisible from
    /// either side alone, so both are asserted here.
    #[test]
    fn a_remap_binds_the_host_side_and_wires_the_cage_side() {
        let data = TmpDir::new();
        let layout = Layout::under(data.path());
        // Two distinct free ports: one to publish on, one standing in for the caged service.
        let (guard, wiring, picked) = start_on_free_ports(&layout, 2, |p| {
            vec![ForwardPort {
                host: p[0],
                cage: p[1],
            }]
        });
        let (host_port, cage_port) = (picked[0], picked[1]);

        // The cage side is the cage port — on the forward, and on the socket path that names it.
        assert_eq!(wiring.forwards.len(), 1);
        assert_eq!(wiring.forwards[0].cage_port, cage_port);
        assert_eq!(
            wiring.forwards[0].cage_uds,
            PathBuf::from(format!("{CAGE_FORWARD_DIR}/p-{cage_port}.sock"))
        );
        // The host side is the host port: it is held, and the cage port is NOT bound on the host —
        // the remap moved the listener rather than adding one.
        assert!(
            TcpListener::bind(("127.0.0.1", host_port)).is_err(),
            "the remapped host port must be held by the forwarder"
        );
        assert!(
            TcpListener::bind(("127.0.0.1", cage_port)).is_ok(),
            "a remap must not bind the cage port on the host"
        );
        drop(guard);
    }

    /// Two forwards claiming one host port is sbx's own configuration double-booking, not the host
    /// being busy. It fails before any bind, with a message naming both cage ports — otherwise the
    /// bind error would blame "another login, or a host service" for a mistake in the config.
    #[test]
    fn two_forwards_on_one_host_port_fail_closed_naming_both_cage_ports() {
        let data = TmpDir::new();
        let layout = Layout::under(data.path());
        let free = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let host_port = free.local_addr().unwrap().port();
        drop(free);

        let msg = match start(
            &layout,
            vec![
                ForwardPort {
                    host: host_port,
                    cage: 9119,
                },
                ForwardPort {
                    host: host_port,
                    cage: 8787,
                },
            ],
        ) {
            Ok(_) => panic!("one host port for two cage ports must fail closed"),
            Err(e) => e.to_string(),
        };
        assert!(
            msg.contains("9119") && msg.contains("8787") && msg.contains(&host_port.to_string()),
            "the double-book error must name the host port and both cage ports: {msg}"
        );
        assert!(
            !msg.contains("already in use"),
            "a config double-book must not be reported as a busy host: {msg}"
        );
        // Nothing was bound: the check runs ahead of every listener, so no port leaked.
        assert!(
            TcpListener::bind(("127.0.0.1", host_port)).is_ok(),
            "a rejected double-book must leave the host port free"
        );
    }

    /// `wrap_command` backgrounds one `socat UNIX-LISTEN … TCP-CONNECT 127.0.0.1:<port>` per
    /// forward, then `exec -- "$@"`, with the command positional (never interpolated) and the `$0`
    /// label fixed.
    #[test]
    fn wrap_command_backgrounds_one_socat_per_port_then_execs_positionally() {
        let forwards = vec![
            Forward {
                cage_port: 1455,
                cage_uds: PathBuf::from("/tmp/sbx-forward/p-1455.sock"),
            },
            Forward {
                cage_port: 8080,
                cage_uds: PathBuf::from("/tmp/sbx-forward/p-8080.sock"),
            },
        ];
        let out = wrap_command(
            Path::new("/nix/store/x-socat/bin/socat"),
            Path::new("/nix/store/y-bash/bin/bash"),
            &forwards,
            vec![OsString::from("demo-app"), OsString::from("login")],
        );
        assert_eq!(out[0], OsString::from("/nix/store/y-bash/bin/bash"));
        assert_eq!(out[1], OsString::from("-pc"));
        let script = out[2].to_string_lossy();
        assert!(script.contains("UNIX-LISTEN:/tmp/sbx-forward/p-1455.sock,fork"));
        assert!(script.contains("TCP-CONNECT:127.0.0.1:1455"));
        assert!(script.contains("UNIX-LISTEN:/tmp/sbx-forward/p-8080.sock,fork"));
        assert!(script.contains("TCP-CONNECT:127.0.0.1:8080"));
        assert!(
            script
                .trim_end()
                .ends_with(crate::sandbox::binds::EXEC_COMMAND)
        );
        // `$0` label, then the command positionally — nothing interpolated into the script.
        assert_eq!(out[3], OsString::from("sbx-forward"));
        assert_eq!(out[4], OsString::from("demo-app"));
        assert_eq!(out[5], OsString::from("login"));
    }

    /// A client that sends its request and closes its sending side reads the whole answer, however
    /// long the service takes over it. Asked of the script the cage is given, run by the host's
    /// bash and socat, with the service on loopback as it is in the cage.
    #[test]
    fn a_client_that_has_finished_sending_still_reads_a_late_answer() {
        use std::io::{Read as _, Write as _};
        use std::os::unix::process::CommandExt as _;
        use std::time::Duration;
        let (Some(socat), Some(bash)) = (
            crate::pathfind::find_on_path("socat"),
            crate::pathfind::find_on_path("bash"),
        ) else {
            skip_incapable!("skipping: bash or socat is not on PATH");
            return;
        };
        let dir = crate::testutil::TmpDir::new();
        let cage_uds = dir.join("p.sock");
        let service = TcpListener::bind(("127.0.0.1", 0)).expect("bind the service");
        let cage_port = service.local_addr().expect("its address").port();
        let argv = wrap_command(
            &socat,
            &bash,
            &[Forward {
                cage_port,
                cage_uds: cage_uds.clone(),
            }],
            vec![OsString::from("sleep"), OsString::from("60")],
        );
        let mut forwarder = std::process::Command::new(&argv[0])
            .args(&argv[1..])
            .process_group(0)
            .spawn()
            .expect("start the forwarder");
        let answered = std::thread::spawn(move || {
            let (mut conn, _) = service.accept().expect("the forwarded connection");
            let mut asked = String::new();
            conn.read_to_string(&mut asked).expect("the request");
            std::thread::sleep(Duration::from_millis(1500));
            let _ = conn.write_all(b"answer");
            asked
        });
        let mut client = loop {
            match UnixStream::connect(&cage_uds) {
                Ok(client) => break client,
                Err(_) => std::thread::sleep(Duration::from_millis(10)),
            }
        };
        client.write_all(b"request").expect("ask");
        client.shutdown(Shutdown::Write).expect("finish sending");
        client
            .set_read_timeout(Some(Duration::from_secs(30)))
            .expect("bound the read");
        let mut answer = String::new();
        let read = client.read_to_string(&mut answer);
        // SAFETY: a negative pid names a process group, the one this test's child was started to
        // lead and which is not reaped yet.
        unsafe { libc::kill(-(forwarder.id() as libc::pid_t), libc::SIGKILL) };
        let _ = forwarder.wait();
        assert_eq!(answered.join().expect("the service"), "request");
        read.expect("read the answer");
        assert_eq!(answer, "answer");
    }

    /// Every TCP address the in-cage forwarder owns carries `nodelay`, the rule
    /// [`super::egress::wrap_command`] already holds itself to on the way out.
    ///
    /// A dev server answers with a head then a body, and Nagle holds the second write until the
    /// first is acknowledged; on a connection that stays open for the next request that wait is a
    /// delayed ACK, tens of milliseconds per response over a loopback hop with no congestion to
    /// protect anyone from. Read off the emitted script rather than trusted to the string above, so
    /// a later edit to the socat line cannot drop the option silently.
    #[test]
    fn every_tcp_address_of_the_in_cage_forwarder_disables_nagle() {
        let forwards = vec![
            Forward {
                cage_port: 1455,
                cage_uds: PathBuf::from("/tmp/sbx-forward/p-1455.sock"),
            },
            Forward {
                cage_port: 8080,
                cage_uds: PathBuf::from("/tmp/sbx-forward/p-8080.sock"),
            },
        ];
        let out = wrap_command(
            Path::new("/nix/store/x-socat/bin/socat"),
            Path::new("/nix/store/y-bash/bin/bash"),
            &forwards,
            vec![OsString::from("demo-app")],
        );
        let script = out[2].to_string_lossy().into_owned();
        let tcp_addresses: Vec<&str> = script
            .split_whitespace()
            .filter(|token| token.starts_with("TCP-CONNECT:"))
            .collect();
        assert_eq!(
            tcp_addresses.len(),
            2,
            "one outgoing leg per declared forward: {script}"
        );
        for address in tcp_addresses {
            assert!(
                address.contains(",nodelay"),
                "`{address}` must disable Nagle: {script}"
            );
        }
    }

    /// The host-side bridge round-trips bytes: a host TCP connection to the listener is pumped
    /// through the per-port Unix socket to a stand-in "cage" that accepts on that socket and echoes
    /// — proving `start`'s accept loop connects host→UDS and copies both ways, without a real cage.
    /// (The in-cage `socat` is what binds the UDS in production; here the test binds it.)
    #[test]
    fn the_host_bridge_round_trips_bytes_through_the_cage_socket() {
        use std::os::unix::net::UnixListener;

        let data = TmpDir::new();
        let layout = Layout::under(data.path());
        let (guard, wiring, picked) =
            start_on_free_ports(&layout, 1, |p| vec![ForwardPort::same(p[0])]);
        let port = picked[0];
        // Stand in for the in-cage socat: bind the host-side socket path (the same inode the cage
        // would bind through the dir bind) and echo one line back, uppercased.
        let sock_path = wiring_host_socket(&wiring, port);
        let cage = UnixListener::bind(&sock_path).expect("bind the stand-in cage socket");
        let echo = std::thread::spawn(move || {
            let mut conn = accept_within(&cage, "the bridge never dialed the stand-in cage socket");
            let mut buf = [0u8; 64];
            if let Ok(n) = conn.read(&mut buf) {
                let up = buf[..n].to_ascii_uppercase();
                let _ = conn.write_all(&up);
            }
        });

        // Connect to the host port and send a line; expect the echo back through the bridge.
        let mut client = TcpStream::connect(("127.0.0.1", port)).expect("connect to host port");
        client.write_all(b"hello\n").unwrap();
        client.shutdown(Shutdown::Write).unwrap();
        let mut got = Vec::new();
        client.read_to_end(&mut got).unwrap();
        assert_eq!(
            got, b"HELLO\n",
            "the bridge must round-trip host↔cage bytes"
        );
        let _ = echo.join();
        drop(guard);
    }

    /// A bridge whose cage side goes away returns, even while the host client sits idle with the
    /// connection open — the shape at cage teardown, when socat dies and a browser keep-alive
    /// connection is still parked on the host port. Joining both copy threads (what this did
    /// before) never returned here: the host→cage copy stayed blocked in `read` on a client that
    /// sends nothing and closes nothing, pinning the thread and one of the `MAX_CONCURRENT_CONNS`
    /// slots for the life of the process. `the_host_bridge_round_trips_bytes_through_the_cage_socket`
    /// is the other half of this: the teardown must not cost the bytes that were in flight.
    #[test]
    fn a_bridge_returns_when_the_cage_side_closes_while_the_client_sits_idle() {
        use std::os::unix::net::UnixListener;

        let tmp = TmpDir::new();
        let sock = tmp.path().join("p-idle.sock");
        let cage = UnixListener::bind(&sock).expect("bind the stand-in cage socket");
        let host = TcpListener::bind("127.0.0.1:0").expect("bind a host listener");
        let addr = host.local_addr().unwrap();
        // The idle client: connected, silent, and deliberately kept alive to the end of the test.
        let client = TcpStream::connect(addr).expect("connect to the host port");
        let (accepted, _) = host.accept().expect("accept the host connection");

        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = bridge(accepted, &sock);
            let _ = tx.send(());
        });
        // Stand in for the in-cage socat: accept, then vanish. Dropping the connection EOFs the
        // cage→host direction while nothing at all happens on the host→cage one.
        let conn = accept_within(&cage, "the bridge never dialed the cage socket");
        drop(conn);

        rx.recv_timeout(Duration::from_secs(10)).expect(
            "the bridge must return once the cage side closes — an idle client that never closes \
             would otherwise pin the copy thread and its connection slot forever",
        );
        drop(client);
    }

    /// A bind that fails part-way through must leave nothing bound. The accept loops are detached
    /// threads, so anything not owned by the returned guard is unreachable the moment `start`
    /// returns `Err`: the port stays bound and its loop keeps polling for the life of the process.
    /// That bites the multi-app runs, which continue past a failed launch in the same process — the
    /// next app declaring that host port is then refused by sbx's own leaked listener, under a
    /// message blaming "another login, or a host service on :<port>".
    #[test]
    fn a_failed_bind_frees_the_ports_it_already_bound_in_the_same_call() {
        let data = TmpDir::new();
        let layout = Layout::under(data.path());
        // A port nothing can bind: held for the whole test by an unrelated listener.
        let held = TcpListener::bind(("127.0.0.1", 0)).expect("an ephemeral port");
        let taken = held.local_addr().expect("the bound address").port();

        // The forwards are bound in cage-port order, so the lower cage port binds first and the
        // higher one is the failure. A port picked by binding and releasing can be won by anything
        // else on the machine in between (a sibling test included); losing that race says nothing
        // about what this asserts, so a first bind that fails is retried with a fresh port.
        let mut left = 5;
        let good = loop {
            let probe = TcpListener::bind(("127.0.0.1", 0)).expect("an ephemeral port");
            let good = probe.local_addr().expect("the bound address").port();
            drop(probe);
            let msg = match start(
                &layout,
                vec![
                    ForwardPort {
                        host: good,
                        cage: 9119,
                    },
                    ForwardPort {
                        host: taken,
                        cage: 9219,
                    },
                ],
            ) {
                Ok(_) => panic!("a taken host port must fail the whole call"),
                Err(e) => e.to_string(),
            };
            if msg.contains(&format!("cannot bind host port {good} for forward")) && left > 0 {
                left -= 1;
                continue;
            }
            assert!(
                msg.contains(&format!("cannot bind host port {taken} for forward")),
                "the second forward is the one that failed: {msg}"
            );
            break good;
        };

        // The first listener was live when the second failed. The guard owning it is dropped on the
        // way out, which stops its accept loop and closes it — so the port is free. Retried briefly
        // only to absorb scheduling; a leaked listener never frees it.
        let mut freed = false;
        for _ in 0..50 {
            if TcpListener::bind(("127.0.0.1", good)).is_ok() {
                freed = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(
            freed,
            "a failed `start` must not hold the ports it already bound for the life of the process"
        );
        // The per-launch directory goes with them, by the same drop.
        assert_eq!(
            std::fs::read_dir(layout.data_dir().join("forward"))
                .expect("the forward directory")
                .count(),
            0,
            "a failed `start` must not leave its socket directory behind"
        );
        drop(held);
    }

    /// The guard removes what the cage left in its directory, a directory it made read-only
    /// included, rather than leaving the whole directory behind for `sbx gc`: the directory is the
    /// cage's to write, and a plain `remove_dir_all` cannot empty a read-only one that holds an
    /// entry.
    #[test]
    fn a_dropped_guard_removes_a_directory_the_cage_made_read_only_inside_it() {
        // SAFETY: `geteuid` reads this process's credentials and cannot fail.
        if unsafe { libc::geteuid() } == 0 {
            skip_incapable!("running as root, which empties a directory whatever its mode");
            return;
        }
        use std::os::unix::fs::PermissionsExt as _;

        let data = TmpDir::new();
        let layout = Layout::under(data.path());
        let (guard, _) = start(&layout, Vec::new()).expect("a forward with no port");
        let dir = guard.dir.clone();
        let locked = dir.join("p-9119.sock");
        std::fs::create_dir(&locked).unwrap();
        std::fs::write(locked.join("held"), b"").unwrap();
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o555)).unwrap();

        drop(guard);
        let left = dir.exists();
        // Widened again whatever happened, so the fixture can be removed after a red run.
        if left {
            let _ = std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o700));
        }
        assert!(!left, "the forward directory outlived its guard");
    }

    /// A second launch of this process is refused its forward directory while the first holds it,
    /// rather than emptying the first's sockets, and admitted once the first has ended. The name
    /// is the pid alone, which `sbx gc` and the data-directory cap both read.
    #[test]
    fn a_second_launch_of_the_process_is_refused_the_directory_while_the_first_holds_it() {
        let data = TmpDir::new();
        let layout = Layout::under(data.path());
        let (first, first_wiring, _) =
            start_on_free_ports(&layout, 1, |p| vec![ForwardPort::same(p[0])]);
        let dir = first_wiring.binds[0].src.clone();
        assert_eq!(
            dir.file_name().unwrap().to_string_lossy(),
            format!("fwd-{}", std::process::id())
        );
        let e = start(&layout, vec![ForwardPort::same(1)])
            .err()
            .expect("a second launch is refused");
        assert_eq!(e.kind(), io::ErrorKind::AlreadyExists, "{e}");
        assert!(dir.exists(), "the first launch's directory is left alone");
        drop(first);
        assert!(!dir.exists());
        let (second, _, _) = start_on_free_ports(&layout, 1, |p| vec![ForwardPort::same(p[0])]);
        drop(second);
    }

    /// The forward directory is bound into the cage read-**write** — the in-cage `socat` creates
    /// and unlinks its own sockets there — so the cage owns every name in it, and the host dials one
    /// of those names for each connection it accepts. A name replaced by a symlink must be refused
    /// rather than followed: following it splices a host-side client into a host service of the
    /// cage's choosing, and the forward's one guarantee — that this port reaches the caged service —
    /// is gone.
    #[test]
    fn a_forward_socket_the_cage_replaced_with_a_symlink_is_never_dialed() {
        use std::os::unix::net::UnixListener;

        let tmp = TmpDir::new();
        // Stand in for the host service the cage would like the forward aimed at.
        let target = tmp.path().join("host-service.sock");
        let victim = UnixListener::bind(&target).expect("bind the stand-in host service");
        victim
            .set_nonblocking(true)
            .expect("the victim is polled, never waited on");
        // The name the host dials, pointed elsewhere — what the cage can do the moment socat has
        // bound it.
        let name = tmp.path().join("p-9119.sock");
        std::os::unix::fs::symlink(&target, &name).expect("plant the link");

        let host = TcpListener::bind("127.0.0.1:0").expect("bind a host listener");
        let client = TcpStream::connect(host.local_addr().unwrap()).expect("connect to the port");
        let (accepted, _) = host.accept().expect("accept the host connection");

        let (tx, rx) = std::sync::mpsc::channel();
        let dialed = name.clone();
        std::thread::spawn(move || {
            let _ = tx.send(bridge(accepted, &dialed).is_err());
        });
        let refused = rx.recv_timeout(Duration::from_secs(10)).expect(
            "the bridge must refuse the link outright — following it connects the host client to \
             the service the link names, and the copy then sits on that connection",
        );
        assert!(refused, "a symlinked socket name must not be dialed");
        assert!(
            matches!(victim.accept(), Err(e) if e.kind() == io::ErrorKind::WouldBlock),
            "nothing may reach the service the link pointed at"
        );

        // And the real shape is untouched: a socket at the name is dialed, through the descriptor
        // the name resolved to.
        std::fs::remove_file(&name).expect("clear the link");
        let cage = UnixListener::bind(&name).expect("bind the stand-in cage socket");
        let dialed = dial_cage_socket(&name).expect("a real socket at the name is dialed");
        cage.accept()
            .expect("the dial reached the socket at the name");
        let bound = dialed.write_timeout().expect("read the bound back");
        assert_eq!(bound, None, "the bound is the connect's, not the traffic's");
        drop(client);
    }

    /// What the cage does to the name once it was read changes nothing: the connection goes to the
    /// socket that was there, and none to the one a link put in its place leads to.
    #[test]
    fn a_name_swapped_after_it_was_read_does_not_move_the_connection() {
        use std::os::unix::net::UnixListener;

        let tmp = TmpDir::new();
        let at = |file: &str| {
            let sock = UnixListener::bind(tmp.path().join(file)).expect("bind a stand-in");
            sock.set_nonblocking(true).expect("polled, never waited on");
            sock
        };
        let (cage, host) = (at("p-9119.sock"), at("host-service.sock"));
        let name = tmp.path().join("p-9119.sock");

        let held = hold_cage_socket(&name).expect("a real socket is held");
        std::fs::remove_file(&name).expect("the cage takes its name away");
        std::os::unix::fs::symlink("host-service.sock", &name).expect("and plants a link there");
        let _dialed = dial_held(&held).expect("what was held is dialed");

        cage.accept().expect("the socket that was held is reached");
        let other = host.accept().expect_err("nothing reaches the other one");
        assert_eq!(other.kind(), io::ErrorKind::WouldBlock, "{other}");
    }

    /// Past its ceiling a forward closes the connection instead of giving it a thread, and the
    /// place of one that ended serves the next.
    #[test]
    fn a_forward_closes_a_connection_past_its_ceiling() {
        use std::os::unix::net::UnixListener;

        let tmp = TmpDir::new();
        let sock = tmp.path().join("p-9119.sock");
        let cage = UnixListener::bind(&sock).expect("bind the stand-in cage socket");
        cage.set_nonblocking(true).expect("polled, never waited on");
        let port = TcpListener::bind("127.0.0.1:0").expect("bind a host listener");
        port.set_nonblocking(true).expect("as a launch sets it");
        let at = port.local_addr().unwrap();
        let shutdown = Arc::new(AtomicBool::new(false));
        let ends = Arc::clone(&shutdown);
        let serving = std::thread::spawn(move || accept_loop(port, sock, ends, 1));

        // A client, with the cage's end of its connection, or none when it was closed unanswered.
        let connects = || {
            let mut client = TcpStream::connect(at).expect("connect to the port");
            client.set_nonblocking(true).unwrap();
            let deadline = std::time::Instant::now() + Duration::from_secs(10);
            loop {
                if let Ok((served, _)) = cage.accept() {
                    return Some((client, served));
                }
                match client.read(&mut [0]) {
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                    // The end of the stream, or a reset.
                    _ => return None,
                }
                assert!(
                    std::time::Instant::now() < deadline,
                    "neither served nor closed"
                );
                std::thread::sleep(Duration::from_millis(5));
            }
        };
        let first = connects().expect("the first is served");
        assert!(connects().is_none(), "the second is past the ceiling");
        drop(first);
        // The place is given back once the bridge has seen both ends close.
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        while connects().is_none() {
            assert!(
                std::time::Instant::now() < deadline,
                "its place is not given back"
            );
        }
        shutdown.store(true, Ordering::Relaxed);
        serving.join().expect("the loop ends at the flag");
    }

    /// The socket a connection is bridged into sits under the data directory, which the environment
    /// places, so a refusal to dial it writes its name out: a line break in the directory's name
    /// would start a line that reads as sbx's own on the line printed for a connection that could
    /// not be bridged.
    #[test]
    fn the_socket_a_bridge_cannot_dial_is_written_out() {
        let forged = "sbx: note: forged";
        let tmp = TmpDir::new();
        let dir = tmp.path().join(format!("o\n{forged}"));
        std::fs::create_dir_all(&dir).expect("make the forward directory");
        // A regular file where the in-cage forwarder's socket should be.
        let file = dir.join("p-9119.sock");
        std::fs::write(&file, b"").expect("leave a file at the socket's name");
        let nul = dir.join("p-\0.sock");

        let mut failed = Vec::new();
        for (sock, phrase) in [
            (&file, "is not a socket"),
            (&nul, "cannot name a socket to dial"),
        ] {
            let refused = dial_cage_socket(sock).expect_err("nothing is dialed at that name");
            // A count of its own per row: a second failure in one interval goes unsaid.
            let failures = std::sync::Mutex::new(super::super::conncap::Refusals::new());
            let line = bridge_failure(&failures, 9119, Err(refused), std::time::Instant::now())
                .expect("the first failure is said");
            if !line.contains(phrase) || line.lines().any(|l| l.starts_with(forged)) {
                failed.push(line);
            }
        }
        assert!(failed.is_empty(), "{failed:#?}");
    }

    #[test]
    fn no_o_path_open_is_left_to_open_options_to_mask() {
        // The one regression on this path that the suite around it cannot see. `OpenOptions` masks
        // custom flags with `!O_ACCMODE` so they cannot disturb the access mode it set; glibc
        // spells `O_ACCMODE` `3` and musl spells it `0o10000003`, folding `O_PATH` into it. The
        // source is therefore correct against the target the tests are built for and wrong against
        // the target the binary ships as, and every behavioural assertion above passes either way.
        //
        // What is visible on any target is the shape that carries it, so this reads the source
        // rather than running it. Crate-wide rather than this file: pinning an inode before acting
        // on it is how several planes here stay safe against a name their subject can rewrite, and
        // the next one to reach for `OpenOptions` will not be this module.
        let mut offenders = Vec::new();
        for path in crate::testutil::crate_sources() {
            let text = std::fs::read_to_string(&path).expect("read a crate source");
            // Whitespace-collapsed: rustfmt routinely splits a call from its argument, and a search
            // that reads one line at a time stops at the break. The production half only, so this
            // guard's own needles do not answer it.
            let flat = crate::testutil::production_half(&text)
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" ");
            for (at, _) in flat.match_indices("custom_flags(") {
                let tail = &flat[at..];
                // `)` is ASCII, so the index it reports is always a char boundary.
                let Some(end) = tail.find(')') else { continue };
                if tail[..end].contains("O_PATH") {
                    offenders.push(format!("{}: {}", path.display(), &tail[..end]));
                }
            }
        }
        assert!(
            offenders.is_empty(),
            "`O_PATH` reaches the kernel only if no library masks it, and `OpenOptions` masks it \
             on the target this binary ships as — the open then meets the inode the flag exists to \
             pin without it, and fails. Open these through `libc::open` or `openat2` instead: \
             {offenders:#?}"
        );
    }

    /// What a host peer waits between opening a connection to a forwarded port and reading the
    /// first byte back through the bridge.
    ///
    /// The grandeur is not "how fast is the bridge" but "how long does a connection sit before the
    /// accept loop notices it". `TcpStream::connect` returns as soon as the kernel has completed
    /// the handshake and queued the connection on the listener's backlog — before any `accept(2)`
    /// in user space — so the wait shows up on the first byte read, not on the connect. This is the
    /// interactive path: a browser chasing an OAuth callback, or a developer opening a cage dev
    /// server, pays it once per connection.
    ///
    /// Reported as quantiles rather than a mean, because the shape is what identifies the cause. A
    /// loop that naps a fixed interval between polls leaves a signature a mean hides: a connection
    /// arriving just after a poll waits out the whole interval, one arriving just before waits
    /// almost nothing, so the spread runs from ~0 to the interval with the median near half of it.
    /// A loop that sleeps on the listener itself has no such spread.
    ///
    /// Connections are opened one at a time, each waiting for its own echo. A tight loop would
    /// measure something else: the backlog absorbs several arrivals per interval, and the second
    /// and third are accepted in the same wake as the first, which averages the wait away instead
    /// of measuring it.
    #[test]
    #[ignore = "a measurement, not an assertion: run explicitly, in release"]
    fn connect_latency() {
        use std::os::unix::net::UnixListener;
        use std::time::Instant;

        const CONNECTIONS: usize = 200;

        let data = TmpDir::new();
        let layout = Layout::under(data.path());
        let (guard, wiring, picked) =
            start_on_free_ports(&layout, 1, |p| vec![ForwardPort::same(p[0])]);
        let port = picked[0];

        // The stand-in cage: accept in a loop (the round-trip test accepts once) and echo, so every
        // connection of the run meets the same trivial responder and the figure is the bridge's.
        let sock_path = wiring_host_socket(&wiring, port);
        let cage = UnixListener::bind(&sock_path).expect("bind the stand-in cage socket");
        let stop = Arc::new(AtomicBool::new(false));
        let cage_stop = Arc::clone(&stop);
        let echo = std::thread::spawn(move || {
            while !cage_stop.load(Ordering::Relaxed) {
                let Ok((mut conn, _)) = cage.accept() else {
                    return;
                };
                let mut buf = [0u8; 8];
                if let Ok(n) = conn.read(&mut buf)
                    && n > 0
                {
                    let _ = conn.write_all(&buf[..n]);
                }
            }
        });

        let mut waits: Vec<Duration> = Vec::with_capacity(CONNECTIONS);
        for _ in 0..CONNECTIONS {
            let started = Instant::now();
            let mut client =
                TcpStream::connect(("127.0.0.1", port)).expect("connect to the host port");
            client.write_all(b"x").expect("write through the bridge");
            let mut back = [0u8; 1];
            client.read_exact(&mut back).expect("read the echo back");
            waits.push(started.elapsed());
            drop(client);
        }

        waits.sort_unstable();
        let at = |q: f64| waits[((waits.len() - 1) as f64 * q) as usize].as_secs_f64() * 1e3;
        println!("\nhost→cage forward: connect to first byte back ({CONNECTIONS} connections)");
        println!(
            "  {:<28} {:>8.2} {:>8.2} {:>8.2} {:>8.2}   (ms)",
            "min / p50 / p95 / max",
            at(0.0),
            at(0.5),
            at(0.95),
            at(1.0)
        );

        stop.store(true, Ordering::Relaxed);
        // Unpark the stand-in cage's blocking accept, the way `Egress::drop` unparks its own.
        let _ = std::os::unix::net::UnixStream::connect(&sock_path);
        let _ = echo.join();
        drop(guard);
    }

    /// Accept one connection on `listener` within a bounded wait, or fail saying what never
    /// arrived.
    ///
    /// A bare `accept()` waits for ever, which turns a defect in the code under test into a
    /// **hang** rather than a failure — and a hang carries none of the information a red line
    /// does. Met for real: under the shipping target the bridge could not dial the cage socket, so
    /// nothing ever connected here, and the test written to prove exactly that printed no verdict
    /// at all. The run had to be killed to learn which test it was.
    ///
    /// Polled rather than given a socket timeout, because `accept` takes none: the listener goes
    /// non-blocking for the wait and back to blocking for the caller, which uses the connection
    /// the ordinary way.
    fn accept_within(listener: &std::os::unix::net::UnixListener, what: &str) -> UnixStream {
        let deadline = std::time::Instant::now() + ACCEPT_DEADLINE;
        listener
            .set_nonblocking(true)
            .expect("poll the stand-in listener");
        loop {
            match listener.accept() {
                Ok((conn, _)) => {
                    let _ = listener.set_nonblocking(false);
                    conn.set_nonblocking(false)
                        .expect("the accepted connection is used blocking");
                    return conn;
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    assert!(
                        std::time::Instant::now() < deadline,
                        "{what} within {}s",
                        ACCEPT_DEADLINE.as_secs()
                    );
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(e) => panic!("{what}: {e}"),
            }
        }
    }

    /// How long [`accept_within`] waits. The same budget the channel waits below use, since both
    /// bound the same thing: a step of the bridge that a broken dial simply never reaches.
    const ACCEPT_DEADLINE: Duration = Duration::from_secs(10);

    /// The host-side socket path `start` wired for `port`, so a test can bind the stand-in cage
    /// there: in the directory the wiring binds into the cage.
    #[cfg(test)]
    fn wiring_host_socket(wiring: &Wiring, port: u16) -> PathBuf {
        wiring.binds[0].src.join(format!("p-{port}.sock"))
    }
}

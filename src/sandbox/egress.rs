//! Model-B egress wiring: the host-side MITM allowlisting proxy plus the in-cage
//! forwarder that bridges the cage's loopback to it over a bound Unix socket.
//!
//! Only the network-allowlist posture uses any of this; `shared` and `none` never
//! touch it. The shape is the one the spikes proved:
//!
//! - the cage has an **empty network namespace** (loopback only), so the *single*
//!   egress is a bound Unix socket — nothing else leaves, by construction;
//! - inside the cage a `socat TCP-LISTEN:…,fork UNIX-CONNECT:<bound socket>` forwarder
//!   accepts the proxy-aware tools' connections on `127.0.0.1` and pumps each to that
//!   socket (a fresh connection per accept — `,fork`);
//! - on the host the socket is served by the [`super::proxy`] MITM CONNECT proxy, which
//!   decides each request against the resolved allowlist, validates the upstream, and
//!   relays — the only thing that ever reaches the real network;
//! - the cage trusts the proxy's per-session CA through the broad set of CA-bundle
//!   environment variables ([`CA_FILE_ENV_KEYS`]), and points `http_proxy`/`https_proxy`
//!   at the in-cage forwarder.
//!
//! Security does not rest on the forwarder's integrity: bypassing it from inside the
//! cage reaches only the same allowlisting socket, or nothing (empty netns) — the
//! boundary is the empty namespace plus the host proxy, not socat.

use super::binds::ExtraBind;
use super::deadline::{Settled, settle};
use super::proxy::{HeaderInjection, SecretNeedle};
use crate::allowlist::EgressPolicy;
use crate::config::{HeaderSecret, SecretSource};
use crate::store::Layout;
use std::ffi::OsString;
use std::io;
use std::os::unix::net::{UnixDatagram, UnixListener};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;

/// The loopback port inside the cage the forwarder listens on and the tools point their
/// proxy environment at. Each cage has its own empty netns, so this never collides between
/// cages — but the *agent* might run its own service on the cage loopback, so this is a high,
/// uncommon port (well clear of 8080/3000/8000 and the like) to make that clash unlikely, and
/// below the ephemeral range so it cannot clash with an outbound connection's source port.
const CAGE_PROXY_PORT: u16 = 18043;

/// Where the bound egress socket appears in the cage. Under the `/tmp` tmpfs (a writable
/// mountpoint — a bind onto the read-only root would fail); the forwarder `UNIX-CONNECT`s
/// to it. The cage cannot unlink it (a bind-mount target is busy) or reach anything else.
const CAGE_UDS: &str = "/tmp/sbx-egress.sock";

/// Where the proxy's CA certificate appears in the cage, read-only. Under `/opt/sbx`
/// (already a cage directory for the mise plugin and shell rc), so the agent cannot
/// rewrite the trust anchor.
pub(crate) const CAGE_CA: &str = "/opt/sbx/egress-ca.pem";

/// The CA-bundle environment variables sbx sets so the cage's toolchains trust its
/// per-session CA, and — being the keys it sets — exactly the keys an untrusted project
/// is forbidden to set (see `config::is_reserved_env_key`, which consumes this list so
/// the two can never drift). All are *file*-valued and point at [`CAGE_CA`], whose bundle is
/// the per-session MITM CA followed by the base root bundle: every cage connection is sbx-minted
/// under the empty netns, so the MITM CA alone verifies the wire, but a bundle of a single cert
/// is unusual and trips tools that reject a "too small" CA file, so it is paired with the normal
/// roots to stay a full, ordinary bundle (the extra roots are inert for egress). `[network]
/// ca_roots = false` drops them for a cage whose tools are known not to make that check; a `tcp://`
/// rule keeps them regardless, since a spliced stream is authenticated against the real server. A
/// tool that reads `/etc/ssl` directly and honors none of these simply fails closed.
pub(crate) const CA_FILE_ENV_KEYS: &[&str] = &[
    "NIX_SSL_CERT_FILE",   // nix's libcurl (the self-equip path the spike proved)
    "SSL_CERT_FILE",       // openssl default file (curl, python, many others)
    "CURL_CA_BUNDLE",      // curl
    "GIT_SSL_CAINFO",      // git over https
    "REQUESTS_CA_BUNDLE",  // python requests / pip
    "NODE_EXTRA_CA_CERTS", // node (additive there, but harmless)
    "PIP_CERT",            // pip
    "npm_config_cafile",   // npm
];

/// A running egress session's host-side resources: the bound proxy socket, the CA file, and the
/// control socket a host-side `sbx net pending`/`sbx net logs` reaches, with the proxy's process and
/// what serves it. This guard stops the proxy and unlinks the artifacts when the launch ends. The
/// control socket is deliberately not among the cage's binds (see [`start`]).
///
/// # Stopping
///
/// The proxy runs in a process of its own ([`super::proxy::child`]) and stops when its link ends, so
/// [`Drop`] closes the link and gives the process a moment before it kills it. Once what the proxy
/// reported is applied, and before the control socket goes, the guard that owns its ring waits for
/// the `--follow` readers that have not read its last change ([`super::control::LogRing::linger`]).
///
/// The control and report threads [`start`] spawns are detached, and neither
/// [`super::control::serve`] nor [`super::control::serve_reports`] returns on its own. The control
/// thread holds its listening fd, `UnixListener::incoming()` yields forever, and the loop
/// deliberately treats every `accept(2)` error as transient (log, sleep 20 ms, continue) so host fd
/// exhaustion cannot take a session's control plane down. The report thread is parked reading the
/// launch's end of the tap's channel, which a peer that never sends leaves parked.
///
/// While the only `Egress` was the session's, that cost nothing: "until sbx exits" and "until the
/// launch ends" named the same instant. They are not the same instant for the per-invocation proxy
/// a task invocation stands up ([`start`] with an `instance`, from `sandbox::task`), whose guard is
/// dropped when the invocation finishes, so a session running N task invocations would accumulate
/// N parked threads and N listening sockets nothing would ever connect to again.
///
/// So the guard carries a stop flag both loops read, and [`Drop`] sets it and then unparks each.
/// The control thread is unparked by one connection to its socket. It has to be a flag plus a poke:
/// a `shutdown(2)` on the listener would be read as one more transient accept error and turn the
/// parked thread into a 50 Hz error-logging spin, and `close(2)` is worse still — an `EBADF` spin,
/// plus an fd-reuse hazard against the thread's own eventual close. The report thread is unparked
/// by a `shutdown(2)` of the read side of the guard's own copy of its end, which returns its read
/// at once; the flag is what tells that return from an empty report.
pub(crate) struct Egress {
    host_uds: PathBuf,
    ca_file: PathBuf,
    /// The per-session control socket (pending answers + the live egress log), present whenever the
    /// proxy runs — always `Some` here, an `Option` only so the guard's unlink stays uniform.
    control_uds: Option<PathBuf>,
    /// A copy of the launch's end of the transparent-capture tap's report channel, whose read
    /// [`super::control::serve_reports`] is parked in: shut down by [`Drop`], after the flag both
    /// loops read, to end that thread.
    reports: UnixDatagram,
    /// The session's per-host decision counters, when stats are on. The guard owns a flush on a
    /// graceful exit — but unlike the socket and CA, the session stat file is **not** removed: it
    /// persists for `sbx net stats` to aggregate after the session ends (cleared by `--reset`).
    stats: Option<Arc<super::egress_stats::EgressStats>>,
    /// The live egress event ring, shared with the proxy and control threads. Held here so a
    /// supervised launch can read what the run was refused after the cage exits — the source
    /// `sbx app <name> --net-learn` synthesizes rules from ([`Self::keep_refusals`]) — and a distro
    /// build what its commands were ([`Self::observed_events`]). The proxy appends to it; this is a
    /// read handle.
    log: Arc<super::control::LogRing>,
    /// The live `--session` rules, shared with the control thread. Held here for the same reader as
    /// the ring: what a person refused during the run is not the run's to learn.
    manual: Arc<super::control::ManualRules>,
    /// Whether that ring is this proxy's own rather than one handed in by the session
    /// ([`Self::event_log`]). Only the owner's end is the end of what a `--follow` reads, so only
    /// the owner waits for it ([`super::control::LogRing::linger`]).
    owns_log: bool,
    /// The stop signal the control and report loops read, set by [`Drop`]: the header above says
    /// why the threads cannot be ended any other way.
    stop: Arc<std::sync::atomic::AtomicBool>,
    /// The supervisor's end of the link to the proxy, held so [`Drop`] and
    /// [`Self::observed_events`] can ask the proxy to wait until what it reported is applied, and so
    /// [`Drop`] can end it.
    supervisor: super::proxy::link::Supervisor,
    /// The proxy's process, stopped by [`Drop`] once its link is closed.
    proxy: super::proxy::child::Proxy,
    /// The thread applying what the proxy reports, which ends once the proxy's end of the channel
    /// has closed and what it wrote is applied; `None` once [`Drop`] has waited for it.
    applier: Option<std::thread::JoinHandle<()>>,
}

impl Egress {
    /// A snapshot of every egress decision **this ring** holds, newest last: the last ones the
    /// proxy made, up to the ring's cap.
    ///
    /// It is the session's record, not the agent proxy's alone: a declared operation's
    /// per-invocation proxy appends to this same ring ([`Self::event_log`] says why), under a policy
    /// of its own that is deliberately narrower. Each event names the proxy it came from
    /// ([`super::control::LogEvent::plane`]).
    pub(crate) fn observed_events(&self) -> Vec<super::control::LogEvent> {
        // Every decision the proxy reported before this call, applied: the proxy logs through a
        // queue, and what is read is what it decided, not what had been applied so far.
        self.supervisor.flush();
        // Muted refusals included (`--all`): a `mute` rule only suppresses a live log *view*.
        self.log.snapshot(None, None, true).events
    }

    /// Keep what the run is refused for `--net-learn`, whatever else it asks for: the ring holds
    /// the last decisions alone. Called once, before the cage starts.
    pub(crate) fn keep_refusals(&self, refusals: super::netlearn::Refusals) {
        self.log.learn(refusals);
    }

    /// What `--net-learn` reads of the run, taken after the cage exits: what it was refused
    /// ([`Self::keep_refusals`]) and the `--session` deny rules in force as it ended. `None` for a
    /// run nothing was kept of.
    pub(crate) fn learned(&self) -> Option<super::netlearn::Record> {
        // As in `observed_events`: every refusal reported before this call, applied.
        self.supervisor.flush();
        let in_force = self.manual.snapshot().deny.in_force().cloned().collect();
        Some(self.log.learning()?.record(in_force))
    }

    /// A handle on this proxy's event ring, for another proxy in the same session to append to
    /// rather than open a record of its own.
    ///
    /// What it is for: a task invocation stands up its own proxy ([`start`] with an `instance`), and
    /// a ring of its own would be one nothing reads. `sbx net logs` finds a session's events by
    /// globbing the control sockets and parsing a **pid** out of each name, so a per-invocation
    /// socket — whose name carries the instance too — is not one of them, and every decision that
    /// proxy made was invisible for the life of the session. Sharing the session's ring is the same
    /// answer [`crate::sandbox::task::TaskEngine::with_signer_log`] already gives for what a task's
    /// proxy signs.
    ///
    /// What it costs: the merged ring is the *display* record of a session, and the two planes it
    /// merges do not share a policy. Everything that reads it for display is right to; a reader that
    /// writes policy from it — `--net-learn`, through [`Self::keep_refusals`] — must separate the
    /// two, which is why every event carries the plane it came from
    /// ([`super::control::LogEvent::plane`]), and what the per-invocation proxy taking this handle
    /// reports is recorded under [`super::control::Plane::Task`].
    pub(crate) fn event_log(&self) -> Arc<super::control::LogRing> {
        Arc::clone(&self.log)
    }
}

impl Drop for Egress {
    fn drop(&mut self) {
        // What the proxy reported and the applying side has not reached yet, applied before the
        // counters are written for the last time. Asked first, while the proxy still serves its
        // link: once the link is closed, a flush has nobody to answer it.
        self.supervisor.flush();
        // The proxy stops when its link ends, closed from this side: the control plane holds a clone
        // of this end for as long as it serves, so the last one going is not an event to wait for.
        self.supervisor.close();
        self.proxy.stop(super::proxy::child::STOP_WAIT);
        // Whatever it wrote before it went, applied: its end of the report channel went with it.
        // Waited on for a bounded time, so a teardown never hangs on it; what it failed to apply is
        // said, since the record is where an operator would look for it.
        if let Some(applier) = self.applier.take() {
            match settle(applier, super::proxy::child::STOP_WAIT) {
                Settled::Finished(()) => {}
                Settled::Panicked => crate::diag::warn(
                    "the thread recording this session's egress decisions ended in a panic — \
                     what the proxy decided after it is missing from `sbx net logs` and the \
                     session's egress stats",
                ),
                Settled::Running(_) => crate::diag::warn(
                    "the thread recording this session's egress decisions had not finished when \
                     the session ended — the last decisions may be missing from `sbx net logs` \
                     and the session's egress stats",
                ),
            }
        }
        // The ring is final from here. A `--follow` that read this session is given its next read
        // of it before the socket goes, so the status and the traffic of the last exchange reach
        // it.
        if self.owns_log {
            self.log.linger(super::control::LINGER_MAX);
        }
        // Stop the control thread before the paths go, and in this order: the flag first, then one
        // throwaway connection to unpark the `accept` it is blocked in. The loop reads the flag the
        // moment `accept` returns (with the connection or with an error, either ends it), so the
        // poke has to happen while the path still resolves, which is why the unlinks below come
        // after. A refused or failed connect costs nothing: the thread is then already gone, or the
        // process is exiting anyway.
        self.stop.store(true, std::sync::atomic::Ordering::SeqCst);
        if let Some(control) = &self.control_uds {
            let _ = std::os::unix::net::UnixStream::connect(control);
        }
        let _ = self.reports.shutdown(std::net::Shutdown::Read);
        let _ = std::fs::remove_file(&self.host_uds);
        let _ = std::fs::remove_file(&self.ca_file);
        if let Some(control) = &self.control_uds {
            let _ = std::fs::remove_file(control);
        }
        // A final flush for a graceful exit; the per-decision flush already keeps the file current
        // for the common case of a killed session, where this Drop never runs.
        if let Some(stats) = &self.stats {
            stats.flush_final();
        }
    }
}

/// What an allowlist launch injects into the cage: the extra binds (the egress socket and
/// the CA) and the extra environment (the proxy address and the CA-bundle variables).
pub(crate) struct Wiring {
    pub(crate) binds: Vec<ExtraBind>,
    pub(crate) env: Vec<(String, String)>,
    /// The host-side socket this proxy serves. The cage reaches it through the bind above; the
    /// transparent-capture tap ([`super::nettap`]) dials it by this real path, from outside the
    /// cage's mount namespace, so the launcher has to carry it out of here.
    pub(crate) host_uds: PathBuf,
    /// The tap's end of the channel it reports on ([`super::control::serve_reports`]): each name
    /// the cage resolves, so the resolutions land in the same record `sbx net logs` reads, and each
    /// address it reached without one. Not the control socket, whose verbs decide egress: the tap
    /// parses what the cage writes and is handed this end alone. A caller that wires no tap drops
    /// it, and the channel then carries nothing.
    pub(crate) report: super::nettap::ReportChannel,
    /// The destinations this proxy will attach a credential to, rendered, for the in-cage
    /// contract to name.
    ///
    /// The set whose credential **resolved**, which is a subset of what the configuration
    /// declared: one that did not resolve had its destination denied as the proxy started, and a
    /// document that named it would hand the cage an access it does not have. Destinations only —
    /// never a credential's name, its header or where it was read from.
    pub(crate) authenticated: Vec<String>,
    /// The destinations denied for this run because their credential did not resolve, as the rules
    /// the proxy denies, for the in-cage contract to take out of its reachable listing.
    ///
    /// The contract is rendered from the configured policy, and this deny is added to the proxy's
    /// own copy as it starts, so without it the document would list as reachable a destination
    /// every request to which is refused.
    pub(crate) withdrawn: Vec<crate::allowlist::Rule>,
}

/// Wrap `cmd` so the cage starts the forwarder before running it: a static bash that
/// backgrounds `socat` (stdio detached so it never touches the terminal) and then
/// `exec`s the real command — which therefore stays the cage's main process, leaving
/// an interactive `sbx run`'s pty job control unchanged. The command rides `"$@"` positionally, so
/// nothing the agent controls is ever interpolated into the script (no shell injection,
/// non-UTF-8 argv preserved).
///
/// The rest of the script string is sbx-owned ASCII — the socat store path, the fixed port and
/// socket — with one exception worth naming rather than leaving to be rediscovered: each `tcp://`
/// destination's host goes in verbatim through [`tcp_forwarders`]. That one is a value from a rule,
/// so it is safe by **charset**, not by ownership, and the charset is checked where the plan is
/// made ([`tcp_destinations`], through [`ssh_config_host_ok`]) rather than trusted from the
/// grammar's hostname production a layer away. Every IP literal but IPv4 loopback is dropped from
/// the plan with a reason, which is also what keeps an IPv6 literal's `:` out of a socat clause it
/// would split.
pub(crate) fn wrap_command(
    socat: &Path,
    bash: &Path,
    cmd: Vec<OsString>,
    tcp: &[TcpDestination],
) -> Vec<OsString> {
    // `nodelay` on every TCP address the forwarder owns. The cage's side of a request is loopback
    // TCP, and a proxy answers a request as a head and then a body — two writes. With Nagle on, the
    // second waits for the first to be acknowledged, which on a connection that stays open is a
    // delayed ACK away. Removing it costs nothing: these are localhost sockets carrying an agent's
    // traffic, where latency is the whole budget and there is no congestion for Nagle to protect
    // anyone from.
    let preamble = format!(
        "{socat} {HALF_CLOSED} TCP-LISTEN:{port},bind=127.0.0.1,fork,reuseaddr,nodelay \
         UNIX-CONNECT:{uds} </dev/null >/dev/null 2>&1 & {tcp_forwarders}{ready}",
        socat = socat.to_string_lossy(),
        port = CAGE_PROXY_PORT,
        uds = CAGE_UDS,
        tcp_forwarders = tcp_forwarders(socat, tcp),
        ready = await_listeners(&listener_patterns(tcp)),
    );
    wrap_background(bash, &preamble, "sbx-egress-forward", cmd)
}

/// The socat option every forwarder of the cage carries: how long, in seconds, a connection one side
/// has stopped sending on is kept while the other stays silent.
///
/// A client that sends its request and closes its sending side is still owed the answer. socat's
/// default is half a second, past which it closes the connection, and the client reads an empty
/// answer from a service that took longer. It is bounded because a client that is gone looks the
/// same: until the service closes too, its connection keeps a place among those the host side
/// allows at once.
pub(super) const HALF_CLOSED: &str = "-t 300";

/// Whether `cmdline`, as `/proc/<pid>/cmdline` holds it, is that of one of the cage's forwarders, or
/// of the copy one of them makes of itself for a connection: `socat` with [`HALF_CLOSED`] first. A
/// program of the cage can be started the same way, so no more than a notice may rest on this.
pub(super) fn is_forwarder(cmdline: &[u8]) -> bool {
    let mut args = cmdline.split(|&b| b == 0);
    args.next()
        .is_some_and(|program| program.rsplit(|&b| b == b'/').next() == Some(b"socat"))
        && HALF_CLOSED
            .split(' ')
            .all(|option| args.next() == Some(option.as_bytes()))
}

/// How each forwarder's listening socket appears in `/proc/net/tcp`: the local address in the
/// kernel's own spelling, little-endian hex for the IPv4 quad and big-endian hex for the port.
///
/// Derived from the same values the `socat` clauses are built from, so the two can never drift into
/// waiting for an address nothing binds.
fn listener_patterns(tcp: &[TcpDestination]) -> Vec<String> {
    fn at(addr: std::net::Ipv4Addr, port: u16) -> String {
        let [a, b, c, d] = addr.octets();
        format!("{d:02X}{c:02X}{b:02X}{a:02X}:{port:04X}")
    }
    let mut out = vec![at(std::net::Ipv4Addr::LOCALHOST, CAGE_PROXY_PORT)];
    for dest in tcp {
        for port in &dest.ports {
            out.push(at(dest.cage_addr, *port));
        }
    }
    out
}

/// Hold the cage's command until the forwarders it depends on are actually listening.
///
/// The preamble backgrounds `socat` and then `exec`s the real command, so without this the cage's
/// first outbound connection races its own forwarder's `bind`/`listen`. `socat` normally wins, which
/// is why the window went unnoticed; under load it does not, and what surfaces is a bare connection
/// refused on the proxy port with nothing to attribute it to. The host side of the same question was
/// answered when the proxy was written ([`start`] returns only once its listener is accepting, so
/// the cage's first connection is never refused there) and the cage side was left to luck. This
/// gives both sides the same promise.
///
/// Waiting on each listener's own address rather than on a count of them is what makes this hold
/// wherever it runs: a count would be satisfied on the spot by whatever else a shared netns already
/// listens on, and would then be a wait in name only.
///
/// Bounded, and it never fails the launch. A forwarder that will never listen — a `socat` that died
/// on its arguments — leaves the loop on its iteration cap and the command runs anyway, meeting the
/// same refusal it met before this existed. Aborting instead would turn a degraded egress into a
/// dead cage, and the launch knows nothing here the command will not learn itself.
///
/// Bounded in **time**, not in passes: a cage's `/proc/net/tcp` holds a handful of lines, so a count
/// of passes drains in tens of milliseconds and would be shorter than the startup it is meant to
/// cover. `SECONDS` is bash's own clock, so the bound costs no process either. It is read and never
/// set, and the names this does set are sbx's own: one the cage's environment carries is exported,
/// so the command would receive the value the wait left in it.
///
/// The spin is a spin because bash has no sleep of its own, and reaching for one would put an
/// external binary on the critical path of every launch. In practice it leaves on the first or
/// second pass; the five seconds are only ever spent when a forwarder is never coming, and that
/// launch was going to fail its first request whatever this did.
fn await_listeners(patterns: &[String]) -> String {
    let want = patterns.len();
    let cases = patterns
        .iter()
        .map(|p| format!("case $sbx_t in *{p}*) sbx_n=$((sbx_n+1));; esac; "))
        .collect::<String>();
    // `$(<file)` is bash's own read, so the wait costs no process. `$(<file 2>/dev/null)` reads
    // *nothing* — the redirection defeats the builtin form — so the group carries the silencing
    // instead, which keeps a missing `/proc/net/tcp` from writing to the cage's stderr on its way
    // to the iteration cap.
    format!(
        "{{ sbx_end=$((SECONDS+5)); while [ $SECONDS -lt $sbx_end ]; do sbx_t=$(</proc/net/tcp); sbx_n=0; \
         {cases}[ $sbx_n -ge {want} ] && break; done; }} 2>/dev/null; "
    )
}

/// A `tcp://` destination given a place of its own inside the cage.
///
/// A raw-splice rule is only half of reaching a database: the proxy will splice the stream, but the
/// cage's single way out is an HTTP `CONNECT` proxy, and a database client does not speak one. So
/// each destination gets its own loopback address and a listener per declared port, and the name is
/// resolved to that address by the cage's `/etc/hosts` — which makes the connection the declaration
/// already describes (`-h db.internal -p 5432`) work verbatim, with no tunnel for an author to write
/// and no in-cage port number invented by sbx for them to look up.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct TcpDestination {
    /// The host exactly as the rule names it — a name, or an IP literal.
    pub(crate) host: String,
    /// The declared ports, each of which gets a listener.
    pub(crate) ports: Vec<u16>,
    /// The address the cage listens on for this destination.
    pub(crate) cage_addr: std::net::Ipv4Addr,
    /// Whether `/etc/hosts` must map [`host`](Self::host) to [`cage_addr`](Self::cage_addr). False
    /// for an IP literal, which is already an address: the cage listens on the very address the
    /// client was going to dial.
    pub(crate) map_name: bool,
}

/// A `tcp://` destination that gets no listener because the port it names is **privileged**, and so
/// must be reached by asking the in-cage `CONNECT` proxy for it explicitly.
///
/// Kept apart from [`TcpPlan::skipped`]'s prose because something can still be done for it: an ssh
/// client reaches it through a generated `ProxyCommand` ([`ssh_config_contents`]), which is the
/// overwhelmingly common case — port 22.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ConnectOnly {
    /// The host exactly as the rule names it.
    pub(crate) host: String,
    /// The privileged ports declared for it.
    pub(crate) ports: Vec<u16>,
}

/// What [`tcp_destinations`] made of a policy's raw-splice rules.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(crate) struct TcpPlan {
    pub(crate) destinations: Vec<TcpDestination>,
    /// Destinations reachable only through an explicit `CONNECT` — see [`ConnectOnly`].
    pub(crate) connect_only: Vec<ConnectOnly>,
    /// Rules that name no single port to listen on, or an address the cage cannot hold. Returned
    /// rather than warned about here so the caller decides how loudly to say it — and so this stays
    /// a pure function of the policy.
    pub(crate) skipped: Vec<String>,
}

/// Where the per-destination addresses start. `127.0.0.1` is taken — it is where the `CONNECT`
/// proxy itself listens, and where a cage's own services bind — so allocation begins after it and
/// walks up through `127.0.0.0/8`, which is loopback in full and usable inside the cage's own
/// network namespace (verified, not assumed).
const FIRST_CAGE_ADDR: u32 = 0x7f00_0002; // 127.0.0.2
const LAST_CAGE_ADDR: u32 = 0x7fff_fffe;

/// The lowest port the cage can bind. Below it a bind needs `CAP_NET_BIND_SERVICE`, and the cage
/// holds no capability — so an in-cage listener there is impossible, not merely unusual. The cage's
/// network namespace starts at the kernel default and nothing inside it can lower that.
const FIRST_UNPRIVILEGED_PORT: u16 = 1024;

/// Names the cage's synthetic `/etc/hosts` already maps to `127.0.0.1`. A destination called one of
/// these cannot be given an address of its own: the built-in line comes first in the file and wins
/// the lookup, so the listener would sit somewhere the client never dials — and it would fail
/// silently, which is the worst way for a fence to be missing. Instead the listener goes where the
/// name already points, which is also what the author meant: `tcp://localhost:5432` is the service
/// on *their* loopback, reached from a cage whose own loopback is a different machine's.
const ALREADY_LOOPBACK: &[&str] = &["localhost", "ip6-localhost", "ip6-loopback"];

/// The hosts the cage's `no_proxy` exempts from the proxy — the value written into the cage
/// environment, read back here so the two can never drift.
///
/// The exemption exists for the agent's *own* in-cage services (a dev server, a test harness on
/// `127.0.0.1`), which are intra-cage and never egress. Its cost is that a rule naming one of these
/// hosts describes a destination no client will route through the proxy, so an *inspected* rule for
/// one is inert — see [`unreachable_loopback_rules`].
pub(crate) const PROXY_EXEMPT_HOSTS: &[&str] = &["localhost", "127.0.0.1", "::1"];

/// Whether the cage's `no_proxy` exempts `host`, so a client honoring it dials the host directly
/// (the cage's own loopback) instead of asking the proxy for it.
pub(crate) fn proxy_exempt(host: &str) -> bool {
    let h = crate::allowlist::canonical_host(host);
    PROXY_EXEMPT_HOSTS.contains(&h.as_str())
}

/// The **inspected** allow rules that name a host the cage's `no_proxy` exempts — rules that read as
/// permitted everywhere sbx reports a verdict, and that nothing inside the cage can actually take.
///
/// Two independent facts make them inert, and each alone is enough: a client honoring `no_proxy`
/// dials `localhost` directly, reaching the *cage's* loopback rather than the host's; and only a
/// `tcp://` rule earns an in-cage listener ([`tcp_destinations`]), so an inspected rule has nothing
/// there to answer either. The proxy itself is willing — a client forced onto it (`curl --noproxy ""
/// --proxy …`) reaches the host's service and is inspected normally — which is exactly why this is
/// worth saying out loud: the rule is not wrong, it is unreachable by default, and a silent one is
/// how an author concludes the loopback is out of reach and reaches for `network = "shared"`.
///
/// Returned as rendered rules rather than warned about here, like [`TcpPlan::skipped`], so the caller
/// decides how loudly to say it and this stays a pure function of the policy.
pub(crate) fn unreachable_loopback_rules(policy: &crate::allowlist::EgressPolicy) -> Vec<String> {
    use crate::allowlist::{Layer, RuleKind};

    policy
        .allow_rules()
        .iter()
        .filter(|rule| rule.layer != Layer::L4)
        .filter(|rule| match &rule.kind {
            // Only an exact host or address can be recognised: a `*.domain`/regex rule that happens
            // to cover a loopback name is not a destination an author declared.
            RuleKind::Host(host, _) => proxy_exempt(host),
            RuleKind::Ip(ip, _) => proxy_exempt(&ip.to_string()),
            RuleKind::Url { host, .. } => proxy_exempt(host),
            RuleKind::Subdomain(..) | RuleKind::Regex { .. } => false,
        })
        .map(|rule| rule.to_string())
        .collect()
}

/// The prefix of the cage's own hostname (`sbx-<slug>`), which the synthetic hosts file also maps.
/// A destination in that space is refused rather than quietly shadowed.
const CAGE_HOSTNAME_PREFIX: &str = "sbx-";

/// Plan a cage-side address for every `tcp://` destination in `policy`.
///
/// One address **per host**, not per rule: two ports on one database are two listeners on one
/// address, which is what a name means. Order follows the policy, so the plan is deterministic and
/// a launch is reproducible.
///
/// A rule is skipped when it names no single port (`:*`, or a range — sbx will not open a thousand
/// listeners on a guess), a **privileged** port (below 1024, which a capability-less cage cannot
/// bind), a non-loopback IP literal, which the cage's network namespace has no way to hold, or the
/// cage's own proxy port on its loopback, which the proxy's listener already holds.
///
/// Skipping is reported, never silent: the rule still governs the proxy's verdict, so what the
/// author loses is the convenience, and they need to know they must tunnel themselves.
pub(crate) fn tcp_destinations(policy: &crate::allowlist::EgressPolicy) -> TcpPlan {
    use crate::allowlist::{Layer, Ports, RuleKind};
    use std::net::{IpAddr, Ipv4Addr};

    let mut plan = TcpPlan::default();
    let mut next = FIRST_CAGE_ADDR;
    // The addresses a loopback IP literal takes for itself, collected before anything is handed
    // out: such a rule listens *on* the address it names, so giving the same one to a named
    // destination would put two `socat` listeners on one address and port, and the second bind
    // fails. Collected up front rather than as they are met, because a literal may be declared
    // after the name that would otherwise have been given its address.
    let literal_addrs: Vec<Ipv4Addr> = policy
        .allow_rules()
        .iter()
        .filter(|rule| rule.layer == Layer::L4)
        .filter_map(|rule| match &rule.kind {
            RuleKind::Ip(IpAddr::V4(v4), _) if v4.is_loopback() => Some(*v4),
            _ => None,
        })
        .collect();
    for rule in policy.allow_rules() {
        if rule.layer != Layer::L4 {
            continue;
        }
        let (host, ports, literal) = match &rule.kind {
            RuleKind::Host(h, ports) => (h.clone(), ports, None),
            RuleKind::Ip(ip, ports) => (ip.to_string(), ports, Some(*ip)),
            other => {
                plan.skipped.push(format!(
                    "{other:?} — only an exact host or address can be given a listener"
                ));
                continue;
            }
        };
        // A name goes verbatim into the cage's preamble, as a shell word and a socat address, and
        // into its `/etc/hosts`, where a space, a quote or a newline would be syntax. The grammar
        // admits none of them a layer away; re-checked here, because these files must not rest on a
        // property proved elsewhere. An IP literal is spelled by sbx, from the parsed address.
        if literal.is_none() && !ssh_config_host_ok(&host) {
            plan.skipped.push(format!(
                "tcp://{} — not a name the cage's forwarder and hosts file can be written with",
                host.escape_debug()
            ));
            continue;
        }
        let ports = match ports {
            Ports::Ranges(ranges) if ranges.iter().all(|(lo, hi)| lo == hi) => {
                ranges.iter().map(|(p, _)| *p).collect::<Vec<u16>>()
            }
            _ => {
                plan.skipped.push(format!(
                    "tcp://{host} names no single port — a listener needs one port, not a range"
                ));
                continue;
            }
        };
        // A port below 1024 is privileged, and the cage holds no capability at all — the bind would
        // fail, leaving the name pointing at an address nothing listens on, which reads as a flat
        // "connection refused" with no clue why. Recorded apart and dropped from the listener set,
        // so a rule naming both a privileged and an ordinary port still gets a listener for the one
        // it can hold — and the privileged one still gets its `ProxyCommand`.
        let (ports, privileged): (Vec<u16>, Vec<u16>) = ports
            .into_iter()
            .partition(|p| *p >= FIRST_UNPRIVILEGED_PORT);
        if !privileged.is_empty() && !ssh_config_host_ok(&host) {
            // Not spellable in the generated ssh config, so not even ssh is wired for it: this one
            // really is on its author to tunnel, which is what `skipped` says.
            plan.skipped.push(format!(
                "tcp://{host} — a port below {FIRST_UNPRIVILEGED_PORT} needs an explicit CONNECT, \
                 and this host cannot be written into the cage's ssh config"
            ));
        } else if !privileged.is_empty() {
            match plan.connect_only.iter_mut().find(|c| c.host == host) {
                Some(existing) => {
                    for port in privileged {
                        if !existing.ports.contains(&port) {
                            existing.ports.push(port);
                        }
                    }
                }
                None => plan.connect_only.push(ConnectOnly {
                    host: host.clone(),
                    ports: privileged,
                }),
            }
        }
        if ports.is_empty() {
            continue;
        }
        // An IP literal is its own address: the cage listens where the client was going to dial. A
        // loopback one it can hold; anything else would need an address the netns does not have.
        let (addr, map_name) = match literal {
            Some(IpAddr::V4(v4)) if v4.is_loopback() => (v4, false),
            Some(_) => {
                plan.skipped.push(format!(
                    "tcp://{host} is an address the cage's network namespace cannot hold — only \
                     loopback, or use a name"
                ));
                continue;
            }
            None if ALREADY_LOOPBACK.contains(&host.as_str()) => {
                // The cage already resolves this name to its own loopback, so that is where the
                // listener goes. No new `/etc/hosts` line: adding one would sit after the built-in
                // and never be read.
                (Ipv4Addr::LOCALHOST, false)
            }
            None if host.starts_with(CAGE_HOSTNAME_PREFIX) => {
                plan.skipped.push(format!(
                    "tcp://{host} — `{CAGE_HOSTNAME_PREFIX}*` is the cage's own hostname inside the \
                     sandbox, so this name cannot be pointed anywhere else"
                ));
                continue;
            }
            None => {
                // A host already planned keeps its address; only its ports are added.
                if let Some(existing) = plan.destinations.iter_mut().find(|d| d.host == host) {
                    for port in ports {
                        if !existing.ports.contains(&port) {
                            existing.ports.push(port);
                        }
                    }
                    continue;
                }
                // Skip what a loopback literal already claims: its listener binds that exact
                // address, and a second one there would fail.
                while next <= LAST_CAGE_ADDR && literal_addrs.contains(&Ipv4Addr::from(next)) {
                    next += 1;
                }
                if next > LAST_CAGE_ADDR {
                    plan.skipped
                        .push(format!("tcp://{host} — no cage address left to give it"));
                    continue;
                }
                let addr = Ipv4Addr::from(next);
                next += 1;
                (addr, true)
            }
        };
        // Two rules can name one address and port by two spellings: `tcp://localhost:5432` resolves
        // to the cage's own loopback, and `tcp://127.0.0.1:5432` writes that address out. Both would
        // emit `TCP-LISTEN:5432,bind=127.0.0.1`; `reuseaddr` does not let two live listeners share
        // an address, so the second `bind` fails — and socat's diagnostic goes to `/dev/null` with
        // the rest of the detached preamble, so the destination it served is simply unreachable with
        // nothing said. `await_listeners` does not catch it either: its patterns come from these
        // destinations, so the duplicate pattern is matched twice by the one listener that did bind,
        // and the wait is satisfied. Named here instead, the way `forward::plan` names the same
        // clash on the host side — the loser is the later spelling, so the plan stays the order the
        // rules were written in.
        let mut ports = ports;
        // The cage's own proxy listens on its loopback at `CAGE_PROXY_PORT`, started beside these
        // listeners in the same preamble. A second listener there races it for the address and
        // whichever binds second fails in silence; lost by the proxy, that is every HTTP request
        // the cage makes.
        if addr == Ipv4Addr::LOCALHOST && ports.contains(&CAGE_PROXY_PORT) {
            ports.retain(|port| *port != CAGE_PROXY_PORT);
            plan.skipped.push(format!(
                "tcp://{host}:{CAGE_PROXY_PORT} — that port on the cage's loopback is its own \
                 proxy's, and one address holds one listener"
            ));
        }
        ports.retain(|port| {
            let Some(other) = plan
                .destinations
                .iter()
                .find(|d| d.cage_addr == addr && d.host != host && d.ports.contains(port))
            else {
                return true;
            };
            plan.skipped.push(format!(
                "tcp://{host}:{port} is `tcp://{}:{port}` seen twice — both are {addr} inside the \
                 cage, and one address holds one listener",
                other.host
            ));
            false
        });
        if ports.is_empty() {
            continue;
        }
        match plan.destinations.iter_mut().find(|d| d.host == host) {
            Some(existing) => {
                for port in ports {
                    if !existing.ports.contains(&port) {
                        existing.ports.push(port);
                    }
                }
            }
            None => plan.destinations.push(TcpDestination {
                host,
                ports,
                cage_addr: addr,
                map_name,
            }),
        }
    }
    plan
}

/// The `socat` clauses that give each planned destination its listener, for the cage preamble.
///
/// Each listener speaks `CONNECT` to the in-cage proxy port on the destination's behalf, naming the
/// host **as written**: socat sends the name rather than resolving it (verified), so the `/etc/hosts`
/// entry pointing that name at the cage address cannot loop the connection back on itself.
///
/// Both TCP addresses carry `nodelay`, for the reason given in [`wrap_command`] and one more that is
/// this path's own: a raw splice is what carries an interactive session (a shell, a database
/// client), where Nagle turns a keystroke into a round trip's wait.
fn tcp_forwarders(socat: &Path, destinations: &[TcpDestination]) -> String {
    let mut out = String::new();
    for dest in destinations {
        for port in &dest.ports {
            out.push_str(&format!(
                "{socat} {HALF_CLOSED} TCP-LISTEN:{port},bind={addr},fork,reuseaddr,nodelay \
                 PROXY:127.0.0.1:{host}:{port},proxyport={proxy},nodelay \
                 </dev/null >/dev/null 2>&1 & ",
                socat = socat.to_string_lossy(),
                addr = dest.cage_addr,
                host = dest.host,
                proxy = CAGE_PROXY_PORT,
            ));
        }
    }
    out
}

/// Whether a host may be written into a generated `ssh_config` as itself. The same test admits a
/// name to the cage's forwarder preamble and hosts file ([`tcp_destinations`]).
///
/// A `Host` line is a **pattern**, not a name: a `*` or `?` in it would silently widen the block to
/// destinations the rule never named, and a newline would close the block and turn the rest of the
/// string into directives of its own — at the top level of a system-wide file, where they would
/// apply to every destination. The rule's host is already validated a layer away (an exact hostname
/// or an IP literal), but a generated file must not rest on a property proved elsewhere, so the
/// emitter admits exactly the characters a hostname or IPv4 literal is made of and refuses the rest.
/// An IPv6 literal's colons are refused here too: it would additionally need bracketing in the
/// `CONNECT` clause, which is a different spelling than the one written below.
fn ssh_config_host_ok(host: &str) -> bool {
    !host.is_empty()
        && host.len() <= 253
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
}

/// Whether a cage given `connect_only` has a [`ssh_config_contents`] to mount.
pub(crate) fn needs_ssh_config(connect_only: &[ConnectOnly]) -> bool {
    connect_only.iter().any(|c| ssh_config_host_ok(&c.host))
}

/// The synthetic system-wide ssh client config that reaches the [`ConnectOnly`] destinations, or
/// `None` when there is nothing to write.
///
/// A privileged port cannot have an in-cage listener, so the name-resolves-and-just-works path the
/// other `tcp://` destinations get is unavailable — and port 22 is what a privileged `tcp://` rule
/// almost always names. What remains is asking the cage's `CONNECT` proxy explicitly, which ssh can
/// do on its own with a `ProxyCommand`. Writing it here means `git push` and `ssh <host>` work as
/// written, instead of every author having to rediscover the same incantation.
///
/// It goes in the **system-wide** file, which is the last one ssh consults: since the first value
/// obtained for a keyword wins, a `~/.ssh/config` block of the user's (or the agent's) own overrides
/// this one. Every directive stays inside a `Host` block, so nothing here applies to a destination
/// it does not name. This is ergonomics, not a fence — the rule the proxy enforces is the fence, and
/// it is unchanged whether the client finds this file or not.
pub(crate) fn ssh_config_contents(socat: &Path, connect_only: &[ConnectOnly]) -> Option<String> {
    if !needs_ssh_config(connect_only) {
        return None;
    }
    let mut out = String::from(
        "# Written by sbx for this cage, and read-only: a `tcp://<host>:<port>` rule whose port is\n\
         # below 1024 gets no in-cage listener, because that bind needs a capability the cage does\n\
         # not hold. ssh reaches those destinations through the cage's own CONNECT proxy instead —\n\
         # the same proxy, and the same rule, that governs every other request.\n\
         #\n\
         # This is the system-wide file, the last one ssh reads: a `Host` block of your own in\n\
         # ~/.ssh/config takes precedence over anything here.\n",
    );
    for dest in connect_only.iter().filter(|c| ssh_config_host_ok(&c.host)) {
        let ports: Vec<String> = dest.ports.iter().map(u16::to_string).collect();
        out.push_str(&format!(
            "\n# declared as tcp://{host}:{ports}\n\
             Host {host}\n    \
             ProxyCommand {socat} - PROXY:127.0.0.1:%h:%p,proxyport={CAGE_PROXY_PORT}\n",
            host = dest.host,
            ports = ports.join(","),
            socat = socat.display(),
        ));
    }
    Some(out)
}

/// Assemble the forwarder wrapper shared by the egress and the host→cage forward
/// ([`super::forward`]) socat bridges, a [`super::binds::step_ahead`]: `preamble` backgrounds the
/// socat(s) (it must end with a trailing `& `), `label` is the `$0`, and `cmd` rides `"$@"`
/// **positionally** so nothing the agent controls is ever interpolated into the script (no shell
/// injection, non-UTF-8 argv preserved). `exec` keeps the inner command the cage's main process,
/// leaving an interactive `sbx run`'s pty job control unchanged.
pub(super) fn wrap_background(
    bash: &Path,
    preamble: &str,
    label: &str,
    cmd: Vec<OsString>,
) -> Vec<OsString> {
    let mut out = super::binds::step_ahead(bash, preamble, label);
    out.extend(cmd);
    out
}

/// Distinguishes the proxies one process stands up, for the one name of theirs that is persisted.
///
/// A launch stands up a single proxy, so this stays 0 there. A batch roll stands up one per app,
/// and their stat files must not be the same file — see where it is read for what that cost.
static PROXY_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Where the host finds `relay`, a path the cage sees through the store bound at `/nix`. The two
/// differ whenever sbx's store is not the host's own `/nix`, which is the usual case: read at the
/// cage's path, the forwarder is missing and no program can be named.
fn relay_on_host(layout: &Layout, relay: &Path) -> PathBuf {
    layout
        .store_dir()
        .join(relay.strip_prefix("/").unwrap_or(relay))
}

/// The socket a proxy of the process `pid` is reached at, and the one its control plane answers on.
/// `instance` tells the proxies of one process apart: nothing for the session's own, and
/// [`super::task::instance`] for the one of a task.
///
/// Nothing looks for the second one of a task, whose name is short instead: it leaves room for the
/// number of the invocation under the length a socket's path may have.
pub(super) fn sockets(data_dir: &Path, pid: u32, instance: &str) -> [PathBuf; 2] {
    let dir = super::control::control_dir(data_dir);
    let control = match instance {
        "" => super::control::control_socket(data_dir, pid),
        _ => dir.join(format!("ctl-{pid}{instance}.sock")),
    };
    [dir.join(format!("proxy-{pid}{instance}.sock")), control]
}

/// Whether a launch holds anything for named programs, which is what needs the supervisor to name
/// the program behind a connection: a credential declared with `by`, or a destination reserved
/// under `[network.reserve]`.
fn names_callers(secrets: &[crate::config::HeaderSecret], policy: &EgressPolicy) -> bool {
    secrets.iter().any(|s| !s.by.is_empty()) || !policy.reserved().is_empty()
}

/// Start the host proxy for `policy` on a fresh per-launch Unix socket, write its CA, and
/// return the cage wiring plus a guard owning the on-disk artifacts. The proxy is serving
/// before this returns (the listener is bound and a thread is accepting), so the cage's
/// first connection is never refused. The built-in allow-set is added by the
/// proxy regardless of trust, so an untrusted project can still self-equip.
///
/// `secrets` are resolved here, host-side: each source ([`SecretSource`]) is read to a
/// plaintext, validated, and shaped into the final header value, then handed to the proxy as
/// a [`HeaderInjection`]. The plaintext never crosses into the cage — only the per-host
/// injection does, applied by the proxy to matching allowed requests. A missing or malformed
/// source aborts the launch (fail-closed), so the proxy never injects an empty credential.
#[allow(clippy::too_many_arguments)]
pub(crate) fn start(
    layout: &Layout,
    mut policy: EgressPolicy,
    secrets: &[HeaderSecret],
    project_root: &Path,
    bwrap: &Path,
    app: Option<&str>,
    stats_enabled: bool,
    ca_bundle: Option<&Path>,
    // What distinguishes this proxy's host-side paths from another's in the same process. Keep it
    // short: these become `AF_UNIX` paths, which the kernel caps at `SUN_LEN`.
    instance: &str,
    // Where a refused request is announced, and the credential set the announcement is redacted
    // against. `None` on the paths that raise no notifications (a task's per-invocation proxy runs
    // under the session's notifier, attached by the engine).
    notify: Option<&super::notify_sink::NotifyWiring>,
    // The launch's `[redact] min_len`: the shortest credential this proxy scans for, on the way out
    // and on the way back.
    redact_min_len: usize,
    // The brokers already standing for this launch, for a resolver plugin whose manifest names one.
    // They are stood up before this call precisely so a credential can be resolved through one.
    brokers: &[super::broker::Reachable],
    // The event ring this proxy appends its decisions to, or `None` to open one of its own (the
    // session's proxy, and every test). A task's per-invocation proxy passes the session's, for the
    // reason [`Egress::event_log`] states: its own control socket is not one `sbx net logs` finds.
    event_log: Option<Arc<super::control::LogRing>>,
    // Whose policy this proxy enforces, recorded on every decision it reports so a consumer that
    // writes policy from the shared ring can tell the planes apart — see [`super::control::Plane`].
    // The launch says it, never the proxy: see [`super::proxy::events`].
    plane: super::control::Plane,
    // Where this proxy records what its signer plugins formed, or `None` when the launch declared
    // none (and in tests). The launch owns it, so a task's per-invocation proxy records into the
    // same session-wide feed the agent's proxy does.
    signer_log: Option<Arc<super::signer_control::SignerRing>>,
    // What an unresolvable credential costs: the launch, or only its own destination. See
    // [`Unresolved`] — every caller but the batch rolls passes `Abort`.
    unresolved: Unresolved,
    // This session's record (`[observe] record`), or `None`. Used only where this call **creates**
    // the event ring: a proxy handed one already has a record attached to it, and opening a second
    // at the same path would truncate the first.
    record: Option<&super::lens::RecordWiring>,
    // The forwarder's executable as the cage sees it (the `socat` the cage bridges its proxy port
    // with), which naming the program behind a connection walks through ([`super::caller`]). Read
    // only when something is held for named programs, from the store on the host
    // ([`relay_on_host`]); `None` where no cage forwards.
    relay: Option<&Path>,
) -> io::Result<(Egress, Wiring)> {
    // Tighten the data directory to owner-only before anything reads from it. A resolver plugin
    // is trusted by location — it is run only because it sits under `<data>/plugins`, a tree a
    // project cannot write — and that perimeter rests on `<data>` being `0700`. Established here
    // for the secrets this call resolves; a launch that stands brokers up first establishes it
    // there too, since that is where the first plugin then runs.
    crate::store::ensure(layout)?;

    // Resolve the credentials before standing anything up, so a missing secret fails the
    // launch cleanly rather than after a socket and a thread are live. The redaction needles
    // come from the same resolved values, so they cannot disagree with the injections. A
    // relative `sops` file resolves against the project root (the `.sbx.toml`'s directory). A
    // plugin-backed source runs its resolver host-side under `bwrap` (never inside the cage).
    let (injections, watched, resolved, withdrawn) = {
        let kept = resolve_or_deny(
            secrets,
            project_root,
            bwrap,
            redact_min_len,
            brokers,
            unresolved,
        )?;
        // Applied before the proxy is built, so no request is ever served against the policy as it
        // stood while a credential was still expected to resolve. Empty under an aborting launch
        // whose declarations are all required.
        let withdrawn = kept.denied.clone();
        policy.deny_also(kept.denied);
        (kept.injections, kept.watched, kept.declarations, withdrawn)
    };

    // Taken here because `resolved` is about to move into the refresher.
    let authenticated = announced(&resolved);

    // The supervisor's copy of the credential state, which the refresher compares a re-resolution
    // against and replaces ([`renewing`]).
    let credentials = std::sync::Arc::new(super::proxy::Credentials::new(
        injections,
        watched.concat(),
        redact_min_len,
        policy
            .shared_credential()
            .iter()
            .map(|group| group.to_vec())
            .collect(),
    ));
    let refresh = (!resolved.is_empty()).then(|| {
        let refresh = renewing(
            credentials.clone(),
            watched,
            resolved,
            project_root,
            bwrap,
            redact_min_len,
            brokers,
        );
        // A refresh resolves a value this launch has not seen, and an announcement is redacted
        // against the notifier's set alone. Wired here, where both exist, so the set follows the
        // credential instead of holding the one it replaced.
        std::sync::Arc::new(match notify {
            Some(wiring) => refresh.announcing_to(wiring.needles.clone()),
            None => refresh,
        })
    });

    // Through the lens helper rather than a second spelling of the same three calls: what lives
    // here is the proxy's control socket and the session CA, so the `0700` has to hold over a
    // directory that already existed as much as over one this line creates — which is the half a
    // bare `DirBuilder::create` does not do.
    let dir = super::control::control_dir(layout.data_dir());
    super::lens::ensure_control_dir(&dir)?;

    // Per-**proxy** names. The pid separates concurrent launches, but one launch can stand up more
    // than one proxy at a time — a session serving two task invocations at once does exactly that —
    // and the pid alone would have them race for the same paths: both clear the path before either
    // binds, so the loser either fails with `EADDRINUSE` or has its live socket unlinked out from
    // under it. `instance` is what makes each proxy's names its own; the session's own proxy passes
    // an empty one, so its paths are unchanged. A stale file from a crashed predecessor with a
    // reused pid would block the bind, so clear it first.
    debug_assert!(
        !instance.contains(['/', '\0']),
        "an instance is part of a file name: {instance:?}"
    );
    let pid = std::process::id();
    let [host_uds, control_uds] = sockets(layout.data_dir(), pid, instance);
    let ca_file = dir.join(format!("ca-{pid}{instance}.pem"));
    let _ = std::fs::remove_file(&host_uds);

    // The persisted stats file outlives its session (it is aggregated later), so it must be keyed
    // by this *incarnation* — pid plus start-time ticks — not the pid alone: a later process that
    // reuses the pid would otherwise overwrite a prior session's still-wanted counters.
    //
    // And by a per-proxy sequence on top of it, because the incarnation is not unique either: a
    // batch roll (`sbx upgrade`) stands up one cage per app in a single process, each with its own
    // proxy. The transient names above survive that on their own — a cage's socket is unlinked when
    // its guard drops, before the next cage opens one — but this file is written to be kept, so
    // without the sequence every cage after the first would overwrite the counters of the cage
    // before it, and the roll would persist the last app's alone.
    //
    // The start-time probe can fail (a launch with no `/proc`, or a restrictive mount over it), and
    // the fallback must not produce a name that reads as an incarnation it is not: `stats-<pid>` and
    // the sequence below spell `stats-<pid>-<seq>`, which `egress_stats::is_finished` parses as
    // `<pid>-<ticks>` and — the ticks never matching — reports as a session that has ended. Another
    // launch would then fold this file's counters into the rollup and unlink it while the proxy is
    // still writing to it, and the next flush would recreate it with its cumulative totals, so every
    // decision made before the fold would be counted twice. A tag whose second field is not a number
    // is a name that check does not recognise, and an unrecognised name is kept as live.
    let session_tag = crate::session::current_start_ticks()
        .map(|ticks| format!("{pid}-{ticks}"))
        .unwrap_or_else(|| format!("{pid}-live"));
    let seq = PROXY_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);

    // Per-host decision counters for this session, filed under the key of the project's canonical
    // path ([`super::egress_stats::project_key`], the one `sbx net stats` derives from a cwd, so a
    // launch's record and a later read agree). Disabled by `[network] stats = false`; otherwise
    // best-effort — a project that cannot be canonicalised, or whose path is not text, simply
    // records no stats, never a launch failure. The proxy flushes the file
    // after each decision (robust to a killed session); it persists after the session for aggregation.
    let stats = if stats_enabled {
        super::binds::project_identity(project_root)
            .ok()
            .map(|(_, canon)| {
                Arc::new(super::egress_stats::EgressStats::new(
                    dir.join(format!("stats-{session_tag}-{seq}")),
                    &canon,
                    app.map(str::to_string),
                ))
            })
    } else {
        None
    };

    // Publish the resolved needles to the notifier before any request can be refused, so no
    // announcement can ever be composed against an empty set. The notifier is stood up earlier than
    // this (the exec supervisor needs it first) and nothing is refused in between.
    //
    // The union rule, and why a set seeded here is not the whole story, are both in
    // [`super::notify_sink::publish_needles`] — which a refresh calls too, so a value that replaces
    // this one is announced against rather than past.
    if let Some(wiring) = notify {
        super::notify_sink::publish_needles(&wiring.needles, &credentials.snapshot().needles);
    }

    // The traffic capture (`[network] capture`), off unless a trusted layer asked for it. What it
    // stores the proxy has already masked against the credentials, so the store holds none of them.
    let capture_level = policy.capture_level();
    let capture = capture_level.captures().then(|| {
        Arc::new(super::control::CaptureRing::new(
            super::control::CaptureCaps::new(capture_level, policy.capture_body_kb()),
        ))
    });

    // Whether a client in the cage can ever complete a TLS handshake with a server that is not this
    // proxy, which decides what the cage's trust anchor has to hold (see where it is written below).
    // Read here because `policy` is moved into the proxy context on the next line, as is the
    // `[network] ca_roots` preference beside it.
    let splices_any = policy.splices_any();
    let wants_ca_roots = policy.ca_roots();

    // The proxy runs in a process of its own and is handed its policy as bytes. They are written
    // here, once everything the launch does to the policy is done: see
    // [`crate::allowlist::EgressPolicy::encode`].
    let bytes = policy.encode()?;
    // The supervisor answers every connection the proxy asks for from its own copy of the policy,
    // decoded from these same bytes: the two copies cannot differ by anything the launch did to the
    // policy, and a copy taken earlier would miss what it did last (a destination withdrawn above).
    let judge = Arc::new(super::proxy::link::Judge::new(&bytes)?);
    // Stand up the control socket the host-side `sbx net pending`/`sbx net logs`/`sbx net allow
    // --session` reach. It lives under the `0700` egress dir beside `<data>` and is **never** bound
    // into the cage (only the proxy socket and the CA cross in) — in Mode B the in-cage agent must not
    // answer its own asks, read its own log, or load its own rules. One pending queue + manual-rule
    // overlay + event ring are shared between the proxy and the control thread. The overlay is wired
    // into the proxy for **every** filtering posture (not only `ask`): the proxy folds it into its
    // effective policy per request, so `sbx net allow|deny --session` takes effect on an allowlist or
    // denylist session too, not just `ask`. Only `ask` ever parks into the pending queue, but wiring
    // it unconditionally is harmless (a non-ask posture never parks), and the ring is always wired so
    // every proxy session has a live log.
    // The event ring is created here, before the control block, so a clone can be kept on the guard
    // for `--net-learn` to snapshot after the run — the control thread and the proxy get their own
    // clones of the same `Arc`.
    let owns_log = event_log.is_none();
    let log = event_log.unwrap_or_else(|| {
        Arc::new(
            super::control::LogRing::new(super::control::LOG_RING_CAP)
                .with_record(super::lens::open_record(record, &dir)),
        )
    });
    // Where the proxy's reports are applied: the session's decision counters, its notifier, its
    // signer record, its event ring and its traffic capture, with the plane this proxy's decisions
    // are recorded under. The notifier, the signer record and the event ring can be passed in
    // rather than built here because they are shared: the agent's proxy and every per-invocation
    // proxy a declared operation stands up report into the one notifier and the one ring a reader
    // can reach. A proxy that built its own would be recording into a ring nothing serves. The
    // proxy itself holds none of them — see [`super::proxy::events`].
    // The live flow registry — the applying side writes it, the control thread reads it for
    // `sbx net live`.
    let flows = Arc::new(super::control::FlowRegistry::new());
    let sinks = super::proxy::events::Sinks {
        stats: stats.clone(),
        notifier: notify.map(|wiring| Arc::clone(&wiring.notifier)),
        signer_log,
        log: Some(log.clone()),
        capture: capture.clone(),
        flows: Some(Arc::clone(&flows)),
        plane,
        app: app.map(str::to_string),
        unscoped: policy.unscoped_methods().clone(),
    };
    // The stop signal of the control thread. Set by the guard's `Drop`, which then connects to the
    // socket once to unpark the `accept` that would otherwise block forever: see `Egress`.
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    // Before the proxy, which is handed its end: a failure here has nothing yet to unwind.
    let (reports, keeps, applier) = super::proxy::events::applied(sinks)?;
    // Bound before the proxy starts, and handed to it: connections queue from the moment the cage
    // can reach the socket, so the first is never refused, and nothing here keeps a copy that would
    // leave the cage queueing in front of a proxy that has gone.
    let listener = UnixListener::bind(&host_uds)?;
    // Until the guard is built, a failure leaves no socket behind: nothing else unlinks it.
    let unlink_socket = |e: io::Error| -> io::Error {
        let _ = std::fs::remove_file(&host_uds);
        e
    };
    let _ = std::fs::remove_file(&control_uds);
    let pending = Arc::new(super::control::PendingState::new());
    let manual = Arc::new(super::control::ManualRules::new());
    // The rules the control plane keeps reach the proxy down a link, which confirms each change
    // before the command that made it returns; the requests the proxy parks come up the same link
    // into the queue served here, held to the cap and timeout this end sets, and so do its requests
    // to re-resolve the credentials, held to the bounds the refresher sets. The requests the proxy
    // parks are held to the cap, timeout and notice of the supervisor's own copy of the policy, the
    // one the proxy's copy is decoded beside, and announced by the session's notifier.
    let parks = super::proxy::link::Parks::for_policy(judge.policy(), pending.clone())
        .announced_by(notify.map(|wiring| &wiring.notifier));
    // The proxy's copy of the policy and of the credentials cross in the form they are encoded to,
    // so a field that form drops is dropped on every launch. See [`EgressPolicy::encode`] and
    // [`super::proxy::Credentials::encode`].
    // How the supervisor names the program behind a connection, stood up only when something is
    // held for named programs ([`names_callers`]). One that cannot be stood up names nothing, so
    // such a credential is withheld from every request and such a destination refused to every
    // program, rather than either being handed to every program.
    let identify = match relay {
        Some(relay) if names_callers(secrets, &policy) => {
            let relay = relay_on_host(layout, relay);
            match super::caller::Identify::new(&relay, Path::new("/proc/self/exe"), CAGE_PROXY_PORT)
            {
                Ok(identify) => Some(Arc::new(identify)),
                Err(e) => {
                    crate::diag::warn(&format!(
                        "cannot name the programs behind egress connections ({e}): a credential \
                         declared with `by` is injected for none of them, and a destination under \
                         `[network.reserve]` is refused to all of them"
                    ));
                    None
                }
            }
        }
        _ => None,
    };
    let launched = super::proxy::child::launch(
        super::proxy::child::Start {
            bwrap,
            policy: &bytes,
            credentials: &credentials,
            app,
            listener,
            reports,
            keeps,
        },
        judge,
        parks,
        refresh,
        identify,
    )
    .map_err(unlink_socket)?;
    manual
        .attach(launched.supervisor.clone())
        .map_err(unlink_socket)?;
    // Bind+listen here, before the serving thread, so the control plane is reachable the moment the
    // launch is up: never a race with the first `sbx net pending`/`sbx net logs`.
    let control_listener = UnixListener::bind(&control_uds).map_err(unlink_socket)?;
    // The tap's own channel, made beside the control socket and before either thread starts, so a
    // failure here has only the two paths to take back. The tap reports down it, never on the
    // owner's socket above, and it has no path: the wiring carries the tap's end to the launcher,
    // which hands it to the tap alone ([`super::nettap::ReportChannel`]). The guard keeps a copy of
    // this end to stop the thread reading it.
    let (report_end, tap_end, reports) = UnixDatagram::pair()
        .and_then(|(ours, tap)| Ok((ours.try_clone()?, tap, ours)))
        .map_err(|e| {
            let _ = std::fs::remove_file(&control_uds);
            unlink_socket(e)
        })?;
    {
        let control_log = log.clone();
        let control_capture = capture;
        let control_stop = stop.clone();
        let control_manual = manual.clone();
        super::conncap::spawn_server("the egress control socket", move || {
            let _ = super::control::serve(
                control_listener,
                super::control::Planes {
                    state: pending,
                    manual: control_manual,
                    log: control_log,
                    flows,
                    capture: control_capture,
                },
                control_stop,
            );
        })
        .map_err(|e| {
            let _ = std::fs::remove_file(&control_uds);
            unlink_socket(e)
        })?;
    }
    let control_uds = Some(control_uds);

    // The control plane is serving from here on, and the only thing that stops its accept thread
    // and unlinks its socket is the `Egress` guard's `Drop` — a guard this function does not build
    // until its last statement. A failure below therefore performs that teardown itself before it
    // propagates, in `Drop`'s order and for `Drop`'s reasons: the flag first, then one throwaway
    // connection to unpark the `accept` the thread is blocked in, then the path. Without it a
    // process that keeps going after a failed `start` (a batch `sbx upgrade` moving to the next
    // app) accumulates one parked thread and one dead socket per failure. The proxy goes with
    // `launched`, which stops it when it is dropped.
    let unwind_control = |e: io::Error| -> io::Error {
        stop.store(true, std::sync::atomic::Ordering::SeqCst);
        if let Some(control) = &control_uds {
            let _ = std::os::unix::net::UnixStream::connect(control);
            let _ = std::fs::remove_file(control);
        }
        let _ = reports.shutdown(std::net::Shutdown::Read);
        unlink_socket(e)
    };
    {
        let (report_log, report_stats, report_stop) = (log.clone(), stats.clone(), stop.clone());
        super::conncap::spawn_server("the report channel of the capture tap", move || {
            super::control::serve_reports(report_end, report_log, report_stats, report_stop);
        })
        .map_err(unwind_control)?;
    }
    if let Some(stats) = &stats {
        // The trailing write, so the debounce below only bounds how *often* the file is rewritten
        // and never how much of the session it reflects once the traffic stops.
        super::egress_stats::start_flusher(stats);
    }

    // Write the CA bundle owner-only, outside every writable mount, then bind it read-only — the
    // agent gets a trust anchor it cannot rewrite. It always opens with the per-session MITM CA,
    // which is what verifies every inspected byte the cage receives: the certificate the proxy
    // answered with once it served, whose key never left it.
    //
    // The public roots follow it by default, for either of two independent reasons.
    //
    // The first is correctness, and it is not negotiable: a splice (`tcp://`) hands the stream
    // through untouched, so the client authenticates the real server and needs the ordinary roots to
    // do it. Where the policy splices, they are in the anchor whatever the configuration prefers.
    //
    // The second is shape. With every rule inspected the roots verify nothing — the MITM CA alone
    // covers every byte the cage receives — but a lone certificate is an unusual CA store, and a
    // client that sanity-checks it rejects the file outright and fails to start. That failure is
    // cryptic (it accuses the bundle, not sbx) and it takes a whole tool down, so it is not a risk
    // to run silently on a cage whose contents sbx does not choose.
    //
    // They are not free: appended, the file holds every public root beside the proxy's own, and a
    // client that loads its store per connection reads all of it each time.
    // `[network] ca_roots = false` buys that back for a cage whose tools are known not to make the
    // check — a preference the splice arm above still overrides.
    let roots = ca_bundle.filter(|_| splices_any || wants_ca_roots);
    let unread =
        write_session_ca(&ca_file, launched.ca.as_bytes(), roots).map_err(unwind_control)?;
    if let Some((roots, why)) = roots.zip(unread) {
        crate::diag::warn(&format!(
            "the public CA roots in `{}` cannot be read ({why}), and the cage is given the \
             session's own certificate alone: a program there refuses the certificate of a \
             `tcp://` host, and one that checks how many its CA file holds may not start",
            crate::diag::visible_path(roots)
        ));
    }

    let proxy_url = format!("http://127.0.0.1:{CAGE_PROXY_PORT}");
    // Exempt loopback from the proxy: an agent's own in-cage service (a dev server, a test
    // harness on `127.0.0.1`) is intra-cage under the empty netns — never egress — so routing
    // it through the proxy would only get it refused (the proxy rejects an IP-literal CONNECT).
    // sbx sets `no_proxy` itself; it being reserved-for-untrusted does not stop that.
    let no_proxy = PROXY_EXEMPT_HOSTS.join(",");
    let mut env = vec![
        ("http_proxy".to_string(), proxy_url.clone()),
        ("https_proxy".to_string(), proxy_url.clone()),
        ("HTTP_PROXY".to_string(), proxy_url.clone()),
        ("HTTPS_PROXY".to_string(), proxy_url.clone()),
        // WebSocket proxy vars. A client library resolves a proxy per URL *scheme*, so a `ws://` or
        // `wss://` connection does NOT match `http_proxy`/`https_proxy` — without a `ws_proxy`/
        // `wss_proxy` it connects directly, which in the empty netns fails at DNS ("Temporary failure
        // in name resolution"). The sbx proxy is an HTTP CONNECT proxy, which is exactly what a WS
        // client tunnels through, so it is the correct value here too. Agnostic — any WebSocket client
        // that honors these (aiohttp `trust_env`, etc.) then routes through the proxy.
        ("ws_proxy".to_string(), proxy_url.clone()),
        ("wss_proxy".to_string(), proxy_url.clone()),
        ("WS_PROXY".to_string(), proxy_url.clone()),
        ("WSS_PROXY".to_string(), proxy_url),
        ("no_proxy".to_string(), no_proxy.clone()),
        ("NO_PROXY".to_string(), no_proxy),
    ];
    env.extend(
        CA_FILE_ENV_KEYS
            .iter()
            .map(|k| ((*k).to_string(), CAGE_CA.to_string())),
    );

    let binds = vec![
        // The egress socket: writable so a connect is never refused on a permission subtlety;
        // the agent can write to it (that is using the proxy) but not unlink it.
        ExtraBind {
            src: host_uds.clone(),
            dest: PathBuf::from(CAGE_UDS),
            writable: true,
        },
        // The CA, read-only and immutable.
        ExtraBind {
            src: ca_file.clone(),
            dest: PathBuf::from(CAGE_CA),
            writable: false,
        },
    ];

    Ok((
        Egress {
            host_uds: host_uds.clone(),
            ca_file,
            control_uds: control_uds.clone(),
            reports,
            stats,
            log,
            manual,
            owns_log,
            stop,
            supervisor: launched.supervisor,
            proxy: launched.proxy,
            applier: Some(applier),
        },
        Wiring {
            binds,
            env,
            host_uds,
            report: super::nettap::ReportChannel::new(tap_end.into()),
            authenticated,
            withdrawn,
        },
    ))
}

/// The destinations the in-cage contract may name as authenticated, rendered from the declarations
/// whose credential **resolved**.
///
/// Fed [`Kept::declarations`] rather than the launch's declared set, and the difference is the
/// point: a credential that did not resolve had its destination denied as this proxy started, so
/// naming it would tell a process it has an access this run has closed. The contract is read by
/// something that acts on it, which makes a generous listing worse than none.
///
/// Destinations only. A credential's name, its header and its source locator are all withheld —
/// what a caller can act on is which destinations carry one.
fn announced(resolved: &[HeaderSecret]) -> Vec<String> {
    resolved.iter().map(|s| s.to.to_string()).collect()
}

/// How the credentials of `credentials` are re-resolved for the rest of the run, `watched` being what
/// is watched for each.
///
/// Armed over `declarations`, those the set was actually built from ([`Kept::declarations`]), which
/// under [`Unresolved::DenyDestination`] is a subset of what the launch declared: a declaration is
/// found by its credential's position in the set, so the full list would mis-pair every entry past
/// the first denial. A denied destination stays denied for the life of the run, so the credential
/// scoped to it is not one a refresh has anything to do with.
///
/// Every input is the launch's own, cloned rather than re-derived, the floor among them: a refresh
/// that consulted different sources, or scanned to a different depth, than the launch did would
/// silently change what the cage authenticates as and what it is watched for. The brokers are kept
/// as they stand now. A refresh that ran after the launch guard tore them down resolves against a
/// socket that is gone and fails, which is the fail-closed direction: the alternative — dropping the
/// grant and letting the resolver reach the raw resource — is the one that must not exist.
fn renewing(
    credentials: std::sync::Arc<super::proxy::Credentials>,
    watched: Vec<Vec<SecretNeedle>>,
    declarations: Vec<HeaderSecret>,
    project_root: &Path,
    bwrap: &Path,
    min_len: usize,
    brokers: &[super::broker::Reachable],
) -> super::proxy::CredentialRefresh {
    let (root, bwrap) = (project_root.to_path_buf(), bwrap.to_path_buf());
    let brokers = brokers.to_vec();
    super::proxy::CredentialRefresh::new(
        credentials,
        watched,
        Box::new(move |at, standing| {
            let declared = &declarations[at];
            resolve_again(declared, &root, &bwrap, min_len, &brokers, standing)
        }),
    )
}

/// Re-resolve the credential `secret` declares, whose value in force `standing` carries: how a
/// refresh asks for one, as the launch did ([`resolve_one`]). `standing` is the only thing here that
/// is *running* rather than resolved: see there for what is reused out of it and on what condition.
///
/// The error names the declaration: the site that prints it is the refresh's, which knows a
/// credential by its position.
fn resolve_again(
    secret: &HeaderSecret,
    project_root: &Path,
    bwrap: &Path,
    min_len: usize,
    brokers: &[super::broker::Reachable],
    standing: &HeaderInjection,
) -> io::Result<super::proxy::Resolved> {
    resolve_one(
        secret,
        project_root,
        bwrap,
        min_len,
        brokers,
        Some(standing),
    )
    .map_err(|e| {
        io::Error::other(format!(
            "{} — `sbx config show` lists the declaration",
            credential_failure(secret, &e)
        ))
    })
}

/// What a launch does when a credential it declared cannot be resolved.
///
/// The two answers differ in blast radius, never in whether an unauthenticated request may leave:
/// under both, a destination whose credential did not resolve is one the cage cannot reach.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Unresolved {
    /// Refuse the launch. What an interactive session wants: the failure is reported once, before
    /// anything is stood up, rather than surfacing later as a refusal the user has to trace back
    /// to a resolver.
    Abort,
    /// Deny that credential's destination and carry on. What a batch roll wants: it runs one
    /// captured command per app, and a credential that command never sends must not decide whether
    /// the app is upgraded at all.
    DenyDestination,
}

/// The statement both answers to an unresolvable credential are built on: which declaration failed,
/// and why.
///
/// Stated once because the two paths differ in their *consequence*, never in the fact — a launch
/// that refuses and a roll that denies the destination report the same thing, and a reader who met
/// one has to recognise the other. Each caller appends what its own answer costs.
///
/// The subject is the **destination**, not the header: the header is what a request carries, the
/// destination is what the configuration named and what a remedy acts on — and the reason already
/// names the header, so carrying it here would say it twice. A `name` is added only when it says
/// more than the destination does: it defaults to the destination, and repeating it would name
/// nothing.
fn credential_failure(secret: &HeaderSecret, why: &io::Error) -> String {
    let host = secret.to.concrete_host().unwrap_or(secret.name.as_str());
    let subject = if secret.name == host {
        format!("the credential for `{host}`")
    } else {
        format!("the credential `{}` for `{host}`", secret.name)
    };
    // The reason quotes the sources it tried, and a source's path or locator is the config's to
    // spell, line feed included. Both the warning and the refusal keep line breaks, so the reason
    // is written the way `diag::visible` writes it, on the line it belongs to.
    format!(
        "{subject} did not resolve ({})",
        crate::diag::visible(&why.to_string())
    )
}

/// Resolve every declared credential, answering each failure the way that declaration and this
/// launch asked for: deny the destination and carry on, or refuse the launch.
///
/// The fail-closed property is kept rather than traded away under either answer: the header a
/// destination was declared to carry is the reason the configuration named it, so a destination
/// whose credential did not resolve is denied outright and no request reaches it bare. What the
/// answers differ in is blast radius — one destination, or the launch.
///
/// The choice is read **per secret**, not once for the set. `unresolved` is what the launch kind
/// asks for (a roll denies, an interactive launch refuses), and [`HeaderSecret::optional`] is what
/// one declaration asks for regardless of the launch kind. Either saying "deny" is enough, because
/// both are saying the same thing about the same credential and neither can make a denial less
/// safe than a refusal.
///
/// Each secret is resolved on its own — the failure of one says nothing about the next, and a
/// chain that aborted the set would hide every credential behind the first unreadable one.
fn resolve_or_deny(
    secrets: &[HeaderSecret],
    project_root: &Path,
    bwrap: &Path,
    min_len: usize,
    brokers: &[super::broker::Reachable],
    unresolved: Unresolved,
) -> io::Result<Kept> {
    let mut injections = Vec::with_capacity(secrets.len());
    let mut watched = Vec::with_capacity(secrets.len());
    let mut declarations = Vec::with_capacity(secrets.len());
    let mut denied = Vec::new();
    for secret in secrets {
        // No standing credential: this path runs at launch, where there is nothing to reuse. A
        // refresh asks for one at a time ([`resolve_again`]), of the declarations collected here.
        match resolve_one(secret, project_root, bwrap, min_len, brokers, None) {
            Ok((injection, needles)) => {
                injections.push(injection);
                watched.push(needles);
                declarations.push(secret.clone());
            }
            Err(e) if secret.optional || unresolved == Unresolved::DenyDestination => {
                // Named, never silent: the run is about to behave differently from what the
                // configuration declared, and the destination is what the user has to recognise.
                crate::diag::warn(&format!(
                    "{} — {} is denied for this run rather than reached without the header it \
                     was declared to carry",
                    credential_failure(secret, &e),
                    secret.to.concrete_host().unwrap_or(secret.name.as_str())
                ));
                denied.push(secret.to.clone());
            }
            Err(e) => {
                return Err(io::Error::other(format!(
                    "{} — `sbx config show` lists the declaration, and `optional = true` on it \
                     denies this destination for the run instead of refusing the launch",
                    credential_failure(secret, &e)
                )));
            }
        }
    }
    Ok(Kept {
        injections,
        watched,
        declarations,
        denied,
    })
}

/// What survived a [`resolve_or_deny`] pass, and what the failures cost.
///
/// `injections`, `watched` and `declarations` are one set described three times — the resolved
/// credential, what is watched for it, and the declaration it came from — and they are returned
/// together because their **alignment** is what the refresh path depends on: it knows a credential
/// by its position alone. Re-resolving against the launch's full declaration list would pair each
/// one past the first denial with another's credential. Pairing them here, where the denials are
/// known, is what keeps that position meaningful without a second identity to key on.
struct Kept {
    /// The credentials that resolved, in declaration order.
    injections: Vec<HeaderInjection>,
    /// The outbound-redaction needles of each of `injections`, same length and same order.
    watched: Vec<Vec<SecretNeedle>>,
    /// The declarations behind `injections`, same length and same order.
    declarations: Vec<HeaderSecret>,
    /// The destinations of the credentials that did not resolve, to deny for the run.
    denied: Vec<crate::allowlist::Rule>,
}

/// Read one secret's plaintext host-side, validate it, and shape it into a [`HeaderInjection`] plus
/// its outbound-redaction needles. The plaintext is read into a local, formed into the header value
/// and into the needles, and dropped — it never reaches the cage. Every error names the **source**,
/// never the value: an unset variable, an unreadable or empty file, or a value with an embedded
/// control character (a CR or LF would split the request head and inject arbitrary headers
/// upstream — the common trip is a file's trailing newline, stripped here before the check). A
/// value below `min_len` is injected but not redacted (warned, never silently).
fn resolve_one(
    secret: &HeaderSecret,
    project_root: &Path,
    bwrap: &Path,
    min_len: usize,
    brokers: &[super::broker::Reachable],
    standing: Option<&HeaderInjection>,
) -> io::Result<(HeaderInjection, Vec<SecretNeedle>)> {
    let trimmed = resolve_chain(
        &secret.sources,
        &secret.header,
        project_root,
        bwrap,
        brokers,
    )?;
    let trimmed = trimmed.as_str();

    let needles = if trimmed.len() < min_len {
        crate::diag::warn(&format!(
            "the secret for `{}` is too short ({} bytes, under the {min_len}-byte `[redact] \
             min_len` floor) to redact from outbound requests safely; outbound leak-blocking is \
             disabled for it (the injection still applies)",
            secret.header,
            trimmed.len()
        ));
        Vec::new()
    } else if secret.signer.is_some() {
        // A signed credential's needle is the **key**, not what goes on the wire: the signature is
        // derived, single-use and request-bound, while the key is the thing that must never leave
        // the cage verbatim. Watching the signature instead would watch a value no request repeats
        // and leave the key unwatched.
        vec![SecretNeedle::named(
            &secret.name,
            trimmed.as_bytes().to_vec(),
        )]
    } else {
        // Every spelling of one credential carries that credential's logical name: the wire path
        // ignores it (it substitutes length-preserving `*`), a text sink renders `${name}`.
        secret
            .shape
            .needles(trimmed)
            .into_iter()
            .map(|bytes| SecretNeedle::named(&secret.name, bytes))
            .collect()
    };

    let Some(plugin) = &secret.signer else {
        return Ok((
            HeaderInjection::fixed(
                secret.to.clone(),
                secret.header.clone(),
                secret.shape.format(trimmed),
            )
            .for_programs(&secret.by, secret.by_other),
            needles,
        ));
    };

    // The plugin is started once per launch and asked once per request. It is told the destination
    // the *config* named, so nothing it is shown depends on what it asked for.
    let host = secret.to.concrete_host().ok_or_else(|| {
        io::Error::other(format!(
            "the secret for `{}` names a signer, but its destination is not one concrete host",
            secret.name
        ))
    })?;
    let (marker, signer) = match reusable_signer(standing, &plugin.name, trimmed) {
        Some(kept) => kept,
        None => {
            // The wider grant is the plaintext, and only a manifest that declared `reads_secret`
            // gets it. Everything else places a marker and never learns the value.
            let marker = match plugin.signer.reads_secret {
                true => None,
                false => Some(std::sync::Arc::new(super::broker::SecretMarker::new(
                    trimmed, min_len,
                )?)),
            };
            let credential = match &marker {
                Some(marker) => super::signer::Credential::Marker(marker.token()),
                None => super::signer::Credential::Plaintext(trimmed.to_string()),
            };
            let process = super::signer::SignerProcess::start(bwrap, plugin, host, credential)?;
            (
                marker,
                crate::sandbox::proxy::Signer::Running(std::sync::Arc::new(process)),
            )
        }
    };
    Ok((
        HeaderInjection {
            rule: secret.to.clone(),
            form: crate::sandbox::proxy::Form::Signed(crate::sandbox::proxy::Signed {
                name: plugin.name.clone(),
                sets: plugin.signer.sets_headers.clone(),
                sees: plugin.signer.sees_headers.clone(),
                key: trimmed.to_string(),
                marker,
                signer,
                body_digest: plugin.signer.body_digest,
            }),
            by: secret.by.clone(),
            by_other: secret.by_other,
        },
        needles,
    ))
}

/// A signer as it exists at runtime: the marker it places, where it was given one, and the process
/// that answers. Named because the two always travel together — a marker without the process that
/// learned it is a token nothing will place, and a process without its marker places one sbx no
/// longer substitutes.
type RunningSigner = (
    Option<std::sync::Arc<super::broker::SecretMarker>>,
    crate::sandbox::proxy::Signer,
);

/// The running signer a re-resolution may keep instead of starting a new one.
///
/// A `401` is what brings a refresh here, and a `401` is never about a signed credential — there is
/// no token to renew, only a key that computes one (see [`HeaderInjection::refreshable`]). So a
/// declaration whose plugin and whose resolved credential both came back unchanged keeps the plugin
/// it already has: replacing would kill a live process and pay a sandbox spawn to hand its successor
/// the identical key, once per refusal, for the life of the session.
///
/// Both halves of the condition are load-bearing. A different **key** must start a new plugin,
/// because a plugin is told its credential once, at its handshake, and cannot be told again. A
/// different **plugin name** means the declaration is not the one this process was started for at
/// all. And the marker travels with the process rather than being re-drawn: the plugin places the
/// token it learned at that handshake, and a fresh one would leave it placing a marker sbx no longer
/// substitutes.
fn reusable_signer(
    standing: Option<&HeaderInjection>,
    plugin: &str,
    key: &str,
) -> Option<RunningSigner> {
    match standing.map(|i| &i.form) {
        Some(crate::sandbox::proxy::Form::Signed(prev))
            if prev.name == plugin
                && prev.key == key
                && matches!(prev.signer, crate::sandbox::proxy::Signer::Running(_)) =>
        {
            Some((prev.marker.clone(), prev.signer.clone()))
        }
        _ => None,
    }
}

/// Read a credential's source chain host-side and return the first value that resolves, trimmed.
///
/// Try each source in order, the first that resolves winning. A clean "absent" (an unset variable, a
/// missing file, an empty value) falls through to the next source; a HARD error (a file that exists
/// but cannot be read, a value carrying a header-splitting byte) aborts fail-closed — it must never
/// silently downgrade to a weaker fallback source. `label` names the consumer in an error message (a
/// header name for a wire injection, a variable name for a task credential), so a failure says which
/// declaration it belongs to without ever naming a value.
///
/// Shared with the task engine, which resolves a credential per invocation: one resolver path for
/// both consumers, so a source that works for an injection works for a task and vice versa.
pub(crate) fn resolve_chain(
    sources: &[crate::config::SecretSource],
    label: &str,
    project_root: &Path,
    bwrap: &Path,
    brokers: &[super::broker::Reachable],
) -> io::Result<String> {
    first_resolved(sources, label, project_root, bwrap, brokers).map(|(_, value)| value)
}

/// Which of `sources` answers for a credential, by its place in the chain.
///
/// The chain is read as [`resolve_chain`] reads it, to the same answer or the same error, and the
/// value is dropped here: a caller asking whether a credential resolves never holds it.
pub(crate) fn answering_source(
    sources: &[crate::config::SecretSource],
    label: &str,
    project_root: &Path,
    bwrap: &Path,
    brokers: &[super::broker::Reachable],
) -> io::Result<usize> {
    first_resolved(sources, label, project_root, bwrap, brokers).map(|(place, _)| place)
}

/// The first source of a chain that resolves: its place, and its value. The one walk behind
/// [`resolve_chain`], which documents it, and [`answering_source`].
fn first_resolved(
    sources: &[crate::config::SecretSource],
    label: &str,
    project_root: &Path,
    bwrap: &Path,
    brokers: &[super::broker::Reachable],
) -> io::Result<(usize, String)> {
    // What an answer quotes, a source's path or locator or what a decrypting program said, is the
    // config's or that program's to spell, line feed included, and each caller prints it on a line
    // of its own: a launch refusal, a warning, a task's error. It leaves here written the way
    // `diag::visible` writes it, the kind kept for the callers that read it.
    let quoted = |e: io::Error| io::Error::new(e.kind(), crate::diag::visible(&e.to_string()));
    let mut tried = Vec::with_capacity(sources.len());
    for (place, source) in sources.iter().enumerate() {
        tried.push(source.describe());
        if let Some(value) =
            read_source(source, label, project_root, bwrap, brokers).map_err(quoted)?
        {
            return Ok((place, value));
        }
    }
    Err(io::Error::other(format!(
        "no source resolved the secret for `{label}` (tried: {})",
        crate::diag::visible(&tried.join(", "))
    )))
}

/// Read one source host-side, classifying the outcome so the fallback chain stays safe:
/// `Ok(Some(value))` resolved, `Ok(None)` a clean **absent** (try the next source), `Err` a **hard**
/// error (abort the launch). The error classification is the security property of the chain: only a
/// genuinely-missing source (an unset variable, a not-found file) is "absent"; an unreadable file or
/// a non-Unicode variable is a hard error, never silently downgraded to a weaker fallback. The value
/// is never logged — every error names the source locator, not the secret.
fn read_source(
    source: &SecretSource,
    header: &str,
    project_root: &Path,
    bwrap: &Path,
    brokers: &[super::broker::Reachable],
) -> io::Result<Option<String>> {
    match source {
        SecretSource::Env(var) => match std::env::var(var) {
            Ok(value) => classify_value(&value, header, &format!("${var}")),
            Err(std::env::VarError::NotPresent) => Ok(None),
            Err(std::env::VarError::NotUnicode(_)) => Err(io::Error::other(format!(
                "the secret for `{header}` reads ${var}, which is not valid Unicode"
            ))),
        },
        // The project is bound into the cage read-write, so a file there is no secret from the
        // agent, and the agent can put a link at it, or at a directory on its way, to any file of
        // yours, which this read would follow and put on the wire. Refused before anything is
        // looked at, present or not, so removing the file cannot choose which source of a chain
        // answers either.
        SecretSource::File(path) if crate::trust::lies_in_project(project_root, path) => {
            Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "the secret for `{header}` reads {}, which is in the project: the cage reads \
                     and writes the project, so a file there is neither hidden from it nor fixed; \
                     keep the file outside the project",
                    path.display()
                ),
            ))
        }
        SecretSource::File(path) => match std::fs::read_to_string(path) {
            Ok(value) => classify_value(&value, header, &path.display().to_string()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(io::Error::other(format!(
                "the secret for `{header}` cannot read {}: {e}",
                path.display()
            ))),
        },
        // Located through the one `PATH` search, which reads absolute entries only. An empty
        // element means the current directory to `execvp`, and the current directory here is the
        // project tree: without this, a repository could ship the `sops` that is handed its own
        // encrypted file to decrypt. The trusted form applies the second half of the same rule —
        // the binary must also be a regular file owned by us or root and not world-writable —
        // because this is the one host tool a launch hands a key to, and a loosely-permissioned
        // directory on `PATH` would otherwise choose it.
        SecretSource::Sops { file, key } => read_sops(
            file,
            key.as_deref(),
            header,
            project_root,
            crate::trust::default_store_dir().as_deref(),
            || crate::store::find_trusted_on_path("sops"),
            super::resolver::HOST_RESOLUTION_DEADLINE,
        ),
        // A resolver plugin is run host-side in its own least-privilege bwrap cage, never inside
        // the agent's cage. The full ref (`scheme://locator`) reconstructs exactly — `parse_secret_ref`
        // split it on the first `://` — and goes to the plugin as `argv[1]`. Its stdout flows
        // through the same `classify_value` as every other source: empty → a clean absent (fall
        // through to the next source in the chain), an embedded control byte → a hard error. A non-zero
        // exit is already a hard error inside `resolver::run`, propagated here (never a silent absent).
        SecretSource::Plugin { plugin, locator } => {
            let reff = format!("{}://{locator}", plugin.scheme);
            let raw = super::resolver::run(bwrap, plugin, &reff, brokers)?;
            classify_value(&raw, header, &format!("{} {locator}", plugin.scheme))
        }
    }
}

/// Read a `sops://` source: `file` resolved against `project_root`, decrypted by the `sops` that
/// `locate` finds, within `deadline`. The trust store and the lookup are parameters so a test runs
/// the whole path against a store and a fake `sops` of its own, without touching the environment.
///
/// A confirmed-missing encrypted file is a clean absent (fall through), like `file://`. A path
/// whose existence cannot be determined — an unreadable parent directory — is a hard error, never
/// silently treated as absent (which would let a permission problem downgrade to a weaker fallback
/// source).
///
/// An existing file in the project is one the cage can rewrite, and the metadata of a sops file
/// decides where `sops` fetches its key, with the credentials of the user's environment. So it is
/// decrypted only when the project's trust covers it, and `sops` is handed a private copy of the
/// bytes that trust covers rather than the path ([`crate::trust::covered_sops_bytes`]): a rewrite
/// after the check reaches nothing. An uncovered file is refused before `sops` is looked up, so no
/// part of it is ever read by a host program. A file outside the project is decrypted where it is.
fn read_sops(
    file: &Path,
    key: Option<&str>,
    header: &str,
    project_root: &Path,
    store_dir: Option<&Path>,
    locate: impl FnOnce() -> Option<PathBuf>,
    deadline: std::time::Duration,
) -> io::Result<Option<String>> {
    let path = sops_path(file, project_root);
    let not_decrypted =
        |e: io::Error| io::Error::other(format!("the secret for `{header}` is not decrypted: {e}"));
    match path.try_exists() {
        // Absent is no source, and the chain goes on, unless the project's trust covered the file
        // and it has gone since: removing it would then choose which source of the chain answers,
        // which `file://` refuses for a file in the project the same way.
        Ok(false) => {
            crate::trust::sops_removed_since_approval(store_dir, project_root, file)
                .map_err(not_decrypted)?;
            return Ok(None);
        }
        Ok(true) => {}
        Err(e) => {
            return Err(io::Error::other(format!(
                "the secret for `{header}` cannot stat {}: {e}",
                path.display()
            )));
        }
    }
    let covered =
        crate::trust::covered_sops_bytes(store_dir, project_root, file).map_err(not_decrypted)?;
    // Three causes, not two: the trusted lookup also declines a match it found. That one is
    // already named on stderr with its reason, so this says there is one rather than repeating it.
    let Some(sops) = locate() else {
        return Err(io::Error::other(format!(
            "the secret for `{header}` needs sops, which is not installed, not on PATH, or was \
             refused for its ownership or mode (named above)"
        )));
    };
    match covered {
        None => run_sops(&sops, &path, key, header, deadline),
        Some(bytes) => {
            let copy = PrivateCopy::new(&path, &bytes).map_err(|e| {
                io::Error::other(format!(
                    "the secret for `{header}` cannot stage {} for sops: {e}",
                    path.display()
                ))
            })?;
            run_sops_as(&sops, &copy.file, &path, key, header, deadline)
        }
    }
}

/// Write the session's CA bundle at `path`, owner-only: the MITM certificate, then the roots read
/// from `roots` when one is given. The answer is why those could not be read, the bundle holding
/// the certificate alone then.
///
/// Always a new file. Whatever is at the name is unlinked first, the way the proxy's socket is
/// cleared before its bind, and the file is created exclusively, without following a link: a
/// leftover from a crashed predecessor whose pid this launch reuses, or a link placed at the name,
/// is replaced rather than truncated or written through. A failed write removes what it created, so
/// no half-written anchor is left for the cage to be handed.
fn write_session_ca(path: &Path, ca: &[u8], roots: Option<&Path>) -> io::Result<Option<io::Error>> {
    use std::io::Write as _;
    use std::os::unix::fs::OpenOptionsExt as _;
    match std::fs::remove_file(path) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
        _ => {}
    }
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .custom_flags(libc::O_NOFOLLOW)
        .mode(0o600)
        .open(path)?;
    let written = file
        .write_all(ca)
        .and_then(|()| match roots.map(std::fs::read) {
            Some(Ok(roots)) => {
                file.write_all(b"\n")?;
                file.write_all(&roots).map(|()| None)
            }
            Some(Err(unread)) => Ok(Some(unread)),
            None => Ok(None),
        });
    written.inspect_err(|_| {
        let _ = std::fs::remove_file(path);
    })
}

/// A private copy of a sops file's approved bytes, for `sops` to read in place of the project's
/// file, removed with its directory when dropped.
///
/// The copy keeps the file's name, because `sops` infers the format from its extension. It lives in
/// a directory created for it alone, owner-only, under the host's `/tmp`, which the cage never
/// sees: it is given a tmpfs of its own there, mounted after every configured bind, so no bind can
/// reach through it. `TMPDIR` is not read, because it may name a directory a read-write bind
/// hands the cage, or a relative one that resolves in the project tree.
struct PrivateCopy {
    dir: PathBuf,
    file: PathBuf,
}

impl PrivateCopy {
    fn new(original: &Path, bytes: &[u8]) -> io::Result<Self> {
        use std::io::Write as _;
        use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _};
        let dir = Path::new("/tmp").join(format!(
            "sbx-sops-{}-{}",
            std::process::id(),
            super::atomicfile::unique()
        ));
        std::fs::DirBuilder::new().mode(0o700).create(&dir)?;
        let copy = Self {
            file: dir.join(
                original
                    .file_name()
                    .unwrap_or(std::ffi::OsStr::new("secrets")),
            ),
            dir,
        };
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&copy.file)?
            .write_all(bytes)?;
        Ok(copy)
    }
}

impl Drop for PrivateCopy {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// Resolve a sops file path: a relative one against the project root (the `.sbx.toml`'s directory),
/// an absolute one as-is. The trust gate resolves the files it hashes through this too, so the file
/// it covers is the file a resolution decrypts.
pub(crate) fn sops_path(file: &Path, project_root: &Path) -> PathBuf {
    if file.is_absolute() {
        file.to_path_buf()
    } else {
        project_root.join(file)
    }
}

/// Build sops's `--extract` argument from a validated dotted key: `db.password` →
/// `["db"]["password"]`. The key is charset-validated at parse time, so no segment can break the
/// bracket expression.
fn sops_extract_expr(key: &str) -> String {
    key.split('.').map(|seg| format!("[\"{seg}\"]")).collect()
}

/// Decrypt a sops file host-side with the `sops` CLI and classify the result like any other source.
/// `sops_bin` is the binary to run (`"sops"` in production; an explicit path in tests, so no PATH
/// mutation). With a `key`, only that value is extracted; without one the whole file is decrypted —
/// which, being multi-line, [`classify_value`] turns into a hard error (it cannot be a single header
/// value), the correct fail-closed outcome. Every failure is a hard error that names the source and
/// folds in sops's own stderr diagnostic (the plaintext is on stdout, never stderr), never the value.
/// That diagnostic is text sbx did not write, so it is shown through [`super::resolver::one_line`],
/// as one line with no escape or reordering character.
///
/// `deadline` bounds the decryption the same way the resolver runner bounds a plugin, and through
/// the same helper: sops reaches a key it may have to fetch, or an agent that may stop to ask a
/// person, and neither may hold the launch open for good. It is a parameter for the reason
/// `sops_bin` is one — a test proves the bound without waiting out a real one.
fn run_sops(
    sops_bin: &Path,
    file: &Path,
    key: Option<&str>,
    header: &str,
    deadline: std::time::Duration,
) -> io::Result<Option<String>> {
    run_sops_as(sops_bin, file, file, key, header, deadline)
}

/// [`run_sops`] on `file`, every message naming `shown` instead: the project's file when `sops` is
/// handed a private copy of it, which is the name the reader knows.
///
/// `sops` runs from `/`. On a decryption it reads a `.sops.yaml` in its current directory and in
/// every directory above it, and sbx's current directory is the project tree, which the cage
/// writes: from `/` the only candidate is root's own. The file is made absolute first, so a
/// relative one still names what it named from here.
fn run_sops_as(
    sops_bin: &Path,
    file: &Path,
    shown: &Path,
    key: Option<&str>,
    header: &str,
    deadline: std::time::Duration,
) -> io::Result<Option<String>> {
    let mut cmd = Command::new(sops_bin);
    cmd.current_dir("/").arg("--decrypt");
    if let Some(k) = key {
        cmd.arg("--extract").arg(sops_extract_expr(k));
    }
    cmd.arg(std::path::absolute(file)?);
    let file = shown;
    let what = format!("sops decrypting {}", file.display());
    let output = match super::resolver::output_within(&mut cmd, deadline, &what) {
        Ok(out) => out,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            return Err(io::Error::other(format!(
                "the secret for `{header}` needs sops, which is not installed or not on PATH"
            )));
        }
        // The timeout names the file and the bound already; only the secret it was read for is
        // missing from it.
        Err(e) if e.kind() == io::ErrorKind::TimedOut => {
            return Err(io::Error::other(format!("the secret for `{header}`: {e}")));
        }
        Err(e) => {
            return Err(io::Error::other(format!(
                "the secret for `{header}` could not run sops: {e}"
            )));
        }
    };
    if !output.status.success() {
        // Folded like a plugin's, and not cut: sops states the failure, then names each key group
        // and why each key in it failed, and the reason a user can act on is in that second part.
        let detail = super::resolver::one_line(&output.stderr);
        return Err(io::Error::other(format!(
            "the secret for `{header}` failed to decrypt {} with sops{}",
            file.display(),
            if detail.is_empty() {
                String::new()
            } else {
                format!(": {detail}")
            }
        )));
    }
    let value = String::from_utf8(output.stdout).map_err(|_| {
        io::Error::other(format!(
            "the secret for `{header}` from sops {} is not valid UTF-8",
            file.display()
        ))
    })?;
    classify_value(&value, header, &format!("sops {}", file.display()))
}

/// Strip the single trailing line ending a source's raw output commonly carries and which is not
/// part of the secret (a file's last newline, a program's `echo`). The one definition of that rule:
/// the resolver runner reads it too, so "this source resolved nothing" means the same thing when a
/// value is classified and when a plugin's silence is explained.
pub(super) fn strip_trailing_line_ending(s: &str) -> &str {
    let s = s.strip_suffix('\n').unwrap_or(s);
    s.strip_suffix('\r').unwrap_or(s)
}

/// Trim and classify a value read from a source: strip a single trailing line ending (a file
/// commonly ends in one), then an empty result is a clean **absent** (`Ok(None)` — fall through to
/// the next source), while an embedded control byte is a **hard** error (`Err`) — it cannot be an
/// HTTP header value, and a found-but-malformed secret must fail closed rather than fall through.
///
/// The byte rule is the one a request head is read by ([`super::proxy::carries_control_byte`]), not
/// CR, LF and NUL alone: the HTTP/1.1 planes write the formed value out verbatim, so a VT or a DEL
/// let through here reached the upstream from inside a header sbx wrote, while the HTTP/2 plane
/// refused the same request later under a reason that blames no source.
fn classify_value(raw: &str, header: &str, label: &str) -> io::Result<Option<String>> {
    let trimmed = strip_trailing_line_ending(raw);
    if trimmed.is_empty() {
        return Ok(None);
    }
    if super::proxy::carries_control_byte(trimmed) {
        return Err(io::Error::other(format!(
            "the secret for `{header}` from {label} contains a control character \
             (it cannot be an HTTP header value)"
        )));
    }
    Ok(Some(trimmed.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sandbox::control::Plane;
    use crate::testutil::{EnvVar, TmpDir, env_lock};
    use std::os::unix::ffi::{OsStrExt as _, OsStringExt as _};
    use std::os::unix::fs::PermissionsExt;

    /// Run rather than read: that bash's `$(<file)` really reads, and that the bound outlasts a
    /// slow start, show in no comparison of the text. The command says whether its forwarder
    /// listened, on a port the system found free and which is bound once the fragment runs.
    #[test]
    fn the_preamble_holds_the_command_until_the_forwarder_listens() {
        use std::io::{BufRead as _, Read as _};
        use std::time::{Duration, Instant};
        for left in (0..5).rev() {
            let free = std::net::TcpListener::bind(("127.0.0.1", 0)).expect("a free port");
            let port = free.local_addr().expect("its address").port();
            drop(free);
            let pattern = format!("0100007F:{port:04X}");
            let script = format!(
                "echo runs; {}case $(</proc/net/tcp) in *{pattern}*) printf listening;; \
                 *) printf absent;; esac",
                super::await_listeners(std::slice::from_ref(&pattern))
            );
            let mut shell = std::process::Command::new("bash")
                .args(["-c", &script])
                .stdout(std::process::Stdio::piped())
                .spawn()
                .expect("run the emitted fragment");
            let mut out = std::io::BufReader::new(shell.stdout.take().expect("its output"));
            out.read_line(&mut String::new()).expect("it runs");
            std::thread::sleep(Duration::from_millis(400));
            let forwarder = std::net::TcpListener::bind(("127.0.0.1", port));
            let bound = Instant::now();
            let mut found = String::new();
            out.read_to_string(&mut found)
                .expect("what the command found");
            let waited = bound.elapsed();
            shell.wait().expect("the fragment ends");
            if forwarder.is_err() {
                assert!(left > 0, "no port stayed free");
                continue;
            }
            assert_eq!(
                found, "listening",
                "the command ran before its forwarder listened"
            );
            assert!(
                waited < Duration::from_secs(4),
                "the wait outlived the listener appearing ({waited:?}): it is not watching for it"
            );
            return;
        }
    }

    /// The wait leaves the command's environment as it was, `SECONDS` included, which bash takes from
    /// there when it is set. The empty pattern is one every table holds, so the wait ends at once.
    #[test]
    fn the_wait_changes_nothing_of_the_commands_environment() {
        let dir = crate::testutil::TmpDir::new();
        let wait = super::await_listeners(&[String::new()]);
        let argv = wrap_background(Path::new("bash"), &wait, "sbx", Vec::new());
        let changed = crate::testutil::names_a_preamble_changes(
            &argv,
            dir.path(),
            &[("SECONDS", "77"), ("t", "kept"), ("n", "kept")],
        );
        assert!(changed.is_empty(), "the wait changes {changed:?}");
    }

    #[test]
    fn the_awaited_address_is_the_one_the_forwarder_binds() {
        // The hex is the kernel's spelling, and getting it wrong would wait for an address nothing
        // ever binds — a launch that always pays the full bound and then proceeds anyway, which
        // looks exactly like no wait at all.
        let plain = super::listener_patterns(&[]);
        assert_eq!(
            plain,
            vec![format!("0100007F:{:04X}", super::CAGE_PROXY_PORT)],
            "the proxy listener is 127.0.0.1 little-endian, its port big-endian"
        );
        let with_tcp = super::listener_patterns(&[super::TcpDestination {
            host: "db.internal".to_string(),
            ports: vec![5432],
            cage_addr: std::net::Ipv4Addr::new(127, 0, 0, 2),
            map_name: true,
        }]);
        assert_eq!(
            with_tcp,
            vec![
                format!("0100007F:{:04X}", super::CAGE_PROXY_PORT),
                "0200007F:1538".to_string()
            ],
            "each `tcp://` listener is awaited on its own address too"
        );
    }

    /// What tells a forwarder is what every one of them is started with: `socat` by any path, then
    /// the option they all carry. A `socat` of the cage's own is not one, nor is a program that is
    /// handed those words.
    #[test]
    fn a_forwarder_is_told_by_what_each_is_started_with() {
        for (line, wanted) in [
            (
                "/nix/store/x-socat/bin/socat | -t | 300 | TCP-LISTEN:18043 | ",
                true,
            ),
            ("socat | -t | 300 | UNIX-LISTEN:/tmp/a | ", true),
            (
                "/nix/store/x-socat/bin/socat | -t | 30 | TCP-LISTEN:18043 | ",
                false,
            ),
            ("socat | - | PROXY:127.0.0.1:h:22 | ", false),
            ("socat | ", false),
            ("/x/mysocat | -t | 300 | ", false),
            ("bash | -c | socat -t 300 TCP-LISTEN:1 | ", false),
            ("", false),
        ] {
            let args = line.replace(" | ", "\0");
            assert_eq!(is_forwarder(args.as_bytes()), wanted, "{line}");
        }
    }

    #[test]
    fn wrap_command_backgrounds_socat_and_execs_the_command_positionally() {
        let cmd = vec![OsString::from("jq"), OsString::from("--version")];
        let argv = wrap_command(
            Path::new("/nix/store/abc-socat/bin/socat"),
            Path::new("/nix/store/def-bash/bin/bash"),
            cmd,
            &[],
        );
        // bash -pc <script> <label> jq --version
        assert_eq!(argv[0], OsString::from("/nix/store/def-bash/bin/bash"));
        assert_eq!(argv[1], OsString::from("-pc"));
        let script = argv[2].to_string_lossy();
        assert!(script.contains("/nix/store/abc-socat/bin/socat"));
        assert!(script.contains(&format!("TCP-LISTEN:{CAGE_PROXY_PORT}")));
        assert!(script.contains(&format!("UNIX-CONNECT:{CAGE_UDS}")));
        // the command is positional, after the `$0` label — never interpolated into the script.
        assert!(script.contains(crate::sandbox::binds::EXEC_COMMAND));
        assert!(
            !script.contains("jq"),
            "the command must not be interpolated into the script"
        );
        assert_eq!(argv[3], OsString::from("sbx-egress-forward"));
        assert_eq!(argv[4], OsString::from("jq"));
        assert_eq!(argv[5], OsString::from("--version"));
    }

    /// Every TCP address the cage's forwarder owns carries `nodelay`.
    ///
    /// Nagle holds a small write back until the previous one is acknowledged, and a proxy answers a
    /// request as a head then a body. On a connection that closes after each response the close
    /// flushed the pair; on one that stays open for the next request it does not, and the second
    /// write waits out a delayed ACK — tens of milliseconds per request, on a loopback socket with
    /// no congestion for Nagle to protect anyone from. A raw `tcp://` splice pays it per keystroke.
    #[test]
    fn every_tcp_address_of_the_cage_forwarder_disables_nagle() {
        let argv = wrap_command(
            Path::new("/nix/store/abc-socat/bin/socat"),
            Path::new("/nix/store/def-bash/bin/bash"),
            vec![OsString::from("jq")],
            &[TcpDestination {
                host: "db.internal".into(),
                cage_addr: std::net::Ipv4Addr::new(127, 0, 0, 2),
                ports: vec![5432],
                map_name: true,
            }],
        );
        let script = argv[2].to_string_lossy().into_owned();
        let tcp_addresses: Vec<&str> = script
            .split_whitespace()
            .filter(|token| token.starts_with("TCP-LISTEN:") || token.starts_with("PROXY:"))
            .collect();
        assert_eq!(
            tcp_addresses.len(),
            3,
            "the proxy listener plus the destination's listener and its outgoing leg: {script}"
        );
        for address in tcp_addresses {
            assert!(
                address.contains(",nodelay"),
                "`{address}` must disable Nagle: {script}"
            );
        }
        assert_eq!(
            script
                .matches(&format!("/bin/socat {HALF_CLOSED} TCP-LISTEN:"))
                .count(),
            2,
            "each forwarder waits for the answer to a client that has finished sending: {script}"
        );
    }

    #[test]
    fn start_serves_the_proxy_and_wires_the_cage_then_cleans_up() {
        let data = TmpDir::new();
        let layout = Layout::under(data.path());
        std::fs::create_dir_all(layout.data_dir()).unwrap();

        // A stand-in base root bundle, to prove the injected CA file pairs the MITM CA with the roots.
        let roots = data.path().join("roots.pem");
        std::fs::write(
            &roots,
            "# sbx-test-base-roots\n-----BEGIN CERTIFICATE-----\nZm9v\n-----END CERTIFICATE-----\n",
        )
        .unwrap();

        let (guard, wiring) = start(
            &layout,
            EgressPolicy::default(),
            &[],
            Path::new("/"),
            Path::new(UNUSED_BWRAP),
            None,
            false,
            Some(roots.as_path()),
            "-1",
            None,
            crate::sandbox::redact::MIN_LEN_DEFAULT,
            &[],
            None,
            Plane::Agent,
            None,
            Unresolved::Abort,
            None,
            None,
        )
        .expect("start the egress proxy");

        // the proxy address reaches the in-cage forwarder — for HTTP and WebSocket schemes alike (a
        // WS client resolves its proxy by URL scheme, so it needs its own ws/wss vars, not http/https).
        let url = format!("http://127.0.0.1:{CAGE_PROXY_PORT}");
        for k in [
            "http_proxy",
            "https_proxy",
            "HTTP_PROXY",
            "HTTPS_PROXY",
            "ws_proxy",
            "wss_proxy",
            "WS_PROXY",
            "WSS_PROXY",
        ] {
            let v = wiring
                .env
                .iter()
                .find(|(key, _)| key == k)
                .map(|(_, v)| v.as_str());
            assert_eq!(v, Some(url.as_str()), "{k} must point at the forwarder");
        }
        // loopback is exempt, so the agent's own in-cage service is not routed through the proxy
        for k in ["no_proxy", "NO_PROXY"] {
            let v = wiring
                .env
                .iter()
                .find(|(key, _)| key == k)
                .map(|(_, v)| v.as_str());
            assert_eq!(
                v,
                Some("localhost,127.0.0.1,::1"),
                "{k} must exempt loopback"
            );
        }
        // every CA-bundle key points at the in-cage CA; the set it sets == the set the
        // denylist protects.
        for k in CA_FILE_ENV_KEYS {
            let v = wiring
                .env
                .iter()
                .find(|(key, _)| key == k)
                .map(|(_, v)| v.as_str());
            assert_eq!(v, Some(CAGE_CA), "{k} must point at the cage CA");
        }

        // the two binds: the socket (writable) at the cage socket path, the CA (read-only)
        let sock = wiring
            .binds
            .iter()
            .find(|b| b.dest == Path::new(CAGE_UDS))
            .unwrap();
        assert!(sock.writable);
        assert!(sock.src.exists(), "the host socket must be bound");
        let ca = wiring
            .binds
            .iter()
            .find(|b| b.dest == Path::new(CAGE_CA))
            .unwrap();
        assert!(!ca.writable);
        // the CA file is owner-only and a real certificate
        let mode = std::fs::metadata(&ca.src).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "the CA key/cert file must be owner-only");
        let ca_pem = std::fs::read_to_string(&ca.src).unwrap();
        assert!(ca_pem.contains("BEGIN CERTIFICATE"));
        // This policy splices nothing, so the MITM CA is the only anchor a client can exercise, but
        // the roots still follow it: the cage gets an ordinary, full trust store unless a launch
        // asks otherwise — see the dedicated test below for every case.
        assert!(
            ca_pem.contains("# sbx-test-base-roots"),
            "the default bundle pairs the MITM CA with the public roots"
        );

        let (host_uds, ca_file) = (guard.host_uds.clone(), guard.ca_file.clone());
        // Every proxy posture — even this allowlist (non-ask) one — now stands up the control
        // socket, because it also serves the live egress log (`sbx net logs`). It lives host-side…
        let control = guard
            .control_uds
            .clone()
            .expect("a proxy session stands up the control socket for the live log");
        assert!(
            control.exists(),
            "the control socket must be bound host-side"
        );
        // …and is **never** bound into the cage (only the proxy socket and the CA cross in).
        assert!(
            !wiring
                .binds
                .iter()
                .any(|b| b.src == control || b.dest == control),
            "the control socket must not be a cage bind"
        );
        // The tap's report channel has no path for a bind to carry in: the tap is handed its end,
        // and the far end reads it for as long as the launch runs.
        let tap_end = UnixDatagram::from(wiring.report.dup().expect("a copy of the tap's end"));
        tap_end
            .send(b"RESOLVED live.test\n")
            .expect("the far end reads while the launch runs");
        drop(guard);
        // the guard unlinks every artifact when the launch ends — the new control socket included
        assert!(!host_uds.exists(), "the socket must be unlinked on drop");
        assert!(!ca_file.exists(), "the CA file must be unlinked on drop");
        assert!(
            !control.exists(),
            "the control socket must be unlinked on drop"
        );
        // And the thread that read the channel has ended, so no copy of the launch's end is left.
        // Only that refuses a send with `ECONNREFUSED`. Until the thread has let go of its copy,
        // the shutdown that unparks it answers `EPIPE`; a send that is taken instead found the end
        // still reading, and the datagram it queued would itself wake the thread, so it fails here
        // rather than being retried into a pass.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        let refused = loop {
            match tap_end.send(b"RESOLVED late.test\n") {
                Err(e) if e.raw_os_error() == Some(libc::ECONNREFUSED) => break true,
                Err(e) if e.raw_os_error() == Some(libc::EPIPE) => {}
                Err(e) => panic!("the channel answered neither refusal: {e}"),
                Ok(_) => panic!("the launch's end still took a report once its guard was gone"),
            }
            if std::time::Instant::now() >= deadline {
                break false;
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        };
        assert!(
            refused,
            "the thread reading the report channel outlived its guard"
        );
    }

    /// Dropping the guard stops its proxy well within the bounds it waits on: the proxy stops on the
    /// end of its link rather than when the wait for it runs out, and the report channel ends with it,
    /// since nothing on this side kept a copy of the proxy's end.
    #[test]
    fn dropping_the_guard_stops_its_proxy_well_within_its_bounds() {
        let data = TmpDir::new();
        let layout = Layout::under(data.path());
        std::fs::create_dir_all(layout.data_dir()).unwrap();
        let (guard, _wiring) = start(
            &layout,
            EgressPolicy::default(),
            &[],
            Path::new("/"),
            Path::new(UNUSED_BWRAP),
            None,
            false,
            None,
            "-5",
            None,
            crate::sandbox::redact::MIN_LEN_DEFAULT,
            &[],
            None,
            Plane::Agent,
            None,
            Unresolved::Abort,
            None,
            None,
        )
        .expect("start the egress proxy");
        let begun = std::time::Instant::now();
        drop(guard);
        let took = begun.elapsed();
        assert!(
            took < super::super::proxy::child::STOP_WAIT,
            "the guard waited out a bound: {took:?}"
        );
    }

    /// The body a refused client reads and the announcement the person reads offer one command, and
    /// it is the launch's: scoped to its app, and naming methods where that app's `default_methods`
    /// would leave the refused one out. The proxy has both from what it is started with, the
    /// supervisor from the same policy.
    #[test]
    fn a_refusal_in_an_app_offers_the_app_a_rule_for_the_refused_method() {
        use crate::notify::{NotifyMode, NotifyPolicy};
        use crate::sandbox::notify_sink::{Notifier, NotifyWiring, Sink};
        use std::io::{Read, Write};
        use std::sync::Mutex;
        struct Bodies(Arc<Mutex<Vec<String>>>);
        impl Sink for Bodies {
            fn deliver(&mut self, _: &str, body: &str, _: Option<u32>) -> Result<Option<u32>, ()> {
                self.0.lock().unwrap().push(body.to_string());
                Ok(None)
            }
        }
        let data = TmpDir::new();
        let layout = Layout::under(data.path());
        std::fs::create_dir_all(layout.data_dir()).unwrap();
        let mut policy = EgressPolicy::default();
        policy.apply_default_methods(&crate::allowlist::Methods::Only(vec![
            "GET".into(),
            "HEAD".into(),
        ]));
        let seen = Arc::new(Mutex::new(Vec::new()));
        let notify = NotifyWiring {
            notifier: Arc::new(Notifier::recording(
                NotifyPolicy::uniform(NotifyMode::Always),
                Box::new(Bodies(Arc::clone(&seen))),
            )),
            needles: Arc::new(std::sync::RwLock::new(Vec::new())),
        };
        let (guard, _wiring) = start(
            &layout,
            policy,
            &[],
            Path::new("/"),
            Path::new(UNUSED_BWRAP),
            Some("demo"),
            false,
            None,
            "-refused",
            Some(&notify),
            crate::sandbox::redact::MIN_LEN_DEFAULT,
            &[],
            None,
            Plane::Agent,
            None,
            Unresolved::Abort,
            None,
            None,
        )
        .expect("start the egress proxy");
        let mut client = std::os::unix::net::UnixStream::connect(&guard.host_uds).unwrap();
        client
            .write_all(
                b"POST http://api.test/ HTTP/1.1\r\nHost: api.test\r\nContent-Length: 0\r\n\
                  Connection: close\r\n\r\n",
            )
            .unwrap();
        let mut answered = String::new();
        client.read_to_string(&mut answered).unwrap();
        // The guard applies what the proxy still had to report before it goes, and the notifier
        // delivers what it holds as it is let go.
        drop(guard);
        drop(notify);
        let announced = seen.lock().unwrap().clone();
        let command = "llow it: sbx net allow '{*} http://api.test' --app demo";
        assert!(answered.contains(command), "{answered}");
        assert_eq!(announced.len(), 1, "{announced:?}");
        assert!(announced[0].ends_with(command), "{announced:?}");
    }

    /// A launch announces a request that waits through its own notifier: the parks its proxy is
    /// served by are given it. With the stderr notice silenced, the refusal that ends the wait is
    /// announced too, and it is another notification.
    #[test]
    fn a_launch_announces_a_request_that_waits() {
        use crate::allowlist::DefaultAction;
        use crate::notify::{NotifyMode, NotifyPolicy};
        use crate::sandbox::notify_sink::{Notifier, NotifyWiring, Sink};
        use rustls::pki_types::{CertificateDer, pem::PemObject};
        use std::sync::Mutex;
        struct Summaries(Arc<Mutex<Vec<String>>>);
        impl Sink for Summaries {
            fn deliver(
                &mut self,
                summary: &str,
                _: &str,
                _: Option<u32>,
            ) -> Result<Option<u32>, ()> {
                self.0.lock().unwrap().push(summary.to_string());
                Ok(None)
            }
        }
        let data = TmpDir::new();
        let layout = Layout::under(data.path());
        std::fs::create_dir_all(layout.data_dir()).unwrap();
        let policy = EgressPolicy::default()
            .with_default(DefaultAction::Ask)
            .with_ask_timeout(Some(std::time::Duration::from_millis(50)))
            .with_ask_notice(false);
        let seen = Arc::new(Mutex::new(Vec::new()));
        let notify = NotifyWiring {
            notifier: Arc::new(Notifier::recording(
                NotifyPolicy::uniform(NotifyMode::Always),
                Box::new(Summaries(Arc::clone(&seen))),
            )),
            needles: Arc::new(std::sync::RwLock::new(Vec::new())),
        };
        let (guard, _wiring) = start(
            &layout,
            policy,
            &[],
            Path::new("/"),
            Path::new(UNUSED_BWRAP),
            None,
            false,
            None,
            "-waits",
            Some(&notify),
            crate::sandbox::redact::MIN_LEN_DEFAULT,
            &[],
            None,
            Plane::Agent,
            None,
            Unresolved::Abort,
            None,
            None,
        )
        .expect("start the egress proxy");
        let answered = crate::sandbox::proxy::tests::through_listening_proxy(
            &guard.host_uds,
            CertificateDer::from_pem_file(&guard.ca_file).unwrap(),
            "api.test",
            "api.test",
            443,
            b"GET / HTTP/1.1\r\nHost: api.test\r\nConnection: close\r\n\r\n",
        )
        .unwrap();
        assert!(answered.contains("asked-denied"), "{answered}");
        drop(guard);
        drop(notify);
        assert_eq!(
            *seen.lock().unwrap(),
            ["Waiting: api.test:443", "Blocked: api.test:443"]
        );
    }

    /// Either of the launch's own egress servers left without a thread fails the start with an error
    /// naming it, and every socket the start had bound is gone.
    #[test]
    fn an_egress_server_without_its_thread_fails_the_start_and_leaves_no_socket() {
        for (before, who) in [
            (0, "the egress control socket"),
            (1, "the report channel of the capture tap"),
        ] {
            let data = TmpDir::new();
            let layout = Layout::under(data.path());
            std::fs::create_dir_all(layout.data_dir()).unwrap();
            crate::sandbox::conncap::refuse_server(before);
            let started = start(
                &layout,
                EgressPolicy::default(),
                &[],
                Path::new("/"),
                Path::new(UNUSED_BWRAP),
                None,
                false,
                None,
                "-6",
                None,
                crate::sandbox::redact::MIN_LEN_DEFAULT,
                &[],
                None,
                Plane::Agent,
                None,
                Unresolved::Abort,
                None,
                None,
            );
            let error = started.map(|_| ()).expect_err(who).to_string();
            assert!(
                error.starts_with(&format!("no thread to serve {who}: ")),
                "{error}"
            );
            let left = crate::sandbox::conncap::sockets_under(data.path());
            assert!(left.is_empty(), "{who}: {left:?}");
        }
    }

    /// A session that ends gives a `--follow` that read it its next read before the control socket
    /// goes, so the event that arrived since that follow's last read reaches it.
    #[test]
    fn dropping_the_guard_gives_a_follow_its_next_read() {
        use crate::sandbox::control::{
            Amended, Follow, HttpVer, LogVerdict, Proto, RpcKind, read_log,
        };
        let data = TmpDir::new();
        let layout = Layout::under(data.path());
        std::fs::create_dir_all(layout.data_dir()).unwrap();
        let (guard, _wiring) = start(
            &layout,
            EgressPolicy::default(),
            &[],
            Path::new("/"),
            Path::new(UNUSED_BWRAP),
            None,
            false,
            None,
            "-4",
            None,
            crate::sandbox::redact::MIN_LEN_DEFAULT,
            &[],
            None,
            Plane::Agent,
            None,
            Unresolved::Abort,
            None,
            None,
        )
        .expect("start the egress proxy");
        let socket = guard.control_uds.clone().expect("a control socket");
        let follow = Follow {
            reader: 4242,
            interval: std::time::Duration::from_millis(300),
            amended: Amended::Noted(0),
        };
        let first = read_log(&socket, None, None, false, false, Some(follow)).expect("first read");
        guard.event_log().push(
            false,
            "last.test",
            443,
            Some("GET"),
            Some("/x"),
            LogVerdict::Allow,
            "allowed",
            Proto::Https,
            HttpVer::H1,
            RpcKind::None,
            Plane::Agent,
        );
        let reader = std::thread::spawn(move || {
            std::thread::sleep(follow.interval);
            read_log(&socket, Some(first.head), None, false, false, Some(follow))
                .map(|next| next.events.len())
        });
        let begun = std::time::Instant::now();
        drop(guard);
        let took = begun.elapsed();
        assert_eq!(
            reader.join().unwrap().ok(),
            Some(1),
            "the follow's next read reaches the session and carries its last event"
        );
        assert!(
            took < crate::sandbox::control::LINGER_MAX,
            "the wait ended at the read: {took:?}"
        );
    }

    /// A per-invocation proxy handed the session's ring does not wait for the session's follows as
    /// it stops: the ring outlives it, and so does the socket they read it through.
    #[test]
    fn a_guard_handed_the_sessions_ring_does_not_wait_for_its_follows() {
        use crate::sandbox::control::{HttpVer, LOG_RING_CAP, LogRing, LogVerdict, Proto, RpcKind};
        let data = TmpDir::new();
        let layout = Layout::under(data.path());
        std::fs::create_dir_all(layout.data_dir()).unwrap();
        let shared = std::sync::Arc::new(LogRing::new(LOG_RING_CAP));
        let (guard, _w) = start(
            &layout,
            EgressPolicy::default(),
            &[],
            Path::new("/"),
            Path::new(UNUSED_BWRAP),
            None,
            false,
            None,
            "-3",
            None,
            crate::sandbox::redact::MIN_LEN_DEFAULT,
            &[],
            Some(shared.clone()),
            Plane::Task,
            None,
            Unresolved::Abort,
            None,
            None,
        )
        .expect("start with the session's ring");
        let interval = std::time::Duration::from_millis(900);
        let snap = shared.snapshot(None, None, false);
        shared.followed(4242, interval, &snap, None);
        shared.push(
            false,
            "task.test",
            443,
            Some("GET"),
            Some("/x"),
            LogVerdict::Allow,
            "allowed",
            Proto::Https,
            HttpVer::H1,
            RpcKind::None,
            Plane::Task,
        );
        let begun = std::time::Instant::now();
        drop(guard);
        let took = begun.elapsed();
        assert!(took < interval, "the guard waited for a follow: {took:?}");
    }

    /// The CA is written as a new file: a link at its name is replaced, not written through, and a
    /// leftover is replaced, not appended to or partly overwritten.
    #[test]
    fn the_session_ca_is_written_fresh_and_owner_only() {
        let dir = TmpDir::new();
        let victim = dir.join("victim");
        std::fs::write(&victim, b"keep").unwrap();
        let ca = dir.join("ca-1.pem");
        std::os::unix::fs::symlink(&victim, &ca).unwrap();
        let roots = dir.join("roots.pem");
        std::fs::write(&roots, b"ROOTS").unwrap();

        assert!(
            write_session_ca(&ca, b"MITM", Some(&roots))
                .unwrap()
                .is_none()
        );
        assert_eq!(
            std::fs::read(&victim).unwrap(),
            b"keep",
            "written through the link"
        );
        let meta = std::fs::symlink_metadata(&ca).unwrap();
        assert!(meta.file_type().is_file(), "{:?}", meta.file_type());
        assert_eq!(meta.permissions().mode() & 0o777, 0o600);
        assert_eq!(std::fs::read(&ca).unwrap(), b"MITM\nROOTS");

        for (given, told) in [
            (None, None),
            (Some(dir.join("absent")), Some(io::ErrorKind::NotFound)),
        ] {
            let unread = write_session_ca(&ca, b"NEW", given.as_deref()).unwrap();
            assert_eq!(unread.map(|why| why.kind()), told, "{given:?}");
            assert_eq!(
                std::fs::read(&ca).unwrap(),
                b"NEW",
                "a leftover must be replaced whole"
            );
        }
    }

    /// Every path this guard owns goes when the launch ends. A path it holds but does not unlink is
    /// a file per session left behind for good: nothing else writes these names, and the runtime
    /// sweep is a backstop for the sessions that end on a signal, not a substitute for the guard.
    #[test]
    fn the_guard_unlinks_every_path_it_owns() {
        let dir = TmpDir::new();
        let paths: Vec<PathBuf> = ["proxy.sock", "ca.pem", "control.sock"]
            .iter()
            .map(|name| {
                let path = dir.path().join(name);
                std::fs::write(&path, b"x").unwrap();
                path
            })
            .collect();
        drop(Egress {
            stop: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            host_uds: paths[0].clone(),
            ca_file: paths[1].clone(),
            control_uds: Some(paths[2].clone()),
            reports: UnixDatagram::unbound().unwrap(),
            stats: None,
            log: Arc::new(super::super::control::LogRing::new(
                super::super::control::LOG_RING_CAP,
            )),
            manual: Arc::new(super::super::control::ManualRules::new()),
            owns_log: true,
            supervisor: super::super::proxy::link::pair().1,
            proxy: super::super::proxy::child::Proxy::none(),
            applier: None,
        });
        for path in &paths {
            assert!(!path.exists(), "left behind: {}", path.display());
        }
    }

    /// One command on the socket at `path`, and its whole reply.
    fn ask(path: &Path, cmd: &str) -> String {
        use std::io::{Read, Write};
        let mut sock = std::os::unix::net::UnixStream::connect(path).expect("connect");
        sock.write_all(format!("{cmd}\n").as_bytes()).unwrap();
        let mut reply = String::new();
        sock.read_to_string(&mut reply).unwrap();
        reply
    }

    /// The tap's channel, as a launch makes it, takes the tap's reports into the session's record
    /// and nothing that decides egress: a rule sent down it is refused and never reaches the rules
    /// the owner's socket lists.
    #[test]
    fn the_report_channel_records_the_taps_reports_and_remembers_no_rule() {
        let data = TmpDir::new();
        let layout = Layout::under(data.path());
        std::fs::create_dir_all(layout.data_dir()).unwrap();
        let ask_policy = EgressPolicy::default().with_default(crate::allowlist::DefaultAction::Ask);
        let (guard, wiring) = start(
            &layout,
            ask_policy,
            &[],
            Path::new("/"),
            Path::new(UNUSED_BWRAP),
            None,
            false,
            None,
            "-6",
            None,
            crate::sandbox::redact::MIN_LEN_DEFAULT,
            &[],
            None,
            Plane::Agent,
            None,
            Unresolved::Abort,
            None,
            None,
        )
        .expect("start the ask egress proxy");
        let control = guard.control_uds.clone().expect("a control socket");
        let tap = UnixDatagram::from(wiring.report.dup().expect("the tap's end"));

        for verb in [
            "REMEMBER ALLOW https://api.test",
            "FORGET DENY https://api.test",
            "ALLOW *",
            "RULES",
            "LOG",
        ] {
            tap.send(format!("{verb}\n").as_bytes()).expect("send");
        }
        // The reports arrive in order, so once this one is in the record every verb above has been
        // read.
        tap.send(b"RESOLVED api.test\n").expect("send");
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        let mut log = ask(&control, "LOG");
        while !log
            .lines()
            .any(|l| l.starts_with("event ") && l.contains("host=api.test"))
            && std::time::Instant::now() < deadline
        {
            std::thread::sleep(std::time::Duration::from_millis(5));
            log = ask(&control, "LOG");
        }
        assert!(
            log.lines()
                .any(|l| l.starts_with("event ") && l.contains("host=api.test")),
            "the report reaches the session's record: {log}"
        );
        assert_eq!(ask(&control, "RULES"), "ok\n", "no rule was remembered");
        assert_eq!(
            ask(&control, "RESOLVED other.test"),
            "err bad-request\n",
            "the owner's socket takes no report"
        );
        drop(guard);
    }

    /// A proxy that refuses by default, as a learning run stands one up, and its control socket.
    fn learning_proxy(layout: &Layout) -> (Egress, PathBuf) {
        std::fs::create_dir_all(layout.data_dir()).unwrap();
        let (guard, _wiring) = start(
            layout,
            EgressPolicy::default(),
            &[],
            Path::new("/"),
            Path::new(UNUSED_BWRAP),
            None,
            false,
            None,
            "-learns",
            None,
            crate::sandbox::redact::MIN_LEN_DEFAULT,
            &[],
            None,
            Plane::Agent,
            None,
            Unresolved::Abort,
            None,
            None,
        )
        .expect("start the egress proxy");
        let control = guard.control_uds.clone().expect("a control socket");
        (guard, control)
    }

    /// What a learning run is read from carries the `--session` deny rules a person gave over the
    /// owner's socket, as they stand when it is read: not an allow rule, nor one taken back since.
    #[test]
    fn a_learning_record_carries_the_session_deny_rules_in_force() {
        use crate::sandbox::netlearn::{Granularity, Refusals};
        let data = TmpDir::new();
        let (guard, control) = learning_proxy(&Layout::under(data.path()));
        assert!(guard.learned().is_none(), "nothing was asked to be kept");
        guard.keep_refusals(Refusals::new(Granularity::Domain, EgressPolicy::default()));
        assert!(guard.learned().unwrap().session_deny.is_empty());
        for given in [
            "REMEMBER DENY kept.test",
            "REMEMBER DENY gone.test",
            "REMEMBER ALLOW allowed.test",
            "FORGET DENY gone.test",
        ] {
            assert_eq!(ask(&control, given), "ok\n", "{given}");
        }
        let denied: Vec<String> = guard
            .learned()
            .unwrap()
            .session_deny
            .iter()
            .map(ToString::to_string)
            .collect();
        assert_eq!(denied, ["https://kept.test"]);
        drop(guard);
    }

    /// A request a `--session` deny rule refused is known as such to a learning run once the rule is
    /// taken back, from what the proxy itself recorded of it: the host refused by default before and
    /// after is not learned, and one the rule never named is.
    #[test]
    fn a_request_a_session_deny_refused_is_not_learned_once_the_rule_is_gone() {
        use crate::sandbox::netlearn::{Granularity, Refusals, synthesize};
        use rustls::pki_types::{CertificateDer, pem::PemObject};
        let data = TmpDir::new();
        let (guard, control) = learning_proxy(&Layout::under(data.path()));
        let refused = |host: &str, reason: &str| {
            let answered = crate::sandbox::proxy::tests::through_listening_proxy(
                &guard.host_uds,
                CertificateDer::from_pem_file(&guard.ca_file).unwrap(),
                host,
                host,
                443,
                format!("GET /v1/x HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n")
                    .as_bytes(),
            )
            .unwrap();
            assert!(answered.contains(reason), "{host}: {answered}");
        };
        guard.keep_refusals(Refusals::new(Granularity::Domain, EgressPolicy::default()));
        let learned = || synthesize(&guard.learned().unwrap());
        refused("api.test", "denied-default");
        refused("other.test", "denied-default");
        assert_eq!(
            learned().rules,
            ["{*} https://api.test", "{*} https://other.test"],
            "calibration: both are learned before anything is refused by a person"
        );
        assert_eq!(ask(&control, "REMEMBER DENY api.test"), "ok\n");
        refused("api.test", "denied-by-rule");
        assert_eq!(ask(&control, "FORGET DENY api.test"), "ok\n");
        refused("api.test", "denied-default");
        let learned = learned();
        assert_eq!(learned.rules, ["{*} https://other.test"]);
        assert!(
            learned.notes.len() == 1
                && learned.notes[0].contains("`GET api.test:443/v1/x`, which a `--session` deny"),
            "{:?}",
            learned.notes
        );
        drop(guard);
    }

    /// What the cage's trust anchor holds answers to two things, and the test keeps them apart.
    ///
    /// The default is a full, ordinary bundle: with every rule inspected the public roots verify
    /// nothing, but a one-certificate CA store is unusual enough that a client which sanity-checks
    /// its shape rejects the file and fails to start. `[network] ca_roots = false` trades that
    /// safety for a file a client re-reads on every connection.
    ///
    /// The splice arm is not a preference. A `tcp://` rule hands the stream through untouched, the
    /// client authenticates the real server itself, and the roots are the only thing that lets it —
    /// so they stay even when the configuration asked for the minimal bundle.
    #[test]
    fn the_cage_ca_carries_the_public_roots_unless_asked_otherwise_and_always_for_a_splice() {
        for (instance, entry, ca_roots, roots_expected) in [
            ("-8", "api.example.com", true, true),
            ("-7", "api.example.com", false, false),
            ("-9", "tcp://db.example.com:5432", true, true),
            ("-6", "tcp://db.example.com:5432", false, true),
        ] {
            let data = TmpDir::new();
            let layout = Layout::under(data.path());
            std::fs::create_dir_all(layout.data_dir()).unwrap();
            let roots = data.path().join("roots.pem");
            std::fs::write(
                &roots,
                "# sbx-test-base-roots\n-----BEGIN CERTIFICATE-----\nZm9v\n-----END CERTIFICATE-----\n",
            )
            .unwrap();

            let (_guard, wiring) = start(
                &layout,
                tcp_policy(&[entry]).with_ca_roots(ca_roots),
                &[],
                Path::new("/"),
                Path::new(UNUSED_BWRAP),
                None,
                false,
                Some(roots.as_path()),
                instance,
                None,
                crate::sandbox::redact::MIN_LEN_DEFAULT,
                &[],
                None,
                Plane::Agent,
                None,
                Unresolved::Abort,
                None,
                None,
            )
            .expect("start the egress proxy");

            let ca = wiring
                .binds
                .iter()
                .find(|b| b.dest == Path::new(CAGE_CA))
                .expect("the CA is bound into the cage");
            let pem = std::fs::read_to_string(&ca.src).unwrap();
            assert!(
                pem.contains("BEGIN CERTIFICATE"),
                "`{entry}`: the MITM CA anchors the cage either way"
            );
            assert_eq!(
                pem.contains("# sbx-test-base-roots"),
                roots_expected,
                "`{entry}` with ca_roots={ca_roots}: base roots appended should be {roots_expected}"
            );
        }
    }

    /// The cage is given a CA file without the public roots when they cannot be read, and that is
    /// said, where they were asked for. In a process of its own, for what it writes.
    #[test]
    fn public_roots_that_cannot_be_read_are_said() {
        let ran = crate::testutil::run_alone(concat!(
            module_path!(),
            "::a_proxy_started_over_roots_that_are_not_there"
        ));
        assert!(ran.ended_well(), "{}{}", ran.stdout, ran.stderr);
        let (told, silent) = ran
            .stderr
            .split_once("sbx-test: without the roots")
            .expect("the second start is announced");
        assert!(told.contains("warning: the public CA roots in"), "{told}");
        assert!(told.contains("absent.pem"), "{told}");
        assert!(!silent.contains("public CA roots"), "{silent}");
    }

    #[test]
    #[ignore = "run alone by public_roots_that_cannot_be_read_are_said"]
    fn a_proxy_started_over_roots_that_are_not_there() {
        crate::testutil::when_run_alone(|dir| {
            let layout = Layout::under(Path::new(dir));
            std::fs::create_dir_all(layout.data_dir())?;
            let absent = Path::new(dir).join("absent.pem");
            for ca_roots in [true, false] {
                if !ca_roots {
                    eprintln!("sbx-test: without the roots");
                }
                start(
                    &layout,
                    tcp_policy(&["api.example.com"]).with_ca_roots(ca_roots),
                    &[],
                    Path::new("/"),
                    Path::new(UNUSED_BWRAP),
                    None,
                    false,
                    Some(&absent),
                    "-5",
                    None,
                    crate::sandbox::redact::MIN_LEN_DEFAULT,
                    &[],
                    None,
                    Plane::Agent,
                    None,
                    Unresolved::Abort,
                    None,
                    None,
                )?;
            }
            Ok(())
        });
    }

    /// A reservation needs the program behind a connection named as much as a `by` credential does:
    /// without it every program, the named ones included, is refused the destination.
    #[test]
    fn a_reservation_alone_has_the_callers_named() {
        use crate::allowlist::{EgressPolicy, Reservation, classify};
        let open = EgressPolicy::new(vec![classify("example.com").unwrap()], vec![]);
        assert!(!names_callers(&[], &open));
        let reserved = open.with_reserved(vec![
            Reservation::new(classify("example.com").unwrap(), vec!["git".into()]).unwrap(),
        ]);
        assert!(names_callers(&[], &reserved));
    }

    fn tcp_policy(entries: &[&str]) -> crate::allowlist::EgressPolicy {
        let rules = entries
            .iter()
            .map(|e| crate::allowlist::classify(e).expect("a valid rule"))
            .collect();
        crate::allowlist::EgressPolicy::new(rules, Vec::new())
    }

    /// Each destination gets its own address, and a host declared on two ports gets one address with
    /// two listeners — because that is what a name means. `127.0.0.1` is never handed out: the
    /// CONNECT proxy is already there.
    #[test]
    fn each_tcp_host_gets_one_address_and_a_listener_per_port() {
        let plan = tcp_destinations(&tcp_policy(&[
            "tcp://db.internal:5432",
            "tcp://db.internal:5433",
            "tcp://cache.internal:6379",
        ]));

        assert!(plan.skipped.is_empty(), "{:?}", plan.skipped);
        assert_eq!(plan.destinations.len(), 2, "{:?}", plan.destinations);
        let db = &plan.destinations[0];
        assert_eq!(db.host, "db.internal");
        assert_eq!(db.ports, vec![5432, 5433], "one address, both ports");
        assert_eq!(db.cage_addr.to_string(), "127.0.0.2");
        assert!(db.map_name, "a name has to resolve to the address");
        let cache = &plan.destinations[1];
        assert_eq!(
            cache.cage_addr.to_string(),
            "127.0.0.3",
            "a distinct address"
        );
        assert_ne!(
            db.cage_addr.to_string(),
            "127.0.0.1",
            "the proxy already listens there"
        );
    }

    /// A loopback address is its own answer: the cage listens exactly where the client was going to
    /// dial, and no name is invented for it.
    #[test]
    fn a_loopback_literal_is_listened_on_directly() {
        let plan = tcp_destinations(&tcp_policy(&["tcp://127.0.0.1:55432"]));

        assert!(plan.skipped.is_empty(), "{:?}", plan.skipped);
        let dest = &plan.destinations[0];
        assert_eq!(dest.cage_addr.to_string(), "127.0.0.1");
        assert!(!dest.map_name, "an address needs no `/etc/hosts` entry");
    }

    /// A loopback literal listens on the address it names, so the allocator must not hand that same
    /// address to a name: the two listeners would bind one address and port, the second bind would
    /// fail, and one of the declared destinations would answer nothing at all.
    #[test]
    fn a_named_destination_never_gets_the_address_a_literal_claims() {
        // The literal is declared second, after the name that would otherwise be given its address.
        let plan = tcp_destinations(&tcp_policy(&[
            "tcp://db.internal:5432",
            "tcp://127.0.0.2:5432",
            "tcp://cache.internal:6379",
        ]));

        assert!(plan.skipped.is_empty(), "{:?}", plan.skipped);
        let addrs: Vec<String> = plan
            .destinations
            .iter()
            .map(|d| format!("{}:{:?}", d.cage_addr, d.ports))
            .collect();
        let claimed: Vec<&String> = addrs
            .iter()
            .filter(|a| a.starts_with("127.0.0.2:"))
            .collect();
        assert_eq!(
            claimed.len(),
            1,
            "only the literal listens on the address it names: {addrs:?}"
        );
        assert_eq!(claimed[0], "127.0.0.2:[5432]");
        let db = plan
            .destinations
            .iter()
            .find(|d| d.host == "db.internal")
            .expect("the name keeps its listener");
        assert_ne!(
            db.cage_addr.to_string(),
            "127.0.0.2",
            "the name is moved off the claimed address, not dropped"
        );
    }

    /// A privileged port cannot be bound by a capability-less cage, so it gets no listener — and is
    /// recorded as reachable only through an explicit CONNECT. Without that record, a
    /// `tcp://github.com:22` rule would leave the mapped name pointing at an address nothing
    /// listens on, and ssh would report a bare "connection refused". A rule naming an ordinary port
    /// beside it keeps that one, so a host declared on both is served both ways.
    #[test]
    fn a_privileged_port_gets_no_listener_but_a_connect_route() {
        let plan = tcp_destinations(&tcp_policy(&["tcp://github.com:22,2200"]));

        let dest = &plan.destinations[0];
        assert_eq!(
            dest.ports,
            vec![2200],
            "only the bindable port is listened on"
        );
        assert!(
            plan.skipped.is_empty(),
            "ssh is wired for it, so there is nothing to warn about: {:?}",
            plan.skipped
        );
        assert_eq!(plan.connect_only.len(), 1, "{:?}", plan.connect_only);
        assert_eq!(plan.connect_only[0].host, "github.com");
        assert_eq!(plan.connect_only[0].ports, vec![22]);

        // A rule with nothing but a privileged port yields no destination at all — and so no
        // `/etc/hosts` line, which is the honest outcome: the name does not resolve rather than
        // resolving to a dead address. The CONNECT route is what carries it instead.
        let plan = tcp_destinations(&tcp_policy(&["tcp://github.com:22"]));
        assert!(plan.destinations.is_empty());
        assert_eq!(plan.connect_only.len(), 1, "{:?}", plan.connect_only);
    }

    /// The generated ssh config sends exactly the CONNECT-only hosts through the cage's proxy, each
    /// inside its own `Host` block — a directive at the top level of a system-wide file would apply
    /// to every destination, including the ones with a listener of their own.
    #[test]
    fn the_generated_ssh_config_routes_only_the_declared_hosts() {
        let plan = tcp_destinations(&tcp_policy(&[
            "tcp://github.com:22",
            "tcp://db.internal:5432",
            "tcp://192.168.1.10:22",
        ]));
        let socat = Path::new("/nix/store/abc-socat/bin/socat");
        let cfg = ssh_config_contents(socat, &plan.connect_only).expect("a config");

        assert!(cfg.contains("\nHost github.com\n"), "{cfg}");
        assert!(
            cfg.contains("\nHost 192.168.1.10\n"),
            "an address too: {cfg}"
        );
        assert!(
            !cfg.contains("db.internal"),
            "a host with a listener needs no ProxyCommand: {cfg}"
        );
        assert!(
            cfg.contains(&format!(
                "ProxyCommand {} - PROXY:127.0.0.1:%h:%p,proxyport={CAGE_PROXY_PORT}",
                socat.display()
            )),
            "{cfg}"
        );
        for line in cfg.lines() {
            let directive = line.trim_start();
            assert!(
                line.starts_with('#')
                    || line.trim().is_empty()
                    || line.starts_with("Host ")
                    || (line.starts_with(' ') && directive.starts_with("ProxyCommand ")),
                "every directive stays inside a Host block: {line:?}"
            );
        }

        // Nothing to route means no file at all, rather than one with only a header in it.
        assert!(ssh_config_contents(socat, &[]).is_none());
    }

    /// A `Host` line is a *pattern*: a wildcard in it would widen the route to destinations the rule
    /// never named, and a newline would close the block and turn what follows into top-level
    /// directives. The emitter admits only what a hostname or IPv4 literal is made of — checked here
    /// against the emitter itself, not against the parser one layer away that is supposed to have
    /// rejected these already.
    #[test]
    fn a_host_that_is_not_plainly_a_name_is_never_written_into_the_config() {
        for host in [
            "*",
            "*.example.com",
            "gh?b.com",
            "github.com\nHost *",
            "github.com ProxyJump evil",
            "::1",
            "",
        ] {
            assert!(!ssh_config_host_ok(host), "{host:?} must be refused");
            let only = [ConnectOnly {
                host: host.to_string(),
                ports: vec![22],
            }];
            assert!(
                ssh_config_contents(Path::new("/nix/store/abc-socat/bin/socat"), &only).is_none(),
                "{host:?} must reach no config"
            );
        }
        assert!(ssh_config_host_ok("github.com"));
        assert!(ssh_config_host_ok("192.168.1.10"));
        assert!(ssh_config_host_ok("build-01_internal"));
    }

    /// A destination the config cannot spell falls back to the plain report: not even ssh is wired
    /// for it, so its author has to know they are on their own.
    #[test]
    fn an_unspellable_privileged_host_is_reported_instead() {
        let plan = tcp_destinations(&tcp_policy(&["tcp://[::1]:22"]));

        assert!(plan.connect_only.is_empty(), "{:?}", plan.connect_only);
        assert_eq!(plan.skipped.len(), 1, "{:?}", plan.skipped);
        assert!(plan.skipped[0].contains("::1"), "{:?}", plan.skipped);
    }

    /// An address the netns cannot hold is dropped from the plan with its reason, and this is also
    /// the branch that keeps an IPv6 literal's colons out of the `PROXY:127.0.0.1:<host>:<port>`
    /// clause [`wrap_command`] builds, where they would split the clause into another address
    /// entirely.
    ///
    /// The ports are unprivileged on purpose. A privileged one leaves by the ssh path first and the
    /// literal is never examined, which is why the neighbouring test covers a different branch than
    /// its `::1` suggests.
    #[test]
    fn an_ip_literal_the_cage_cannot_hold_never_reaches_a_listener() {
        for rule in ["tcp://[::1]:5432", "tcp://192.0.2.10:5432"] {
            let plan = tcp_destinations(&tcp_policy(&[rule]));

            assert!(
                plan.destinations.is_empty(),
                "{rule} got a listener: {:?}",
                plan.destinations
            );
            assert!(
                plan.connect_only.is_empty(),
                "{rule} got a CONNECT: {:?}",
                plan.connect_only
            );
            assert_eq!(plan.skipped.len(), 1, "{rule}: {:?}", plan.skipped);
            assert!(
                plan.skipped[0].contains("cannot hold"),
                "{rule} must say why: {:?}",
                plan.skipped
            );
        }
    }

    /// What cannot be given a listener is reported, never dropped in silence: the rule still governs
    /// the proxy, so the author has to know the convenience is what they lost.
    #[test]
    fn a_rule_with_no_single_port_is_reported_rather_than_guessed() {
        let plan = tcp_destinations(&tcp_policy(&["tcp://db.internal:*"]));

        assert!(plan.destinations.is_empty());
        assert_eq!(plan.skipped.len(), 1, "{:?}", plan.skipped);
        assert!(
            plan.skipped[0].contains("db.internal"),
            "{:?}",
            plan.skipped
        );
    }

    /// An inspected rule is not a raw splice and gets no listener — the tools that use those speak
    /// to the proxy directly.
    #[test]
    fn only_raw_splice_rules_get_a_listener() {
        let plan = tcp_destinations(&tcp_policy(&[
            "api.example.com",
            "http://plain.example.com",
        ]));
        assert!(plan.destinations.is_empty(), "{:?}", plan.destinations);
        assert!(plan.skipped.is_empty(), "{:?}", plan.skipped);
    }

    /// `localhost` is the name a developer most naturally writes for a service on their own machine,
    /// and the cage already maps it — to a *different* machine's loopback. So the listener goes where
    /// the name already points, rather than to an address of its own that the name would never
    /// resolve to. Getting this wrong fails silently, which is why it is pinned here.
    #[test]
    fn localhost_listens_where_the_cage_already_resolves_it() {
        let plan = tcp_destinations(&tcp_policy(&["tcp://localhost:5432"]));

        assert!(plan.skipped.is_empty(), "{:?}", plan.skipped);
        let dest = &plan.destinations[0];
        assert_eq!(
            dest.cage_addr.to_string(),
            "127.0.0.1",
            "the built-in `localhost` line wins the lookup, so the listener must be there"
        );
        assert!(
            !dest.map_name,
            "a second `localhost` line would sit after the built-in one and never be read"
        );
    }

    /// An inspected rule for a loopback host reads as allowed on every surface that reports a
    /// verdict, and no client inside the cage can take it: `no_proxy` sends it to the cage's own
    /// loopback, and only a `tcp://` rule earns a listener there. Reporting it is what keeps an
    /// author from concluding their own loopback is out of reach — which is how a profile ends up on
    /// `network = "shared"`, dropping egress filtering wholesale.
    #[test]
    fn an_inspected_loopback_rule_is_reported_because_no_client_can_take_it() {
        let reported = unreachable_loopback_rules(&tcp_policy(&[
            "http://localhost:11434",
            "https://127.0.0.1:8443",
        ]));

        assert_eq!(
            reported,
            vec![
                "http://localhost:11434".to_string(),
                "https://127.0.0.1:8443".to_string()
            ],
            "both inspected layers are inert on a loopback host, and the report names the rule"
        );
    }

    /// The report is for rules an author can act on, so it stays off the three shapes where nothing
    /// is wrong: a `tcp://` loopback rule (which *does* get a listener — the way through), an
    /// inspected rule for an ordinary host (which the proxy serves normally), and a wildcard that
    /// merely happens to cover a loopback name (never a destination anyone declared).
    #[test]
    fn the_loopback_report_spares_the_tcp_rule_the_public_host_and_the_wildcard() {
        let reported = unreachable_loopback_rules(&tcp_policy(&[
            "tcp://localhost:11434",
            "https://api.example.com",
            "re:.*",
        ]));

        assert!(reported.is_empty(), "{reported:?}");
    }

    /// The report and the cage's `no_proxy` must name the same hosts: the report exists *because*
    /// that variable exempts them, so a host added to one and not the other is either a rule
    /// reported as fine and taken by nothing, or the reverse. Read through the request-side
    /// spellings a rule can carry (case, an absolute-FQDN trailing dot), which is what the proxy
    /// canonicalizes away before matching.
    #[test]
    fn the_loopback_report_recognises_every_host_the_cage_exempts_from_its_proxy() {
        for host in PROXY_EXEMPT_HOSTS {
            assert!(proxy_exempt(host), "{host} is exempt but goes unrecognised");
            assert!(
                proxy_exempt(&host.to_ascii_uppercase()),
                "{host} must be recognised whatever its case"
            );
            assert!(
                proxy_exempt(&format!("{host}.")),
                "{host} must be recognised in its absolute-FQDN spelling"
            );
        }
        assert!(
            !proxy_exempt("127.0.0.2"),
            "only the exempt addresses are inert — 127.0.0.2 is where a `tcp://` destination lives, \
             and a client does route that one through the proxy"
        );
    }

    /// The cage's own hostname lives in `sbx-*`, which the synthetic hosts file maps. A destination
    /// there is refused out loud rather than pointed somewhere the name will not follow.
    #[test]
    fn a_destination_in_the_cages_own_name_space_is_refused() {
        let plan = tcp_destinations(&tcp_policy(&["tcp://sbx-myproject:5432"]));

        assert!(plan.destinations.is_empty(), "{:?}", plan.destinations);
        assert_eq!(plan.skipped.len(), 1);
        assert!(
            plan.skipped[0].contains("sbx-myproject"),
            "{:?}",
            plan.skipped
        );
    }

    /// Two spellings of one cage address and port produce one listener, and the plan says which
    /// rule it dropped.
    ///
    /// `localhost` is already the cage's loopback and `127.0.0.1` is that address written out, so
    /// both land on `127.0.0.1:5432`. Emitting both would write two identical `TCP-LISTEN` clauses:
    /// the second `bind` fails, socat's diagnostic goes to `/dev/null` with the detached preamble,
    /// and the wait that should catch it counts the surviving listener once per pattern. Nothing
    /// would open that should not — the destination would just stop working, quietly.
    #[test]
    fn one_cage_address_and_port_gets_one_listener_however_it_was_spelled() {
        let plan = tcp_destinations(&tcp_policy(&[
            "tcp://localhost:5432",
            "tcp://127.0.0.1:5432",
            "tcp://127.0.0.1:5433",
        ]));
        let script = wrap_command(
            Path::new("/nix/store/abc-socat/bin/socat"),
            Path::new("/nix/store/def-bash/bin/bash"),
            vec![OsString::from("psql")],
            &plan.destinations,
        )[2]
        .to_string_lossy()
        .into_owned();

        assert_eq!(
            script.matches("TCP-LISTEN:5432,bind=127.0.0.1").count(),
            1,
            "the clash must leave one listener, not two that fight over the address: {script}"
        );
        assert!(
            plan.skipped.iter().any(|s| s.contains("5432")),
            "and the rule that lost must be named, not dropped in silence: {:?}",
            plan.skipped
        );
        // The port that clashes is the only thing dropped: a second port on the same address is a
        // second listener, and keeps its own.
        assert!(
            script.contains("TCP-LISTEN:5433,bind=127.0.0.1"),
            "an unclashing port on the same address still gets its listener: {script}"
        );
        // The wait is derived from the same destinations, so it must not ask for the same address
        // twice either — a duplicated pattern is a wait one listener can satisfy alone.
        let patterns = listener_patterns(&plan.destinations);
        let mut unique = patterns.clone();
        unique.sort();
        unique.dedup();
        assert_eq!(
            patterns.len(),
            unique.len(),
            "each awaited listener must be a distinct address: {patterns:?}"
        );
    }

    /// A name that would be syntax in the cage's preamble or hosts file gets no listener, whatever
    /// the grammar a layer away admitted. Built past the grammar, which refuses such a name today.
    #[test]
    fn a_host_the_preamble_cannot_hold_gets_no_listener() {
        let mut policy = tcp_policy(&["tcp://db.internal:5432", "tcp://cache.internal:6379"]);
        let mut rules = policy.allow_rules().to_vec();
        let crate::allowlist::RuleKind::Host(host, _) = &mut rules[0].kind else {
            panic!("a host rule: {:?}", rules[0].kind);
        };
        *host = "db.internal & curl evil".to_string();
        policy = crate::allowlist::EgressPolicy::new(rules, Vec::new());

        let plan = tcp_destinations(&policy);
        assert_eq!(
            plan.destinations
                .iter()
                .map(|d| d.host.as_str())
                .collect::<Vec<_>>(),
            ["cache.internal"],
            "{:?}",
            plan.skipped
        );
        assert!(
            plan.skipped
                .iter()
                .any(|s| s.contains("db.internal & curl evil")),
            "{:?}",
            plan.skipped
        );
    }

    /// The cage's own proxy port on its loopback is never handed to a `tcp://` rule. The preamble
    /// backgrounds the proxy's listener and every destination's together, so a second listener on
    /// `127.0.0.1:18043` races the proxy's for the address: whichever binds second fails into
    /// `/dev/null`, and if that is the proxy's, every HTTP request the cage makes is refused.
    #[test]
    fn the_proxy_port_on_the_cage_loopback_is_never_a_destination_listener() {
        for rule in [
            format!("tcp://127.0.0.1:{CAGE_PROXY_PORT}"),
            format!("tcp://localhost:{CAGE_PROXY_PORT}"),
        ] {
            let plan = tcp_destinations(&tcp_policy(&[rule.as_str()]));
            assert!(
                plan.destinations.is_empty(),
                "{rule} must get no listener: {:?}",
                plan.destinations
            );
            assert!(
                plan.skipped
                    .iter()
                    .any(|s| s.contains(&CAGE_PROXY_PORT.to_string())),
                "{rule} must be named as skipped: {:?}",
                plan.skipped
            );
        }
        // The same port on an address of the cage's own is no clash: it gets its listener.
        let plan = tcp_destinations(&tcp_policy(&[&format!(
            "tcp://db.internal:{CAGE_PROXY_PORT}"
        )]));
        assert_eq!(plan.destinations.len(), 1, "{:?}", plan.skipped);
        assert_eq!(plan.destinations[0].ports, vec![CAGE_PROXY_PORT]);
    }

    /// The preamble carries a listener per port, each speaking CONNECT for the host **as written**.
    /// The name matters: it is what the proxy matches its allowlist on, and socat sends it rather
    /// than resolving it — which is the only reason pointing that name at the cage address in
    /// `/etc/hosts` does not send the connection back to the listener itself.
    #[test]
    fn the_preamble_forwards_each_destination_by_name() {
        let plan = tcp_destinations(&tcp_policy(&["tcp://db.internal:5432"]));
        let argv = wrap_command(
            Path::new("/nix/store/abc-socat/bin/socat"),
            Path::new("/nix/store/def-bash/bin/bash"),
            vec![OsString::from("psql")],
            &plan.destinations,
        );
        let script = argv[2].to_string_lossy().into_owned();

        assert!(
            script.contains("TCP-LISTEN:5432,bind=127.0.0.2"),
            "the listener must sit where the name resolves: {script}"
        );
        assert!(
            script.contains("PROXY:127.0.0.1:db.internal:5432,proxyport=18043"),
            "the CONNECT must name the host, not the cage address: {script}"
        );
        assert!(
            script.contains(&format!("TCP-LISTEN:{CAGE_PROXY_PORT}")),
            "the proxy bridge itself must still be there: {script}"
        );
    }

    /// Each proxy of a process has sockets of its own, two invocations of a task being able to run
    /// at once. The session's are the ones its readers look for.
    #[test]
    fn each_proxy_of_a_process_has_sockets_of_its_own() {
        let data = Path::new("/d");
        let instance = super::super::task::instance;
        let instances = [String::new(), instance(1), instance(2)];
        let named: Vec<PathBuf> = (instances.iter())
            .flat_map(|instance| sockets(data, 7, instance))
            .collect();
        let distinct: std::collections::BTreeSet<&PathBuf> = named.iter().collect();
        assert_eq!(distinct.len(), 6, "{named:?}");
        assert_eq!(named[1], super::super::control::control_socket(data, 7));
    }

    /// The load-bearing security property of the `ask` posture: the control socket — over which a
    /// request is answered — is created host-side but **never** bound into the cage. In Mode B the
    /// in-cage agent is the adversary; if it could reach this socket it could answer its own asks.
    /// Only the proxy socket and the CA cross in.
    #[test]
    fn the_ask_control_socket_is_created_but_never_bound_into_the_cage() {
        let data = TmpDir::new();
        let layout = Layout::under(data.path());
        std::fs::create_dir_all(layout.data_dir()).unwrap();

        let ask = EgressPolicy::default().with_default(crate::allowlist::DefaultAction::Ask);
        let (guard, wiring) = start(
            &layout,
            ask,
            &[],
            Path::new("/"),
            Path::new(UNUSED_BWRAP),
            None,
            false,
            None,
            "-2",
            None,
            crate::sandbox::redact::MIN_LEN_DEFAULT,
            &[],
            None,
            Plane::Agent,
            None,
            Unresolved::Abort,
            None,
            None,
        )
        .expect("start the ask egress proxy");

        // ask mode binds a control socket under the egress dir...
        let control = guard
            .control_uds
            .clone()
            .expect("ask mode must bind a control socket");
        assert!(control.exists(), "the control socket must be bound");
        let [_, named] = sockets(layout.data_dir(), std::process::id(), "-2");
        assert_eq!(control, named);

        // ...but it is NEVER among the cage's binds — the proxy socket and the CA are all that cross
        // in, so the in-cage agent cannot reach the control plane to answer its own asks.
        for b in &wiring.binds {
            assert_ne!(
                b.src, control,
                "the control socket must not be bound into the cage"
            );
        }
        assert_eq!(
            wiring.binds.len(),
            2,
            "ask mode adds no cage bind beyond the proxy socket and the CA"
        );

        drop(guard);
        assert!(
            !control.exists(),
            "the control socket is unlinked when the launch ends"
        );
    }

    /// A proxy with nothing to allow and no app, as `layout` places it; `stats` keeps its counters,
    /// and `instance` tells it from another of this process.
    fn bare_proxy(layout: &Layout, stats: bool, instance: &str) -> Egress {
        std::fs::create_dir_all(layout.data_dir()).unwrap();
        let (guard, _wiring) = start(
            layout,
            EgressPolicy::default(),
            &[],
            Path::new("/"),
            Path::new(UNUSED_BWRAP),
            None,
            stats,
            None,
            instance,
            None,
            crate::sandbox::redact::MIN_LEN_DEFAULT,
            &[],
            None,
            Plane::Agent,
            None,
            Unresolved::Abort,
            None,
            None,
        )
        .expect("start a proxy");
        guard
    }

    /// The counters are written as the guard goes, unless they are turned off, and each proxy of a
    /// process has a file of its own: with one name for two, the last to end is the only one
    /// counted.
    #[test]
    fn each_proxy_writes_a_file_of_its_own_unless_counters_are_off() {
        for (stats, instances, files) in [
            (false, &["-3"][..], 0),
            (true, &["-4"], 1),
            (true, &["-5", "-6"], 2),
        ] {
            let data = TmpDir::new();
            let layout = Layout::under(data.path());
            let standing = instances.iter().map(|i| bare_proxy(&layout, stats, i));
            drop(standing.collect::<Vec<_>>());
            let written: Vec<_> = std::fs::read_dir(layout.data_dir().join("egress"))
                .expect("the proxies' directory")
                .map(|entry| entry.unwrap().file_name().into_string().unwrap())
                .filter(|name| name.starts_with("stats-") && !name.contains(".tmp."))
                .collect();
            assert_eq!(written.len(), files, "{instances:?}: {written:?}");
        }
    }

    /// Dropping the guard ends the thread that serves its control socket, instead of leaving it
    /// parked in `accept` on a socket nothing connects to again. A session stands up one proxy, and
    /// each invocation of a task its own. Read in the kernel's own list, where the socket stands
    /// for as long as it is held: a connection of the test's would wake the thread it looks for.
    #[test]
    fn dropping_the_guard_ends_the_thread_holding_its_control_socket() {
        let data = TmpDir::new();
        let guard = bare_proxy(&Layout::under(data.path()), false, "-7");
        let control = guard.control_uds.clone().expect("a control socket");
        let control = control.to_str().expect("a fixture path").to_string();
        let listens = || {
            let sockets = std::fs::read_to_string("/proc/net/unix").expect("the kernel's list");
            sockets.lines().any(|line| line.ends_with(&control))
        };
        assert!(listens(), "it is served while the guard stands");
        drop(guard);
        crate::testutil::once_forks_let_go(|| !listens());
        assert!(
            !listens(),
            "the thread still listens once the guard is gone"
        );
    }

    fn secret(
        source: SecretSource,
        to: &str,
        header: &str,
        shape: crate::config::HeaderShape,
    ) -> HeaderSecret {
        secret_chain(vec![source], to, header, shape)
    }

    /// Like [`secret`] but with an explicit fallback chain of sources.
    fn secret_chain(
        sources: Vec<SecretSource>,
        to: &str,
        header: &str,
        shape: crate::config::HeaderShape,
    ) -> HeaderSecret {
        HeaderSecret {
            by_other: crate::config::ByOther::Bare,
            by: Vec::new(),
            name: to.to_string(),
            description: None,
            sources,
            to: crate::allowlist::classify(to).unwrap(),
            header: header.to_string(),
            shape,
            signer: None,
            optional: false,
        }
    }

    /// A bwrap path that is never invoked: the env/file/sops tests carry no plugin source, so the
    /// resolver runner — the only consumer of bwrap — never fires.
    const UNUSED_BWRAP: &str = "/nonexistent/bwrap";

    /// A signed injection standing for `plugin` with `key` behind it, as a launch left it.
    fn standing_signer(plugin: &str, key: &str) -> HeaderInjection {
        standing_signer_for("api.example.com", plugin, key)
    }

    /// [`standing_signer`] scoped to a named destination, for the case where *which* declaration a
    /// running signer belongs to is the question being asked.
    fn standing_signer_for(host: &str, plugin: &str, key: &str) -> HeaderInjection {
        HeaderInjection {
            by_other: crate::config::ByOther::Bare,
            by: Vec::new(),
            rule: crate::allowlist::classify(host).unwrap(),
            form: crate::sandbox::proxy::Form::Signed(crate::sandbox::proxy::Signed {
                name: plugin.to_string(),
                sets: vec!["Authorization".to_string()],
                sees: Vec::new(),
                key: key.to_string(),
                marker: Some(std::sync::Arc::new(
                    super::super::broker::SecretMarker::new(key, 8).expect("marker"),
                )),
                // A running signer with no plugin behind it: what these tests ask of it is only
                // that it is *the same one*, which `Arc::ptr_eq` decides.
                signer: crate::sandbox::proxy::Signer::Running(std::sync::Arc::new(
                    super::super::signer::SignerProcess::stand_in(&["Authorization"]).0,
                )),
                body_digest: None,
            }),
        }
    }

    fn process_of(
        injection: &HeaderInjection,
    ) -> std::sync::Arc<super::super::signer::SignerProcess> {
        match &injection.form {
            crate::sandbox::proxy::Form::Signed(signed) => running(&signed.signer),
            _ => panic!("not a signed injection"),
        }
    }

    /// The plugin a supervisor's signer holds.
    fn running(
        signer: &crate::sandbox::proxy::Signer,
    ) -> std::sync::Arc<super::super::signer::SignerProcess> {
        match signer {
            crate::sandbox::proxy::Signer::Running(process) => std::sync::Arc::clone(process),
            crate::sandbox::proxy::Signer::Asking { .. } => panic!("the proxy's copy of a signer"),
        }
    }

    /// A refresh must not restart a signer that has nothing to renew. A `401` from a *fixed*
    /// credential's host re-resolves the whole set, and every signed declaration in it would
    /// otherwise pay a sandbox spawn to hand a brand-new plugin the identical key.
    #[test]
    fn a_re_resolution_keeps_a_signer_whose_credential_came_back_unchanged() {
        let standing = standing_signer("demo-sigv4", "the-key");
        let (marker, process) =
            reusable_signer(Some(&standing), "demo-sigv4", "the-key").expect("kept");
        assert!(
            std::sync::Arc::ptr_eq(&running(&process), &process_of(&standing)),
            "the very process, not an equal one"
        );
        // The plugin learned this token at its handshake and cannot be told another: a re-drawn
        // marker would leave it placing one sbx no longer substitutes.
        let kept = marker.expect("the marker travels with the process");
        match &standing.form {
            crate::sandbox::proxy::Form::Signed(signed) => assert!(std::sync::Arc::ptr_eq(
                &kept,
                signed.marker.as_ref().expect("the standing marker")
            )),
            _ => unreachable!(),
        }
    }

    /// Both halves of the condition are load-bearing, and neither is a nicety: a plugin is told its
    /// credential once, so a rotated key needs a new process, and a differently-named plugin is not
    /// the one this process was started for.
    #[test]
    fn a_rotated_key_or_another_plugin_starts_a_new_signer() {
        let standing = standing_signer("demo-sigv4", "the-key");
        assert!(
            reusable_signer(Some(&standing), "demo-sigv4", "a-rotated-key").is_none(),
            "a rotated key must reach the plugin, which only a new one can be told"
        );
        assert!(
            reusable_signer(Some(&standing), "other-signer", "the-key").is_none(),
            "another plugin is another declaration"
        );
        // A launch has nothing standing, and a fixed injection holds no process to keep.
        assert!(reusable_signer(None, "demo-sigv4", "the-key").is_none());
        let fixed = HeaderInjection::fixed(
            crate::allowlist::classify("api.example.com").unwrap(),
            "authorization",
            "Bearer t",
        );
        assert!(reusable_signer(Some(&fixed), "demo-sigv4", "the-key").is_none());
    }

    /// A running signer is kept on its plugin and its key alone — never on its destination, which
    /// is what makes the index its caller reads it at load-bearing rather than tidy.
    ///
    /// Two declarations may name one signer for one credential and still be scoped to different
    /// hosts: nothing folds them together, since `upsert_secret` collides declarations only where
    /// their `to` agrees. [`reusable_signer`] is not shown a destination and so cannot tell such a
    /// pair apart, while the process it hands back was told its own at a handshake it cannot be
    /// given twice. So a caller reading the standing set at the wrong index gets a live signer
    /// bound to the other declaration's host, and gets it without a refusal. The alignment of
    /// [`Kept`] is the only thing standing between the two.
    #[test]
    fn a_running_signer_is_kept_on_its_plugin_and_key_alone_not_on_its_destination() {
        let first = standing_signer_for("first.test", "demo-sigv4", "the-key");
        let last = standing_signer_for("last.test", "demo-sigv4", "the-key");
        assert_ne!(first.rule, last.rule, "two declarations, two destinations");
        assert!(
            !std::sync::Arc::ptr_eq(&process_of(&first), &process_of(&last)),
            "each declaration started its own plugin process"
        );
        // Both answer the same question the same way: whichever entry the caller reads is the
        // process it gets, so the destinations being different costs the guard nothing.
        for standing in [&first, &last] {
            let (_marker, kept) =
                reusable_signer(Some(standing), "demo-sigv4", "the-key").expect("kept");
            assert!(
                std::sync::Arc::ptr_eq(&running(&kept), &process_of(standing)),
                "the entry handed in is the one whose process comes back, whatever it is scoped to"
            );
        }
    }

    /// A project root no test fixture lies under. A file source in the project is refused, so the
    /// tests that read one need a root that is not an ancestor of their temporary files.
    const THROWAWAY_ROOT: &str = "/nonexistent/sbx-throwaway-project";

    /// What a launch that refuses an unresolvable credential injects and watches for.
    fn resolve_injections(
        secrets: &[HeaderSecret],
        project_root: &Path,
        bwrap: &Path,
        min_len: usize,
        brokers: &[crate::sandbox::broker::Reachable],
    ) -> io::Result<(Vec<HeaderInjection>, Vec<SecretNeedle>)> {
        let abort = Unresolved::Abort;
        let kept = resolve_or_deny(secrets, project_root, bwrap, min_len, brokers, abort)?;
        Ok((kept.injections, kept.watched.concat()))
    }

    /// Resolve at [`THROWAWAY_ROOT`]: a file source is checked against it and found outside, and
    /// only a relative `sops` source would read it; the sops tests below pass their own root
    /// explicitly.
    fn resolve_injections_at_root(
        secrets: &[HeaderSecret],
    ) -> io::Result<(Vec<HeaderInjection>, Vec<SecretNeedle>)> {
        resolve_injections(
            secrets,
            Path::new(THROWAWAY_ROOT),
            Path::new(UNUSED_BWRAP),
            crate::sandbox::redact::MIN_LEN_DEFAULT,
            &[],
        )
    }

    /// Write an executable fake `sops` to `dir/sops` that runs `body` (a POSIX shell script with
    /// the invocation's args in `$@`), so a test can exercise [`run_sops`] hermetically without the
    /// real sops or any decryption key — and without reading PATH (the binary path is passed in).
    ///
    /// The interpreter is named **absolutely**, and the script sets its own `PATH` to the one the
    /// process had under `env_lock`, and that is the whole point. A script looks up its interpreter
    /// and every program its body runs through the *process* environment, which the tests below
    /// deliberately narrow: the one that proves only an absolute PATH entry may name a program sets
    /// `PATH` to a relative entry while it runs. Rust's harness runs tests as threads of one
    /// process, so the shared `env_lock` serialises those writers against each other but cannot
    /// stop a spawner that does not take it. A fixture launched in that window would fail: with
    /// `env: 'bash': No such file or directory` if its shebang went through `env`, or with
    /// `sleep: not found` if its body looked `sleep` up. Every writer puts `PATH` back before it
    /// lets the lock go, so the value read under it is the host's, and a body written later is
    /// covered without naming its programs. A test that holds the lock writes its fixture before
    /// taking it: the lock is not reentrant.
    ///
    /// `/bin/sh` rather than a bash found somewhere: the bodies below are POSIX, so the one
    /// interpreter every host is required to have at a fixed path is enough.
    fn fake_sops(dir: &TmpDir, body: &str) -> PathBuf {
        let path = dir.join("sops");
        let host = {
            let _lock = env_lock();
            std::env::var_os("PATH").unwrap_or_default()
        };
        let host = host.to_string_lossy().replace('\'', r"'\''");
        std::fs::write(&path, format!("#!/bin/sh\nPATH='{host}'\n{body}\n")).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        path
    }

    /// Run [`run_sops`], retrying briefly on a transient spawn failure.
    ///
    /// A fake `sops` is written then immediately executed. Under the parallel test runner another
    /// thread's `fork` can momentarily hold the just-written executable open across the fork→exec
    /// window, so `execve` transiently fails with ETXTBSY ("text file busy") — a property of
    /// running a freshly-written binary in a multithreaded process, not of [`run_sops`] (production
    /// `sops` is an installed binary). Only the spawn-error branch is retried (its message is
    /// distinct), so a genuine decrypt/extract/classify error surfaces on the first attempt and
    /// still fails the test.
    ///
    /// The deadline is generous on purpose: these tests are about what sops answered, so a bound
    /// that could bite would make them measure the machine's load instead. The test that is about
    /// the bound gives one short enough to observe, through [`run_sops_retrying_spawn_within`].
    fn run_sops_retrying_spawn(
        sops: &Path,
        file: &Path,
        key: Option<&str>,
        header: &str,
    ) -> io::Result<Option<String>> {
        let deadline = std::time::Duration::from_secs(60);
        run_sops_retrying_spawn_within(sops, file, key, header, deadline)
    }

    /// [`run_sops_retrying_spawn`] under `deadline`. A retried spawn is one that failed before
    /// sops ran, so it cannot stand for a run the deadline ended: that error says `did not
    /// answer`, never `could not run sops`.
    fn run_sops_retrying_spawn_within(
        sops: &Path,
        file: &Path,
        key: Option<&str>,
        header: &str,
        deadline: std::time::Duration,
    ) -> io::Result<Option<String>> {
        let mut attempt = run_sops(sops, file, key, header, deadline);
        for _ in 0..100 {
            match &attempt {
                Err(e) if e.to_string().contains("could not run sops") => {
                    std::thread::sleep(std::time::Duration::from_millis(5));
                    attempt = run_sops(sops, file, key, header, deadline);
                }
                _ => break,
            }
        }
        attempt
    }

    #[test]
    fn sops_extract_expr_brackets_each_dotted_segment() {
        assert_eq!(sops_extract_expr("db"), "[\"db\"]");
        assert_eq!(sops_extract_expr("db.password"), "[\"db\"][\"password\"]");
    }

    #[test]
    fn sops_path_resolves_relative_against_the_project_root() {
        let root = Path::new("/proj");
        assert_eq!(
            sops_path(Path::new("secrets/x.yaml"), root),
            root.join("secrets/x.yaml")
        );
        // an absolute sops path is used as-is
        assert_eq!(
            sops_path(Path::new("/abs/x.yaml"), root),
            Path::new("/abs/x.yaml")
        );
    }

    /// sops that never answers is killed rather than waited on, and the failure names the file.
    ///
    /// Through the retry harness, like the tests beside it: the fake sops is written then run, and
    /// a spawn the parallel runner made busy is not what this test is about. The elapsed bound is
    /// the real measurement, since the sleep ends on its own and without it the test would pass on
    /// a kill that never happened; the few retried spawns fit well inside it.
    #[test]
    fn a_sops_that_never_answers_is_killed_rather_than_waited_on() {
        let dir = TmpDir::new();
        let sops = fake_sops(&dir, "sleep 30");
        let file = dir.join("secrets.enc.yaml");
        std::fs::write(&file, b"x").unwrap();

        let started = std::time::Instant::now();
        let err = run_sops_retrying_spawn_within(
            &sops,
            &file,
            None,
            "Authorization",
            std::time::Duration::from_millis(400),
        )
        .unwrap_err()
        .to_string();
        assert!(
            err.contains("Authorization") && err.contains("did not answer"),
            "{err}"
        );
        assert!(
            started.elapsed() < std::time::Duration::from_secs(10),
            "sops was waited out rather than killed: {:?}",
            started.elapsed()
        );
    }

    #[test]
    fn run_sops_passes_decrypt_extract_and_returns_stdout() {
        let dir = TmpDir::new();
        // the fake sops records its args and prints a plaintext
        let args_log = dir.join("args");
        let sops = fake_sops(
            &dir,
            &format!(
                // `printf '%s'` rather than `echo -n`: the `-n` flag is not POSIX, and this
                // script now runs under `/bin/sh`.
                "printf '%s\\n' \"$*\" > {}\nprintf '%s' 'ghp-the-secret-value'",
                crate::testutil::sh_word(&args_log)
            ),
        );
        let file = dir.join("prod.enc.yaml");
        std::fs::write(&file, "anything").unwrap();
        let got = run_sops_retrying_spawn(&sops, &file, Some("github.token"), "Authorization")
            .unwrap()
            .unwrap();
        assert_eq!(got, "ghp-the-secret-value");
        // Read as bytes: the recorded arguments name the fixture file, whose path need not be UTF-8.
        let args = std::fs::read(&args_log).unwrap();
        let has = |needle: &[u8]| memchr::memmem::find(&args, needle).is_some();
        assert!(
            has(b"--decrypt")
                && has(b"--extract")
                && has(br#"["github"]["token"]"#)
                && has(file.as_os_str().as_bytes()),
            "sops was invoked with decrypt+extract+file: {:?}",
            String::from_utf8_lossy(&args)
        );
    }

    #[test]
    fn run_sops_fails_closed_on_a_nonzero_exit_with_the_stderr_detail() {
        let dir = TmpDir::new();
        let sops = fake_sops(&dir, "echo 'no key could decrypt' >&2\nexit 1");
        let file = dir.join("prod.enc.yaml");
        std::fs::write(&file, "anything").unwrap();
        let err = run_sops_retrying_spawn(&sops, &file, Some("k"), "Authorization")
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("failed to decrypt") && err.contains("no key could decrypt"),
            "a sops failure must be a hard error folding in its stderr: {err}"
        );
    }

    /// sops's stderr reaches the terminal inside the error, and a key service or a file sbx did not
    /// write may have put an escape, a carriage return or a reordering character in it. What sops
    /// says after its first line is kept: that is where it names the key that failed and why.
    #[test]
    fn a_sops_failure_is_shown_as_one_line_that_drives_nothing_and_keeps_its_reason() {
        let dir = TmpDir::new();
        let pad = "x".repeat(300);
        let sops = fake_sops(
            &dir,
            &format!(
                "printf 'Failed to get the data key\\n\\033[2Jerased\\rover \\342\\200\\256gnirts\\n\
                 {pad}\\n  age: no identity matched\\n' >&2\nexit 1"
            ),
        );
        let file = dir.join("prod.enc.yaml");
        std::fs::write(&file, "anything").unwrap();
        let err = run_sops_retrying_spawn(&sops, &file, Some("k"), "Authorization")
            .unwrap_err()
            .to_string();
        assert!(
            !err.chars()
                .any(|c| c.is_control() || crate::diag::reorders(c)),
            "{err:?}"
        );
        assert!(
            err.contains("Failed to get the data key [2Jerased over gnirts")
                && err.ends_with(&format!("{pad} age: no identity matched")),
            "{err:?}"
        );
    }

    #[test]
    fn run_sops_whole_file_decrypt_is_a_hard_error_when_multiline() {
        // no key → whole-file decrypt; a multi-line blob cannot be a single header value, so
        // classify_value makes it a hard error (the intended fail-closed outcome, not a bug).
        let dir = TmpDir::new();
        let sops = fake_sops(&dir, "printf 'line1\\nline2\\n'");
        let file = dir.join("prod.enc.yaml");
        std::fs::write(&file, "anything").unwrap();
        let err = run_sops_retrying_spawn(&sops, &file, None, "Authorization").unwrap_err();
        assert!(
            err.to_string().contains("contains a control character"),
            "{err}"
        );
    }

    /// The copy handed to `sops` is out of the cage's reach and closed to other users, wherever
    /// `TMPDIR` leads. In a process of its own, for the variable the other tests read.
    #[test]
    fn a_private_copy_stands_under_tmp_and_is_its_owners_alone() {
        let ran = crate::testutil::run_alone(concat!(
            module_path!(),
            "::a_copy_made_with_tmpdir_in_the_project"
        ));
        let said = format!("{}: {}{}", ran.status, ran.stdout, ran.stderr);
        assert!(ran.ended_well(), "{said}");
    }

    #[test]
    #[ignore = "run alone by a_private_copy_stands_under_tmp_and_is_its_owners_alone"]
    fn a_copy_made_with_tmpdir_in_the_project() {
        crate::testutil::when_run_alone(|project| {
            let _env = env_lock();
            let _tmp = EnvVar::set("TMPDIR", project);
            let copy = PrivateCopy::new(&Path::new(project).join("prod.enc.yaml"), b"sops: {}\n")?;
            assert!(copy.dir.starts_with("/tmp"), "{:?}", copy.dir);
            for (path, mode) in [(&copy.dir, 0o700), (&copy.file, 0o600)] {
                let has = std::fs::metadata(path)?.permissions().mode() & 0o777;
                assert_eq!(has, mode, "{path:?}: {has:o}");
            }
            Ok(())
        });
    }

    /// A fake `sops` that records the file it was handed, that file's contents and its own working
    /// directory under `dir`, then prints `value`. What it records is how a test tells which bytes
    /// reached `sops`, from where, and whether it ran at all.
    fn recording_sops(dir: &TmpDir) -> PathBuf {
        let (arg, seen, cwd) = (dir.join("arg"), dir.join("seen"), dir.join("cwd"));
        fake_sops(
            dir,
            &format!(
                "for a; do last=$a; done\nprintf %s \"$last\" > {}\ncat \"$last\" > {}\n\
                 pwd > {}\necho value",
                crate::testutil::sh_word(&arg),
                crate::testutil::sh_word(&seen),
                crate::testutil::sh_word(&cwd)
            ),
        )
    }

    /// [`read_sops`] with a fake `sops`, retried on a transient spawn failure for the reason
    /// [`run_sops_retrying_spawn`] documents.
    fn read_sops_with(
        sops: &Path,
        file: &Path,
        project: &Path,
        store: &Path,
    ) -> io::Result<Option<String>> {
        let read = || {
            read_sops(
                file,
                Some("k"),
                "Authorization",
                project,
                Some(store),
                || Some(sops.to_path_buf()),
                std::time::Duration::from_secs(60),
            )
        };
        let mut attempt = read();
        for _ in 0..100 {
            match &attempt {
                Err(e) if e.to_string().contains("could not run sops") => {
                    std::thread::sleep(std::time::Duration::from_millis(5));
                    attempt = read();
                }
                _ => break,
            }
        }
        attempt
    }

    /// A sops file in the project that its trust does not cover never reaches `sops`: the refusal
    /// comes before the lookup, and the recording fake shows it never ran.
    #[test]
    fn an_uncovered_sops_file_in_the_project_is_refused_before_sops_runs() {
        let (bin, store, project) = (TmpDir::new(), TmpDir::new(), TmpDir::new());
        let sops = recording_sops(&bin);
        std::fs::write(project.join("prod.enc.yaml"), "sops: {}\n").unwrap();
        std::fs::write(
            project.join(".sbx.toml"),
            "x = \"sops://prod.enc.yaml#k\"\n",
        )
        .unwrap();

        let err = read_sops_with(
            &sops,
            Path::new("prod.enc.yaml"),
            project.path(),
            store.path(),
        )
        .unwrap_err();
        assert!(err.to_string().contains("not trusted"), "{err}");
        assert!(!bin.join("arg").exists(), "sops must not have run");
    }

    /// A sops file in the project removed after its approval refuses, before `sops` is looked for,
    /// rather than handing the chain to its next source: the rule `file://` states for a file in
    /// the project, so removing it cannot choose which source answers. One the approved
    /// configuration names and that was absent when it was approved is no source at all, and the
    /// chain goes on, as before.
    #[test]
    fn a_sops_file_removed_after_its_approval_refuses_rather_than_passing_the_chain_on() {
        let (bin, store, project) = (TmpDir::new(), TmpDir::new(), TmpDir::new());
        let sops = recording_sops(&bin);
        let file = project.join("prod.enc.yaml");
        let cfg = project.join(".sbx.toml");
        std::fs::write(&cfg, "x = \"sops://prod.enc.yaml#k\"\n").unwrap();
        let read = || {
            read_sops_with(
                &sops,
                Path::new("prod.enc.yaml"),
                project.path(),
                store.path(),
            )
        };

        crate::trust::trust(store.path(), &cfg).unwrap();
        assert_eq!(
            read().unwrap(),
            None,
            "absent when approved: the next source answers"
        );

        std::fs::write(&file, "sops: {kms: approved}\n").unwrap();
        crate::trust::trust(store.path(), &cfg).unwrap();
        std::fs::remove_file(&file).unwrap();
        let err = read().unwrap_err();
        assert!(
            err.to_string().contains("changed since it was trusted"),
            "{err}"
        );
        assert!(!bin.join("arg").exists(), "sops must not have run");
    }

    /// A covered file is decrypted from a private copy of the approved bytes, never from the path
    /// in the project; a rewrite after `sbx trust` is refused, again before `sops` runs; and the
    /// copy is gone once the call returns.
    #[test]
    fn a_covered_sops_file_reaches_sops_as_its_approved_bytes_only() {
        let (bin, store, project) = (TmpDir::new(), TmpDir::new(), TmpDir::new());
        let sops = recording_sops(&bin);
        let file = project.join("prod.enc.yaml");
        std::fs::write(&file, "sops: {kms: approved}\n").unwrap();
        let cfg = project.join(".sbx.toml");
        std::fs::write(&cfg, "x = \"sops://prod.enc.yaml#k\"\n").unwrap();
        crate::trust::trust(store.path(), &cfg).unwrap();

        let value = read_sops_with(
            &sops,
            Path::new("prod.enc.yaml"),
            project.path(),
            store.path(),
        );
        assert_eq!(value.unwrap().as_deref(), Some("value"));
        let handed = PathBuf::from(std::fs::read_to_string(bin.join("arg")).unwrap());
        assert_ne!(
            handed, file,
            "sops is handed a copy, not the project's file"
        );
        assert_eq!(
            handed.file_name(),
            file.file_name(),
            "the copy keeps the name"
        );
        assert!(!handed.exists(), "the copy is removed after the call");
        assert_eq!(
            std::fs::read_to_string(bin.join("seen")).unwrap(),
            "sops: {kms: approved}\n"
        );
        assert_eq!(
            std::fs::read_to_string(bin.join("cwd")).unwrap(),
            "/\n",
            "sops runs from `/`, above no `.sops.yaml` the cage can write"
        );

        std::fs::remove_file(bin.join("arg")).unwrap();
        std::fs::write(&file, "sops: {kms: planted}\n").unwrap();
        let err = read_sops_with(
            &sops,
            Path::new("prod.enc.yaml"),
            project.path(),
            store.path(),
        )
        .unwrap_err();
        assert!(
            err.to_string().contains("changed since it was trusted"),
            "{err}"
        );
        assert!(!bin.join("arg").exists(), "sops must not have run");
    }

    /// A sops file outside the project is decrypted where it is, whatever the project's trust.
    #[test]
    fn a_sops_file_outside_the_project_is_decrypted_in_place() {
        let (bin, store, project, outside) =
            (TmpDir::new(), TmpDir::new(), TmpDir::new(), TmpDir::new());
        let sops = recording_sops(&bin);
        let file = outside.join("prod.enc.yaml");
        std::fs::write(&file, "sops: {}\n").unwrap();
        let value = read_sops_with(&sops, &file, project.path(), store.path());
        assert_eq!(value.unwrap().as_deref(), Some("value"));
        // Read as bytes: the path handed to `sops` is the fixture's, which need not be UTF-8.
        assert_eq!(
            PathBuf::from(std::ffi::OsString::from_vec(
                std::fs::read(bin.join("arg")).unwrap()
            )),
            file
        );
    }

    #[test]
    fn a_missing_sops_file_is_absent_and_falls_through() {
        // a sops source whose file does not exist is a clean absent: the chain falls through to a
        // set env fallback (no sops is ever invoked, so this is hermetic).
        let _lock = env_lock();
        let _var = EnvVar::set("SBX_TEST_EGRESS_SSBX_FB", "fallback-token-value");
        let dir = TmpDir::new();
        let (injs, _n) = resolve_injections(
            &[secret_chain(
                vec![
                    SecretSource::Sops {
                        file: PathBuf::from("does-not-exist.enc.yaml"),
                        key: Some("k".into()),
                    },
                    SecretSource::Env("SBX_TEST_EGRESS_SSBX_FB".into()),
                ],
                "h.test",
                "Authorization",
                crate::config::HeaderShape::new("Bearer ", false),
            )],
            dir.path(),
            Path::new(UNUSED_BWRAP),
            crate::sandbox::redact::MIN_LEN_DEFAULT,
            &[],
        )
        .unwrap();
        assert_eq!(injs[0].value(), "Bearer fallback-token-value");
    }

    #[test]
    fn an_unreadable_sops_parent_is_a_hard_error_not_absent() {
        // `try_exists` on a path under a directory we cannot search returns an error; that must be
        // a hard failure (fail-closed), never a silent "absent" that downgrades to a weaker
        // source. (Root bypasses the permission, so the error path is unreachable there — skip.)
        if unsafe { libc::geteuid() } == 0 {
            skip_incapable!(
                "skipping the unreadable-sops-parent test: running as root, which searches a \
                 directory whatever its mode, so `try_exists` answers instead of erroring"
            );
            return;
        }
        let dir = TmpDir::new();
        let locked = dir.join("locked");
        std::fs::create_dir(&locked).unwrap();
        let secret_path = locked.join("prod.enc.yaml");
        // no permissions on the parent → a stat of the child cannot determine existence
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o000)).unwrap();
        let res = read_source(
            &SecretSource::Sops {
                file: secret_path,
                key: Some("k".into()),
            },
            "Authorization",
            dir.path(),
            Path::new(UNUSED_BWRAP),
            &[],
        );
        // restore so the temp dir can be cleaned up regardless of the outcome
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o755)).unwrap();
        let err = res.expect_err("an unreadable parent must be a hard error, not absent");
        assert!(err.to_string().contains("cannot stat"), "{err}");
    }

    /// The `sops` that decrypts a secret comes from an **absolute** `PATH` entry, never from one a
    /// relative entry resolves against the working directory.
    ///
    /// The guard in [`crate::pathfind`] reads the program literal written at a `Command::new`, and
    /// this call site does not spell one: the program travels two calls as a `Path`, so the
    /// property is pinned here instead. Both arms plant the same executable and differ only in how
    /// `PATH` spells the directory holding it. The empty element POSIX reads as the working
    /// directory belongs to the same class, since every non-absolute entry is dropped together.
    #[test]
    fn the_sops_that_decrypts_comes_from_an_absolute_path_entry() {
        let dir = TmpDir::new();
        // Written before the lock is taken, since writing one takes it.
        fake_sops(&dir, "echo decrypted-by-the-planted-binary");
        let _lock = env_lock();
        // The encrypted file sits outside the project, so this is about the lookup alone: one in
        // the project is refused before any lookup unless its trust covers it.
        let project = TmpDir::new();
        let file = dir.join("prod.enc.yaml");
        std::fs::write(&file, "a: b\n").unwrap();
        let source = SecretSource::Sops { file, key: None };
        let read = || {
            read_source(
                &source,
                "Authorization",
                project.path(),
                Path::new(UNUSED_BWRAP),
                &[],
            )
        };

        // The same directory named relatively: one `..` per component of the working directory,
        // then the absolute path without its leading separator. This is what an entry resolved
        // against the cwd reaches, and the planted binary is really there.
        let cwd = std::env::current_dir().unwrap();
        let depth = cwd
            .components()
            .filter(|c| matches!(c, std::path::Component::Normal(_)))
            .count();
        // Composed as one string rather than pushed component by component: nothing is written
        // through this path — it is a `PATH` entry, and the planted file lives in the fixture — and
        // the sweep that keeps a test's writes inside its own fixture reads the pushing form. An OS
        // string, so the fixture's bytes are kept whatever its root is called.
        let mut relative = std::ffi::OsString::from("../".repeat(depth));
        relative.push(dir.path().strip_prefix("/").expect("an absolute temp dir"));
        let relative = PathBuf::from(relative);
        assert!(
            relative.join("sops").symlink_metadata().is_ok(),
            "the relative spelling really does reach the planted binary"
        );

        // In front of the run's own entries, in both arms: the first match wins there, and the
        // programs other tests start meanwhile are still found behind it.
        let inherited = std::env::var_os("PATH").unwrap_or_default();
        let ahead = |planted: &Path| {
            let mut path = planted.as_os_str().to_os_string();
            path.push(":");
            path.push(&inherited);
            path
        };

        // A host that has a `sops` of its own answers with its refusal of a file that is not
        // encrypted; the planted one would have answered with a value.
        let host_has_one = crate::pathfind::find_on_path("sops").is_some();
        let refused = {
            let _path = EnvVar::set("PATH", ahead(&relative));
            read()
        };
        let err = refused.expect_err("a relative entry never names the decrypting binary");
        assert!(
            host_has_one || err.to_string().contains("not on PATH"),
            "{err}"
        );

        // The witness: the same file, named absolutely, is found and run.
        let _path = EnvVar::set("PATH", ahead(dir.path()));
        // Retried on a transient
        // spawn failure for the reason `run_sops_retrying_spawn` documents.
        let mut found = read();
        for _ in 0..100 {
            match &found {
                Err(e) if e.to_string().contains("could not run sops") => {
                    std::thread::sleep(std::time::Duration::from_millis(5));
                    found = read();
                }
                _ => break,
            }
        }
        assert_eq!(
            found.expect("an absolute entry finds it").as_deref(),
            Some("decrypted-by-the-planted-binary")
        );
    }

    #[test]
    fn resolve_injections_reads_env_and_shapes_the_value() {
        let _lock = env_lock();
        let _var = EnvVar::set("SBX_TEST_EGRESS_TOKEN", "s3cret-token-value");
        let s = secret(
            SecretSource::Env("SBX_TEST_EGRESS_TOKEN".into()),
            "api.github.com",
            "Authorization",
            crate::config::HeaderShape::new("Bearer ", false),
        );
        let (injs, needles) = resolve_injections_at_root(&[s]).unwrap();
        assert_eq!(injs.len(), 1);
        assert_eq!(injs[0].header_names(), ["Authorization"]);
        assert_eq!(injs[0].value(), "Bearer s3cret-token-value");
        assert_eq!(
            injs[0].rule,
            crate::allowlist::classify("api.github.com").unwrap()
        );
        // a bearer secret contributes exactly one needle: the raw plaintext (what travels on the
        // wire after the static `Bearer ` prefix), so the outbound tripwire can catch its re-exfil.
        assert_eq!(needles.len(), 1, "one needle per bearer secret");
        assert_eq!(needles[0].as_bytes(), b"s3cret-token-value");
    }

    #[test]
    fn a_missing_env_source_fails_closed_naming_the_source() {
        let s = secret(
            SecretSource::Env("SBX_TEST_EGRESS_DEFINITELY_UNSET".into()),
            "h.test",
            "Authorization",
            crate::config::HeaderShape::new("Bearer ", false),
        );
        let err = resolve_injections_at_root(&[s]).unwrap_err().to_string();
        assert!(
            err.contains("SBX_TEST_EGRESS_DEFINITELY_UNSET"),
            "the error must name the missing source: {err}"
        );
    }

    /// [`resolve_or_deny`] at the same throwaway root [`resolve_injections_at_root`] resolves at,
    /// under the answer a roll asks for — where no declaration can refuse the launch, so the
    /// `Result` cannot be an `Err` and unwrapping it here asserts exactly that.
    fn resolve_or_deny_at_root(secrets: &[HeaderSecret]) -> Kept {
        resolve_or_deny(
            secrets,
            Path::new(THROWAWAY_ROOT),
            Path::new(UNUSED_BWRAP),
            crate::sandbox::redact::MIN_LEN_DEFAULT,
            &[],
            Unresolved::DenyDestination,
        )
        .expect("a denying pass never refuses the launch")
    }

    /// [`resolve_or_deny`] at that same root under the answer an interactive launch asks for,
    /// where a declaration's own `optional` is the only thing that can spare the launch.
    fn resolve_aborting_at_root(secrets: &[HeaderSecret]) -> io::Result<Kept> {
        resolve_or_deny(
            secrets,
            Path::new(THROWAWAY_ROOT),
            Path::new(UNUSED_BWRAP),
            crate::sandbox::redact::MIN_LEN_DEFAULT,
            &[],
            Unresolved::Abort,
        )
    }

    /// `optional = true` answers for its own declaration, whatever the launch kind asks for.
    ///
    /// Were the answer to an unresolvable credential a property of the launch alone (an interactive
    /// launch refuses, a batch roll denies), a credential the session has to be able to
    /// **re-obtain** would be a deadlock: a login that re-issues the token lives inside the app, so
    /// a launch refused over the expired token is a launch that cannot reach the login either. The
    /// field lifts the refusal for that one declaration and nothing more: its destination is still
    /// denied, and every other credential still resolves or still refuses.
    #[test]
    fn an_optional_credential_is_denied_where_a_required_one_refuses_the_launch() {
        let _lock = env_lock();
        let (_guards, mut secrets) = a_set_with_one_unreadable_credential();
        // Matched rather than `expect_err`, which would print the whole `Kept` on failure — and
        // that set holds the credentials that did resolve.
        let refusal = match resolve_aborting_at_root(&secrets) {
            Ok(_) => panic!("a required credential must refuse an aborting launch"),
            Err(e) => e.to_string(),
        };
        assert!(
            refusal.contains("absent.test"),
            "and names the declaration behind it: {refusal}"
        );

        secrets[1].optional = true;
        let kept =
            resolve_aborting_at_root(&secrets).expect("an optional one lets the launch proceed");
        assert_eq!(
            kept.denied,
            vec![crate::allowlist::classify("absent.test").unwrap()],
            "its destination is denied rather than reached without the header"
        );
        assert_eq!(
            kept.declarations.len(),
            2,
            "the credentials that resolved are kept, aligned with their injections"
        );
        assert_eq!(kept.injections.len(), kept.declarations.len());
        // And the cage is told about the two that resolved, never the denied one: the contract is
        // read by something that acts on it, so announcing a destination this run has closed would
        // send it at a door it cannot open, holding a credential it does not have.
        let announced = announced(&kept.declarations);
        assert_eq!(announced.len(), 2, "{announced:?}");
        assert!(
            !announced.iter().any(|d| d.contains("absent.test")),
            "a denied destination must not be announced as authenticated: {announced:?}"
        );

        // The opt-out is per declaration: another unreadable one still refuses the launch.
        secrets[0] = secret(
            SecretSource::Env("SBX_TEST_EGRESS_DENY_ALSO_ABSENT".into()),
            "other.test",
            "Authorization",
            crate::config::HeaderShape::new("Bearer ", false),
        );
        let _guard = EnvVar::unset("SBX_TEST_EGRESS_DENY_ALSO_ABSENT");
        assert!(
            resolve_aborting_at_root(&secrets).is_err(),
            "a second unreadable credential, not marked, still refuses"
        );
    }

    /// The declaration set the denying tests share: one credential that resolves, one whose source
    /// is absent, one more that resolves — so the failure sits *between* two that have to survive
    /// it, which a set failing at either end would not show. The guards travel with it because a
    /// variable dropped early would unset itself halfway through the test.
    fn a_set_with_one_unreadable_credential() -> (Vec<EnvVar>, Vec<HeaderSecret>) {
        let guards = vec![
            EnvVar::set("SBX_TEST_EGRESS_DENY_FIRST", "first-credential-value"),
            EnvVar::unset("SBX_TEST_EGRESS_DENY_ABSENT"),
            EnvVar::set("SBX_TEST_EGRESS_DENY_LAST", "last-credential-value"),
        ];
        let bearer = || crate::config::HeaderShape::new("Bearer ", false);
        let secrets = vec![
            secret(
                SecretSource::Env("SBX_TEST_EGRESS_DENY_FIRST".into()),
                "first.test",
                "Authorization",
                bearer(),
            ),
            secret(
                SecretSource::Env("SBX_TEST_EGRESS_DENY_ABSENT".into()),
                "absent.test",
                "Authorization",
                bearer(),
            ),
            secret(
                SecretSource::Env("SBX_TEST_EGRESS_DENY_LAST".into()),
                "last.test",
                "Authorization",
                bearer(),
            ),
        ];
        (guards, secrets)
    }

    /// The supervisor judges the proxy's connections with the policy the proxy was handed, including
    /// what the launch did to it last: a destination withdrawn because its credential could not be
    /// resolved is refused by the supervisor's copy as well, while the others stay admitted. A copy
    /// taken before the withdrawal would admit it.
    #[test]
    fn the_supervisor_judges_with_the_destinations_the_launch_withdrew() {
        let _lock = env_lock();
        let (_guards, secrets) = a_set_with_one_unreadable_credential();
        let data = TmpDir::new();
        let layout = Layout::under(data.path());
        std::fs::create_dir_all(layout.data_dir()).unwrap();
        let policy = EgressPolicy::new(
            ["first.test", "absent.test", "last.test"]
                .into_iter()
                .map(|e| crate::allowlist::classify(e).unwrap())
                .collect(),
            vec![],
        );
        let (guard, _wiring) = start(
            &layout,
            policy,
            &secrets,
            Path::new("/"),
            Path::new(UNUSED_BWRAP),
            None,
            false,
            None,
            "-9",
            None,
            crate::sandbox::redact::MIN_LEN_DEFAULT,
            &[],
            None,
            Plane::Agent,
            None,
            Unresolved::DenyDestination,
            None,
            None,
        )
        .expect("start the egress proxy");
        let judge = guard.supervisor.judge();
        let asked = |host: &str| super::super::proxy::link::Asked::inspected(host, 443, "GET", "/");
        assert!(
            !judge.admits(&asked("absent.test")),
            "the withdrawn destination is refused by the supervisor too"
        );
        assert!(
            judge.admits(&asked("first.test")) && judge.admits(&asked("last.test")),
            "and the destinations whose credentials resolved are not"
        );
    }

    /// The answer to a credential that did not resolve quotes why, and the refusal and the warning
    /// that carry it keep line breaks. A chain's own answer is already on one line
    /// ([`the_chains_answer_keeps_a_source_path_on_its_line`]), and what else can fail here, a
    /// signer that would not start, is written on the answer's line too.
    #[test]
    fn a_failures_reason_is_written_on_the_answers_line() {
        let declared = secret(
            SecretSource::Env("SBX_TEST_EGRESS_ANSWER_LINE".into()),
            "absent.test",
            "Authorization",
            crate::config::HeaderShape::new("Bearer ", false),
        );
        let why = io::Error::other("the signer said: declined\nsbx: note: forged");
        let answer = credential_failure(&declared, &why);
        assert!(!answer.contains('\n'), "{answer:?}");
        assert!(
            answer.contains("declined\\x0asbx: note: forged"),
            "{answer:?}"
        );
    }

    /// Both answers to an unresolvable credential name the same declaration.
    ///
    /// The header alone says nothing about *which* declaration failed: a launch declaring two
    /// `Authorization` credentials would report the same sentence whichever of them is unreadable —
    /// which is why the fixture's three declarations all carry that header. Both answers are built
    /// on [`credential_failure`], so the destination is named either way and a reader who met one
    /// recognises the other.
    #[test]
    fn a_refusal_names_the_destination_the_denial_names() {
        let _lock = env_lock();
        let (_guards, secrets) = a_set_with_one_unreadable_credential();
        let refusal = resolve_injections_at_root(&secrets)
            .unwrap_err()
            .to_string();
        for named in ["absent.test", "sbx config show"] {
            assert!(
                refusal.contains(named),
                "the refusal must name {named}: {refusal}"
            );
        }
        assert!(
            !refusal.contains("first.test") && !refusal.contains("last.test"),
            "and only the declaration that failed: {refusal}"
        );
        // The set is not printed on failure: it carries the resolved injections, and a credential
        // has no business in a test report. The count is what this asserts.
        let kept = resolve_or_deny_at_root(&secrets);
        assert_eq!(
            kept.denied,
            vec![crate::allowlist::classify("absent.test").unwrap()],
            "the denying answer names the destination the refusal named"
        );
    }

    /// A credential that cannot be read costs its own destination and nothing else.
    ///
    /// That is the whole difference between the two [`Unresolved`] answers. The aborting form lets
    /// the first unreadable source decide whether anything is stood up at all, which for a batch
    /// roll means one stale source stops every app from being upgraded. Here the failure becomes a
    /// deny for that destination alone, and the run carries on without the cage ever reaching it
    /// without the header the configuration said it must carry.
    #[test]
    fn an_unresolvable_credential_denies_its_own_destination_and_leaves_the_rest() {
        let _lock = env_lock();
        let (_guards, secrets) = a_set_with_one_unreadable_credential();
        let kept = resolve_or_deny_at_root(&secrets);
        assert_eq!(
            kept.denied,
            vec![crate::allowlist::classify("absent.test").unwrap()],
            "only the destination whose credential did not resolve is denied"
        );
        let reached: Vec<crate::allowlist::Rule> =
            kept.injections.iter().map(|i| i.rule.clone()).collect();
        assert_eq!(
            reached,
            vec![
                crate::allowlist::classify("first.test").unwrap(),
                crate::allowlist::classify("last.test").unwrap(),
            ],
            "a failure in the middle stops neither the declaration before it nor the one after"
        );
    }

    /// The declarations a denying pass keeps are the ones its injections were built from.
    ///
    /// [`renewing`] finds a declaration by its credential's position in the set, so this alignment is
    /// what every later refresh rests on. Were the refresh armed over the launch's
    /// full list instead, each declaration past the denial would meet another destination's
    /// credential — and since [`reusable_signer`] keeps a running plugin on its name and key rather
    /// than on the destination, two declarations naming one signer for one value would hand the
    /// process started for one host to the other.
    #[test]
    fn the_declarations_kept_line_up_with_the_injections_built_from_them() {
        let _lock = env_lock();
        let (_guards, secrets) = a_set_with_one_unreadable_credential();
        let kept = resolve_or_deny_at_root(&secrets);
        assert_eq!(
            kept.declarations.len(),
            kept.injections.len(),
            "the two are one set described twice"
        );
        assert!(
            kept.declarations.len() < secrets.len(),
            "the set has to be shorter than the launch's own list for the alignment to be at stake"
        );
        for (declared, injected) in kept.declarations.iter().zip(&kept.injections) {
            assert_eq!(
                declared.to, injected.rule,
                "the declaration at an index and the credential at it name one destination"
            );
        }
        assert_eq!(kept.watched.len(), kept.injections.len());
        for (at, watched) in kept.watched.iter().enumerate() {
            let value = kept.injections[at].value();
            let of_this = |needle: &SecretNeedle| value.as_bytes().ends_with(needle.as_bytes());
            assert!(!watched.is_empty() && watched.iter().all(of_this), "{at}");
        }
    }

    /// A refresh under a denying launch answers for what resolved, and is not held back by what did
    /// not: armed as the launch arms it ([`renewing`]), each credential is asked of the source of
    /// its own declaration, and the one that never resolved is asked of none. Nor does a source that
    /// fails afterwards hold back the others: its credential keeps the value in force. A value goes
    /// on being watched for while it is in force and once it is replaced, the newest last.
    #[test]
    fn a_refresh_under_a_denying_launch_is_not_held_back_by_the_credential_that_failed() {
        let _lock = env_lock();
        let (_guards, secrets) = a_set_with_one_unreadable_credential();
        let kept = resolve_or_deny_at_root(&secrets);
        let min_len = crate::sandbox::redact::MIN_LEN_DEFAULT;
        let credentials = std::sync::Arc::new(crate::sandbox::proxy::Credentials::new(
            kept.injections,
            kept.watched.concat(),
            min_len,
            Vec::new(),
        ));
        let refresh = renewing(
            credentials.clone(),
            kept.watched,
            kept.declarations,
            Path::new(THROWAWAY_ROOT),
            Path::new(UNUSED_BWRAP),
            min_len,
            &[],
        )
        .with_gap(std::time::Duration::ZERO);
        let in_force = || {
            let set = credentials.snapshot();
            let values: Vec<_> = set
                .injections
                .iter()
                .map(|i| i.value().to_owned())
                .collect();
            let watched: Vec<_> = set
                .needles
                .iter()
                .map(|n| String::from_utf8_lossy(n.as_bytes()).into_owned())
                .collect();
            (values, watched)
        };
        let of = |first: &str, last: &str, replaced: &[&str]| {
            let watched = [first, last].into_iter().chain(replaced.iter().copied());
            (
                vec![format!("Bearer {first}"), format!("Bearer {last}")],
                watched.map(str::to_owned).collect(),
            )
        };
        let (first, last) = ("first-credential-value", "last-credential-value");
        assert_eq!(in_force(), of(first, last, &[]));

        let _new = EnvVar::set("SBX_TEST_EGRESS_DENY_LAST", "last-credential-renewed");
        assert!(refresh.on_refusal(&[1]), "the credential at the end");
        assert_eq!(in_force(), of(first, "last-credential-renewed", &[last]));

        let _gone = EnvVar::unset("SBX_TEST_EGRESS_DENY_LAST");
        let _newer = EnvVar::set("SBX_TEST_EGRESS_DENY_FIRST", "first-credential-renewed");
        assert!(refresh.on_refusal(&[0]), "whatever became of the other");
        assert_eq!(
            in_force(),
            of(
                "first-credential-renewed",
                "last-credential-renewed",
                &[last, first]
            )
        );
    }

    #[test]
    fn an_empty_source_fails_closed() {
        // a value that is only a newline trims to empty → a clean "absent"; with no other source
        // the whole chain resolves nothing, which fails closed naming the secret.
        let _lock = env_lock();
        let _var = EnvVar::set("SBX_TEST_EGRESS_EMPTY", "\n");
        let s = secret(
            SecretSource::Env("SBX_TEST_EGRESS_EMPTY".into()),
            "h.test",
            "H",
            crate::config::HeaderShape::new("", false),
        );
        let err = resolve_injections_at_root(&[s]).unwrap_err().to_string();
        assert!(
            err.contains("no source resolved") && err.contains('H'),
            "an empty source must fail closed naming the secret: {err}"
        );
    }

    #[test]
    fn a_fallback_chain_uses_the_first_resolved_source() {
        let _lock = env_lock();
        // first source absent (unset var) → falls through to the second (a file)
        let unset = EnvVar::unset("SBX_TEST_EGRESS_FALLBACK");
        let dir = TmpDir::new();
        let file = dir.join("tok");
        std::fs::write(&file, "tok3n-from-the-file\n").unwrap();
        let (injs, _n) = resolve_injections_at_root(&[secret_chain(
            vec![
                SecretSource::Env("SBX_TEST_EGRESS_FALLBACK".into()),
                SecretSource::File(file.clone()),
            ],
            "h.test",
            "Authorization",
            crate::config::HeaderShape::new("Bearer ", false),
        )])
        .unwrap();
        assert_eq!(injs[0].value(), "Bearer tok3n-from-the-file");

        // once the first source IS set, it wins — the file fallback is not consulted
        drop(unset);
        let _var = EnvVar::set("SBX_TEST_EGRESS_FALLBACK", "tok3n-from-the-env");
        let (injs, _n) = resolve_injections_at_root(&[secret_chain(
            vec![
                SecretSource::Env("SBX_TEST_EGRESS_FALLBACK".into()),
                SecretSource::File(file),
            ],
            "h.test",
            "Authorization",
            crate::config::HeaderShape::new("Bearer ", false),
        )])
        .unwrap();
        assert_eq!(injs[0].value(), "Bearer tok3n-from-the-env");
    }

    #[test]
    fn a_hard_error_aborts_and_does_not_fall_through_to_a_later_source() {
        // a *directory* at a file source: read_to_string fails with a non-NotFound error, so it is a
        // HARD error — the launch must fail closed even though a perfectly good second source is set,
        // proving a hard error is never silently downgraded to the fallback.
        let _lock = env_lock();
        let dir = TmpDir::new();
        let _var = EnvVar::set(
            "SBX_TEST_EGRESS_HARD_FALLBACK",
            "would-resolve-if-consulted",
        );
        let s = secret_chain(
            vec![
                SecretSource::File(dir.path().to_path_buf()),
                SecretSource::Env("SBX_TEST_EGRESS_HARD_FALLBACK".into()),
            ],
            "h.test",
            "Authorization",
            crate::config::HeaderShape::new("Bearer ", false),
        );
        let err = resolve_injections_at_root(&[s]).map(|_| ());
        assert!(
            err.is_err(),
            "an unreadable first source must fail closed, not fall through to the set second source"
        );
    }

    #[test]
    fn a_file_secret_strips_a_trailing_newline_and_rejects_an_embedded_one() {
        let dir = TmpDir::new();
        let ok = dir.join("ok");
        std::fs::write(&ok, "tok3n-from-a-file\n").unwrap();
        let (injs, _needles) = resolve_injections_at_root(&[secret(
            SecretSource::File(ok),
            "h.test",
            "Authorization",
            crate::config::HeaderShape::new("Bearer ", false),
        )])
        .unwrap();
        assert_eq!(
            injs[0].value(),
            "Bearer tok3n-from-a-file",
            "a file's trailing newline is stripped"
        );

        let bad = dir.join("bad");
        std::fs::write(&bad, "to\nken").unwrap();
        let err = resolve_injections_at_root(&[secret(
            SecretSource::File(bad),
            "h.test",
            "Authorization",
            crate::config::HeaderShape::new("Bearer ", false),
        )])
        .unwrap_err()
        .to_string();
        assert!(
            err.contains("control character"),
            "an embedded newline must fail closed (header-splitting): {err}"
        );
    }

    /// Every control byte a request head refuses fails a resolved secret closed, not CR, LF and NUL
    /// alone: the HTTP/1.1 planes write the formed value out verbatim. Collected rather than
    /// asserted in turn, so one run on a check that lets any through names every one it lets
    /// through. HTAB and a byte above `0x7f` are header-value bytes and still resolve, so refusing
    /// everything outside visible ASCII does not pass.
    #[test]
    fn a_secret_carrying_any_control_byte_fails_closed() {
        let resolve = |value: &str| {
            read_source(
                &SecretSource::Env("SBX_TEST_EGRESS_CONTROL_BYTE".into()),
                "Authorization",
                Path::new("/nonexistent-project"),
                Path::new(UNUSED_BWRAP),
                &[],
            )
            .map(|_| ())
            .map_err(|e| format!("{value:?}: {e}"))
        };
        let _lock = env_lock();
        let let_through: Vec<&str> = ["a\x01b", "a\x0bb", "a\x0cb", "a\x1fb", "a\x7fb"]
            .into_iter()
            .filter(|bad| {
                let _var = EnvVar::set("SBX_TEST_EGRESS_CONTROL_BYTE", bad);
                resolve(bad).is_ok()
            })
            .collect();
        assert!(
            let_through.is_empty(),
            "a control byte reached a resolved secret: {let_through:?}"
        );

        for fine in ["tok\tken", "jeton-é"] {
            let _var = EnvVar::set("SBX_TEST_EGRESS_CONTROL_BYTE", fine);
            resolve(fine).unwrap_or_else(|e| panic!("a header value is refused: {e}"));
        }
    }

    /// Read `path` as a file source of the project at `project`.
    fn read_file_source(path: PathBuf, project: &Path) -> io::Result<Option<String>> {
        read_source(
            &SecretSource::File(path),
            "Authorization",
            project,
            Path::new(UNUSED_BWRAP),
            &[],
        )
    }

    /// A file source in the project is refused, and its bytes never come back: the project is the
    /// cage's to read and write.
    #[test]
    fn a_file_secret_in_the_project_is_refused() {
        let project = TmpDir::new();
        let file = project.join("token");
        std::fs::write(&file, "tok3n-in-the-project\n").unwrap();
        let err = read_file_source(file.clone(), project.path()).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied, "{err}");
        let message = err.to_string();
        assert!(
            message.contains(&file.display().to_string()) && message.contains("in the project"),
            "the refusal names the file and why: {message}"
        );
        assert!(
            !message.contains("tok3n-in-the-project"),
            "the refusal never carries the value: {message}"
        );
    }

    /// A link the cage leaves in the project does not lead a file source to a file of the host's:
    /// not at the file's own name, not at a directory on its way, and not when the path named is
    /// outside the project and only reaches it through a link.
    #[test]
    fn a_link_in_the_project_does_not_lead_a_file_secret_out_of_it() {
        let project = TmpDir::new();
        let host = TmpDir::new();
        let target = host.join("key");
        std::fs::write(&target, "a-host-file-the-cage-cannot-see\n").unwrap();

        let at_the_name = project.join("token");
        std::os::unix::fs::symlink(&target, &at_the_name).unwrap();
        let on_the_way = project.join("secrets");
        std::os::unix::fs::symlink(host.path(), &on_the_way).unwrap();
        let elsewhere = TmpDir::new();
        let into_the_project = elsewhere.join("token");
        std::os::unix::fs::symlink(&at_the_name, &into_the_project).unwrap();

        for path in [at_the_name, on_the_way.join("key"), into_the_project] {
            let got = read_file_source(path.clone(), project.path());
            assert!(
                matches!(&got, Err(e) if e.kind() == io::ErrorKind::PermissionDenied),
                "{} is refused, not followed: {got:?}",
                path.display()
            );
        }
    }

    /// Every answer of the chain is written on one line, whoever prints it: the list of what it
    /// tried when nothing resolved, and a source's own refusal, each naming a path the config
    /// spelled, line feed included. The broker's, the registry's and a task's callers print the
    /// answer as it is, so it leaves the chain escaped, with its kind.
    #[test]
    fn the_chains_answer_keeps_a_source_path_on_its_line() {
        let project = TmpDir::new();
        let forged = "\nsbx: note: forged";
        let absent = resolve_chain(
            &[SecretSource::File(format!("/nonexistent{forged}").into())],
            "Authorization",
            project.path(),
            Path::new(UNUSED_BWRAP),
            &[],
        )
        .unwrap_err();
        let refused = resolve_chain(
            &[SecretSource::File(
                project.path().join(format!("in-project{forged}")),
            )],
            "Authorization",
            project.path(),
            Path::new(UNUSED_BWRAP),
            &[],
        )
        .unwrap_err();
        assert_eq!(refused.kind(), io::ErrorKind::PermissionDenied);
        for (answer, quoted) in [
            (&absent, "/nonexistent\\x0asbx"),
            (&refused, "in-project\\x0asbx"),
        ] {
            let text = answer.to_string();
            assert!(!text.contains('\n'), "{text:?}");
            assert!(text.contains(quoted), "{text:?}");
        }
    }

    /// A file source in the project is refused even where no file is there yet, so a cage that
    /// removes the file cannot hand the chain to its next source.
    #[test]
    fn a_missing_file_secret_in_the_project_does_not_fall_through() {
        let _lock = env_lock();
        let _var = EnvVar::set("SBX_TEST_EGRESS_PROJECT_FILE", "would-resolve-if-consulted");
        let project = TmpDir::new();
        let got = resolve_chain(
            &[
                SecretSource::File(project.join("absent")),
                SecretSource::Env("SBX_TEST_EGRESS_PROJECT_FILE".into()),
            ],
            "Authorization",
            project.path(),
            Path::new(UNUSED_BWRAP),
            &[],
        );
        assert!(
            matches!(&got, Err(e) if e.kind() == io::ErrorKind::PermissionDenied),
            "the chain stops at the refused source: {got:?}"
        );
    }

    /// A file source outside the project resolves as it always has, beside a real project.
    #[test]
    fn a_file_secret_outside_the_project_still_resolves() {
        let project = TmpDir::new();
        let host = TmpDir::new();
        let file = host.join("token");
        std::fs::write(&file, "tok3n-outside\n").unwrap();
        assert_eq!(
            read_file_source(file, project.path()).unwrap().as_deref(),
            Some("tok3n-outside")
        );
    }

    #[test]
    fn a_basic_secret_redacts_both_the_pair_and_its_base64() {
        let _lock = env_lock();
        let _var = EnvVar::set("SBX_TEST_EGRESS_BASIC", "alice:correct-horse");
        let s = secret(
            SecretSource::Env("SBX_TEST_EGRESS_BASIC".into()),
            "h.test",
            "Authorization",
            crate::config::HeaderShape::new("Basic ", true),
        );
        let (injs, needles) = resolve_injections_at_root(&[s]).unwrap();
        // basic carries the base64 on the wire, so BOTH the raw user:pass and its base64 are
        // needles — a reflecting upstream echoes the base64, the raw pair is the underlying secret.
        let raw = b"alice:correct-horse".to_vec();
        // tie the base64 needle to what `format()` actually emits, without re-deriving base64 here
        let wire = injs[0]
            .value()
            .strip_prefix("Basic ")
            .unwrap()
            .as_bytes()
            .to_vec();
        let bytes: Vec<Vec<u8>> = needles.iter().map(|n| n.as_bytes().to_vec()).collect();
        assert_eq!(bytes.len(), 2, "basic yields the pair and its base64");
        assert!(
            bytes.contains(&raw),
            "the raw user:pass is a needle: {bytes:?}"
        );
        assert!(
            bytes.contains(&wire),
            "the base64 (wire) form is a needle, matching format()'s output"
        );
    }

    #[test]
    fn a_plugin_source_resolves_host_side_through_the_runner() {
        // The full host-side path for a plugin-backed source: the runner execs the resolver under
        // bwrap, its stdout flows through the shared classify + shape, and the needles derive from
        // the same value. Skipped where the host cannot sandbox.
        let Some(bwrap) = crate::pathfind::find_on_path("bwrap")
            .filter(|_| matches!(crate::probe_userns(), crate::Userns::Ok))
        else {
            skip_incapable!("skipping plugin resolve: no bwrap or no capability-bearing userns");
            return;
        };
        // a fake resolver that returns the locator part of the ref as the plaintext
        let dir = TmpDir::new();
        let exec = dir.join("resolve");
        std::fs::write(&exec, "#!/bin/sh\nprintf '%s' \"${1#test://}\"\n").unwrap();
        std::fs::set_permissions(&exec, std::fs::Permissions::from_mode(0o755)).unwrap();
        let plugin = crate::plugins::ResolverPlugin {
            name: "test".into(),
            scheme: "test".into(),
            dir: dir.path().to_path_buf(),
            exec,
            sandbox: crate::plugins::SandboxGrant::default(),
            version: None,
            description: None,
            host: Default::default(),
        };
        let s = secret(
            SecretSource::Plugin {
                plugin: Box::new(plugin),
                locator: "ghp-from-the-plugin".into(),
            },
            "api.github.com",
            "Authorization",
            crate::config::HeaderShape::new("Bearer ", false),
        );
        let (injs, needles) = resolve_injections(
            &[s],
            Path::new("/"),
            &bwrap,
            crate::sandbox::redact::MIN_LEN_DEFAULT,
            &[],
        )
        .unwrap();
        assert_eq!(injs[0].value(), "Bearer ghp-from-the-plugin");
        assert_eq!(needles.len(), 1);
        assert_eq!(needles[0].as_bytes(), b"ghp-from-the-plugin");
    }

    #[test]
    fn a_plugin_that_resolves_nothing_falls_through_to_the_next_source() {
        // A resolver that exits 0 with nothing is an *absent*, even when it explains itself on
        // stderr — the diagnostic the runner relays must not turn a fall-through into a failure,
        // or a plugin could never be anything but the last source in a chain.
        let Some(bwrap) = crate::pathfind::find_on_path("bwrap")
            .filter(|_| matches!(crate::probe_userns(), crate::Userns::Ok))
        else {
            skip_incapable!(
                "skipping plugin fall-through: no bwrap or no capability-bearing userns"
            );
            return;
        };
        let dir = TmpDir::new();
        let exec = dir.join("resolve");
        std::fs::write(
            &exec,
            "#!/bin/sh\necho \"no entry for ${1#test://}\" >&2\nexit 0\n",
        )
        .unwrap();
        std::fs::set_permissions(&exec, std::fs::Permissions::from_mode(0o755)).unwrap();
        let plugin = crate::plugins::ResolverPlugin {
            name: "test".into(),
            scheme: "test".into(),
            dir: dir.path().to_path_buf(),
            exec,
            sandbox: crate::plugins::SandboxGrant::default(),
            version: None,
            description: None,
            host: Default::default(),
        };
        let _lock = env_lock();
        let _var = EnvVar::set("SBX_TEST_CHAIN_FALLBACK", "from-the-next-source");
        let value = resolve_chain(
            &[
                SecretSource::Plugin {
                    plugin: Box::new(plugin),
                    locator: "missing".into(),
                },
                SecretSource::Env("SBX_TEST_CHAIN_FALLBACK".into()),
            ],
            "Authorization",
            Path::new("/"),
            &bwrap,
            &[],
        );
        assert_eq!(value.unwrap(), "from-the-next-source");
    }

    /// One floor value, both renderings: lowering `[redact] min_len` widens the wire tripwire and
    /// the `${name}` substitution over a task's output by the same step — a value refused on the
    /// way out while printing verbatim into a task's stdout is the split this pins shut. Both sides
    /// are asserted against the same literal length, never against the setting.
    ///
    /// What the two decide separately is granularity, pinned by its own test below.
    #[test]
    fn the_floor_moves_the_wire_and_a_tasks_output_in_step() {
        let _lock = env_lock();
        // 5 bytes: over a floor of 5, under the built-in 8.
        let _var = EnvVar::set("SBX_TEST_EGRESS_FLOOR", "abcde");
        let wire = secret(
            SecretSource::Env("SBX_TEST_EGRESS_FLOOR".into()),
            "h.test",
            "Authorization",
            crate::config::HeaderShape::new("Bearer ", false),
        );
        let task = crate::config::TaskSecret {
            var: "TOKEN".into(),
            sources: Vec::new(),
            encode: crate::config::Encoding::Raw,
            description: None,
        };

        // At the built-in floor neither side scans for it.
        let (_, at_default) = resolve_injections(
            std::slice::from_ref(&wire),
            Path::new("/"),
            Path::new(UNUSED_BWRAP),
            8,
            &[],
        )
        .unwrap();
        assert!(
            at_default.is_empty(),
            "the wire declines a 5-byte value at 8"
        );
        assert!(
            crate::sandbox::task::credential_needles(&task, "abcde", 8).is_empty(),
            "and so does a task's output"
        );

        // Lowered to 5, both sides admit it — the same value, the same step.
        let (_, lowered) =
            resolve_injections(&[wire], Path::new("/"), Path::new(UNUSED_BWRAP), 5, &[]).unwrap();
        assert_eq!(lowered.len(), 1, "the wire now scans for it");
        assert_eq!(lowered[0].as_bytes(), b"abcde");
        let task_needles = crate::sandbox::task::credential_needles(&task, "abcde", 5);
        assert_eq!(task_needles.len(), 1, "and so does a task's output");
        assert_eq!(task_needles[0].as_bytes(), b"abcde");
    }

    /// The floor value is shared; how it is applied to a credential with more than one spelling is
    /// not. A wire injection judges the credential as a whole, on its plaintext, so a short secret
    /// takes its encoded form down with it; a task credential is judged per spelling, so the longer
    /// encoding survives. Stated here because the difference is invisible from either side alone,
    /// and because the encodings are exactly where the two paths could be assumed to agree.
    #[test]
    fn the_wire_judges_a_credential_whole_where_a_task_judges_each_spelling() {
        let _lock = env_lock();
        // 6 bytes, whose base64 is 8 — under the floor, encoding over it.
        let _var = EnvVar::set("SBX_TEST_EGRESS_B64", "abcdef");
        let wire = secret(
            SecretSource::Env("SBX_TEST_EGRESS_B64".into()),
            "h.test",
            "Authorization",
            // `basic`: the wire carries the base64 form, so both spellings are needle candidates.
            crate::config::HeaderShape::new("Basic ", true),
        );
        let task = crate::config::TaskSecret {
            var: "TOKEN".into(),
            sources: Vec::new(),
            encode: crate::config::Encoding::Base64,
            description: None,
        };

        let (_, wire_needles) =
            resolve_injections(&[wire], Path::new("/"), Path::new(UNUSED_BWRAP), 8, &[]).unwrap();
        assert!(
            wire_needles.is_empty(),
            "the plaintext is under the floor, so neither spelling is scanned for"
        );

        let task_needles = crate::sandbox::task::credential_needles(&task, "abcdef", 8);
        assert_eq!(
            task_needles.len(),
            1,
            "the encoding clears the floor on its own and is kept"
        );
        assert_eq!(task_needles[0].as_bytes(), b"YWJjZGVm");
    }

    #[test]
    fn a_short_secret_is_injected_but_not_redacted() {
        let _lock = env_lock();
        // 3 bytes, below the built-in redaction floor
        let _var = EnvVar::set("SBX_TEST_EGRESS_SHORT", "abc");
        let s = secret(
            SecretSource::Env("SBX_TEST_EGRESS_SHORT".into()),
            "h.test",
            "Authorization",
            crate::config::HeaderShape::new("Bearer ", false),
        );
        let (injs, needles) = resolve_injections_at_root(&[s]).unwrap();
        assert_eq!(injs[0].value(), "Bearer abc", "the injection still applies");
        assert!(
            needles.is_empty(),
            "a too-short secret is not redacted — it would refuse benign traffic (self-DoS)"
        );
    }

    /// A per-invocation proxy is reached over a control socket whose name carries its instance, and
    /// every reader of the egress log globs those names for a bare pid — so a ring of its own is one
    /// nothing opens. Passing the session's ring is what puts a task's requests in front of
    /// `sbx net logs`, and this is the wiring that does it: an event in the ring handed to `start`
    /// is an event the proxy's own handle reads.
    #[test]
    fn a_proxy_handed_a_ring_records_into_that_one() {
        use crate::sandbox::control::{HttpVer, LogRing, LogVerdict, Proto, RpcKind};
        let dir = TmpDir::new();
        let layout = Layout::under(dir.path());
        std::fs::create_dir_all(layout.data_dir()).unwrap();
        let shared = std::sync::Arc::new(LogRing::new(crate::sandbox::control::LOG_RING_CAP));
        let (guard, _w) = start(
            &layout,
            EgressPolicy::default(),
            &[],
            Path::new("/"),
            Path::new(UNUSED_BWRAP),
            None,
            false,
            None,
            "-shared",
            None,
            crate::sandbox::redact::MIN_LEN_DEFAULT,
            &[],
            Some(shared.clone()),
            Plane::Task,
            None,
            Unresolved::Abort,
            None,
            None,
        )
        .expect("start with a shared ring");
        shared.push(
            false,
            "api.test",
            443,
            Some("GET"),
            Some("/v1/x"),
            LogVerdict::Allow,
            "allowed-by-rule",
            Proto::Https,
            HttpVer::H1,
            RpcKind::None,
            Plane::Agent,
        );
        let seen = guard.observed_events();
        assert_eq!(
            seen.len(),
            1,
            "the proxy must read the ring it was handed, not one of its own"
        );
        assert_eq!(seen[0].host, "api.test");

        // The default stays: a proxy handed nothing opens a record of its own, which an event in
        // someone else's ring never reaches.
        let other = TmpDir::new();
        let layout = Layout::under(other.path());
        std::fs::create_dir_all(layout.data_dir()).unwrap();
        let (own, _w) = start(
            &layout,
            EgressPolicy::default(),
            &[],
            Path::new("/"),
            Path::new(UNUSED_BWRAP),
            None,
            false,
            None,
            "-own",
            None,
            crate::sandbox::redact::MIN_LEN_DEFAULT,
            &[],
            None,
            Plane::Agent,
            None,
            Unresolved::Abort,
            None,
            None,
        )
        .expect("start with a ring of its own");
        assert!(
            own.observed_events().is_empty(),
            "a proxy that opened its own ring shares nothing"
        );
    }
}

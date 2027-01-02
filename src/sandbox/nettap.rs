//! The transparent-capture tap: the cage's proxy-blind traffic, given a name and handed to the
//! same host proxy as everything else.
//!
//! ## Why
//!
//! Under a filtering posture the cage reaches the proxy because sbx points `http_proxy` at the
//! in-cage forwarder ([`super::egress`]). A client that ignores those variables — Node's undici
//! before `NODE_USE_ENV_PROXY`, a library that builds its own dispatcher, a Go binary with its own
//! transport — connects straight to the real address instead, finds no route in the empty network
//! namespace, and dies at `connect(2)`. That failure is correct (nothing leaks) but it is **mute**:
//! `connect` is neither filtered nor notified, so no log names it and the diagnosis falls to the
//! reader of an `EAI_AGAIN`. The cost has been paid per app, in profile prose, and one case
//! (`examples/app/t3code.toml` — a packaged Electron main process constructing its own `Agent`)
//! cannot be reached by any environment variable at all.
//!
//! The tap closes that class. A `nat OUTPUT REDIRECT` rule — installed by the holder in the cage's
//! network namespace, through a user namespace the cage cannot reach — bends every non-loopback TCP connection to a listener
//! on the cage's loopback, and `SO_ORIGINAL_DST` recovers the address the client meant to reach.
//!
//! ## The name is the point
//!
//! An address alone would be a downgrade: the proxy's policy is written against names and paths,
//! and a captured connection carrying only `IP:443` could be matched on host and port at best. So
//! the tap also **answers the cage's DNS**: `udp/53` and `tcp/53` are redirected here, and each
//! queried name is given a synthetic address out of `198.18.0.0/15` ([`FAKE_NET_HIGH`]) that the
//! tap remembers. When the client then connects to that address, the table turns it back into the
//! name, and the tap opens the proxy connection with a synthesized `CONNECT name:port` — the
//! *same* request an obedient client would have sent. Every downstream decision is therefore the
//! ordinary one: path and method matching, the anti-fronting `Host` check, credential injection,
//! the SSRF guard. The tap adds a doorway, never a second policy.
//!
//! A connect whose address is *not* in the table is a client that bypassed DNS (a literal address,
//! or one cached before the cage existed). It is refused, and the refusal is a line, not a guess,
//! where a bare `ENETUNREACH` would be silent.
//!
//! ## Where it runs, and what that costs
//!
//! The tap is started by the netns holder's configurer ([`super::netns`]) once it has joined the
//! cage's network namespace and **before** the cage's command runs, so it lives in that namespace,
//! and in a cage of its own for everything else: mount and pid namespaces of its own, with no host
//! file but the read-only userland, its binary and the egress socket it dials, which the cage
//! reaches as well; the one end of a socket pair it reports down, which nothing else holds; no
//! capability; and a syscall filter it installs
//! once its listeners are bound ([`crate::sandbox::seccomp::tap`]). The cage cannot see it or
//! signal it. It has no route of its own either — the namespace is the same empty one — so the
//! only way out remains the bound Unix socket, exactly as before.
//!
//! What is new is the surface: a DNS parser, inside the cage's namespace, reading bytes the
//! workload writes. The tap's cage and filter bound what a flaw in it would reach. Three invariants
//! keep the flaw out, and every one of them is load-bearing:
//!
//! - **Never resolve.** The tap must not call `getaddrinfo` (nor anything that does, such as
//!   `ToSocketAddrs` on a `host:port` string): its own lookups would be redirected to its own DNS
//!   port and deadlock it. Names travel to the proxy as text, over the Unix socket, and nowhere
//!   else. The only address this module ever dials is a filesystem path.
//! - **Never panic.** A malformed query returns `None` and is dropped; no parse unwraps, indexes
//!   past a checked bound, or trusts a length it read.
//! - **Never block without end.** Reads are bounded and time-limited, and the tables are capped.
//!
//! ## Where things live
//!
//! Four concerns, in this order, and the first is not part of the tap at all:
//!
//! - **What the launcher installs** — [`resolv_conf`], [`redirect_ruleset`], [`install_redirect`],
//!   and [`probe_capture`] with [`CaptureSupport`]. Called by the netns holder and by `sbx doctor`,
//!   in *their* processes; the tap itself never runs any of it.
//! - **The resolver** — [`FakeIps`] and the DNS codec ([`parse_question`], [`build_answer`],
//!   [`answer_query`]), plus the [`Reporter`] that puts each new name in the egress record.
//! - **The capture** — [`original_dst`], [`synthesize_connect`], [`serve_capture`] and the
//!   [`Capture`] outcome: one connection, turned back into a name and handed to the proxy.
//! - **The process** — [`run_tap`] and the three accept loops, which own the sockets and nothing
//!   else. Every decision above is a pure function or a method, so the loops are the only part that
//!   needs a running namespace to exercise.
//!
//! ## Degraded mode
//!
//! Nothing here is required for egress. Where the redirect rules cannot be installed — a kernel
//! without `CONFIG_NF_NAT`, or `kernel.modules_disabled=1` on a hardened host — the launch keeps
//! the environment-variable path alone and says so. The tap is a net under the working path, not a
//! replacement for it: a client that honours `http_proxy` reaches the forwarder on the cage's
//! loopback, which the redirect rule deliberately excludes, so it never touches this code.

use std::collections::{HashMap, HashSet, VecDeque};
use std::ffi::OsString;
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, Shutdown, SocketAddrV4, TcpListener, TcpStream};
use std::os::fd::AsRawFd;
use std::os::unix::net::{UnixDatagram, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// The port the redirect rule sends captured TCP to, on the cage's loopback.
///
/// Deliberately adjacent to [`super::egress`]'s forwarder port so the two in-cage entrances read as
/// one range, and equally clear of the ports a workload picks for itself (8080/3000/8000) and of
/// the ephemeral range, which a source port could otherwise collide with.
pub(crate) const TAP_PORT: u16 = 18044;

/// The port the redirect rule sends captured DNS to (both transports).
pub(crate) const TAP_DNS_PORT: u16 = 18045;

/// The address the cage's `resolv.conf` names. Any non-loopback address would do — the redirect
/// catches port 53 whatever its destination — but naming one that is obviously sbx's keeps a packet
/// capture legible, and putting it in the *high* half of the synthetic block keeps it clear of
/// every address allocation can reach (see [`FAKE_IP_MAX_INDEX`]).
pub(crate) const CAGE_RESOLVER: Ipv4Addr = Ipv4Addr::new(198, 19, 255, 254);

/// The line the tap prints on stdout once all three listeners are bound. The holder waits for it
/// before installing the redirect rules, so no connection is ever bent toward a port with nothing
/// behind it.
pub(crate) const READY: &str = "ready";

/// The high half of the synthetic address range, `198.18.0.0/15` — the block IANA set aside for
/// inter-network benchmarking, so it is never a real destination. It is also already classified as
/// non-public by the proxy's SSRF guard, which means a synthetic address that somehow reached the
/// proxy as a literal would be refused there rather than dialed.
const FAKE_NET_HIGH: [u8; 2] = [198, 18];

/// The most names held at once — a memory bound, not an address bound. Past it the oldest name
/// that has never been connected to is dropped to make room; see [`FakeIps::alloc`] for why a
/// *connected* name is never dropped.
const FAKE_IP_CAP: usize = 8192;

/// The largest index the synthetic range is walked to. Indices are laid into the low two octets, so
/// stopping here keeps every address inside `198.18.0.0/16` — the low half of the block, leaving
/// the high half free for the addresses the wiring step needs to name (the resolver the cage's
/// `resolv.conf` points at) with no risk of collision.
///
/// It is deliberately far larger than [`FAKE_IP_CAP`]: the table holds at most `FAKE_IP_CAP` names
/// at once, but an index is never reused once reclaimed, so the *session* may hand out this many
/// before it runs out and starts answering `SERVFAIL`. Conflating the two would make eviction
/// useless — it would free a table slot the allocator could not then fill.
const FAKE_IP_MAX_INDEX: u32 = 0xffff;

/// The TTL handed out with a synthetic address, in seconds. Short, because the mapping is only
/// meaningful for this session, and a client that re-asks costs one loopback round trip.
const FAKE_TTL: u32 = 5;

/// The largest DNS message accepted on either transport. A UDP query cannot exceed this without
/// EDNS, and the tap answers nothing that needs a bigger one.
const DNS_MAX: usize = 1232;

/// A ceiling on the connections each of the tap's two accept loops serves at once: a loop carries
/// its own count, so a cage may hold this many captures beside as many queries over TCP. The cage
/// can open as many as it likes — a proxy-blind client under a retry loop is exactly the shape that
/// arrives in a burst — so the slot travels inside the worker and is released when it ends, the
/// same discipline (and the same ceiling) the host→cage bridge holds itself to.
const MAX_CONCURRENT_CONNS: usize = 512;

/// The most bytes read while waiting for the proxy's response head. A head longer than this is a
/// proxy that is not answering a `CONNECT`, so the connection is dropped rather than pumped.
const HEAD_MAX: usize = 8 * 1024;

/// How long the tap waits for the proxy to answer the synthesized `CONNECT` before giving up. The
/// proxy resolves the name and opens the upstream in this window, so it is generous; it exists to
/// stop a stuck proxy from pinning a thread, not to bound a healthy request.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(30);

/// `SO_ORIGINAL_DST`, from `<linux/netfilter_ipv4.h>`. Not exposed by `libc` on every target, and a
/// frozen kernel ABI, so it is spelled out here for the same reason the netlink constants are in
/// [`super::netns`].
pub(crate) const SO_ORIGINAL_DST: libc::c_int = 80;

/// The `resolv.conf` the cage is given when the tap is wired: one nameserver, [`CAGE_RESOLVER`],
/// which the redirect rule catches whatever the client sends to it.
///
/// `options single-request` keeps glibc from firing the `A` and `AAAA` lookups down one socket in
/// parallel — the tap answers both, but serialising them makes a lost datagram cost one retry
/// rather than two. No `use-vc`: the tap serves TCP as well, but UDP is the cheaper path and a
/// client falls back on its own when it needs to.
pub(crate) fn resolv_conf() -> String {
    format!("nameserver {CAGE_RESOLVER}\noptions single-request\n")
}

/// The nftables program that bends the cage's traffic to the tap, in its own table so it can be
/// read and removed as a unit and never touches a chain something else shares.
///
/// The `nat` chain holds four rules, in an order that is load-bearing (a nat statement is
/// terminal, so the first match decides):
///
/// 1. `udp dport 53` and 2. `tcp dport 53` reach the resolver — **before** the general rule, or a
///    DNS query to a public resolver would be captured as ordinary traffic and never answered.
/// 3. the cage's own address, `dummy0`'s, is left alone: what is sent there comes back to the cage,
///    so a service it runs answers at that address as it does on loopback.
/// 4. everything else TCP, except to loopback, reaches the tap. The exclusion is what keeps the
///    egress forwarder's own `127.0.0.1` connections (and a workload's intra-cage loopback service)
///    out of the capture: they are not egress and have no name to recover.
///
/// `meta l4proto tcp` is not decoration — nftables refuses a `redirect to :port` that is not
/// preceded by a transport-protocol match, because the port it rewrites has no meaning without one.
///
/// The `filter` chain refuses everything the `nat` chain does not capture, and exists because
/// [`super::netns`] installs a default route through `dummy0` alongside these rules: without the
/// refusal, a UDP datagram to any port but 53, or any other L4 protocol, would find a route, be
/// handed to the dummy device and be dropped there — a silent black hole where the routeless cage
/// answers `ENETUNREACH` on the first packet. Its order is load-bearing too, and it runs at
/// `filter` priority, after the `nat` chain has already rewritten what it captures:
///
/// 1. every packet of a flow the `nat` chain bent to the tap, its answers included. The tap answers
///    a UDP query at the address and port it came from, `dummy0`'s address when the resolver is
///    off loopback, which none of the rules below would let through;
/// 2. loopback, which carries the egress forwarder and any intra-cage service, and the cage's own
///    address;
/// 3. the DNS transports the tap answers;
/// 4. TCP, whose non-loopback destinations the `nat` chain has already redirected;
/// 5. everything else, rejected: the call that sends it fails with `EPERM`, which is what a packet
///    refused on its way out gives its sender whatever the ICMP type a rule names.
///
/// `reject` belongs here rather than in the `nat` chain, which nftables does not allow it in.
pub(crate) fn redirect_ruleset() -> String {
    format!(
        "table ip {TABLE} {{\n  \
         chain output {{\n    \
         type nat hook output priority dstnat; policy accept;\n    \
         udp dport 53 redirect to :{dns}\n    \
         tcp dport 53 redirect to :{dns}\n    \
         ip daddr {own} accept\n    \
         meta l4proto tcp ip daddr != 127.0.0.0/8 redirect to :{tap}\n  \
         }}\n  \
         chain refuse {{\n    \
         type filter hook output priority filter; policy accept;\n    \
         ct status dnat accept\n    \
         ip daddr 127.0.0.0/8 accept\n    \
         ip daddr {own} accept\n    \
         udp dport 53 accept\n    \
         meta l4proto tcp accept\n    \
         reject with icmp type net-unreachable\n  \
         }}\n\
         }}\n",
        TABLE = NFT_TABLE,
        dns = TAP_DNS_PORT,
        own = Ipv4Addr::from(super::netns::DUMMY_OCTETS),
        tap = TAP_PORT,
    )
}

/// The nftables table the redirect lives in — sbx's own, never a shared chain.
const NFT_TABLE: &str = "sbx";

/// Install [`redirect_ruleset`] with `nft`. Called by the holder's configurer, inside the cage's
/// network namespace, which it joined through the user namespace that owns it and holds
/// `CAP_NET_ADMIN` in; the cage is in a *nested* user namespace and cannot read or remove what this
/// writes.
///
/// The rules need `nf_nat`, the nat chain type and `reject`. A kernel that has them as modules loads
/// them on demand even for this unprivileged namespace, so the ordinary host needs nothing prepared;
/// a kernel built without them, or one with `kernel.modules_disabled=1`, fails here and the caller
/// degrades to the environment-variable path alone. The program is installed as a unit, so a kernel
/// that cannot refuse the uncaptured protocols does not capture either, and the cage keeps the
/// routeless behaviour it had before the tap existed.
///
/// `Err` quotes what `nft` said on one line: it reaches the warning a launch gives on its terminal
/// when the capture cannot stand up, where a line break would start a line that reads as sbx's own.
///
/// The cage waits for this, so an `nft` that does not end is killed past [`NFT_TIMEOUT`].
pub(crate) fn install_redirect(nft: &Path) -> io::Result<()> {
    install_redirect_within(nft, NFT_TIMEOUT)
}

/// How long `nft` may take to install the rules. Far above what that costs, the load of the modules
/// they need included.
const NFT_TIMEOUT: Duration = Duration::from_secs(10);

/// How often [`install_redirect`] looks whether `nft` has ended.
const NFT_POLL: Duration = Duration::from_millis(2);

/// [`install_redirect`] given `budget` for `nft` to end in.
pub(super) fn install_redirect_within(nft: &Path, budget: Duration) -> io::Result<()> {
    let mut child = std::process::Command::new(nft)
        .arg("-f")
        .arg("-")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .spawn()?;
    // The rules fit in the pipe, so this waits for no reader. An `nft` that ended before reading
    // them has its reason on its standard error, which says more than the write that failed.
    let fed = child
        .stdin
        .take()
        .ok_or_else(|| io::Error::other("nft: no stdin"))
        .and_then(|mut stdin| stdin.write_all(redirect_ruleset().as_bytes()));
    let deadline = std::time::Instant::now() + budget;
    let (status, cut_off) = super::cagewait::wait_capped(&mut child, deadline, NFT_POLL)?;
    if cut_off {
        return Err(io::Error::new(
            io::ErrorKind::TimedOut,
            format!(
                "nft did not install the redirect rules within {} s",
                budget.as_secs()
            ),
        ));
    }
    if !status.success() {
        return Err(io::Error::other(format!(
            "nft refused the redirect rules: {}",
            super::netns::stopped_said(&mut child)
        )));
    }
    fed.map_err(|e| {
        io::Error::new(
            e.kind(),
            format!("nft did not read the redirect rules: {e}"),
        )
    })
}

/// What `doctor` found when it asked whether this host can capture transparently. The question is
/// answered by *doing* it in a throwaway namespace, never by reading kernel configuration: the
/// prerequisites (a nat chain type, `nf_nat`, and a kernel willing to autoload them for an
/// unprivileged namespace) interact in ways no single file states.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum CaptureSupport {
    /// The rules installed. A launch under a filtering posture will capture.
    Ready,
    /// sbx could not configure the namespace the rules go in, with the probe's words. Asked
    /// whether or not `nft` is present, because the holder needs that namespace for a graphical
    /// cage too; a launch that meets it runs in bwrap's own empty namespace, without the holder.
    NoNamespace(String),
    /// No `nft` on the host's PATH, so nothing can install them.
    NoNft,
    /// `nft` is there and the kernel refused, with its own words.
    Refused(String),
}

impl CaptureSupport {
    /// What the user is told, and what to do about it. `None` when there is nothing to fix.
    ///
    /// For [`CaptureSupport::NoNamespace`] this is what a launch loses; the probe's own words,
    /// which `doctor` prints beside it, say what refused it.
    pub(crate) fn remediation(&self) -> Option<&'static str> {
        match self {
            CaptureSupport::Ready => None,
            CaptureSupport::NoNamespace(_) => Some(
                "a launch still filters its egress through the proxy, but a client that ignores \
                 the proxy environment variables fails to connect rather than being routed, and a \
                 graphical app may report itself offline",
            ),
            CaptureSupport::NoNft => Some(
                "install `nft` (the nftables CLI) to let sbx route clients that ignore the proxy \
                 environment variables; without it such a client fails to connect instead",
            ),
            CaptureSupport::Refused(_) => Some(
                "this kernel will not take the redirect rules (no NAT support, or module loading \
                 is locked down). Egress still works: a client that ignores the proxy environment \
                 variables fails to connect rather than being routed",
            ),
        }
    }
}

/// Ask the running kernel whether sbx can configure the network namespace `bwrap` creates for a
/// cage and, when a trusted `nft` is found, whether it takes the redirect rules there: both are
/// done in the namespace of a throwaway `bwrap`, killed before it runs anything.
///
/// `exe` is sbx's own path — the probe runs as `<exe> __net-probe <bwrap> [<nft>]`, because the
/// question cannot be answered in-process (`setns` is not something `doctor` may do to itself).
pub(crate) fn probe_capture(exe: &Path, bwrap: &Path) -> CaptureSupport {
    // Trusted form: `nft` writes the redirect that puts every outbound connection in front of the
    // proxy, so a binary anyone may replace would decide where a cage's traffic goes. An untrusted
    // match is named and skipped, and finding nothing usable reads as "no nft" — the posture a host
    // without it already has.
    let nft = crate::store::find_trusted_on_path("nft");
    match (super::netns::probe(exe, bwrap, nft.as_deref()), nft) {
        (super::netns::Probe::NamespaceRefused(why), _) => CaptureSupport::NoNamespace(why),
        (super::netns::Probe::RulesRefused(why), _) => CaptureSupport::Refused(why),
        (super::netns::Probe::Passed, Some(_)) => CaptureSupport::Ready,
        (super::netns::Probe::Passed, None) => CaptureSupport::NoNft,
    }
}

/// The name↔address table that lets a captured connection carry a name.
///
/// Bounded, because a workload can ask for as many names as it likes. Eviction has one rule that
/// is not negotiable: **an address that has been seen in a connect is never dropped.** A client
/// that caches a synthetic address for longer than the tap remembers it would otherwise have its
/// next connection classified as a DNS bypass — a refusal for a client that did nothing wrong. So
/// a connect pins its address, and only names that were resolved and never used are reclaimed.
#[derive(Debug, Default)]
pub(crate) struct FakeIps {
    by_name: HashMap<String, Ipv4Addr>,
    by_ip: HashMap<Ipv4Addr, String>,
    /// Allocation order, oldest first — the candidates for eviction, in the order they are tried.
    order: VecDeque<Ipv4Addr>,
    /// Addresses a connect has been seen for; never evicted.
    pinned: HashSet<Ipv4Addr>,
    /// The next index to hand out, walked upward and never reused within a session.
    next: u32,
}

/// The synthetic address an allocation index stands for, or `None` past [`FAKE_IP_MAX_INDEX`] —
/// the point at which the session has named more hosts than the low half of the range can express.
fn addr_for(idx: u32) -> Option<Ipv4Addr> {
    if idx == 0 || idx > FAKE_IP_MAX_INDEX {
        return None;
    }
    Some(Ipv4Addr::new(
        FAKE_NET_HIGH[0],
        FAKE_NET_HIGH[1],
        ((idx >> 8) & 0xff) as u8,
        (idx & 0xff) as u8,
    ))
}

impl FakeIps {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    /// The address for `name`, allocating one on first sight. `None` when the table is full of
    /// names that are all pinned — the caller answers `SERVFAIL`, which is the honest reply: the
    /// tap cannot promise an address it would have to take back.
    pub(crate) fn alloc(&mut self, name: &str) -> Option<(Ipv4Addr, bool)> {
        if let Some(ip) = self.by_name.get(name) {
            return Some((*ip, false));
        }
        if self.by_ip.len() >= FAKE_IP_CAP && !self.evict_one() {
            return None;
        }
        // Walk to the next index the range can express. `next` only grows, so a reclaimed address
        // is never handed to a second name inside one session — a client holding a stale answer
        // gets a refusal it can be told about, never another host's traffic.
        self.next = self.next.checked_add(1)?;
        let ip = addr_for(self.next)?;
        self.by_name.insert(name.to_string(), ip);
        self.by_ip.insert(ip, name.to_string());
        self.order.push_back(ip);
        Some((ip, true))
    }

    /// Drop the oldest never-connected name. `false` when every held name is pinned.
    fn evict_one(&mut self) -> bool {
        for _ in 0..self.order.len() {
            let Some(ip) = self.order.pop_front() else {
                return false;
            };
            if self.pinned.contains(&ip) {
                // Keep it, but move it out of the way so the scan terminates.
                self.order.push_back(ip);
                continue;
            }
            if let Some(name) = self.by_ip.remove(&ip) {
                self.by_name.remove(&name);
            }
            return true;
        }
        false
    }

    /// The name a captured address stands for, pinning it so it survives later eviction. `None`
    /// means the client reached this address without asking the tap for it.
    pub(crate) fn claim(&mut self, ip: Ipv4Addr) -> Option<String> {
        let name = self.by_ip.get(&ip)?.clone();
        self.pinned.insert(ip);
        Some(name)
    }

    /// The name an address stands for, without pinning it — for tests and diagnostics.
    #[cfg(test)]
    fn peek(&self, ip: Ipv4Addr) -> Option<&str> {
        self.by_ip.get(&ip).map(String::as_str)
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.by_ip.len()
    }
}

/// The tap's end of the channel it reports on: one end of a datagram socket pair, whose other end
/// the egress plane that drew it reads ([`super::control::serve_reports`]).
///
/// A pair rather than a socket at a path. A path is a door anyone who sees it may knock on: a bind
/// of the data directory shows it to the agent, and a read-only bind holds nothing back, since
/// `connect(2)` asks for write permission on the socket and a read-only mount withholds that from
/// files, directories and links but not from a socket. Nor can the far end tell its callers apart:
/// the tap runs in a PID namespace beside the agent's, and nothing the kernel says about a peer
/// separates the two. A pair has no name to find. Its end reaches the tap by inheritance alone,
/// from the launcher to the netns holder and from the holder to the tap's cage, each step handing
/// it to one exec and no other, so a process that was not handed it has nothing to report through.
///
/// Compared by the descriptor it shares, as [`super::spec::HeldSource`] is, so a spec that carries
/// it stays comparable.
#[derive(Clone, Debug)]
pub(crate) struct ReportChannel(Arc<std::os::fd::OwnedFd>);

impl ReportChannel {
    /// Hold `end` as the tap's end of the channel.
    pub(crate) fn new(end: std::os::fd::OwnedFd) -> Self {
        Self(Arc::new(end))
    }

    /// A descriptor of its own onto the same end, close-on-exec, for a command to hand on.
    pub(crate) fn dup(&self) -> io::Result<std::os::fd::OwnedFd> {
        self.0.try_clone()
    }

    /// The descriptor: the one the holder's configurer keeps open when it closes the rest, and
    /// what a test asserts on.
    pub(crate) fn as_raw_fd(&self) -> std::os::fd::RawFd {
        self.0.as_raw_fd()
    }
}

impl PartialEq for ReportChannel {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
}

impl Eq for ReportChannel {}

/// The tap's end of its report channel, which this process was started holding as `fd`: adopted
/// only when it is a datagram socket ([`super::memfd::adopt_socket`]), and made close-on-exec.
///
/// The holder adopts it as it parses its arguments and the tap before its filter goes on, which
/// would refuse the question this asks of the descriptor.
pub(crate) fn adopt_report_end(fd: std::os::fd::RawFd) -> io::Result<std::os::fd::OwnedFd> {
    super::memfd::adopt_socket(fd, libc::SOCK_DGRAM, "the end of a report channel")
}

/// Where the tap reports what it saw: the names the cage asked for, and the connections it refused
/// for want of one.
///
/// The report goes down the tap's [`ReportChannel`], one datagram per report, to the egress plane
/// that drew it, so it lands in the same record `sbx net logs` reads rather than in a second place
/// with its own reader. The far end takes the two reports and nothing else
/// ([`super::control::serve_reports`]): the tap never holds the control socket, whose verbs decide
/// egress. A report is never a prerequisite: every failure is swallowed, because a cage whose
/// egress works must not lose it because a log line could not be delivered.
///
/// A resolution is sent **once per name**, when it is first given an address, not once per query: a
/// build resolving one host a thousand times leaves one entry, and the question the record answers
/// is "which names did this cage ask for" rather than "how often". A name that fell out of the
/// table and is asked for again is reported again — the record says what was asked, not what is
/// currently held.
///
/// **The report is handed to a thread of its own, never delivered on the caller's.** Delivering it
/// in line would put a send — bounded by [`REPORT_TIMEOUT`], not by anything faster — on the
/// single-threaded UDP resolver, between a query arriving and its answer going out. Every *fresh*
/// name would pay it, one at a time, so a cage asking for names nobody has asked for before would
/// slow its own resolution by however long the control plane takes to read, and the queries behind
/// it would wait their turn. The tap's job is to answer; the record is what it says about having
/// answered, and the two must not be the same wait.
///
/// The queue is bounded and a full one **drops** rather than blocks, which is the only choice that
/// keeps the property above: blocking on a full queue would put the coupling straight back, and
/// growing it without end would hand a cage a way to spend the supervisor's memory by asking for
/// names. Dropping is already the contract every other failure here has — a report is never a
/// prerequisite — and the thing that is bounded is the one the cage controls.
#[derive(Debug, Default)]
pub(crate) struct Reporter {
    /// The queue the sender thread drains; `None` when there is no channel to report down, which
    /// is every test and any launch without one.
    outbox: Option<std::sync::mpsc::SyncSender<String>>,
}

/// How many reports may be waiting for the sender thread before one is dropped.
///
/// The same number the durable egress register keeps destination rows for, and by the same
/// derivation rather than by coincidence: past that many hosts it folds everything into one
/// overflow row, so a queue deeper than the number of rows the far end can still tell apart buys
/// nothing. Both numbers are bounded because the cage is what chooses their contents.
///
/// What a drop costs is worth naming, because a `RESOLVED` is not only a log line: the control
/// plane **counts** it, and that count is the part which survives the live ring evicting its own
/// entries. A dropped report therefore loses a resolution from that count. It is still the right
/// direction — the alternative is holding the resolver the cage is waiting on, which loses the
/// resolution itself — and reaching it takes a control plane that has stopped reading for long
/// enough to fill this, while each send the sender thread makes is already bounded by
/// [`REPORT_TIMEOUT`].
const REPORT_BACKLOG: usize = 256;

impl Reporter {
    pub(crate) fn new(channel: Option<UnixDatagram>) -> Self {
        let Some(channel) = channel else {
            return Self { outbox: None };
        };
        let (outbox, queue) = std::sync::mpsc::sync_channel::<String>(REPORT_BACKLOG);
        // One thread, so the reports keep the order they were made in — a `RESOLVED` and the
        // `BYPASSED` that follows it read as a sequence in the record. It ends when the queue's
        // last sender goes, which is this `Reporter` being dropped.
        std::thread::spawn(move || {
            // Once, before the first send: a far end whose queue is full holds each send this long
            // at most, rather than until it reads.
            let _ = channel.set_write_timeout(Some(REPORT_TIMEOUT));
            for line in queue {
                let _ = channel.send(line.as_bytes());
            }
        });
        Self {
            outbox: Some(outbox),
        }
    }

    /// Report one newly resolved name.
    pub(crate) fn resolved(&self, host: &str) {
        self.send(format!("RESOLVED {host}\n"));
    }

    /// Report one connection to an address the tap never handed out. The address is sent as its two
    /// parts rather than as one token, so the control plane can check both against a type instead
    /// of accepting whatever text arrives.
    pub(crate) fn bypassed(&self, addr: SocketAddrV4) {
        self.send(format!("BYPASSED {} {}\n", addr.ip(), addr.port()));
    }

    /// Hand one line to the sender thread. Never blocks and never fails: a queue with no room
    /// drops the line, for the reason the type's own documentation gives.
    fn send(&self, line: String) {
        if let Some(outbox) = &self.outbox {
            let _ = outbox.try_send(line);
        }
    }
}

/// How long one report's send may wait for room before it is abandoned. Short because a control
/// plane that is not reading must not hold the sender thread while the queue behind it fills: the
/// cage is no longer waiting on this — the answer went out without it — but the reports behind it
/// are.
const REPORT_TIMEOUT: Duration = Duration::from_millis(500);

/// A parsed DNS question: the name asked for, its type, and how many bytes the question section
/// occupies after the 12-byte header (so a reply can echo it back verbatim).
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Question {
    pub(crate) name: String,
    pub(crate) qtype: u16,
    pub(crate) qlen: usize,
}

/// `A` — the only record type the tap answers with an address.
const QTYPE_A: u16 = 1;

/// Read the single question out of a query. `None` for anything this tap will not answer: a
/// message that is not a standard query, a truncated message, a header that does not carry exactly
/// one question, a compression pointer (illegal in a question and a loop risk), an over-long label
/// or name, or a non-ASCII byte.
///
/// This is the one function in sbx that parses bytes a caged workload chose, so it trusts no length
/// it reads: every index is bounds-checked against the buffer before use, and the total name length
/// is capped at the protocol's own 255.
///
/// The name comes back in lowercase. DNS compares names without regard to ASCII case, so
/// `Example.com` and `example.com` are one host: one address in the table and one line in the
/// record. A reply still echoes the question as it was sent ([`Question::qlen`] spans the raw
/// bytes), which a client that randomises the case of its queries checks.
pub(crate) fn parse_question(buf: &[u8]) -> Option<Question> {
    if buf.len() < 12 || buf.len() > DNS_MAX {
        return None;
    }
    // A query (QR clear), and a standard one (OPCODE 0). A response is never answered: answering
    // answers is how two responders that reach each other loop. Any other opcode (NOTIFY, UPDATE)
    // asks for something other than an address, which this tap does not implement.
    if buf[2] & 0x80 != 0 || (buf[2] >> 3) & 0x0f != 0 {
        return None;
    }
    // QDCOUNT must be exactly one: a query with none has nothing to answer, and one with several
    // is not something a resolver in this position needs to serve.
    if u16::from_be_bytes([buf[4], buf[5]]) != 1 {
        return None;
    }
    let mut off = 12usize;
    let mut labels: Vec<&str> = Vec::new();
    // The length the protocol caps counts the root label that ends the name.
    let mut total = 1usize;
    loop {
        let len = *buf.get(off)? as usize;
        if len == 0 {
            off += 1;
            break;
        }
        // The two high bits mark a compression pointer. A question is never compressed, and
        // following one is how a parser is made to chase its own tail.
        if len & 0xc0 != 0 || len > 63 {
            return None;
        }
        total += len + 1;
        if total > 255 {
            return None;
        }
        let end = off.checked_add(1)?.checked_add(len)?;
        let label = buf.get(off + 1..end)?;
        // Letters, digits, `-` and `_`, and nothing else. `is_ascii()` would not be enough: it
        // admits spaces and control characters, and this name is about to be **written into the
        // egress record**, where a byte that ends a line or splits a token lets a caged workload
        // forge an entry beside the real ones. The restriction costs nothing real — an
        // international name reaches the wire as punycode, which is LDH — and it is applied at the
        // parse, so no later consumer has to remember.
        if !label
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'-' || *b == b'_')
        {
            return None;
        }
        labels.push(std::str::from_utf8(label).ok()?);
        off = end;
    }
    let qtype = u16::from_be_bytes([*buf.get(off)?, *buf.get(off + 1)?]);
    // QCLASS follows; it is read only to establish that the question section is complete.
    let _qclass = u16::from_be_bytes([*buf.get(off + 2)?, *buf.get(off + 3)?]);
    let end = off.checked_add(4)?;
    Some(Question {
        name: labels.join(".").to_ascii_lowercase(),
        qtype,
        qlen: end - 12,
    })
}

/// The reply to a parsed question.
///
/// An `A` question with an address gets that address. An `A` question the table could not serve
/// gets `SERVFAIL`, so the client retries rather than caching a "no such host". Every other type —
/// `AAAA`, `HTTPS`/`SVCB`, anything else — gets `NOERROR` with no answer, which is the correct way
/// to say "this name exists, just not with that record": an `NXDOMAIN` would make a dual-stack
/// client treat the whole name as unknown, and an empty `AAAA` is what steers it onto the `A` the
/// tap can actually route.
pub(crate) fn build_answer(query: &[u8], q: &Question, addr: Option<Ipv4Addr>) -> Option<Vec<u8>> {
    let question = query.get(12..12 + q.qlen)?;
    let mut out = Vec::with_capacity(12 + question.len() + 16);
    out.extend_from_slice(query.get(0..2)?); // the query's id, echoed
    let (flags, ancount) = match (q.qtype, addr) {
        // QR=1, RD=1, RA=1, RCODE=0
        (QTYPE_A, Some(_)) => (0x8180u16, 1u16),
        // QR=1, RD=1, RA=1, RCODE=2 (SERVFAIL)
        (QTYPE_A, None) => (0x8182, 0),
        _ => (0x8180, 0),
    };
    out.extend_from_slice(&flags.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT
    out.extend_from_slice(&ancount.to_be_bytes()); // ANCOUNT
    out.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT
    out.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT
    out.extend_from_slice(question);
    if let (QTYPE_A, Some(ip)) = (q.qtype, addr) {
        out.extend_from_slice(&[0xc0, 0x0c]); // NAME: a pointer to the question's name
        out.extend_from_slice(&QTYPE_A.to_be_bytes());
        out.extend_from_slice(&1u16.to_be_bytes()); // CLASS: IN
        out.extend_from_slice(&FAKE_TTL.to_be_bytes());
        out.extend_from_slice(&4u16.to_be_bytes()); // RDLENGTH
        out.extend_from_slice(&ip.octets());
    }
    Some(out)
}

/// Serve one query end to end: parse, allocate, encode. `None` when the query is not one this tap
/// answers, in which case the caller drops it without replying — a resolver that says nothing is
/// what a client already knows how to survive.
pub(crate) fn answer_query(
    query: &[u8],
    table: &Mutex<FakeIps>,
    reporter: &Reporter,
) -> Option<Vec<u8>> {
    let q = parse_question(query)?;
    let mut allocated = None;
    let addr = if q.qtype == QTYPE_A {
        // A poisoned lock means another thread panicked mid-update. The tap answers nothing rather
        // than reading a table whose invariants may be half-applied.
        allocated = table.lock().ok()?.alloc(&q.name);
        allocated.map(|(ip, _)| ip)
    } else {
        None
    };
    // Reported after the lock is released. The report is only queued for the reporter's own thread,
    // which dials the socket, so it costs this one no round trip; it stays outside the table's lock
    // all the same, which guards the table and nothing else.
    if let Some((_, fresh)) = allocated
        && fresh
    {
        reporter.resolved(&q.name);
    }
    build_answer(query, &q, addr)
}

/// The `CONNECT` a captured connection is introduced with — byte for byte what a proxy-aware
/// client would have sent, so the proxy's tunnelled plane serves it with no special case.
pub(crate) fn synthesize_connect(
    host: &str,
    port: u16,
    source: Option<super::caller::Stated>,
) -> String {
    let source = source.map_or_else(String::new, |stated| {
        format!("{TAP_SOURCE_HEADER}: {}\r\n", stated.header_value())
    });
    format!("CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\n{source}\r\n")
}

/// The header naming both ends of a captured client's connection: where it connected from, as
/// `accept(2)` reported it, and the destination it dialled, as the capture recorded it
/// ([`super::caller::Stated`]). The supervisor believes it only from a peer that is the tap itself,
/// since any client of the proxy's socket could write it ([`crate::sandbox::caller`]): it is what
/// lets the program behind a captured connection be named, which the tap cannot otherwise show,
/// carrying every connection it captures from one process.
pub(crate) const TAP_SOURCE_HEADER: &str = "Sbx-Tap-Source";

/// Whether a response head is a success. The proxy answers `200 Connection established`; anything
/// else is a refusal (`403` for a denied rule, `502` for an upstream that would not validate), and
/// the captured connection is dropped rather than pumped — there is no way to explain an HTTP
/// refusal to a client that believes it is already speaking TLS.
pub(crate) fn head_is_success(head: &[u8]) -> bool {
    let Some(line) = head.split(|b| *b == b'\r' || *b == b'\n').next() else {
        return false;
    };
    let Ok(line) = std::str::from_utf8(line) else {
        return false;
    };
    let mut parts = line.split(' ');
    let Some(version) = parts.next() else {
        return false;
    };
    if !version.starts_with("HTTP/1.") {
        return false;
    }
    parts
        .next()
        .and_then(|code| code.parse::<u16>().ok())
        .is_some_and(|code| code == 200)
}

/// Read a response head, stopping at the blank line that ends it. Bounded by [`HEAD_MAX`] and by
/// the socket's read timeout, so neither a silent proxy nor an endless one holds the thread.
fn read_head(stream: &mut impl Read) -> io::Result<Vec<u8>> {
    let mut head = Vec::with_capacity(128);
    while head.len() < HEAD_MAX {
        let Some(byte) = super::deadline::next_byte(stream)? else {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "proxy closed before answering CONNECT",
            ));
        };
        head.push(byte);
        if head.ends_with(b"\r\n\r\n") || head.ends_with(b"\n\n") {
            return Ok(head);
        }
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidData,
        "proxy response head too long",
    ))
}

/// The address a redirected connection was *meant* for, from the conntrack entry the redirect
/// created. Without this the tap would only ever see its own loopback address.
fn original_dst(stream: &TcpStream) -> io::Result<SocketAddrV4> {
    // SAFETY: `sockaddr_in` is a plain C struct of integer fields, so an all-zero value is a valid
    // (if meaningless) instance; `getsockopt` overwrites it before anything reads it.
    let mut addr: libc::sockaddr_in = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t;
    // SAFETY: `addr` is a live, correctly-sized `sockaddr_in` and `len` states its size, which is
    // the contract `getsockopt` reads and writes back; the fd is owned by `stream` for the call.
    let rc = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_IP,
            SO_ORIGINAL_DST,
            std::ptr::addr_of_mut!(addr).cast::<libc::c_void>(),
            &mut len,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    if i32::from(addr.sin_family) != libc::AF_INET {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "original destination is not IPv4",
        ));
    }
    Ok(SocketAddrV4::new(
        Ipv4Addr::from(u32::from_be(addr.sin_addr.s_addr)),
        u16::from_be(addr.sin_port),
    ))
}

/// What the tap decided about one captured connection — the unit the diagnostics are written from,
/// and what the tests assert on instead of reading a log line back.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Capture {
    /// The address carried a name; the proxy accepted the synthesized `CONNECT` and the streams
    /// were pumped.
    Proxied { host: String, port: u16 },
    /// The address carried a name and the proxy refused it. The captured connection is closed.
    Refused { host: String, port: u16 },
    /// The client reached an address the tap never handed out — a literal, or one cached from
    /// before this cage. Nothing is dialed.
    Unmapped { addr: SocketAddrV4 },
    /// The connection was made *to* the tap's own port rather than redirected to it, so there is no
    /// destination behind it. `SO_ORIGINAL_DST` does not fail on such a connection — it answers with
    /// the local address — so without this the client would be told it bypassed DNS, which is the
    /// wrong diagnosis for the wrong connection.
    Direct { port: u16 },
    /// The proxy could not be reached or would not answer.
    ProxyUnreachable { host: String, port: u16 },
}

impl Capture {
    /// The one-line diagnostic, in the tap's own voice. Kept next to the variants so a new outcome
    /// cannot be added without a way to say it.
    pub(crate) fn describe(&self) -> String {
        match self {
            Capture::Proxied { host, port } => format!("captured {host}:{port} -> proxy"),
            Capture::Refused { host, port } => {
                format!("captured {host}:{port} -> refused by policy")
            }
            Capture::Unmapped { addr } => format!(
                "captured {addr} -> refused: no name for this address (the client bypassed DNS)"
            ),
            Capture::Direct { port } => {
                format!("refused a direct connection to the tap's own port {port}")
            }
            Capture::ProxyUnreachable { host, port } => {
                format!("captured {host}:{port} -> proxy unreachable")
            }
        }
    }

    /// What this outcome adds to the egress record, if anything. Kept next to [`Self::describe`] so
    /// a new outcome cannot be added without deciding whether the reader is owed a line there.
    ///
    /// `Proxied` and `Refused` are the proxy's own decisions and already have one under the
    /// synthesized `CONNECT`; repeating them would put every connection of a proxy-blind client in
    /// front of the reader twice, once in each of two places. `Direct` is a connection to the tap's
    /// own port, which is not egress. `ProxyUnreachable` has no record to add to: the process
    /// holding it is the one that could not be reached. That leaves the address carrying no name —
    /// invisible to the proxy because it never reaches it, and the refusal transparent capture
    /// exists to surface.
    pub(crate) fn report(&self, reporter: &Reporter) {
        if let Capture::Unmapped { addr } = self {
            reporter.bypassed(*addr);
        }
    }
}

/// Serve one captured connection: turn its address back into a name, introduce it to the proxy,
/// and pump. `dest` is passed in rather than read from the socket so the whole decision can be
/// exercised over an ordinary loopback connection, with no redirect rule and no privilege.
///
/// `answer` bounds each read and each write until the proxy has answered, and nothing after it.
pub(crate) fn serve_capture(
    client: TcpStream,
    dest: SocketAddrV4,
    source: Option<std::net::SocketAddr>,
    table: &Mutex<FakeIps>,
    uds: &Path,
    answer: Duration,
) -> Capture {
    // A connection made straight to the tap's port carries no destination: the redirect did not
    // create it, so the "original" address conntrack reports is the tap's own. Refuse it under its
    // own name rather than letting it read as a DNS bypass.
    if dest.ip().is_loopback() {
        let _ = client.shutdown(Shutdown::Both);
        return Capture::Direct { port: dest.port() };
    }
    let Some(host) = table.lock().ok().and_then(|mut t| t.claim(*dest.ip())) else {
        // Nothing is dialed and nothing is written back: the client believes it is already talking
        // to its destination, so a close is the only honest answer.
        let _ = client.shutdown(Shutdown::Both);
        return Capture::Unmapped { addr: dest };
    };
    let port = dest.port();
    // As on every other leg the traffic crosses: the second of two small writes, a head and then its
    // body, otherwise waits for the client to acknowledge the first, which it puts off.
    let _ = client.set_nodelay(true);

    let mut proxy = match UnixStream::connect(uds) {
        Ok(s) => s,
        Err(_) => {
            let _ = client.shutdown(Shutdown::Both);
            return Capture::ProxyUnreachable { host, port };
        }
    };
    let _ = proxy.set_read_timeout(Some(answer));
    let _ = proxy.set_write_timeout(Some(answer));

    let stated = source.map(|from| super::caller::Stated {
        from,
        to: std::net::SocketAddr::V4(dest),
    });
    let intro = synthesize_connect(&host, port, stated);
    let established = proxy
        .write_all(intro.as_bytes())
        .and_then(|()| proxy.flush())
        .and_then(|()| read_head(&mut proxy));
    let head = match established {
        Ok(head) => head,
        Err(_) => {
            let _ = client.shutdown(Shutdown::Both);
            let _ = proxy.shutdown(Shutdown::Both);
            return Capture::ProxyUnreachable { host, port };
        }
    };
    if !head_is_success(&head) {
        let _ = client.shutdown(Shutdown::Both);
        let _ = proxy.shutdown(Shutdown::Both);
        return Capture::Refused { host, port };
    }

    // The tunnel is open and may idle for as long as the workload wants; the timeouts existed to
    // bound the handshake above, not the stream below.
    let _ = proxy.set_read_timeout(None);
    let _ = proxy.set_write_timeout(None);
    // One definition of the teardown rule: the same pump the host→cage bridge uses, for the same
    // reason its doc comment gives.
    let _ = super::forward::pump_tcp_uds(client, proxy);
    Capture::Proxied { host, port }
}

/// The `__net-tap` subcommand body. `argv` is `[<egress socket path>]`, then `--report-fd <fd>`;
/// the ports are the fixed constants above, because the redirect rule that feeds them is built from
/// the same ones.
///
/// In this order, and the order is the confinement: the report channel is adopted and the three
/// listeners are bound, both of which the tap's filter would refuse; the filter goes on
/// ([`crate::sandbox::seccomp::tap`]); only then does the tap say it serves, start a thread, or
/// read a byte of the cage's. A tap whose filter does not
/// install exits before it says so, and the holder carries on without capture: a tap serving
/// without its filter is not one of the outcomes.
///
/// Never returns: it serves until the cage exits, at which point the parent-death signal set by the
/// holder takes it down with its cage.
pub(crate) fn run_tap(argv: &[OsString]) -> ! {
    let Some((uds, report)) = parse_tap_args(argv) else {
        errln!("__net-tap: usage: __net-tap <egress socket> [--report-fd <fd>]");
        std::process::exit(2);
    };
    // A descriptor that is not the end of a report channel is one the launcher did not hand over,
    // and the tap stops rather than serve with a wiring nobody chose.
    let report = match report.map(adopt_report_end).transpose() {
        Ok(report) => report.map(UnixDatagram::from),
        Err(e) => stop(&e),
    };
    let listeners = Listeners::bind().unwrap_or_else(|e| stop(&e));
    if let Err(e) = crate::sandbox::seccomp::tap::confine() {
        stop(&e);
    }
    // Every listener is bound; the holder may now install the rules that point at them. A line the
    // holder waits on rather than output for a person, so its write is checked here instead of
    // going through `outln!`, which discards a failed one: a tap that could not announce itself
    // stops rather than serve unannounced.
    if let Err(e) = writeln!(io::stdout(), "{READY}").and_then(|()| io::stdout().flush()) {
        stop(&e);
    }
    let table = Arc::new(Mutex::new(FakeIps::new()));
    let reporter = Arc::new(Reporter::new(report));
    serve(listeners, &uds, &table, &reporter);
    std::process::exit(0)
}

/// End the tap on `e`, which it says.
fn stop(e: &io::Error) -> ! {
    errln!("__net-tap: {e}");
    std::process::exit(1)
}

/// The tap's own arguments: the egress socket, then optional flags.
///
/// Strict, like the holder's own parse and for the same reason: an argument list this process does
/// not fully understand is one it was not given by the launcher, and guessing at it would leave a
/// tap serving with a wiring nobody chose. `--report-fd` is the one option, the number of the
/// report channel's end the tap was started holding, and its absence costs the cage nothing but
/// the record — the tap still answers DNS and still captures. One of the standard three is refused:
/// it is a stream the tap already uses for something else.
fn parse_tap_args(argv: &[OsString]) -> Option<(PathBuf, Option<std::os::fd::RawFd>)> {
    let uds = PathBuf::from(argv.first()?);
    let mut report = None;
    let mut i = 1;
    while i < argv.len() {
        match argv[i].to_str() {
            Some("--report-fd") => {
                let fd = argv
                    .get(i + 1)?
                    .to_str()?
                    .parse::<std::os::fd::RawFd>()
                    .ok()?;
                if fd <= 2 {
                    return None;
                }
                report = Some(fd);
            }
            _ => return None,
        }
        i += 2;
    }
    Some((uds, report))
}

/// The tap's three listeners, bound before its filter goes on.
struct Listeners {
    dns_udp: std::net::UdpSocket,
    dns_tcp: TcpListener,
    captured: TcpListener,
}

impl Listeners {
    fn bind() -> io::Result<Self> {
        Ok(Self {
            dns_udp: std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, TAP_DNS_PORT))?,
            dns_tcp: TcpListener::bind((Ipv4Addr::LOCALHOST, TAP_DNS_PORT))?,
            captured: TcpListener::bind((Ipv4Addr::LOCALHOST, TAP_PORT))?,
        })
    }
}

/// Serve the three listeners until the process is taken down.
fn serve(listeners: Listeners, uds: &Path, table: &Arc<Mutex<FakeIps>>, reporter: &Arc<Reporter>) {
    let Listeners {
        dns_udp,
        dns_tcp,
        captured,
    } = listeners;
    {
        let table = Arc::clone(table);
        let reporter = Arc::clone(reporter);
        std::thread::spawn(move || serve_dns_udp(&dns_udp, &table, &reporter));
    }
    {
        let table = Arc::clone(table);
        let reporter = Arc::clone(reporter);
        std::thread::spawn(move || {
            serve_dns_tcp(&dns_tcp, &table, &reporter, MAX_CONCURRENT_CONNS)
        });
    }
    serve_captured(
        &captured,
        original_dst,
        table,
        reporter,
        uds,
        MAX_CONCURRENT_CONNS,
    );
}

/// The UDP resolver. The socket is bound to loopback on purpose: the redirect rewrites the
/// destination to `127.0.0.1`, and replying from that same address is what makes the conntrack
/// entry translate the source back to the address the client sent to. A reply from any other local
/// address would be dropped by the client as coming from the wrong server.
fn serve_dns_udp(sock: &std::net::UdpSocket, table: &Mutex<FakeIps>, reporter: &Reporter) {
    let mut buf = [0u8; DNS_MAX];
    loop {
        let Ok((n, peer)) = sock.recv_from(&mut buf) else {
            continue;
        };
        if let Some(reply) = answer_query(&buf[..n], table, reporter) {
            let _ = sock.send_to(&reply, peer);
        }
    }
}

/// The TCP resolver, for clients configured with `options use-vc` and for any answer a client
/// retries over TCP. One connection carries **several** queries (RFC 7766), so each is served until
/// the peer closes; serving only the first is a hang for every client that reuses the connection.
/// `most` is how many are served at once, [`MAX_CONCURRENT_CONNS`] outside a test.
fn serve_dns_tcp(
    listener: &TcpListener,
    table: &Arc<Mutex<FakeIps>>,
    reporter: &Arc<Reporter>,
    most: usize,
) {
    let cap = super::conncap::ConnCap::new(most);
    let mut faults = super::conncap::Faults::of("net-tap-dns");
    loop {
        let Some((stream, _)) = faults.past(listener.accept()) else {
            continue;
        };
        // At the ceiling the connection is let go rather than queued: a resolver that answers late
        // is a client that hangs, and the client's own retry is the better wait.
        let Some(slot) = cap.take() else { continue };
        let table = Arc::clone(table);
        let reporter = Arc::clone(reporter);
        super::conncap::spawn_conn("net-tap-dns", move || {
            let _slot = slot;
            let _ = serve_dns_stream(stream, &table, &reporter, CONNECT_TIMEOUT);
        });
    }
}

/// Serve one DNS-over-TCP connection: length-prefixed queries, answered in order, until the peer
/// closes. A message the tap does not answer is dropped and the loop continues — a workload cannot
/// take its own resolver down (and with it the cage's egress) by writing rubbish at it.
///
/// `idle` bounds every read and every write. A peer that keeps asking and never reads its answers
/// fills both sockets' buffers, and the next answer's write then waits for a reader that is not
/// coming: without a bound there, the connection would hold its thread and its slot until the cage
/// exits, and a cage could fill every slot the TCP resolver has that way.
fn serve_dns_stream(
    mut stream: TcpStream,
    table: &Mutex<FakeIps>,
    reporter: &Reporter,
    idle: Duration,
) -> io::Result<()> {
    let _ = stream.set_read_timeout(Some(idle));
    let _ = stream.set_write_timeout(Some(idle));
    let mut len = [0u8; 2];
    loop {
        // A short read here is the peer closing between messages, which is ordinary.
        if stream.read_exact(&mut len).is_err() {
            return Ok(());
        }
        let n = usize::from(u16::from_be_bytes(len));
        if n > DNS_MAX {
            return Ok(());
        }
        let mut buf = vec![0u8; n];
        if stream.read_exact(&mut buf).is_err() {
            return Ok(());
        }
        if let Some(reply) = answer_query(&buf, table, reporter) {
            let framed = u16::try_from(reply.len()).map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidData, "reply too long to frame")
            })?;
            stream.write_all(&framed.to_be_bytes())?;
            stream.write_all(&reply)?;
        }
    }
}

/// The captured-TCP loop. `destination` says where a connection was going before the redirect,
/// which is [`original_dst`] outside a test, and `most` is how many are served at once,
/// [`MAX_CONCURRENT_CONNS`] outside one.
fn serve_captured(
    listener: &TcpListener,
    destination: impl Fn(&TcpStream) -> io::Result<SocketAddrV4>,
    table: &Arc<Mutex<FakeIps>>,
    reporter: &Arc<Reporter>,
    uds: &Path,
    most: usize,
) {
    let cap = super::conncap::ConnCap::new(most);
    let mut faults = super::conncap::Faults::of("net-tap");
    loop {
        // The address the client connected from, which the tap states to the proxy so the program
        // behind the connection can be named ([`TAP_SOURCE_HEADER`]).
        let Some((stream, source)) = faults.past(listener.accept()) else {
            continue;
        };
        let dest = match destination(&stream) {
            Ok(dest) => dest,
            Err(e) => {
                // Without the original destination there is no name and nothing to dial. A
                // connection made *directly* to the tap's port is another case: the call answers it
                // with the local address, and the capture reports it under its own name
                // (`Capture::Direct`).
                errln!("__net-tap: no original destination ({e}); connection dropped");
                let _ = stream.shutdown(Shutdown::Both);
                continue;
            }
        };
        let Some(slot) = cap.take() else {
            // At the ceiling, closing is the only answer a captured client can read: it believes it
            // is already talking to its destination, so anything written would be protocol noise.
            let _ = stream.shutdown(Shutdown::Both);
            continue;
        };
        let table = Arc::clone(table);
        let reporter = Arc::clone(reporter);
        let uds = uds.to_path_buf();
        super::conncap::spawn_conn("net-tap", move || {
            let _slot = slot;
            let outcome = serve_capture(stream, dest, Some(source), &table, &uds, CONNECT_TIMEOUT);
            // Two audiences. The egress record gets what [`Capture::report`] judges it is owed, and
            // is the only one a launch has: the configurer stops reading this process's standard
            // error once the tap serves, so that no line of it lands on the session's terminal. A
            // tap started by hand says there everything the proxy cannot see. A proxied capture is
            // left out, being an ordinary request in the record already.
            if !matches!(outcome, Capture::Proxied { .. }) {
                errln!("__net-tap: {}", outcome.describe());
            }
            outcome.report(&reporter);
        });
    }
}

#[cfg(test)]
mod tests;

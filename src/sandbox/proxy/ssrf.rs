//! The address a connect path is allowed to dial: resolve the host, classify what came back as
//! public / private / blocked, set apart the public addresses this machine itself holds, and decide
//! whether the proxy may connect to it for this host and deciding rule.
//!
//! The proxy runs on the host with full network reach, so an allowlisted *hostname* (or a rebound
//! DNS answer for it) resolving to an internal address would be an SSRF vector; the guard below is
//! applied before every upstream connection. The supervisor applies it ([`permitted`]) to every
//! connection it opens on the proxy's behalf, and the proxy records what it was refused in one place
//! ([`ProxyCtx::check`](super::ProxyCtx::check), [`ProxyCtx::connect`](super::ProxyCtx::connect)),
//! so a connect path cannot be turned down without the counter, the log and the notification saying
//! so.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

use serde::{Deserialize, Serialize};

use crate::allowlist::{self, Rule, RuleKind};

/// Whether a resolved address is public, a private/internal range, or one that is refused
/// outright. The proxy runs on the host with full network reach, so an allowlisted *hostname*
/// (or a rebound DNS answer for it) resolving to an internal address would be an SSRF vector;
/// this classification is the post-resolution guard.
enum IpClass {
    /// A routable public address — reachable subject to the policy.
    Public,
    /// An address that is not the public Internet's: loopback, RFC1918, ULA, CGNAT, and the ranges
    /// IANA set aside for something else (TEST-NET, benchmarking, documentation, reserved, "this
    /// network", the IETF protocol assignments, the deprecated v6 site-local prefix).
    ///
    /// Reachable only when the policy explicitly named this exact host (an intentional internal
    /// target).
    ///
    /// The set-aside ranges sit here rather than under [`Self::Blocked`] because a lab or a VPN does put
    /// them on a local interface — 198.18.0.0/15 is what several VPN and DNS clients route
    /// internally — so refusing them outright would deny a destination a user deliberately
    /// configured, with no way to say otherwise. This class is exactly the bargain that case wants:
    /// a wildcard or a regex cannot reach them, and a rule naming the host can.
    Private,
    /// Link-local (incl. cloud metadata `169.254.169.254` / `fe80::/10`), the metadata endpoints
    /// clouds serve elsewhere ([`CLOUD_METADATA`]), multicast, or the unspecified address — never
    /// reachable, even if explicitly listed.
    Blocked,
}

/// The metadata endpoints clouds serve outside the link-local ranges. Each lies in a range that is
/// public or that a rule naming the host opens, so its range alone would let a request reach the
/// credentials of the machine sbx runs on.
const CLOUD_METADATA: [IpAddr; 4] = [
    // Azure's WireServer, among the public addresses.
    IpAddr::V4(Ipv4Addr::new(168, 63, 129, 16)),
    // Alibaba Cloud's, in the CGNAT range.
    IpAddr::V4(Ipv4Addr::new(100, 100, 100, 200)),
    // Oracle Cloud's, in the IETF protocol assignments.
    IpAddr::V4(Ipv4Addr::new(192, 0, 0, 192)),
    // AWS's over IPv6, in the unique-local range.
    IpAddr::V6(Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254)),
];

/// `ip` as the guard reads it. An IPv6 address that embeds a v4 at a fixed place (mapped,
/// compatible, NAT64's well-known prefix, 6to4, Teredo) is read as that v4, so an internal/metadata
/// v4 cannot dodge the v4 guard wearing a v6 spelling (e.g. `64:ff9b::a9fe:a9fe`, NAT64 of
/// `169.254.169.254`). A prefix a network picks for its own NAT64 is not unwrapped: where its v4
/// sits depends on that prefix's length, which the address does not carry. The local-use
/// `64:ff9b:1::/48` is set aside whole by [`classify_v6`] instead.
fn unwrapped(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(_) => ip,
        IpAddr::V6(v6) => allowlist::embedded_v4(v6).map_or(ip, IpAddr::V4),
    }
}

fn classify_ip(ip: IpAddr) -> IpClass {
    let ip = unwrapped(ip);
    if CLOUD_METADATA.contains(&ip) {
        return IpClass::Blocked;
    }
    match ip {
        IpAddr::V4(v4) => classify_v4(v4),
        IpAddr::V6(v6) => classify_v6(v6),
    }
}

fn classify_v4(v4: Ipv4Addr) -> IpClass {
    // link-local covers the cloud metadata address 169.254.169.254; `CLOUD_METADATA` has the others
    if v4.is_link_local() || v4.is_unspecified() || v4.is_multicast() || v4.is_broadcast() {
        return IpClass::Blocked;
    }
    let o = v4.octets();
    // loopback, RFC1918, and the CGNAT shared range 100.64.0.0/10
    if v4.is_loopback() || v4.is_private() || (o[0] == 100 && (64..=127).contains(&o[1])) {
        return IpClass::Private;
    }
    // The ranges IANA set aside for something other than the public Internet: TEST-NET-1/2/3
    // (RFC 5737), the RFC 2544 benchmarking range 198.18.0.0/15, the reserved 240.0.0.0/4, and
    // "this network" 0.0.0.0/8 (RFC 6890), a source-only range that Linux nonetheless routes as
    // unicast, so a dial to it leaves through the default route. Its bottom address is the
    // unspecified one, refused above.
    // Falling through to `Public` said they were ordinary destinations, which is a wrong answer in
    // the one place a wrong answer is read out loud: `sbx test net` shares this decision, so it
    // predicted `198.18.0.0/15` reachable while a real request to it dies at the dial with
    // `502 upstream-unreachable`. The broadcast address is a member of the last range and was
    // already refused above, which is why that check comes first.
    //
    // Written by octets, like the CGNAT range beside it, because `is_benchmarking` and
    // `is_reserved` are still unstable; `is_documentation` is not, so TEST-NET uses it.
    //
    // The IETF protocol assignments 192.0.0.0/24 (RFC 6890) are set aside the same way, save the two
    // anycast addresses IANA marks globally reachable inside them, Port Control Protocol's
    // 192.0.0.9 (RFC 7723) and TURN's 192.0.0.10 (RFC 8155), which stay public. So is the 6to4 relay
    // anycast prefix 192.88.99.0/24, withdrawn by RFC 7526.
    if v4.is_documentation()
        || o[0] == 0
        || (o[0] == 198 && (o[1] == 18 || o[1] == 19))
        || o[0] >= 240
        || (o[0] == 192 && o[1] == 0 && o[2] == 0 && !matches!(o[3], 9 | 10))
        || (o[0] == 192 && o[1] == 88 && o[2] == 99)
    {
        return IpClass::Private;
    }
    IpClass::Public
}

fn classify_v6(v6: Ipv6Addr) -> IpClass {
    let s = v6.segments();
    // link-local fe80::/10, multicast ff00::/8, unspecified ::
    if v6.is_unspecified() || v6.is_multicast() || (s[0] & 0xffc0) == 0xfe80 {
        return IpClass::Blocked;
    }
    // loopback ::1, unique-local fc00::/7, the site-local fec0::/10 that unique-local replaced
    // (RFC 3879), the documentation prefixes 2001:db8::/32 and 3fff::/20 (RFC 9637), and the IETF
    // protocol assignments 2001::/23 (RFC 2928), the benchmarking prefix 2001:2::/48 among them,
    // save the blocks IANA marks globally reachable inside them (`ietf_assignment_reachable`): the
    // v6 half of the same rule the v4 classifier applies to TEST-NET, to 198.18.0.0/15 and to
    // 192.0.0.0/24. Teredo, 2001::/32, never reaches here: it is unwrapped to its v4 first. The
    // discard-only 100::/64 (RFC 6666), the dummy prefix 100:0:0:1::/64 (RFC 9780) and the SRv6
    // SIDs 5f00::/16 (RFC 9602) are not globally reachable either. The local-use NAT64 prefix
    // 64:ff9b:1::/48 (RFC 8215) is not, and where it carries a v4 depends on a length the address
    // does not tell, so it is set aside whole rather than unwrapped: a public host a network
    // reaches only through it is reached by a rule naming that host.
    if v6.is_loopback()
        || (s[0] & 0xfe00) == 0xfc00
        || (s[0] & 0xffc0) == 0xfec0
        || (s[0] == 0x2001 && s[1] == 0x0db8)
        || (s[0] == 0x3fff && (s[1] & 0xf000) == 0)
        || (s[0] == 0x2001 && s[1] < 0x0200 && !ietf_assignment_reachable(s))
        || (s[0] == 0x0100 && s[1] == 0 && s[2] == 0 && s[3] <= 1)
        || s[0] == 0x5f00
        || (s[0] == 0x0064 && s[1] == 0xff9b && s[2] == 0x0001)
    {
        return IpClass::Private;
    }
    IpClass::Public
}

/// Whether `s`, the segments of an address inside the IETF protocol assignments `2001::/23`, falls
/// in one of the blocks IANA marks globally reachable there: the anycast addresses `2001:1::1` to
/// `2001:1::3` (Port Control Protocol, TURN, DNS-SD's registration protocol), AMT's `2001:3::/32`,
/// AS112-v6's `2001:4:112::/48`, ORCHIDv2's `2001:20::/28` and the drone entity tags'
/// `2001:30::/28`.
fn ietf_assignment_reachable(s: [u16; 8]) -> bool {
    (s[1] == 0x0001 && s[2..7] == [0; 5] && (1..=3).contains(&s[7]))
        || s[1] == 0x0003
        || (s[1] == 0x0004 && s[2] == 0x0112)
        || matches!(s[1] & 0xfff0, 0x0020 | 0x0030)
}

/// Why the post-resolution guard refuses an address the policy permitted. Carried out of
/// [`ip_refusal`] so a caller can say *which* guard fired: the proxy only needs the boolean, but
/// `sbx test net` reports the reason, and both read it from the one decision below.
pub(crate) enum AddrRefusal {
    /// A private/loopback address whose deciding rule does not name that exact host.
    PrivateWithoutExactHost,
    /// Link-local, cloud metadata, multicast, or the unspecified address: never reachable, however
    /// the policy is written.
    NeverReachable,
}

/// Why the proxy would refuse to connect to `ip` for a request to `host` that the policy permitted
/// via `deciding`, or `None` when it may connect. Public addresses are reachable; a private address
/// is reachable only when [`opens_private_address`] says so (a deliberate internal target — not a
/// `*.domain`/regex/built-in match, which would turn into an SSRF wildcard); a blocked address never
/// is. The single decision behind the guard every upstream connection passes ([`permitted`]), the
/// check a reused connection passes ([`Reached::serves`]), and the `sbx test net` tester, which
/// would otherwise mispredict a private target.
///
/// It reads the address alone. Whether a public one is this machine's own takes the interfaces of
/// the host, which the supervisor reads when it opens a connection.
pub(crate) fn ip_refusal(ip: IpAddr, host: &str, deciding: Option<&Rule>) -> Option<AddrRefusal> {
    match classify_ip(ip) {
        IpClass::Public => None,
        IpClass::Blocked => Some(AddrRefusal::NeverReachable),
        IpClass::Private if opens_private_address(host, deciding) => None,
        IpClass::Private => Some(AddrRefusal::PrivateWithoutExactHost),
    }
}

/// Whether the rule that permitted this request may reach a **private** address for `host`: it names
/// the exact host ([`names_exact_host`]) *and* somebody wrote it.
///
/// The origin half answers for the built-in self-equip allow set
/// ([`builtin_allow_rules`](super::builtin_allow_rules)), which is unioned into every policy in every
/// posture. Its entries for one host, `github.com` among them, classify as `RuleKind::Host` and pass
/// the exact-host test, where a `*.` entry does not. On the name alone, a cage with an empty
/// allowlist would reach a private address for a name no user ever wrote down, whenever the host's
/// own resolver maps one of them somewhere internal: split-horizon DNS pointing `github.com` at an
/// appliance on 10.x, an `address=/github.com/127.0.0.1` blocklist entry, an NXDOMAIN-hijacking
/// resolver.
///
/// The exception exists for a target the operator deliberately named; a rule nobody wrote names
/// nothing, so the built-in lane can only ever reach a public address.
///
/// The lane is identified by [`Rule::builtin`], the flag
/// [`builtin_allow_rules`](super::builtin_allow_rules) stamps on the entries it builds and nothing
/// else sets. Authorship is what the exception turns on, so authorship is what the rule records.
///
/// Asking the rule's **reach** instead — comparing it against the built-in set by value — answers
/// the wrong question wherever the two shapes coincide. `Rule`'s equality is its match (kind,
/// methods, layer), and a written rule is rewritten into a built-in entry's shape by an ordinary
/// configuration: under an app profile whose `default_methods` is `{GET,HEAD}`, a bare
/// `allow github.com` becomes `{GET,HEAD} github.com:443`, which is the built-in entry byte for
/// byte. A value comparison then withheld the exception from a rule the operator had written, and
/// the only way back was to write something the built-in lane does not already say.
///
/// The flag has no such ambiguity, and it needs no tie-break either: the built-ins are appended
/// *after* the user's rules ([`union_with_builtin`](super::union_with_builtin)) and the matcher
/// returns the first rule that matches, so where both would match, the deciding rule is the
/// written one and carries `builtin: false`. Reading a flag is also cheaper than rebuilding the
/// built-in set per call, though the path is reached only for an address already classified
/// private whose rule already names the host.
pub(crate) fn opens_private_address(host: &str, deciding: Option<&Rule>) -> bool {
    names_exact_host(host, deciding) && !decided_by_builtin(deciding)
}

/// Whether the deciding rule is one of the always-on self-equip entries rather than one somebody
/// wrote. See [`opens_private_address`] for why authorship is the question.
fn decided_by_builtin(deciding: Option<&Rule>) -> bool {
    deciding.is_some_and(|rule| rule.builtin)
}

/// Whether the proxy may connect to `ip` for a request to `host` the policy permitted via
/// `deciding`: [`ip_refusal`] read as a boolean, which is all the guard needs. Private to this
/// module: a connection reaches it through [`permitted`], whose refusal the proxy records where the
/// supervisor's answer comes in.
fn ip_permitted(ip: IpAddr, host: &str, deciding: Option<&Rule>) -> bool {
    ip_refusal(ip, host, deciding).is_none()
}

/// Why a connect path may not reach a host its policy allowed: the name did not resolve, every
/// address it resolved to is one the guard refuses, none of them answered, or the supervisor, asked
/// for the connection, turned it down. Each is answered to the client, so each knows the status to
/// answer with, the stable `x-sbx-egress-reason` token, and the sentence the refusal body repeats:
/// the connect paths differ in how they write a refusal, not in what it says. It crosses the link
/// as the supervisor's answer, so it is the supervisor's word for what went wrong.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(super) enum ConnectRefusal {
    /// The name did not resolve. An *error*, not a refusal: the policy said yes, so it is logged as
    /// one and moves no counter — the whole point of the distinction is that this reads differently
    /// from "we said no".
    Dns,
    /// Every resolved address was never-reachable, or was private or this machine's own and the
    /// deciding rule names no exact host. A security guard firing, so it is counted and announced
    /// like the others.
    Ssrf,
    /// No permitted address accepted a connection, or this machine's own addresses could not be
    /// read to tell them from the host's. An error like [`Self::Dns`]: the policy said yes and the
    /// host was not reached.
    Unreachable,
    /// The supervisor's own copy of the policy refused a connection the proxy had admitted. An
    /// honest proxy meets it only when the two copies differ for a moment (a `--session` rule the
    /// supervisor has sent and the proxy not yet installed), and it refuses in the safe direction.
    Supervisor,
    /// The supervisor was already answering as many of the proxy's questions as it answers at once,
    /// or could not start the thread to answer this one.
    Busy,
}

impl ConnectRefusal {
    /// The status line the HTTP/1.1 paths write.
    pub(super) fn status_line(&self) -> &'static str {
        match self {
            Self::Dns | Self::Unreachable => "502 Bad Gateway",
            Self::Ssrf | Self::Supervisor => "403 Forbidden",
            Self::Busy => "503 Service Unavailable",
        }
    }

    /// The same status for the HTTP/2 path, which frames it rather than writing it.
    pub(super) fn status(&self) -> http::StatusCode {
        match self {
            Self::Dns | Self::Unreachable => http::StatusCode::BAD_GATEWAY,
            Self::Ssrf | Self::Supervisor => http::StatusCode::FORBIDDEN,
            Self::Busy => http::StatusCode::SERVICE_UNAVAILABLE,
        }
    }

    /// The stable reason token: the `x-sbx-egress-reason` header, and the reason in the log.
    pub(super) fn tag(&self) -> &'static str {
        match self {
            Self::Dns => "dns-failure",
            Self::Ssrf => "ssrf-blocked",
            Self::Unreachable => "upstream-unreachable",
            Self::Supervisor => "supervisor-denied",
            Self::Busy => "supervisor-busy",
        }
    }

    /// The sentence the refusal body carries, naming the host and port the client asked for.
    pub(super) fn message(&self, host: &str, port: u16) -> String {
        match self {
            Self::Dns => format!("DNS resolution failed for `{host}`"),
            Self::Ssrf => format!(
                "`{host}` resolved only to addresses outside the public Internet (loopback, private, \
                 link-local or metadata, or a range IANA sets aside) or to this machine's own; a \
                 rule the operator wrote naming that exact host reaches a private one or this \
                 machine, a built-in rule never does, and none reaches a link-local or metadata one"
            ),
            Self::Unreachable => format!("`{host}:{port}` is allowed but could not be reached"),
            Self::Supervisor => format!(
                "the supervisor's copy of the network policy refused `{host}:{port}` (a session \
                 rule changed while the request was decided)"
            ),
            Self::Busy => {
                "the supervisor is already opening as many connections as it opens at once (retry \
                 when one completes)"
                    .to_string()
            }
        }
    }
}

/// Lists this machine's own addresses, injectable so a test can say which they are.
pub(super) type OwnAddresses = Arc<dyn Fn() -> io::Result<Vec<IpAddr>> + Send + Sync>;

/// The addresses this machine's interfaces hold, in the network namespace of the caller. Read anew
/// at each call: an interface comes and goes with a VPN or a network, and a list kept from before
/// would miss the address that just came.
pub(super) fn interface_addresses() -> io::Result<Vec<IpAddr>> {
    let mut list: *mut libc::ifaddrs = std::ptr::null_mut();
    // SAFETY: the call only writes, through the pointer it is given, the head of a list it allocates.
    if unsafe { libc::getifaddrs(&mut list) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let mut found = Vec::new();
    let mut next = list;
    // SAFETY: `next` is the head of the list or a link of it, null past the last entry, and every
    // entry lives until the list is freed below.
    while let Some(entry) = unsafe { next.as_ref() } {
        // SAFETY: an entry's address is null or a socket address of the family it states.
        found.extend(unsafe { socket_address(entry.ifa_addr) });
        next = entry.ifa_next;
    }
    // SAFETY: the list the call above allocated, freed once, with no entry of it still borrowed.
    unsafe { libc::freeifaddrs(list) };
    Ok(found)
}

/// The IP address `addr` holds, or `None` when it is null or of another family.
///
/// # Safety
///
/// `addr` is null, or points to a socket address of the size the family it states has.
unsafe fn socket_address(addr: *const libc::sockaddr) -> Option<IpAddr> {
    // SAFETY: non-null here, and every socket address starts with its family.
    let family = unsafe { addr.as_ref() }?.sa_family;
    match i32::from(family) {
        libc::AF_INET => {
            // SAFETY: the family says this is a `sockaddr_in`.
            let v4 = unsafe { addr.cast::<libc::sockaddr_in>().read_unaligned() };
            // The address is kept in network order, so its bytes in memory are its octets.
            Some(IpAddr::from(v4.sin_addr.s_addr.to_ne_bytes()))
        }
        libc::AF_INET6 => {
            // SAFETY: the family says this is a `sockaddr_in6`.
            let v6 = unsafe { addr.cast::<libc::sockaddr_in6>().read_unaligned() };
            Some(IpAddr::from(v6.sin6_addr.s6_addr))
        }
        _ => None,
    }
}

/// Whether `ip` is one of `own`, in whichever spelling.
fn among(ip: IpAddr, own: &[IpAddr]) -> bool {
    own.contains(&ip) || own.contains(&unwrapped(ip))
}

/// The address a connection was opened to, as the supervisor that opened it tells the proxy. A
/// connection outlives the request it was opened for, and the proxy, which has no interface to
/// read, could not tell by itself that the address is this machine's own.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct Reached {
    pub(super) ip: IpAddr,
    /// Whether the address is this machine's own, or may be: the list of them could not be read.
    pub(super) own: bool,
}

impl Reached {
    /// The address `ip`, which [`permitted`] let a request to `host`, permitted by `deciding`,
    /// reach. The list of `own` addresses is read only under a rule that opens them: under any
    /// other, [`permitted`] kept none.
    pub(super) fn at(ip: IpAddr, host: &str, deciding: Option<&Rule>, own: &OwnAddresses) -> Self {
        let own =
            opens_private_address(host, deciding) && own().map_or(true, |own| among(ip, &own));
        Reached { ip, own }
    }

    /// Whether a connection to this address may carry a request to `host` that its policy permitted
    /// by `deciding`: the address passes the guard a connection opened for that request would.
    pub(super) fn serves(self, host: &str, deciding: Option<&Rule>) -> bool {
        ip_permitted(self.ip, host, deciding)
            && (!self.own || opens_private_address(host, deciding))
    }
}

/// The addresses among `ips` the guard lets a request to `host`, permitted by `deciding`, reach, in
/// resolution order; or [`ConnectRefusal::Ssrf`] when it lets none. The guard alone, recording
/// nothing: the supervisor applies it to every connection it opens for the proxy, and the proxy
/// records what it is told.
///
/// `own` lists this machine's own addresses. A public one among them (a server's, or the global IPv6
/// address of a workstation) is held to the rule a private one is: the kernel delivers what is sent
/// there without it leaving the machine, so it reaches a service bound to every interface that a
/// firewall keeps from the Internet, and no range tells it from any other public address. The list is
/// read only when it can change the answer, and a list that cannot be read leaves no address
/// cleared.
pub(super) fn permitted(
    ips: &[IpAddr],
    host: &str,
    deciding: Option<&Rule>,
    own: &OwnAddresses,
) -> Result<Vec<IpAddr>, ConnectRefusal> {
    // *Every* permitted address, in resolution order — not the first one. The guard is applied to
    // each, so nothing here widens what may be dialled; what changes is that a caller can move on
    // from an address that will not connect. Keeping only the first meant a multi-homed host whose
    // first A record was out of service answered `502 upstream-unreachable`, where an ordinary
    // client — which walks the list — would have reached the second.
    let mut permitted: Vec<IpAddr> = ips
        .iter()
        .copied()
        .filter(|ip| ip_permitted(*ip, host, deciding))
        .collect();
    if !permitted.is_empty() && !opens_private_address(host, deciding) {
        let own = own().map_err(|_| ConnectRefusal::Unreachable)?;
        permitted.retain(|ip| !among(*ip, &own));
    }
    if permitted.is_empty() {
        return Err(ConnectRefusal::Ssrf);
    }
    Ok(permitted)
}

/// Open one TCP connection to `ip:port`, bounded by `timeout`.
///
/// The bound is the whole point, and it is what every caller here was missing. `TcpStream::connect`
/// has no deadline of its own: a destination that drops SYN silently -- a firewall configured to
/// blackhole rather than reject, which is the common shape -- holds the calling thread for the
/// kernel's own retry schedule, which is on the order of two minutes. These are the proxy's
/// synchronous planes, so that thread is one of a bounded pool serving the cage; enough such
/// requests and the pool is gone, and every later egress attempt is refused with the connection cap
/// while nothing is actually connected.
///
/// `ctx.timeout` is the right bound because it is already what the sockets below get for reads and
/// writes: a caller that would not wait this long for a byte has no reason to wait longer for the
/// handshake that precedes it. The asynchronous h2 plane already wraps its own connect in
/// `tokio::time::timeout(ctx.timeout, ..)`; this is that rule for the three synchronous ones.
pub(super) fn dial_bounded(
    ip: IpAddr,
    port: u16,
    timeout: std::time::Duration,
) -> std::io::Result<std::net::TcpStream> {
    std::net::TcpStream::connect_timeout(&std::net::SocketAddr::new(ip, port), timeout)
}

/// Whether `deciding` is an explicit, exact-host rule for `host` (not a wildcard/regex). With no
/// deciding rule — an allow-by-default verdict — it is not, so a private/loopback address is refused
/// (a denylist opens public egress, not the host's own internal services).
///
/// This is the *syntactic* half of the private-IP exception; [`opens_private_address`] is the whole
/// of it and is what the guard reads. The credential planes use this one directly, to ask whether an
/// injection's `to` rule names the host a response came from — a question about the rule's shape, not
/// about who wrote it.
pub(crate) fn names_exact_host(host: &str, deciding: Option<&Rule>) -> bool {
    let Some(deciding) = deciding else {
        return false;
    };
    let h = allowlist::canonical_host(host);
    match &deciding.kind {
        RuleKind::Host(rh, _) => *rh == h,
        RuleKind::Url { host: rh, .. } => *rh == h,
        RuleKind::Ip(rip, _) => rip.to_string() == h,
        RuleKind::Subdomain(..) | RuleKind::Regex { .. } => false,
    }
}

#[cfg(test)]
mod tests {

    /// The local-use NAT64 prefix `64:ff9b:1::/48` is set aside whole, its bottom and its top, as the
    /// ranges IANA marks not globally reachable are, while its neighbours stay public and the
    /// well-known prefix `64:ff9b::/96` is still unwrapped to the v4 it carries. Each address is
    /// checked on its own, and every one classified another way is named.
    #[test]
    fn the_local_use_nat64_prefix_is_set_aside_and_the_well_known_one_still_unwrapped() {
        let name = |class: IpClass| match class {
            IpClass::Public => "public",
            IpClass::Private => "private",
            IpClass::Blocked => "blocked",
        };
        let mut wrong = Vec::new();
        for (addr, want) in [
            ("64:ff9b:1::", "private"),
            ("64:ff9b:1::a9fe:a9fe", "private"),
            ("64:ff9b:1:ffff:ffff:ffff:ffff:ffff", "private"),
            ("64:ff9b:2::1", "public"),
            ("64:ff9b:0:ffff::1", "public"),
            ("64:ff9b::101:101", "public"),
            ("64:ff9b::7f00:1", "private"),
            ("64:ff9b::a9fe:a9fe", "blocked"),
        ] {
            let got = name(classify_ip(addr.parse().unwrap()));
            if got != want {
                wrong.push(format!("{addr}: {got}, wants {want}"));
            }
        }
        assert!(wrong.is_empty(), "{wrong:?}");
    }

    /// The other v6 blocks IANA marks not globally reachable are set aside too: the IETF protocol
    /// assignments `2001::/23`, save the blocks it marks reachable inside them, the discard-only
    /// `100::/64`, the dummy prefix `100:0:0:1::/64` and the SRv6 SIDs `5f00::/16`. Their
    /// reachable members and their neighbours stay public. Each address is checked on its own, and
    /// every one classified another way is named.
    #[test]
    fn the_other_v6_blocks_iana_marks_unreachable_are_set_aside() {
        let name = |class: IpClass| match class {
            IpClass::Public => "public",
            IpClass::Private => "private",
            IpClass::Blocked => "blocked",
        };
        let mut wrong = Vec::new();
        for (addr, want) in [
            ("2001:1::", "private"),
            ("2001:1::4", "private"),
            ("2001:1::1:0:1", "private"),
            ("2001:1::1", "public"),
            ("2001:1::2", "public"),
            ("2001:1::3", "public"),
            ("2001:2:1::1", "private"),
            ("2001:3::1", "public"),
            ("2001:3:ffff:ffff::1", "public"),
            ("2001:4::1", "private"),
            ("2001:4:112::1", "public"),
            ("2001:4:112:ffff::1", "public"),
            ("2001:4:113::1", "private"),
            ("2001:5:112::1", "private"),
            ("2001:10::1", "private"),
            ("2001:20::1", "public"),
            ("2001:2f:ffff::1", "public"),
            ("2001:30::1", "public"),
            ("2001:3f:ffff::1", "public"),
            ("2001:40::1", "private"),
            ("2001:1ff:ffff::1", "private"),
            ("2001:200::1", "public"),
            ("100::", "private"),
            ("100::ffff:ffff:ffff:ffff", "private"),
            ("100:0:0:1::1", "private"),
            ("100:0:0:1:ffff:ffff:ffff:ffff", "private"),
            ("100:0:0:2::1", "public"),
            ("100:0:1::1", "public"),
            ("100:1::1", "public"),
            ("5f00::1", "private"),
            ("5f00:ffff:ffff::1", "private"),
            ("5eff:ffff::1", "public"),
            ("5f01::1", "public"),
        ] {
            let got = name(classify_ip(addr.parse().unwrap()));
            if got != want {
                wrong.push(format!("{addr}: {got}, wants {want}"));
            }
        }
        assert!(wrong.is_empty(), "{wrong:?}");
    }

    /// Every metadata endpoint is refused under the rule that opens the most, one naming the address
    /// itself, whichever range it lies in and in a v6 spelling of a v4 one. The addresses beside each
    /// keep the class of their range: the refusal is of the endpoint, not of what surrounds it.
    #[test]
    fn a_cloud_metadata_endpoint_is_never_reachable() {
        for endpoint in [
            "169.254.169.254",
            "168.63.129.16",
            "100.100.100.200",
            "192.0.0.192",
            "fd00:ec2::254",
            "::ffff:168.63.129.16",
            "64:ff9b::a83f:8110",
        ] {
            let ip: IpAddr = endpoint.parse().unwrap();
            let host = unwrapped(ip).to_string();
            let rule = match unwrapped(ip) {
                IpAddr::V4(v4) => allowlist::classify(&v4.to_string()).unwrap(),
                IpAddr::V6(v6) => allowlist::classify(&format!("[{v6}]")).unwrap(),
            };
            assert!(
                names_exact_host(&host, Some(&rule)),
                "the rule names {host}, so its class is all that refuses it"
            );
            assert!(
                matches!(
                    ip_refusal(ip, &host, Some(&rule)),
                    Some(AddrRefusal::NeverReachable)
                ),
                "{endpoint} is reachable under a rule naming it"
            );
        }
        let c = |s: &str| classify_ip(s.parse().unwrap());
        for beside in ["168.63.129.15", "168.63.129.17"] {
            assert!(matches!(c(beside), IpClass::Public), "{beside}");
        }
        for beside in [
            "100.100.100.199",
            "100.100.100.201",
            "192.0.0.191",
            "192.0.0.193",
            "fd00:ec2::253",
            "fd00:ec2::255",
        ] {
            assert!(matches!(c(beside), IpClass::Private), "{beside}");
        }
    }

    /// A public address this machine holds is reached only under a rule the operator wrote naming
    /// the host, as a private one is: not under a wildcard, a regex, a built-in rule or an
    /// allow-by-default verdict, and not in a v6 spelling of it either. Another public address stays
    /// reachable under all of them, beside it in the same answer included.
    #[test]
    fn a_public_address_of_this_machine_takes_a_rule_naming_the_host() {
        let v4 = IpAddr::from([93, 184, 216, 34]);
        let v6: IpAddr = "2606:4700:4700::1111".parse().unwrap();
        let other = IpAddr::from([1, 1, 1, 1]);
        let own: OwnAddresses = Arc::new(move || Ok(vec![v4, v6]));

        let wild = allowlist::classify("*.test").unwrap();
        let regex = allowlist::classify("re:.*").unwrap();
        let mut builtin = allowlist::classify("api.test").unwrap();
        builtin.builtin = true;
        for deciding in [Some(&wild), Some(&regex), Some(&builtin), None] {
            for ip in [
                v4,
                v6,
                "::ffff:93.184.216.34".parse().unwrap(),
                "64:ff9b::5db8:d822".parse().unwrap(),
            ] {
                assert_eq!(
                    permitted(&[ip], "api.test", deciding, &own),
                    Err(ConnectRefusal::Ssrf),
                    "{ip} under {deciding:?}"
                );
            }
            assert_eq!(
                permitted(&[v4, other, v6], "api.test", deciding, &own),
                Ok(vec![other]),
                "under {deciding:?}"
            );
        }

        let exact = allowlist::classify("api.test").unwrap();
        assert_eq!(
            permitted(&[v4, other, v6], "api.test", Some(&exact), &own),
            Ok(vec![v4, other, v6])
        );
    }

    /// An address of this machine that carries a v4 in it is told as the interface holds it, not only
    /// as the v4 it is read as: a 6to4 address is on an interface where its v4 may not be.
    #[test]
    fn an_address_of_this_machine_is_known_in_the_spelling_its_interface_holds() {
        let six_to_four: IpAddr = "2002:808:808::1".parse().unwrap();
        let own: OwnAddresses = Arc::new(move || Ok(vec![six_to_four]));
        let wild = allowlist::classify("*.test").unwrap();
        assert_eq!(
            permitted(&[six_to_four], "api.test", Some(&wild), &own),
            Err(ConnectRefusal::Ssrf)
        );
    }

    /// A connection carries a request only where one opened for that request could go. One to this
    /// machine's own address, public or not, is for a rule naming the host; one to another public
    /// address is for any; and where the list of own addresses could not be read, the address counts
    /// as one of them.
    #[test]
    fn a_connection_serves_the_requests_that_could_reach_its_address() {
        let exact = allowlist::classify("api.test").unwrap();
        let wild = allowlist::classify("*.test").unwrap();
        let mut builtin = exact.clone();
        builtin.builtin = true;
        let mine = IpAddr::from([93, 184, 216, 34]);
        let holds: OwnAddresses = Arc::new(move || Ok(vec![mine]));
        let unreadable: OwnAddresses = Arc::new(|| Err(io::ErrorKind::Other.into()));
        for (ip, own, others) in [
            (mine, &holds, false),
            (IpAddr::from([1, 1, 1, 1]), &holds, true),
            (IpAddr::from([1, 1, 1, 1]), &unreadable, false),
            (IpAddr::from([10, 0, 0, 5]), &holds, false),
        ] {
            let reached = Reached::at(ip, "api.test", Some(&exact), own);
            assert!(reached.serves("api.test", Some(&exact)), "{reached:?}");
            for deciding in [Some(&wild), Some(&builtin), None] {
                assert_eq!(
                    reached.serves("api.test", deciding),
                    others,
                    "{reached:?} under {deciding:?}"
                );
            }
        }
    }

    /// This machine's addresses are read only where they can change the answer, and a list that
    /// cannot be read clears nothing: the request fails as one whose host was not reached, since no
    /// guard refused it.
    #[test]
    fn an_unreadable_list_of_own_addresses_clears_no_address() {
        let public = IpAddr::from([93, 184, 216, 34]);
        let private = IpAddr::from([10, 0, 0, 5]);
        let unreadable: OwnAddresses = Arc::new(|| Err(io::Error::other("no interface to read")));
        let wild = allowlist::classify("*.test").unwrap();
        let exact = allowlist::classify("api.test").unwrap();
        for (ip, deciding, want) in [
            (public, &wild, Err(ConnectRefusal::Unreachable)),
            // Refused by its range already, whatever the interfaces hold.
            (private, &wild, Err(ConnectRefusal::Ssrf)),
            // A rule naming the host reaches this machine's own address too.
            (public, &exact, Ok(vec![public])),
        ] {
            assert_eq!(
                permitted(&[ip], "api.test", Some(deciding), &unreadable),
                want,
                "{ip} under {deciding:?}"
            );
        }
    }

    /// The interfaces' addresses are read in both families. What the kernel lets a socket bind is
    /// what tells which loopback this machine has, since a namespace may carry neither; a family it
    /// lacks is recorded as not checked.
    #[test]
    fn the_addresses_of_the_interfaces_are_read_in_both_families() {
        let listed = interface_addresses().unwrap();
        for loopback in ["127.0.0.1", "::1"] {
            let ip: IpAddr = loopback.parse().unwrap();
            match std::net::UdpSocket::bind((ip, 0)) {
                Ok(_) => assert!(listed.contains(&ip), "{ip} is not in {listed:?}"),
                Err(e) => skip_incapable!("no interface holds {ip}: {e}"),
            }
        }
    }

    /// The refusal of an address the guard keeps out says which addresses those are, the ranges
    /// IANA sets aside among them, and what reaches a private one: a rule the operator wrote naming
    /// the exact host, which a built-in rule naming it is not. A
    /// network that reaches public hosts only through a set-aside prefix learns from the refusal
    /// itself that it has to name them. Every phrase it lacks is named.
    #[test]
    fn the_address_refusal_names_the_ranges_and_the_rule_that_reaches_them() {
        let said = ConnectRefusal::Ssrf.message("api.test", 443);
        let missing: Vec<&str> = [
            "`api.test`",
            "a range IANA sets aside",
            "this machine's own",
            "link-local",
            "a rule the operator wrote",
            "a built-in rule never does",
        ]
        .into_iter()
        .filter(|phrase| !said.contains(phrase))
        .collect();
        assert!(missing.is_empty(), "{missing:?} not in {said:?}");
    }

    /// A destination that never answers gives the dial back on the deadline instead of holding the
    /// thread for the kernel's retry schedule.
    ///
    /// `192.0.2.0/24` is TEST-NET-1, reserved by RFC 5737 and routed nowhere, so the SYN goes
    /// unanswered rather than refused. Without a bound this call returns after the kernel has
    /// finished retrying, which is on the order of two minutes; the assertion is on the clock
    /// because that duration is the entire finding. A host that answers instantly with
    /// `EHOSTUNREACH` also satisfies it, which is correct: what must never happen is the wait.
    #[test]
    fn a_dial_to_a_blackholed_address_ends_on_its_deadline() {
        let start = std::time::Instant::now();
        let got = dial_bounded(
            IpAddr::from([192, 0, 2, 1]),
            443,
            std::time::Duration::from_millis(200),
        );
        let waited = start.elapsed();
        // The premise is the address, and it is the host's to keep: TEST-NET-1 is reserved, so
        // nothing routable answers on it — unless something local answers for everything. A cage
        // whose egress is captured, or a network with a transparent proxy, completes the handshake
        // and the dial succeeds. That is not this deadline failing; it is a host on which the
        // deadline has nothing to bound, so the run is counted rather than turned red.
        if got.is_ok() {
            skip_unreachable!(
                "skipping: something on this network accepts TCP to a reserved address, so a \
                 blackhole cannot be staged here"
            );
            return;
        }
        assert!(
            waited < std::time::Duration::from_secs(5),
            "the dial waited {waited:?} for a deadline of 200ms, so it is not the deadline that \
             ended it"
        );
    }

    /// No synchronous plane opens an upstream connection without a deadline.
    ///
    /// The three of them each spelled `TcpStream::connect(..)`, whose only bound is the kernel's,
    /// while the asynchronous h2 plane wrapped its own in `tokio::time::timeout`. Counted rather
    /// than trusted, because the two forms look alike and the difference only shows against a
    /// destination that is deliberately silent.
    #[test]
    fn no_synchronous_plane_dials_without_a_deadline() {
        for (name, source) in [
            ("proxy/mod.rs", include_str!("mod.rs")),
            ("proxy/cleartext.rs", include_str!("cleartext.rs")),
            ("proxy/splice.rs", include_str!("splice.rs")),
        ] {
            let production = crate::testutil::production_half(source);
            assert_eq!(
                production.matches("TcpStream::connect(").count(),
                0,
                "{name} opens an upstream with no deadline — use `ssrf::dial_bounded`, which is \
                 the one definition of that dial"
            );
        }
    }
    use super::*;

    #[test]
    fn the_connect_boolean_and_the_reported_reason_are_one_decision() {
        // The proxy reads a boolean and `sbx test net` reads the reason; if they ever came from two
        // decisions the tester would mispredict exactly what it exists to predict. Pin them to the
        // same call across all three classes and both sides of the exact-host exception.
        //
        // Each case carries the verdict it *should* get, rather than asserting the boolean against
        // `ip_refusal(..).is_none()`: `ip_permitted` is defined as exactly that expression, so
        // comparing the two was a tautology that held whatever the classifier did — the shape of
        // test that cannot fail. Spelling the answer out means a change to `classify_ip` or to the
        // exact-host exception is caught here, and the two readings are still pinned together
        // because both are asserted per case.
        let exact = allowlist::classify("10.0.0.5").unwrap();
        let wild = allowlist::classify("re:.*").unwrap();
        for (ip, host, deciding, permitted) in [
            // Public: reachable however the rule is written.
            ("93.184.216.34", "93.184.216.34", Some(&exact), true),
            ("93.184.216.34", "93.184.216.34", Some(&wild), true),
            // Private: reachable only when the deciding rule names this exact host.
            ("10.0.0.5", "10.0.0.5", Some(&exact), true),
            ("10.0.0.5", "10.0.0.5", Some(&wild), false),
            // No deciding rule at all (an allow-by-default verdict) is not an exact host either.
            ("127.0.0.1", "127.0.0.1", None, false),
            // Blocked: never reachable, even named exactly.
            ("169.254.169.254", "169.254.169.254", Some(&exact), false),
        ] {
            let ip: IpAddr = ip.parse().unwrap();
            assert_eq!(
                ip_permitted(ip, host, deciding),
                permitted,
                "the guard's boolean is wrong for {ip} via {deciding:?}"
            );
            assert_eq!(
                ip_refusal(ip, host, deciding).is_none(),
                permitted,
                "the reported reason disagrees with the boolean for {ip} via {deciding:?}"
            );
        }
        // And the reason discriminates the two refusing classes, which is what the reader needs.
        assert!(matches!(
            ip_refusal("10.0.0.5".parse().unwrap(), "10.0.0.5", Some(&wild)),
            Some(AddrRefusal::PrivateWithoutExactHost)
        ));
        assert!(matches!(
            ip_refusal(
                "169.254.169.254".parse().unwrap(),
                "169.254.169.254",
                Some(&exact)
            ),
            Some(AddrRefusal::NeverReachable)
        ));
    }

    /// The private-address exception belongs to a rule the operator wrote, never to the always-on
    /// self-equip lane.
    ///
    /// `ip_refusal`'s contract names three shapes the exception excludes — `*.domain`, regex, and
    /// built-in — and the code implemented two. Six of the eight built-in entries are bare hosts, so
    /// they classify as `RuleKind::Host` and satisfied the exact-host test; the two `*.` entries are
    /// `Subdomain` and were excluded, which is what made the gap invisible. A cage with an *empty*
    /// allowlist therefore reached a private address for `github.com` whenever the host's own
    /// resolver said so — split-horizon DNS to an appliance on 10.x, a Pi-hole `address=` entry, an
    /// NXDOMAIN-hijacking resolver — with no rule of the user's authorising anything.
    ///
    /// The user-written arm is asserted in the same breath: the exception has to keep working for the
    /// deliberate internal target it exists for, or this would be satisfied by refusing everything.
    #[test]
    fn the_private_address_exception_is_not_granted_to_a_built_in_rule() {
        let private: IpAddr = "127.0.0.1".parse().unwrap();
        let public: IpAddr = "93.184.216.34".parse().unwrap();

        for builtin in super::super::builtin_allow_rules() {
            // The host each built-in entry names, read back off the rule so the two cannot drift.
            let RuleKind::Host(host, _) = &builtin.kind else {
                continue; // the `*.` entries are `Subdomain` and were never granted the exception
            };
            let host = host.clone();
            assert!(
                matches!(
                    ip_refusal(private, &host, Some(&builtin)),
                    Some(AddrRefusal::PrivateWithoutExactHost)
                ),
                "the built-in lane must not reach a private address for `{host}`"
            );
            assert!(
                ip_refusal(public, &host, Some(&builtin)).is_none(),
                "and it must still reach `{host}` on the public Internet"
            );
        }

        // A rule the user wrote for the same host keeps the exception — that is what it is for.
        let mine = allowlist::classify("github.com").unwrap();
        assert!(
            ip_refusal(private, "github.com", Some(&mine)).is_none(),
            "a rule naming the exact host is the deliberate internal target the exception exists for"
        );
        // ...and a wildcard still does not, so the built-in exclusion did not replace that one.
        let wild = allowlist::classify("*.github.com").unwrap();
        assert!(
            matches!(
                ip_refusal(private, "api.github.com", Some(&wild)),
                Some(AddrRefusal::PrivateWithoutExactHost)
            ),
            "a `*.domain` match is still an SSRF wildcard"
        );
    }

    /// A written rule keeps the exception even where a rewrite gives it the built-in lane's shape.
    ///
    /// This is what the origin flag buys over a value comparison. An app profile's
    /// `default_methods` rewrite turns a bare `allow github.com` into `{GET,HEAD} github.com:443`,
    /// which is the built-in entry byte for byte, and `Rule`'s equality is its match. Identifying
    /// the lane by reach therefore withheld the exception from a rule the operator had written,
    /// for no reason they could see and with no remedy but writing something the built-in lane
    /// does not already say. [`Rule::builtin`] records who wrote it instead, so the rewrite is
    /// irrelevant.
    ///
    /// The built-in entry the rewrite reproduced is asserted beside it and refused the exception
    /// the written rule keeps: two rules equal by value, opposite answers. A regression that
    /// granted the exception to everything therefore cannot pass as this property.
    #[test]
    fn a_written_rule_keeps_the_exception_in_the_built_in_lanes_own_shape() {
        use crate::allowlist::{EgressPolicy, Methods};

        let private: IpAddr = "10.0.0.5".parse().unwrap();
        let read_only = Methods::Only(vec!["GET".into(), "HEAD".into()]);
        let mut policy = EgressPolicy::new(
            vec![
                allowlist::classify("github.com").unwrap(),
                allowlist::classify("{*} api.github.com").unwrap(),
                allowlist::classify("codeload.github.com:*").unwrap(),
            ],
            Vec::new(),
        );
        policy.apply_default_methods(&read_only);
        let allow = policy.allow_rules();

        assert_eq!(
            allow[0].methods, read_only,
            "the rewrite is what puts the written rule on the built-in lane's shape"
        );
        assert!(
            super::super::builtin_allow_rules()
                .iter()
                .any(|builtin| *builtin == allow[0]),
            "and it equals a built-in entry, which is what a value comparison could not tell apart"
        );
        assert!(
            !allow[0].builtin,
            "the rewrite changes the rule's methods, never who wrote it"
        );
        assert!(
            ip_refusal(private, "github.com", Some(&allow[0])).is_none(),
            "a rule the operator wrote keeps the exception whatever shape the rewrite gave it"
        );
        assert!(
            ip_refusal(private, "api.github.com", Some(&allow[1])).is_none(),
            "an explicit `{{*}}` is written too, so it keeps the exception"
        );
        assert!(
            ip_refusal(private, "codeload.github.com", Some(&allow[2])).is_none(),
            "and so does a wider port set"
        );
        // The built-in entry the rewrite reproduced, byte for byte, is still refused it.
        let builtin = super::super::builtin_allow_rules()
            .into_iter()
            .find(|rule| *rule == allow[0])
            .expect("a built-in entry equal to the rewritten rule");
        assert!(
            matches!(
                ip_refusal(private, "github.com", Some(&builtin)),
                Some(AddrRefusal::PrivateWithoutExactHost)
            ),
            "the same rule from the built-in lane keeps no exception, so authorship decides"
        );
    }

    /// Where a written rule and a built-in entry both match, the written one decides.
    ///
    /// The flag is only as good as the rule the matcher hands the guard, and the two sets are
    /// concatenated rather than merged: [`union_with_builtin`](super::super::union_with_builtin)
    /// appends the built-ins after the user's rules and the matcher returns the first match. A
    /// union that put them the other way round would hand the guard a `builtin: true` rule for a
    /// host the operator had named, and the exception would go missing again.
    #[test]
    fn a_written_rule_outranks_the_built_in_entry_it_duplicates() {
        use crate::allowlist::{Decision, EgressPolicy};

        let policy = super::super::union_with_builtin(EgressPolicy::new(
            vec![allowlist::classify("{GET,HEAD} github.com:443").unwrap()],
            Vec::new(),
        ));
        let Decision::AllowedBy(deciding) = policy.explain("github.com", 443, "/x", "GET") else {
            panic!("the rule permits this request");
        };
        assert!(
            !deciding.builtin,
            "the written rule comes first, so it is the one the guard weighs"
        );
        assert!(
            ip_refusal("10.0.0.5".parse().unwrap(), "github.com", Some(deciding)).is_none(),
            "so the private address the operator named is reachable"
        );
    }

    #[test]
    fn classify_ip_unwraps_v6_embedded_v4_translation_forms() {
        let c = |s: &str| classify_ip(s.parse::<IpAddr>().unwrap());
        // NAT64 well-known of the metadata address 169.254.169.254 → blocked, not public
        assert!(matches!(c("64:ff9b::a9fe:a9fe"), IpClass::Blocked));
        // NAT64 of loopback → private
        assert!(matches!(c("64:ff9b::7f00:1"), IpClass::Private));
        // 6to4 of 10.0.0.1 (RFC1918) → private
        assert!(matches!(c("2002:0a00:0001::"), IpClass::Private));
        // Teredo carrying 169.254.169.254 (client v4 bit-inverted: !0xa9fe = 0x5601) → blocked
        assert!(matches!(c("2001:0:0:0:0:0:5601:5601"), IpClass::Blocked));
        // a genuine public v6 (no embedded v4) stays public
        assert!(matches!(c("2606:4700:4700::1111"), IpClass::Public));
        // the pre-existing v4-mapped case still folds to its v4 class
        assert!(matches!(c("::ffff:127.0.0.1"), IpClass::Private));

        // IPv4-compatible `::a.b.c.d`, the one v4 spelling this function did not unwrap:
        // `::127.0.0.1` is not `::1`, not `fe80::/10` and not `fc00::/7`, so the v6 classifier
        // called it public while every other spelling of that address is refused.
        assert!(matches!(c("::127.0.0.1"), IpClass::Private));
        assert!(matches!(c("::169.254.169.254"), IpClass::Blocked));
        assert!(matches!(c("::10.0.0.1"), IpClass::Private));
        // ...and one that carries a genuinely public v4 still reads public, so the unwrap is not a
        // blanket refusal of the shape.
        assert!(matches!(c("::1.1.1.1"), IpClass::Public));
    }

    /// `::` and `::1` match the IPv4-compatible shape and must **not** be unwrapped: they denote
    /// the unspecified and loopback addresses themselves. Unwrapped, `::1` reads as `0.0.0.1`, and
    /// it lands in the loopback's class only because "this network" is private: before that range
    /// was, `0.0.0.1` read `Public`, and swapping `to_ipv4_mapped` for `to_ipv4` to close the
    /// compatible-form gap would have opened the loopback in the same edit. The carve-out keeps the
    /// loopback's class its own rather than a consequence of the v4 table.
    #[test]
    fn the_two_addresses_that_look_ipv4_compatible_keep_their_own_class() {
        let c = |s: &str| classify_ip(s.parse::<IpAddr>().unwrap());
        assert!(
            matches!(c("::1"), IpClass::Private),
            "the v6 loopback is private, not a compatible-form embedding of 0.0.0.1"
        );
        assert!(
            matches!(c("::"), IpClass::Blocked),
            "the unspecified address is blocked"
        );
        // The neighbour on either side of the carve-out is unwrapped normally, so the exclusion is
        // exactly two addresses wide and not a hole in the range: `::2` reads as `0.0.0.2`, private,
        // where the v6 classifier alone would call it public.
        assert!(matches!(c("::2"), IpClass::Private));
    }

    /// The ranges IANA set aside for something other than the public Internet are not public
    /// addresses, and the classification is what `sbx test net` reads to predict a destination.
    ///
    /// They are `Private` rather than `Blocked` on purpose: a lab or a VPN does put them on a local
    /// interface, so a rule that names the host reaches them and a wildcard does not.
    ///
    /// Teeth: with them falling through to `Public`, every assertion below reads `Public`, and the
    /// tester tells an operator that `198.18.0.1` is reachable while the request dies at the dial.
    #[test]
    fn the_ranges_iana_set_aside_are_not_public_addresses() {
        let c = |s: &str| classify_ip(s.parse::<IpAddr>().unwrap());
        for set_aside in [
            "192.0.2.1",          // TEST-NET-1
            "198.51.100.7",       // TEST-NET-2
            "203.0.113.9",        // TEST-NET-3
            "198.18.0.1",         // RFC 2544 benchmarking, low half
            "198.19.255.254",     // ...and its high half
            "240.0.0.1",          // reserved
            "255.255.255.254",    // reserved, one below the broadcast address
            "0.0.0.1",            // "this network", one above the unspecified address
            "0.255.255.255",      // ...and its top
            "2001:db8::1",        // the v6 documentation prefix
            "3fff::1",            // the second v6 documentation prefix
            "3fff:fff:ffff::1",   // ...and its top
            "2001:2::1",          // the v6 benchmarking prefix
            "2001:2:0:ffff::1",   // ...and its top
            "192.0.0.1",          // the IETF protocol assignments
            "192.0.0.255",        // ...and their top
            "192.88.99.1",        // the withdrawn 6to4 relay anycast prefix
            "fec0::1",            // the deprecated v6 site-local prefix
            "feff:ffff::1",       // ...and its top
            "::ffff:203.0.113.9", // and a set-aside v4 wearing a v6 spelling
        ] {
            assert!(
                matches!(c(set_aside), IpClass::Private),
                "{set_aside} is not a public destination"
            );
        }
        // The broadcast address is in the last range and stays refused outright, because the
        // never-reachable test runs first; so does the unspecified address at the bottom of
        // "this network".
        assert!(matches!(c("255.255.255.255"), IpClass::Blocked));
        assert!(matches!(c("0.0.0.0"), IpClass::Blocked));
        // The neighbours of each range are ordinary public addresses and must stay that way.
        for public in [
            "198.17.255.255",
            "198.20.0.1",
            "192.0.3.1",
            "203.0.114.1",
            "1.0.0.1",
            "2001:db9::1",
            "3ffe:ffff::1",
            "3fff:1000::1",
            "4000::1",
            "2001:3::1",
            "192.0.1.1",
            "191.255.255.255",
            "192.88.98.255",
            "192.88.100.0",
            // The two anycast addresses IANA marks globally reachable inside 192.0.0.0/24.
            "192.0.0.9",
            "192.0.0.10",
        ] {
            assert!(
                matches!(c(public), IpClass::Public),
                "{public} is an ordinary destination and must not be swept in"
            );
        }
        // 240.0.0.0/4 has no ordinary neighbour below it: 224.0.0.0/4 is multicast, so every
        // address just under the reserved range is already refused outright and the boundary
        // between the two cannot be observed from here. It is written as the range's own, from
        // RFC 1112, rather than as whatever number happens to be indistinguishable.
        assert!(matches!(c("239.255.255.254"), IpClass::Blocked));
        // The site-local prefix is the same: link-local `fe80::/10` lies just below it and
        // multicast `ff00::/8` just above, both refused outright.
        assert!(matches!(c("febf:ffff::1"), IpClass::Blocked));
        assert!(matches!(c("ff00::1"), IpClass::Blocked));
    }
}

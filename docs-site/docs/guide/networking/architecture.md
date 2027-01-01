---
sidebar_label: "Architecture (Model B)"
description: "How a filtering egress posture works under the hood: empty netns, in-cage forwarder, host proxy, and why it holds."
---

# Architecture: Model B

This page explains how a [filtering egress posture](modes) works under the hood, the
design called **Model B**, and why it holds. It is the *why* behind the
[modes](modes) and [rules](rules) pages.

---

## The shape of it

When the cage runs under `deny`, `allow`, or `ask`:

```mermaid
flowchart TB
    subgraph cage_side["<b>cage · empty network namespace</b>"]
        direction TB
        TOOL["<b>tool</b><br/><i>curl · git · the agent</i>"]
        FWD["<b>127.0.0.1:18043</b><br/><i>in-cage socat: TCP → UDS</i>"]
        SOCK["<b>/…/proxy.sock</b><br/><i>the only thing bound in</i>"]
        TOOL -- "HTTP(S)" --> FWD --> SOCK
    end

    SOCK -- "Unix-domain socket" --> PROXY["<b>host-side sbx MITM CONNECT proxy</b><br/><i>TLS · policy · DNS · secrets</i>"]

    PROXY --> UP["<b>the real upstream</b>"]

    classDef hs fill:#F4E4DA,stroke:#B4552F,stroke-width:1.5px,color:#7E3B1F
    classDef cs fill:#EDF1E0,stroke:#8FA557,stroke-width:1.5px,color:#4A5A24
    class TOOL,FWD,SOCK cs
    class PROXY,UP hs
```

What the host-side proxy does with each request:

- terminates TLS with a per-session, cage-only CA;
- checks host / port / path / method / regex against the policy;
- requires `CONNECT` authority == SNI == decrypted `Host`;
- has sbx's supervisor resolve DNS host-side, with an SSRF guard on the resolved IP;
- validates the **upstream** certificate against the certificate authorities built into `sbx`;
- injects a `[secret]` header, and redacts secret bytes.

The cage has an **empty network namespace**: loopback and nothing else (with one
nuanced exception, the black-hole `dummy0` interface of a graphical app or of the capture tap,
described below). The one
path out is a Unix-domain socket bound into the cage's tmpfs; an in-cage `socat`
listens on `127.0.0.1:18043` and forwards to that socket, so tools set the standard
`http_proxy`/`https_proxy` env vars to `127.0.0.1:18043` and comply unchanged. On
the host side of the socket sits the `sbx`-owned MITM CONNECT proxy that does all the
real work.

That proxy is a process of its own, which sbx starts in a cage for every proxy a launch
stands up: an empty network namespace, and nothing of the host's filesystem but the
read-only userland its binary may need to load. It holds the policy, the credentials it
injects and the per-session CA, whose key it mints itself and never hands out. It cannot
open a connection, so it asks sbx's supervisor for every upstream one
([the SSRF guard](#the-ssrf-guard) says what the supervisor checks), and it stops when
the launch that started it ends. In that cage it also runs under a seccomp filter of its
own, the other way round from the one every cage gets: a list of the system calls its
work makes, with every other call refused. A flaw that handed someone the proxy's
execution would leave them unable to open a file, create or connect a socket, run a
program or start a process.

---

## Why empty netns (fail-closed by construction)

The load-bearing choice is starting from **nothing**. An empty network namespace has
no interface but loopback, no route, and no DNS resolver. A direct `connect()` or DNS
lookup from inside simply fails:

```
ip -o addr        → lo only (127.0.0.1/8, ::1/128)
curl https://cache.nixos.org → Could not resolve host
curl https://1.2.3.4/        → Could not connect
```

The one **nuance**: some launches need a host-side `__netns-holder` binary
(`src/sandbox/netns.rs`), namely `gui = "offscreen"` or `gui = "wayland"`, as
[`gui`](../configuration/gui#offscreen) describes, and any launch that wires the
[capture tap](../configuration/network#clients-that-ignore-the-proxy-variables). That holder execs
bwrap, which still creates the cage's empty network namespace itself and waits, and meanwhile joins
that namespace from the host to add a `dummy0` interface (a kernel black hole, no peer, drops
everything) before the cage's command runs.
Chromium/Electron decide `navigator.onLine` from the **presence of a non-loopback
interface**, not from actual reachability, so a loopback-only cage reads as "no
network" and a graphical app freezes on *"No internet"* even
though egress works perfectly through the proxy. The dummy flips that to `true` without
opening any egress: a direct `connect()` to any real host is still refused and
fails closed, and all real traffic still goes through the proxy on loopback. So:

- **CLI / headless cage (`gui = "none"`, the default) with no capture tap**: `lo` only. The
  above `ip -o addr` output is true byte-for-byte.
- **GUI cage (`gui = "offscreen"` / `gui = "wayland"`) with no capture tap**: `lo` + a `dummy0`
  with the private non-routable /24 `10.11.12.0/24`. **No default route** is added, so the
  dummy cannot become an egress path. No DNS resolver is added either; the empty-netns
  property holds.
- **Any cage with the capture tap wired** (headless or GUI): `lo` + the same `dummy0`, and this
  time a **default route** `via 10.11.12.1 dev dummy0`. The kernel looks a route up *before* the
  redirect rules run, so without one those rules would never be consulted and the tap would listen
  to silence. The route opens nothing: TCP and DNS are bent to the tap on loopback before a packet
  can reach the dummy, what the cage sends to `dummy0`'s own address comes back to the cage like
  its loopback traffic, and everything the tap does not carry (UDP to any port but 53, and every
  other protocol) is refused by a filter rule: the call that sends it fails at once, with
  `Operation not permitted` where the routeless cage answers `Network is unreachable`. A DNS
  resolver *is* present here, and it is the tap itself (see
  [`network`](../configuration/network#clients-that-ignore-the-proxy-variables)).

The holder creates no namespace. bwrap's outer user namespace belongs to the invoking user, which
gives a host process of that user every capability in it, so the holder joins it and the network
namespace it owns. That is why a host that restricts unprivileged user namespaces (Ubuntu's
AppArmor restriction), which lets a path-profiled `bwrap` create them and refuses sbx the same,
does not stop it. A setuid `bwrap` would create the namespace with real privilege, so that it
belongs to the host, where sbx holds nothing; the holder therefore first enters a user namespace
of its own that does not map root, where the kernel ignores the setuid bit and `bwrap` runs
unprivileged. Only a host that both ships a setuid `bwrap` and restricts unprivileged user
namespaces refuses that step, and with it the join. So a launch asks first, against a throwaway `bwrap`, and a refusal leaves the cage
without the holder: `lo` only, as in the first case above, with a warning that the capture tap and
the `dummy0` are missing. Either way the namespace is bwrap's own, so a holder that fails to
configure it leaves the cage in an empty namespace, never on the host network.

Why the inverse fallback `lo` only → `lo + dummy0` does **not** re-introduce Model P's
holes: under Model P a NAT uplink leaks the host's loopback and `169.254.169.254` by
default; here the dummy has no peer, and either no default route at all or one whose every
uncaptured packet is rejected, so every cage-side `connect()` fails as before. The dummy flips
Chromium's `navigator.onLine` API, which keys on interface presence, **not** a real reachability
check that Model P would satisfy.

Nothing leaves the cage unless it goes through a socket sbx bound into it: this one, and one more
for each [`tcp://` broker](../configuration/broker#the-honest-limits) you declare, which the same
allowlist admits and the proxy does not inspect. A
misconfiguration, a missing socket, a crashed proxy, fails **closed**: no egress at
all, never accidental open access. This "deny-by-construction, then allow one path"
posture is the opposite of trying to lock down a working general-purpose uplink, and
it is why there is nothing to *remember* to disable.

### Why not Model P (pasta NAT)?

The alternative, **Model P**, gives the cage a real NAT uplink (via `pasta`) and *then*
filters. Three properties rule it out:

- **P leaks by default.** Out of the box a pasta cage reaches the host's own loopback
  services by **two** paths and would reach cloud metadata (`169.254.169.254`).
  Closing it needs a *specific, non-obvious* flag set (`--no-map-gw -T none -U none`);
  the intuitive `--no-splice` is a trap that leaves the direct `127.0.0.1` path open.
  Security depends on getting pasta flags exactly right: a fail-*open* default.
- **P is invasive.** The only fully-unprivileged way to attach pasta is
  `pasta … -- bwrap --share-net …` (pasta as the outer process), which mangles exit-
  status propagation and the interactive shell's pty session leadership.
- **P needs the proxy anyway**, pasta cannot filter by hostname or path, so Model P
  is Model B's work *plus* a NAT topology *plus* a fail-open default.

Model B, by contrast, gets all of that isolation: no route, no DNS, no metadata, no
host-loopback, **for free**, and a misconfiguration fails closed. The failure mode it rules out is
not hypothetical: CVE-2026-47128 is a sandbox without namespaces escaping through
`systemd-run --user`. That socket is a file under the host's runtime directory, so what keeps it
out of reach here is the bind layout, which never mounts that directory, not the network namespace.

---

## The in-cage forwarder (`socat`)

Tools want a `127.0.0.1:PORT` proxy, but the only egress is a Unix socket. A small
in-cage `socat` bridges the two:

```
socat -t 300 TCP-LISTEN:18043,bind=127.0.0.1,fork,reuseaddr UNIX-CONNECT:/…/proxy.sock
```

`-t 300` keeps a connection whose client has finished sending open for five silent minutes,
where socat closes it after half a second by default and the client loses a slower answer.

It is provisioned by **nix** into the base userland (so its glibc matches the cage's
by construction) and launched by absolute store path. The launched command runs as
the cage's main process, so `sbx run`'s job control is unchanged, and no forwarder
lingers after the command exits (the cage's PID-1 reaper tears the netns down).

Security does **not** depend on the forwarder's integrity: it is pure ergonomics.
Bypassing it just means talking to the same allowlisting socket directly or losing
egress; either way the boundary is the empty netns plus the host proxy, not `socat`.
The cage's own loopback (`127.0.0.1`, `::1`) is exempt from the proxy (`no_proxy` is
set): it is intra-cage traffic under the empty netns, never egress.

---

## The host proxy: what each step enforces

The host-side MITM CONNECT proxy is where the policy is enforced. On each connection:

### Host-side DNS (no DNS exfil)

The cage has no way to a real resolver. Where the capture tap is wired, one does answer inside
it, with a placeholder address for every name and without asking anyone. A `CONNECT host:port` carries the
**hostname**, and the *proxy* resolves it, host-side. Two things follow. The policy
matches on the name the tool asked for and not on a resolved IP, so a server that
answers with one address and connects to another decides nothing: DNS rebinding is
closed. And the cage cannot send a query of its own to a resolver of its choosing, so
there is no channel to a nameserver it picked.

What it does not close is the name itself. The cage chooses the host of every
`CONNECT`, and under a rule that admits more than one name, a wildcard `*.example.com`
or a `re:` rule, it chooses the left-hand label too. The proxy resolves what the
policy allowed, so those bytes reach the domain's authoritative nameserver and every
recursive resolver in between, before any path, method or body rule is consulted and
whether or not the connection that follows succeeds. Two wildcard entries,
`*.nixos.org` and `*.githubusercontent.com`, are part of the built-in allowlist that
every policy carries, so this holds even under `mode = "deny"` with an empty `allow`.
The recipients are those two domains' operators and the resolver the host uses, never
a third party of the cage's choosing. Pin exact hosts instead of wildcards where that
residue matters.

Each successful, non-empty resolution is cached for `dns_cache_ttl` (default 60 seconds;
`0` disables the cache). Failures are never cached and never retried here: the client
retries the whole request, which re-resolves. Past 1024 cached hosts a name still
resolves but is no longer remembered (expired entries are swept first).

### The TLS-terminating MITM (path/URL granularity)

A plain CONNECT proxy only sees `host:port` for an HTTPS tunnel: the path is inside
the encrypted stream. To enforce path-, URL-, method-, and regex-level rules (and to
inject/redact secrets), the proxy **terminates the TLS**: it presents a leaf
certificate for the requested host, signed by a **per-session CA** that is trusted
**only inside the cage** (never added to the host trust store; the CA's private key is
owner-only and ephemeral). It decrypts, applies the policy, and re-encrypts to the
upstream. This is the capability that makes an *exact-URL* rule possible, and it is transparent to
ordinary clients: `nix` and `curl` both fetch cleanly through it once the cage trusts the CA.

A [`tcp://` L4 rule](rules#raw-l4-splice-tcp) opts out of this: the proxy splices the
raw byte stream without terminating TLS, for non-HTTP protocols. That is why a raw
splice has no path/method controls and bypasses the credential machinery.

### What the cage's trust anchor holds

The CA the cage trusts is at `/opt/sbx/egress-ca.pem`, written owner-only outside every
writable mount and bound read-only, so the agent cannot rewrite its own anchor. What the
file contains follows from the question the previous paragraph raises: can anything in
this cage reach a server the proxy does not stand in for?

With every rule inspected, no. The proxy terminates each connection and presents its own
leaf, so the session CA is the only anchor a client ever exercises. Add a `tcp://` rule
and the answer changes: a spliced stream reaches the real server, the client
authenticates it, and the ordinary public roots are what lets it.

By default the file carries the session CA followed by sbx's own bundle of public roots in both
cases. That bundle is nixpkgs' `cacert`, not the host's, so an authority you added to the host is
not in it. Under an all-inspected policy those roots verify nothing, and they are kept for a
different reason: a trust store holding a single certificate is an unusual file, and a
client that sanity-checks its shape rejects it outright. That failure is cryptic, since
the client blames the bundle rather than the sandbox, and it takes the whole tool down
rather than one request.

The roots are not free. The full bundle is about 460 KB and 120 certificates, and a
client that loads its trust store on each connection reads all of it: in a cage, `curl`
spent about 13 ms in its TLS phase against about 1.3 ms on the session CA alone. That is
the largest single cost on the inspected path.

[`[network] ca_roots = false`](../configuration/network#the-cage-trust-anchor-ca_roots)
buys it back for a cage whose tools are known not to make that check. It is a preference,
not an override: where the policy carries a `tcp://` rule the roots are load-bearing, so
they stay and the launch says so in a warning.

### Requests that arrive without a CONNECT

Not every client tunnels. With a proxy configured, some send the whole request to the
proxy in **absolute form**, `POST https://host/path HTTP/1.1`, and expect the proxy
to make the outbound TLS connection itself (the "secure web proxy" shape some bundled
proxy libraries use). The proxy serves that too, under the **ordinary `https` policy**:
no separate opt-in, no new rule syntax: an `allow` that covers the host covers this
request exactly as it would cover the equivalent `CONNECT`, `ask` parking included.
Everything below applies unchanged (host identity, SSRF guard, upstream validation,
credential injection and redaction), and the connection sbx opens to the real upstream
is still a **validated TLS** one.

The equivalence is one of **verdict**, not of transport. The same rules decide the
request, the same refusals come back, and the same records are written. What the two
shapes do differently is a WebSocket. A permitted upgrade that arrived as a `CONNECT`
is relayed as a tunnel sbx keeps reading, frames, capture and secret tripwire included.
One that arrived in absolute form **opens no WebSocket**: this shape carries one request
and its response. It is decided like the tunnelled one, under the same `{WS}` opt-in,
and then forwarded as an ordinary request, without the `Connection: Upgrade` an upgrade
needs, so a server answers it as it answers any request. A `101` it sends anyway
reaches the client with nothing behind it. Send a WebSocket through a `CONNECT`
tunnel.

What that ordinary request amounts to is a `GET`, and `{WS}` does not grant one. So in
absolute form a handshake is refused (`denied-method`, or `denied-by-rule` when a deny
covers it) unless the policy admits a `GET` of the same path beside the `WS`. The tunnel
holds the same line at the server's answer: a server that declines the upgrade has answered
a `GET`, and its response reaches the client only where that `GET` is admitted. Elsewhere
the client gets the refusal, which names the status the server gave.

What differs on the wire is the *client* leg: that request, and the response, travel in
cleartext between the tool and the proxy. That leg is a loopback socket **inside the
cage**, which no process in the cage can read (there is no `CAP_NET_RAW` for a packet
socket, and `ptrace` is on the [seccomp denylist](../concepts/enforcement)), and an
injected credential is added by the proxy for the upstream leg only: it never appears
on the client leg at all. Nothing leaves the cage unencrypted on this path.

One thing does not carry over, and it happens *before* any rule is read: a `CONNECT` to
an **IP literal** is refused `ip-literal`, because inspecting it means minting a
certificate and a bare address carries no name to mint one for. Through a tunnel such an
address is therefore reachable only as a [`tcp://` splice](rules#raw-l4-splice-tcp),
which inspects nothing. The absolute form terminates no TLS toward the tool, so there is
nothing to mint: an IP-literal target is decided by the ordinary policy, and admitted
only where a rule names that address, inspected like any other request.
[`sbx test net`](../cli/test) reports the tunnelled verdict and says which path its
answer belongs to.

Under [`ask`](ask) such a request parks like any other, answerable with `sbx net
pending`. Worth knowing: a client that reached the proxy this way is usually a library
with its own request timeout, so it may give up before you answer: set
[`ask_timeout`](ask#tuning-ask-table-fields) to bound the wait, or pre-allow the
host.

An absolute-form **`http://`** request is a different thing: that one is genuine
cleartext all the way to the origin server, and stays [strictly
opt-in](rules#cleartext-http-http) behind an explicit `http://` rule.

### Message framing (where a request and a response end)

Terminating TLS means the proxy has to decide, for every message, where it ends. It
does that from the message itself rather than from the socket, in both directions, and
the two directions are deliberately not symmetric.

**Outbound, the rule is fail-closed.** Ambiguous framing is the classic
request-smuggling vector, so a request that carries a duplicated `Content-Length`,
`Host` or `Transfer-Encoding`, or a `Transfer-Encoding` whose coding is anything but
`chunked`, is refused outright (`400 bad-request`, sub-categorized in the logs). A
framing stated twice is an ambiguity whichever coding it names, so counting the header
is what refuses it rather than reading the first of the two. A well-formed `chunked`
request is not refused: it is de-chunked into a bounded buffer and re-framed with a
synthesized `Content-Length`, so exactly one unambiguous framing reaches the upstream. A cleartext
`http://` request is the exception: it takes no `Transfer-Encoding` at all.
Well-formed runs to the last line: a body that stops after its zero chunk, or inside a
trailer line, is `bad-request:chunked`, as a registry's response that does so is refused
by `sbx`'s image client.

An inspected request is also **written out again** rather than forwarded byte for byte,
which is what makes the proxy's own reading of it the one the upstream sees. For that to
hold, no header may carry a byte a different parser would break a line on, so a control
byte in a request line, a header name or a header value is refused as
`bad-request:control-char`. The rule is the one HTTP/2 enforces by construction: a byte
must be visible ASCII, above ASCII, or, outside the request line, a tab. A tab in the
request line is refused because a server may split that line on any blank, and would then
serve a method or a path other than the one judged. Without the rule a single carriage return inside
a header value reaches a lenient upstream as a header of the caller's own choosing,
including one placed in front of a credential the proxy strips and replaces.

The same rule reaches a second spelling, and this one matters most in the *other*
direction. A field name separated from its colon by a space or a tab -- `Content-Length :
5` -- is malformed, and a recipient is required to reject such a message. Trimming the
name and carrying on gives the proxy a clean header nobody else owes it. Outbound that
would be harmless, since the request is written out again from what the proxy parsed;
inbound it is not, because a response head crosses to the cage exactly as it arrived. The
proxy would frame the body by a length the tool in the cage reads as something else, stop
there, offer the connection for another request, and read the rest of the real body as
the next response. So the head is refused wherever it is read: outbound as `400
bad-request:head`, inbound by falling to the last row of the table below -- relayed to the
close, on a connection announced as ending here.

Two more spellings are refused the same way: a field line with no colon at all, and a
field whose name is empty. The first is where a client may stop reading fields.
Python's `http.client` sees no field after such a line, so a `Content-Length` below it
frames nothing there and the client reads to the close, while a proxy that skipped the
line would have framed the body by that length and offered the connection again. An
empty name is no header any two parsers read alike.

**Where a head ends, and how long it may take to get there.** A head ends at a blank
line, and a recipient accepts a bare line feed as a line terminator, so that blank line
has four spellings. All four end a head, on every plane that reads one. That matters most
at the entrance, which reads the first head a byte at a time so the stream is left sitting
exactly on the first byte of the TLS handshake: a byte-wise reader has to name the four
spellings, where a line-wise one gets them from testing each line.

A head also carries a deadline, and it is one budget for the whole head rather than one
per read of it. A socket's receive timeout (30 seconds per read and write) bounds a single read, and a head is read a byte
or a line at a time, so a caller that sends one byte just inside that timeout resets it on
every byte: bounded only by the 16 KiB head ceiling, such a connection would occupy one of
`max_connections` for as long as it cared to, and the thread it holds is host-side, outside
the cage's own memory and CPU limits. The budget is the launch's socket timeout, spent
once. A head that is truncated, oversized, past its budget or not valid UTF-8 is answered
`400 bad-request:head` and recorded in [`sbx net logs`](observability#sbx-net-logs); a
caller that connects and closes without sending a byte is not an attempt, and leaves
nothing behind.

Inside a CONNECT tunnel, the first read is also what completes the interception
handshake. A client that never completes it is recorded the same way, against the host
the CONNECT named: one that refuses the minted certificate with an alert, one that names no server
(no SNI), for which there is no certificate to mint, one that
closes instead, and one that sends nothing at all until the socket times out, which is
what a protocol whose server speaks first does through a CONNECT that no `tcp://` rule
splices. Nothing is written back to such a client, since no TLS session exists to carry
an answer. A tunnel that did complete its handshake and then ends before a request
arrives is how a persistent connection closes, and leaves nothing behind either.

Four hop headers are never forwarded upstream: `Connection`, `Proxy-Connection`,
`Proxy-Authorization` (a credential for the proxy hop, never the origin) and `Expect`
(answered by the proxy directly). A client copy of a header sbx injects is stripped too,
so the injected value is the only one the upstream sees.

**Inbound, the rule is fail-open.** The proxy reads the response head, then applies the
standard delimitation rules in order:

| The head says | The body is |
|---|---|
| `1xx`, `204`, `304`, or the request was a `HEAD` | **empty**, whatever length it declares |
| `Transfer-Encoding` ending in `chunked` | the chunks, to the terminal one |
| `Content-Length: N` | exactly `N` bytes |
| anything else, or anything ambiguous | whatever arrives until the upstream closes |

The first row is the one that matters in practice: a `304` answering a conditional
`GET` routinely carries a `Content-Length` describing the entity it did *not* send, and
so does a response to `HEAD`. The status decides, not the length.

The last row is the deliberate asymmetry. Where an ambiguous *request* is refused, an
ambiguous *response* is relayed to the close. Cutting it would turn an upstream's
framing bug into a truncation the tool in the cage would blame on sbx. Framing can
shorten the wait; it never shortens a response.

A head carrying a control byte falls to that last row as well, whatever its fields
declare. It crosses to the cage exactly as it arrived, and a carriage return or a NUL
inside a header is where the tool in the cage and the proxy may read two different heads:
these are the bytes an inspected request is refused for. A response that has no body at
all, by its status or because it answers a `HEAD`, keeps the first row.

A chunked response reaches the cage **verbatim**, size lines and trailers included. The
proxy learns where the body ends without rewriting a byte of it. It reads the head the way
the cage's client does: the status is the three digits after the version and one space,
so `HTTP/1.1 +204` is no `204`, and a token in `Transfer-Encoding` or `Connection` loses
only the spaces and tabs around it, so `\u00a0chunked` is not `chunked` here either. Such
a response is framed by its other headers, or relayed to the close. A status line with no
code read that way leaves it unknown whether the response has a body at all, so the
connection it came on is offered for no other request, on either leg.

### Reusing a connection (`pool`)

Framing is what makes reuse possible: a proxy that cannot tell the end of a message
from the end of a socket has to close the socket to know it is done. Once it can, a
finished connection is a working session the next request could use instead of paying
for another handshake. With
[`[network] pool = true`](../configuration/network#reusing-connections-pool) it does,
on both of a forwarded request's legs, and it is on by default. `pool = false` turns it
off.

Reuse never touches the verdict. Every request is checked in full, exactly as it is
without it: the allowlist, the `Host`/SNI agreement, the address guard, the secret
tripwires. What is reused is the handshake. The address guard also holds for the
connection itself: a parked connection is handed only to a request whose own connection
could reach the address it is connected to, so a connection opened under a rule naming
the host exactly is not reused by a request a wildcard admitted.

**The two legs are independent, and that is the load-bearing part.** Whether the
connection to the real server is held for another request, and whether the cage's tunnel
is, are two questions with two answers; the `Connection` header is per-hop precisely so a
proxy can answer them separately. Passing the upstream's answer through as if it were the
client's would invite the client to send its next request into a tunnel already closing.

#### The upstream leg

A connection to the real server is offered to another request only when all of these
hold:

| Condition | Why |
|---|---|
| same host and port | the certificate was validated for that name |
| same injected credentials | a connection that carried a secret is never given to a request that does not receive the same one |
| the body ended where its framing said | a truncated message leaves the connection at an unknown position |
| nothing arrived after it | anything else means the connection has moved past that message |
| the response's status line carries a code, and its head no control byte | without a code, whether the response has a body at all is not known; a control byte is where the cage's client may read another head |
| the response announced no close, and no `NTLM`/`Negotiate` | those bind an identity to the connection itself |

Anything else closes. What is held is bounded by **count**, not by a clock: 64 waiting
connections in total, 4 per host and credential set, the same stance the rest of the
proxy takes toward held resources. The clock answers a different question, which is how
stale a connection may be and still be handed over: one that has waited more than 10
seconds is dropped rather than reused.

There is one more condition, on the *taking* side rather than the offering one: a
request may only ride a waiting connection if it could be sent again. A server that
closed while its connection sat idle only reveals it after the write, and a body that
streamed straight through from the caller is gone by then. So a request with no body,
or one whose body the proxy holds in memory, may take a parked connection; one whose
body streams opens its own, and still leaves it behind for the next request.

That is why a **small declared body is read into memory** even when nothing else asked
for it. Holding it costs a copy and buys back a whole TLS handshake, so the proxy does
it up to a few hundred kilobytes and streams anything larger, where the copy would cost
more than the handshake saves. A `chunked` body is already read this way, to be re-framed
with a length the upstream can trust, so it has always been eligible.

The residual is a server closing a waiting connection just as the next request leaves: the
close has not arrived yet when the proxy checks, or comes between its check and its write. A
`GET`, `HEAD`, `PUT`, `DELETE`, `OPTIONS` or `TRACE` that loses that race is sent once more, on
a fresh connection. Any other method gets a `502 upstream-closed`, never a silent empty
response, and whether to repeat it is the client's to decide.

#### The client leg

An intercepted tunnel carries requests until one of them leaves it unusable. This is what
an ordinary HTTP client already expects: its connection pool opens one `CONNECT` and sends
request after request down it. It is also where the larger saving is, because the handshake
it removes is the one the proxy performs with the cage rather than the one it performs with
the server.

It is also where the checking has to be exactly right, so the shape of the code is the
guarantee rather than the discipline. Serving one request is a single function with
nothing carried in from the request before it: the credential snapshot, the `Host` and SNI
agreement, the control-byte and framing refusals, the verdict, the resolution, the address
guard, the outbound tripwire, the injection match, the capture and the counters all start
again. That function has one exit that says *carry another request*, its last line, and
every other way out of it closes the tunnel. A refusal closes because its request body was
never read, so where the client's stream sits is no longer known.

Pipelining follows from that rather than being a feature: a second request the client sent
before the first response came back is read as its own turn, so it is decided on its own
`Host`, path and method. Nothing about the first request reaches it.

The tunnel is offered another request only when all of these hold:

| Condition | Why |
|---|---|
| the client's own request left it open | an `HTTP/1.0` request, or one carrying `Connection: close`, said this was its last |
| the response is delimited by a length or by chunks | a body the client finds the end of by watching for the close cannot be followed by anything |
| the body ended where its framing said, with nothing after it | the same rule as the upstream leg, and for the same reason |
| the response's status line carries a code, and its head no control byte | the same rule as the upstream leg, and for the same reason |
| the upstream announced no close, and no `NTLM`/`Negotiate` | a response that ends its own leg ends this one |

What the client is told is sbx's own answer, never the upstream's: the `Connection` and
`Keep-Alive` headers a server sent describe the server's socket, and are replaced rather
than relayed. A tunnel that has answered a request and is waiting for the next is closed
after ten idle seconds by default, the same bound the upstream leg uses and for the same
reason: a client that has another request to send has already decided to. One that comes
back later simply opens a tunnel again.
[`[network] idle_timeout`](../configuration/network#how-long-a-connection-is-kept-idle_timeout)
moves that bound, on both legs at once, since it is one question asked twice.

#### How many connections at a time

The proxy serves a bounded number of client connections at once, and refuses a further one
with a `503` naming `connection-cap` rather than queueing it. What it bounds is the host
threads and descriptors an in-cage caller can tie up, including a caller that opens
connections faster than they complete and one that abandons a tunnel mid-idle. A tunnel
that serves several requests holds one connection for all of them, so the bound counts
callers rather than requests.
[`[network] max_connections`](../configuration/network#how-many-connections-at-once-max_connections)
moves it. The refusal is answered before anything is read, so it reaches the caller
followed by a connection reset: an HTTP client reads the response and reports it, which is
the point, since a dropped connection would have said nothing at all.

**On the HTTP/2 plane it is sharing rather than take-and-return.** HTTP/2 multiplexes,
so a connection there is handed to every stream that may use it at once and none of them
gives it back; it lives as long as the tunnel that opened it. The key keeps its
load-bearing half, the injected credential set, so a connection that carried a
credential is still never offered to a stream that does not receive the same one. What
does not carry over is the re-sendability condition, and for a good reason: on this
plane the proxy learns a connection is stale *before* the request is handed to it, so a
stale one costs the stream only the handshake it was trying to save. Everything a stream
is checked for happens before any of this: the `:authority` re-check, the outbound
tripwire, the verdict, the resolution and the address guard all run per stream, and one
that any of them refuses never reaches the connection at all. The address guard holds
for a shared connection as it does for a parked one: a stream rides it only if its own
connection could reach the address it is connected to.

Streams that arrive together on a new tunnel share the connection the first of them
opens, rather than each opening its own: a tunnel opens one connection at a time, and a
stream whose turn comes looks for a connection it may share before it opens another.
With `pool = false`, where each stream opens its own, those openings therefore follow
one another.

`pool = false` turns reuse off on both planes alike.

### CONNECT authority == SNI == decrypted Host (anti-domain-fronting)

Domain fronting is connecting to one host at the TCP/TLS layer while addressing a
*different* host at the HTTP layer, to slip a request past a host allowlist. The proxy
refuses it: the **CONNECT authority**, the TLS **SNI**, and the decrypted HTTP
**Host** header must all name the same host, or the request is refused (`421`). One
consistent identity is checked against the policy: you cannot allow `a.example.com`
and be fronted to `b.example.com`. The SNI is compared as a name, its case and its
trailing dots aside. On an HTTP/2 connection it is checked once, when the handshake
ends: an SNI that names another host closes the connection before any stream is read,
recorded as `host-mismatch`.

The `Host` header (and, on HTTP/2, each stream's `:authority`) is held to the port as
well: a port it writes must be the one the connection was opened to, since the header
reaches the upstream as written and a front end that routes on `host:port` would
otherwise take the request somewhere the verdict never looked. A port may be left out.
The value must also be an authority as HTTP spells one: a name, an IPv4 address, or an
IPv6 address in brackets, then `:port` or nothing. A value carrying userinfo
(`user@host`), a name inside brackets, or a port past 65535 is refused the same way.
The absolute-form planes apply the same rule to the host of the request URL.

The CONNECT line, the request URL and a `tcp://` target are read to that grammar too, a
port being 1 to 65535 in digits: `+443`, a name or an IPv4 inside brackets, and an IPv6
address written bare before its port (`2001:db8::1:443`, itself an address) are
malformed wherever they appear. The proxy answers `400 bad-request`, and
[`sbx test net`](../cli/test) and a [broker's endpoint](../configuration/broker) name
the fault.

A request target carrying a raw `#` is refused `400 bad-request` as well, by every plane that
relays the request line it was given: the TLS tunnel and both absolute-form planes. A fragment is
no part of a request (the request-target grammar has no `#`), and a server serves the resource
before it while a `re:` rule reads the target with it, so a regex allow written for one path would
admit another. An encoded `%23` passes this refusal as a byte of the path, and a path rule reads
it as one too (see [Rules](rules)).
HTTP/2 drops a fragment when it reads `:path`, so a request there is decided and sent without
one.

So is a request whose method is written `WS`, in any case and on every inspected plane. That is the
word the [rules](rules#method-scoping) and the logs give a WebSocket, which is opened by a `GET`: an
ordinary request under that name would be decided as the WebSocket it does not open.

Two more are refused the same way on every inspected plane, HTTP/2 included, since the target is
relayed as the client wrote it and servers do not agree on the resource it names:

- a raw `\` in the path, which a server that parses a URL as a browser does reads as a `/`. One
  that belongs to the path is written `%5C`, and one in the query is left alone;
- a `..` whose effect depends on the server: after an empty segment (`/admin//../users`), beside an
  encoded slash (`/admin%2f..%2fpublic`), or with a parameter (`/admin/..;/public`). An ordinary
  one, as in `/a/../b`, is resolved and decided.

### The SSRF guard

Upstream connections are opened on the host, with full network reach, so an allowlisted
*hostname* (or a rebound DNS answer for it) resolving to an **internal** address would be a
server-side-request-forgery vector. After resolving, sbx classifies the target
IP: a public address is reachable subject to policy; a **private/loopback/CGNAT**
address is refused **unless** the deciding rule names that *exact* host (an explicit
IP-literal or exact-host allow: a deliberate internal target). A `*.domain` or regex
match does not grant the internal exception, and neither does the always-on
[self-equip allow set](modes#the-built-in-self-equip-set), which names hosts nobody
wrote down. That last exclusion is by authorship, not by shape: a rule you wrote for
one of those same hosts keeps the exception, including where an app profile's
`default_methods` narrows it to `{GET,HEAD}` and it ends up matching exactly what the
built-in entry matches. **Cloud-metadata and link-local** addresses are *always*
refused (no exception, ever). "Private" covers the
RFC 1918 ranges, loopback, the CGNAT shared range `100.64.0.0/10`, the TEST-NET
documentation ranges (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`), the
benchmarking range `198.18.0.0/15`, the reserved `240.0.0.0/4`, "this network"
`0.0.0.0/8`, the IETF protocol assignments `192.0.0.0/24` (save the two anycast
addresses `192.0.0.9` and `192.0.0.10`, which are public), the withdrawn 6to4 relay prefix
`192.88.99.0/24`, ULA `fc00::/7`, the
deprecated site-local `fec0::/10`, documentation `2001:db8::/32` and `3fff::/20`,
the IETF protocol assignments `2001::/23` (benchmarking `2001:2::/48` among them, save the
blocks IANA marks globally reachable inside them: the anycast addresses `2001:1::1` to
`2001:1::3`, `2001:3::/32`, `2001:4:112::/48`, `2001:20::/28` and `2001:30::/28`), the
discard-only `100::/64`, the dummy prefix `100:0:0:1::/64`, the SRv6 SIDs `5f00::/16`, and
the local-use NAT64 prefix `64:ff9b:1::/48`; link-local,
multicast, unspecified and broadcast are blocked
outright and never reachable. A dial is bounded by the socket timeout, trying
the permitted addresses in order and reporting the last error; a connection whose TLS
handshake fails moves on to the next address the same way.

The resolution, this guard and the dial are done by sbx's supervisor, not by the proxy,
which has no network of its own. The proxy asks the supervisor for every upstream
connection, and the supervisor decides the request again from its own copy of the policy
before it resolves or dials anything. It takes a host only in the form the policy compares:
an IP address that does not carry an IPv4 in an IPv6 spelling, or a lowercase name of letters,
digits, `-`, `_` and `.` whose last label is not a number. A byte such as `/` would end the
host in the URL a `re:` rule is tested against while the resolver read on into a name of
another zone; a name such as `0x7f.1` is read by the resolver as the address it spells, and an
address such as `::ffff:127.0.0.1` is dialled as the IPv4 it carries, where a rule naming that
IPv4 would never have matched either. A request naming such a host, by CONNECT or as an
absolute-form target, is refused `400 bad-request` before the proxy decides it. An
absolute-form target, and one given to [`sbx test net`](../cli/test), is also held to what a
DNS name can be: no empty label, none over 63 bytes or starting or ending with `-`, 253
bytes in all. The underscore passes there, as it does in a CONNECT. The two
copies agree, since they are
read from the same bytes; they can differ only for the moment a `--session` rule has
been sent and is not yet in force, and a connection refused then carries
`supervisor-denied`.

Every v6 spelling that carries a v4 at a fixed place is unwrapped first and classified by
the address it embeds, so the guard cannot be dodged by an alternate encoding: v4-mapped
(`::ffff:127.0.0.1`), v4-compatible (`::127.0.0.1`), NAT64's well-known prefix
(`64:ff9b::/96`), 6to4 (`2002::/16`) and Teredo (`2001:0::/32`). Two addresses only look
like that last shape and keep their own classes: `::1` is the loopback and `::` is refused
outright. A prefix a network chooses for its own NAT64 puts the v4 where that prefix's length
says, which the address alone does not tell: on a network that translates through one, the
guard classifies the address by its v6 spelling. The local-use `64:ff9b:1::/48` is set aside
whole for that reason, as a range that is not globally reachable: a public host an IPv6-only
network reaches only through it needs a rule that names the host, and the `ssrf-blocked`
refusal says so. That holds for the hosts sbx equips itself from too: a built-in rule never
opens a private address, so on such a network they need a rule of the operator's own that
names each of them.

### Fail-closed upstream validation

Terminating TLS must not *downgrade* transport security. Before relaying, the proxy
opens its **own** TLS connection to the real upstream and validates that certificate
against the **Mozilla list of certificate authorities built into `sbx`**. A forged or
self-signed upstream is refused (`502`), never relayed. The host's own trust store is not
read, so an authority you added there (a company CA, for example) is refused too. So the
cage-only CA lets the proxy inspect the request, but the connection to the real world is
still fully validated: the MITM adds inspection without weakening the chain.

The key exchange is not weakened either. On both sides, toward the tool and toward the
upstream, the proxy prefers the post-quantum hybrid `X25519MLKEM768` and uses it whenever
the peer supports it.

### Credential injection and redaction

Because the L7 path decrypts the request, it is also where a
[`[secret]` credential is injected](../secrets/injection) into an allowed request, host-side, after the verdict, so the plaintext never enters the cage, and where the
[outbound and inbound secret tripwires](../secrets/redaction) run. These are a
separate subsystem documented under [Secrets](../secrets/); they ride the
same proxy the egress policy runs on, which is why they are inert on a `tcp://` splice
(no request head to inspect).

---

## Refusal reasons

Every refusal the proxy issues carries a stable reason category (an
`X-Sbx-Egress-Reason` header plus a short body), so an agent can tell an explicit
policy refusal from a host that does not respond from a name that does not resolve. On an
[`http2`](../configuration/network#http2-and-grpc) host most refusals carry the header and the
status alone, with no body, and one made before any stream exists (`http2-handshake`,
`http2-required`) closes the connection: `sbx net logs` is where it shows.
The categories surface in [`sbx net logs`](observability#sbx-net-logs) as the
per-event reason: `denied-default`, `denied-by-rule` (categorical: the rule text is
never disclosed, so a global-config rule the cage cannot read does not leak),
`denied-method`, `asked-denied` (the [`ask`](ask) posture parked the request and it was
not allowed, whether by an explicit deny, the timeout, or the pending-queue cap),
`asked-abandoned` (it was allowed once the program that made it [had given up](ask), so it was
not sent),
`ws-injection-refused` (a WebSocket upgrade naming a host a
[`[secret]` is injected into](../secrets/injection), which is refused rather than opened
because nothing can redact the frames past the `101`), `http2-ask-unsupported` (an
`ask`-undecided host designated [`http2`](../configuration/network#http2-and-grpc),
failed closed rather than parked, because parking one stream of a multiplexed connection
would stall its siblings), `ssrf-blocked`, `supervisor-denied` (the supervisor's own
copy of the policy refused a connection the proxy had admitted, described under
[the SSRF guard](#the-ssrf-guard)), `host-mismatch`, `ip-literal`,
`method-not-allowed` (a request naming no destination the proxy can route),
`bad-request` (including `bad-request:head`, a head that never arrived whole or does
not read as one),
`outbound-secret`, `signer-refused`, `by-mismatch` (a credential
[held for other programs](../configuration/secret#held-for-named-programs-by) under
`by_other = "deny"`, or a destination
[reserved for other programs](../configuration/network#destinations-reserved-for-named-programs-reserve)),
`signer-body-too-large`, `body-buffer-cap`,
`connection-cap`, `supervisor-busy` (the supervisor was already opening as many
connections as it opens at once, twice `[network] max_connections`, or could not start
the thread to open this one), `splice-cap` (the
concurrent raw `tcp://` tunnel ceiling),
`injected-header-invalid`, and the transport-side `dns-failure`, `upstream-unreachable`,
`upstream-cert-rejected`, `upstream-http2-unsupported`, `upstream-closed`,
`interim-head-cap`, `upstream-head-too-large`, and `upstream-not-websocket`. A genuine
upstream status (a real `404`) is relayed as it came, with no such header: one the server
sets itself is dropped, so a response head that carries it is sbx's. Only the trailers of a
chunked HTTP/1.1 body cross as they were sent, and the header means nothing there.

One reason in the log comes from somewhere else: `dns-bypassed` is written by the
[transparent-capture tap](../configuration/network#clients-that-ignore-the-proxy-variables)
when a client connects to an address no name was handed out for. It carries no header and
no status, because that connection is closed before the proxy is dialed.

And one is written of a request that was let through: `credential-in-clear`, for a cleartext
`http://` request that carried a [credential header](../secrets/redaction). Nothing is refused by
it, and the client sees nothing of it: [`sbx net logs`](observability#sbx-net-logs) and
[`sbx logs`](../cli/logs) say it on a line of its own.

The statuses behind them: policy and guard refusals are `403` (`denied-*`, `asked-denied`,
`asked-abandoned`, `http2-ask-unsupported`, `outbound-secret`, `ssrf-blocked`, `supervisor-denied`,
`ip-literal`, `ws-injection-refused`, `signer-refused`, `by-mismatch`), a too-large signer body is
`413`, the shared ceilings are `503` (`splice-cap`, `connection-cap`, `supervisor-busy`,
`body-buffer-cap`), a fronting mismatch is `421`, a malformed request is `400`, a destination-less
one `405`, and transport failures are `502`, as is `injected-header-invalid`. `bad-request` is
sub-categorized (`:transfer-encoding`, `:dup-content-length`, `:dup-host`, `:dup-transfer-encoding`,
`:invalid-content-length`, `:control-char`, `:chunked`, `:head`); a well-formed `chunked` body is
de-chunked with a synthesized `Content-Length`, not refused, except on a cleartext `http://`
request, where any `Transfer-Encoding` is `400 bad-request:transfer-encoding`: send a
`Content-Length` there.

Three ceilings bound the proxy's own memory: at most 256 parked `ask` requests (past
that, immediate `asked-denied`), 128 concurrent raw `tcp://` splices (`503 splice-cap`),
and 8 interim `1xx` heads per exchange (`502 interim-head-cap`). A `connection-cap`
refusal is answered on accept, under 50ms, before the request is even read. Bodies held
for pool reuse stay under 256 KiB per body; past that they stream. The request-body
budget is 16 times the per-request cap, capped at a sixteenth of the host's memory and
never below the per-request cap itself.

HTTP/2 has a ceiling of its own. Its flow control counts the bytes a peer sends ahead of
its reader, not the memory each frame takes, so the overhead of frames under 256 bytes is
bounded too. Each connection may run up 1 MiB of it, or less where `max_connections` of them,
with one upstream connection each, would come to more than a sixteenth of the host's memory.
The overhead is counted as HTTP/2 implementations charge it, and the frames can take two to
three times as much while they arrive. On a host with 16 GiB or more and the default
`max_connections`, a gRPC stream of short messages may run a whole window (65,535 bytes)
ahead of a client that pauses, down to messages of 16 bytes. With less memory or more
connections the messages have to be longer to go that far, and a connection always gets
25 KiB. A peer that goes past its share has its connection closed with `ENHANCE_YOUR_CALM`,
and every request on it ends. When that peer is the upstream, the cage sees
`502 upstream-closed`, or a stream reset once the answer has begun. When it is a program of
the cage, still writing, it may see its connection cut before it reads the reason. sbx warns
the first time it closes a connection to a program, and to a server, for each reason HTTP/2
names.

On an `http2` host three more reasons exist: `http2-handshake` (a TLS handshake that
failed or did not complete within the socket timeout: no common ALPN, a client that
refused the minted certificate or closed, or one that sent nothing), `http2-required`
(negotiated anything but `h2`: never downgraded to HTTP/1.1), and `http2-stream-cap`
(`429` past 256 concurrent streams, announced in `SETTINGS`). Header lists are capped at
64 KiB per leg, and an extended-`CONNECT` over h2 is `405 method-not-allowed` (gRPC is
POST).

`upstream-http2-unsupported` belongs to a host designated
[`http2`](../configuration/network#http2-and-grpc) alone: gRPC is HTTP/2 end to end and the
proxy does not translate, so a host that will not speak it fails closed rather than
being downgraded. A server says so in either of two ways, by refusing the protocol
offer during the handshake or by ignoring it and negotiating nothing, and both arrive
under this reason. Neither is a certificate problem, and reading one as
`upstream-cert-rejected` would send you after the one thing that is not wrong.

`upstream-cert-rejected` itself names the usual cause rather than the whole class it
covers: every failure of the upstream TLS handshake arrives under it, so a reached host
that speaks no TLS on the allowed port, that answers the ClientHello too slowly, or that
speaks only HTTP/2 and refuses the proxy's ALPN `http/1.1` offer, lands here
beside a genuinely untrusted certificate. All of them are refusals and none is a
downgrade, which is why they share one reason; when the certificate checks out by hand,
look at what the port actually speaks, and list an HTTP/2-only host in
[`http2`](../configuration/network#http2-and-grpc).

A transport failure is also *recorded*, not only answered, and where it fell is what a
reader sees. A host that was never reached leaves one `error` line carrying the reason
and no allow at all, since nothing was allowed to leave. A host that was reached and
then closed before answering leaves the allow standing, its status blank, with an
`upstream-closed` beside it. On an `http2` host the allow is recorded once a connection
is ready to carry the stream, so one that closes after TLS has settled on HTTP/2 but
before the stream goes out leaves `upstream-closed` alone, with no allow: nothing was
sent. The two reasons are the difference between a host that is down and a call that was
lost mid-flight, so they are never used for each other.

`interim-head-cap` is the other one an upstream earns rather than a request. A server may
put interim `1xx` responses in front of its answer, `100 Continue` or `103 Early Hints`,
and sbx relays each one and reads past it. By then the read bound on the upstream leg has
been lifted so a slow answer is waited for, which leaves a server that only ever sends
interim heads holding a proxy thread and sending bytes into the cage for as long as it
likes. A handful is all any real server sends, so past a small ceiling the exchange is
refused under this reason instead of `upstream-closed`: the two say different things
about the server and are never used for each other.

`upstream-head-too-large` is the third. A response head has a size budget like a request's,
and a server that runs past it without the blank line that ends the head has not sent a head
sbx can relay: what fits would go out as the response and the rest would arrive as its body,
which no client can read and no connection can be reused after. It also splits one byte
stream between two maskers, and a reflected credential lying across that cut is masked by
neither, which is the one thing masking a relayed head is for. So the exchange is refused
rather than passed on in pieces. This is about the server, not the caller: the same shape in
a request the cage sent is `bad-request:head`.

`upstream-not-websocket` is the fourth, and it answers a permitted WebSocket upgrade. A
`101` is a switch to whatever protocol the server chose, and past it sbx relays the
connection as a WebSocket. So the handshake sbx forwards offers the WebSocket protocol
alone, whatever else the client listed beside it, and the `101` has to switch to that
protocol alone and carry the `Sec-WebSocket-Accept` owed to the handshake's key. A server
that honoured `h2c` instead would otherwise hand the cage raw HTTP/2 to the origin, past
every rule on path and method. Any other `101` is refused under this reason before
anything of it reaches the client.

`signer-refused` is the one that is not a policy verdict: the policy allowed the host,
and the request was refused because its credential could not be formed. See
[`sign`](../configuration/secret#sign-a-credential-computed-from-the-request). Its body
names the plugin and repeats the plugin's own reason, because a refusal that does not
say who refused leaves every declaration to audit.

`signer-body-too-large` is its neighbour, and no plugin refused it: a signer whose
manifest asks to be told a digest over the request body needs sbx to hold that body,
and this request declares a `Content-Length` larger than the buffer it holds. It
answers `413`, from the head, before the client is invited to send. An over-cap
`chunked` body declares no length and is discovered while being read, so it keeps the
`bad-request:chunked` above. See
[what a signer is told about the body](../plugins/signer#what-a-signer-is-told-about-the-body).

`body-buffer-cap` says nothing is wrong with the request. Some requests have their body
read into memory before being forwarded: a `chunked` one, which is de-chunked and re-framed,
and one whose destination has a signer that asks to be told a digest of it. That buffer is
bounded per request, but the proxy runs host-side, outside the cage's own memory ceiling, so
the *sum* of them is bounded too. When that shared ceiling is reached a further such request
is answered `503` and is not sent; it succeeds once one in flight completes. A request whose
body streams through is never affected.

That makes it the opposite of its neighbour above, and the two are decided in that order.
`signer-body-too-large` is permanent: no amount of waiting makes a body larger than the
per-request buffer fit. `body-buffer-cap` is transient by definition. So a declared length
above the per-request ceiling is answered `413` at every size, including sizes far past the
shared budget, rather than being turned away with a retry that could never succeed.

`upstream-closed` is the one that names a server that accepted the request and then
went away without answering. Saying so is deliberate: an empty relay would be
indistinguishable from a genuine zero-byte response, and it is also where the one
residual of [connection reuse](#reusing-a-connection-pool) would surface.

Most of these describe requests the proxy declined to make. Four describe an answer it could not
relay (`upstream-closed`, `interim-head-cap`, `upstream-head-too-large`, `upstream-not-websocket`):
there the request had left, and the server may have acted on it. So does a `denied-method` or a
`denied-by-rule` on a WebSocket handshake the server declined. No response is ever refused for how
it is framed, per the inbound rule above.

---

## Honest scope

The boundary is the **empty netns + the allowlist + the host proxy**. Model B closes
direct egress, DNS exfil, host-loopback and metadata reach, and (via the MITM)
enforces path/method/regex granularity with per-session isolation. What it does
**not** claim: the byte-exact secret tripwires are backstops, not a complete
data-loss-prevention system (an encoded or split secret evades a byte match); a
`tcp://` splice is uninspected by design; and the same-uid model means the network is
one control among several: the [bind layout](../concepts/security-model), not the
network alone, is what keeps host secrets out of the cage.

---

## See also

- [Egress overview](../networking/): the one-paragraph summary and the mode table.
- [Network modes](modes): the postures this architecture serves.
- [Rule grammar](rules): L7 vs L4, and what the MITM path enforces.
- [Egress observability](observability): the `blocked`/`error` verdicts and reason
  categories this page's guards produce.
- [Secrets architecture](../secrets/): injection and redaction over this
  same proxy.
- [Security model](../concepts/security-model) · [Enforcement stack](../concepts/enforcement) · [Configuration: `gui`](../configuration/gui) (the GUI dummy0 nuance above)

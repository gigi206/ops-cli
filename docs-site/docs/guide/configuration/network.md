---
sidebar_label: "network"
description: "The config shape of the egress posture: the two forms, every table field, and how a table composes across layers."
---

# `network`: the egress posture

The sandbox's network posture. This page documents the **config shape**; for what each
mode does, the rule grammar, ask mode, and observability, see the
[Networking](../networking/) section.

`network` is a **security field**: honored from the global config or a trusted
project, ignored from an untrusted one: since narrowing or widening the network is a
confidentiality choice an untrusted project may not make.

See also: [Network modes](../networking/modes) · [Rule grammar](../networking/rules) · [Egress groups](../networking/groups) · [`[secret]`](secret).

## Why choose a posture

An agent needs the network for legitimate work (its provider API, the nix cache) and nothing else is safe to assume. The posture says which side of that line the cage stands on: this page documents the config shape, and the five postures with their uses live in [Network modes](../networking/modes).

Security framing: narrowing or widening egress is a confidentiality choice, so the posture and its rules apply only from the global config or a trusted project. An untrusted project's `network` is dropped in both directions: it can neither reopen what a trusted layer closed (exfiltration) nor cut the network to hide what it does.

## The two forms

`network` accepts either a **bare string** or a **table**.

```toml
# string form: a bare posture
network = "none"
# network = "shared"
# network = "deny"
# network = "allow"
# network = "ask"
```

```toml
# table form: a filtering mode plus carve-out lists
[network]
mode  = "deny"
allow = ["api.github.com", "*.nixos.org", "@ci-hosts"]
deny  = ["evil.example.com"]
```

The two forms are interchangeable wherever a posture is written. [Egress
groups](../networking/groups) impose nothing here: each lives in a file of its own under
`net-groups/`, so a config that references one with `@<name>` is free to keep the bare
string.

A key `[network]` does not know is **ignored and named** in the launch warnings, as in most
tables: a config written for a newer sbx still loads, and a misspelled field is not left to
read as a rule in force.

## The modes

| Mode | What reaches |
|---|---|
| `none` | nothing (an empty network namespace) |
| `shared` | the host network, its loopback and [abstract sockets](../networking/modes#shared) included |
| `deny` | **deny-by-default**: only `allow`-listed hosts reach (an allowlist). The default when unset, then carrying no rules of its own |
| `allow` | **allow-by-default**: every host reaches except `deny`-listed ones (a denylist) |
| `ask` | park-and-confirm: an undecided host blocks until you answer |

`deny` always wins over `allow` within a table, including over a `tcp://` allow. A raw
splice carries no HTTP request, so a `deny` is matched on `host:port` alone there: a host
`deny` covers its own port set and a path `deny` does not apply. See
[Network modes](../networking/modes) for the full semantics and
[what a `deny` reaches on a spliced host](../networking/modes#what-a-deny-reaches-on-a-spliced-host)
for that detail.

An entry sbx cannot parse costs what its list is for, and the two lists do not cost the
same. An `allow` entry left out leaves its host unreachable, so a warning names it and the
launch goes on. A `deny` entry left out would leave its host **reachable**, the one host its
author meant to block (under `mode = "allow"` the deny list is the whole restriction), and
sbx cannot guess that host from an entry it could not read: so the launch **stops**, naming
the entry. A `mode` sbx does not know stops it too, since the layer below would stay in
force. `sbx config show` still answers, lists the rest, and names what it could not read.

`none` and `shared` stand up no egress proxy, so every other field of the table is
addressed to something that is not there. A table that pairs one of them with `allow`,
`capture`, `ask_timeout` or any other field is named in the launch warnings, field by
field, on the same terms as a misspelled key. The pairing worth knowing about is
`mode = "shared"` with an `allow` list: it reads as "only these hosts" and means "every
host, unfiltered".

## Table fields

| Field | Meaning |
|---|---|
| `mode` | the egress mode; **absent** = inherit a filtering mode from the parent layer |
| `allow` | egress rules that may reach (under `deny`) / auto-pass (under `ask`) |
| `deny` | egress rules that may not reach (under `allow`) / auto-fail (under `ask`) |
| `mute` | egress rules whose **denied** requests are kept out of the default [`sbx net logs`](../networking/observability#muting-noisy-refusals-network-mute-selinux-dontaudit) (SELinux `dontaudit`): a log filter, never a verdict change; still counted in `stats`, shown by `sbx net logs --all` |
| `ask_timeout` | a duration (`"90s"`, `"5m"`) bounding a parked `ask` request; absent = indefinite |
| `ask_notice` | `false` silences the inline stderr park alert (the request still parks) |
| `stats` | `false` turns off the per-host decision counters ([`sbx net stats`](../networking/observability)) |
| `dns_cache_ttl` | seconds the proxy caches a host's resolved address (default `60`; `0` disables the cache) |
| `pool` | `false` stops the proxy carrying a request over a connection an earlier request left behind, on either leg (default `true`): see below |
| `idle_timeout` | how long a connection with nothing to carry is kept, as a duration (`"30s"`, `"2m"`; default 10 seconds): see below |
| `max_connections` | the most client connections the proxy serves at once (default `512`): see below |
| `body_max_mb` | the most of one request body the proxy holds in memory, in MiB (default `64`): see below |
| `ca_roots` | `false` hands the cage the session CA alone instead of pairing it with the public roots (default `true`): see below |
| `http2` | hosts the proxy man-in-the-middles as **HTTP/2** (ALPN `h2`, for gRPC) instead of HTTP/1.1: see below |
| `capture` | how much of each inspected exchange to keep for [`sbx net logs --with-body`](../networking/observability#seeing-the-traffic-network-capture): `"off"` (default), `"headers"`, `"bodies"`; an unrecognized value is refused and `"off"` applies, with a warning naming the value |
| `capture_max_kb` | bytes kept per captured body, in KiB (default `8`, ceiling `1024`); inert unless `capture = "bodies"`; above the ceiling it is clamped, not refused |
| `websocket_secret` | what a configured secret seen leaving through a WebSocket does: `"warn"` (default, record it) or `"block"` (record it and close the tunnel); an unrecognized value is refused and the strict `"block"` posture applies, with a warning naming the value, and a value of the wrong type costs the file: see below |
| `shared_credential` | groups of hosts that are one service, so a credential the cage obtained by its own sign-in may travel among them: see below |
| `reserve` | destinations opened only to the programs a `by` list names, `[network.reserve."<entry>"] by = [ … ]`; any other program is refused with a `403` (`by-mismatch`), even under a wider `allow`: see below |
| `groups` | **ignored, with a warning**: an egress group lives in its own file under `net-groups/`, and a list references it as `@<name>`: see [Egress groups](../networking/groups) |
| `default_methods` | an **app's** read-by-default verbs (see below) |

Every duration field (`ask_timeout`, `idle_timeout`, a task's `timeout`, a service's
`ready.timeout`, `[notify] repeat_after`) shares one grammar: a quoted whole number with
an optional `s`, `m` or `h` suffix, where `"90"` and `"90s"` are the same. An unquoted
`90` is a number and not a duration: it is ignored with a warning. A value above one year
(`8760h`) is refused as malformed, alongside `"soon"` and `"9x"`: a duration that long is
past every deadline sbx can hold, and each field then falls back the way it does for any
other malformed value.

`sbx config set` refuses to write a value of this table the load would not apply: an `ask_timeout`
or an `idle_timeout` that is no duration, whatever the `mode`, a zero for `idle_timeout`,
`max_connections` or `body_max_mb`, and a `capture` or a `websocket_secret` outside its set.

The `allow`/`deny` entries follow the [rule grammar](../networking/rules): a host,
`*.domain`, `host/path`, an IP, `re:<regex>`, `http://host` (inspected cleartext),
`tcp://host:port` (raw), an optional `{GET,POST}` verb prefix, or `@<group>`
referencing an [egress group](../networking/groups).

## Seeing the traffic (`capture`)

`capture` turns the egress log from *which requests crossed* into *what crossed*: the
request and response heads, and optionally the leading bytes of each body, readable with
[`sbx net logs --with-headers` / `--with-body`](../networking/observability#seeing-the-traffic-network-capture).

```toml
[network]
mode = "deny"
allow = ["api.example.com"]
capture = "bodies"       # "off" (default) | "headers" | "bodies"
capture_max_kb = 32      # per body; default 8, ceiling 1024
```

For a one-off debugging run, prefer the one-shot override, which needs no file edit and
is trusted by invocation:

```bash
sbx run --config 'network.capture = "bodies"'
```

Every inspected path is captured: HTTPS, inspected cleartext,
[HTTP/2 and gRPC](#http2-and-grpc) per stream, and a WebSocket (its handshake, then
the messages each direction carried, unmasked). A raw [`tcp://`](../networking/rules)
splice has no head to read and is the one exception.

A value sbx cannot read is refused at load and `"off"` applies in its place, with a
warning naming it. The level is set rather than left alone, because an app overlay that
adds to a profile starts from the profile's level: a mistyped `capture` there would
otherwise have gone on keeping the bodies it was written to stop keeping. A value that is not a
string, such as `capture = false`, costs the file instead (see
[Forward compatibility](./#forward-compatibility)).

Three properties, covered in full on the [observability page](../networking/observability#seeing-the-traffic-network-capture):
every configured secret is masked out of a capture before it is stored (and an
sbx-injected credential never enters one at all); a capture lives only in the running
session's memory, never on disk and never inside the cage; and it is bounded per body,
per exchange count, and by a total byte budget, reporting whatever it drops.

## A secret leaving through a WebSocket (`websocket_secret`)

A request carrying a configured secret to a host it was not minted for is **refused**, on
every one of the four request paths. A WebSocket has no request to refuse: past the `101`
there is one tunnel whose framing the two peers agreed on, relayed byte for byte, so the
only refusal available is closing it. By default sbx therefore records the sighting on the
tunnel's own event and keeps relaying, which is what `sbx net logs` shows you while the
tunnel is still open.

```toml
[network]
websocket_secret = "block"   # "warn" (default) | "block"
```

`"block"` closes the tunnel on the sighting. Two things are worth knowing before setting it.
It ends a live conversation on a byte-exact match, which can be the app legitimately echoing
back a value that looks like the secret. And what it prevents is bounded by how the bytes
arrive: the scan runs on each chunk read from the cage **before** that chunk is written on,
so a secret contained in one chunk never reaches the far side, while one split across chunks
has had its first part relayed before the match completes, and the close stops the rest. A
`permessage-deflate` message is inflated as its frames arrive, so the same holds of the text
it carries. A compressed stream `sbx` can no longer follow (a message that does not decode,
one that inflates past 64 MiB, or another message begun in its midst) stops the scan of
that direction, which under `"block"` closes the tunnel.

The way back is recorded and never closed, whichever setting you choose: a secret arriving
*into* the cage is not an exfiltration, and the answer the request paths give that is
redaction, which a byte-for-byte relay cannot do without rewriting a stream two peers agreed
on.

A value sbx cannot read is refused at load, and the strict `"block"` posture applies in its
place with a warning naming both the value and the posture taken. The default is only for the
spelling `"warn"`: a typo like `"blocked"` must not leave the weaker setting in force, where
nothing inside the cage could ever show you it had. A value of the wrong type, such as
`websocket_secret = true`, costs the file instead, as a mistyped `deny` list does: dropping it
alone would leave `"warn"` in force, so the file is refused and a launch stops until it is
fixed (see [Forward compatibility](./#forward-compatibility)).

The two settings also differ in what a tunnel watches for. sbx remembers a credential an app
obtained by its own sign-in, so the set of values it scans for grows while a session runs, and
a tunnel re-reads that set as it relays: a value learned an hour after the `101` is watched for
on a tunnel that is still open. What a tunnel cannot do is start following the frames of a
stream it has been relaying as a plain pipe, because a read boundary is not a frame boundary.
So under `"block"` the framing is followed from the `101` whether or not there is anything to
look for yet, while under `"warn"` a tunnel opened on a session with no secret at all and no
[`capture`](../networking/observability#seeing-the-traffic-network-capture) stays a plain pipe
for its whole life. If a session's agent signs in and you want that credential watched for on
tunnels it opened first, `"block"` is the setting that does it.

## DNS resolution (`dns_cache_ttl`)

Because the cage runs in an empty network namespace, the host-side proxy resolves each allowed
host's name. A long build (a `nix`/flake build fetching from `cache.nixos.org` thousands of times)
would otherwise re-resolve the same host on every request. The proxy therefore **caches** each
host's address for `dns_cache_ttl` seconds (default 60; `0` disables it, resolving every request).
The per-request SSRF address check still runs on the cached address: the cache only skips
re-resolving, never the security check. It is trusted/global-only like the rest of the table, and
invisible from inside the cage in the same way, so [`sbx config show`](../cli/config) names it
whenever a layer set one, and its `--details` names the built-in 60 seconds as well, so the
effective posture is on the screen rather than something you have to know. (There is no proxy-level
retry: the client, `nix`/`git`/`curl`, already retries the whole request, which re-triggers
resolution, so a retry here would be redundant.)

A lookup the host's resolver does not answer is given up on after at most 10 seconds, and the
connection that asked is refused. The released binary gives up sooner: after 5 seconds, or after
what `options timeout:` in the host's `/etc/resolv.conf` sets where that is under 10. Requests for a
name already being looked up wait for that lookup rather than starting another, and no more names
are looked up at once than twice `max_connections`: past that, a new name is refused straight away,
so a host resolver that hangs costs a bounded number of threads however many names the cage invents.
Case and trailing dots do not make a different name, and a host name over 253 bytes, or one carrying
whitespace or a control character, is refused without being looked up.

```toml
[network]
mode = "deny"
allow = ["cache.nixos.org"]
dns_cache_ttl = 60   # seconds (0 = resolve every request)
```

## Clients that ignore the proxy variables

sbx points `http_proxy`, `https_proxy` and their siblings at the in-cage forwarder, and most tools
follow them. Some do not: a library that builds its own HTTP client, a Node process whose `fetch`
uses undici's global dispatcher, a binary with its own transport. Such a client resolves the name
itself, connects straight to the address and, in an empty network namespace, fails with a name
resolution error or `EAI_AGAIN`.

Where the host allows it, sbx routes that client anyway. Before the cage starts, sbx installs
redirect rules in the cage's own network namespace and runs a small **capture tap** inside it. The
tap answers the cage's DNS itself, handing out a placeholder address per name, and when the client
connects to that address the tap turns it back into the name and opens the connection through the
same proxy, so the request meets the **same** policy as any other: host, path, method, the
anti-fronting check, credential injection, the SSRF guard. Nothing is loosened; a name the allowlist
does not permit is refused exactly as it would be through the proxy.

One shape does not get through: a client that ignores the proxy variables **and** speaks cleartext
`http://`. The tap opens a tunnel, where the proxy expects TLS, so the request is refused as
`bad-request:head` and an `http://` rule is never read for it. Point the client at `https://` or at
the proxy variables, or allow `tcp://host:80`, which is not inspected.

The tap reads what the cage sends, so it runs in a cage of its own: nothing of the host but the
read-only system userland, sbx's own binary, the proxy's socket and the socket it reports on; no
capability; and a system-call filter that allows only the calls its work makes. The socket it
reports on takes its two reports and nothing else, so the tap cannot answer a pending request or add
a rule.

Wiring the tap changes what the namespace looks like from inside: it gains a black-hole `dummy0`
interface and a default route through it. The route is what makes the redirect reachable at all
(the kernel resolves a route *before* the rules run), and it opens nothing: TCP and DNS are bent to
the tap on loopback, and everything the tap does not carry, meaning UDP to any port but 53 and every
other protocol, is refused at once: the program's own call fails with `Operation not permitted`,
where a cage without the route answers `Network is unreachable`. The address `dummy0` carries,
`10.11.12.13`, is the cage's own: a service it runs on every address answers there as it does on
`127.0.0.1`.
[Architecture](../networking/architecture#why-empty-netns-fail-closed-by-construction) shows the two
shapes side by side.

Every name the cage asks an IPv4 address for is recorded. A resolution appears in
[`sbx net logs`](../cli/net) on its own line, once per name:

```
  3786263  07:56:46  dns    example.com:53   resolved
  3786263  07:56:46  https/h1  example.com:443  GET /  allow
```

That is the one thing no other record can show: a name the cage resolved and then **never
connected to** leaves the first line without the second. Nothing else in the system sees that
question being asked, and a `resolved` line is deliberately not an `allow`: the tap answers every
name without consulting the allowlist, because the decision belongs to the connection that may
follow. `--net-learn` therefore never turns one into a rule. A question of another type (`AAAA`,
`TXT`, `HTTPS`) is answered empty, never leaves the cage, and leaves no line.

Two consequences worth knowing:

- A client that connects to a **literal IP address** (or to one it cached before the cage started)
  did not ask the tap for it, so the tap has no name to check it against and refuses it. That
  refusal is a line of its own, because it is the tap's alone: the connection never reaches the
  proxy, so nothing else in the system can record it.

```
  3825511  08:18:30  tcp  93.184.216.34:443    blocked  (dns-bypassed)
```

  The reason is deliberately not the proxy's `ip-literal`, which has a different remedy: that one is
  lifted by a `tcp://` rule naming the address, and this one cannot be. Make the client use the
  name, then allow that name the ordinary way or, for a protocol that cannot be inspected, with a
  `tcp://name:port` rule.
- The rules need a kernel that will take them (NAT support, and module loading not locked down),
  the `nft` command on the host, and a cage network namespace sbx may join. Joining creates nothing,
  so a host that restricts unprivileged user namespaces (Ubuntu's AppArmor restriction) is not one
  of them, unless its `bwrap` is also setuid: sbx then cannot have it run unprivileged, and the
  namespace it creates belongs to the host.
  Where any of them is missing, launches still run and keep the behaviour above: a proxy-blind
  client fails to connect. Nothing is silently loosened: the cage stays in the empty namespace
  bwrap creates, and a launch that cannot join it says so. [`sbx doctor`](../cli/doctor) reports
  which of them you have, once, with the reason:

```
  [ ok ] capture           a client that ignores the proxy variables is still routed
```

## Reusing connections (`pool`)

A request that has finished hands its connection to the next one going to the same place,
instead of closing it, so that next request pays no TLS handshake. This covers both legs of
a forwarded request: the connection to the real server, and the intercepted tunnel the cage
sent the request down. **This is on by default.** Without it every permitted request opens
and validates its own connection and gets a tunnel of its own, which on a workload of many
small fetches (a `nix` build pulling thousands of paths from `cache.nixos.org`) is where
most of the time goes.

What it buys is the handshake, and on a small request the handshake is most of the cost. So
this is a setting whose effect is a property of the workload: many small fetches to one host
is where it shows, a few large transfers is where it does not. Against a real host the saving
is larger than anything a loopback measurement suggests, because every handshake avoided also
avoids its round trips, and it grows with the distance to the host. On a fetch-heavy launch
reuse is most of what separates a filtered one from an unfiltered one.

Reuse changes nothing about what is allowed. Every request runs the whole check (the
allowlist, the `Host`/SNI agreement, the address guard, the secret tripwires) whichever
connection it arrives on or leaves by; see
[the architecture guide](../networking/architecture#reusing-a-connection-pool) for how that
is kept true on a tunnel serving several requests.

```toml
[network]
mode  = "deny"
allow = ["cache.nixos.org", "api.example.com"]
pool  = false   # every request opens its own connection, on both legs
```

Because it is on by default, [`sbx config show`](../cli/config) prints a line only for a launch that
turned it **off**; its `--details` states the posture either way.

### What it does not change

Reuse decides how a permitted request is carried, never whether it is permitted. Every check
runs on every request exactly as before: the allowlist verdict, the `Host`/SNI agreement, the
address guard, the secret tripwires. A reused connection shortens the handshake and nothing
else.

Which connection a request may be given is deliberately narrow. A connection is offered only
to a request that matches on **all** of:

- the same **host and port**, with the certificate that was validated for that name;
- the same **injected credentials**. A connection that carried a
  [credential](../secrets/injection) is never offered to a request that does not receive the
  same one, so reuse cannot widen where a secret has been. Two paths on one host, one of them
  the scope of a `[secret]`, are two separate connections.

And a connection is only kept at all when the response it just carried left it in a known
state: the body ended exactly where its framing said it would, nothing arrived after it, and
the response did not announce a close or a connection-bound authentication scheme (`NTLM`,
`Negotiate`). Anything else closes.

A connection that has waited more than **10 seconds** is dropped rather than reused, and no
more than 64 are held at once (4 per host and credential set), so reuse never turns into an
unbounded set of open sockets. The count is the guarantee; the delay only decides what is
still fresh enough to hand over.

### What it does move

One thing, said here because the list above reads as an exhaustive one. A connection that is
handed over travels to the address that was validated when it was opened, not to a fresh
resolution of the name. The address guard still runs on every request, so a name that starts
resolving to a disallowed address is refused before any connection is taken, and the
certificate was validated for the name, so a reused connection still reaches a server
authenticated for exactly it. What persists is the choice among the addresses a name
legitimately has, for as long as requests keep coming within
[`idle_timeout`](#how-long-a-connection-is-kept-idle_timeout) of each other: the wait restarts at
each use, and nothing bounds the total. [`dns_cache_ttl`](#dns-resolution-dns_cache_ttl) already
does the same for sixty by default.

### The residual

A server may close a waiting connection at any moment. Only a request the proxy still holds
whole is given one, which is what makes the answer to that simple: it is sent again on a
fresh connection. That covers a connection closed cleanly, where the send succeeds and the
silence follows, and one torn down with a reset, where the send itself fails.

**With one deliberate exception.** The retry cannot tell a server that never saw the request
from one that took it and died before answering. For a `GET` that makes no difference. For a
`POST` it decides whether an effect lands once or twice, so a non-idempotent method is not
sent again: it gets a `502` named `upstream-closed`, and whether to repeat it stays the
client's decision, which is the only layer that can make it. Idempotent methods (`GET`,
`HEAD`, `PUT`, `DELETE`, `OPTIONS`, `TRACE`) are replayed.

So the residual is narrow: a `POST` that loses the connection it was given, and an upstream
that fails on a fresh connection too, which would have failed without reuse anyway. That is
why reuse is on by default. It was not at first, and what changed the default was measuring
what refusing it cost: 12 300 requests across a burst of four thousand and a ten-minute pass
of one every two seconds, on one CDN over one link, produced no failure of any kind.

### How long a connection is kept (`idle_timeout`)

A connection with nothing to carry is not kept forever. `idle_timeout` is how long it may
sit, and it is one question asked of both legs: how long the cage's tunnel waits for the
next request before closing, and how stale a connection to the real server may be and
still be handed to one. The default is ten seconds.

```toml
[network]
mode  = "deny"
allow = ["api.example.com"]
idle_timeout = "60s"   # default "10s"
```

An HTTP/2 tunnel is told that it ends before it is closed, and a request already on its way is still
answered.

Longer suits a caller that comes back after thinking: an agent between API calls keeps its
tunnel instead of paying for a new handshake. It costs a host thread and a descriptor per
idle connection, bounded by `max_connections` below, and slightly widens the window in
which a server closes a kept connection before the proxy uses it. That request is answered
`502 upstream-closed`, never silently. Shorter gives those back and re-handshakes more
often.

The bound is also what the cage is told: a kept tunnel's response carries sbx's own
`Keep-Alive`, so a client waits exactly as long as sbx will. Under `pool = false` it has nothing to
bound on an HTTP/1.1 host. The tunnel of an [`http2`](#http2-and-grpc) host carries many requests
whatever `pool` says, and still closes after this delay. A zero or malformed value is warned and
ignored, because `pool = false` is how reuse is turned off.

### How many connections at once (`max_connections`)

The proxy serves this many client connections at once; one beyond it is refused with a
`503` naming `connection-cap` rather than queued. What it bounds is the host threads and
descriptors an in-cage caller can tie up.

```toml
[network]
mode  = "deny"
allow = ["cache.nixos.org"]
max_connections = 1024   # default 512
```

A tunnel that serves several requests holds one connection for all of them, so this counts
callers rather than requests, and the default is far above any realistic parallel fetch
from one cage. Raise it for a workload that genuinely fetches in that much parallel and is
being refused for it, and [`sbx net logs`](../networking/observability) names that
refusal. Leave it alone otherwise: the direction that matters is up, and raising it raises
exactly what the cap bounds. It also lowers what each HTTP/2 connection may [hold of small
messages](../networking/architecture) nobody has read yet, since they share one part of
the host's memory. Raw `tcp://` tunnels have a ceiling of their own, 128 at once, which
this field does not move. Zero is warned and ignored; a cage that should reach nothing is
`network = "none"`.

A connection is held for as long as its client keeps sending. A body the proxy holds is capped
by `body_max_mb`, a streamed one by the length it declared, and every read of either has a
timeout, but no body has a deadline as a whole: a caller that sends a byte just inside each
timeout keeps its connection, and its slot, for as long as it likes. Every launch starts a proxy of its own, so what such a
caller ties up is its own cage's slots and nobody else's; a deadline on the whole body would
cut off an upload that is slow for an honest reason.

Like the rest of the table this is trusted and global-only, so a global config can set it for
a project that has no way to observe it: nothing in the cage can tell whether a connection
was reused. Whenever a layer turns it off, [`sbx config show`](../cli/config) says so.

One property of serving a connection is worth knowing before a long session, because this
cap bounds how many are served at once but not how many are served in total. Each TLS
connection leaves a small footprint in the launch process that the allocator does not
return to the system afterwards, so a session's own memory grows with the number of
connections it has served and settles rather than falling back. It follows connections and
not requests: a client that keeps one connection open for a hundred exchanges pays it once,
while a workload that opens a fresh connection per fetch pays it per fetch. Nothing here is
unbounded within a session that reuses its connections, and a session ends by exiting, but
a long run that opens connections in series is the shape that grows.

### How much of a body is held (`body_max_mb`)

Most request bodies pass straight through: the proxy forwards a declared `Content-Length`
body as it arrives, however large. Two kinds do not, and this is their ceiling.

A `Transfer-Encoding: chunked` request is buffered whole, because the proxy replaces its
framing with a length the upstream can trust rather than forwarding chunked framing it
would have to vouch for. (To a cleartext `http://` destination it is refused instead, `400`
`bad-request:transfer-encoding`: send a `Content-Length` there.) And a request whose destination has a
[signer](secret#sign-a-credential-computed-from-the-request) that covers the payload is
held, because the digest has to exist before the signature does.

```toml
[network]
mode  = "deny"
allow = ["api.example.com"]
body_max_mb = 256   # default 64
```

Over the ceiling, a chunked request is refused `400` (`bad-request:chunked`, discovered
while reading, since it declares no length) and a signed one `413`
(`signer-body-too-large`, answered from its declared length before the client is invited to
send). Raise it for a workload that genuinely streams uploads that large.

Note what it multiplies. The proxy runs host-side, outside the cage's memory cgroup, so the
cage's own memory limit does not reach these buffers; what bounds them is a second ceiling
on the **sum** across every connection. That ceiling is the smaller of two things: a fixed
multiple of this number, and a share of what the host machine has. On a roomy host the
multiple decides, so raising one raises both. On a small one the share decides instead, and
raising this number then buys a larger single upload rather than a larger sum, because the
bytes it bounds are the ones an in-cage caller can make the host hold outside the cage's own
limit. One body always fits, whatever this is set to.

A chunked request declares no length, so it reserves the whole `body_max_mb` while it is held,
however small it is. At most sixteen are held at once, and fewer when the host's share decides: on a
host with 16 GiB of memory, `body_max_mb = 256` leaves room for four. A request that meets the
shared ceiling rather than its own is answered `503` (`body-buffer-cap`): nothing is wrong with it,
and the same request is taken once one in flight completes. Zero is warned and ignored.

## The cage trust anchor (`ca_roots`)

The cage trusts one file, `/opt/sbx/egress-ca.pem`. It always opens with the per-session
CA, which is what verifies every inspected byte, and by default sbx's own bundle of public
roots follows it. **This is on by default.** The bundle is nixpkgs' `cacert`, not the host's, so
an authority you added to the host is not in it.

Under an all-inspected policy those roots verify nothing: the proxy presents its own leaf
for every connection, so the session CA alone would do. They are there for a different
reason. A trust store holding a single certificate is an unusual file, and a client that
sanity-checks its shape rejects it and refuses to start, blaming the bundle rather than
the sandbox. One narrow gain is not worth a tool that will not run.

```toml
[network]
mode     = "deny"
allow    = ["api.example.com"]
ca_roots = false   # the session CA alone: smaller and faster, if every tool tolerates it
```

What `false` buys is real. The full bundle is about 460 KB and 120 certificates, and a
client that loads its trust store on each connection reads all of it: in a cage, `curl`
spent about 13 ms in its TLS phase against about 1.3 ms on the session CA alone. Set it
for a cage whose tools you have watched start, not as a default.

It is a preference, not an override. A `tcp://` rule splices the stream through untouched,
so the client authenticates the real server itself and the public roots are the only thing
that lets it. Ask for the minimal bundle alongside such a rule and the roots stay, with a
warning naming the rule that kept them. Like the rest of the table, the field is trusted
and global-only.

## HTTP/2 and gRPC

By default the filtering proxy speaks **HTTP/1.1** to every host. A **gRPC** service needs
**HTTP/2**, so list its host in `http2` and the proxy man-in-the-middles that host as HTTP/2
(ALPN `h2`) instead, decrypting and inspecting every gRPC stream, exactly like the HTTP/1.1 path:
the request's method and `:path` (`/package.Service/Method`) are matched against your `allow`/`deny`
rules, so you can allow a gRPC endpoint whole **or method by method**.

```toml
[network]
mode  = "deny"
allow = [
  "{POST} grpc.example.com:443/helloworld.Greeter/SayHello",  # one RPC…
  "{POST} grpc.example.com:443/health.Health/*",              # …or a whole service
]
http2 = ["grpc.example.com:443"]                              # speak HTTP/2 to this host
```

Notes:

- **`{POST}` is required.** gRPC uses `POST`, but a bare `allow = ["grpc.example.com"]` is
  read-by-default (`{GET,HEAD}`) for an **app**, so every RPC would be refused. Prefix the rule with
  `{POST}` (or `{*}`). (`sbx run` is all-verbs, so the baseline is less strict, but be
  explicit.)
- **`http2` selects the transport, not the verdict.** A host must still be permitted by an `allow`
  rule; `http2` only decides HTTP/2-vs-HTTP/1.1. It is `host` or `*.domain`, either with a `:port`
  (without one, any port matches; `*.domain` covers the domain and its subdomains, which are then
  all HTTP/2-only). An entry whose host no request can carry is dropped with a warning, and that
  host keeps HTTP/1.1: a host is a name of ASCII letters, digits, `-`, `_` and `.` whose last label
  is not a number. An IPv4 address is accepted too but has no effect, since an inspected request to
  an address is refused before its transport is chosen. HTTP/2 is negotiated per `host:port` at the
  TLS handshake, so it is always whole-endpoint: there is no per-path HTTP/2.
- **Designated hosts are HTTP/2-only.** The proxy offers only `h2` to an `http2` host, so an
  HTTP/1.1-only client reaching it fails the handshake (deliberate: designate only gRPC endpoints).
  The same holds on the far side: a host designated here that turns out not to speak HTTP/2 is
  refused `502 upstream-http2-unsupported` rather than quietly downgraded, whether it declines the
  protocol offer or ignores it. That reason means the designation is wrong, not the certificate.
- **Secrets work on HTTP/2 too.** A [`[secret]`](secret) scoped to a gRPC host is injected into the
  request (host-side, never in the cage), the outbound tripwire refuses a request that carries a secret
  value verbatim, and a reflected secret is masked out of the response: exactly like the HTTP/1.1 path.
  One honest limit: response masking is a byte scan, so a secret inside a **gzip-compressed** gRPC
  message (gRPC compresses more often than plain HTTP) is not masked: the same limit gzip already
  imposes on the HTTP/1.1 path.
- **The traffic capture works on HTTP/2 too.** With [`capture`](#seeing-the-traffic-capture)
  on, each stream carries its heads and the leading bytes of each body into
  [`sbx net logs --with-body`](../networking/observability#seeing-the-traffic-network-capture).
  An HTTP/2 head is compressed pseudo-headers rather than text, so sbx renders it under
  the real names (`:authority`, and `HTTP/2 200` with no reason phrase, because HTTP/2
  sends none). A gRPC message is length-prefixed protobuf, so a body usually shows as
  `<N byte(s) of binary data>` unless the service speaks gRPC-Web or JSON.
- **mTLS / certificate-pinned** gRPC cannot be man-in-the-middled; those need a raw
  [`tcp://`](../networking/rules) passthrough (a separate capability).
- Trusted/global-only like the rest of the table; a malformed entry is dropped with a warning
  (that host keeps HTTP/1.1).

## When a host is refused

Under `mode = "deny"`, a request to a host **no allow rule matched** is refused with a
`403` whose body names the host and suggests how to permit it: e.g.
`… is not allowed by the network policy. Allow it: sbx net allow github.com`. The hint
rides the response the client already receives (scoped `--app <name>` under an
[`sbx app`](../cli/app) launch), so it reaches whoever made the request. It appears only
for a host nothing allowed: an **explicit** `deny` rule or a security refusal (an SSRF
target, a leaked credential) never suggests allowing it.

The command admits the request that was refused, its method included. An app reads a rule with no
method as its [`default_methods`](#default_methods-apps), so for a method they leave out it reads
`sbx net allow '{*} github.com' --app claude`. A WebSocket opens only on a rule that names it, so
for one it reads `sbx net allow '{WS} github.com'`. For a host [no rule can
name](../networking/rules#exact-host), one with a `_`, it holds a pattern, and the body says so.

A refused request is *not* a rule, so it does **not** appear in
[`sbx net rules`](../cli/net) (which lists the policy). To see what was refused, use
[`sbx net logs`](../networking/observability) (each request and its verdict) or
[`sbx net stats`](../networking/observability) (per-host deny counters): both take
`-a <app>`. Once you run the suggested `sbx net allow`, the host becomes an allow rule and
*then* shows in `sbx net rules`.

## What the posture does not cover

`[network]` governs the cage. Several things sbx does **for** a launch run outside it, on the
host's own network, and no rule here applies to them:

- **Package resolution.** A `<backend>:resolve` command (see
  [`[packages]`](packages)) is arbitrary code you declare, and it runs in its own
  hermetic sandbox **sharing the host's network**, because its job is to reach a
  vendor's download API. It is honored only from a trusted layer, and only on a cold
  pin: a warm launch reuses the pin offline and runs nothing. It connects directly: the
  proxy variables of your shell are not handed to it, so a command that needs a proxy to
  reach the outside names it itself.
- **Fetching what a package names.** The download of a `.deb`, `.AppImage`, tarball
  or nixpkgs closure is host-side too, and is bounded by the URL validation and the
  content hash recorded in the lock file rather than by an allowlist rule.
- **Pulling the base image of a [`distro`](distro).** sbx reads it from its registry itself. The
  commands of a `[distro] run` do follow the project's posture.
- **Installing the `mise:` tools of a task**, which happens before the task's cage starts (see
  [Task execution](../tasks/execution)).
- **A secret resolver plugin that declares `network = true`** (see [Plugins](../plugins/)), which
  has to reach its vault.

The boundary `[network]` draws is around what runs **inside** the cage. What sbx
itself fetches on your behalf is bounded by trust: whether you trusted the layer that
declared it.

## Mode inheritance

A table may **omit** `mode` to inherit it from the parent config layer (an app takes
the baseline's, a project takes the global's) while keeping its own `allow`/`deny`
rules. Only a *filtering* mode (`deny`/`ask`) is inherited: an `allow` denylist,
`shared`/`none`, or no parent posture all fall back to the safe `deny`. This lets a
profile add rules without re-declaring the mode.

### What a table does not inherit

The mode is the only setting that carries down. Declaring a `[network]` table **replaces**
the layer below rather than adding to it, so anything else that layer set reverts to the
built-in value: `mute`, `http2`, `dns_cache_ttl`, `pool`, `idle_timeout`, `max_connections`,
`body_max_mb`, `ca_roots`, `capture` (with its `capture_max_kb`), `websocket_secret`,
`shared_credential`, `reserve`, `ask_timeout`, `ask_notice` and, over an app's profile,
[`default_methods`](#default_methods-apps). The `allow`/`deny` rules are replaced too, which is what declaring a table is
for; a posture laid over the global config names the `deny` rules and the reservations it drops, as
shown below.

This is easy to reach without meaning to, because [`sbx net allow --local`](../cli/net)
writes a `[network]` table into the project: a `capture` or a `ca_roots = false` set once in
the global config stops applying there from that moment. sbx names what stopped applying:

```text
sbx: warning: .sbx.toml: this `[network]` table replaces the layer below rather than adding to it, so the settings it carried do not apply here: `ca_roots`, `capture` — re-declare them in this table to keep them
```

A posture written as a string, `network = "deny"`, resets them the same way. It has nowhere to
hold them, so the line says to write a table instead:

```text
sbx: warning: .sbx.toml: this `network` posture replaces the layer below rather than adding to it, so the settings it carried do not apply here: `ca_roots`, `capture` — to keep them, write a `[network]` table with this posture as its `mode` and re-declare them there
```

A `deny` rule the global config carried is named too, on its own, since dropping it opens a
host that config closed. With `deny = ["tracker.example.com"]` in the global config and
`mode = "allow"` in the project's table, or a table with no `mode`, or `network = "shared"`:

```text
sbx: warning: .sbx.toml: this `network` posture replaces the one below it rather than adding to it, so `deny` rules the layer below carried do not apply to this project: `https://tracker.example.com`. To keep them, re-declare them under `deny` in a `[network]` table here
```

A [reservation](#destinations-reserved-for-named-programs-reserve) is named the same way, since
dropping it opens a destination to every program the new posture allows there. With `reserve` keeping
`codeload.github.com` for `git` in the global config, and `allow = ["*.github.com"]` in the project's
table:

```text
sbx: warning: .sbx.toml: this `network` posture replaces the one below it rather than adding to it, so `reserve` entries the layer below carried do not apply to this project: `https://codeload.github.com` — one of them this posture allows is open to every program. To keep them, re-declare them under `reserve` in a `[network]` table here
```

Past ten entries left behind, the others are counted, `and 40 more`: the file of the layer that
carried them has them all.

An app profile's own `network` replaces that baseline for the app, and is named the same way,
against the profile and for that app alone: `apps/<name>.toml: … do not apply to this app: …`.
A one-shot override that brings rules of its own names them for the launch it shapes: see
[One-shot overrides](overrides#the---net-posture).
Nothing is said for a rule the replacing table keeps or covers with a wider `deny` of its own
(`*.example.com` covers `tracker.example.com`), for a destination it reserves too, whatever programs
it names, or under `none`, where nothing reaches. A rule
whose host the table's own `allow` does not name is still said: a layer laid over it later, a
project's `[app.<name>.network]` with no `mode` or a one-shot override, may add one that does.

The command that lays the table says all of this at once, as notes: `sbx config set`, `add`,
`rm`, `unset` and `edit`, and the `sbx net` verbs that write or remove a rule. `sbx app import` says
it of the profile it installs, as warnings. It also names the posture, when the table has no `mode`
and the one below is not inherited. Over a global
`network = "allow"`, `sbx config set network.stats false --local` answers:

```text
sbx: note: /srv/demo/.sbx.toml: this `[network]` table names no `mode`, so this project runs under `deny` and not under the `allow` of the layer below — write `mode = "allow"` in it to keep that posture
```

It says the other direction too. A `deny` rule you add to a layer does not reach what already lays
a `network` of its own over it, so the host stays open there, and the write names where, with the
command that closes it. With a profile `my` that sets `network = "allow"`, `sbx net deny bad.test`
in a project answers:

```text
sbx: note: /srv/demo/.sbx.toml: a `network` posture laid over this one replaces it rather than adding to it, so `deny` rules added here do not apply to the app `my`: `https://bad.test`. To add them there: `sbx net deny https://bad.test -a my -g`
```

A rule added to the global config is checked against the project you are in, once you have trusted
it, and against every app profile; a rule added to a profile, against the project's
`[app.<name>.network]`. Past three apps, the others are counted. Where the layer over it is
`shared`, no command is named, since no rule is read there: the posture is to be changed first.

Re-declare the ones you want in the table that replaced them. Three things stand outside this:
the mode, inherited when omitted (above); `stats`, which is read from the top-level `[network]`
alone and applies to every launch, and is ignored with a warning in an app's own table; and one
table that amends instead, below.

### The one table that amends: a mode-less app overlay

A project `[app.<name>.network]` that declares **no `mode`** is the exception. With no posture
of its own it is not a policy but an addition to one, so it **amends** the app's profile: its
`allow`/`deny`/`mute` entries are appended to the profile's, and a setting it does not
re-declare keeps the profile's value.

```toml
# ~/.config/sbx/apps/demo.toml   (the app's profile)
[network]
mode = "ask"
ask_timeout = "45s"
allow = ["a.test", "b.test", "c.test"]
```

```toml
# ./.sbx.toml   (a project overlay, written by `sbx net allow x.test --app demo -l`)
[app.demo.network]
allow = ["x.test"]
```

The app then runs under `ask`, still with `ask_timeout = "45s"`, and with **four** allow rules.
Name a `mode` in that overlay and it replaces the profile's table like any other, which is what
declaring a posture means.

A `deny` rule the replacement drops is named, unlike the other rules: it opens a host the
layer below closed. Say the profile above also wrote `deny = ["tracker.example.com"]` and the
overlay wrote `mode = "allow"`:

```text
sbx: warning: .sbx.toml [app.demo]: this `network` posture replaces the one below it rather than adding to it, so `deny` rules the layer below carried do not apply to this app: `https://tracker.example.com`. To keep them, re-declare them under `deny` in a `[network]` table here
```

The app still runs as the project wrote it. A `deny` entry of a bundle the profile uses is
named the same way, and nothing is said under `none`, where nothing reaches.

The posture it keeps is the profile's, whichever mode it filters under: an app on a denylist
(`mode = "allow"`) stays on it. A table that *replaces* inherits differently, falling back to
`deny` when the layer below is open, because there a mode-less table's own `allow` list would be
inert. Nothing widens here: the overlay adds to a policy that already stood, and a `deny` written
into a denylist is exactly what tightens it.

This is why `sbx net allow|deny|mute --app <name> --local` writes a mode-less table: the rule
you add joins the app's own rules instead of standing in for them. It is also why `deny` and
`mute` are accepted there even though they are refused where no posture exists at all: an app
that inherits a filtering posture has something to tighten and something to suppress.

An app that does not filter has no rules to add to. Over `network = "none"` the overlay leaves
the app with no network, and a warning names what has no effect. Say a profile sets
`network = "none"` and the project writes `allow` in `[app.demo.network]`:

```text
sbx: warning: .sbx.toml [app.demo]: ignoring `allow` under `[network]` — this table names no `mode` and the layer below is `none`, which gives the cage no network at all, so there is no egress proxy for these to address. Write `mode = "deny"` or `"ask"` in it to open a filtered network.
```

The write says it first. `sbx net allow|deny|mute --app demo --local` refuses to add a rule to such
a table and names the command that sets its `mode`, and `sbx config set` of any other key in it
answers with this warning as a note. Where the project has no table for the app yet, `sbx net allow`
writes one with `mode = "deny"`, which opens the filtered network the rule needs.

Over `network = "shared"`, which reads no rule, the overlay falls back to `deny`: the app reaches
the hosts it lists and the [built-in set](../networking/modes#the-built-in-self-equip-set), and no
longer the whole host network.

A one-shot `--config` blob whose `[network]` table names no `mode` amends the same way, for one
launch: `--config 'network.capture = "headers"'` watches an app's traffic under the rules it
already has, and opens nothing for an app under `none`. See
[One-shot overrides](overrides#the---net-posture).

### Rules every app of the project shares: `[apps.network]`

An app's own posture replaces the project's, so a host every app launched from a project needs
would otherwise be written once per app. A trusted project writes it once instead:

```toml
# ./.sbx.toml
[apps.network]
allow = ["{GET,HEAD} https://downloads.example.com"]
deny = ["tracker.example.com"]
mute = ["telemetry.example.com"]
```

Each app launched from the project gets these entries on top of its own rules, whatever its
profile is. The table amends like a mode-less overlay and takes the same entry grammar,
`@group` references included, but it carries **rules only**: `allow`, `deny` and `mute`. A
`mode`, or any other `[network]` setting, is named and ignored, because an app's posture is its
own and stays set in its profile or in `[app.<name>.network]`.

What each app ends up with:

| The app's posture | With `[apps.network]` |
|---|---|
| `mode = "deny"`, `"ask"` or `"allow"` | the same mode, its own rules, and the shared ones |
| none of its own | the posture it inherits, with the shared rules added when that posture filters; an inherited `none` or `shared` is left as it is, without a warning |
| `network = "none"` or `"shared"` | unchanged: it carries no rules, so none is added |

The rules are added after the project's `[app.<name>.network]`, so an overlay that names a
`mode`, and therefore replaces the policy below it, keeps them. A one-shot `--net` or `--config`
still decides last, and the project's own shell (`sbx run`) is not an app: its policy stays the
project's `[network]`.

`sbx config add apps.network.allow <entry> -l` adds one entry, and `sbx config rm` takes one out:
`sbx net allow` writes the project's `[network]`, or one app's with `-a`.

An entry that cannot be read is left out with a warning, as in any `[network]` table: said once,
with the project's own warnings, whichever app is launched. A `deny` entry left out would also
leave the host it named reachable, so it stops the launch of every app the table amends until it
is fixed. A `deny` that is not a list costs the file, for the
same reason (see [Forward compatibility](./#forward-compatibility)). `sbx config` refuses to write
an entry that does not parse, and a `deny` entry that names a group no file defines.

A rule written here reaches every app, those that hold credentials among them. The table is
therefore a security field, read from a **trusted project only** and never from the global
config: an untrusted or changed project's table is ignored with the reason, and `sbx trust`
names each rule it adds, with the apps that gain it, or as `apps.network` when none of the
project's does. `sbx config show` lists the table's entries under `[apps.network]`, and
`sbx config show --app <name>` shows an app's policy with them folded in.

An `[app.network]` written for this table declares an app named `network` instead; with no
command it cannot launch, and sbx says so on every launch.

Every other layered table composes instead of replacing, [`[proc]`](proc#layering) excepted:
[`[limits]`](limits) merges field by field, [`[fs]`](fs), [`forward`](../networking/forward),
[`[devices]`](devices), [`[seccomp]`](seccomp) and [`[ssh_agent]`](ssh-agent) union their entries,
and [`[notify]`](notify) inherits per event.

## Hosts that are one service (`shared_credential`)

A credential an app obtains by signing itself in is remembered by `sbx`, and refused on
its way to any host it was not acquired on. That is what stops a cage carrying one
service's token to a different service. It also refuses an app whose own service answers
on more than one name, because the exemption is per host and a service is not: the app
signs in on one name, calls its API on another, and its own authenticated traffic is read
as an exfiltration.

`shared_credential` is where that is declared. Each entry is a group of hosts, and a
credential learned on any host of a group is not refused toward the others:

```toml
[network]
mode = "deny"
allow = ["{*} https://api.example.com", "{*} https://app.example.com"]
shared_credential = [["app.example.com", "api.example.com"]]
```

An entry is a hostname or a `*.domain` wildcard, and the wildcard obeys the rule an `allow`
list's does: it covers the apex and every subdomain, and the separating dot is required, so
`*.example.com` never covers `example.com.evil.com`. A service spread over regional or
per-purpose names is written once:

```toml
shared_credential = [["*.kiro.dev", "*.auth.us-east-1.amazoncognito.com"]]
```

A bundle carries the same field, unioned onto the app's own groups, and that is usually
where it belongs: a bundle already enumerates the hosts of the service it packages.

Nothing infers a group. Two names that belong to one service share no property that can be
read from them. The shipped `claude-desktop` bundle groups `claude.ai` with
`api.anthropic.com`, whose registrable domains differ, so a group is a declaration or it
does not exist. It is also a widening: every host named in a group is one more place a
learned credential may travel, which is why it is trusted-only like the rest of the table
and why a group written wider than the service it names weakens the tripwire without
saying so. Name the hosts a refusal actually shows you, rather than every host the app
reaches.

An entry that is neither a hostname nor a `*.domain` wildcard (a URL, a `host:port`, a name with a
character no hostname has) is left out with a warning naming it, and the rest of its group is read
without it.

Two shapes are dropped with a warning, and the tripwire then keeps the per-host exemption
it had without them: a group naming fewer than two distinct hosts and no wildcard, which
says nothing a credential's own host does not already say, and a group whose entry an
earlier group already covers, which leaves "the same service" undecided rather than merely
wide. A lone `*.domain` entry is kept, because a wildcard does say something by itself: a
group written `[["*.example.com"]]` widens the exemption from the one host a credential was
acquired on to that whole domain, which naming that host alone does not. The second shape
is asked with the matcher the tripwire itself uses, so a wildcard that swallows another
group's host counts as the collision it is. That is why a service answering on two domains
is written as one group naming both, the way the shipped `freebuff-desktop` bundle pairs
`*.codebuff.com` with `*.freebuff.com`, rather than as a second group beside the first.

The refusal itself names no fix, deliberately: an `outbound-secret` block is a security
guard, and a message offering to lift it would be advice to allow a leak. What tells the
two cases apart is [`sbx net logs`](../networking/observability): a refusal toward a host
of the app's own service is this one, and a refusal toward anything else is the guard
doing its work.

## Destinations reserved for named programs (`reserve`)

An `allow` rule opens a destination to every program in the cage. A reservation opens it to
some of them:

```toml
[network]
mode = "deny"
allow = ["*.example.com"]

[network.reserve."git.example.com"]
by = ["git-remote-http"]

[network.reserve."tcp://git.example.com:22"]
by = ["ssh"]
```

Here git may clone from `git.example.com` over HTTPS, and `ssh` may open the raw SSH tunnel to its
port 22. The program to name is the one that holds the connection, which is not always the command
you typed: git speaks HTTPS through a helper, `git-remote-http`, so `by = ["git"]` would refuse it.
ssh reaches a privileged port through the `ProxyCommand` sbx writes for it, and the program behind
that relay is the ssh that launched it, so `by = ["ssh"]` names the client you ran. Any other
program reaching either is refused with a `403` whose `X-Sbx-Egress-Reason` is `by-mismatch`, and
[`sbx net logs`](../networking/observability#which-program-made-the-request) shows the refusal with
the program that made it, which is the name to write. [`sbx test net`](../cli/test#sbx-test-net)
names the programs a destination is reserved for. The rest of `*.example.com` stays open to
every program: the wider `allow` does not reopen a reserved destination. Under
[`ask`](../networking/ask), a request for it from another program is refused without asking you.

A reservation is also the rule that opens its destination to the programs it names. Its key
joins the `allow` list, so the `tcp://` entry above needs no `allow` line of its own. A `deny`
rule still wins over it, as over any `allow`.

The key names hosts and ports, in the [rule grammar](../networking/rules): an IP, a host, a
`*.domain`, with an optional scheme (`http://`, `tcp://`), port, or `{GET,HEAD}` verb prefix, or an
`@group` of such entries, each rule of the group reserved for the same programs. A path or a
`re:` pattern is refused: a reservation is decided on every plane, the raw `tcp://` splice
included, where there is no path to read. The verb prefix narrows what the named programs may
send through the `allow` rule; the reservation itself covers the destination whatever the verb, and
whatever the scheme the request arrives on: `git.example.com` reserved over HTTPS stays
reserved when a `tcp://git.example.com:443` rule splices the same host and port raw.

`by` takes the entries [`[secret] by`](secret#held-for-named-programs-by) does: a bare file name,
an absolute path inside the cage, or `sha256:` and the executable's digest. The program is named
the same way, once per connection, and only for a destination a reservation covers. When several
reservations cover one destination, a program has to be named by each of them.

A reservation that cannot be kept stops the launch, as a malformed `deny` entry does: an entry
that does not classify, names a path or a pattern, or whose `by` is missing, empty or malformed.
Left out, it would leave its destination open to every program a wider `allow` admits.

A destination holds one reservation, compared by host and port whatever scheme names it:
`git.example.com`, `https://git.example.com:443` and `tcp://git.example.com:443` are one
destination. Two of those spellings in one table stop the launch, since which `by` was meant is not
sbx's to guess. A project `[app.<name>.network]` with no `mode` adds its reservations to the app
profile's, as it adds its rules, and one that reserves a destination the profile already reserves
replaces the profile's `by` for it. A table that replaces the layer below keeps only its own. A
[bundle](bundles) carries the same field, folded under the app's own reservations: an app reserving
the same destination keeps its own `by`, however either spells it.

**A guardrail, not a boundary**, for the reason `[secret] by` is one: the program is named from the
binary its process runs when the proxy asks, once per connection as its first head is read, and the
cage runs as your uid ([how the program is found](secret#held-for-named-programs-by)). What it stops
is the ordinary case, a prompt that asks `curl` to fetch what only `git` was meant to. Removing a reservation, or adding a
program to its `by`, is shown as a grant by [`sbx trust`](../cli/trust#reading-the-grants).

## `default_methods` (apps)

A Mode-B app's unscoped (`{...}`-less) `allow` rules default to `["GET", "HEAD"]`: an
agent reads but does not write unless a rule opts a host out with `{*}`/`{VERB}`. This
field overrides that default for the app (e.g. `["GET", "POST"]`, or `["*"]` for all
verbs). It is **ignored on the baseline `[network]`**: `sbx run` (Mode A)
stays all-verbs, and a `sbx config set` that writes it there says so. A project's
`[app.<name>.network]` that names a `mode` replaces the profile's `default_methods` with the rest of
its table: `GET` and `HEAD` apply again unless it writes its own. A value that is not a list,
such as `"GET"`, costs the file, since the profile's own list may be the wider (see
[Forward compatibility](./#forward-compatibility)).

## Editing

`network` as a table is edited with [`sbx config edit`](../cli/config), or a rule
is added with [`sbx net allow`/`deny`](../cli/net):

```sh
sbx net allow api.github.com          # bootstrap a deny-by-default allowlist
sbx net deny evil.example.com --global
sbx config edit --trust               # edit the table by hand, then re-trust
```

## One-shot override

To set the posture for a single launch without editing the file, use `--net` or
`SBX_NET`:

```sh
sbx run --net none -- ./build.sh                # cut the network for one run
sbx run --net allow -- ./ci.sh                  # allow-by-default for one run
sbx run --net allow=api.github.com -- ./ci.sh   # a one-shot allowlist
SBX_NET=shared sbx run
```

`--net` takes the five bare postures the `network` string takes (`none | shared | ask
| allow | deny`) plus the `allow=host1,host2 | deny=host1,host2` list shorthands. The command line
beats the environment, and both beat the config file. For the full grammar, the two
meanings of `allow`, and the four-tier precedence, see
[One-shot overrides](overrides).

To open the network wide for one launch (`--net shared`, `--net allow`, or
`--net 'allow=re:.*'`), and for what each of the three actually opens (only `shared`
drops the proxy), see
[Opening the network wide](../networking/modes#opening-the-network-wide).

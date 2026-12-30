---
sidebar_label: "Redaction"
description: "The outbound and inbound tripwires that watch a declared value, their scope, and what they honestly cannot catch."
---

# Redaction: the secret tripwires

The never-in-cage invariant keeps a secret's plaintext on the host. But a secret
`sbx` injects on the wire could, in principle, leak back the other way: an agent
that somehow *already* holds a token could try to re-send it, or a cooperating
allowed upstream could reflect an injected header into its response body. `sbx`
adds two byte-exact tripwires, one per direction, as **backstops**. Be clear on
what they are and are not: they catch the naive verbatim leak; they are **not the
boundary**.

## Outbound: block a request that carries a secret

When a request leaves the cage, the proxy scans the **decrypted request head**
for any configured secret value. If a secret appears verbatim, the proxy
**refuses the whole request**: it blocks, it does not strip:

- category **`outbound-secret`**, HTTP **`403`**;
- scanned on the **pre-injection** client bytes, so `sbx`'s own injection never
  trips its own scanner;
- checked **before** the egress verdict.

Blocking (rather than stripping) is deliberate: a request that is trying to carry
a secret out is not a request to quietly clean up and forward. The agent gets a
clear `403` refusal.

### The length floor

The scan has a minimum length, **8 bytes by default**. A secret shorter than the
floor is still injected, but it is left out of **every** scan: it is neither refused on the way out
nor masked in a response, a capture or a notification. `sbx` **warns loudly**. A very short value produces too many false-positive
matches against ordinary request bytes to scan safely. The lesson is practical:
use secrets of reasonable length (real tokens already are).

The floor is one setting for the whole launch, in the `[redact]` table:

```toml
[redact]
min_len = 4
```

Lower it when a legitimate credential is short and you accept the noise; raise it
to scan only for values long enough to be unmistakable. The value must be at
least `1`, since a zero-length needle matches at every offset and so names
nothing: the load ignores a `0`, and `sbx config set` refuses to write one.

One floor governs every place a credential is watched for, so moving it moves
them together:

- the outbound refusal and the inbound mask described on this page;
- the `${NAME}` substitution over [a task's output](../tasks/output);
- a credential the cage obtained by its own sign-in, which `sbx` remembers so the
  tripwires cover it too. That one is held to the stricter of the configured
  floor and its own built-in minimum, since it was inferred rather than declared
  by a person.

What each place decides for itself is how the floor is applied to a credential
with more than one spelling. A wire injection is judged as a whole, on the
plaintext, so a short secret is left unscanned along with its encoded form; a
task credential is judged per spelling, so a `base64` encoding that clears the
floor is still substituted out of the output even when its plaintext does not.

`[redact]` is a security field: it is honored from the global config or a trusted
project, and dropped from an untrusted one. Raising the floor is how a project
would stop `sbx` watching for the very credentials it injects on that project's
behalf. `sbx config show` shows the floor whenever a layer moved it, with the layer it
came from.

### Head-only, by design

Only the request **head** is scanned. The body is streamed, and a clean
block-not-strip on the body would need to buffer it: a cap that either
fails-closed on large uploads or is beaten by padding. Scanning the head covers
where a leaked credential naturally lands (a header, a query string); the body is
left to the structural boundary below.

The fields a request sends after its body are held to the head's scan. An
HTTP/2 request may end with **trailers**, and those arrive whole, so the reason
the body goes unscanned does not reach them. A trailer carrying a secret is not
forwarded. The head and body are upstream by then, so the proxy resets the
request there rather than finishing it, answers `403 outbound-secret` if no
response has started, and logs the refusal beside the request's allow. A request
whose response ended before its trailers arrived is reset all the same, with no
log line. An HTTP/1.1 request's trailers never leave: the proxy re-frames a
chunked body without them.

### A value that has been replaced

A credential can be [resolved again](injection#when-the-upstream-refuses-the-credential) during a
session, when the service it is for refuses it. `sbx` stops sending the old value and goes on
watching for it, on the way out and on the way in: the service may honour it until it expires, and a
host that kept it may return it later. The 32 most recently replaced values are watched for this
way. A response still running when the new value is installed is masked against it from then on.

## Inbound: mask a secret a target reflects back

The one place a configured secret can legitimately re-enter the cage is a
response **from an injection-target host**: a cooperating or misconfigured
upstream that echoes the header `sbx` injected. For those responses only, the
proxy **masks** every verbatim occurrence of the secret value as it streams the
response back, replacing it with an **equal-length run of `*`**:

- **mask, not block**: unlike the outbound case, the response also carries
  legitimate content the agent needs, so `sbx` masks the secret in place rather
  than dropping the whole response;
- **head and body**: an echo or debug endpoint reflects the credential in a
  header of its own (`X-Echo-Authorization`, a `Set-Cookie`) as readily as in a
  body, so both are masked;
- **equal-length**: the `*` run is the same byte length as the secret, so
  `Content-Length`/chunked framing stays intact and `*` never introduces a
  `CR`/`LF`;
- **streaming-safe on HTTP/1.1**: the proxy holds back the end of a line still
  open, up to the size of the longest secret, so a value straddling two reads is
  still caught. A stream whose events end on a line ending, as server-sent events
  do, is not delayed. On HTTP/2 each DATA frame is masked on its own and relayed
  whole, so a value split across two frames is not masked;
- **silent about what it looks for**: how much is held back is decided by the
  response, never by what a secret says. The cage sees the size of every piece
  that reaches it, so holding only what looks like the beginning of a secret would
  let it test guesses at one. What the sizes can still show is the order of size
  of the longest secret. The time a search takes says no more wherever the
  cage writes the text: in a request, in what a task prints, in a capture. In what a
  host sends, a body or a WebSocket's frames, the search goes at the pace of the
  stream, and how long it takes, on top of the time of the network, does depend on
  what the secret says. So does that of a value
  [the cage obtained for itself](#credentials-the-cage-obtained-for-itself), which it
  knows already.

To keep the response readable to the scan, `sbx` asks these hosts for an uncompressed answer
(`Accept-Encoding: identity`) in place of the client's own offer.

### Scoped to injection-target responses only

Inbound masking runs **only** on responses from a host `sbx` injects a secret
into, the only place a configured secret can reflect. The always-on nix-cache
lane and every non-target response stream through untouched, so a coincidental
byte match in unrelated traffic cannot corrupt it. The trade-off: masking mutates
the stream, so a coincidental collision *within* a target host's response would
be masked too, entropy and the 8-byte floor make that vanishingly unlikely, and
it is confined to the one host.

## The traffic capture is masked unconditionally

[`[network] capture`](../networking/observability#seeing-the-traffic-network-capture)
retains what an inspected exchange carried, so `sbx net logs --with-body` can show it.
That is a third place a secret could surface, and it is masked on a **stricter** rule
than the inbound case above:

- **Every capture, from every host.** Unlike inbound masking (scoped to
  injection-target responses, because it mutates a stream the cage will read), a capture
  is not a stream anyone consumes: masking it costs nothing and is applied to all of it.
- **Masked on the way in, at a single door.** The bytes are masked *before* they are
  stored, so the ring never holds a declared value [long enough](#the-length-floor) to be looked
  for, and no reader can forget to mask. One the cage
  [obtained for itself](#credentials-the-cage-obtained-for-itself) is masked in the exchanges
  with its own service alone. A credential sbx was never told of
  [is shown](../networking/observability#what-a-capture-can-still-show).
- **Over whole buffers.** The masking sees a finished part rather than each socket read,
  so a value straddling two reads is one contiguous run by then and is masked exactly.

A credential **sbx injects** never enters a capture at all: the head recorded is the
client's own as it stood before the injection, and the injected headers appear by **name**
only (`authorization: <injected by sbx>`).

A WebSocket's messages are **decompressed before they are masked** when the peers
negotiated `permessage-deflate`, so a secret inside a compressed message is masked out of
the capture like any other. That is narrower than it sounds: it holds for the capture,
because the capture holds decoded plaintext. On the wire, a compressed payload is not a
verbatim needle, so the encoding residual below still applies there.

### A WebSocket: masked in the capture, not on the wire

A capture covers a WebSocket's messages too, and they are masked at the same door as
everything else. Be precise about what that does and does not mean: the **relay** does not
mask frames. Once a tunnel is open the framed bytes are relayed verbatim, so a secret a peer
reflects inside a frame **reaches the cage as it was sent**: inbound masking, above, covers
HTTP responses, not frames. What is masked is the copy `sbx net logs` shows you. Masking the
wire would mean rewriting the relayed stream (decode, mask, re-frame, re-mask) on the one
path that has to stay a byte-exact pipe.

## The third tripwire: a WebSocket is watched, not filtered

The two tripwires above act on what they find: one refuses, the other masks. On an open
WebSocket neither is possible, so sbx does the one honest thing left and **reports**. Whenever
a secret is configured, the frames crossing a tunnel are decoded and scanned, and a
configured value seen crossing is named on that tunnel's log line:

```
      ! secret `openai-key` crossed this websocket (upstream → cage); it was NOT blocked or masked
```

The wording is the point. **The frame reached its destination.** This is an alarm, not a
control: it tells you a credential is somewhere it should not be, while the tunnel is still
open, so you can act. Treating it as protection would be exactly the mistake the line is
worded to prevent.

- Both directions: `cage → upstream` (the agent sent it out) and `upstream → cage` (the far
  side sent it back).
- The credential's **name**, never its value.
- **Once per credential per direction**: a repeat carries no new information. An exchange
  lists at most 32 sightings, both directions of sixteen names.
- It runs **whether or not the launch captures**: an enforcement path must not depend on a
  debugging setting. It sees the payloads decoded, so a masked frame and a
  `permessage-deflate` message are scanned as the text they carry, a compressed one as its
  frames arrive.
- Byte-exact and per message, with the same honest scope as the rest of this page: a
  re-encoded value, or one split across two separate messages, is not caught.

See [Egress observability](../networking/observability#a-secret-crossing-a-websocket) for the
`--json` shape. And as everywhere on this page, the structural controls below are what
actually bound the damage.

## Credentials the cage obtained for itself

Everything above describes a **declared** secret. An agent that signs in by itself,
through OAuth or SSO, ends up holding a token nobody declared, and the tripwires
would have nothing to match it against.

So the proxy remembers it. When an allowed request carries an authentication header
(`Authorization`, `x-api-key`, and a short list of siblings), the token it holds is
kept as a needle, along with the host it was going to, and from then on it is treated
like a declared secret's value: refused if the cage sends it to any **other** host, and masked in
the record of the exchanges with that one. A response is masked only when it comes from a host a
declared secret is injected into, so a token the cage obtained for a host with no `[secret]` comes
back as it was sent.

Its own service is the exception, and it has to be. A session token exists to be sent
back to the service that issued it, on every request after the sign-in; refusing it
there would turn a successful login into an application that stops working at its
second authenticated request. What the tripwire stops is the case it exists for, which
is the cage carrying a credential it holds for one service to a different one. A
declared secret keeps no such exemption: the cage is never given its value, so that
value appearing in a request is a leak wherever the request is going.

A service is not always one host, and which names belong together cannot be read from
them: an app may sign in on one hostname and call its API on another whose registrable
domain differs. So the exemption covers the host the credential was acquired on plus any
the launch declared to share it, through
[`[network] shared_credential`](../configuration/network#hosts-that-are-one-service-shared_credential).
Undeclared, it is that one host, which is what an app on a single name needs and what an
app on several will see refused: its own control plane blocked while its traffic to the
acquiring host keeps working.

This is worth being explicit about, because it means `sbx` retains a value you never
gave it. It only ever holds it in memory, never writes it to disk, and the proxy
already *saw* it in any case, being the thing that terminates the cage's TLS.
The choice is only whether it remembers what it has seen, and remembering is what
lets it protect the credential at all.

Every inspected plane observes, and they are named here by what selects one rather than
by the shape of the request, because two of them share that shape:

| Plane | Selected by |
|---|---|
| tunneled | a `CONNECT`, the ordinary `https_proxy` route |
| inspected TLS | an absolute-form `https://` request, a client treating the proxy as a forward proxy |
| inspected cleartext | an absolute-form `http://` request, permitted only by an explicit [`http://` rule](../networking/rules) |
| HTTP/2 | a negotiated h2 connection, gRPC included |

The scan set is shared, so a token learned on any of them is covered on all of them; a
plane that watched and never learned would be a gap in each. The cleartext plane observes
although it never *injects*, and the two do not follow from one another: it injects
nothing because a bearer must not travel in the clear, while what it observes is what
refuses that same value on a TLS plane, toward a host it was never acquired on.

These bounds keep this narrow:

- only a request that reached the wire is observed, so an agent cannot seed the scan
  set by aiming at hosts it knows are refused. The bound is the **last** refusal, not
  the first: a request the policy allowed and the SSRF guard then blocked teaches
  nothing either;
- only these headers are watched (`authorization`, `x-api-key`, `api-key`,
  `x-auth-token`, `x-goog-api-key`, `private-token`, `job-token`, `deploy-token`,
  `x-vault-token`, `x-functions-key`): a short explicit list, never a heuristic that
  could sweep in a correlation id. A header whose value is meant for several hosts, such
  as the `x-amz-security-token` every AWS service takes, is left out, since the tripwire
  would refuse the second one. The token is the value past a `Bearer` / `Basic` /
  `Token` prefix, however cased, trimmed, and in `authorization` past any other one-word
  scheme before a one-word credential (`ApiKey`, `SSWS`): the bare spelling is what
  leaks;
- the tripwire is scoped to **other** destinations, so an app re-sending its own
  session token to its own service is not refused for holding it, where that service is
  the acquiring host and whatever `shared_credential` groups with it;
- observation happens **after** the outbound scan, so the request that teaches a
  value is never refused by that value;
- a short value is ignored, on a stricter floor than for a declared secret, since
  one that occurs by chance would refuse ordinary requests: at least 16 characters
  (raised together with `[redact] min_len` when that is higher);
- the number kept is capped at 8, because every needle is scanned against every request
  head and every response chunk. Reaching the cap drops the least recently learned
  value rather than turning learning off, so a credential the app obtains late in a
  session is covered from the moment it is seen;
- what a learned value hides from *you* is bounded to the service it was learned on.
  In your own record of the session, the traffic capture and the logged request path,
  it is masked for that service and left readable everywhere else. The value there is
  one the cage chose, so masking it across the whole record would let a cage decide
  what `sbx net logs` can still show you; and the one place those bytes are worth
  reading is a request that carried them somewhere else, which is the leak itself.

Unless the cap drops it, a remembered value survives a re-resolution. That matters
because a declared credential can be **re-resolved** mid-session, when the destination
answers `401` and says the value it was given is no longer accepted. A re-resolution
speaks for the declarations and replaces what they produced; it speaks for nothing the
cage obtained on its own, so what was learned is carried across rather than discarded
with the value it had nothing to do with.

It changes what is *scanned*, never what is *sent*: observing never creates an
injection, so it cannot alter what the cage authenticates as.

## Seeing a tripwire fire

Both directions are observable from the host, with the ordinary egress surfaces.

An outbound block is a **security block**, not a policy refusal, so it appears under
the `blocked` column rather than `deny`:

```sh
sbx net logs --verdict blocked -f          # as it happens, on a running session
sbx net stats                              # after the fact, per host
sbx net stats --json | jq -r '.stats[] | select(.blocked>0) | "\(.blocked)\t\(.host)"'
```

That distinction is the point of the column: a `deny` is the allowlist working as
configured, while a `blocked` means a guard stopped something the policy would
otherwise have let through. In the cage, the same event is a plain `403`:

```console
$ curl -sS -o /dev/null -w '%{http_code}\n' https://api.example.com/v1/echo \
    -H "X-Copy: $SOME_TOKEN"
403
```

A secret under the floor is left out of every scan at launch, loudly:

```
sbx: warning: the secret for `Authorization` is too short (6 bytes, under the 8-byte `[redact] min_len`
     floor) to redact from outbound requests safely; outbound leak-blocking is disabled for it (the injection still applies)
```

Inbound masking is visible in the response itself: an upstream that echoes the header
back returns an equal-length run of `*`, so the framing is intact and only the value
is gone.

```console
$ curl -sS https://api.example.com/v1/whoami
{"seen_authorization":"Bearer ****************************************"}
```

And in a [capture](../networking/observability#seeing-the-traffic-network-capture), an
sbx-injected credential is named rather than valued, because the recorded head is the
client's own, taken before injection:

```sh
sbx net logs --with-headers --host api.example.com
#   > authorization: <injected by sbx>
```

## The desktop notifications a cage raises are masked too

Under `dbus = true` a caged app raises its own desktop notifications, and `sbx`
forwards them to the host's daemon, which journals them: text a cage wrote outlives
the cage on the host. Every forwarded summary, body and action label passes the same
byte-exact scan as `sbx`'s own refusal announcements, so a credential this launch
resolved becomes its placeholder before the host daemon sees it. A launch that
resolved no credential forwards the app's text unchanged, since a needle is a value
`sbx` itself injected and it is matched whole.

## Honest scope: these are backstops, not the boundary

Both tripwires are **byte-exact**. They catch a secret sent or reflected
*verbatim*. They do **not** catch a secret that is re-encoded first: base64,
gzip, chunk-splitting, or any transform defeats a byte-exact scan. `sbx` does not
pretend otherwise.

The actual guarantee is structural, and it is the trio you should rely on:

1. **Empty netns**: the cage has no route of its own; its only egress is the
   host proxy.
2. **The egress allowlist**: the cage can only reach the hosts the policy
   permits. See [Network modes](../networking/modes).
3. **Host/`to` bounding**: a credential is injected only toward its one concrete
   destination host, never anywhere else.

The tripwires reduce the *naive verbatim* leak in both directions; the three
structural controls are what make exfiltration to an *arbitrary* host impossible.
And the source-side lever still dominates: a tightly scoped secret is worth less
if it does leak. See the resolver guidance in [Resolvers](resolvers).

## See also

- [Injection](injection): the broker whose injected header these tripwires
  guard, and the reflecting-upstream residual.
- [Secrets architecture](../secrets/): the never-in-cage invariant and least-privilege at the
  source.
- [Network modes](../networking/modes): the empty-netns + allowlist
  boundary the tripwires sit behind.

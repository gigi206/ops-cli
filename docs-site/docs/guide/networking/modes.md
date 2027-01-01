---
description: "The five egress postures, `none` / `shared` / `deny` / `allow` / `ask`, and what each one permits."
---

# Network modes

The `network` field chooses the sandbox's egress posture. There are five values:
two that run **no proxy** (`none`, `shared`) and three **filtering** postures that
run the [Model-B egress proxy](architecture) and honor the
[rule grammar](rules): `deny`, `allow`, and `ask`.

```toml
# the two simple postures
network = "none"     # empty network namespace: nothing reaches out
network = "shared"   # the host network, unfiltered

# the three filtering postures (string form: no carve-outs yet)
network = "deny"     # allowlist: only what you allow reaches (the default)
network = "allow"    # denylist: every public host reaches except what you deny
network = "ask"      # park-and-confirm: undecided hosts block for your answer
```

A filtering posture usually needs carve-out lists, so it is more often written as
the **table form**:

```toml
[network]
mode  = "deny"
allow = ["api.anthropic.com", "*.nixos.org"]
deny  = ["telemetry.example.com"]
```

The string and table forms are the same field: a bare string is just a table with
no `allow`/`deny` lists. See [rules](rules) for what goes in the lists.

Those same five words are what `--net` and `SBX_NET` take for a single launch
(`sbx run --net allow -- ./x.sh`), carve-out lists excepted: see
[One-shot override](../configuration/network#one-shot-override).

---

## `none`

An empty network namespace: the cage has loopback and, for a graphical app, a black-hole
interface, with no route, no DNS and no way out. A direct connection fails immediately (`Could not resolve host` /
`Could not connect`). Use it for fully offline work, or to be certain a tool cannot
phone home.

Because there is no proxy, there are no rules, no [stats](observability), and no
[live log](observability#sbx-net-logs). A tool sbx fetches host-side (`nix:`, `deb:`,
`appimage:`, `tarball:`, `binary:`) still arrives under `none`. A `mise:` tool or an inline
flake, fetched from inside the cage, is absent unless it was installed before, and a warning
names it.

## `shared`

The host network, unfiltered: the cage shares your network namespace and reaches
whatever your host can. It is the right posture for your own interactive shell
(`sbx run`) and for trusted work where filtering would only get in the way. There is
no proxy, so no rules, stats, or log apply. It is also the only posture that reaches
your **host loopback** (a local database, a model server, a dev server) and your
**LAN** wholesale: a filtering posture reaches an address there only through an allow
rule that names that exact host (see [the SSRF guard](architecture#the-ssrf-guard)).

The namespace also holds the **abstract Unix sockets** of the machine. They are names and not files,
so no bind shows them and no mask closes them: under `shared` the cage can connect to any service
that listens on one, and an [X server](../configuration/gui#why-wayland-only-never-x11) usually
does. Under every other posture the namespace is the cage's own and holds none of them.

`shared` is the documented **escape hatch** from the filtering default: set
`network = "shared"` in your global config to make open networking the baseline for
every project, the untrusted ones included. An untrusted project cannot choose this posture
itself (see [the security gate](#security-gated)), but it does run under it once your global
config sets it. For how it compares with the two filtering ways to let
everything through, see [Opening the network wide](#opening-the-network-wide).

## `deny`

**Deny-by-default, an allowlist.** Only the hosts your `allow` list names can be
reached; everything else is refused (HTTP 403 at the proxy). This is the posture
for running an agent you do not fully trust: give it exactly the provider host and
whatever else it legitimately needs, and nothing else leaves.

```toml
[network]
mode  = "deny"
allow = ["{*} api.anthropic.com"]   # {*}: an app reads by default, and a model call is a POST
```

Under `deny`, the [built-in self-equip set](#the-built-in-self-equip-set) is
unioned in so the project can still provision from the nix cache and GitHub: you
do not have to list those yourself. A `deny` entry can carve a hole back out of any
allow (including a built-in one): `deny` always wins. It wins over a `tcp://` allow too,
with one detail worth knowing when you mix the two: see
[what a `deny` reaches on a spliced host](#what-a-deny-reaches-on-a-spliced-host).

### `deny` is the default

With no `network` anywhere, this is the posture you get, carrying no rules of its own.
A cage nobody configured therefore reaches the built-in self-equip set and nothing
else. Two consequences are worth stating outright:

- **An untrusted project lands here, as long as your global config sets no posture.** Its own
  `network` is dropped whichever way it points (see [the security gate](#security-gated)), so
  a repository sbx knows nothing about runs under your global config's posture, or under this
  default when it sets none. Under this default it reaches neither your host loopback nor
  your LAN.
- **A tool you never named will not fetch.** A `mise:` package whose backend downloads
  from a host outside the self-equip set (npm, PyPI, crates.io) cannot install until
  you allow that host. The refusal names it and prints the `sbx net allow` line that
  admits it, and [`--net-learn`](../cli/app#learning-an-apps-egress---net-learn) writes
  those rules for you. The launch itself is not blocked: the tool is simply absent.

Set `network = "shared"` in your global config if you would rather have the open host
network as your baseline. An untrusted project then runs on it too.

## `allow`

**Allow-by-default, a denylist.** Every public host reaches *except* the ones your
`deny` list names. This is the broad-access posture with targeted blocks: useful
when a tool needs general internet but a specific host (a telemetry endpoint, a
known-bad domain) must be blocked.

```toml
[network]
mode = "allow"
deny = ["telemetry.example.com", "*.doubleclick.net"]
```

Under `allow`, an `allow` rule is only needed for what the posture never opens by itself: a
private or internal address (the [SSRF exception](architecture#the-ssrf-guard), by its exact
name), cleartext `http://`, a raw `tcp://` splice, and a WebSocket (`{WS}`). In other words,
`allow` opens the *public* internet over HTTPS, not your internal network.

## `ask`

**Park-and-confirm.** An `allow` entry auto-passes and a `deny` entry auto-fails
(exactly as under the other modes), but anything *undecided* **parks**: the request
blocks inside the cage while you answer it from another terminal with
[`sbx net pending`](ask). You allow or deny it live, optionally remembering the
answer for the session or persisting a rule. This is the discovery posture: run an
agent and watch, in real time, what it tries to reach, deciding as you go.

```toml
[network]
mode  = "ask"
allow = ["{*} api.anthropic.com"] # never asked: always allowed, whatever the verb
deny  = ["telemetry.example.com"] # never asked: always denied
# everything else parks until you answer
```

Two table fields tune `ask` (both inert outside `ask` mode):

- `ask_timeout`, a duration like `"90s"` or `"5m"` that bounds how long a parked
  request waits before it times out to a deny. Absent means wait indefinitely.
- `ask_notice`, `true` by default; a stderr alert is printed when a request parks.
  Set `false` to silence the inline alert (the request still parks; answer it with
  `sbx net pending`).

The full workflow is on the [ask mode](ask) page.

---

## Opening the network wide

Three spellings are used to "let everything through", and they are **not**
equivalent. Only `shared` removes the proxy; the other two keep every byte flowing
through it and merely widen what the policy permits. (A fourth spelling, `allow =
["*"]`, does not exist: it is [rejected](rules#no-catch-all) in favour of these, which
say in the posture what they do.)

```bash
sbx run --net shared -- ./x.sh          # no proxy at all: the host's network
sbx run --net 'allow=re:.*' -- ./x.sh   # deny mode, one catch-all rule
sbx run --net allow -- ./x.sh           # allow-by-default, an empty denylist
```

|  | `--net shared` | `--net 'allow=re:.*'` | `--net allow` |
|---|---|---|---|
| the proxy | **none**: no `http_proxy` in the cage | MITM proxy | MITM proxy |
| the network namespace | the host's own | empty | empty |
| public `https://`, any port | direct | allowed | allowed |
| cleartext `http://` | works | **refused (403)** | **refused (403)** |
| raw `tcp://` (ssh, a database) | works | never spliced | never spliced |
| a WebSocket | works | **refused (403)** | **refused (403)** |
| host loopback and LAN | **reachable** | out of reach | out of reach |
| DNS and any other non-HTTP traffic | direct, like on the host | nothing leaves the namespace | nothing leaves the namespace |
| `[secret]` header injection | **dropped, with a warning** | injected | injected |
| `sbx net rules` / `logs` / `stats` / `capture` | nothing to show | full | full |
| [`--net-learn`](../cli/app#learning-an-apps-egress---net-learn) | refused (needs a filtering posture) | accepted, learns only cleartext and WebSocket refusals | accepted, learns only cleartext and WebSocket refusals |

`--net-learn` turns each refusal into a rule, so under a posture where almost nothing is
refused it has almost nothing to write: learn an app's egress under its **own** posture, not
under one of these.

### Why only `shared` is a real bypass

`shared` puts the cage in **your** network namespace, so there is nothing to filter
with: no proxy is started, no `http_proxy`/`https_proxy` is set, and a tool connects
out exactly as it would on the host. That includes your **host loopback** (a database
on `127.0.0.1`, a local model server, a dev server) and your **LAN**, which a
filtering posture reaches only through an allow rule that names that exact host.

Three consequences are worth knowing before reaching for it:

- **Credential injection stops.** `[secret]` HTTP headers are injected *by the proxy*,
  so with no proxy there is nowhere to inject them. They are dropped with a loud
  warning rather than silently ignored (see [`[secret]`](../configuration/secret)).
- **Nothing is observable.** No rules, and no [decision log, stats, or
  capture](observability): the traffic never passes through sbx.
- **`forward` becomes a no-op** (noticed at launch): the cage's loopback already *is*
  the host's, so there is nothing to bridge.

### What the two filtering spellings still refuse

A catch-all rule and an allow-by-default posture only move the *verdict*; the
proxy's structural guards are untouched, so four refusals survive both:

- **Cleartext is opt-in.** `http://` needs an explicit `http://host` allow rule; the
  default action is never consulted for it, and a regex never opens it. A plain
  `http://` request answers `403` under either spelling.
- **Raw TCP is opt-in.** A `tcp://` splice happens only when an explicit
  `tcp://host:port` allow rule matches. Everything else takes the inspected HTTPS
  path, which a non-HTTP protocol cannot satisfy, so ssh and a database client stay
  blocked. See [rules](rules), and
  [what a `deny` reaches on a spliced host](#what-a-deny-reaches-on-a-spliced-host)
  for how a `deny` interacts with one.
- **A WebSocket is opt-in.** An upgrade needs a rule that names [`WS`](rules#method-scoping),
  such as `{WS} api.example.com`: neither the default action nor `re:.*` opens one.
- **Private addresses stay out of reach.** The [SSRF guard](architecture#the-ssrf-guard)
  admits a private or loopback address only when the *deciding rule names that exact
  host*: a regex never does, and an allow-by-default verdict has no deciding rule at
  all. Under a filtering posture the cage cannot even route to them (its namespace is
  empty), and the host-side proxy answers `403`: to the `CONNECT` itself for an IP literal, to
  the request inside the tunnel for a name.
  [`sbx test net`](../cli/test#private-and-internal-addresses) replays that guard: it
  reports the refusal outright for an IP literal, and, since it resolves nothing, notes
  the condition for a name no rule covers exactly.

To reach one internal host on purpose, name it exactly (`allow = ["db.internal"]`,
`allow = ["tcp://db.internal:5432"]`), which is the deliberate act the guard is
waiting for.

### What a `deny` reaches on a spliced host

`deny` wins over a `tcp://` allow: a matching `deny` suppresses the splice and sends the
connection to the inspected path instead, where it is refused. A splice carries no HTTP
request, though, so the rule is matched against the connection alone (`host:port`), and
two shapes of `deny` therefore do not reach one:

- **A host `deny` covers only its own port set.** `deny = ["evil.com"]` names the default
  port, so it does not suppress a `tcp://evil.com:22` splice. Write `deny = ["evil.com:*"]`
  to cover every port, which is what you want whenever a `tcp://` rule for that host exists.
- **A path `deny` does not apply.** `deny = ["evil.com/secret"]` and a regex written against
  a path have nothing to match on a raw byte stream. To block a host outright, deny the
  host, not a path under it.

Neither is a gap in a plain filtering posture: both need a `tcp://` allow rule for the same
host to be reachable at all, and that rule is opt-in.

A `deny` of some methods, `deny = ["{POST} evil.com"]`, does reach one, and suppresses it for
every method: which one a raw stream carries is not known.

### Which of the two filtering forms to prefer

The posture is the readable one: `network = "allow"` in a file, `--net allow` for one
launch. It reads as "everything except my `deny` list", and a `deny` entry keeps working
on top of it. The catch-all `re:.*` is a `deny` posture wearing a disguise, and
[`sbx net logs`](observability) records the two alike: a line never names the rule that decided.
[`sbx test net`](../cli/test) is what names it.

So there is no reason to write `--net 'allow=re:.*'` (or `--net 'allow=re:'`) to
open the network for a run: `--net allow` reaches the same hosts, spelled as the posture
it is.

Two practical notes on the catch-all form:

- `--net allow=…` splits its value on **commas**, so a rule that holds one of its own, a regex
  with a `{n,m}` quantifier or an alternation list, several verbs (`{GET,HEAD} …`) or several
  ports (`host:80,443`), must go through
  `--config 'network = { mode = "deny", allow = ["re:…"] }'` instead. Name the `mode`: a
  table without one adds to the configured policy rather than replacing it. You do not have
  to remember it: a value whose split cuts such a rule in two is refused whole, with exit
  code 2, naming the cure. A comma-free regex (`--net 'allow=re:.*'`), a list mixing hosts
  with an intact pattern (`--net 'allow=github.com,re:^https://api\.'`) and a rule for each
  verb or port (`--net 'allow=host:80,host:443'`) are unaffected.
- In an **app profile**, a bare `allow = ["re:.*"]` inherits the app
  [read-by-default posture](#default_methods-apps-only) and resolves to
  `{GET,HEAD} re:.*`, so a POST is still refused. Write `allow = ["{*} re:.*"]` (or
  `default_methods = ["*"]`) to mean every verb. A `--net` override on the command
  line is not affected: an override posture is Mode A and carries all verbs.

### It is still trust-gated

All three are `network` values, so the [security gate](#security-gated) applies: an
untrusted project cannot reach any of them from its `.sbx.toml`. A one-shot `--net` /
`--config` on the command line is trusted by invocation, which is what makes it the
practical escape hatch when a filtering posture blocks a legitimate tool.

---

## The built-in self-equip set

Under any filtering posture, one set of read-only (`{GET,HEAD}`) hosts is always
allowed, trusted project or not, so a cage can always equip a toolchain:

- `cache.nixos.org`: the nix binary cache (substitution)
- `*.nixos.org`: channels, releases, tarballs
- `github.com`, `api.github.com`, `codeload.github.com`: nixpkgs GitHub sources
- `*.githubusercontent.com`: raw content and release assets
- `search.devbox.sh`: the Nixhub metadata endpoint that resolves a `nix:` tool's version
- `mise-versions.jdx.dev`: mise's version index
- `tuf-repo-cdn.sigstore.dev`: Sigstore's trust root, which mise verifies a release's
  artifact attestations against before it installs an `aqua:` or `github:` tool that
  publishes them

These are the *version-resolution, verification and nix-source* hosts both self-equip
front-ends (in-cage nix and the `mise:` backends) need, whatever the tool. GitHub's
release downloads come with them. The other per-tool *artifact* hosts (npm, a vendor's
own download host) are **not** in this set: a profile that fetches from them must list
them explicitly. The whole set is shown in `sbx config show` (and in
[`sbx net rules --source builtin`](observability)), so it is never a silent
allowance, and a `deny` rule can carve any of it back out.

An `allow` rule adds to the set and never narrows it: with `github.com/acme/*` in your list, every
other page of `github.com` can still be read. To keep part of one of these hosts closed, `deny` it.

---

## Mode inheritance

A `[network]` **table may omit `mode`** to inherit it from the parent config layer
while keeping its own `allow`/`deny` rules. This lets a project add rules without
restating the posture, and lets an app narrow the baseline's rule set:

```toml
# ~/.config/sbx/sbx.toml
[network]
mode  = "deny"
allow = ["*.nixos.org"]
```

```toml
# .sbx.toml: no `mode`, so it inherits "deny", and adds a host
[network]
allow = ["api.anthropic.com"]
```

Inheritance is deliberately **fail-safe**: only a *filtering* mode is inherited. If
the parent posture is `allow` (a denylist), `shared`, `none`, or absent, a
mode-less table falls back to the safe **`deny`** rather than inheriting an open
posture. That is the rule for a table that **replaces** the layer below, which is
every table but one: the mode-less app overlay
([the one table that amends](../configuration/network#the-one-table-that-amends-a-mode-less-app-overlay))
keeps the posture it amends, `allow` and `none` included, because it adds to that layer
rather than standing in for it and a `deny` written there is the gesture that tightens a
denylist. Only over `shared`, which reads no rule, does it fall back to `deny` too.
So a mode-less table can never silently widen the network: a `mode`
typo is refused, and a launch stops rather than run under the layer below. In a table
that replaces `none`, the fallback to `deny` does open a filtered network where there was
none: the `sbx config` verb that writes the table says so, and so does the review
[`sbx trust`](../cli/trust) shows before the project's table applies. Inheritance
follows the layer chain: an app takes the baseline's mode, a project takes the
global's.

The `stats` field passes from the global config to a project the same way: a layer that does
not mention it leaves the inherited value unchanged. An app's table cannot set it. `ask_notice`
does not: a `[network]` table that replaces the
layer below resets it to its default (see
[what a table does not inherit](../configuration/network#what-a-table-does-not-inherit)).

---

## default_methods (apps only)

An app launched in **Mode B** (the locked-down agent posture: every `sbx app` is
Mode B) reads by default: its unscoped allow rules default to `["GET", "HEAD"]`, so
an agent can read from an allowed host but cannot POST/PUT/DELETE unless a rule
opts the host out with a `{VERB}` or `{*}` [method prefix](rules#method-scoping).

`default_methods` overrides that per-app default:

```toml
[app.writer.network]
mode = "deny"
allow = ["api.example.com"]
default_methods = ["GET", "POST"]   # this app may also POST to unscoped hosts
# default_methods = ["*"]           # all verbs (opt the whole app back to Mode A behavior)
```

This field is **ignored on the baseline** `[network]`: `sbx run`
(Mode A) stay all-verbs. It only changes an app's unscoped (`{...}`-less) allow
rules; an explicit `{VERB}` or `{*}` on a rule always keeps its own verbs. See the
[rule grammar](rules#method-scoping) for how a per-rule prefix interacts with
this app default.

---

## Security-gated

`network` is a **security field**. Narrowing or widening the network is a
confidentiality choice an untrusted project may not make, so the posture (and its
rules, `ask_timeout`, `stats`, and `default_methods`) is honored **only**
from:

- the **global** config (trusted by its location), or
- a **trusted** project `.sbx.toml` (blessed with [`sbx trust`](../concepts/trust)).

An egress [group](groups) is global only: it is a file beside the global config, and no project,
trusted or not, can define one.

An untrusted project's `network` is **dropped with a warning**, and the cage keeps the
posture of the layer below: your global config's, or the built-in default when it sets
none. With `network = "shared"` in your global config, an untrusted project therefore runs
on the open host network too. The drop holds both
directions: an untrusted project can neither *cut* the network (to hide what it
does) nor *reopen* one that a trusted layer restricted. A project edited since you trusted it
does not launch at all until you re-approve it with `sbx trust`. A globally-declared app
keeps its posture even under an untrusted project: which is the whole point of
running an agent *on* untrusted code.

To change the posture for a single launch without editing (and re-trusting) a file,
use the [`--net` one-shot override](../configuration/overrides), which is trusted
by invocation.

---

## See also

- [Rule grammar](rules): what goes in the `allow`/`deny` lists.
- [Ask mode](ask): the `ask` posture's workflow.
- [Egress groups](groups): reuse a set of hosts across apps.
- [Egress observability](observability): inspect the effective mode and rules.
- [`network` configuration reference](../configuration/network)
- [The trust gate](../concepts/trust): what "trusted" means and how to grant it.
- [Apps](../apps/): Mode B and `default_methods` in context.

---
sidebar_label: "[broker]"
description: "Binding a broker plugin in front of a host resource, so the cage uses it without ever holding it."
---

# `[broker]`: putting a plugin in front of a host resource

`[ssh_agent]` fences one protocol with code `sbx` ships. `[broker.<name>]` does the same
for a protocol it does not implement, by putting an installed
[broker plugin](../plugins/broker) between the cage and a host socket.

```toml
# global config only: which host resource is being brokered
[broker.gpg-agent]
socket = "$XDG_RUNTIME_DIR/gnupg/S.gpg-agent"
```

```toml
# .sbx.toml, trusted project: the policy that resource is brokered under
[broker.gpg-agent]
allow = ["sign"]
```

The cage never receives the host socket. `sbx` serves a socket of its own, connects to the
host resource itself, cuts the byte stream into messages, and asks the plugin about each
one. The plugin answers a verdict and holds nothing: no listening socket, no network, no
access to the resource. What it can grant is therefore bounded by what binding the host
socket into the cage would have granted, and it exists to grant far less.

See also: [Broker plugins](../plugins/broker) ·
[`[ssh_agent]`](ssh-agent) · [The trust gate](../concepts/trust) ·
[Secrets](../secrets/).

## The host resource: a Unix socket, or a TCP endpoint

```toml
[broker.gpg-agent]
socket = "$XDG_RUNTIME_DIR/gnupg/S.gpg-agent"   # a socket on this machine

[broker.pg]
socket = "tcp://db.internal:5432"               # an endpoint, subject to the allowlist
```

A Unix socket is a resource of this machine. A **TCP endpoint is a way out of the cage**, so
it is admitted only where [`[network]`](network) already admits it: `sbx` asks the very
function the filtering proxy and `sbx test net` decide through, so the three cannot drift
apart. A broker pointed at an endpoint the allowlist does not carry is not started, and the
message names the rule to add. Under `network = "shared"` or `"none"`, which read no rule, no
`tcp://` broker starts: `[network]` needs a filtering `mode` first. The endpoint is written as a request names one: the port in
digits, and an IPv6 address in brackets (`tcp://[::1]:5432`).

The rule is what the three share. The proxy also refuses some of the *addresses* a name resolves to
(a private one the deciding rule does not name exactly, a link-local one), because the cage chose
that name; a broker's endpoint is yours to write, and `sbx` connects to whatever it resolves to.

Without that rule there would be two different answers to *where may this cage go*, and the
one a reader checks would not be the one that decides.

The cage still reaches nothing itself: it connects to a socket `sbx` serves, and `sbx` opens
the connection on the host side. The empty network namespace is untouched.

## Why the table is split across two layers

The two halves answer different questions, and they are gated differently on purpose.

| Key | Answers | Read from |
|---|---|---|
| `socket` | *which host resource is exposed* | the **global** config only |
| `allow` | *what may be done with it* | the global config, or a **trusted** project |

`socket` is a fact about the machine, and pointing a broker at a different one changes what
is being brokered. That decision belongs beside the plugin's installation, not inside a
project tree, so a `socket` written in a project config is dropped and named, by the load
and by the `sbx config set` or `sbx config edit` that writes it. A project also cannot
introduce a broker the global config never bound: naming `[broker.x]` with no global
`[broker.x] socket` is reported, by the load and by the `sbx config set`, `add` or `edit` that
writes it, and nothing is started. A `secret` whose scheme no installed plugin claims is reported
the same way.

`allow` is handed to the plugin verbatim at the start of every connection. `sbx` does not
interpret it: what an entry means belongs to the protocol the plugin speaks, exactly as
`[ssh_agent] allow` names keys rather than describing them. Only a project that actually
writes `allow` replaces the global policy: a project table written for its `socket` alone
leaves the global `allow` in place, while an explicit `allow = []` is a project choice
that empties it. An `allow` that is not a list of strings, a `secret` of the wrong type or a
`[broker.<name>]` that is not a table costs the file rather than the value, since the global
`allow` would stand in its place (see [Forward compatibility](./#forward-compatibility)). An
**untrusted** project's
whole `[broker.*]` section is dropped with a warning naming it, so "not configured" and
"not trusted" never look alike.

## What happens when something is missing

Every one of these degrades to **no broker**, and says so. A cage without a broker cannot
reach that resource, which is the safe direction; a broker started against the wrong thing
is one pointed somewhere nobody chose.

- **No installed plugin of that name.** Reported with the remedy (`sbx plugins install`).
  A name claimed by more than one installed plugin is reported differently, because the
  remedy differs: remove all but one.
- **The socket does not exist.** Checked before anything is stood up. A broker in front of
  nothing would accept the cage's connections and fail every message, which reads as the
  resource misbehaving rather than as a configuration that does not hold.
- **A symlink leads to the socket, from where a cage writes.** That is anywhere in the project, in a
  project you launched `sbx` in before, in a read-write [bind](binds) or in the data directory of
  `sbx`. A session that wrote the link could have it lead to any other socket of yours, so `sbx`
  follows none there: it looks before the broker is stood up, and refuses one that came up since at
  each connection. Name the socket where it is. A link anywhere else is followed.
  A socket that lies there itself, given no `secret`, does get its broker. Whatever socket a session
  leaves at that path is then the one it speaks to, for the requests of every session after it.
- **It is given a `secret`, and its socket is where a cage writes.** `sbx` opens the socket again at
  each connection and sends the credential to whatever listens there, so a session that wrote the
  path could put a socket of its own in its place. That is any path in those same directories.
  Nothing in `[fs]` changes the answer: a mask is one launch's, and the path is every session's.
  Keep the socket elsewhere, as under `$XDG_RUNTIME_DIR`, and out of the read-write binds of your
  other projects, which a launch in this one does not read.
- **The path is not absolute, or its `$VAR` does not expand.** Only `~`, `$HOME` and
  `$XDG_RUNTIME_DIR` expand, the same vocabulary [`binds`](binds) uses.
- **The table names no `socket`.** Nothing says which resource it stands in front of.
- **The name is longer than 12 characters.** The socket it names on the host would not fit the
  length the kernel allows.

The `sbx config` command that writes the global table answers for what it can read there: a
`socket` of neither form, a name too long or a `secret` ref with no scheme is refused, and a table
left with no `socket` is written with a note, since its keys are set one at a time.

Two cases are fatal, since the broker was asked for and could be provided: its `secret` resolves
from none of its sources (an `env://` variable that is not set, a locked vault), or its socket
cannot be bound. Either fails the launch rather than silently running without the fence the config
asked for.

## Placing a credential the cage does not have

A broker holds no secret, and that is what bounds it. To let one **authenticate** on the
cage's behalf without breaking that, `sbx` hands the plugin a **marker** and substitutes the
real value itself:

```toml
# global config only, like the socket
[broker.pg]
socket = "$XDG_RUNTIME_DIR/postgres/.s.PGSQL.5432"
secret = "env://PGPASSWORD"        # or a fallback chain, like a [secret] `from`
```

A `secret` that holds a reference `sbx` cannot read, or an empty list, is reported and the broker
is not started, rather than started with no credential.

The plugin's manifest must declare `uses_secret` for this to apply: which plugin may be
handed a credential is a property of the code that was installed, not of the machine that
configures it. A `secret` named for a plugin that does not declare it is reported and
dropped. So is one written in a **project** config, named as a project's `socket` is, and
for a sharper version of the reason `socket` is global-only: this names a value `sbx` reads
host-side and places on a wire.

At the start of every connection the plugin receives a **random marker**, places it where
the protocol wants the value, and `sbx` replaces it on the way to the host resource. The
plugin can decide *where* the credential goes; `sbx` never hands it the value.

Four rules make that true, and each closes a specific hole:

| Rule | What it prevents |
|---|---|
| substitution only toward the host resource | the secret entering the cage, which is the invariant itself |
| never inside a `query` | the plugin reading its own answer from a service that echoes |
| only in bytes the plugin **wrote** | the cage's own bytes being scanned for a marker |
| the marker never travels toward the cage | the cage learning the marker, which the other rules rest on |

Both surfaces say so. `sbx config show` lists the credential's **locator** under the broker
that places it (the variable name or file path, never the value), and the session's
[`broker` feed](../cli/logs) marks the frames that carried it: a frame bearing a
credential is not the same event as one merely rewritten, and an audit should not have to
guess which was which.

On the way back, a reply carrying the credential is **refused, not stripped**: a partial
strip gives false confidence, and an encoded value defeats it anyway. That holds for a
frame the plugin itself sends toward the cage as much as for one the host resource sent. It
is a tripwire, not a wall, exactly as on the [egress side](../secrets/redaction): a resource
that stores what it is sent can hand the credential back to the plugin in a form no scan
recognises, and the plugin could then pass that form on. A credential shorter than the
[`[redact] min_len`](../secrets/redaction#the-length-floor) floor is placed but **not** watched, and the
launch says so: a scan that short refuses innocent traffic more often than it catches a leak.

A credential that reaches the floor is also kept out of what the launch writes about itself: a
[session record](observe) or a [notification](notify) that would carry it shows `${NAME}` instead,
`NAME` being the broker's.

### What this does and does not cover

It covers secrets that are **transmitted**: a password sent in the clear under TLS, a token,
an API key. It does **not** cover a challenge-response exchange, where nothing is
transmitted and everything is computed.

For PostgreSQL specifically, that line falls where `pg_hba.conf` does. The documentation is
explicit that a password stored as a SCRAM verifier can still be used by the `password`
method (`"but password transmission will be in plain text in the latter case"`), so this
works wherever the server is configured for `password`, and not where it requires
`scram-sha-256`, which is the recommended setting.

## Protocols that answer in several messages

`sbx` transmits one message and reads the answer, but "the answer" is not always one message.
gpg-agent replies to `GETINFO version` with two lines (`D 2.4.8`, then `OK`), and to many
commands with a run of them ending in `OK`, `ERR` or `INQUIRE`.

Only something that reads the protocol can say where a run ends, so **the plugin says it**:
it sees each reply frame and answers `more` until it recognises the terminator. That has three
consequences a manifest has to live with:

- such a protocol needs `inspect_replies`, because a broker that never sees the replies
  cannot know when to stop reading;
- a ceiling bounds what one exchange may take from the host resource, so a resource that
  never stops talking ends the exchange as a refusal rather than holding the cage's
  connection open. It counts frames (1024) and the bytes held for the cage (4 MiB),
  since `sbx` keeps a run whole until it ends; a broker whose `max_frame` is 4 KiB or
  less reaches the frame count first;
- a run the plugin refuses partway through ends the connection once the cage has the
  refusal: the rest of the run is still on its way from the host, and no later exchange
  could tell it from its own answer.

Two other shapes a protocol may have, each declared by the plugin rather than guessed:

- **A message the host never answers**: PostgreSQL's `Terminate`, the close of many
  protocols. The plugin says so on the verdict, and `sbx` sends it without waiting.
  Waiting would end the connection on a read that can only fail, and the session record
  would call a normal goodbye a refusal.
- **A framing whose length counts itself**, and whose first message has no type byte:
  that is `pgwire`. A plugin is handed the type byte and the body, never the byte count,
  because a plugin that rewrites a body must not have to fix a count, so `sbx` recomputes
  it.

Some protocols also have the **host speak first**: gpg-agent greets every connection with
`OK Pleased to meet you` before the cage has said anything. A manifest declares that with
`host_greets`, and without it `sbx` would read the greeting as the answer to the cage's first
message and every exchange after that would be off by one. It requires `inspect_replies` too:
the greeting reaches the cage, so the broker has to be able to rule on it.

## What the cage sees

The plugin's manifest names the variables that must point at the broker, and `sbx` sets
each of them. Two forms, because clients differ:

- `cage_env`: the variable takes the **socket file** (`GPG_AGENT_SOCK`);
- `cage_env_dir`: it takes the **directory holding it**, for a client that derives the
  file name itself. libpq reads `PGHOST` as a directory and looks for `.s.PGSQL.<port>`
  inside, so a broker for PostgreSQL uses this form and names the file with `socket_name`.

`socket_name` is a **file name, never a path**: the directory stays `sbx`'s to choose, which
is what keeps a manifest from placing a socket over something the cage needs and keeps two
brokers' sockets apart. Their variables are the manifests' own: when two brokers name the same one,
both start, the later one wins it, and the launch warns that the other is unreachable. Without these
two, a client with its own naming convention could only be served by linking the socket into place
by hand, the difference between a mechanism that works and one that works for whoever knows the
trick.

A manifest also cannot name a variable that loads code (`LD_*`, `PATH`, and the rest of the
reserved set), nor one `sbx` sets for a broker of its own: a broker points a client at its
socket, it does not arrange for something to be executed, and it does not stand in for
another broker.

### What the agent is told

A broker answers like the service it stands in front of, at that service's own address when the
protocol computes one, and refuses part of what the service does. An agent that is not told reads
a refusal as a damaged service and repairs it: it kills the agent it is talking to, starts one of
its own that holds no key, or asks you for the key.

So the generated contract the cage reads at `/opt/sbx/contract.md` names each broker that
**stands**, with its socket in the cage, the variables that lead to it and its `allow` entries:

```markdown
## Host services you reach through sbx

Each of these is a socket sbx serves here in front of a service of the host, and sbx rules on
every request. A refused one is this sandbox's policy, not a broken service:

- `gpg-agent`, at `/run/user/1000/gnupg/S.gpg-agent`: set to allow `decrypt`
- the SSH agent, at `/tmp/sbx-ssh-agent.sock` (named by `SSH_AUTH_SOCK`): it lists the keys this cage may sign with and signs with those alone, and refuses to add, remove or lock a key
```

The entries are quoted, not explained, since what one means belongs to the plugin. A caller finds
them one request at a time anyway, so stating them discloses nothing it could not learn. An empty
`allow` is not described: whether it lets nothing or everything through is the plugin's to say. The
host resource is named only by the socket's address, when that is its own (`at_host_path`): a
`tcp://` endpoint or a socket placed elsewhere is left out, and so is the fact that a credential is
placed. The summary an agent is handed as an
[instruction](apps#the-contract-field-handing-the-agent-its-sandbox) names the services and sends
it to the contract for the rest.

### Clients that compute the path themselves

Some protocols never read a variable. A GnuPG client derives
`/run/user/<uid>/gnupg/S.gpg-agent` from the uid and the home directory, and has done since
`GPG_AGENT_INFO` stopped naming anything in GnuPG 2.1. Pointing at such a broker with a
variable is pointing at nothing.

A manifest says so with `at_host_path = true`, and the fenced socket is then bound **at the
address of the resource it stands in front of**: the path `[broker.<name>] socket` names.
A client that would have found the raw socket finds the fence, and needs no telling.
The keys below live in the **plugin's manifest**, not in `sbx.toml`:

```toml
# plugin manifest, not sbx.toml
[broker]
framing         = "line"
max_frame       = 2048
at_host_path    = true
host_deadline   = 300
host_greets     = true
inspect_replies = true
```

`max_frame` bounds what sbx **reads** on the channel, which is the direction an
unbounded frame is a weapon in: the length is written by the other side, so
without a ceiling a peer names a number and sbx allocates it. It is not
re-checked on the way out, because a frame that carried a secret marker is
larger once sbx replaces the marker with the secret, and the number in the
manifest describes the frames the plugin writes. The growth is bounded by the
frame's own size, and what goes out goes to the host resource, which has limits
of its own.

`host_deadline` is the other thing that manifest is saying, and it belongs to the same protocol
rather than to any machine: a key with a passphrase makes the agent stop mid-exchange and open a
pinentry, and it answers when the person does. The default `sbx` waits on a host resource is thirty
seconds (a typing speed, not a fault), so a protocol that asks a person raises it, up to ten
minutes. Past that, whatever is on the other side is wedged rather than thinking, and letting go is
what keeps a thread, a plugin process and two connections from being held indefinitely. The
deadline covers the whole exchange, what `sbx` writes to the resource as well as what it reads back,
so a resource that takes a request a few bytes at a time is held to it too.

Reaching the resource in the first place is bounded apart: thirty seconds, or the protocol's own
deadline where that is shorter. A connection is a handshake between machines and no person waits in
it, so a deadline raised for a pinentry does not raise this one. Without it, a TCP endpoint that
drops the handshake held the connection for the kernel's retry schedule, and a Unix socket whose
listener stopped accepting held it for good. The name a TCP endpoint is written with is looked up by
the system's resolver, and that lookup is bounded by the resolver's own settings.

The *first* thing the cage says on a connection is bounded too, for the same reason read from the
other end: a connection that opens and then says nothing holds a thread and one of the broker's
connections, and on a protocol whose host speaks first (`host_greets`) a running plugin and an open
host resource as well. That bound is thirty seconds or the protocol's own
deadline, whichever is shorter, and it is deliberately not the raised one: ten minutes is what a
person needs to type a passphrase, not what a client needs to send a request it had already composed
when it connected. Once the first frame is in, the connection may sit idle between frames as long
as its protocol likes, which is what a broker connection normally does between requests. A frame
that has begun has the same bound to finish, and so does every frame `sbx` writes to the cage: a
client that stops in the middle of a frame, or stops reading what it is sent, lets its connection
go. Each bound covers a slow trickle as well as silence: it is a budget for the whole frame rather
than a timeout on each read or write, so moving one byte at a time does not buy more of it.

How many connections a broker serves is bounded as well, and how fast it takes new ones. A
connection starts the plugin in a cage of its own once it speaks, at once on a protocol whose host
speaks first, and opens the host resource: both happen on the host, outside the cage's limits. So a
broker serves thirty-two connections at once and closes one past them, and it takes thirty-two back
to back, then eight a second. A client that opens connections faster than that, a script
decrypting file after file, is slowed to that pace and never refused: the connections waiting
their turn hold no thread, plugin or scope on the host.

The thirty-two are the broker's, not the cage's: a
[resolver plugin put behind the broker](#giving-a-resolver-plugin-the-fence) connects through the
same socket and counts against the same ceiling. A connection may sit idle between frames for as
long as its protocol likes, so a cage that holds all thirty-two open leaves a resolution made while
it runs (a credential's refresh, a declared operation's secret) without one, and that resolution
fails. What it costs stays inside the session: the credentials that do not resolve are the ones
that session would have used.

This is still not a path in a manifest. It says how the protocol locates a socket; the path
itself comes from the config that named the resource. A `tcp://` target has no such address,
so the two declarations together are refused rather than one quietly ignoring the other, and
a manifest that declares `at_host_path` needs no `cage_env` at all.

Keep such a socket where the cage is shown nothing else of the host, as under `$XDG_RUNTIME_DIR`: the
cage then finds the fence there and no directory of yours around it. In the project or in a
[bind](binds), your own socket lies beneath the fence. `sbx` keeps the fence on top, in a directory
that [`[fs] readonly`](fs) covers too, and puts it back when the service makes its socket again, as
one does when it restarts. A program in the cage could reach your own socket in the moment between
the two, and the end of the session says so when it happened. It says too when the fence could not
be put back, as when the service restarts while the cage is starting. The directories above the
socket are held in place, so the cage writes in them and cannot rename or remove them. Where
`[fs] deny` closes the path, the cage finds neither socket there, and the launch says that nothing
in it reaches the broker.

The fence is on one name of your socket. The launch warns when the cage may find it under another: a
hard link to it, or its name in another case on a disk shared by a Mac or Windows.

## Giving a resolver plugin the fence

A [resolver plugin](../plugins/) can be put behind a broker instead of being handed
the host resource. This is the one grant in `sbx` that only ever **takes something away**:

```toml
# in the resolver's plugin.toml
[sandbox]
brokers = ["gpg-agent"]
```

The published `pass` resolver is the worked example. Reading a password store means asking
the GnuPG agent to decrypt, and without a broker the only way to ask is `allow_paths` on the
agent's socket, which carries every operation the agent can perform, signing included. Naming the
broker binds the filtered socket at that same address instead, so `pass(1)` finds what it
always looked for and the connection carries only what `[broker.gpg-agent] allow` admits.

Both sides consent. The manifest asks by name; the grant is answered only where a **global**
`[broker.<name>]` binds that name and the broker actually comes up. A name nothing binds is
a warning and no socket, never a fall back to the raw resource:

```
sbx: warning: the `pass` plugin needs the `gpg-agent` broker, which this launch has not
     stood up — bind it with `[broker.gpg-agent] socket` in the global config, or the
     plugin runs without it
```

`sbx plugins info <scheme>` shows the grant and whether this machine answers it, so the
question can be settled before a secret is resolved rather than during it.

Two limits are worth stating plainly. A **broker** plugin may not declare `brokers`: a fence
behind a fence is a chain nothing bounds, and what the outer one admits would come to depend
on a plugin rather than on the config that bound it. And a broker's **own** `secret` is
resolved before any broker is standing, so a credential for a broker cannot itself be read
through one: the launch says which declaration made it impossible rather than leaving the
tool's own error to stand for it.

## Seeing what is bound

`sbx config show` lists every broker the config binds, and leads each line with the
**socket**: that path is the whole of what is exposed, so it is what a reader auditing a
config checks first. The plugin it feeds and the policy follow, and the provenance tag is
the **policy's** layer, since the socket is always the global config's. Whether a listed broker
stands is settled at launch, which is when its plugin, its socket and the `[network]` rule of a
`tcp://` endpoint are checked.

## The honest limits

- **A broker plugin is in the trusted computing base.** It sees the traffic in both
  directions in the clear, and installing one is a deliberate act, like installing a
  resolver.
- **The bound is the hole it replaces**, not perfection. A plugin that decides badly can
  allow whatever the host resource would have allowed. It can never allow more.
- **The allowlist governs a `tcp://` route; the filtering proxy does not inspect it.** Both
  halves matter and they are often confused. The endpoint is admitted by the same rule set
  as everything else, through the same function, so there is no second answer to where this
  cage may go. But once admitted, the bytes travel on a connection `sbx` opens straight to
  the endpoint, not through the proxy. What that costs, precisely: the rule is matched
  **once**, at L4, when the broker starts, so there is no per-request verdict; no
  [outbound-secret tripwire](../secrets/redaction) runs over the traffic; a secret the
  endpoint reflects back is not masked; and none of it appears in the `net` feed, whose
  subject is the proxy. The `broker` feed above is a different record on purpose: it holds
  the **decisions**, not the bytes they covered. The plugin is what inspects on this route,
  which is exactly the trade the first limit states.
- **A [task](task)'s own cage does not get the socket.** A task cage keeps a named set of
  destinations and drops every channel (the ssh-agent socket and the display go the same
  way), so a task's *command* cannot speak to a brokered resource. Where the broker is declared
  `at_host_path` and the project contains the host's socket, that socket is closed in the task's
  cage, whatever its `unmask` names. It is closed as the task starts: should the service make its
  socket again while the task runs, the command finds that one. What a task does get is
  a credential resolved through one: `[task.<name>.secret]` runs the same resolver layer a
  wire injection does, host-side, so a `pass://` credential means the same thing in both.
- **The record says what `sbx` observed, not what the plugin claims.** Every decision goes
  to the session's log, readable with [`sbx logs --feed broker`](../cli/logs). One record
  holds every broker of a session, and each line names the one that decided. The verdict
  (`forward`, `answer`, `refuse`, `withhold`) is `sbx`'s own account and leads each line, after that
  name; the plugin's reason is appended after it, sanitised. A plugin cannot make a forward *read* as a
  refusal by choosing its words. What separates `refuse` from `withhold` is whether `sbx`
  sent the cage's request on to the host resource. A `refuse` was never sent, with one exception: a
  frame stopped on its way into the cage because it carried the credential or its marker is a
  `refuse` of its own, after the line of the request it answers, and that line says whether the
  request went out. A `withhold` was, so the resource may have acted on it, and then the cage did
  not get the answer: the plugin refused it on the way back, or the exchange failed once the request
  was out. A lookup the plugin had `sbx` make at the resource is counted on whichever line follows
  it ("after 1 host lookup(s)"), since a plugin can look up with the cage's own bytes and then
  refuse. On top of that, the **first** refusal or withheld answer of a connection is printed at the
  terminal, and a plugin that stops answering has its request refused (or the answer withheld, once
  the request was out) and its connection ended, since a broker that stopped deciding is not one to
  keep asking. A connection refused before any request is recorded as a `refuse` too: one past the
  concurrency ceiling, and one that could not be served at all because it said nothing in time, the
  plugin did not start or declined, the host resource could not be reached, or the plugin could not
  rule on its greeting. The plugin's words in that reason are sanitised and cut short there as well.
  So is a request the cage begins and does not finish within its frame budget: it never reached the
  host resource, and the connection ends there. Refusals past the ceiling cost the caller nothing,
  so they are counted rather than written one by one: the first of a run, then one line every ten
  seconds saying how many it covers, and what is left when a connection is next served. The
  ssh-agent broker counts its own the same way.

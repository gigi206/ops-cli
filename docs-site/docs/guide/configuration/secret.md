---
sidebar_label: "[secret]"
description: "Credentials the egress proxy injects into matching outbound requests, keyed by destination host."
---

# `[secret]`: credential injection

Credentials the [egress proxy](../networking/architecture) injects into matching
outbound requests, keyed by destination host. This page documents the **config
shape**; for the architecture (the never-in-cage invariant, resolvers, redaction) see
the [Secrets](../secrets/) section.

`[secret]` is a **security field**: honored from the global config or a trusted
project, ignored from an untrusted one, and **effective only under a filtering
network posture** (`deny`/`allow`/`ask`), because the filtering proxy is what performs
the injection.

See also: [Secrets architecture](../secrets/) · [Resolvers](../secrets/resolvers) · [Injection](../secrets/injection) · [`network`](network).

## The invariant

`sbx` **never places a plaintext secret in the agent's cage**. The value is read
**host-side** and injected into the matching outbound request on the wire; the
plaintext never enters the sandbox. So a credential belongs in `[secret]`,
**not** in [`env`](env) (which is visible inside the cage). A [declared
operation](../tasks/credentials) can be given one, in a cage of its own that the
agent cannot read.

## What the agent is told

The invariant above has a cost the cage pays alone: a process that searches its environment for
a key finds none, and concludes it is unauthenticated while its plain requests are already
carrying a credential. What follows is the familiar shape. It asks the user for a token that
already exists, writes one into a configuration file, or gives up on a destination it can reach.

So the generated contract the cage reads at `/opt/sbx/contract.md` names the
**destinations** a credential is attached to, and states that the value is not in here and is not
to be looked for. Destinations only: never a credential's name, its header, or the source it was
read from. What a caller can act on is which destinations it is authenticated to, and none of
those three changes that.

The list is of the credentials that **resolved**. One that did not had its destination
[denied for the run](#optional-what-an-unresolvable-credential-costs) as the proxy started, so it
is absent from that list rather than promised in it. The same destination is taken out of the
reachable hosts, together with every grant the denial leaves admitting nothing (a rule for some
verbs, a path, or a raw `tcp://` splice to that host), and named under a heading of its own,
**Refused for this run**, so that the `403`
a request to it meets reads as this launch's decision rather than as a network fault. That is the
one denial the document names: unlike a deny rule, it is a consequence of this launch, which one
request would discover anyway.

## Keyed by host

`secret` is a TOML *table* keyed by destination host, not an array: the host is the
section, so a credential's destination reads at a glance:

```toml
# one credential for a host
[secret."api.github.com"]
from   = "env://GITHUB_TOKEN"
header = "Authorization"
type   = "bearer"

# several credentials to one host (an array of tables)
[[secret."registry.example.com"]]
key = "REG_A@env"      # read from $REG_A
name = "registry-a"
header = "X-A"
type = "raw"
[[secret."registry.example.com"]]
key = "REG_B@env"
name = "registry-b"
header = "X-B"
type = "raw"
```

The destination is written **only** as the section key: there is no `to =` field. sbx does
call it `to` where it has to name it, in a validation refusal (`` `to` must be a concrete
host ``) and in the `sbx config show --json` view, so the two spellings meet the same thing.

## A secret entry's fields

| Field | Meaning |
|---|---|
| `name` | a logical name for the inventory, defaulting to the destination host: `1-64` characters of letters, digits, `_`, `-`, `.`. An empty one is a fault that costs the entry: leave the field out instead |
| `description` | one line saying what the credential is for, printed beside the name; control characters and the characters that reorder a line become spaces, and it is capped at 200 characters, never refused |
| `kind` | the broker kind; defaults to the only kind today, `"http-header"` |
| `key` | a **terse** source name, expanded through `[secret.defaults]` (optionally pinned `key@resolver`) |
| `from` | an **explicit** source: one `scheme://locator` ref, or an array = a fallback chain |
| `header` | the header name to set (e.g. `Authorization`, `x-api-key`) |
| `type` | how to shape the value: `bearer`, `basic`, or `raw` |
| `prefix` | override the type's default prefix (`Bearer ` / `Basic ` / empty) |
| `sign` | a [signer plugin](../plugins/signer) that forms the credential **per request** |
| `optional` | whether a launch may proceed when this credential does not resolve, its destination denied for the run; default `false`, which refuses the launch |
| `by` | the programs the credential is injected for (a name, an absolute in-cage path, or `sha256:<hex>`); absent, every program of the cage; an empty list is refused; see [Held for named programs](#held-for-named-programs-by) |
| `by_other` | what a request from any other program gets: `"bare"` (default) forwards it without the header, `"deny"` refuses it with a `403` (`by-mismatch`); only beside `by` |

A secret must have **exactly one** of `key` or `from`. It must have a `header` and a
`type`, either on itself or from `[secret.defaults]`: a secret that names neither is
an **explicit error**, never a silent (and likely wrong) default. The `header` must be
a non-empty HTTP token (letters, digits and `` !#$%&'*+-.^_`|~ ``); the `prefix` no control character;
a `type` outside `bearer` / `basic` / `raw` is an error. The destination is always one
concrete inspected-TLS host: no `{verb}` prefix, no `tcp://` or `http://` scheme, no
`*.domain` wildcard, no `re:` regex.

An entry at fault for what it says itself is dropped when the config loads, and the credential is
never sent. `sbx config set` and `sbx config add` therefore refuse to write one, and say why: a
key sbx does not know, a host no credential goes to, a `header`, `type`, `prefix`, `name`, `by` or `by_other` that is not
one, a `sign` beside the `header`, `type` or `prefix` it answers.

Neither is the credential it was written to replace. A project's entry replaces the global config's
for the same host and header, and an app's replaces both: left out for a fault, it takes the one
below with it, and a warning says so. A `by` meant to narrow a credential to one program would
otherwise leave it going to all of them, from the layer below. An entry whose `by_other` is not
`"bare"` stops the launch instead: the requests it refuses would otherwise go out.

What another file or a plugin decides is written: a `header` or a `type` that a `[secret.defaults]`
may give, a `key` it may expand, a scheme or a signer that an installed plugin may claim. The write
then names each credential, and each [task](task) that uses one, that the load now leaves out, with
the reason. So does removing such a default, for the project and the apps that relied on it, and so
do `sbx config edit`, `sbx app import` and `sbx bundle import`.

A key sbx does not know is one of those faults, where elsewhere in a config it is named and
ignored so that a file written for a newer sbx still loads. The rest of the file loads here too,
and no launch stops, but this entry is dropped and the warning names the key: a misspelled `byy`
was a [`by`](#held-for-named-programs-by) meant to narrow the credential to some programs, and
an entry read without it would hand the credential to all of them. A `by`, a `by_other` or a
`sign` of the wrong type, `by = "gh"` where a list belongs, costs the entry for the same reason. In a
task's `inject`, the task is dropped.

A **port** may be a wildcard where a host may not. `api.example.com` sends the credential to
`443`, `api.example.com:8443` to that port alone, and `api.example.com:*` to every port of that
one host. What differs is what the wildcard ranges over: `*.domain` ranges across *hosts*, so a
host you do not control could ask for the credential, while `:*` stays on the single host you
named, whose ports are one machine under one administration. The egress allowlist still decides
which of those ports the cage may reach at all, so one you never allowed never sees the header.

### `optional`: what an unresolvable credential costs

A credential is read host-side at launch, and a source can be missing: an unset variable,
a vault that is locked, an OAuth session that expired. By default the launch is **refused**,
before anything is stood up, because the configuration said the cage needs that credential
to do its work.

```toml
[secret."api.example.com"]
from     = "vault://kv/app#token"
header   = "Authorization"
type     = "bearer"
optional = true
```

With `optional = true` the launch proceeds and **that destination alone is denied** for the
run. It is not a permission to send the request without the header: the header is the reason
the configuration reaches that host at all, so a run that could not form it does not reach it.
Every other credential still resolves, and every other destination still works.

The case it exists for is a credential the session must be able to **renew**. When the thing
that re-issues the token lives inside the cage, a login for instance, refusing the launch over
the expired token also refuses the only way to replace it. Marking the declaration breaks that
deadlock without widening what may leave.

Two things are unaffected. A batch roll (`sbx upgrade`) already denies rather than refuses,
for every declaration, because it runs one captured command per app and a credential that
command never sends must not decide whether the app is upgraded. And a credential denied at
launch stays denied for that run: re-seeding its source mid-session does not re-open the
destination, which takes a relaunch.

### `sign`: a credential computed from the request

`header`, `type` and `prefix` form the value **once**, at launch, from the resolved
plaintext. That covers every auth point whose value is a constant: a bearer token, a
Basic pair, an API key. It cannot cover one whose value depends on the request itself,
such as a signature over the method, the path and the query.

`sign` names an installed [signer plugin](../plugins/signer) instead,
and the plugin is asked once per request:

```toml
[secret."s3.eu-west-1.amazonaws.com"]
from = "env://AWS_SECRET_ACCESS_KEY"
sign = "aws-sigv4"
```

`sign` is **mutually exclusive** with `header`, `type` and `prefix`: which headers the
request carries and how they are formed is the plugin's own manifest to say, so a
declaration stating both would state two answers to one question. The source
(`key`/`from`) still applies: it is the credential the plugin signs with, resolved
host-side exactly as any other.

Three properties hold whatever the plugin does:

- **It sees only this host.** A declaration's destination is its section key, one
  concrete host, so the plugin is shown the requests of exactly the host its own
  declaration names, which is the host that already receives that credential.
- **It sets only the headers its manifest declared.** A header outside `sets_headers`
  refuses the whole answer, and a value carrying a control character (a newline among
  them) is refused too: the request head is sbx's to frame.
- **A request that could not be signed is not sent.** Any failure, including a plugin
  that says it cannot sign, refuses the request with a `403` and the reason
  `signer-refused`. It is never sent unsigned, which would reach the destination as an
  anonymous request and come back an authentication error for an unrelated reason.

`name` and `description` are what [`sbx secret list`](../cli/secret) prints, and the name matters
for more than tidiness: it is what a substituted value is reported as (`${NAME}`) if a credential ever
reaches a [task's](task) output. Two credentials sharing a name are both kept but warned about: a
reader could not tell which one was withheld. Keep a name non-sensitive: it is a label, and it is
shown to the caller. Its character set is narrow (letters, digits, `_`, `-`, `.`) precisely because it
is rendered into output.

For a credential a *declared operation* reads from its environment, see
[`[task.<name>.secret]`](../tasks/credentials): there the key **is** the variable, so the reported name
is the variable's own.

## `[secret.defaults]`

A reserved `defaults` table holds the resolver order and per-resolver bindings the
terse `key` form expands through, plus a default `header`/`type` any entry may omit:

```toml
[secret.defaults]
order  = ["env", "sops"]   # try env:// first, then sops://
header = "Authorization"
type   = "bearer"
[secret.defaults.sops]
file = "secrets/prod.yaml"
[secret.defaults.env]
case = "upper"             # a terse key `k` → env var UPPER(k)
[secret.defaults.file]
dir  = "/run/secrets"

[secret."api.github.com"]
key = "github_token"       # → env://GITHUB_TOKEN, else sops://secrets/prod.yaml#github_token
```

`case` takes `"upper"`, `"lower"` or `"asis"`, the default, which uses the key unchanged; any
other value is refused when a terse key is expanded through `env`.

Because `defaults` is reserved, a host cannot be named `defaults`.

The table lays over the one below by field, and serves what its own file declares:

- a trusted project's credentials are read by the global table under the project's;
- those of an app profile, by the global table under the profile's own `[secret.defaults]`;
- those a trusted project gives an app, by the global table, the project's, then its
  `[app.<name>.secret.defaults]`. The profile's table does not reach them.

An app's table serves the credentials of its [tasks](../tasks/credentials) as it does its own.

A [resolver plugin](../plugins/) is bound the same way, under `resolver`, keyed by the
**scheme** it claims rather than by its name (the two differ for a plugin whose name says what it
is while its scheme says what it addresses):

```toml
[secret.defaults]
order  = ["vault-demo"]
header = "Authorization"
type   = "bearer"
[secret.defaults.resolver.vault-demo]
locator = "agents/{key}"   # a terse key `k` → vault-demo://agents/k

[secret."api.example.com"]
key = "api-example"        # → vault-demo://agents/api-example
```

`locator` takes one placeholder, `{key}`. Unset, or with no table at all, the key is the whole
locator (`vault-demo://k`), which is what a vault addressed by host or by entry name already
wants. A template that never writes `{key}` is refused, since every terse key would then resolve
the same secret.

## The source: `key` vs `from`

- **`from`** is explicit: one resolver ref (`from = "env://VAR"`) or a fallback chain
  (`from = ["env://VAR", "sops://f#k"]`, tried in order, first to resolve wins).
- **`key`** is terse, a bare key expanded through the `[secret.defaults] order` and
  per-resolver bindings, optionally pinned to a resolver with `key@resolver`.

Built-in resolvers are `env://`, `file://`, `sops://`; more come from
[resolver plugins](../plugins/). See [Resolvers](../secrets/resolvers).

## Worked example: authenticating the GitHub API

The one most installations end up needing. mise's `aqua:` backend reads the GitHub API to
resolve a tool's release, and **anonymously that is 60 requests an hour per IP**: which a
couple of [`sbx upgrade mise`](../cli/upgrade) runs across several apps exhausts. The
symptom is a roll that fails mid-way:

```
mise ERROR Failed to install aqua:owner/tool@latest: HTTP status client error
           (403 rate limit exceeded) for url (https://api.github.com/…)
       github auth: no
       github rate limit: 0/60 (core)
```

`github auth: no` is not a misconfiguration: a cage inherits **three** variables from the
host (`TERM`, `LANG`, `LC_ALL`) and nothing else, so a `GITHUB_TOKEN` set in your shell is
correctly invisible inside it. The fix is not to let it in, but to inject it on the wire:

```toml
[secret."api.github.com"]
from   = "env://GITHUB_TOKEN"
header = "Authorization"
type   = "bearer"
```

`env://` is read **host-side**, from sbx's own environment: where your token already is.
The authenticated ceiling is 5000/hour, and it is a *separate* counter from the anonymous
one, so this takes effect immediately rather than at the next hourly reset. Verify it from
inside a cage:

```sh
$ sbx run -- curl -sS https://api.github.com/rate_limit
{"resources":{"core":{"limit":5000,"used":0,"remaining":5000, …
```

`"limit": 5000` means the header arrived; `60` means it did not: check that the cage is
under a filtering `network` posture (the proxy is what injects) and that its allowlist
reaches `api.github.com`.

**Scope it deliberately.** Declared globally, every cage whose allowlist reaches that host
has its requests authenticated *as you*. It still never sees the token, but it acts with
your identity on that API within whatever its allowlist permits. Put the block in a single
app profile (below) to narrow that to one tool.

## Held for named programs (`by`)

```toml
[secret."api.github.com"]
from   = "env://GH_TOKEN"
header = "Authorization"
type   = "bearer"
by     = ["gh"]
```

Without `by`, every program in the cage that reaches `api.github.com` receives the header: the
agent's `curl` as much as `gh`. With it, the proxy asks which program holds the connection a request
arrived on, and injects the credential only when it is one of those named. A request from any other
program is forwarded **without** the header, so it reaches the host unauthenticated rather than being
refused, and the tools that do not need the credential keep working. With `by_other = "deny"` it is
refused instead, with a `403` whose `X-Sbx-Egress-Reason` is `by-mismatch`, so a program that was not
meant to reach the host with the credential does not reach it at all; `sbx net logs` shows the
refusal under that reason. The [contract](#what-the-agent-is-told) the cage reads lists the
destination without the restriction, so a program that is not named may expect a credential it does
not get.

An empty list is refused rather than read as an absent one, which would send the credential to every
program: the entry is dropped when the config loads, and `sbx config rm` does not take the last
program out of a `by`. To withhold a credential from every program, take its entry out.

Each entry names a program one of three ways:

| Entry | Matches |
|---|---|
| `"gh"` | an executable whose file name is `gh` |
| `"/nix/store/…-gh-2.62.0/bin/gh"` | that exact executable path inside the cage, written with no `.`, `..`, doubled or closing `/` |
| `"sha256:<64 lowercase hex>"` | an executable with exactly that content |

The program is the one that holds the connection, which is not always the command you typed: git
speaks HTTPS through a helper, `git-remote-http`, so `"git"` never matches it, and a script is named
after its interpreter (`node`, `python3.12`). Under `by_other = "deny"`, `sbx net logs` shows the
refusal with the program that made it, which is the name to write.

How the program is found: the supervisor, which can read the cage's processes, names whatever holds
the other end of the connection. When that is the cage's own forwarder (the `socat` behind
`HTTP_PROXY`), it follows the forwarder back to the client it carries; when it is the [capture
tap](network#clients-that-ignore-the-proxy-variables), it follows the two ends of the connection the
tap reports, and only while the tap still holds its own end of it. A forwarder in front of that one
is followed the same way: the in-cage listener of a `tcp://` rule, and the `socat` that ssh's
generated `ProxyCommand` runs. That last one carries its bytes on its standard streams rather than a
socket, so the program named is the one on the other end of those pipes, and only when that is the
program that launched it: ssh. A connection whose program cannot be named, is held by two different
programs at once, or reaches the forwarder through anything the walk cannot account for, receives
no credential held this way.

The question is put once per connection, as soon as the proxy reads its first head, and only for a
connection to a destination a `by` credential or a
[`[network.reserve]`](network#destinations-reserved-for-named-programs-reserve) entry names: traffic
anywhere else is never asked about. The program is read from what the connection's holder runs at
that moment.

Two arrangements name nobody, by design. A relay on its standard streams is followed through pipes
only, so a program that hands it a socket pair instead is not named (ssh uses pipes). And the walk
reads the cage's own network namespace: the cage may not create another by default, and a
configuration that lets it (`unshare` reopened in [`[seccomp]`](seccomp)) lets a process hold a
connection from a namespace the walk does not see, where whoever is visible would be named.

**This narrows who is handed the credential; it is not a boundary.** The cage runs as your uid, so a
program it can run can be made to act for another: a bare name is the agent's to give any file it
writes, a library loaded into `gh` runs as `gh`, `git` runs whatever its configuration tells it to,
and a process that opens a connection and then replaces itself with `gh` (an `exec` that keeps the
descriptor) is named `gh` if it does so before the proxy asks. What `by` stops is the ordinary case:
a credential sent by `curl` because a prompt asked for it. An absolute path or a `sha256:` entry is
harder to stand in for than a name, at the price of being written again when the tool is updated.
Removing `by`, adding a program to it, or turning `by_other = "deny"` into `"bare"` is shown as a
grant by [`sbx trust`](../cli/trust#reading-the-grants); narrowing it is not.

`by` restricts the credential, not the destination: under `by_other = "bare"` every program still
reaches `api.github.com`. To reserve the destination itself for named programs, credential or not,
write a [`[network.reserve]`](network#destinations-reserved-for-named-programs-reserve) entry.

## Per-app secrets

An `[app.<name>.secret]` section declares credentials for that app, gated and
effective the same way. Since an app's home is isolated and its egress bounded, a
credential is injected on the wire to the allowlisted host and never persists in the
cage. An app that opens a filtering posture over a non-filtering baseline still inherits
the baseline's declared credentials (re-judged under its own posture): the effective set
is re-derived from what was declared, not from what the baseline posture cleared. See
[`[app.<name>]`](apps) and [the app framework](../apps/).

## Viewing

```sh
sbx config show           # each credential: destination, source, `optional`, `by` (an app's are counted)
sbx config show --details # each app's credentials too (neither view shows a value)
sbx test net <url>        # notes a declared injection for that host (by header/source)
sbx secret check          # resolves each one, and says which do not (the value is never shown)
```

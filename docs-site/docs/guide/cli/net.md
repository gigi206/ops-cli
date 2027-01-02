---
description: "Inspect, test and edit the egress policy, and read what a running session's proxy decided."
---

# `sbx net`

```
sbx net <subcommand> [args...]
```

The egress-policy surface. Host-side: no launch, no nix. (Distinct from
[`sbx test net <url>`](test), which tests one URL against the policy.)

See also: [The feeds of a session](../concepts/observability#the-feeds) · [Networking overview](../networking/) · [Rule grammar](../networking/rules) · [Ask mode](../networking/ask) · [Egress observability](../networking/observability) · [Egress groups](../networking/groups).

## Subcommands

| Subcommand | Purpose |
|---|---|
| [`rules`](#sbx-net-rules) | list the effective allow/deny rules by source |
| [`groups`](#sbx-net-groups) | list the reusable egress groups, or resolve one |
| [`allow`](#sbx-net-allow-and-deny) / [`deny`](#sbx-net-allow-and-deny) | persist a rule to config |
| [`unallow`](#sbx-net-unallow-undeny-and-unmute) / [`undeny`](#sbx-net-unallow-undeny-and-unmute) | take a rule back out, from a config or from running sessions |
| [`mute`](#sbx-net-mute) / [`unmute`](#sbx-net-unallow-undeny-and-unmute) | add / remove a log-suppression (`dontaudit`) rule |
| [`pending`](#sbx-net-pending) | list and answer `ask`-mode parked requests |
| [`stats`](#sbx-net-stats) | per-host allow/deny/blocked decision counters |
| [`logs`](#sbx-net-logs) (alias `log`) | the live, per-request egress log of a running session |
| [`live`](#sbx-net-live) | a live view of the egress tunnels currently open (a `top` for connections) |

## `sbx net rules`

```
sbx net rules [-a|--app <name>] [-s|--source config|builtin|session] [-f|--filter <substr>] [-e|--expand] [--json]
```

Lists the allow/deny rules of the effective filtering posture, each tagged `config` or
`builtin`, reflecting the trust gate. An inspected L7 rule shows `https://`, a raw L4
rule shows `tcp://`; an egress group shows as one `@<name>` row (`--expand`
unfolds it). `--app <name>` shows what `sbx app run <name>` would launch with. The listing is the
one of a launch from the same shell: the rules the [`SBX_*` variables](../configuration/overrides)
bring count as `config`, and a configuration a launch refuses exits 2. `--source
session` queries the rules loaded into running sessions' live overlay, by an `allow`, `deny` or
`mute` with `--session` or a `pending … --session` answer, in any filtering posture, names a
session that does not answer in full, refuses the question or cannot be asked, and then exits 1
([exit codes](../reference/exit-codes#a-listing-that-could-not-read-a-session-exits-1)). Under
`shared`/`none` there are no rules. See [Egress observability](../networking/observability).

A rule that matches **every** host is tagged as such: `allow re:.* (config, matches
every host)`, and `"catch_all": true` under `--json`. The reach of a `re:` rule lives in
its pattern, not in the text you read, and a bare `re:` or `re:.` is the same
catch-all as `re:.*`; the tag makes it visible without changing any verdict. See [the
catch-all spellings](../networking/rules#the-catch-all-spellings).

## `sbx net groups`

```
sbx net groups [<name>…] [--json]
sbx net groups export [<name>…] [-o|--out <file>] [--out-dir <dir>]
sbx net groups import <file> [--as <new-name>] [-f|--force]
sbx net groups rm <name>...
```

An egress group is a named set of egress entries declared once beside the global config and
referenced by `@<name>`. `sbx net groups` lists them; `sbx net groups <name>` resolves one;
`export`/`import` move them between machines; `rm` removes them, and says what still names one.
Global-only (no scope flag). An export with no group to write exits 1, and one that names a group
there is none of exits 2, as a removal does. An import that leaves an app unable to launch names
it, as [`sbx bundle import`](bundle#the-launches-an-import-stops) does. A group named `export`,
`import` or `rm` is listed and referenced as `@export`, `@import` or `@rm`, but cannot be resolved
by bare name, since those words are the subcommands. See [Egress groups](../networking/groups).

## sbx net allow and deny

```
sbx net allow <rule> [-l|--local|-g|--global] [-a|--app <name>] [--session [--for <duration>] [--all]]
sbx net deny <rule> [-l|--local|-g|--global] [-a|--app <name>] [--session [--for <duration>] [--all]]
```

Validates the rule, then persists it to a config file. `allow` on a fresh config
**bootstraps a deny-by-default allowlist**; `deny` needs an existing filtering posture (it
will not open one). With `-a <name>`, the posture the app inherits from the layers below the
file counts, and the rule joins it: for a profile (`-g`) that is the global config alone,
whatever the project of the current directory gives the app. The exception is a profile with no
`network` of its own under a global `network = "allow"`: an `allow` rule gives it a table that runs
under `deny`, and the command says so in a note. A project's table for an app that names no `mode`
over a `none` below takes no rule: the app keeps `none`, so the command refuses, with exit code 2,
and names the one that sets the `mode`. Writing the project config re-trusts it; the global config and `-a <name>` app profile are trusted by location. A
project whose path is not UTF-8 text can record no trust, so a write to its config is
refused before anything is written, with exit code 1 and `--global` named instead. A config
that is a link is refused too, with exit code 2, since a file of sbx's own in its place
would leave the file it leads to as it was: the refusal names the
`sbx config edit -c <file>` that opens that file. The same holds for `sbx proc` and
`sbx fs` rules. `sbx net pending allow|deny --all --save` is refused before it drains
anything, as it is for a `-g -a <name>` no profile file can be named after; a request
answered by id keeps its answer, and its `--save` is refused after it with a warning, as
any write it cannot make is.
See the [rule grammar](../networking/rules).

The validation is the same one the config resolver applies, and it knows which verb you
typed: a bare `*` is [rejected in every list](../networking/rules#no-catch-all), and the
error names the posture *that* verb was reaching for (`allow` is pointed at opening the
network, `deny` at closing it).

A `deny` closes the host for the layer it is written in and for what inherits it. A project or
an app profile that sets a `network` of its own does not, and the command names each one the
rule misses, with the command that adds it there
([what a table does not inherit](../configuration/network#what-a-table-does-not-inherit)).

An `allow` under a `deny` that covers it is written, and opens nothing: the `deny` wins. The command
says so, names that `deny`, and gives the `sbx net undeny` that takes it out when the same file holds
it. It names only a `deny` whose hosts and ports take in all of the rule's, for every verb and path:
a `re:` pattern, a path or a set of verbs in a `deny` can close part of what you allow, or all of it,
with nothing said here. [`sbx test net`](test) answers for one request.

A `deny` or a `mute` for an app that runs under an inherited `network = "allow"` is refused,
with exit code 2. It needs a `[network]` table of the app's own, which does not take that posture
up: the app would run under `deny`, and every host no rule allows would close. The refusal gives
the command that keeps the posture, `sbx config set network allow -a <app> -g` for a profile;
run it, then the rule goes in.

`--session` instead loads the rule into the **live overlay** of the running session(s),
which the proxy folds into its effective policy: so it takes effect **immediately**, on an
allowlist or denylist session as well as [`ask`](../networking/ask): a `--session allow` opens
an otherwise-denied host, a `--session deny` cuts an allowed one (deny wins). It is the
proactive sibling of [`sbx net pending allow <id> --session`](../networking/ask), which decides
a request that already parked. The command returns once each session's proxy has confirmed it
holds the rule, so the next request there is decided by it; a session whose proxy did not
confirm it is named as such, the command exits with code 2, and running it again pushes the
rule once more. So does a session that could not be asked at all, since whether it holds the
rule is then not known; one that ended in the meantime is passed over. A load that reached no session in scope, or that a session refused (one
running an sbx too old to load a live rule), exits 1: the rule is not in force there. So does
a load whose scope is not known because the session registry could not be read: it loads
nothing rather than counting as one that reached no session.
Standard output names the sessions that took the rule, and where to see it; every session
that did not, and the config write that would persist the rule instead, is said on standard
error. It writes no file (so it never re-trusts the project) and dies with the
session. By default it scopes to the current project's session(s); `-a <app>` narrows to one
app, `--all` widens to every reachable session. The config-scope flags (`-l`/`-g`) do not apply
with `--session`; only a filtering posture runs the proxy, so a `shared`/`none` session has
nothing to load into. A `@<group>` is refused with `--session` (exit 2): a group is expanded from
the config at launch and the live overlay has no group vocabulary, so pass its concrete rules, or
add the group to the config without `--session`.

```sh
sbx net allow api.example.com --session          # for this project's live ask session(s)
sbx net allow api.example.com --session -a bot   # only app `bot`'s session(s)
sbx net deny ads.example.com --session --all     # every reachable session, this run only
sbx net allow api.example.com --session --for 1h # …and only for an hour
```

`--for <duration>` (`90s`, `10m`, `1h`) ends a `--session` rule before the session does. Each request
is judged as it comes, so the first one after that time is judged without the rule, on a connection
the rule let in too, and nothing has to run for it to end: what the session was started with decides
again, and a denied host the config allows is reached again. What the rule let through is not cut: a
raw tunnel (`tcp://`), a WebSocket or a long answer opened within the time runs on until one side ends
it. The time runs while the machine sleeps.

Given again for the same rule, the time asked last counts, sooner or later than the one before; a rule
already held until the session ends stays so, and the command says which sessions hold it that way.
[`sbx net rules --source session`](#sbx-net-rules) lists what is left. A session on an sbx that knows no
such time refuses the rule rather than hold it for good, and the command exits 1. Without `--session`,
with `mute`, or for a time of zero, `--for` is refused with exit code 2: a rule in a config file stays
until it is removed.

## sbx net unallow, undeny and unmute

```
sbx net unallow <rule> [-l|--local|-g|--global] [-a|--app <name>] [--session [--all]]
sbx net undeny <rule> [-l|--local|-g|--global] [-a|--app <name>] [--session [--all]]
sbx net unmute <rule> [-l|--local|-g|--global] [-a|--app <name>] [--session [--all]]
```

Each takes one rule back out of the config file it was written to, in the vocabulary it was
written in: `unallow` undoes [`allow`](#sbx-net-allow-and-deny), `undeny` undoes `deny`, and
`unmute` undoes [`mute`](#sbx-net-mute). The `<rule>` is an exact-string match, but for the spaces
around it, of what the file holds, and one a list holds twice is taken out whole.
[`rules`](#sbx-net-rules) lists the full form of a rule, `https://api.test` for `api.test`: a
removal that finds nothing under the name it was given says which entries of that list are for the
same destination, as they are written.

Same scope vocabulary and the same trust gate as the add verbs: editing the project
`.sbx.toml` re-trusts it, and only when something actually changed, while the global config
and an `-a <name>` app profile are trusted by location. Removing a rule that is not there is
a reported no-op rather than an error, so re-running a removal is safe. A project whose
path is not UTF-8 text can record no trust: an add is refused there before anything is
written, while a removal finds no config to edit or meets the gate, whose refusal names
`sbx config rm`, which edits the file without re-trusting it.

The **posture is left alone**. `allow` sets one because a rule written without a posture
decides nothing, while taking a rule out cannot leave that inert state behind. Removing the
last `allow` therefore leaves a closed posture with nothing allowed: the cage reaches nothing
beyond the built-in self-equip set, which is stricter than before, never looser.

An emptied list is **dropped** rather than left as `allow = []`:

```toml
# after `sbx net unallow api.example.com`, its only allow rule
[network]
mode = "deny"
```

That is the one visible difference from `sbx config rm network.allow <rule>`, which keeps the
empty list on purpose, to state that this layer closes nothing.

The table itself stays, even with nothing left in it. That is what remains where the rule stood
alone, as in the table `sbx net allow <rule> -a <app> -g` writes for an app with no network of its
own: a table with no `mode`, which
[replaces the one of the layer below](../configuration/network#what-a-table-does-not-inherit) all the same. The verb says
so, and gives the command that takes the table out:

```
sbx: note: /home/you/.config/sbx/apps/demo.toml: this `[network]` table holds nothing and still replaces the one below, so this app runs under `deny` with nothing of what is written there. To go back to that one: `sbx config unset network --app demo -g`
removed allow api.example.com from the app profile `demo` (/home/you/.config/sbx/apps/demo.toml)
```

It is left to you because going back to the layer below may open what this table closed.

**`undeny` is the one removal that widens what the cage can reach.** `unallow` can only take
a permission away; taking a deny out lets through whatever the rest of the policy already
said, which on a denylist posture is everything that host answers. Read the result back with
[`rules`](#sbx-net-rules) rather than assuming the host stayed closed.

`--session` takes the rule back from the running session(s) instead of a file: one loaded with
`--session`, or kept from an answer to a [pending request](#sbx-net-pending). It writes nothing, and
scopes to the current project as the add verbs do, `-a <app>` narrowing it and `--all` widening it.
The `<rule>` is written as [`sbx net rules --source session`](#sbx-net-rules) lists it, or as it was
given. The next request is decided without it, by what the session was started with and its other live
rules. What the rule let through is not cut: a raw tunnel (`tcp://`), a WebSocket or a long answer
opened by then runs on until one side ends it. After `unmute`, the refusals that follow are listed
again, and the ones muted by then stay behind [`sbx net logs --all`](#sbx-net-logs).

A session that was not holding the rule is a reported no-op, as it is for a file. The command exits 1
when it reached no session to ask, or when one refused, which an older sbx does: the rule then ends
with that session. It exits 2 when a session did not say what became of the rule, or did not confirm
it let go of it; running the command again is safe.

`sbx config rm network.allow <rule>` is the same removal through the generic
[config surface](config). For `[proc]` rule lists, prefer the dedicated
[`sbx proc unallow` / `undeny`](proc) verbs.

```sh
sbx net unallow api.example.com              # take a persisted allow back out
sbx net undeny tracker.example.com           # reopen what a deny rule closed
sbx net unmute play.googleapis.com -a agy -g # stop suppressing that refusal's log line
sbx net unallow api.example.com --session    # take a live allow back from this project's sessions
```

## sbx net mute

```
sbx net mute <rule> [-l|--local|-g|--global] [-a|--app <name>] [--session [--all]]
```

`mute` adds a [`[network] mute`](../networking/observability#muting-noisy-refusals-network-mute-selinux-dontaudit)
rule (SELinux `dontaudit`): a **denied** request matching it is still refused and still
counted in [`stats`](#sbx-net-stats), but its line is kept out of the default
[`sbx net logs`](#sbx-net-logs) (see it with `--all`). It is a log filter, never a verdict, it
cannot open egress. Same scope vocabulary as `allow`/`deny`: a config write needs an existing
filtering posture (nothing to suppress under `shared`/`none`) and re-trusts the project
config; the global config and `-a <name>` app profile are trusted by location. Take one back
out with [`unmute`](#sbx-net-unallow-undeny-and-unmute).

`--session` instead loads the mute into a **running** session's live overlay: it takes
effect immediately and dies with the session, exactly like `sbx net allow|deny --session`
(scope with `-a <app>`/`--all`). [`unmute --session`](#sbx-net-unallow-undeny-and-unmute) takes it
back before.

A mute quiets both surfaces a denied request reaches, its log line and its desktop
notification, but only for a `deny`. A security-guard `blocked` (a refused credential
leak, an SSRF target, a `host-mismatch`) is not a deny and no mute reaches it, which is
deliberate: a rule in the config must not be able to hide the guards. When it is such a
notification you want to stop seeing, the lever is [`[notify]`](../configuration/notify),
typically `[notify.events] network = "once"` or `sbx run --notify off` for one launch.

```sh
sbx net mute play.googleapis.com -a agy -g          # persist to the profile
sbx net mute play.googleapis.com --session -a agy   # quiet a running agy session now
```

## `sbx net pending`

```
sbx net pending [-a <app>] [--json]
sbx net pending allow|deny <id> [-a <app>] [--session [--for <duration>]] [--save [-l|-g]]
sbx net pending allow|deny --all [-a <app>] [--session] [--save [-l|-g]]
sbx net pending watch [-i|--interval <secs>] [-a|--app <name>]
```

Under `[network] mode = "ask"`, a request no rule decides parks until answered. With no
verb, lists what is parked (method, target, and id `<pid>.<seq>@<ticks>`, the tag naming the session incarnation the id
belongs to, so a later session given the same pid cannot apply the answer; an older session's
untagged `<pid>.<seq>` is still accepted; identical retries collapse to `×N`). A line ends with
[`gave up`](../networking/ask#the-workflow) once the program is seen to have stopped waiting,
`gave_up` of its `count` in `--json`.
`allow <id>`/`deny <id>` answer a request and its identical retries; `--all` drains; `--session`
remembers its host and port for the live session, whatever the method, or with `--for` for a time;
`--save` persists a rule that decides the same request in later launches;
`watch` redraws live. See
[Ask mode](../networking/ask). `watch` needs a terminal: in a pipe, use the one-shot
listing, with `--json` to script it. The listing names a session that does not answer in full and exits 1
([exit codes](../reference/exit-codes#a-listing-that-could-not-read-a-session-exits-1)); `watch` names it in its frame, for as long as it does not answer.
An answer by id or a drain that a session did not give in full names that session and exits 2,
since what it answered there is not known. On an answer by id, `-a <app>` asserts the session
belongs to that app: a session the registry records as another app is refused (exit 2), and a
registry that could not be read is warned about, except under `--save`, where it refuses (exit 1)
before anything is answered or saved. Without `-a`, an answer by id is given all the same, and its
`--save` is refused after it (exit 1): the registry says the project the session runs in and the app
whose rules it reads, which is where the rule goes. A drain that saves is refused before it answers.

## `sbx net stats`

```
sbx net stats [-a|--app <name>] [--reset] [--json]
```

Per destination host, how many requests this project's launches **allowed**, **denied**
(by a rule or an `ask` decision), or had **blocked** by a security guard (SSRF, an
outbound-secret tripwire, a host mismatch). A host let out for the first time in the last day
says so at the end of its row, and `--json` gives the date of each as `first_allowed`. Persist
after the session (owner-only);
recording is on by default (a trusted `[network] stats = false` disables it). A project
whose path is not UTF-8 text records none, and the command run there says so and exits 1.
A stat file that cannot be read, that does not say which project it counts for, or that `--reset`
cannot remove, is named on standard error beside the answer the others give, and the command exits
1. sbx leaves such a file as it is: delete it to do without what it counted. `--reset` does not combine with `--json`
(exit 2). See [Egress observability](../networking/observability).

## `sbx net logs`

```
sbx net logs [-a|--app <name>] [--host <h>] [--verdict <v>] [-n|--lines <N>]
             [--all] [--with-query] [--with-status] [--with-headers] [--with-body]
             [-f|--follow] [-i|--interval <secs>] [--json]
```

A chronological, per-request record of every egress decision a **running** session's
proxy made. **Live-only**: the log lives in the running session's memory, and once the session
exits this view has nothing left to read. A session that ran under
[`[observe] record`](../configuration/observe) kept its egress record on disk, and
[`sbx logs <id>`](logs) reads it back. A session that does not answer in full is named, and the
listing exits 1 ([exit codes](../reference/exit-codes#a-listing-that-could-not-read-a-session-exits-1)).
`sbx net log` is an accepted alias.

| Flag | What it does |
|---|---|
| `-a`, `--app <name>` | the sessions of one app profile; without it, every running session, whatever its project |
| `--host <h>` | only the events whose destination host is `<h>`, in any case |
| `--verdict <v>` | only `allow`, `deny`, `blocked`, `error` or `resolved` events. The last is a name the cage asked for rather than a decision, so it is the one value that selects questions instead of answers |
| `-n`, `--lines <N>` | the last `N` events of each session (the listing is chronological, so this is a tail) |
| `--all` | also show refusals a [`[network] mute`](../configuration/network) rule suppressed, tagged `muted`; they are counted in `stats` either way |
| `--with-query` | keep the URL query in the shown path. Dropped by default because a token can ride in one; what is shown is already redacted, the proxy masking configured secret values before an event enters the log, and a token the cage signed in with on the service it sent it to, even once newer tokens have replaced it |
| `--with-status` | add the upstream HTTP status the server answered, for a completed inspected request (`https` or `http`) only: an L4 (`tcp://`) splice, a refusal or an `error` shows `-`, having no HTTP response to read. Distinct from the verdict: an allowed request can still get a 404. Under `--follow`, an event whose response has not returned yet prints once without a status and again carrying it, tagged `update`, since a live tail cannot un-print a line |
| `--with-headers` | the request and response heads that actually crossed (needs `capture`) |
| `--with-body` | the leading bytes of each body as well (needs `capture = "bodies"`) |
| `-f`, `--follow` | tail the log instead of printing a snapshot. A session that ends waits for the follow's next read, at most two seconds, so what arrived since the last read still reaches it. A session that stops answering in full is named on standard error, once each time it stops, and asked again from where it was. A session that takes the PID of one that ended between two polls shows as that one ending, then is read from the start of its log. A session the opening listing could not read is held to `-n` when a poll first reads it |
| `-i <secs>` | the poll interval under `--follow` |
| `--json` | one JSON document, `{"logs": […], "evicted": […]}`, whose `evicted` counts, per session, the older events its log no longer holds; under `--follow`, one object per event (NDJSON). Each event carries `seq`, its number in its session; under `--follow`, each also carries `update`, `true` when it shows an event again, and one object `{"pid": …, "dropped": N}`, with neither key, counts the events its session let go of before the follow could show them: before the first read of that session, or between two polls |

The verdicts are a **superset** of the `stats` counters: `allow`, `deny` and `blocked` are the
three `stats` records, and two more are the log's alone. `error` is a request allowed but which did
not complete (a DNS failure, an unreachable upstream, a rejected certificate), and `resolved` is a
name the cage asked for. Neither is a policy verdict, so a log's lines do not reconcile with
`sbx net stats` totals, deliberately.

`--with-headers` / `--with-body` show what actually crossed (request and response
heads, then the leading bytes of each body), for a session launched with
[`[network] capture`](../networking/observability#seeing-the-traffic-network-capture)
on. Secrets are masked and an sbx-injected credential is named, never valued. See
[Egress observability](../networking/observability).

A `!` line under an event reports a configured secret **seen crossing that exchange's
WebSocket**, by name and direction. It needs no flag, and it is a report rather than a
verdict: an open tunnel is relayed byte-exact, so nothing was blocked or masked. Under
`--follow`, a secret that crosses after the tunnel's line was printed shows that line again,
tagged `update`, with the report under it. See
[Redaction](../secrets/redaction#the-third-tripwire-a-websocket-is-watched-not-filtered).
The same line reports an allowed [`http://`](../networking/rules#cleartext-http-http) request that
carried a credential of the cage's own, which anyone on the way to the host can read; under
`--json`, the `reason` of that event is `credential-in-clear`.

## `sbx net live`

```
sbx net live [-a|--app <name>] [-i|--interval <secs>] [--json]
```

A live view of the egress tunnels **currently open**: one line per flow: destination
`host:port`, the transport (`https` inspected TLS, `http` inspected cleartext, `tcp` raw L4
splice), how long it has been open, and the bytes each way (`↑` client→upstream, `↓`
upstream→client): grouped by session and redrawn in place like `top`. This is the *open
connections*, distinct from [`logs`](#sbx-net-logs) (the *history of decided requests*).

Because each inspected request is a flow of its own, from its decision to the end of its
response, short API calls flash by in under a second, even down a tunnel that carries many of
them; the durable rows are raw `tcp://` tunnels (SSH, a database wire),
WebSockets, and large L7 transfers in progress. Byte counts are application bytes on an
inspected `https`/`http` flow, encrypted bytes on a raw `tcp` splice. The redraw needs a
terminal; `--json` emits one snapshot object per tick (NDJSON) for a pipe. Only a filtering
posture (`deny`/`allow`/`ask`) runs a proxy, so only those sessions have flows. A session that
does not answer in full is named in the frame, under its own header, for as long as it does not
answer, so it is not read as one with nothing open. Each `--json` snapshot carries `flows` and
`unanswered`, the sessions that did not answer, each as a `pid` and an `error`, empty when every
session answered. See [Egress observability](../networking/observability).

## Examples

### Build an allowlist from nothing

A cage nobody configured already refuses every host outside the built-in set. The
first `allow` writes that posture down, `mode = "deny"`, with the rule:

```sh
sbx net allow api.example.com          # sets mode = "deny", with this rule
sbx net allow '*.example.com'          # a subdomain wildcard
sbx net allow '{GET,HEAD} https://docs.example.com'   # read-only, verb-scoped
sbx net allow tcp://db.example.com:5432               # a raw L4 tunnel, not inspected
sbx net rules                          # what the launch would actually enforce
sbx test net https://api.example.com/v1/users         # try one URL against it
```

Scope the write where the rule belongs:

```sh
sbx net allow api.example.com              # the project .sbx.toml (default), re-trusting it
sbx net allow api.example.com -g           # the global config, for every project
sbx net allow api.example.com -a codex     # app `codex` in this project
sbx net allow api.example.com -a codex -g  # app `codex`'s profile, for every project
```

### Inspect the effective policy

```sh
sbx net rules                          # by source, groups shown as one @<name> row
sbx net rules --expand                 # …with every group unfolded to its hosts
sbx net rules --filter github          # only rules mentioning github (implies --expand)
sbx net rules --source builtin         # just the always-allowed self-equip set
sbx net rules --source session         # what was loaded live, with --session
sbx net rules -a codex                 # what `sbx app run codex` would launch with
sbx net rules --json | jq -r '.rules[] | "\(.source)\t\(.kind)\t\(.rule)"'
```

`rules` is the answer to "did my rule survive the trust gate": an untrusted project's
rules are dropped, and they are simply absent from this listing.

### Watch a running session

```sh
sbx net live                           # open tunnels, redrawn like `top`
sbx net logs -f                        # every decision as it is made
sbx net logs --verdict deny -n 20      # the last 20 refusals
sbx net logs --host api.example.com --with-status
sbx net logs --all                     # …including what a `mute` rule suppressed
sbx net logs --with-headers --with-body   # what actually crossed (needs [network] capture)
```

`logs` is live: once the session exits it has nothing left to read, and a session that ran
under [`[observe] record`](../configuration/observe) is read back with [`sbx logs <id>`](logs).
`stats` is the durable counterpart:

```sh
sbx net stats                          # per-host allow / deny / blocked, after the fact
sbx net stats -a codex                 # one app's sessions
sbx net stats --json | jq -r '.stats[] | select(.blocked>0) | .host'   # what a guard stopped
sbx net stats --reset                  # clear the recorded counters
```

A `blocked` count is not a policy refusal but a guard or a ceiling of the proxy's: SSRF, the
outbound-secret tripwire, a domain-fronting host mismatch, a destination or a credential held for
other programs, a signer that refused, or a limit reached (connections, raw tunnels, request bodies).
It is the column worth looking at first, and `sbx net logs` names which one it was.

### Answer an `ask` session

```sh
sbx net pending                        # what is parked, by id <pid>.<seq>@<ticks>
sbx net pending watch                  # …redrawn live, in a second terminal
sbx net pending allow 1234.1           # let this one request through
sbx net pending allow 1234.1 --session # …and its host and port, for this session
sbx net pending allow 1234.1 --session --for 1h   # …or for an hour of it
sbx net pending allow 1234.1 --save    # …or for later launches, as a rule in the project config
sbx net pending deny --all             # drain everything with a refusal
```

### Decide a host without waiting for it to park

```sh
sbx net allow api.example.com --session         # this project's live session(s), immediately
sbx net deny ads.example.com --session --all    # every reachable session, this run only
sbx net allow api.example.com --session --for 1h   # …for an hour, whatever the session lasts
```

A `--session` rule writes no file, so it never re-trusts the project, and it dies with
the session, or when its `--for` time is over. It works on an allowlist or denylist session too, not only `ask`.

### Quiet a noisy refusal

```sh
sbx net mute play.googleapis.com -a agy -g        # persist it to the app profile
sbx net mute play.googleapis.com --session -a agy # quiet a running session now
sbx net logs --all                                # the muted lines are still there, tagged
sbx net unmute play.googleapis.com -a agy -g      # undo the persisted rule
```

A mute is a log filter, never a verdict: the request stays refused and still counts in
`stats`.

### Share a set of hosts across apps

```sh
sbx net groups                         # every group and its entry count
sbx net groups ci                      # what @ci expands to
sbx net allow @ci -a codex             # reference it from an app
sbx net groups export ci -o ci.toml    # move it to another machine
sbx net groups import ci.toml          # …file it under net-groups/ci.toml there
sbx net groups rm ci                   # remove it, and say what still names @ci
```

Groups are global-only, which is why this verb has no scope flag.

---
description: "The park-and-confirm posture: a request waits while you decide, and the answer can be remembered."
---

# Ask mode

`ask` is the **park-and-confirm** [egress posture](modes#ask). It is the
discovery mode: run an agent and decide, in real time from another terminal, what it
may reach, allowing or denying each new destination as it comes up, and optionally
remembering the answer.

```toml
[network]
mode  = "ask"
allow = ["{*} api.anthropic.com"] # never asked: always allowed, whatever the verb
deny  = ["telemetry.example.com"] # never asked: always denied
# everything else parks until you answer
```

Without the `{*}`, an app's rule covers `GET` and `HEAD` only, since an app
[reads by default](modes#default_methods-apps-only), and a `POST` to that host parks.

Under `ask`, a request whose destination matches an `allow` rule auto-passes and one
matching a `deny` rule auto-fails: exactly as under `deny`/`allow` mode. Any
**undecided** request (matching neither list, and not a
[built-in self-equip host](modes#the-built-in-self-equip-set)) **parks**: it
blocks inside the cage while it waits for your live decision.

Only the session's own requests park. A [task](../configuration/task) reaches what its
declaration names and nothing else, and the commands that
[build an image](../configuration/distro) are refused what no rule names: put the hosts they
need in `allow`.

---

## The workflow

1. **A request parks.** The in-cage tool's connection blocks. By default a stderr
   **park notice** is printed announcing the parked request and its id (silence
   it with `ask_notice = false`), and a [desktop notification](../configuration/notify#what-waits-for-your-answer)
   says which host waits.

2. **List what is parked**: from any other terminal:

   ```bash
   sbx net pending
   ```

   This lists every request parked across every live `ask`-mode session, each with its
   method and target and a `<pid>.<seq>@<ticks>` id (the PID is the one
   [`sbx session ls`](../housekeeping/sessions) shows). The trailing tag names which
   incarnation of that PID parked the request, so a verdict cannot be applied by a
   later session the kernel happened to give the same number: copy the id as the
   listing prints it. A session that cannot read its own start time prints ids without
   the tag, and refuses a tagged one, which can only come from another session.

   Identical retries, the same method on the same URL, collapse to a single `×N` line, so
   a tool that retries does not flood the list. Add `--json` for scripts, `-a <app>` to
   scope to one app's session(s).

3. **Answer it:**

   ```bash
   sbx net pending allow 12345.7@9657137   # let this request proceed
   sbx net pending deny 12345.7@9657137    # refuse it (the cage gets a 403)
   ```

   The id addresses one request of one live session. Answering unblocks it **and every
   identical retry** at once; the same URL asked for with another method is a line of its
   own, which stays parked. A denial reaches the cage as a `403` whose reason category is
   `asked-denied`, and that is the token [`sbx net logs`](observability) records for it:
   the same one stands for an explicit deny, an `ask_timeout` that ran out, and a park
   refused because the pending queue was full, since all three are the same answer to the
   caller.

4. **Optionally remember or persist the answer** (see below).

The tool sees the network appear (or a 403) the instant you answer. If it gave up first, on a
timeout of its own, its line stays listed until you answer it or `ask_timeout` runs out, and an
answer for that request alone comes too late: add `--session`, so that the retry passes. The line
then ends with `gave up`, or with how many of its retries did. That is seen within a second of a
`POST`, and minutes later of a request that is safe to repeat, as a `GET` is, so a line without the
words does not promise that something still waits. A full queue denies those that gave up first, to
make room.

A request nobody waits for any more is not sent when you allow it, so a `POST` the tool tried three
times takes effect once at most: [`sbx net logs`](observability) records the others as
`asked-abandoned`. One that is safe to repeat may still be sent, and so may one whose body is large.
A tool that closes its sending side once its request is written, and goes on reading, looks like one
that gave up: its `POST` is answered with a `403` even when you allow it, and a rule is what lets it
through.

The **Requests** page of the [web console](../cli/web#requests) lists the same requests and
answers them, for once, for the session or [for good](../cli/web#always).

---

## Watching live

To watch parked requests appear as an agent triggers them, without re-running
`sbx net pending`:

```bash
sbx net pending watch                            # redraw every 2 seconds
sbx net pending watch -i 5                       # every 5 seconds
sbx net pending watch -a claude                  # one app's sessions
```

`watch` polls the same live control sockets and redraws the listing in place
(top-style, your scrollback is preserved), so a newly-parked request shows up on
the next refresh. Answer it from another shell with `sbx net pending allow|deny
<id>`; the watch picks up the change on the next tick. Ctrl-C quits. `watch` needs a
terminal, for a pipe or a script, use the one-shot listing with `--json`.

---

## Remembering vs persisting an answer

By default an answer decides just that one parked request (and its identical
retries). These flags make an answer stick further:

| Flag | Effect | Scope |
|---|---|---|
| *(none)* | decides this request now | the parked request only |
| `--session` | also remembers the `host:port` for the **live session**, so it is not re-asked | until this session exits |
| `--session --for <duration>` | remembers it the same way, for that long (`90s`, `10m`, `1h`): the request is asked again after it | until the time is over, or this session exits |
| `--save` | also **persists a rule** (an allow or deny) to config, so the same request is decided in later launches | permanent |

```bash
sbx net pending allow 12345.7@9657137 --session  # don't ask again this session
sbx net pending allow 12345.7@9657137 --session --for 1h   # …nor for an hour, then ask again
sbx net pending allow 12345.7@9657137 --save     # write an allow rule (project config)
sbx net pending allow 12345.7@9657137 --save -g  # write it to the global config
sbx net pending deny 12345.7@9657137 --session   # remember as denied for the session
```

A remembered or saved answer names the **host and port**, not the method you read on the line:
allowing a parked `GET` that way admits the next `POST` as well. An [app](../apps/) differs for a
saved allow, since it reads a rule with no method as its
[`default_methods`](modes#default_methods-apps-only): the rule saved for a method they leave out is
`{*} <host>`, which covers every method, and the one saved for a method they hold is the host alone.

The rule goes to the `[network]` that the launches of the session read: under
`[app.<name>.network]` when it runs an app that has a `[network]` of its own, and to the config's own
`[network]` otherwise. `-a <app>` puts it under that app in any case. When the rule still does not
decide the request in later launches, a warning names the [`sbx test net`](../cli/test) command that
says what does. That is so when a `deny` stands over it, or when a rule is saved with `-g` for a
project whose config has a `[network]` of its own.

To choose the methods, answer the request without a flag and write the
[rule](rules#method-scoping) yourself, for the session or for good:

```bash
sbx net allow "{GET} api.example.com" --session
```

A WebSocket upgrade never waits for an answer: without a rule that names `WS` it is refused at
once. `sbx net allow "{WS} api.example.com" --session` opens it for the live session.

A cleartext `http://` request never waits either, nor does one to a host you designated
[`http2`](../configuration/network#http2-and-grpc) (`http2-ask-unsupported`): both are refused at
once, and each needs an `allow` rule.

`--for` ends what is remembered, not what it let through: a tunnel, a WebSocket or a long answer
opened within the time runs on. It is for one request by its id, so it does not go with `--all`, nor
with `--save`, which keeps a rule. A session on an older sbx remembers nothing for a time: it answers
that one request, and the command says so.

`--session` and `--save` combine. With `--session`, the destination is remembered
**before** the request is freed, so a client that retries at once is decided by the rule
rather than asked again. If the session's proxy does not confirm the rule, nothing is
answered (exit code 2) and the request stays parked; run the command again. If the
request times out while its rule is being confirmed, the rule is still remembered, and
the command says the request was no longer waiting. The unblock **sticks even if a save
fails** (the network decision is not held hostage to a config write). A `--save` to the
project config **re-trusts** it (a save must find the file absent or already trusted
first); the global config is trusted by location. A project that has no `[network]` of
its own is given one in `deny` mode, which the save says, and which replaces the global
one: where that one asks, the next launches of the project refuse what no rule names. A
project whose path is not UTF-8 text can record no trust, so its `--save --local` is
refused with exit code 1, and `--all --save --local` refuses before it answers anything.
A saved rule is scoped to a host and port; the id addresses one request of one live
session.

The project config is the one of the session you answer, as the session registry records it, and
not that of the directory you run the command in. When the two differ, the line that reports the
save names the file, and the commands a refused save recommends name it too.

The request is gone from the session once it is answered, so running the same command again saves
nothing. A save that fails says what to repair, then names the
[`sbx net allow|deny`](../cli/net) command that writes the rule; `--all --save` stops at the first
rule a `[network]` does not take, names each one left to write there, and goes on with those of the
other apps.

A saved rule goes through the same grammar as one you type at
[`sbx net allow`](rules): a host [no rule can name](rules#exact-host) is saved as a pattern, and
a destination no rule can be written for is refused, with
exit code 2 and nothing written, rather than saved as an entry the next launch would
drop. The request stays answered either way.

The persisted rules a session remembered from `--session` answers are visible with
[`sbx net rules --source session`](observability).

---

## Deciding a host *before* it parks (and outside `ask`)

`sbx net pending allow|deny <id> --session` reacts to a request that **already** parked.
To pre-decide a host you know is coming, without editing your config, load a rule into
the live session's overlay ahead of time:

```bash
sbx net allow api.example.com --session          # this project's live session(s)
sbx net allow api.example.com --session -a bot   # only app `bot`'s session(s)
sbx net deny ads.example.com --session --all     # every reachable session, this run only
```

The proxy folds the overlay into its effective policy, so this works on **any** filtering
posture, not just `ask`. On an **allowlist** agent (the common case for a running
[`sbx app`](../cli/app)), `sbx net allow <host> --session` opens a host the allowlist
omits, and `sbx net deny <host> --session` cuts one it permits (deny wins), all without
relaunching. It writes no file and dies with the session, or sooner with `--for 1h` or once
[`sbx net unallow --session`](../cli/net#sbx-net-unallow-undeny-and-unmute) takes it back. See
[`sbx net allow`/`deny`](../cli/net#sbx-net-allow-and-deny).

---

## Draining in bulk

`--all` answers every parked request at once instead of one id:

```bash
sbx net pending allow --all                      # allow everything parked, every session
sbx net pending deny --all                       # deny everything parked
sbx net pending allow --all -a claude            # only one app's sessions
sbx net pending allow --all --session            # …and remember each for its session
```

`--all` is a **point-in-time** bulk answer: a request that parks *after* the drain
still waits. It reports per session, so a cross-agent grant is visible. With
`--session`, a session's rules are sent to its proxy as one change, which it confirms
whole or not at all; a session whose proxy does not confirm them is named, nothing is
answered there, and the command exits with code 2.

`--all` composes with `--save`, with a deliberate safety rule about scope:

- `--all --save` (default `--local`) drains only the **current project's** sessions
  and saves to the **project** config: never machine-wide, so one
  project's requests can never leak into another's config. A `--local` save
  pre-flights the trust gate before the (irreversible) drain.
- `--all --save --global` drains across sessions and saves to the global config.

A drain saves for each request the rule its answer by id would save, in the same `[network]`, and
each rule once. A session on an older sbx says the host of a request and not its port or method:
its rule names the host alone, which covers port 443 and, in an app, its `default_methods`, and the
command says so. For a request outside that, write the rule with `sbx net allow`.

---

## Tuning `ask` (table fields)

Both are inert outside `ask` mode:

```toml
[network]
mode         = "ask"
ask_timeout  = "90s"    # a parked request times out to a deny after this long
ask_notice   = false    # silence the inline stderr park alert
```

- **`ask_timeout`**, a duration (`"90s"`, `"5m"`, …) bounding how long a parked
  request waits before it times out to a **deny**. Absent, or `"0"`, means wait indefinitely
  until answered. Useful when an agent runs unattended and you do not want it wedged
  forever on an unanswered park.
- **`ask_notice`**, `true` by default. When a request parks, a notice is printed to
  the launch's stderr. Set `false` to silence that inline alert; the request still
  parks (answer it with `sbx net pending`): you have just chosen to watch via
  `sbx net pending watch` instead of inline notices. The desktop notification is not its
  concern: the lever for that one is
  [`[notify.events] ask`](../configuration/notify#what-waits-for-your-answer).

Both are [trusted-only](modes#security-gated), and neither is inherited by a `[network]` table that
replaces the layer below: restate them there, or they go back to their defaults (see [what a table
does not inherit](../configuration/network#what-a-table-does-not-inherit)).

---

## See also

- [Network modes](modes#ask): where `ask` sits among the five postures.
- [Rule grammar](rules): what `allow`/`deny` entries decide *before* a request
  reaches the park.
- [Egress observability](observability): `sbx net rules --source session` (the rules a
  session remembered), `sbx net logs` (watch every decision live).
- [`sbx net pending` CLI reference](../cli/net)
- [The trust gate](../concepts/trust): what `--save` re-trusts.

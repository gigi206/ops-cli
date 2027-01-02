---
description: "One session's feeds in a single column of time, including the two plugin feeds."
---

# `sbx logs`

```
sbx logs [<id>] [--feed <a,b,...>] [-n|--lines <N>] [-f|--follow] [--json]
```

One session's **seven feeds in one column of time**: what it execs, where it goes, what it
writes, what it asked your keys to sign, what its plugins decided and formed, and the declared
operations it invoked. `sbx log` is an accepted alias. At most one session id: a second one
is refused (usage, exit 2).

Most feeds are also readable on their own, and those views show more of their own detail. This one
answers the question none of them can on its own: **what happened in what order**. It is also the
only reader for the two plugin feeds, `broker` and `signer`.

See also: [The feeds of a session](../concepts/observability#the-feeds) · [`sbx proc`](proc) ·
[`sbx net`](net) · [`sbx fs`](fs) · [`sbx ssh-agent`](ssh-agent) · [`sbx task`](task) ·
[`[observe]`](../configuration/observe).

A session that has **ended** is read too, when it ran under
[`[observe] record`](../configuration/observe): its events are on disk instead of in the
supervisor's memory. All seven feeds answer from their records, and the header names any that has
none. With none of this project's sessions live, the ones it recorded are listed so one can be
named.

The [web console](web#activity) shows the same feeds, of a running session as they come and of one
that has ended.

## What it shows

```
$ sbx logs
feeds — session 4019373 [demo-app] ~/dev/demo-app
  recording: proc, net, fs
  ssh: no ssh-agent broker — this config has no `[ssh_agent] allow`, or its launch said why none stands
  broker: no broker plugin — this config has no `[broker.<name>]`
  signer: no signer plugin — no credential in this config declares `sign`
  task: no declared operations — this config has no `[task]`
  12:04:31  proc  observe   curl -s https://api.example.com
  12:04:31  net   deny      api.example.com:443  (denied-default)
  12:04:32  fs    write     ./retry.sh
  12:04:33  proc  observe   sh ./retry.sh
```

| Column | Meaning |
|---|---|
| time | local time of day of when the event happened |
| feed | which feed saw it: `proc`, `signer`, `net`, `fs`, `ssh`, `broker`, `task` |
| token | that feed's own verdict or kind, unchanged |
| subject | that feed's own free-text field: a command, a host, a path, a key, an operation |

The tokens are each feed's own, not a vocabulary invented here:

| Feed | Tokens |
|---|---|
| `proc` | `allow`, `deny`, `ask` under enforcement, and `absent` for a refused exec of a file that was not there (one per `PATH` entry a name lookup passes through); `observe` for the poll observer, which records what ran rather than a decision |
| `net` | `allow`, `deny`, `blocked`, `error`; `resolved` for a name the cage asked the transparent-capture tap for, which is a question rather than a decision; `secret` for a [configured secret seen crossing a WebSocket](../networking/observability#a-secret-crossing-a-websocket), or for [a credential the destination refused](../networking/observability#a-credential-that-was-refused) and sbx could not renew |
| `fs` | `write`, `create`, `remove`, `rename` |
| `ssh` | `list`, `sign`, `refuse` |
| `broker` | `forward`, `answer`, `refuse`, `withhold`: what `sbx` observed, with the plugin's own reason appended; a `withhold` was sent to the host resource and its answer kept from the cage, a `refuse` was never sent, except for [an answer stopped on its way into the cage](../configuration/broker#the-honest-limits) |
| `signer` | `sign`, `refuse`: what `sbx` observed of one request's credential, with the plugin's own account appended |
| `task` | `exit=<n>`, `refused`, or `cut` when the session ended before the invocation did |

A `net` line ends with what is known by then of what followed the decision: the HTTP status the
upstream answered, and, where a launch asks who holds a connection, `by` and the program. A `secret`
line that tells a crossing names the credential and which way it went, never its value, and nothing
was blocked or masked. A `secret` line carries the time of its request, the one that opened the
WebSocket for a crossing. Under `--follow`, as in the web console, what it tells has no line of its
own when it comes after the line of that request was shown, unless the request has left the live log
since: [`sbx net logs --follow`](net#sbx-net-logs) shows it as it comes, and a finished session's
record holds them all.

The address on a `net` line stops at its query: the `?` and what follows it are left out, in text,
in `--json` and in the web console's journal, because a token can ride in one.
[`sbx net logs --with-query`](net#sbx-net-logs) shows it while the session runs. The record of a
finished session keeps it on disk. In the console, the buttons of a line show the whole address,
which the rules are read against, since a `re:` rule may match the query. The rule they offer
names the destination alone.

### The two plugin feeds

`broker` and `signer` carry text a plugin wrote, and they are framed so that what `sbx` observed
comes first and what the plugin claimed follows it. A plugin cannot make a refusal read as a
success by choosing its words, and on the `signer` feed the whole line is scrubbed before it is
recorded, as [`sbx net logs`](net#sbx-net-logs) scrubs the path it shows: of every credential the
launch declared, and of a token the cage signed in with on the service the request goes to, even
once newer tokens have replaced it:

```
$ sbx logs 4019373 --feed signer
feeds — session 4019373 [demo-app] ~/dev/demo-app
  recording: signer
  12:04:31  signer  sign      demo-sigv4: PUT s3.example.com/bucket/key set Authorization, X-Amz-Date — us-east-1 s3
  12:05:02  signer  refuse    demo-sigv4: GET s3.example.com/bucket — the plugin refused to sign: no credentials for that region
```

A `sign` line names the signer, the request it formed a credential for, and the header names it
put on it. The values are never shown. A request too long for the line is shortened with `…` at
its end, so the header names, the plugin's own account and a refusal's reason keep their place
after it. One record holds the whole session: a credential a
[declared operation](../configuration/task) signs in its own ephemeral cage lands here too, beside
what the agent's own requests carried. A `refuse` line is the request that was **not sent**: a
credential that could not be formed refuses the request rather than letting it leave unsigned, and
[`sbx net logs`](net#sbx-net-logs) records the same request as `blocked (signer-refused)`.

## A feed that is not recording says so

The lines above the events are the point of this view. A feed nothing stood up and a feed with
nothing to say both come back empty, and only that line tells them apart. `--json` does not write
these lines. What would make its rows read as more than they are is said on standard error instead:
a finished session's record that [stops before the session
does](../configuration/observe#why-it-is-off-by-default), a PID that names more than one recorded
session, what a feed [could not see](fs#scope) of the session, and a feed `--feed` asked for that is
not recording. Any other feed that is not recording is not named there; read the view once without
`--json` to know which feeds answered.

Most sessions record two or three. Each feed needs something to have been decided at launch:

| Feed | Needs |
|---|---|
| `proc` | observation on: [`sbx run --observe`](run#observing-a-run---observe), or a [`[proc] mode`](../configuration/proc) of `observe`, `enforce` or `ask`, or an [`[fs] scan`](../configuration/fs#scan-closing-a-file-by-what-it-holds) |
| `fs` | observation on: [`sbx run --observe`](run#observing-a-run---observe) |
| `net` | a filtering [`[network] mode`](../configuration/network) (`deny`, `allow` or `ask`) |
| `ssh` | an [`[ssh_agent] allow`](../configuration/ssh-agent) grant |
| `broker` | a [`[broker.<name>]`](../configuration/broker) table in this config |
| `signer` | a [credential](../configuration/secret) declaring `sign = "<plugin>"`, in this config or in a [task](../configuration/task)'s own |
| `task` | a [`[task]`](../configuration/task) table declaring operations |

If none of them is recording, the command says so and exits non-zero rather than printing an empty
view that would read as a quiet session.

A feed whose answer does not arrive in full is named as such, and none of its events are shown,
since part of a record would pass for all of it. That covers an answer that stops before the `ok`
that closes every whole one, a session that closes the connection without reading the request (what
it does to a reader it refuses, at its connection ceiling or its peer check), one that answers the
read with a refusal (an `err …` line, named in the session's own words), and one that does not
answer in time. Under `--follow`, a later read that does not arrive in full moves nothing: the feed
is asked again from where it was, so no event is skipped, and it is named on standard error when it
stops answering, once for each run of such reads rather than on every poll. `sbx proc logs`, `sbx
fs logs` and `sbx ssh-agent logs` hold to the same rule; `sbx net logs` names a session whose answer
did not arrive in full and exits 1, and its `--follow` names it each time it stops answering and
asks again from the same cursor.

A lens keeps a bounded number of events in memory, and says when it no longer holds all of them:
the first read and each `--follow` poll give the number of earlier events that were evicted, in the
view or, under `--json`, on standard error. The same holds for `sbx proc logs`, `sbx fs logs` and
`sbx ssh-agent logs`. A sandbox can have as many refusals as it asks for, so in the `ssh`, `broker`
and `signer` feeds they give way first, with the `list` and `answer` lines: what was signed or sent
is evicted only once it fills more than half of its feed.
[`[observe] record`](../configuration/observe) keeps what the ring lets go of, up to the size it
stops at.

At the first read, a feed that did not answer in full while another feed answered is named on
standard error and in the header, which `--json` does not write, and the view exits
[1](../reference/exit-codes#a-listing-that-could-not-read-a-session-exits-1): its rows are not all
of the session's. `--follow` asks that feed again from the start of its ring instead, shows its
events once a poll gets them whole, and exits 0. A view where no feed answered in full at
the first read refuses with exit 2, with or without `--follow`, and so do `sbx proc logs`, `sbx fs
logs` and `sbx ssh-agent logs` when their one feed did not.

Once a finished session is found, a record of it that is there and cannot be read is not a lens
that did not run: it is named with its path and what failed, on standard error, and the view exits
1. Beside a feed whose events are shown, those are shown and the header names the one that cannot
be read; with nothing else to show, the view shows nothing. A session is found by a record whose
`project=` header names this project, so one whose only record cannot be opened, or has a header
that cannot be read, is not found at all. `sbx proc logs`, `sbx fs logs` and `sbx ssh-agent logs`
show their one record alone, and name one they cannot read the same way when another feed's record
places the session in this project.

## Ordering

Rows are ordered by when each event **happened**, not by when it was recorded. That distinction
only bites in one place, and it is the reason a task invocation carries two stamps: an invocation's
record is written when it **ends**, so filing it there would put a slow operation after everything
that ran while it was still going. `sbx logs` places it where it **began**.

Two events that share a millisecond keep feed order, which puts what the agent reached for before
what was decided about it. That is why `signer` sits ahead of `net`: a request's credential is
formed before its verdict is recorded, so the pair reads as cause then effect even when both land
in the same millisecond.

## Flags

```
sbx logs 4019373 --feed net,proc     # only those two feeds
sbx logs -n 50                       # the last 50 events across all feeds
sbx logs -f                          # follow until the last feed ends
sbx logs --json | jq 'select(.feed == "net")'
```

`--feed` takes a comma-separated list. A name no feed answers to is an error, not a silently
narrower view: reading absence as quiet is exactly the failure this command exists to prevent.

`--follow` polls every live feed past its own cursor and returns when the last one ends. A feed
ends when its socket is gone, which is its session ending; one that is reached and does not answer
in full is asked again. The feeds are independent, so one ending is not the session ending.

`--json` emits one object per line (NDJSON), each with a `feed` field:

```json
{"session_pid":4019373,"at_epoch_ms":1786539871204,"feed":"net","token":"deny","subject":"api.example.com:443  (denied-default)"}
```

## What this is not

`sbx logs` is not [`sbx session logs`](session#logs). That one reads the agent's own stdout and
stderr, held on disk for a detached session. This one reads what **sbx observed** about the agent,
which lives in the supervisor's memory and is gone when the session exits, unless the session ran
under [`[observe] record`](../configuration/observe).

> **Note.** If a run needs a durable record of what it did, launch it under
> [`[observe] record`](../configuration/observe), or pipe `sbx logs --json` to a file while it
> runs. `sbx logs` itself writes nothing to disk.

Host-side and read-only. It stands nothing up, and reaches the same owner-only control sockets the
per-feed verbs use. None of those is ever bound into the cage, so what is recorded here is out of
reach of what is being recorded.

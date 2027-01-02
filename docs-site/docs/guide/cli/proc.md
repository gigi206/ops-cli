---
description: "Observe, and under `[proc]` enforcement block, what a running sandbox executes inside its cage."
---

# `sbx proc`

```
sbx proc ls [<id>] [--json]
sbx proc live [<id>] [-i|--interval <secs>] [--json]
sbx proc logs [<id>] [-n|--lines <N>] [-f|--follow] [--json]
sbx proc pending [-a|--app <name>] [--json]
sbx proc pending allow <id> [-a|--app <name>] [--session [--for <duration>]] [--save [-l|-g]]
sbx proc pending deny <id> [-a|--app <name>] [--session [--for <duration>]] [--save [-l|-g]]
sbx proc allow <rule> [-l|--local|-g|--global] [-a|--app <name>] [--session [--for <duration>] [--all]]
sbx proc deny <rule> [-l|--local|-g|--global] [-a|--app <name>] [--session [--for <duration>] [--all]]
sbx proc unallow <rule> [-l|--local|-g|--global] [-a|--app <name>] [--session [--all]]
sbx proc undeny <rule> [-l|--local|-g|--global] [-a|--app <name>] [--session [--all]]
sbx proc rules [-a <app>] [--all] [--json]
```

Observe, and, under [`[proc]`](../configuration/proc) enforcement, **block**, what a running
sandbox is doing **inside its cage**, the process/exec sibling of [`sbx net`](net). `sbx proc ls`
snapshots a session's **process tree** (the programs the agent has spawned) and `sbx proc live`
watches it redraw in real time, both always available, reading `/proc` with no privilege and no
cooperation from the cage, launching nothing. `sbx proc logs` is the **exec-event feed**: the
processes the agent spawns, in order, each with its enforcement verdict when the session is
enforcing. `sbx proc pending` lists, and decides, the `execve`s an `ask`-mode session has parked.
`sbx proc allow`/`deny` persist an exec rule to a config file's [`[proc]`](../configuration/proc)
list, or load it into a running session, and `sbx proc unallow`/`undeny` take one back out of either:
the sibling of [`sbx net allow`/`deny`](net).

To set the posture for a **single launch** without editing a config, use the one-shot
[`--proc <mode>` / `SBX_PROC`](../configuration/overrides) override: e.g. `sbx run --proc off`
disables a trusted project's enforcement for one run, and a `--config` blob's `[proc]` table carries
one-shot allow/deny lists.

See also: [The feeds of a session](../concepts/observability#the-feeds) · [`sbx fs`](fs) (the file-write sibling) · [`sbx net`](net) · [`sbx session`](session).

## `ls`

```
sbx proc ls [<id>] [--json]
```

Snapshot the process tree of a running session. The launcher process (or bubblewrap itself
on the [`sbx run`](run) exec path) is the root, and every process the agent spawned is one of
its descendants in host pid-space, so a plain `/proc` walk from that root shows the whole tree.
`sbx proc list` is an accepted alias.

| Operand / option | Meaning |
|---|---|
| `<id>` | the NAME or the PID [`sbx session ls`](session) shows, of any project; omit it when this project has one live session |
| `--json` | emit the tree as JSON instead of the indented view |

With no `<id>` this project's sole live session is used; if several are live, they are listed so
you can name one by its PID. A PID names a session of any project, which is why
[`sbx session ls`](session) lists them all.

```sh
sbx session ls                 # find the id
sbx proc ls 12345
# process tree — session 12345 [app:claude-code] /home/me/web
#   12345  bwrap --unshare-all …
#     12346  node /nix/store/…/claude
#       12400  rg --json TODO src/
#       12511  git commit -m "…"

sbx proc ls                    # only one session live → no id needed
sbx proc ls --json 12345 | jq .tree   # machine-readable
```

The view stops at **256 levels deep**, and says so on a last line when it does, with the number
of processes it is not showing (`--json` carries the same number as `deeper`, `0` for any real
tree). A process tree is as deep as the chain of `fork`s that made it, and the cage chooses that
chain: a depth in the thousands is a way to make the walk that reads it run out of stack, which
would turn a command you run into something the session you are watching can end. No real tree
comes near the ceiling: a shell running `make` running `cc` running `ld` is under ten.

A command longer than 120 characters is cut, and ends in `…`. `--json` keeps it whole, unless the
long ones of the machine take more than 16 MiB together: `cut` is then `true` beside the `args` of
a process that has more of them than it lists.

Reading `/proc` needs **no privilege**: unlike kernel-tracing observability it requires no
`CAP_BPF` or root. `ls` is a **snapshot**; for a continuously updating view use
[`live`](#live). The pids shown are host-side.

A project directory can be named anything. The heading writes its path as
[`sbx projects list`](projects) does, and so does the frame of [`live`](#live): a control
character, a character that reorders a line or a line separator is written out as an escape
(`\x1b`, `\u{202e}`, `\u{2028}`). `--json` keeps the path as it is.

## `live`

```
sbx proc live [<id>] [-i|--interval <secs>] [--json]
```

The `top`-style live view of `ls`: the process tree redrawn in place on an interval (default 1s)
until the session ends or you interrupt (`Ctrl-C`), so you **see the agent spawn and finish
processes in real time**.

| Operand / option | Meaning |
|---|---|
| `<id>` | the NAME or the PID [`sbx session ls`](session) shows, of any project; omit it when this project has one live session |
| `-i`, `--interval <secs>` | redraw interval in seconds (default 1) |
| `--json` | emit one snapshot object per tick (NDJSON): for a pipe, not a terminal |

```sh
sbx proc live 12345            # watch the agent's process tree update every second
sbx proc live -i 2            # slower refresh, this project's sole live session
sbx proc live --json 12345 | jq .tree   # one snapshot object per tick
```

The human view **requires a terminal** (the frame redraws in place); use `--json` to script it.
Like `ls` it is read-only, host-side, and unprivileged: it just polls `/proc` on each tick.

## `logs`

```
sbx proc logs [<id>] [-n|--lines <N>] [-f|--follow] [--json]
```

The **exec-event feed**, the processes an agent spawns inside its cage, in order, each stamped
with the time it was first seen. Where `ls`/`live` snapshot the *current* tree of any session,
`logs` reads a recorded event stream, so the session must have been launched with the exec lens
**on**. Two settings are there for it, and both are read at launch: `--observe`
([`sbx run`](run#observing-a-run---observe), [`sbx app run`](app)) and a
[`[proc]`](../configuration/proc) mode. `--observe` and `mode = "observe"` poll; a mode of `enforce`
or `ask` reads every exec exactly through the seccomp supervisor. An
[`[fs] scan`](../configuration/fs#scan-closing-a-file-by-what-it-holds) brings the same supervisor
up, so its session has the feed too, read by the supervisor and not by the poll even where one of
those two asks for it. A session with none of these is reported as *unobserved*, not
shown empty. `sbx proc log` is an accepted alias.

| Operand / option | Meaning |
|---|---|
| `<id>` | a session's NAME or PID while it runs, its PID once it has finished; omit it to use this project's sole live session, or to list its finished ones |
| `-n`, `--lines <N>` | show only the last `N` events |
| `-f`, `--follow` | stream new events until the session ends (`Ctrl-C` to stop) |
| `--json` | emit one object per event (NDJSON): works in a pipe |

```sh
sbx run --detach --observe -- claude   # a background agent, observed
sbx proc logs 12345 -f                  # …watch what it spawns, from here
# process feed — session 12345 [run] /home/me/web
#   14:02:11  observe  12346  node /nix/store/…/claude
#   14:02:13  observe  12400  rg --json TODO src/
#   14:02:14  observe  12511  git commit -m "…"

sbx proc logs 12345 --json | jq .command   # machine-readable
```

This is the way to watch an observed session **from another terminal**, and the **only** way to
watch a [detached](run) (`--detach`) one, which has no terminal for the inline `[sbx:exec]`
feed. The events are held in the supervisor's memory for the session's lifetime (the last
1000; a follower that falls behind is told how many it missed), read over a
per-session control socket that is never exposed inside the cage. Nothing is written to disk or
kept after the session exits, unless [`[observe] record`](../configuration/observe) also appends
the events to a file. Commands are sanitized (control characters and the
characters that reorder a line to spaces, capped at 512 characters) before they travel, and
the issuing program rides along with
spaces and `=` flattened to `_`, so a cage path cannot forge the line's own fields.
A read waits up to 10 seconds on a slow session (150 ms for a completion glance, which
then reports nothing rather than stalling the prompt).

Under `--observe` or `mode = "observe"` the feed is populated by a short-interval `/proc` poll, so a
process that starts and exits within one tick can be missed, and each line's verdict reads
`observe` (it records what ran, not a decision). What `sbx` itself runs around the command is left
out: `ls` and `live` show it. Under [`[proc] mode = enforce`/`ask`](../configuration/proc) or an
`[fs] scan` the feed comes from the seccomp user-notification supervisor instead: **every** `execve`
is captured exactly, and each carries its real verdict: `allow`, `deny`, `ask`, or `absent`. `ask`
records that the `execve` was parked; the answer it got, or its timeout, is not added to the feed.
What a [declared operation](../configuration/task) runs in its own cage is not in this feed either:
[`sbx task logs`](task#logs) records the invocation.

```
#   14:02:11  deny     12346  /nix/store/…/bin/curl
#   14:02:13  allow    12400  /nix/store/…/bin/rg
#   14:02:13  absent   12400  /nix/store/…/bin/rg
```

`absent` is a refusal of a file that was not there. Looking up a program by name issues one `execve`
per `PATH` entry until one succeeds, so a program found in the fourth directory leaves three of
these behind it, nothing was kept from the run, and the same lines would appear with no policy at
all. They are shown because the feed shows every `execve`, and set apart because `deny` is the one
that stopped something.

## `pending`

```
sbx proc pending [-a|--app <name>] [--json]
sbx proc pending allow <id> [-a|--app <name>] [--session [--for <duration>]] [--save [-l|-g]]
sbx proc pending deny <id> [-a|--app <name>] [--session [--for <duration>]] [--save [-l|-g]]
```

`--json` on the listing emits each parked `execve` as an object carrying the `id` that
`pending allow|deny` takes, already assembled: a consumer joining the two numbers itself would be
re-deriving a format this command owns. Beside it are the `project` and the `label` of the session
that waits, as [`sbx net pending --json`](net#sbx-net-pending) gives them.

Under [`[proc] mode = "ask"`](../configuration/proc), an `execve` that matches neither the
`allow` nor the `deny` list is **parked**, the process is blocked in the syscall, awaiting your
decision. `sbx proc pending` lists every parked `execve` across the live sessions; `sbx proc pending
allow <id>` lets it run (the syscall continues), `deny <id>` refuses it (the syscall returns
`EPERM`, never running).

A program that is not there is not parked: the `execve` fails as it would with no policy, and the
feed shows it as [`absent`](#logs). Looking up a program by name therefore asks about the one file
that holds it, and not about each `PATH` entry tried before it.

| Operand | Meaning |
|---|---|
| *(none)* | list every parked `execve` under the app and the project of its session: `<session-pid>.<notif-id>`, the cage pid, how long parked, and the exec path |
| `-a`, `--app <name>` | list those of one app's session(s) |
| `allow <id>` / `deny <id>` | decide one parked `execve` by its `<session-pid>.<notif-id>` id |
| `allow <pid>.*` / `deny <pid>.*` | decide **every** parked `execve` in session `<pid>` at once |
| `--session` | have the session decide that program the same way from then on, without asking |
| `--for <duration>` | with `--session`, for this long (`90s`, `10m`, `1h`) instead of until the session ends |
| `--save` | write the rule to a config file, for the launches to come |
| `-l`, `--local` / `-g`, `--global` | with `--save`, which file: the one of the project the session runs in (the default), or the global one |
| `-a`, `--app <name>` | with an id, refuse one that is not a session of this app |

A session that is reached and does not answer in full is named on standard error, the listing does
not say nothing is parked, and it exits 1 ([exit codes](../reference/exit-codes#a-listing-that-could-not-read-a-session-exits-1)).

A question is over once its program no longer waits for the answer, because it was killed or because
a signal interrupted the call: it is no longer listed, and its notification is taken back. A program
that makes the call again, as one stopped and continued does, asks anew under another id.

A decision that was not made exits 2 and says why: the session holds no such `execve` (already
decided, timed out, or its program is gone), it has no control socket (it does not enforce
`[proc]`), it answers that it decides nothing (an observing session parks no `execve`), or it did not
answer in full. In the last case the `execve` may have been decided before the answer was cut, so run
`sbx proc pending` to see what is still parked.

```sh
sbx proc pending
# parked exec — awaiting a decision
#   session 12345 [app:codex] /home/you/project
#     12345.4211  pid 12400 · 3s  /nix/store/…/bin/ssh
sbx proc pending deny 12345.4211      # refuse it (EPERM)
```

### Keeping the answer

An answer is for one `execve`, and the next start of the same program asks again. `--session` has
the running session go on deciding it as you did, and `--save` writes the rule for the launches to
come; they combine.

```sh
sbx proc pending allow 12345.4213 --session          # this program, until the session ends
sbx proc pending allow 12345.4213 --session --for 1h
sbx proc pending deny 12345.4214 --session --save    # and in the project's config
```

The rule names the path the `execve` is listed at, the one you read, and no other program:
[`sbx proc allow`/`deny`](#allow--deny) write one that names every program called `<name>`. A
program under `/nix/store` changes path when its package is updated, so a rule saved for one no
longer names it then, and the command says so.

An answer cannot be taken back, so whatever refuses the rule does so first: nothing is answered, the
program goes on waiting, and the command exits 2 or, when a file or the session registry is the
cause, 1. That is the case of:

- an `execve` listed with its program behind it, as a script is, or under a name that was cut or
  cleaned: no rule names it alone;
- a session that does not confirm that it remembers the rule;
- a config file that does not take it: a project that is not trusted, a `[proc]` whose
  [mode](../configuration/proc) does not read that list, or a project that declares no `[proc]` and
  runs under the global one, which a table of its own would replace. `-g` writes the rule there.

`<pid>.*` keeps no rule: name one `execve`.

The rule is saved in the `[proc]` that the session's launches read, the one of its app where that
app has its own. Where the rule does not decide the program all the same, because a `deny` stands
over it for instance, a warning names the [`sbx test proc`](test#sbx-test-proc) command that says
what does. Once the answer is given it stands: a save that fails after it is a warning that names
the command left to run, and the exit code is the one of that failure.

The **Requests** page of the [web console](web#requests) lists and answers the same `execve`s, with
the same two ways to keep the answer.

A parked `execve` that is not decided within two minutes is auto-denied (fail-closed), so a process
tree never hangs indefinitely on a stalled decision. The delay is fixed. A session holds at most 256
of them at once: past that, the next one is refused immediately. Because a coding agent spawns
constantly, `ask` is meant to run against a populated `allow` list: see
[`[proc]`](../configuration/proc).

## `allow` / `deny`

```
sbx proc allow <rule> [-l|--local|-g|--global] [-a|--app <name>] [--session [--for <duration>] [--all]]
sbx proc deny <rule> [-l|--local|-g|--global] [-a|--app <name>] [--session [--for <duration>] [--all]]
```

Persist an exec rule to a config file's [`[proc]`](../configuration/proc) `allow`/`deny` list, the sibling of [`sbx net allow`/`deny`](net). The `<rule>` is an exec-target glob (`*`/`?`):
without a `/` it matches the **basename** (`curl` blocks any `curl` on `PATH`), with a `/` it matches
the **full exec path** (`/usr/bin/*`, `/nix/store/*/bin/git`). `deny` always wins over `allow`.

| Operand / option | Meaning |
|---|---|
| `<rule>` | an exec-target glob (basename, or a full path when it contains `/`), at most 256 characters and no control character |
| `-l`, `--local` | write the project `.sbx.toml` (the default) |
| `-g`, `--global` | write the global `sbx.toml` |
| `-a`, `--app <name>` | write the rule under that app's `[app.<name>.proc]`; with `--session`, scope the live load to that app |
| `--session` | load the rule into the running session(s) live, writing no config (see below) |
| `--for <duration>` | with `--session`, hold the rule for this long (`90s`, `10m`, `1h`) instead of until the session ends |
| `--all` | with `--session`, widen the live load to every reachable session (all projects) |

The posture guard matches `[proc]`'s denylist-by-default. On a fresh project a `deny` **bootstraps**
`mode = "enforce"` (a denylist) so it takes effect at once; an `allow` requires `mode = "ask"`: under
`enforce` everything not denied already runs, so an allow there is inert and is refused. A rule added
to an `off`/`observe` mode is likewise refused (it would do nothing). So is one added to a `[proc]`
table that names no `mode`. Each refusal gives the command that sets the mode in the file the rule
was for, `sbx config set proc ask` say, to run before you retry.

A `[proc]` table replaces the one below it, lists included. So a first rule is refused, exit
code 2, where the file holds no `[proc]` and the layer below parks an exec or denies one: writing
a `mode` there would lift that `ask`, or those `deny` rules, while adding yours. The
refusal names them. Add the rule in the layer that declares the posture (`sbx proc deny <rule>
--global`, say), or write the whole table with [`sbx config edit`](config).

```sh
sbx proc deny curl                 # fresh project → sets [proc] mode="enforce", deny=["curl"]
sbx proc deny ssh -a claude-code   # under that app's [app.claude-code.proc]
sbx proc allow git                 # only valid once mode = "ask"
```

Writing that allow list one rule at a time is not the only way to reach it:
[`sbx app run <name> --proc-learn`](app#learning-what-an-app-runs---proc-learn) runs the
app once, records every program it execs, and writes the list together with the
`mode = "ask"` that makes it live.

Writing the project `.sbx.toml` **re-trusts** it (it must be absent or already trusted first), so the
rule takes effect on the next launch; the global config and app profiles are trusted by location.
A project whose path is not UTF-8 text can record no trust, so a rule write to its config is
refused before anything is written, with exit code 1 and `--global` named instead.
Removing a rule is done with [`unallow` / `undeny`](#unallow--undeny) (or, generically,
[`sbx config rm` / `edit`](config)).

### `--session`: load a rule into a running session

`--session` loads the rule into the **live overlay** of the running enforcing session(s) instead of a
config file, the proactive sibling of [`pending`](#pending), and the analogue of
[`sbx net allow`/`deny --session`](net). The supervisor folds the overlay into every decision
(deny wins over any allow), so it takes effect **immediately** and dies with the session:

```sh
sbx proc deny curl --session         # cut `curl` in this project's live enforcing session(s) now
sbx proc allow git --session -a claude-code   # let `git` run unasked in that app's ask session(s)
sbx proc allow git --session --for 1h         # …in this project's, for an hour
```

`--for` ends the rule before the session does: each exec is judged as it comes, so after that time a
program it allowed parks again, and one it denied runs again if the config lets it. A program started
within the time runs on. The rest is as for [`sbx net allow --for`](net#sbx-net-allow-and-deny): the
time asked last counts, a rule held until the session ends stays so, [`rules`](#rules) lists what is
left, and a session on an sbx that knows no such time refuses the rule.

It writes **no config** (so, unlike a config write, it never re-trusts the project) and scopes to the
current project by default; `-a <app>` narrows it to one app's sessions, `--all` widens it to every
reachable session, and the config-scope flags (`-l`/`-g`) do
not apply. A `--session allow` only loads into an `ask` session (it is inert under `enforce`, and is
reported as such). A load that reached no enforcing session in scope, or that a session refused,
exits 1: the rule is not in force there. So does one whose scope is not known because the session
registry could not be read; it loads nothing. An inert `allow` does not fail it, since under
`enforce` everything not denied already runs. It governs **future** execs: it does not release
(`allow`) or refuse (`deny`) an `execve` already parked; decide those with [`pending`](#pending).

## `unallow` / `undeny`

```
sbx proc unallow <rule> [-l|--local|-g|--global] [-a|--app <name>] [--session [--all]]
sbx proc undeny <rule> [-l|--local|-g|--global] [-a|--app <name>] [--session [--all]]
```

Take one rule back out of the config file it was written to, in the vocabulary it was
written in. The `<rule>` is an exact-string match, but for the spaces around it, of what
the file holds, and one a list holds twice is taken out whole. Same scope
vocabulary and the same trust gate as the add verbs: editing the project `.sbx.toml`
re-trusts it, and only when something actually changed, while the global config and an
`-a <name>` app profile are trusted by location. Removing a rule that is not there is a
reported no-op rather than an error. A project whose path is not UTF-8 text can record no
trust: an add is refused there before anything is written, while a removal finds no config
to edit or meets the gate, whose refusal names `sbx config rm`, which edits the file without
re-trusting it.

The **posture is left alone**. The add verbs refuse a rule that would sit inert under the
current mode, because writing one would silently decide nothing; taking a rule out cannot
create that state, so `mode` is untouched.

The two directions are not symmetric:

| Verb | Effect |
|---|---|
| `unallow` | **tightens**: an `allow` exempts a target from parking under `ask`, so removing it makes that target park again |
| `undeny` | **widens what may exec**, and further here than its egress namesake |

Under `mode = "enforce"` the deny list is the whole blocklist: anything unmatched already
runs, so removing the last deny leaves enforcement switched on and blocking nothing. There
is no allowlist behind it to keep constraining, the way an egress policy still has one. The
mode is left as it was, so this does not turn enforcement off; it empties what enforcement
acts on. A `deny` of the layer below does not stand in for the one you take out: the table
[replaces it](../configuration/proc#layering), and the command says so in a note where the two
denied the same program.

An emptied list is **dropped** rather than left as `deny = []`, which is the one visible
difference from `sbx config rm proc.deny <rule>`, whose empty list is a deliberate statement
that the layer closes nothing. The table stays, even with nothing left in it, and still replaces
the one of the layer below: a note then says so and gives the command that takes it out, as
[`sbx net unallow`](net#sbx-net-unallow-undeny-and-unmute) does.

Read the result back with [`sbx config show --details`](config), **not** with [`rules`](#rules):
that lists the live `--session` overlay, which holds no rule of a config file.

`--session` takes the rule back from the running session(s) instead: one loaded with `--session`, or
kept from an answer to a [pending exec](#pending). It writes nothing, and its scope and its exit codes
are those of [`sbx net unallow --session`](net#sbx-net-unallow-undeny-and-unmute). The `<rule>` is
written as [`rules`](#rules) lists it. The next exec is decided without it: under `ask`, a program it
allowed parks again, and one it denied is decided by the config. A program started by then runs on.

```sh
sbx proc unallow git                 # `git` parks again under an `ask` posture
sbx proc undeny curl                 # stop blocking `curl`
sbx proc undeny ssh -a claude-code   # from that app's own [proc] list
sbx proc unallow git --session       # take a live allow back from this project's sessions
```

## `rules`

```
sbx proc rules [-a|--app <name>] [--all] [--json]
```

List the live `--session` rule overlay of the running enforcing session(s): the rules loaded with
`sbx proc allow`/`deny --session`, which nothing else surfaces (the config-file `[proc]` rules are
shown by [`sbx config show --details`](config)). Scopes to the current project by default;
`-a <app>` narrows it to one app's sessions, `--all` widens it to every session. A rule given a time
with `--for` is listed with what is left of it (`left`, in seconds, under `--json`). A session in
scope that does not answer in full is named, and the listing exits 1, as it does when the session
registry it takes its sessions from cannot be read
([exit codes](../reference/exit-codes#a-listing-that-could-not-read-a-session-exits-1)).

```sh
sbx proc rules
# live session rules
#   479989  deny  curl

sbx proc rules --json | jq '.rules[] | select(.verdict == "deny")'
```

`--json` emits the same overlay as a document, the twin of [`sbx net rules --json`](net).

Honest limit: exec-blocking is a **guardrail, not a containment boundary**: it catches every
`execve`, but an agent can still do harmful work *in-process* (in its own interpreter) without
spawning. It adds visibility and a veto, on top of the cage's real boundaries (confinement by
absence, the network allowlist). The store at `/nix` is not one of them: a launch binds a
per-project copy of it read-write, so the programs a rule may name sit in a tree the cage may also
rewrite.

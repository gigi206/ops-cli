---
sidebar_label: "Background agent"
description: "Launch an agent detached, read what it prints and does, step inside the live cage, and end it."
---

# Run an agent in the background and check on it

An autonomous agent that runs for an hour should not hold a terminal for an hour. This
recipe launches one detached, then uses four views of it to answer the
only questions that matter while it works: is it alive, what is it saying, what is it
doing, and where is it going.

Everything here reads a **live** session. The model is [Sessions](../housekeeping/sessions);
the flags are [`sbx session`](../cli/session).

## 1. Launch it detached, with observation on

```sh
sbx app run claude-code --detach --observe -- -p "Document src/parser" --permission-mode acceptEdits
```

A detached agent has no terminal and an empty standard input, so its task goes on its
command line, after `--`: here `-p`, which has Claude Code work on it and stop. Nobody
is there to approve a step either, so the agent's own options say what it may do without
asking: `acceptEdits` lets this one write files. An agent that must ask you something
belongs in a terminal.

`--detach` registers a background session and prints its id; `--observe` turns on the
process and filesystem lenses, which cost little (a `/proc` poll, and one inotify watch per project
directory) and cannot be switched on later. If you forget it, the session still runs: you simply get output and
egress, not exec and writes.

The [web console](../cli/web#start-a-session) starts the same session from a form, then shows what
it prints and does.

## 2. Find it again

```sh
sbx session ls          # the live sessions; app sessions show their app name
```

The id is the PID that listing shows. The registry is daemonless and validated on read,
so a crashed session prunes itself rather than lingering as a stale row.

## 3. Watch what it prints and what it does

```sh
sbx session logs <id> -f     # what it printed
sbx proc logs <id> -f        # what it executed        (needs --observe)
sbx fs logs <id> -f          # what it wrote           (needs --observe)
sbx net logs -f              # where it went
```

A session has seven feeds in all, and [`sbx logs <id>`](../cli/logs) shows the ones it records in
one column of time.

One distinction is worth internalising before you rely on it: `session logs` reads what
the agent *printed*, and that survives on disk for a detached session. The other three
read what it *did*, and they live in the supervisor's memory: when the session exits,
they are gone, unless [`[observe] record`](../configuration/observe) is on and appends each
to a file. Without it, a durable record of a run's actions means piping a `--json` feed to
a file while it is still running.

## 4. Look inside, without widening anything

```sh
sbx session attach <id>              # a shell inside the live cage
sbx session attach <id> -- ps aux    # …or one question, answered
```

`attach` joins the running cage's namespaces and re-applies its syscall and privilege confinement.
The session's `[proc]` and `[fs] scan` rules and its resource limits do **not** cover the shell you
get: see [`attach`](../cli/session#attach).

## 5. End it

```sh
sbx session stop <id>                # SIGTERM, then SIGKILL after the grace delay
sbx session stop --all --delay 3     # everything, interactive shells included
sbx gc --all --prune                 # …then reclaim what the runs left behind
```

## Where to go next

- [Run an agent on an untrusted project, safely](run-agent-safely): the posture to
  launch it with in the first place.
- [Egress observability](../networking/observability): which network surface answers
  which question.
- [Garbage collection](../housekeeping/gc): what `--prune` actually reclaims.

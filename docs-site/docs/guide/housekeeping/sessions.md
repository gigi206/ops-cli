---
description: "The daemonless registry a launch writes, listing and attaching to and stopping what runs, and the background-agent posture."
---

# Sessions

`sbx` keeps a **daemonless** on-disk registry of live sandbox sessions. There is no
background process, a session writes a record, and reading the registry validates and
prunes it.

See also: [`sbx session`](../cli/session) · [Directory layout](../concepts/directory-layout).

## The registry

Each sandbox writes a record under [`<data>/sessions/`](../concepts/directory-layout).
A record is a **liveness-validated hint**, never trusted to be cleaned up:
[`sbx session ls`](../cli/session#ls) prunes by liveness, so a crash or `SIGKILL` self-heals rather
than leaving a stale entry.

Liveness is `(pid, start_time)`: the process start time from `/proc/<pid>/stat`, which
survives an `execve`, defeats pid reuse (a `kill(pid, 0)` alone could match a recycled
pid; the start-time match is decisive).

Only another start time, or no process at all, says a session ended. A start time that
cannot be read says nothing of it, so the session counts as running and nothing of its own
is removed. A record that cannot be read, or that this `sbx` does not understand, is
an error naming the file while its session runs.

The record stores the **canonical** project path: the same identity the sandbox
derives its runtime id from: so the registry and the runtime never disagree.

## Which launches register

| Launch | Registers |
|---|---|
| [`sbx run --detach`](../cli/run) | a background session |
| [`sbx app run --detach`](../cli/app) | a background agent session |
| [`sbx run`](../cli/run) or [`sbx app run`](../cli/app) on a terminal | while the shell or the app runs (unlinked on exit) |
| the same with no terminal on stdin (a script, CI, a pipe) | while the command runs; the next `sbx session ls`, `sbx session stop` or `sbx gc` prunes its record |

A launch whose record cannot be written still runs, and says so on its terminal: sbx then takes
the session for one that is not running. `sbx session` does not list, attach to or stop it, and a
detached one's log is still read by id with `sbx session logs <id>`, but not followed, and a later
detached launch may delete it once a hundred newer ones exist. The verbs
that refuse to act under a running sandbox do not refuse for it: [`sbx gc`](../cli/gc),
[`sbx projects rm`](../cli/projects), [`sbx app rm --purge` and `sbx app prune`](../cli/app),
[`sbx storage use` and `sbx storage migrate`](../cli/storage). A detached launch's announcement then
names its log alone, not the session verbs.

## Listing, attaching, stopping

```sh
sbx session ls          # the live sessions (app sessions show their app name)
sbx session attach <id> # open a shell inside a session's live cage
sbx session stop <id>   # SIGTERM, then SIGKILL after the grace delay
sbx session stop --all  # every session
```

- [`sbx session attach <id>`](../cli/session#attach) joins the running cage and opens a shell **inside**
  it (the agent's live processes, its real `/tmp`, its network): a host-side join of the cage's
  namespaces, and the shell re-applies the cage's syscall and privilege confinement (seccomp
  denylist, `no_new_privs`, dropped capabilities). The session's [`[proc]`](../configuration/proc)
  and [`[fs] scan`](../configuration/fs#scan-closing-a-file-by-what-it-holds) rules and its resource
  limits do **not** cover it: `attach` warns when the session has such rules.
- [`sbx session stop`](../cli/session#stop) asks what runs in the cage to end (SIGTERM), and kills what
  is left after `--delay` (SIGKILL, default 10s).

The `<id>` is the NAME or the PID `sbx session ls` shows.

## Background agents

`--detach` runs an agent in the background as a session you can later `attach` to or
`stop`. This is how you launch a long-running autonomous agent and check on it from
another terminal:

```sh
sbx app run claude-code --detach -- -p "Document src/parser" --permission-mode acceptEdits
sbx session ls
sbx session attach <id>   # look in
sbx session stop <id>     # done
```

A detached agent has no terminal and an empty standard input: its task goes on its command
line, after `--`.

[Run an agent in the background and check on it](../how-to/background-agent) walks the
whole path once, feeds included.

## What survives the session, and what does not

What a session printed and what it did are not kept for the same time. The distinction
decides whether you can answer a question after the fact or only while the agent is still
running:

| View | Reads | Lives in | After the session exits |
|---|---|---|---|
| [`sbx session logs`](../cli/session#logs) | what the agent **printed** | on disk, in `<data>/logs/<pid>.log` | still there, for a detached session |
| [`sbx proc logs`](../cli/proc) | what it **executed** | the supervisor's memory (needs `--observe`, or a [`[proc]`](../configuration/proc) mode of `observe`, `enforce` or `ask`) | gone, unless [`[observe] record`](../configuration/observe) kept it |
| [`sbx fs logs`](../cli/fs) | what it **wrote** | the supervisor's memory (needs `--observe`) | gone, unless `[observe] record` kept it |
| [`sbx net logs`](../cli/net) | where it **went** | the supervisor's memory | gone from this view; what `[observe] record` kept is read with [`sbx logs <id>`](../cli/logs) |

The other feeds, ssh-agent, broker, signer and task, live in memory the same way
([Observability](../concepts/observability#the-feeds)). So a record of what an agent *did*,
rather than what it said, has to be asked for: `[observe] record = true` before the launch, or
a `--json` feed piped to a file while it runs. What persists on its own is the printed output,
plus the aggregate egress counters [`sbx net stats`](../cli/net) keeps per host.

Observation is the other thing that cannot be added later: `--observe` puts the launch on
a supervised path, so the two lenses are switched on when the cage starts, cost little (a `/proc`
poll, and one inotify watch per project directory) whether or not anybody reads them, and are
simply absent from a session that started without them.
The exec lens has a second door, a [`[proc]`](../configuration/proc) mode, which is also
read at launch. See [Observability](../concepts/observability).

## The "second terminal"

Because a project's runtime is deterministic (derived from the canonical project path),
a second sandbox launched in the same project shares its persistent `$HOME`: so opening
a second `sbx run` in the same project "just works" without any session coordination.

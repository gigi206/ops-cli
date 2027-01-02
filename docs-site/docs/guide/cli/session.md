---
description: "List, attach to and stop the live sandbox sessions, and read what each printed."
---

# `sbx session`

```
sbx session ls
sbx session logs <id> [-f|--follow] [-n|--lines <N>] [--all]
sbx session attach <id> [-- command [args...]]
sbx session stop [--delay <secs>] [--] <id>...|--all
```

Inspect and control the **live sandbox sessions**: the running cages. `sbx session ls`
lists them, `sbx session logs` shows a detached one's output, `sbx session attach` runs a shell
or a command inside one, and `sbx session stop` ends them.
Host-side: reads the on-disk session registry (daemonless), launches nothing. `sbx sessions`
is an alias.

See also: [Sessions](../housekeeping/sessions) · [`sbx projects`](projects) · [`sbx gc`](gc).

## Which session a command acts on

`sbx session ls` is the machine inventory: every live session, whatever project started it, with its
NAME, its PID and its project beside it. That is where an id comes from, and it is what lets the
rest of the CLI narrow to one project without losing reach. Either column names a session for the
verbs that resolve one through the registry: [`attach`](#attach), [`stop`](#stop),
[`sbx logs`](logs) with its per-lens siblings, and the [`sbx proc`](proc) family take the NAME the
listing leads with as readily as the PID it carries further along. Two ids stay the PID alone:
[`session logs`](#logs), which resolves a log file rather than a live session, and a
`--session <id>` elsewhere, such as [`sbx task`](task)'s.

A PID is unique among live processes; a NAME is not. A name is derived from the app name, or from
the project directory's own name, so two plain sessions of one project (a detached
[`sbx run --detach`](run) beside an interactive [`sbx run`](run)), or sessions of two projects whose
directories share a basename, answer to the same NAME. A verb handed a NAME that several live
sessions answer to refuses rather than picking one: it lists the matches with their PIDs and exits
2, and the PID is what tells them apart.

```sh
sbx session stop sbx-web
# sbx: session stop: 2 live sessions answer to 'sbx-web' — name one by its PID:
#        12345  [run]  /home/me/web
#        12377  [shell]  /home/me/web
```

Three rules, and each verb follows the one that fits it:

| The command | With no id | With an id |
|---|---|---|
| resolves **one** session ([`sbx logs`](logs) and its per-lens siblings, [`sbx proc ls`](proc), [`sbx proc live`](proc)) | this project's sole live session, or (the `logs` views) its records | that live session, whatever project it belongs to |
| loads a **live rule** ([`sbx net allow`](net), [`sbx proc deny`](proc), [`sbx proc rules`](proc)) | this project's sessions; `--all` widens to every project | not taken |
| lists **many** sessions at once ([`sbx net logs`](net), [`sbx net live`](net), [`sbx net pending`](net), [`sbx proc pending`](proc), [`sbx task logs`](task)) | every live session; `-a <app>` narrows where offered | not taken, except by `sbx task logs --session <id>`, which reads that one |

The split is what each command can *show you*. A view of one session has to pick, so it picks in the
project you are standing in; a listing of many is already an inventory, and an inventory that hid
the neighbours would be answering a question you did not ask. Anything keyed by project on disk,
[`sbx net stats`](net) and the [session records](../configuration/observe), answers for this project
only, listed or resolved.

## `ls`

```
sbx session ls [--json]
```

List the live sandbox sessions from the on-disk registry. Reading the registry
**re-validates and prunes dead records**, so the list is always current: a crashed or
killed session self-heals rather than lingering. An app session shows its app name, so you
can tell which sessions are agents. `sbx session list` is an accepted alias.

Sessions are created by [`sbx run --detach`](run), [`sbx app run --detach`](app), and
every foreground [`sbx run`](run) / [`sbx app run`](app) launch, on a terminal or not. The [web console](web#start-a-session)
starts detached ones. The registry is
liveness-validated by `(pid, start_time)` to defeat pid reuse. See
[Sessions](../housekeeping/sessions).

```sh
sbx session ls
# NAME        KIND          MODE        PID     AGE  PROJECT
# sbx-claude  app:claude    detached    12345   2m   /home/me/web
# sbx-web     shell         foreground  12377   1m   /home/me/web
```

The `NAME` and `PID` columns are both the `<id>` used by `sbx session attach <id>` and
`sbx session stop <id>`. A name is the friendlier of the two to type and the one the listing shows
first; a PID is what a script already holds, and it is the id that is never
[ambiguous](#which-session-a-command-acts-on). `sbx session logs <id>` is the exception among the
three: it takes the PID alone (see [`logs`](#logs)).

A project directory can be named anything. The table writes its path as
[`sbx projects list`](projects) does: a control character, a character that reorders a line or a
line separator is written out as an escape (`\x1b`, `\u{202e}`, `\u{2028}`). `--json` keeps the
path as it is.

`--json` emits the same listing as a document, which is what a script wants: it carries the
registry's own values rather than this table's, so the age is a number of seconds instead of `2m`
and an unknowable one is `null` instead of `?`. With no live session its `sessions` array is empty,
and the "no active sandbox sessions" line is never printed, so a caller does not have to tell that
apart from a parse failure.

```sh
sbx session ls --json | jq -r '.sessions[] | select(.detached) | .pid'
```

`MODE` says how the session was launched, which is also where its output went:

| `MODE` | Launched with | Its output |
|---|---|---|
| `detached` | `--detach` | redirected to a log: read it with [`logs`](#logs) |
| `foreground` | no `--detach` | on the terminal that started it |

## `logs`

```
sbx session logs <id> [-f|--follow] [-n|--lines <N>] [--all]
```

Show a **detached** session's output. A session started with `--detach` has no terminal, so
its stdout and stderr are redirected to `<data>/logs/<id>.log`; this reads that file back. A
foreground session has no log, its output is on the terminal that started it, and the
[`MODE` column](#ls) says which is which. Asked for a live foreground session, `logs` says so and
exits 1; an id with neither a log nor a live session exits 2. `sbx session log` is an accepted
alias.

A log outlives the session that wrote it, so it can still be read once the session is gone.
The **hundred most recent** are kept: opening a new one removes the oldest beyond that, which
is the only moment the directory grows. Copy a log elsewhere if you need it longer than a
hundred detached launches. [`sbx gc --logs`](gc#session-logs) removes those of ended sessions
sooner.

| Operand / flag | Meaning |
|---|---|
| `<id>` | the PID reported when the session was detached (required); a NAME is refused here, because the id names a log file and not a live session |
| `-f`, `--follow` | keep streaming until the session exits |
| `-n, --lines <N>` | show only the last N lines of the initial listing |
| `--all` | show every session that wrote to this log, not just the most recent |

The id is **required** and is resolved straight to the log file, never through the session
registry. That is deliberate: the registry drops a record the moment its process dies, so a
lookup would fail in exactly the case this command exists for: finding out why a background
agent stopped. Reading an exited session works the same as reading a running one.

```sh
sbx app run claude --detach -- -p "Document src/parser" --permission-mode acceptEdits
# sbx: started `app:claude` as detached session 12345 (logs: ~/.local/share/sbx/logs/12345.log)
# sbx: `sbx session logs 12345` shows its output (`-f` to follow), …

sbx session logs 12345 -f      # follow it live; returns when the session exits
sbx session logs 12345 -n 50   # just the tail
sbx session logs 12345 > run.txt   # the agent's bytes, as it wrote them
```

The log's bytes go to **stdout** unchanged, so redirecting captures the agent's output as it
wrote it; the context line goes to stderr. `--follow` on a session that has already exited prints
what is there and returns rather than waiting for output that will never come.

The registry is still what tells a running session from an exited one. When it cannot be read,
that is not known, and the context line says `state unknown`. A plain reading names the registry
in a warning and exits 0. `--follow` prints what is there, then names the registry in an error
and exits **1** rather than wait for an end it could not see, and a follow already under way ends
the same way on the first poll that cannot read it.

Unchanged means unescaped. The colours, cursor moves and redraws an agent's interface is made of
replay as it drew them, and so does any other control sequence the agent printed: your terminal
acts on it exactly as it would have in a foreground session, where the agent writes to it directly.
`sbx session logs <id> | cat -v` shows those sequences as text, and the
[web console](web#output) shows the output without them, while the session runs and after.

Logs are keyed by PID and appended to, so a PID the kernel later reuses writes into the same
file. A header line separates the sessions and only the most recent one is shown; pass `--all`
for the whole file. The header of another PID, in a log the session printed, separates nothing.

### The two lines sbx writes itself

Everything in the file is the agent's, except what sbx says about the run. Two kinds of line are
marked `=== … ===`, and both are written before the agent's first byte:

```
=== sbx session 12345 started=1786539487 ticks=39104872 app=claude project=/home/me/shop ===
=== sbx trust-drop: .sbx.toml: ignoring `gpu` posture (untrusted — run `sbx trust`) ===
```

The first is the session header described above, which `sbx session logs` shows with `--all`. It
names the session past the life of its process: `ticks` is when the kernel says that process
started, which with the PID tells it from any other session given the same one, `app` is there for
an app's session, and `project` comes last and runs to the closing mark. A project path that is not
UTF-8, or that holds a control character or one that reorders text, leaves these three out.

The second appears once per security field [the trust gate](../concepts/trust) dropped from that
launch, once for the packages it withheld, once for its withheld `nix:` tools and once for its
withheld mise files. It is there because
otherwise nothing would keep it: sbx states its dropped fields on the terminal that started the
session, before redirecting to this file, so a session detached overnight announces them to a
terminal nobody is watching. This note is the only record that outlives it. A foreground
session needs none of this, its warnings go to a stderr you own.

Both are written before the agent's first byte, so `-n <N>` will not show them once the
agent has printed more than N lines: it is a tail, and the notes are at the head. Read
without `-n` when you want them.

What sbx has to say once the agent runs is an ordinary `sbx: warning:` line among the agent's
output: a refusal, where [no desktop notification can be
shown](../configuration/notify#where-the-notification-goes), and what sbx finds [changed in the
project's git](../configuration/fs#read-only-without-an-entry-the-project-config-and-git) once the
cage has exited.

The honest limit: the agent writes into this same file and can print a line that looks like
either marker. That hides its own earlier output from the default view, which `--all` still
shows; it is not a boundary the agent can cross.

> **Note.** Only that ceiling and [`sbx gc --logs`](gc#session-logs) remove a log: neither a
> collection nor session teardown does. The ceiling never counts out the log of a session still
> running, one whose launch said it could not be recorded included, so the directory holds more than
> a hundred while more sessions than that run at once.

If you lose the id, the launch message is the only place it is reported: `sbx session ls` can
only show sessions that are still alive. Failing that, list the directory:
`ls ~/.local/share/sbx/logs` (or see [`sbx path`](path) for your data directory).

## `attach`

```
sbx session attach <id> [-- command [args...]]
```

Join a **running** session's cage the way `docker exec` does: the agent's live processes, its
real `/tmp`, and its network: the host-side join of the running cage (via `setns`),
not a fresh cage that merely shares the home. With no command it opens an **interactive shell**
(an interactive attach); with `-- command` it **runs that command** inside the cage.

| Operand | Meaning |
|---|---|
| `<id>` | the NAME or the PID `sbx session ls` shows for the session (exactly one) |
| `-- command [args...]` | run this command in the cage instead of an interactive shell |

A `--` with nothing after it is refused (usage, exit 2): attach either takes a command
or opens a shell.

A bare `sbx session attach` needs a terminal on stdin. A `-- command` adapts to its stdin: from
a terminal it runs through a **pty** (interactive tools keep job control and resize), from a pipe
or script through **inherited stdio** (bytes pass through clean in both directions, so it composes
with pipes and redirection). The command's exit status becomes sbx's, so it scripts cleanly. The
command is run via the cage's own `bash` so it resolves on the cage `PATH`, and it is passed
positionally: no argument is ever interpreted as shell syntax.

Only standard input decides which of the two it is. Piping the output alone, typed at a terminal,
still runs the command under a pty, which carries its output and its errors on one stream with
terminal line endings: redirect standard input too (`< /dev/null`) before capturing the output.

A `-- command` runs in the agent's **environment as the cage was launched**: its `PATH`, proxy,
and CA settings, read from the live agent process, the same path the interactive shell inherits
(so it does not carry any host secret). Unlike the interactive shell, it does **not** source the
in-cage rc, so it does not re-run `mise activate`; declared tools and the base toolset are on the
launch `PATH` and resolve, but a tool the agent activated purely at runtime may not be.

What the agent left running does not stand in the way. An environment that only root may read, as
that of `ssh-agent` or `gpg-agent`, is passed over; if the agent's own is one, the oldest process
that can be read gives its environment instead, and `attach` refuses, saying so, when there is none.

`attach` provisions nothing and reads no config: it enters namespaces the cage already built.
The joined shell or command **re-applies the cage's confinement**: the full seccomp denylist,
`no_new_privs`, and dropped capabilities (none of that is inherited across `setns`). A syscall the
project re-permits with [`[seccomp] allow`](../configuration/seccomp) stays refused here, so a
debugger that works for the agent does not work in an attach. It enters
the cage's mounts and network too, so `[fs] deny` and the egress rules hold for it. The process that
enters is also
made non-dumpable before it joins: until the command starts it is still `sbx`, holding your
environment and its own descriptors, and the cage's processes cannot read either through
`/proc`. Two things it does **not** share:

- the session's [`[proc]`](../configuration/proc) and
  [`[fs] scan`](../configuration/fs#scan-closing-a-file-by-what-it-holds) rules. They are a filter
  around the command the session runs, which a joined process is not under: what you run here is
  neither refused, asked about nor logged by them, and a program the agent left on its `PATH` runs
  outside them if you call it. `attach` warns when the session has such rules;
- the cage's cgroup resource limits (memory/task caps): an inspection shell stays in the cgroup of
  the terminal you attach from, so it is not bounded by the agent's OOM ceiling, nor by one of its
  own.

It needs a live session; if
the session has exited, `attach` says so (run `sbx session ls` to list live ones). Type
`exit` to leave a bare shell: the agent keeps running. `attach` returns as soon as the shell
or command has exited, even when a job started from it in the background is still running
in the cage; that job stays there, and loses its terminal. A `-- command` run without a terminal
ends with `attach`: interrupted, or stopped by `timeout` or a scheduler, it takes the command with
it, though not what that command had started itself.

The status `attach` returns is the joined command's own, and `128 + N` for one a signal
ended. Two codes are the join itself failing rather than the command: `125` nothing was
started (the cage could not be joined or its confinement could not be re-applied; `attach` says
which step failed and why, which tells it from a command that exits `125` itself), `127` the
cage has no such program. A session with no live process left to enter, or a shell that could
not be reaped, exits `1`. See [Exit codes](../reference/exit-codes#sbx-session-attach-has-two-failures-of-its-own).

```sh
sbx session ls                        # find the id
sbx session attach 12345              # drop into a shell inside that running agent's cage
# … inspect: ps, look at /tmp, curl through its egress …
exit                                  # leave; the agent keeps running

sbx session attach 12345 -- ps aux    # run one command and print its output
sbx session attach 12345 -- cat /tmp/agent.log < /dev/null | grep ERROR   # pipe it (clean bytes)
sbx session attach 12345 -- python3   # interactive tool through a pty
```

Everything runs from the agent's own view of the filesystem, so `attach` is a tool for
**inspecting and interacting with a running agent**, not a pristine environment. The shell or
command binary comes from the cage's mount namespace (so any path the agent could resolve, the join passes through);
the re-applied confinement bounds what it can do.

## `stop`

```
sbx session stop [--delay <secs>] [--] <id>...|--all
```

Stop running sessions. Sends `SIGTERM` to what runs in the cage, then `SIGKILL` to whatever is left
after the grace delay. Either ids or `--all` is required, not both.

The agent has the whole delay to end by itself, with the network the session gave it. The session is
over as soon as its command has ended, and what else ran in the cage goes with it. The `sbx` that
supervises the session ends last: it puts away what the session had on the host and tells what
changed there, as at the end of any session, even when the cage had to be killed. Several sessions
are all asked before the first is waited for, so they share one delay.

| Option | Meaning |
|---|---|
| `<id>...` | the NAME or the PID `sbx session ls` shows, for each session to stop |
| `--all` | stop every live session (mutually exclusive with explicit ids) |
| `--delay <secs>` | seconds to wait after `SIGTERM` before `SIGKILL` (default 10; `0` = at once). `sbx` itself then has up to six more to put the session away. A value above one year is refused, the same ceiling a config duration is held to and for the same reason: the grace becomes a deadline, and a number no clock can represent is not a long wait but an unusable one |

A bare `--` ends the options: everything after it is read as an id, even `--all`
(no session answers to `--all`, so `sbx session stop -- --all` reports an unknown session
rather than stopping everything).

The **Sessions** page of the [web console](web#sessions) stops a session the same way, with the
default delay.

`--all` targets every session, interactive shells included. A shell at its prompt ignores `SIGTERM`,
so once it is all that is left in the cage it is told that its terminal closes (`SIGHUP`), and does
not hold the stop for the whole delay. An interactive session stopped this way gives its terminal
back as it ends. What the program changed there and was not left the time to change back is put back
as well, as it is when the program is killed or crashes on its own: the screen of a full-screen
program goes, the cursor shows, and the mouse, the pasted text and the keys are sent as your shell
expects them. When `sbx` is stuck writing the session's output to a terminal or pipe that stopped
taking it, it is stopped too, at the end of its own time: the terminal returns to its usual mode, but
what the program changed there stays, and it needs a `reset`. What the session changed on the host is
not told then.

```sh
sbx session stop 12345
sbx session stop 12345 12377 --delay 3
sbx session stop --all
```

A session sbx could not get a handle on is a separate outcome from one that had already
exited. Nothing was signalled, so the cage may still be running: the line names the reason,
the session keeps its place in `sbx session ls` so a second attempt can still address it, and
the command exits 1. So does a session the kernel still holds five seconds after the last `SIGKILL`,
which may be running too. An id that matched no live session still exits 2, and so does a NAME
[several live sessions answer to](#which-session-a-command-acts-on): nothing is stopped until one
of the listed PIDs names which.

## Examples: the life of a background agent

The four subcommands are one workflow. Launch it, find it, watch it, look inside it,
end it:

```sh
# start it, its task after `--` since it has no terminal; the launch prints the id
sbx app run claude-code --detach --observe -- -p "Document src/parser" --permission-mode acceptEdits
sbx session ls                               # …or find it later, by app name

sbx session logs 12345 -f                    # its output, as it comes
sbx fs logs 12345 -f                         # what it writes (needs --observe)
sbx proc logs 12345 -f                       # what it executes (needs --observe)
sbx net logs -f                              # where it goes

sbx session attach 12345                     # step inside the running cage
sbx session attach 12345 -- ps aux           # …or just ask it one question

sbx session stop 12345                       # SIGTERM, then SIGKILL after 10s
```

Two things worth separating: `logs` reads what the agent *printed* (plus [what sbx says
about the run](#the-two-lines-sbx-writes-itself)), which survives on disk for a detached
session; `fs`/`proc`/`net logs` read what it *did*, which lives in the supervisor's memory
and is gone when the session exits, unless [`[observe] record`](../configuration/observe) keeps
it on disk. If a run needs a durable record of its actions, set that before the launch, or pipe
the `--json` feed to a file while it runs.

Ending everything at once, for instance before a machine goes to sleep:

```sh
sbx session ls                               # see what is live first
sbx session stop --all --delay 3             # interactive shells included
sbx gc --all --prune                         # …then reclaim what they left
```

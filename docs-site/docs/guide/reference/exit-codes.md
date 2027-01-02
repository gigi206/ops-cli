---
description: "What each exit status means, and which of them a script may branch on."
---

# Exit codes

`sbx` follows conventional Unix exit-code semantics.

See also: [`sbx run`](../cli/run) · [One-shot overrides](../configuration/overrides) · [Command reference](../cli/).

## The conventions

| Code | Meaning |
|---|---|
| `0` | success |
| `1` | a runtime failure, an operation that ran but did not succeed (e.g. `sbx config get` on an unset key, a store/network operation that failed, an answer that could not be written to standard output) |
| `2` | a **usage or fail-closed** error, a bad argument, a missing operand, a name that names nothing (an app, a plugin, a store, a bundle, an egress group, a project tree, a session, a declared operation, a task invocation), or a rejected [one-shot override](../configuration/overrides) value |
| `125` | nothing was run, deliberately: [`sbx task run`](../cli/task#run) refused the invocation, [`sbx session attach`](../cli/session#attach) could not join the cage or re-apply its confinement, or a launched cage found a [bind](../configuration/binds#path-rules) showing something other than the source the launch opened. A launched command can exit `125` itself |
| `127` | [`sbx session attach`](../cli/session#attach) reached the cage but could not start the shell in it |
| `128 + N` | the launched or attached command was terminated by signal `N` |
| *other* | for a launch verb, the **launched command's** own exit status (a [learning run](#a-learning-run-answers-for-its-learning) answers for its learning instead) |

## Output that cannot be written

An answer that cannot be written to standard output turns a success into `1`, said once on
standard error: what reached a full disk under `> file` is not what the verb produced. A reader
that has gone away, the end of `sbx … | head`, is not a failure and changes nothing. A view that
redraws or streams on its own, `sbx net live`, `sbx net pending watch`, `sbx net logs --follow`,
`sbx proc live`, `sbx session logs --follow`, or `sbx logs` and `sbx fs|proc|ssh-agent logs` with or
without `--follow`, ends at the first write that fails, on the same terms.

A diagnostic that cannot be written to standard error changes nothing either, whatever the
cause: standard error is where a failure would be reported, and the exit code is the answer.
`sbx app show nope 2>/dev/full` still exits 2. The one exception is a `[y/N]` question: one
that cannot be shown is answered no.

## A name that names nothing exits 2

A verb handed the name of an app, a plugin, a plugin store, a bundle, an egress group, a
project tree, a session, a declared operation or a task invocation that does not exist refuses
it as a usage error and exits 2: `sbx app show nope`, `sbx config show --app nope`, `sbx plugins
info nope` and `sbx bundle rm nope` exit 2 like `sbx net groups nope`, `sbx session stop 999999`
and `sbx task stop nope`. A script can tell a mistyped name from a run that failed by the code
alone. A batch that names several things keeps the stronger answer: when one name is unknown and
another one's removal fails, it exits 1.

Some answers about a name stay at 1, because they are about what is there rather than about
a typo. `sbx app rm <name> --purge` exits 1 when nothing came off disk, which covers a name
with nothing under it and an app whose live session refused the purge alike. `sbx plugins
info <name>` exits 1 when several installed plugins claim the name. `sbx plugins info <name>`, `sbx
plugins verify <name>` and `sbx plugins upgrade <name>` exit 1 for a name they do not find while a
plugin directory cannot be read, since whether it is installed is then not known. `sbx plugins
upgrade <name>` also exits 1 for one it cannot compare with what its store lists. `sbx plugins store
install <store> <plugin>` exits 1 for a plugin the store's cached catalogue does not list, which the
next `sbx plugins store update` may change. `sbx task stop <operation>`
exits 1 when the operation is declared and not running, and every `sbx task` verb exits 1 when no
session offers operations at all. `sbx task list`, `secrets`, `status`, `logs` and `stop` also exit
1 rather than 2 for an operation the sessions that answered do not declare, while a session that
could not list its operations may. An invocation id is not a name of this kind for `sbx task
status` and `sbx task logs`: one they do not find may be over, or have left the log, so they say so
and exit 0, or exit 1 while a session did not answer. `sbx session logs <id>` exits 1 rather than 2 for a log that is
not there when the session registry cannot be read, since whether the id names a session is then
not known. [`sbx task run`](../cli/task#run) and `sbx task result` are
the exception the other way: they answer an unknown operation or invocation with 125, the code
every refusal of theirs gets, because 2 is a code the command they wrap can return itself. An
argument to `result` that is not an invocation id at all exits 2.

An `--app` that filters live sessions is not a name to look up. `sbx net pending`, `sbx proc
pending`, `sbx net logs`, `sbx net stats`, `sbx proc rules` and `sbx net rules --source session`
show what the sessions of that app hold, so an app with none running, whatever its name, is an empty
answer at 0, and `sbx net live --json` streams empty snapshots for it until it is stopped. Where
`--app` reads the config instead, as `sbx net rules` and `sbx config show` do, it names a declared
app, and one that is not declared exits 2.

## A listing that could not read a session exits 1

A listing across live sessions that reached one and did not get its whole answer shows every
answer that did come whole, names that session on standard error, and exits 1: `sbx proc
pending`, `sbx proc rules`, `sbx net pending`, `sbx net rules --source session` and `sbx net logs`.
The answer was cut short, the session closed the connection without reading the request (what it
does to a reader it refuses, at its connection ceiling or its peer check), or it did not answer in
time. Such a listing never says there is nothing to show, since that would read as a session
holding nothing. A session with no control socket, or with one nothing serves any more, has gone or
never ran that plane, and is not named. `sbx proc pending`, `sbx proc rules` and
`sbx net rules --source session` also name, and exit 1 for, one whose socket is there and refuses
them for another reason. [`sbx logs`](../cli/logs), which reads one session's feeds side by side,
does the same for a feed that did not answer in full: it shows the others, names that one, and exits
1.

A listing narrowed to the current project or to an app with `-a` learns which sessions those are
from the session registry, and one that cannot read the registry says so and exits 1 rather than
showing an empty answer: `sbx net rules --source session`, `sbx proc rules` and `sbx proc pending`
(which take every session they list from the registry), `sbx net pending -a` and `sbx net logs -a`.
So does a drain, `sbx net pending allow|deny --all`, that `-a` narrows or that saves its rules,
since the app a session runs says where they go: it exits 1 before it answers anything. The views
that run until stopped differ here from the way they treat a session that does not answer: `sbx net
live -a`, `sbx net pending watch -a` and `sbx net logs --follow -a` end with exit 1 on whichever
refresh finds the registry unreadable, since no frame can then say which sessions are the app's. A
listing that is not narrowed only labels its sessions from the registry, so it warns and goes on.

`sbx task ls` names such a session too and still exits 0: what it lists, the declared operations,
was read in full, and only the running count beside them is missing. When it is the listing itself
that a session did not answer, `sbx task ls`, `secrets`, `status` and `logs` name it and, given no
operation, exit 0 too. The views that run until
stopped name such a session without an exit code. `sbx net live` and `sbx net pending watch` name it
in their frame for as long as it does not answer, and every `sbx net live --json` snapshot lists it
under `unanswered`. A `--follow` names it on standard error each time it stops answering, once for
each run of unanswered reads rather than on every poll, and asks it again from where it was.

A `--session` rule load is not a name either. `sbx net allow|deny|mute --session` and `sbx proc
allow|deny --session` load a rule into the live sessions in scope, and exit 1 when that reached
none or a session refused the rule, since the rule is then not in force where it was meant to
be, and when the session registry could not be read, since which sessions are in scope is then
not known and nothing is loaded. With [`--for`](../cli/net#sbx-net-allow-and-deny), a session on an
older `sbx` refuses the rule, and one that already holds it until it ends counts as holding it. A session whose proxy kept an egress rule without confirming
it exits 2, as the [`sbx net pending`](../cli/net#sbx-net-pending) answers do, and so does one
that could not be asked whether it took the rule. A `sbx net pending allow|deny` answer, by id or
`--all`, that reached a session and did not get its whole answer names it and exits 2 as well:
the verdict may have landed before the cut, and what was answered is not known. So does a `sbx proc
pending allow|deny` answer, which also exits 2, and answers nothing, when the rule `--session` or
`--save` is to keep with it is refused.

A view given no session id reads the session of the project it runs in: `sbx logs`, `sbx proc
ls|live|logs`, `sbx fs logs` and `sbx ssh-agent logs`. When that project has no session to
read (none live and, for the log views, no record of a finished one), or several live ones to
choose between, the view has nothing it was named to show and exits 2, as a name that names
nothing does; name one by the PID [`sbx session ls`](../cli/session#ls) shows.

## Launch verbs propagate the command's status

[`sbx run`](../cli/run) and [`sbx app`](../cli/app)
propagate the status of the program they launched:

```sh
sbx run -- sh -c 'exit 7'   # sbx exits 7
sbx run -- true             # sbx exits 0
sbx run -- false            # sbx exits 1
```

So a non-zero exit from a launch verb is usually the tool's result. `sbx` uses three of its own
when the tool never ran: `2` for a request or a configuration it refused, `1` for a launch that
failed under way (a missing engine, a credential that does not resolve), and `125` for a cage
that stopped on its own check. Its message on standard error tells them apart from the tool's.

### A learning run answers for its learning

`sbx app run <name> --net-learn` or `--proc-learn` launches the app to find out what it
reaches for, so an app that fails on what it has no rule for is expected, and its status
is not the run's result. Once the app is launched, the run exits 0 unless writing what
it learned failed. A learning run stopped before its launch learned nothing, and exits
with the code the same launch without the flag stops with (2 for an undeclared app, 1 for
an app that declares no command), or with 2 for a posture the flag cannot learn under. A run
whose rules the project config would not take, because it is not trusted, is refused with 2 ahead
of all of these, before the app is looked up.

A cage that never started is no launch either. When the sandbox could not be prepared or
spawned, or its terminal could not be set up, the run exits 1 as the launch without the flag
does. bubblewrap is also asked to report on its own setup, and a cage it refused to set up, or
a program it could not run, says it never reached its command and exits with the failure's
code (1). Under `--proc-learn` the exec record tells the rest: a run that recorded no program
and ended in a failure never reached its command either (the command is nowhere on the cage's
`PATH`, the exec supervisor stopped it), says so, and exits with that code. What neither
witness sees is a startup step inside the cage failing before the app: the cage's
[check of its binds](../configuration/binds#path-rules), a tool being equipped or a bundle's
install. Under `--net-learn` alone each still reads as a run that learned nothing, and exits 0,
with the step's own message above it on standard error. Under `--proc-learn` the check of the
binds and a tool being equipped are seen, since both run ahead of the exec supervisor and record
nothing, but a bundle's install runs under it: its programs are recorded, and the run reads as
one that ran. A declared service never stops the app, since it starts in the background.

## Fail-closed overrides exit 2

A [one-shot override](../configuration/overrides) with a **set-but-invalid** security
value (a `--net nonee` typo, a bad `[limits]` value, a bad `nixpkgs`) or a **structural**
error (a `--limit` with no `=`, a `--bind` with an empty path) is a **hard error, exit 2,
no launch**, because silently keeping the baseline could leave a wider posture than the
mistyped intent. See [One-shot overrides](../configuration/overrides#fail-closed-on-an-invalid-value).

The code does not depend on what the host has installed. `sbx` reads and validates the
project's configuration, and resolves which app a launch names, *before* it looks for
bubblewrap or nix. A mistyped override therefore exits 2 on a machine with no sandbox
engine exactly as it does on a capable one, and an undeclared app is reported as
undeclared rather than as a missing engine. The engine's own "not found" message is a
different failure and comes after: it is reported once there is nothing left in the
request itself to refuse.

## A refused operation exits 125

[`sbx task run`](../cli/task#run) exits **125** when it refuses the invocation and runs
nothing: an unknown operation, a value outside its declared bound, a variable not in
`env_allow`, a tool the [pool](../tasks/execution#the-task-tool-pool) holds at another version, an
exhausted session quota, or a session that is ending. An operation sbx could not start is a 125 too:
a credential that does not resolve, a cage that cannot be set up, or a command that cage does not
have. 125 rather than 2, so a refusal stays distinguishable from the wrapped command exiting 2 on
its own.

A command the cage does not have is **127** instead when the operation declares a `network`, or when
the session has an
[`[fs] scan`](../configuration/fs#scan-closing-a-file-by-what-it-holds): a program of sbx's starts
the command there, and answers for it as a shell does.

## `sbx session attach` has two failures of its own

[`attach`](../cli/session#attach) joins a live cage and runs a shell inside it, so its
status is the shell's whenever there is a shell to have one: it propagates the exit
status like a launch verb, and reports `128 + N` for a shell a signal ended. Two codes
are the join itself failing, and they are distinguishable because what to do about each
differs:

| Code | What failed | What it usually means |
|---|---|---|
| `125` | the namespaces could not be joined, the shell's terminal could not be set up, or the cage's confinement could not be re-applied to the joining shell | the host refused the `setns`, or the kernel refused the seccomp filters; nothing was started, deliberately, since a shell inside the cage that is not confined like the cage would be a wider hole than the agent |
| `127` | the join worked, the shell did not start | the cage has no such program: its `/bin/bash` is absent, or the command passed after `--` is not in the cage's `PATH` |

A session with no live process left to enter (it ended between `sbx session ls` and the join,
or its launch is still starting), one whose processes all have an environment only root may read, or
a shell that could not be reaped, exits `1`; an id that names no live session exits `2`.

## `sbx config check` exits 1 on what a launch would refuse

[`sbx config check`](../cli/config#sbx-config-check) exits 1 when a launch from this directory,
or the launch of one of its apps, would stop on the configuration, and with `--strict` when it
would only warn. The launch itself exits 2 there: the check ran and found something, while the
launch was refused before it ran.

## `sbx secret check` exits 1 on a credential that does not resolve

[`sbx secret check`](../cli/secret#check) exits 1 when a credential the configuration declares does
not resolve, unless its entry says `optional = true`, and exits 0 when they all do. The launch exits
1 there too: unlike a configuration it refuses, a source that does not answer is met once the launch
is under way.

## `sbx doctor` fails hard on a missing prerequisite

[`sbx doctor`](../cli/doctor) exits non-zero when a load-bearing requirement
(capability-bearing user namespaces, the engines) is absent: it never reports success on
a host where a launch could not be secured. See
[prerequisites](../getting-started/doctor).

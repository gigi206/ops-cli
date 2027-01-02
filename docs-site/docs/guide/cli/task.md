---
description: "List and invoke the declared operations a session offers, and read what each invocation returned."
---

# `sbx task`

```
sbx task list [<operation>] [--session <id>] [--json]
sbx task secrets [<operation>] [--session <id>] [--json]
sbx task run <operation> [-p|--param KEY=VALUE]... [-e|--env KEY=VALUE]... [--detach] [--session <id>] [--json]
sbx task result <invocation> [--session <id>] [--json]
sbx task status [<invocation>|<operation>] [--session <id>] [--json]
sbx task show <invocation>|<operation> [--session <id>] [--json]
sbx task stop <invocation>|<operation> [--session <id>]
sbx task logs [<invocation>|<operation>] [--session <id>] [--json]
```

Use the **declared operations** a session offers: fixed commands sbx runs on a caller's behalf, in
an ephemeral sibling cage, with a credential the caller never holds. Declared as
[`[task.<name>]`](../configuration/task). `sbx tasks` is an alias.

`list`, `secrets` and `run` work **both inside the cage** (where the agent uses them, through the
socket sbx binds there) **and on the host**, so an operation is testable exactly as the agent sees
it, down to the `<operation>` filter: `sbx task list build` narrows the listing on either side, and
a name nothing declares is refused on either side with the names that are declared, at exit 2 like
any [name that names nothing](../reference/exit-codes#a-name-that-names-nothing-exits-2), and so is
a `--session` no live session answers to. A session that could not be asked is not such a name:
`sbx task show <name>` exits 1 when no session knows the name and one could not be read, its answer
cut off before its end or nothing heard from it for ten seconds, and names it; a session that has
ended since is passed over, unless no other was heard. Nor is a session that could not say what it
declares:
`sbx task list`, `secrets`, `status`, `logs` and `stop` name it and exit 1 rather than refuse an
operation it may declare, and pass over a session that has ended since. Across several sessions,
`list`, `secrets`, `status` and `logs` name one that did not answer on standard error and show what
the others hold; they do not say that nothing is there while one is missing. `--session` is host-only, since a cage reaches exactly
one plane, its own (the plane address travels as `SBX_TASK_SOCKET`): inside a cage `list` and
`secrets` refuse it, and `run` accepts it and ignores it. `status`, `show`, `stop`, `result`, `logs` and `run --detach` are **host-only**, by
construction first: they live on a second socket that is never bound into a cage, and that socket
also refuses a caller outside `sbx`'s own PID namespace, should a mount show it to a cage. The record is not
for the recorded party to read, and an invocation id is per session: a cage able to stop one could
stop the invocation *you* started, and same-uid leaves no credential to tell the two callers apart. Starting
a detached invocation is on that socket for the same reason: it is only reachable through those
verbs, so a caller that could start one without being able to watch or end it would be creating
invocations nobody owns.

## How an agent finds them

A declared operation the agent never learns about is worth exactly as much as one you never
declared. So when a session offers any, they are written into the contract the cage already reads, `/opt/sbx/contract.md`, named by `$SBX_CONTRACT`: beside the network posture:

```markdown
## Declared operations

This sandbox offers fixed operations that sbx runs on your behalf, in a separate cage, with
credentials this process never holds and cannot read. Invoke one with:

    sbx task run <name> --param KEY=VALUE

Prefer them over reaching for the underlying tool: the tool is usually absent here, and the
credential is attached host-side, so an operation succeeds where a direct attempt cannot.

- `db-query` — Query staging through a read-only role
    parameter `sql`: matching `^SELECT [a-z, ]+$`, required
    credentials: PGPASSWORD
```

It is the same file rather than a second one on purpose: another file would only be read by a
process that already knew to look for it, which is the problem being solved.

The names, the descriptions and the **names** of the credentials an operation carries are what
[`list`](#list) and [`secrets`](#secrets) already answer to anyone in the cage. The parameter bounds
are written here alone, so that a caller can form a value that will be accepted. Never the value of
a credential, and never a source locator: a `sops://` path would be a disclosure the socket itself
refuses to make.

The listing is written at launch; `sbx task list` stays the live view (it is where a
`missing-tools=` warning appears, since the tool pool is filled after the file is written).

## What the cage actually holds

Inside the sandbox `sbx` is **not the sbx binary**: it is a small generated client that speaks the
task plane's protocol and understands nothing else. `sbx task list`, `secrets` and `run` read
exactly as they do here; every other word is refused:

```sh
$ sbx config show          # inside the cage
sbx: only the task plane is exposed inside the sandbox — try `sbx task list`
```

This is deliberate. The socket has to cross into the cage: an agent that cannot reach it cannot
invoke an operation at all, but nothing else needs to. A binary able to act on sbx's own state
would have been safe only for as long as none of sbx's state happened to be mounted, which is a
property nothing could check. A client that cannot express the request is a property you can read.

The client is written fresh for each session, so it always matches the plane it talks to. It is
bound read-only, and it disappears with the session.

See also: [`[task]`](../configuration/task) · [`sbx secret list`](secret) ·
[`sbx session`](session).

## `list`

```
sbx task list [<operation>] [--session <id>] [--json]
```

One row per operation. The line above the table says which session answered and what project it runs
in: with two sessions open, the rows alone cannot tell you. `sbx task ls` is an accepted alias.

```
$ sbx task list
session 318106 — /home/you/work/api
NAME      PARAMS  TIMEOUT  DESCRIPTION
db-query  sql         20s  Query staging through a read-only role
gh-issue  repo        30s  List a repository's issues
```

**A column appears only when some operation makes it worth showing.** Above, every operation shows
both streams and none writes a file, so those columns are absent; below, one operation hides its
stderr and another declares an output directory, and they come back for every row:

```
$ sbx task list
session 318106 — /home/you/work/api
NAME       PARAMS  TIMEOUT  STDOUT  STDERR  OUTPUT  DESCRIPTION
db-query   sql         20s  show    show    -       Query staging through a read-only role
nightly    -         3600s  show    hide    yes     Dump the reporting tables
sbx: note: an operation marked OUTPUT writes into /opt/sbx/task-out/<operation>
```

A `RUNNING` column joins them while something is running, holding **how many** invocations of that
operation are live, several at once is ordinary, and [`status`](#status) shows them individually.
It is host-side only: a cage cannot reach the socket that knows. A session that does not answer in
full, refuses the question or cannot be asked is named, since its column would otherwise read as
nothing running, and the listing still exits
0: the declared operations were read whole ([exit codes](../reference/exit-codes#a-listing-that-could-not-read-a-session-exits-1)).

A column that reads the same on every line is not information: it is the noise that makes a listing
unreadable. `MISSING TOOLS` appears when an operation declares
[`packages`](../tasks/execution#the-task-tool-pool) the pool does not hold as declared: that
operation is refused when the pool holds another version of the tool, and fails at exec otherwise.
The pool is filled best-effort, so this is where you find out before invoking it.

What a declaration chose is written as text, here as in [`secrets`](#secrets) and [`show`](#show):
a control character, or a character that reorders a line, in a tool token, a destination path or a
description, is written as a space.

**`DECLARED IN` says which config holds each operation's `[task.<name>]` block**, and appears by the
same rule, only when they do not all agree. One session can be offered operations by four different
places at once: your global `sbx.toml`, the project's `.sbx.toml`, the app profile you launched, and
each [bundle](../configuration/bundles) that profile names in `use`. The name alone does not say
which, and the answer is where you go to change it:

```
$ sbx task ls
session 318106 — /home/you/work/api
NAME       PARAMS  TIMEOUT  DECLARED IN  DESCRIPTION
db-query   sql         20s  project      Query staging through a read-only role
gh-issue   repo        30s  bundle:gh    List a repository's issues
deploy     env        300s  app:agent    Roll the staging deployment
```

The values are `global`, `project`, `app:<name>` and `bundle:<name>`: the `kind:name` spelling
[`sbx session ls`](session) already uses in its `KIND` column. A bundle keeps its own name even
though its entries fold into the app that names them: "which app" and "which tool the app pulled
it in with" are different answers, and the second is the one that tells you which file to open.
[`show`](#show) gives it whether or not the column is there.

This does **not** duplicate [`sbx session ls`](session), which names the app and the project but
no bundle. The two never overlap: the rows disagree exactly when more than one source contributed,
which is exactly when knowing the session's app and project cannot tell you which of them declared a
given operation. Where one source explains everything, the column is not shown.

It claims where the *block* is, and nothing more. An operation is genuinely composed of two layers, its own block, plus whatever [`[task.defaults]`](../configuration/task) it inherits, and those
can be different files. [`show`](#show) is where that is spelled out.

**With several sessions, all of them are listed** and a `SESSION` column says which row came from
which:

```
$ sbx task ls
session 4081336 — /home/you/work/api
session 4170408 — /home/you/work/web
SESSION  NAME        PARAMS  TIMEOUT  RUNNING  DESCRIPTION
4081336  db-query    sql         20s        -  Query staging through a read-only role
4081336  slow-count  -          120s        2  counts for a minute
4170408  build       -           30s        -  another project's operation
```

`--session <id>` narrows it to one. Reading across sessions is harmless, which is why it is the
default here. The verbs that act on one session, [`run`](#run), [`result`](#result) and
[`stop`](#stop), make you name it instead, because guessing which session to *run* in would use the
wrong credential. Without `--session` they take the only session offering operations when it was
launched from this directory. When several offer some, or when the only one was launched from
another directory, a parent of this one included, they list what is running and exit 2.

Name an operation to show only that one. Inside the cage the session is implicit: a caller may only
reach its own. `--json` prints the operations as [one document](#the-listings-as-json).

## `secrets`

```
sbx task secrets [<operation>] [--session <id>] [--json]
```

The credentials the operations carry: the variable name, the operation it belongs to, the encoding it
is rendered with, and its description. **Never a value, and never a source locator**: what a caller
needs to know is which credentials an operation carries, not where they come from.

```
$ sbx task secrets
session 318106 — /home/you/work/api
NAME        OPERATION  DELIVERY                        DESCRIPTION
PGPASSWORD  db-query   env (raw)                       staging database password
gh_token    gh-issue   wire -> https://api.github.com  read-only GitHub API token
```

`DELIVERY` is the field to read: `env (…)` means the command's own environment carries the value,
while `wire -> <destination>` means sbx attaches it to the request and the command never holds it at all.

A credential's name is what a substituted value is reported as (`${PGPASSWORD}`) if it ever reaches
the output, so keep names non-sensitive. `--json` prints the credentials as
[one document](#the-listings-as-json).

## `run`

```
sbx task run <operation> [--param KEY=VALUE]... [--env KEY=VALUE]... [--detach] [--session <id>] [--json]
```

Invoke one operation.

| Flag | Meaning |
|---|---|
| `-p`, `--param KEY=VALUE` | a declared parameter's value; repeatable |
| `-e`, `--env KEY=VALUE` | a variable the declaration's `env_allow` permits; repeatable |
| `--detach` | start it and print its invocation id instead of waiting (host-side only) |
| `--session <id>` | which session to run in (host-side, when several offer operations or the only one was not launched from this directory) |
| `--json` | print the whole result as one JSON document on stdout, streams included (host-side only) |

```
$ sbx task run db-query --param sql="SELECT id FROM users"
id
1
2
```

**Exit codes.** The command's own exit code is returned, so an operation composes in a script like
the program it wraps. A **refusal** is exit **125** and runs nothing: an unknown operation, a value
outside its declared bound, a variable not in `env_allow`, or an exhausted session quota. So is an
operation sbx could not start: the answer names the credential that did not resolve, or says that
sbx could not run it, as when its cage cannot be set up. The reason is in
[`sbx task logs`](#logs) under the invocation's id, for the host alone, since it may say where the
credential is kept. On the host, a refused `run` gives that id under the refusal, unless the
request was declined before it was admitted. 125 rather than 2 so it stays distinguishable from the
wrapped command exiting 2 itself, the same convention `env` and `docker` use for that distinction.
A session that cannot be reached is exit **1** and ran nothing. An answer that stops early once the
session has read the request is exit **1** too, and says
`the operation may have run; its result is unknown`: running it again may run it twice. So is an
answer to `list` or `secrets` that stops early, of which nothing is printed, and a run whose output
could not be written where the caller sent it (a full disk): the operation has run then.

**Output.** stdout and stderr come back only if the declaration shows them, and every credential
value found in either is replaced by `${NAME}` first. sbx reports, on stderr, when the output was
truncated at `max_output`, when the timeout fired, when [`stop`](#stop) ended it, and how many values
were substituted, that count is host-side, which is what makes it trustworthy (a `${NAME}` in the
text could have been printed by the command itself).

Apart from that substitution, the streams are the command's own bytes, written out unescaped: a
redirect (`sbx task run dump > dump.bin`) captures exactly what the command printed, and its colours
and progress lines show as it drew them. The same holds for a control sequence in the output, one
stored in a database row a query returns for instance: your terminal acts on it, as it would if you
had run the program there yourself. Pipe the output through `cat -v` to read it as text.

**`--json`.** One document on stdout and nothing else: the streams travel *inside* it, so a command
that writes to stdout cannot interleave with it, and everything sbx says as prose otherwise becomes a
field:

```
$ sbx task run db-query --param sql="SELECT id FROM users" --json
{
  "task": "db-query",
  "id": 7,
  "exit": 0,
  "stdout": "id\n1\n2\n",
  "stderr": "",
  "timed_out": false,
  "stopped": false,
  "truncated": false,
  "elapsed_ms": 412,
  "redacted": 0,
  "nonce": null,
  "refused": [],
  "refused_more": false,
  "output": null,
  "error": null
}
```

A JSON string holds text alone, so a byte of a stream that is not UTF-8 becomes U+FFFD in this
document. For output that is not text (an archive, a binary dump), leave `--json` out and redirect
stdout.

A stream the declaration **withholds** is `null`; one that ran and printed nothing is `""`.
`redacted` is the substitution count **over the streams you received**: a withheld stream's
substitutions are recorded in `sbx task logs` and are not reported here, because a count over output
that was never handed over is a number the command could choose and you could read. `nonce` is the
invocation's own part of the [placeholders](../tasks/output) under `nonce = true`, else `null`.
`refused` lists what [`spawn`](../configuration/task) blocked, one `{"caller": …, "target": …}`
each, with `caller` at `null` when the target alone decided: its paths are substituted exactly as
the output is, so a credential a command spelled into a program name comes back named rather than in
the clear. It names a hundred of them at most, and `refused_more` is `true` when there were others.
`output` is `{"path": …, "bytes": …}` when the operation declares one. A refusal is a
document too: `error` says why and `exit` is `null`, because nothing ran; the exit code is still
125. `id` is `null` only when the plane declined before admitting the request (an exhausted quota,
or an operation the session does not declare), where no invocation exists to name. From
[`result`](#result), `error` says why there is no result to give, which does not mean that nothing
ran: the invocation may be running still. `id` is then the one you asked for. `task` is `null` only
from [`result`](#result), when the session no longer knows which operation the invocation ran.

Inside a cage `--json` is refused, as `--detach` is. `run` prints the streams there, and what sbx
says goes to stderr, as on the host; `list` and `secrets` print the raw fields, one entry per line.

**A caller that leaves ends its invocation.** Ctrl-C, a closed terminal or a `timeout` around
`sbx task run` stops the operation on the same terms as [`stop`](#stop), from inside a cage as from
the host: its answer has no reader left, and it would otherwise keep one of the session's places,
and its [output directory](../tasks/output#producing-a-file-output), until its `timeout`. An
operation that must outlive the terminal is what `--detach` is for. One case is left to the
operation's `timeout`: inside a cage, a `SIGKILL` sent to the client alone gives it no chance to
close its connection.

### `--detach`

Start the operation and get its invocation id back instead of its result. The id is the whole of
stdout, so it assigns directly:

```
$ id=$(sbx task run nightly-dump --detach)
invocation 7 is running detached — `sbx task status` watches it, `sbx task result 7` collects what it produced
$ sbx task result "$id"
wrote 41822 rows
```

Everything you could act on is still decided **before** the id comes back: an unknown operation, a
value outside its bound, a variable not in `env_allow`, a [`spawn`](../tasks/execution#what-the-command-may-run-spawn)
entry that names no program of the task's cage, or an [output directory](../configuration/task)
another invocation of the same operation is already using. So an id means it is running. What can
only fail once it is under way, a credential that will not resolve, a proxy that will not start: is held and reported by [`result`](#result), not lost.

**Host-side only.** A detached invocation is watched with `status`, ended with `stop`, and collected
with `result`, and all three are host-only. A cage that could start one would be creating invocations
it can neither see nor end, and could hold several at once, which having to wait for each is exactly
what prevents.

**At most four run at once.** Separate from the session's call quota, which bounds how many
invocations are ever *started*, not how many run *together*: each live one holds a cage, a proxy and
a scope of its own. **Eight invocations run at once in all**, detached or not, and that wider ceiling
is what bounds an attached one: waiting for an invocation limits a caller to one at a time, and the
caller reaching the plane from the cage opens as many connections as it likes. A refusal names which
of the two ceilings you met, and [`status`](#status) shows what was holding it.

**It dies with its session.** The plane that runs a detached invocation is part of the session
process, so closing the session stops it. Detaching frees the *terminal*, not the session.

The end of the session waits up to one second for what it stops, so that the
[record](../configuration/observe) of a session that keeps one holds a line for it. An invocation
that takes longer is recorded as `cut`, with no exit code, and named in a warning. A detached
session writes that warning to its log. A session whose `sbx` is killed first, or ended along with
its terminal, can write neither: [`sbx session stop`](session#stop) leaves it the time to.

With `--json` the start is its own small document: nothing has run yet, so there is no exit code to
report:

```
$ sbx task run nightly-dump --detach --json
{
  "task": "nightly-dump",
  "id": 7,
  "detached": true,
  "error": null
}
```

## `result`

```
sbx task result <invocation> [--session <id>] [--json]
```

What a detached invocation produced: host-only.

The output is **identical** to what a foreground `run` would have printed, down to the exit code:
detaching changes when a result arrives, not what it is. The streams are already substituted and
truncated exactly as they would have been, and `--json` prints the same document as `run --json`,
except that `task` is `null` when the session no longer knows which operation the invocation ran.

It takes an **invocation id**, never an operation name: a result belongs to one run, and a name
would name several.

Reading a result does not consume it: a session holds the last **32**, so collecting one twice is
fine, and older ones are dropped to make room once past that. Four answers are kept apart, because
they call for different things:

| Answer | What it means |
|---|---|
| the result | it finished, and this is what it produced |
| `invocation 7 is still running` | give it time; [`status`](#status) is watching it |
| `its result is no longer held` | it finished, but 32 newer ones have since replaced it |
| `no invocation 7` | this session has never seen that id |

An invocation of the **foreground** is named as such, while it runs as well as after: its result
goes to the caller that waits for it, and is never kept here.

## `status`

```
sbx task status [<invocation>|<operation>] [--session <id>] [--json]
```

What the session is running **right now**: host-only.

```
$ sbx task status
session 318106 — /home/you/work/api
ID  OPERATION      ELAPSED      PID  STATE
 7  nightly-dump     42.3s   318204  detached
```

| Column | Meaning |
|---|---|
| `ID` | the **invocation id**: what `stop` takes, and what its log line will carry |
| `OPERATION` | which operation it is |
| `ELAPSED` | how long it has been running |
| `PID` | the cage's process, for `ps` and `systemd-cgls` |
| `STATE` | `running`, `detached` when nobody is waiting for it, or `stopping` once it has been asked to stop |

Every session offering operations is shown, with a `SESSION` column when there is more than one.
Narrow it with an invocation id, an operation name, or `--session`. A caller blocked on its own
`sbx task run` cannot see this, it is waiting for the answer. This is the view from another terminal, which is also
the only place a stop can come from, and where a [detached](#--detach) invocation is watched from
start to finish.

**The verbs share one number.** The id `status` shows is the id `stop` takes, the id `result`
collects a detached one by, the id `logs` carries once the invocation is over, and the id a stopped
`run` names in its report, so `sbx task status 7` while it runs and `sbx task logs 7` afterwards are
the same invocation. `--json` prints the invocations as [one document](#the-listings-as-json).

## `show`

```
sbx task show <invocation>|<operation> [--session <id>] [--json]
```

Everything about **one** of them, host-only. The listings answer "what is there" a line at a time;
this answers "what is *that*".

```
$ sbx task show 7
session 4081336 — /home/you/work/api
id           7
operation    nightly-dump
state        running
elapsed      42.3s
pid          318204
command      /nix/store/…/pg_dump --schema-only reporting
description  Dump the reporting tables
declared     /nix/store/…/pg_dump --schema-only {schema}
declared in  project
parameters   schema
{schema}     matching ^[a-z_]+$; required
timeout      60m00s
max_output   65536  (sbx default)
stdout       show
stderr       hide
credentials  PGPASSWORD
network      tcp://db.staging.internal:5432
output       /opt/sbx/task-out/nightly-dump
```

For an invocation that is over it reports what the log kept, how it ended, when, what it cost, and
then the same declaration, because an invocation *is* its declaration plus what one run of it did.
Naming an operation rather than an id gives the declaration alone.

A field the declaration leaves out has no line, and neither has an empty one, but for `spawn = []`:
it confines the command to itself, so it reads `(nothing beside the command)`. A value longer than
65,536 characters is cut there and ends in `…`, and the reason of a refused invocation is the one
the log kept, cut at 512. A line per parameter says what its value must satisfy. The variables the
declaration fixes in `env` are shown by name (`env names`), never with their value.

A [detached](#--detach) invocation reads as `state detached` while it runs, and once it is over its
state is how it *ended* (`finished`, `stopped`, `timed out`) with a separate `detached yes` line, detaching is orthogonal to how an invocation ends, and that line is what says its result went to
[`result`](#result) rather than to a caller.

**`declared in` is always here**, unlike the [listing's column](#list) which appears only when the
rows disagree: a reader asking about *one* operation is often asking exactly that.

**A ceiling the operation did not set itself says where it came from**, in parentheses beside it. An
operation is composed of its own `[task.<name>]` block plus whatever
[`[task.defaults]`](../configuration/task) it inherits, and those can live in different files, `declared in project` with a ceiling from your global `sbx.toml` is an ordinary situation, and being
told only the block would send you to edit a file that does not contain the value you are reading:

```
declared in  project
timeout      1m30s  (global [task.defaults])
max_output   65536  (sbx default)
```

Nothing in parentheses means the operation's own block set it: the case a reader already assumes.

**Never an environment value.** A task's credentials are resolved for one invocation and held nowhere
this can reach, so their absence is structural rather than a filter that could be forgotten; what is
shown is their names, which is what a substituted value is reported as anyway. The `command` line is
the task's own, with this invocation's parameters substituted in: a credential never travels there.

A field with nothing to say is left out rather than printed blank. `--json` prints the fields as
[one document](#the-listings-as-json).

## `stop`

```
sbx task stop <invocation|operation> [--session <id>]
```

End one running invocation, named by the id `status` shows, or by the operation's own name when
only one of its invocations is running. A number is read as an id first, and a name matching several
running invocations is an error listing them rather than a guess at which to end.

```
$ sbx task stop 7
stopped invocation 7
```

The cage is torn down, so nothing the operation started outlives it. The caller gets its result with
whatever the command produced up to that point, marked **stopped**: which stays distinct from the
`timed_out` that ends an invocation the same way: one is the declaration's ceiling firing, the other
is you deciding.

**Stopping is not instant, and the answer says which happened.** A request that lands while the
invocation is still resolving a credential or standing up its proxy is honored once that step
returns:

| Answer | Meaning | Exit |
|---|---|---|
| `stopped invocation <id>` | it ended | 0 |
| `<id> was asked to stop and is still finishing` | accepted, not yet done | 1 |
| `invocation <id> had already finished` | too late, and nothing to do | 0 |
| `no invocation <id> here` | this session holds no record of that id | 2 |

A name is held to the same rule: one the session does not declare exits 2, and one it declares that
is not running exits 1.

An artifact in an [`output = true`](../tasks/output#producing-a-file-output) directory stays
as the stopped command left it: partial, and only the next invocation clears it.

## `logs`

```
sbx task logs [<invocation>|<operation>] [--session <id>] [--json]
```

The session's invocation log, **host-only**, because the recorded party does not get to read the
record. `sbx task log` is an accepted alias.

```
$ sbx task logs
session 318106 — /home/you/work/api
ID  TIME      OPERATION  EXIT   TOOK  NOTE
 1  17:00:00  db-query      0  214ms  1 credential value(s) substituted
 2  17:00:15  db-query      -    0ms  refused: parameter `sql` does not match its declared pattern
 3  17:04:49  nightly     137   3.0s  stopped
```

| Column | Meaning |
|---|---|
| `ID` | the **invocation id**: the one `sbx task status` showed while it ran |
| `TIME` | local time of day when the invocation finished |
| `OPERATION` | the operation's name |
| `EXIT` | the command's exit code, or `-` when nothing ran |
| `TOOK` | how long it took |
| `NOTE` | the refusal reason, or what happened to it: detached, stopped, timed out, output truncated, credential values substituted |

The id is drawn when an invocation **starts** and its line is written when it **ends**, so two
overlapping invocations appear in the order they finished and their ids can read out of order. An id
of `-` marks a request refused before it was admitted at all, so no invocation exists for an id to
name: the session's quota was exhausted, or the request named an operation the session does not
declare. A repeat of either is not recorded again while its first line is still in the log.

Name an operation to see only its invocations, or an invocation id to see just that one.

Neither the command nor any parameter value is recorded: the command is fixed by the declaration, and
a value can carry a secret. The log is in-RAM, bounded (512 invocations, and it says how many older
ones fell out), and dies with the session, unless [`[observe] record`](../configuration/observe)
keeps it on disk, where [`sbx logs <id>`](logs) reads it once the session is over. `--json` prints
the invocations as [one document](#the-listings-as-json).

## The listings as JSON

On the host, `list`, `secrets`, `status`, `show` and `logs` take `--json`, for a program to read.
Standard output then holds one document and nothing else. The warnings stay on standard error, and
the exit code is the one the table has. A name no session is known to declare prints no document,
and neither do sessions none of which could be read: standard error says why, as it does for the
table.

```
$ sbx task status --json
{
  "running": [
    {
      "elapsed_ms": 42310,
      "id": 7,
      "operation": "nightly-dump",
      "pid": 318204,
      "session_pid": 318106,
      "state": "detached"
    }
  ],
  "sessions": [
    {
      "pid": 318106,
      "project": "/home/you/work/api"
    }
  ],
  "unanswered": []
}
```

An empty listing is an empty list, never a sentence, and a value there is none of is `null`. Every
listing names the sessions it is from, those that hold nothing included, and the ones it lacks:

| Key | Value |
|---|---|
| `sessions` | the sessions that answered, each with its `pid` and the `project` it was launched from |
| `unanswered` | the sessions that did not, each with its `pid` and the `error`. While there is one, the listing is partial |

Each row carries the `session_pid` it belongs to, whether or not the table would show a `SESSION`
column, and its own keys:

| Verb | List | Keys of a row |
|---|---|---|
| `list` | `operations` | `name`, `description`, `params` (the names), `timeout_s`, `stdout` and `stderr` (`show` or `hide`), `output` (the directory it writes into), `missing_tools`, `declared_in`, and `running`, how many invocations are live, `null` when the session did not say |
| `secrets` | `credentials` | `name`, `operation`, `description`, and either `encode`, the form the command's environment carries it in, or `to`, the destination sbx attaches it to; the other is `null` |
| `status` | `running` | `id`, `operation`, `elapsed_ms`, `pid`, `state` |
| `logs` | `invocations` | `id` (`null` for a request refused before it was admitted), `operation`, `state`, `started_epoch_ms`, `at_epoch_ms` (when it ended), `elapsed_ms`, `exit` (`null` when nothing ran), `refused` (the reason, or `null`), `redacted`, `truncated`, `timed_out`, `stopped`, `cut`, `detached` |

`logs` adds `evicted`, one `{"pid": …, "count": …}` for each session whose older invocations fell
out of its log.

`show` answers about one thing, so its document is that thing and not a list:

| Key | Value |
|---|---|
| `session_pid`, `project` | the session that answered |
| `fields` | the lines of the text form, under the same names with `_` for a space. A number is a number, times in milliseconds (`elapsed_ms`, and `at_epoch_ms` for when it ended), `detached` and `nonce` are `true` when they are there, and a list is one text, its items apart by a comma and a space |
| `parameter_bounds` | what the value of each parameter must satisfy, by name |
| `spawned_programs` | what each program the command may run may run in turn, by program |
| `inherited_from` | the ceilings the operation did not set itself, each with where it comes from |
| `also_declared_in` | the other sessions that declare the same name |
| `unanswered` | as in the listings |

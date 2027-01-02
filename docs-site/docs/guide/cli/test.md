---
description: "Report whether an access would be allowed, and why, without launching anything."
---

# `sbx test`

```
sbx test net [--app <name>] [-X|--method <verb>] [--json] <url|tcp://host:port>
sbx test fs [--app <name>] [--json] [--] <path>
sbx test proc [--app <name>] [--caller <path>]... [--json] <program>
```

A diagnostic surface that reports whether an access would be allowed, and why. No
launch, no nix, no network: it reports a verdict against the resolved policy.

The verdict is in the output, never in the exit code: a DENIED exits 0 like an ALLOWED, for all
three kinds. A non-zero code means that no verdict was given. A script reads it with
[`--json`](#the-verdict-as-json).

Each kind answers by calling the **same** decision the enforcing path calls, rather than
re-deriving a verdict of its own. A tester carrying its own copy of the rule would eventually
disagree with what the cage does, and it would disagree silently.

For the same reason, each kind resolves its policy the way a launch resolves it: a named app's
overlay first, then the ambient `SBX_*` [one-shot override](../configuration/overrides), which
beats that overlay exactly as it does at launch. A verdict read while the shell carries an
override is therefore the verdict that launch would get. Override flags on the command line
belong to the launching verbs, so `sbx test` does not take them; export the variable instead if
you want to ask about a posture you have not written to the file.
What a launch says of the variable is said here too: a key or a table of it that goes unread, and
each security field it sets.

It also refuses where that launch would refuse (exit 2): a config file that cannot be read, or a
restriction sbx cannot apply, such as an `[fs]` entry the grammar refuses or a `deny` entry it
cannot classify, is named and no verdict is given, since it would describe a cage that never
runs. Under `--app`, the app's own entries count too.

See also: [`sbx net`](net) · [`sbx fs`](fs) · [`sbx proc`](proc) · [the `[fs]` table](../configuration/fs) · [Network modes](../networking/modes) · [Rule grammar](../networking/rules) · [Egress observability](../networking/observability).

## `sbx test net`

Reports **ALLOWED / DENIED / WOULD ASK** and the rule that decides it, against the
effective [egress policy](../networking/modes) a launch would serve. A request refused for its
method alone is told the rule that names its destination under other methods. The built-in
self-equip allow-set is included, and a declared [credential injection](../secrets/injection)
is noted (by header and source, never the value, and not resolved). Of two that write one header,
the one the proxy sends is noted; one held for some programs (`by`) is noted as theirs. A
destination [reserved for named programs](../configuration/network#destinations-reserved-for-named-programs-reserve)
is reported with them, since any other program is refused there; where several reservations cover
it, a program has to be named by each. Reflects the
[trust gate](../concepts/trust): an untrusted project's policy is dropped. The rule and the
credential are written as text, as [`sbx config show`](config) writes them: a control
character, a character that reorders a line or a line separator is written out as an escape
(`\x1b`, `\u{202e}`, `\u{2028}`, a line break as `\x0a`).

| Option | Meaning |
|---|---|
| `<url>` | the URL (or a bare host, completed to `https`) to test. A `#fragment` is left out, as a client leaves it out, and a line after the verdict says so |
| `tcp://host:port` | test a raw L4 splice instead: reports **SPLICED / NOT SPLICED**, and, where a `deny` suppressed the splice, what a `GET` over HTTPS gets instead |
| `-a, --app <name>` | test against that app's effective policy (baseline + overlay) |
| `-X, --method <verb>` | the HTTP method to test (default `GET`); a `{GET}` rule only matches that verb (ignored for `tcp://`) |
| `--json` | print the verdict as [a JSON document](#the-verdict-as-json) |

Under a `shared` or `none` network posture there is no policy to test a URL against: one line
says so (every URL reachable, or none) and the command exits 0 without a verdict.

## `sbx test fs`

Reports **DENIED / READ-ONLY / OPEN** against the [`[fs]`](../configuration/fs) masks a launch
mounts, and names the entry that decides. When a directory above the target is what closes it,
the covering path is named too, because the pattern alone does not say why that name is shut.

| Option | Meaning |
|---|---|
| `<path>` | the project path to ask about, absolute or relative to the project; a path in a read-write bind is answered too, for the files the project's git reads there ([where the cage writes](../configuration/fs#where-the-cage-writes)). Write `--` before one that opens with a dash |
| `-a, --app <name>` | test against that app's effective policy (baseline + overlay) |
| `--json` | print the verdict as [a JSON document](#the-verdict-as-json) |

```sh
sbx test fs secrets/token               # is this closed?
sbx test fs certs/client.pem            # read-only, or open?
sbx test fs -a claude-code prod.key     # under that app's overlay
sbx test fs -- --all                    # a file whose name opens with a dash
```

```
fs: 2 denied, 1 read-only
  DENIED  /home/you/project/secrets/token
  by `[fs] deny` entry `secrets/`, which closes `/home/you/project/secrets` above it
```

The path **need not exist**. A denied directory is an empty one inside the cage, so a file that
appears there later in the session is unreachable too, and that is the answer this reports: a name
nothing bears yet reads as `DENIED` under such a directory. Anywhere else it reads as `OPEN`, since
the masks are laid on what the launch finds. When an entry names it, as `*.key` does `new.key`, the
answer says so: the file is open for the session that creates it, and closed from the next launch
on. A directory sbx holds for git, such as `.git/hooks`, is held before it exists: a launch creates
it, empty, and stops when it cannot, and the answer says that it is not there yet. Symlinks are
followed, since a mask names a link's
target rather than the link, except on the way to the files git reads, where a link refuses the
launch and so this report too ([the git files](../configuration/fs#read-only-without-an-entry-the-project-config-and-git)).

The expansion's own warnings are printed here as well, which is half of what the verb is for: an
entry that matched nothing, a symbolic link an entry goes through, a second hard link reaching a
file an entry closes (one inside a closed directory is not looked for), a path git tracks, a
project whose root is itself a git directory. A
refusal, a mask the expansion cannot place (such as when the project directory does not resolve, the masks need
more mounts than the ceiling, a path an entry names cannot be read), exits 1 with no verdict: it is
fatal here for the same reason it is fatal to a launch, because a run without the masks
leaves open exactly the paths the policy closes.

### What it cannot tell you

Two things, and they are different in kind.

`[fs] scan` is the other half of the same table, and this verb cannot answer it: that lens decides
at **each open**, on what the file holds, so there is no verdict without the bytes and the launch
that reads them. Its presence is reported, never a result.

And unlike its siblings, this verb reports no [trust gate](../concepts/trust) on the masks,
because there is none. A project closing its own files off gains nothing it could turn on the
user, while dropping its masks would leave a file the project asked to close wide open, so `deny`
and `readonly` apply from an untrusted project too. The two gated keys are `scan_max_kb`, which
raises how much of a file the content lens reads past, and `git_writable`, which lifts the
read-only default on what git reads in the project (`.git/hooks/`, `.git/config`, a `.git`
file, `.git/modules/`). Those defaults, and the project config and its mise files, are reported as protected by
sbx itself. So is every path of a project that is in one of sbx's own directories, its
configuration's or its data's: a launch mounts it read-only.

## `sbx test proc`

Reports **ALLOWED / DENIED / PARKED** against the effective [`[proc]`](../configuration/proc)
exec policy a launch enforces, and names the mode that decides a program no rule matches.
Reflects the [trust gate](../concepts/trust) the same way: an untrusted project's `[proc]` is
dropped, so the tester reports the baseline rather than the policy the file asks for. Under
`mode = "off"` and `mode = "observe"` one line says that every program runs, and the command exits 0
without a verdict: nothing is refused there, a program a `deny` rule names included.

| Option | Meaning |
|---|---|
| `<program>` | the exec target to test: a full in-cage path (`/nix/store/…/bin/git`), as the supervisor sees it, or a name alone (`curl`), which only the rules without a `/` are compared with |
| `-a, --app <name>` | test against that app's effective policy (baseline + overlay) |
| `--caller <path>` | one link of the chain leading to the exec, outermost first; repeatable |
| `--json` | print the verdict as [a JSON document](#the-verdict-as-json) |

```sh
sbx test proc curl                      # would this be blocked?
sbx test proc git -a claude-code        # under that app's policy
sbx test proc rm --caller /bin/sh       # under a [proc.callers] graph
```

```
proc: enforce (denylist — everything not denied runs)
  DENIED  curl
```

`--caller` matters only under a [caller graph](../configuration/proc), where what may run depends
on **who** runs it. Under one, a verdict asked without a caller answers a different question than
a real exec does, so the tester says as much rather than letting an unexpected `DENIED` be read as
the policy's answer.

A real exec carries a path, so a rule such as `/usr/bin/curl` decides it and says nothing of the
name `curl` typed here. When the policy has such a rule for the name you gave, and it could change
the verdict, the tester names it and asks for the full path.

### What it cannot tell you

The verdict is what the **rules** say about the program you named. It is not what a particular
`execve` would resolve to, because that part needs a live process: on a real exec the supervisor
resolves the target through the calling process's own `/proc` entry, follows a `#!` line and a
dynamic loader's argument to the programs they really run, and decides each of them; a target it
cannot read is refused as soon as the policy holds a rule.

So a script that passes here may still be refused in the cage for its interpreter, and the way to
see that is the feed: [`sbx proc logs`](proc#logs) on an observed session.

## Paths that servers read differently

The proxy answers `400 bad-request`, whatever the rules say, to a path that the server could read
otherwise than the policy did: a raw `\`, or a `..` whose effect depends on the server
(see [architecture](../networking/architecture)). `sbx test net` reports it as refused and says why:

```
$ sbx test net https://api.example.com/admin//../users
network: deny (allowlist — only listed and built-in hosts reach)
DENIED   https://api.example.com/admin//../users
  the proxy answers `400 bad-request` ahead of the allowlist: the request target carries a `..` that servers resolve differently, after an empty segment (`//`), an encoded `/` or a `;`; send the path it resolves to
```

## Private and internal addresses

A permitted request meets one more check on the wire: the proxy resolves the host and
runs its [SSRF guard](../networking/architecture#the-ssrf-guard) on the address, which
admits a private or loopback one only when the deciding rule names **that exact host**.
`sbx test net` replays that guard, so a target it reports as allowed is not stopped there. It answers
for the destination and not for the program: [what can still decide
otherwise](../networking/observability#sbx-test-net) is listed with
the verdicts.

```
$ sbx test net https://127.0.0.1/
network: deny (allowlist — only listed and built-in hosts reach)
DENIED   https://127.0.0.1/
  the policy allows it (allow rule: re:.*), but the proxy refuses the address at connect time: an address that is not the public Internet's (loopback, private, or a range IANA set aside) is reachable only when the deciding rule names that exact host and the operator wrote it: a built-in rule never opens one
```

Naming the host exactly (`allow = ["db.internal"]`) is the deliberate act the guard admits, and
the verdict is then a plain ALLOWED. A bare address other than the loopback is different over
`https://`: the proxy refuses its `CONNECT` with `ip-literal` before any rule is read, so the
verdict is DENIED whatever `allow` says. Reach it with `tcp://192.168.1.10:<port>`.

The guard needs an address, and this command resolves nothing (no network). So on an
**IP literal** the verdict is exact, while on a **name** under a rule that does not
name it exactly (a `re:` regex, a `*.domain`, an allow-by-default posture) it can only
state the condition:

```
  note: if this name resolves to a private or loopback address, the proxy refuses it at connect time (no rule names this exact host)
```

A link-local address (the cloud metadata one among them), a multicast, or the
unspecified address is refused however the policy is written, exact rule included.

## The verdict as JSON

With `--json` each kind prints one document on standard output, in place of its lines. The
warnings of the configuration stay on standard error, and where no verdict can be given nothing is
printed on standard output. A field that does not apply is `null`, `false` or an empty list, never
left out. The texts are raw: what the lines write as an escape is the character itself here.

```
$ sbx test net --json https://api.github.com/user | jq '{verdict, reason, rule}'
{
  "verdict": "denied",
  "reason": "denied-default",
  "rule": null
}
```

`sbx test net`:

| Key | Value |
|---|---|
| `app` | the app whose overlay the answer is for |
| `mode` | what an unmatched request meets: `deny`, `allow` or `ask`; or `shared` (every request is `allowed`) or `none` (every one is `denied`), under which no rule is read |
| `target` | what was tested, as a client sends it |
| `plane` | `https`, `http` or `tcp` |
| `method` | the method tested, `null` for `tcp://` |
| `verdict` | `allowed`, `denied` or `ask`; for `tcp://`, `spliced`, `not-spliced` or `denied` |
| `reason` | why it is denied, in the words of [`sbx net logs`](net#sbx-net-logs): `denied-default`, `denied-by-rule`, `denied-method`, `ip-literal`, `bad-request` or `ssrf-blocked` |
| `rule`, `source` | the rule that decides, and `config` or `builtin` for where it is from. For `ssrf-blocked` it is the rule that allows an address the proxy refuses all the same, and for `denied-method` the one that names the destination under other methods |
| `any_host` | that rule allows every host, so the answer says nothing of this one |
| `fragment` | the part of the URL after `#`, which was left out of the test |
| `reserved` | the [reservations](../configuration/network#destinations-reserved-for-named-programs-reserve) that hold the destination, each with its `rule` and the programs it is held for (`by`): each of them has to name a program |
| `refused_if_private` | the host is a name, and the proxy refuses it if it resolves to a private or loopback address |
| `exempt_from_proxy` | the cage reaches this host without the proxy, so the verdict does not open it |
| `reached_without_tunnel` | with `ip-literal`: a client that sends the request without a `CONNECT` is let through |
| `injected` | the credentials the proxy would add: the `headers` each writes, its `sources`, and the programs it is held for (`by`, empty for all). Never a value |
| `over_https` | for a splice a `deny` suppressed, the same document for a `GET` over HTTPS |

`sbx test fs`:

| Key | Value |
|---|---|
| `app` | the app whose overlay the answer is for |
| `denied`, `readonly` | how many paths the masks close, and how many they hold read-only |
| `path` | the path asked about, with the links on the way to it followed |
| `verdict` | `denied`, `read-only` or `open` |
| `by` | the list that decides, `deny` or `readonly`, or `sbx` for what sbx protects itself; `null` for an open path |
| `entry` | the entry of that list |
| `covering` | the path that is covered, when it is one above `path` |
| `in_bind` | the path is in a read-write bind, which no `[fs]` entry names |
| `created_at_launch` | what covers the path is a directory that is not there yet, which a launch creates, empty |
| `to_come` | for a path where nothing is yet, the entry that covers it from the next launch on: `by`, `entry`, and `directory` when it covers a directory alone |
| `scan` | how many shapes `[fs] scan` looks for as a file is opened, which this verb does not answer |

`sbx test proc`:

| Key | Value |
|---|---|
| `app` | the app whose overlay the answer is for |
| `mode` | the `[proc] mode`. Under `off` and `observe` every program is `allowed` |
| `program`, `caller` | the program, and the chain `--caller` gave |
| `verdict` | `allowed`, `denied`, or `ask` for one that is parked |
| `caller_needed` | what may run depends on who runs it, and no `--caller` was given |
| `path_needed` | the rules that hold a path and could change the verdict of a program given as a name |

## Examples

```sh
sbx test net https://api.github.com
sbx test net api.github.com --method POST
sbx test net --app claude-code https://api.anthropic.com/v1/messages
sbx test net tcp://db.internal:5432
sbx test net https://127.0.0.1/          # the address guard, replayed
```

`sbx test net` tests **one URL**; to list the effective rules, use
[`sbx net rules`](net).

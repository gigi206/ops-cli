---
sidebar_label: "[proc]"
description: "The process and exec lens: observing what the agent runs, and blocking it."
---

# `[proc]`: process/exec observation and enforcement

```toml
[proc]
mode  = "off"            # off | observe | enforce | ask
allow = ["git", "rg"]    # exec targets that always run; only bites under `ask`
deny  = ["curl", "ssh"]  # exec targets that are blocked
```

The `[proc]` field governs the **process/exec lens**: what `sbx proc` sees, and: under `enforce`
or `ask`, what an in-cage agent is allowed to `execve`. It is the exec analogue of
[`network`](network): a **security field**, honored from the global config or a **trusted**
project and dropped (with a warning) from an untrusted one: an untrusted project may neither forge
nor loosen the enforcement of its own agent. It can be set on the baseline **or** per app
([`[app.<name>.proc]`](apps)); an app's policy replaces the baseline's for that app.

A table without a `mode` keeps its `allow`/`deny` lists and inherits the posture from the
parent layer. When that posture is `off` or `observe`, none of its rules is enforced, and `sbx`
warns about it. An unrecognized `mode` **stops the launch**, naming it: sbx will not guess, and
leaving the table out would keep the parent posture, so a misspelled `enforce` over a global
`off` would run the lens off. An app's unrecognized `mode` stops that app's launch alone, and
`sbx config show` still answers.

## Layering

A `[proc]` **replaces** the one of the layer below, its `allow` and `deny` lists included: only an
omitted `mode` carries down. A trusted project's, an app profile's or a one-shot override's
therefore lets run what the layer below blocked, unless it blocks it too. `sbx` names the `deny`
rules left behind that way, the first ten of them and how many others. With `mode = "enforce"` and `deny = ["curl"]` in the global config, and
`deny = ["ssh"]` alone in the project's table:

```text
sbx: warning: .sbx.toml: this `proc` posture replaces the one below it rather than adding to it, so `deny` rules the layer below carried do not apply to what runs here: `curl`. To keep them, re-declare them under `deny` in a `[proc]` table here
```

Under a mode that enforces none of them, `off` or `observe`, the message adds the mode to write
beside them. Nothing is said for a rule the new table keeps, or covers with a wider one (`cur*`
covers `curl`).

The command that brings it says so at once, as a note: `sbx config set`, `rm`, `unset` and `edit`,
and [`sbx proc undeny`](../cli/proc#unallow--undeny) where the rule it takes out restated one of
the layer below. `sbx app import` says it of the profile it installs, as a warning.

## Why observe or enforce exec

Egress controls where an agent may connect; `[proc]` controls what it may run. An agent that may execute anything can pipe a secret into `curl`, open an `ssh` session, or run a compiler as a download proxy, all without touching a blocked host. `observe` answers the audit question (`sbx proc logs`: what did it spawn), `enforce` blocks the named programs before the syscall runs, and `ask` parks anything undecided for a live decision. Reach for it when the risk is the program, not the destination.

## Modes

| Mode | What it does |
|---|---|
| `off` (default) | no enforcement, and no capture unless `--observe` or an [`[fs] scan`](fs#scan-closing-a-file-by-what-it-holds) asks for it |
| `observe` | capture spawns via a cheap `/proc` poll (`sbx proc logs`), no blocking, the same feed as [`--observe`](../cli/run#observing-a-run---observe); with an `[fs] scan`, through the supervisor that reads the scan |
| `enforce` | **block** a `deny` exec target before the syscall runs; everything else runs (a denylist) |
| `ask` | block `deny`, run `allow`, and **park** an unmatched target for a live [`sbx proc pending`](../cli/proc#pending) decision |

Under `enforce`/`ask` the lens uses a **seccomp user-notification** gate: every `execve`/`execveat`
traps to a host-side supervisor that decides it. A `deny` returns `EPERM`: the syscall **never
runs** (there is no time-of-check/time-of-use window on a refusal). Capture is then exact (no poll
gap), and `sbx proc logs` shows each spawn with its verdict.

The gate covers the whole process **tree**, not just the command sbx starts: the filter is inherited
across `fork` **and** `exec`, so a program an allowed one runs, and one *that* runs in turn, traps
the same supervisor. A rule therefore reads as *"this may run in this cage"*, at any depth, rather
than *"the agent may run this"*. What you run yourself with
[`sbx session attach`](../cli/session#attach) is born outside that tree and is not under the gate;
`attach` says so.

## Rule grammar

Each `allow`/`deny` entry is a shell-style glob (`*` = any run, `?` = one character):

- a rule **without** `/` matches the exec target's **basename**: `curl` blocks `/usr/bin/curl`
  and any other `curl` on `PATH`;
- a rule **with** `/` matches the **full exec path**: `/usr/bin/*`, `/nix/store/*/bin/git`.

Matching is otherwise exact (`curl` never matches `curlish`), and **`deny` always wins** over
`allow` (an entry in both is denied).

### Prefer a basename, and what a path rule costs

Both shapes are accepted, and a launch **warns** when a rule that decides something is written as
a path, because the shape promises more than the lens delivers. `sbx proc deny` and `sbx proc allow`
say the same of the rule they add, as they add it. The two limits differ by direction:

- A path `deny` matches that spelling and no other. No symlink is resolved, so `deny = ["/usr/bin/*"]`
  says nothing about the same program reached as `/tmp/mycurl` or through a bind mount. A basename
  rule (`curl`) holds wherever the program is spelled *from*, which is the form to reach for, and
  the word to read closely is *from*: it is the directory that stops mattering, not the name. A
  rule names, and a copy renames, so `cp /usr/bin/curl ./x` produces a program no rule about `curl`
  speaks about. That is not a hole a stricter rule closes, it is what deciding by name is; see
  [Honest scope](#honest-scope). sbx ships no `[proc]` rules of its own: the rules in force are the
  ones you write, so there is no worked denylist to copy the shape from.
- A path `allow` is a guard-rail rather than a guarantee. The supervisor reads the target, decides,
  and then the kernel **re-resolves** it to run it, so a second thread in the cage can point the name
  elsewhere in between. Refusing a path is not exposed to this (the syscall never runs); allowing one
  is. Write an `allow` to keep a program working, not to prove that only that program ran.

Neither warning stops the launch: a path rule is sometimes exactly what you mean, and the warning is
there so the choice is made knowingly.

## Posture: a denylist, by design

`enforce` is a **denylist**: everything runs except an explicit `deny`. A coding agent spawns
constantly (compilers, `git`, language servers), so a default-deny allowlist would brick it; the
denylist lets you block the specific things you don't want an agent reaching for: `ssh`, `curl`,
`sudo`, a package manager: while it works normally otherwise.

`ask` is stricter: an unmatched target parks. Because a coding agent spawns so much, `ask` is meant
to run against a **populated `allow` list** (the tools you trust it to use), with `deny` for the
ones to always refuse and the interactive prompt for the genuinely-new. A parked `execve` that is
not decided within two minutes is **auto-denied** (fail-closed), so a process tree never hangs
on a stalled decision. A [desktop notification](notify#what-waits-for-your-answer) says that it waits.
A target that is not there is not parked: the `execve` fails as it would with no policy.

## Honest scope

A `deny` is a **hard stop on the `execve` it names**, even against a hostile agent. Two ways around
a seccomp exec gate are closed by the kernel: a foreign-ABI `execve` (the i386 compat call from a
64-bit process) is *killed* by the mandatory syscall denylist's architecture guard rather than
slipping through, and an agent cannot install its own notification filter to intercept its own
`execve`s (the kernel allows only one such listener, held here by the launcher). Four more, where
one `execve` runs a program it does not name, are closed by sbx and described under
[what one `execve` can run](#what-one-execve-can-run). So `deny = "curl"` stops every `execve`
whose target is *named* `curl`, from whatever directory, and behind whatever interpreter.

What it does not stop is a *different* program, and that is the first of the seven reasons this is a
guardrail rather than a full containment boundary:

- a rule decides a **name**, and a cage that can write a file can give the same bytes another one:
  `cp /usr/bin/curl ./x && ./x` is a program no rule about `curl` names. Nothing decided by name
  reaches that, which is why `[proc]` is a way to keep an agent off the tools you did not mean it
  to reach, and not a way to bound what it can do with the ones it has;
- an agent can do harm **in-process** (in its own interpreter) without `execve`ing anything at all, which is also why `allow`ing a shell or a language runtime concedes most of the gate: what it does
  with its own builtins never reaches a syscall to decide;
- **what sbx starts for the cage runs outside the gate**: the filter covers the command and its
  children, and the private bus of [`dbus = true`](dbus) is started ahead of it. The app chooses the
  services that bus launches, their environment, and the handler an address opens, so a program a
  rule refuses still runs when the bus starts it. A launch that has both says so;
- the same holds, one launch later, for the tools sbx installs in the cage: the `mise` that equips
  them reads the configuration in the cage's home, which can name a file for it to source;
- and for what the configuration has sbx's steps load. The ones that start ahead of the command
  (the way out to the network, the tools' install) run in the cage's environment, on files sbx pins
  read-only. An [`env`](env) that sets `LD_LIBRARY_PATH`, another `LD_*` name, `GCONV_PATH` or
  `OPENSSL_CONF` has them load what it names as well, and an agent that can write there has a later
  launch run it outside the gate. A launch that has both says so: set such a variable on the command
  that needs it instead (`sbx run -- env LD_LIBRARY_PATH=lib ./tool`);
- `allow`/approval re-runs the real syscall, which is **TOCTOU-racy** against an adversary that swaps
  the path argument after the check, so *refusing* a path is hard, but *approving* a specific one is
  a guardrail;
- deciding by **name** means reading the target out of the process that is parked in the `execve`,
  which the kernel grants only to a process allowed to trace that one. A launch is allowed for what
  its own cage starts, a process that closes its memory to its neighbours (`PR_SET_DUMPABLE`)
  included. A process it still cannot read has its `execve` refused as soon as the policy holds one
  rule, and sbx says so once. On a host that restricts `ptrace` further than the usual scope that can
  be every one of them, and the command does not start. The mode's default decides only an `execve`
  that carries no name at all, one with an empty path or through a descriptor that is not open: the
  first such decision warns, and the total is reported when the run ends. Where sbx is allowed to
  read the process but the name sits in memory
  its read does not reach, `memfd_secret` memory for instance, the call is refused with `EFAULT`
  instead of given the default, because the kernel itself reads that name. A path that sbx reads
  and that is not UTF-8 text is refused as well, under `ask` and under `enforce` with at least one
  rule: no rule can be matched against such a name, and a cage makes one with a single `mkdir`.
  Under `ask` it is refused without being put to you. `sbx proc logs` shows it with each such byte
  written `\xNN`. The cost falls on a project kept in a directory whose name is not UTF-8: a
  program in it is refused by its absolute path and still runs by a relative one.

So the cage's real confidentiality/integrity boundaries stay what they always were: confinement by
absence (a secret that isn't mounted can't be read) and the [network allowlist](network). The store
at `/nix` is not one of them: a launch binds a per-project copy of it read-write, under the uid that
owns its files, so the programs a rule may name sit in a tree the cage may also rewrite. What that
per-project copy protects is the *shared* store behind it, which no cage ever writes into. `[proc]`
adds **visibility and a hard veto on what the agent execs** on top of the two that are boundaries.

The `enforce`/`ask` feed (`sbx proc logs`) shows the resolved **exec path** the agent is running (the
thing policy matches on), not the full argv: a `curl https://…` appears as `…/bin/curl`.

## What one `execve` can run

One `execve` can run a program other than the one it names, and sbx decides both. Three shapes reach
that far:

- **A dynamic loader on the command line.** `ld-linux-x86-64.so.2 /usr/bin/curl` is a single
  `execve` whose path is the loader's, so a `deny = "curl"` matched on that path alone would not
  fire. sbx reads the loader's own argument list and decides the program it names too, taking the
  stricter of the two answers. Options that consume the next word (`--library-path`, `--preload`)
  are stepped over rather than mistaken for the program. The loader is recognised by its name
  (`ld-*.so*`, `ld.so*`), so a copy or a link under another name is a program no rule names, the
  same limit [Honest scope](#honest-scope) states for any other renamed program.
- **A `#!` line.** `./deploy.sh` starting with `#!/bin/sh` is a single `execve` as well: the kernel
  reads the line and runs `/bin/sh` inside that same call, with no second syscall to notify. sbx
  reads the first 256 bytes of the target, the amount the kernel itself reads, and decides the
  interpreter too. So `deny = "sh"` stops a shell script, not only a shell typed at a prompt. Nor
  does the kernel stop at one line: an interpreter that is itself a script hands the exec on again
  inside the same call, so sbx follows the chain to the kernel's own limit and decides every link:
  a script naming a script naming `/bin/sh` is still stopped by `deny = "sh"`. A chain longer than
  that limit is refused with the `ELOOP` the kernel itself would answer.
- **An ELF header.** A binary names in its own header (`PT_INTERP`) the program the kernel starts
  first, inside the same `execve`. In an ordinary binary that is the dynamic loader, but a cage can
  write one that names any statically linked program. sbx reads the header and decides that program
  too, for the file the `execve` names and for every interpreter a `#!` line leads to: with
  `deny = "curl"`, a file whose header names `/usr/bin/curl` does not run. A name ending in `.so` or
  `.so.<version>` is taken for a loader and is not decided, so an `allow` list does not have to name
  the loader of the programs it lists, and a `deny` on a loader stops the command line above rather
  than every dynamic binary. A program copied under such a name is, again, a program no rule names.

In every shape the interpreter's **arguments** are not decided, only the program:
`#!/usr/bin/env python3` is decided as `/usr/bin/env`, and `ld.so /bin/grep curl` is not refused by
a rule about `curl`. A payload written in an argument therefore runs only under an interpreter a
rule already allows.

A `#!` line that names a dynamic loader is where the first two shapes meet, and there the argument is the
program: `#!/lib64/ld-linux-x86-64.so.2 /usr/bin/curl` runs `curl` inside the same `execve`. sbx
decides it like the loader's own command line. A line that ends on an option taking a value, such as
`--library-path`, leaves the program to whatever arguments the script is called with; nothing in the
file names it, so the exec is refused whatever the policy.

Four more things follow, and all are deliberate:

- **A file sbx can execute but not read is refused.** A script in mode `0111` is unreadable even to
  its owner, yet the kernel still runs its interpreter, and a payload spelled in the interpreter's
  argument never needs the script at all. Since what the `#!` line would have said is exactly what
  could not be established, the answer is a refusal. The cost: an execute-only file does not run
  under an exec policy, however it is spelled.
- **A path leads where the cage's own kernel takes it.** sbx walks it one name at a time from the
  cage's root, or from the directory the cage stands in, so a symlink whose target starts with `/`
  stays in the cage, and the script behind it is decided like any other. So is one behind a link of a
  `/proc`: `/dev/stdin`, `/dev/fd/<n>` and `/proc/self/root/<path>` lead to what the calling process
  has there, in whichever `/proc` the path goes through, and where the cage mounted something over
  such a link, to what it mounted. A path that leads nowhere is answered as the kernel answers it, so
  a program looked up in several `PATH` directories is found in the one that has it.

  Where sbx cannot tell what a path means to the caller, it refuses the exec, whatever the policy.
  That takes a `/proc` in which the cage covered several of the entries the caller's numbers name,
  or put one of the kernel's own links in the place of another, or a path into another process of
  the cage, to something that process holds and the cage's mounts do not have, such as a pipe.

  An older kernel says less, and more is refused. Before 5.8, where one mount is not told from
  another, that is a path through what a process holds, such as `/dev/stdin`, `/proc/self/fd/<n>` or
  `/proc/self/root`, and one that climbs above the cage's root. Before 5.6, without `openat2`, it is
  every path through a link of a `/proc`, `/proc/self` and `/proc/mounts` among them.
- **A `binfmt_misc` handler.** A handler registered for `.jar`, `.py`, a wine binary or a
  foreign-architecture executable makes the kernel run an interpreter that nothing in the file
  names. sbx reads the registered handlers instead of the file, once per launch, and decides the
  interpreter of every handler whose magic or extension claims the target, a script included, or
  claims an interpreter a `#!` line hands it on to. A handler whose match
  sbx cannot read is taken to claim every target, so its interpreter is decided for all of them. A
  handler enrolled while a cage is already running is not seen by it. That takes a privilege the
  cage does not have, unless you granted it [the calls a nested sandbox makes](seccomp#when-you-need-it):
  a process that may mount can enroll handlers of its own. The kernel asks them ahead of the program
  itself, a native one included, so what a rule admits by its name or its path may then be started
  as an argument of a program no rule was asked about.
- **A program run from a descriptor.** An exec can name its target by descriptor rather than by
  path, and the object behind it need not exist on any filesystem: an in-memory file carrying a
  `#!` line runs its interpreter just the same. sbx reads such a target through the descriptor the
  caller already holds, so these are decided like any other. One named by a path,
  `/proc/self/fd/<n>`, needs Linux 5.8 (above).

## What enforcement puts inside the cage

Only the kernel can hand out the descriptor that lets a supervisor decide an `execve`, and only the
process being filtered can ask for it: bubblewrap cannot. So under `enforce`/`ask` one program is
bound read-only into the sandbox to install the filter, pass the descriptor out, and become your
command.

That program is a **dedicated binary**, not sbx. It is carried inside sbx, laid down at
`<data>/engine/proc-shim` (see [`sbx path`](../cli/path)), and it links the C library and nothing
else, it can install a filter, send a descriptor and `exec`, and cannot express anything further.
Binding a general-purpose binary instead would make the sandbox's safety rest on none of that
binary's state happening to be reachable from inside: true today, unchecked, and quietly false the
first time a bind is added.

It is **fail-closed** in the direction that matters. A shim that cannot install the filter, or cannot
reach the supervisor, exits without running your command: enforcement that could not be established
means the command does not run, never that it runs unenforced.

The socket the descriptor crosses is reachable from inside the sandbox, so the first thing to
connect to it is not necessarily the shim. The supervisor asks the kernel whether what it was handed
is a notification descriptor at all, and a connection that hands over anything else is refused and
reported, without ending the wait: the shim's own handoff, arriving behind it, is still served. What
that check cannot supply is a bound on how often something may connect, so a caller determined to
occupy the socket for the second the shim spends retrying can still cost itself its own launch.

### What the agent is told

The cage's generated contract (`/opt/sbx/contract.md`, named by `SBX_CONTRACT`)
carries a section for this lens, and it states the **posture only**: that execution is mediated,
under which mode, and, under `ask`, that a program no rule settles is parked for a person to allow
or refuse. It names **no program**, in any mode.

That is a deliberate limit, and the reason is `ask`. The rule the contract follows elsewhere is to
state what the cage could discover by trying and withhold what it could not, which is why the
reachable hosts are listed and the deny rules are not. A list of programs that run would fail that
rule in the one mode where it matters: it would name, by complement, exactly what reaches the
person deciding, and a process cannot discover that by trying without triggering the review the
list would teach it to avoid.

What the section does say is the part that prevents honest damage: a refused program fails with a
permission error, not a "command not found". Without that line a process reads a refusal as a
broken toolchain and starts reinstalling, copying binaries elsewhere, or reaching for an
interpreter to run the program indirectly, which is indistinguishable from evasion and drowns the
real signal.

## Watching and deciding

- [`sbx proc logs [<id>] [-f]`](../cli/proc#logs): the exec feed, each line carrying its verdict
  (`allow`/`deny`/`ask`, `absent` for a refused file that was not there, or `observe` for a
  non-enforcing run).
- [`sbx proc pending`](../cli/proc#pending): list, and `allow`/`deny`, the `execve`s an `ask`
  session has parked, and [keep the answer](../cli/proc#keeping-the-answer) for the session or in a
  config file.

## Example

```toml
# A trusted project: let the agent build with its toolchain, refuse the usual network clients by
# name, and ask about any other program.
[proc]
mode  = "ask"
allow = ["git", "rg", "cargo", "rustc", "node", "sh", "bash"]
deny  = ["ssh", "scp", "sudo", "curl", "wget"]
```

What the session may reach is still for [`[network]`](network) to decide: `git` and `node` open
connections of their own, and so does a script they or a shell run. A rule such as `/nix/store/*`
would take most of the questions away: every program that comes from Nix sits there, and only those
`deny` names would still be refused.

See also: [`sbx proc`](../cli/proc) · [`network`](network) · [Enforcement stack](../concepts/enforcement).

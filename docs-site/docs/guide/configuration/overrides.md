---
description: "Changing any configuration field for a single launch, with `--config`, `--env`, `--net` and the `SBX_*` variables."
---

# One-shot overrides

A one-shot override changes **almost any** configuration field for a **single launch**,
without editing a file. It is carried on the command line (or the environment) and is
the **authoritative final word**: it beats a trusted project config *and* an app's own
posture. The exceptions are declarations that belong in a reviewed config rather than on
a command line (`distro`, `[task]`, `[plugin.*]`, `[broker.*]`, `accepts_fresh_releases`,
the `flakes` and resolver tables, `[apps]`, `[app.*]`, `[bundle.*]`, `[mise]`, `mise_files`,
`[network] groups`), and each is named in a notice before the launch: see below.

See also: [Configuration overview](../configuration/) · [`sbx run`](../cli/run) · [`sbx app`](../cli/app) · [Environment variables](../reference/environment-variables).

## Why it is authoritative (trusted by invocation)

An override comes from the **invoker**, whoever runs `sbx`, whose authority over the
host process's argv and environment no lower-trust context can reach. So it is
**trusted by invocation** (it touches no trust marker) and beats even a trusted project
config or a named app's overlay. This is distinct from the direnv content-trust of a
project config.

## The two surfaces

### Whole-schema blob: `--config` / `SBX_CONFIG`

Inline TOML (or `@<file>`) shaped exactly like an `sbx.toml`, so it can set **any**
field. Repeatable (later wins). A few declarations are not one-shot launch fields and are
ignored in a blob: the `distro` userland, `[task]` operations, `[plugin.*]` / `[broker.*]`
plugin bindings, `accepts_fresh_releases`, and the `flakes` / `tarball` / `deb` / `appimage` /
`binary` resolver tables belong in a config that is read and reviewed, not assembled on a
command line. So do `[apps]`, `[app.*]`, `[bundle.*]`, `[mise]`, `mise_files` and a `groups` table
under `[network]`.

**Every one of them is named in a notice before the launch.** A blob that declares nothing else
governs nothing, and there is no file to re-read afterwards to find out why, so the notice is the
only signal you get. It names the field and the reason it stayed behind.

```sh
sbx run --config 'network = "none"' -- ./build.sh
sbx run --config @override.toml -- ./build.sh
SBX_CONFIG='[limits]
tasks_max = 4096' sbx run -- ./build.sh
```

The `@<file>` form reads that file through the same gate as any config: a plain regular
file, owned by you, not world-writable. Trusting an override by invocation says the
**content** is yours to declare; it says nothing about what happens to sit at the path, so
a FIFO, a directory or a loose-permission file is refused by name rather than launched.
The distinction matters most for `SBX_CONFIG=@…`, which can reach `sbx` from an ambient
environment nobody re-read.

Both forms are held to the size any config file is held to: a blob past 1 MiB is refused
(exit 2) before it is parsed. On most hosts the kernel stops an inline blob well before
that, since it caps one argument or variable at 32 pages (128 KiB with 4 KiB pages), so a
large override belongs in a file named with `@<file>`.

A file that is not valid TOML is a usage error (exit 2), and the error quotes the line it
stopped at. That line is printed as text: a control character, a character that reorders
a line or a line separator is written out as an escape (`\x1b`, `\u{202e}`, `\u{2028}`), so the
quote shows what the file holds without driving the terminal.

A blob is also refused (exit 2), before it changes anything, when it carries a restriction sbx
cannot apply: an `[fs]` entry or `scan` pattern the grammar refuses or an `[fs]` key it does
not know, a `network.deny` or `network.reserve` entry it cannot classify, or that names a group
nobody defined or a group that left out entries of its own, a reservation whose `by` names no
program, a faulty `[secret]` entry whose `by_other` refuses the other programs, a `network` or
`proc` mode or a `gui` posture it does not know. An override must be exact, and
the launch would otherwise run without that restriction.

### Typed flags: one field each

Ergonomic shorthands for a single field, each with an `SBX_*` environment equivalent:

| Flag | Environment | Sets |
|---|---|---|
| `--env KEY=VALUE` | `SBX_ENV_<KEY>` | one cage environment variable |
| `--net <posture>` | `SBX_NET` | the network posture (below) |
| `--gui <none\|offscreen\|wayland>` | `SBX_GUI` | the display posture |
| `--proc <off\|observe\|enforce\|ask>` | `SBX_PROC` | the [process/exec](proc) posture (a bare mode) |
| `--notify <off\|once\|always>` | `SBX_NOTIFY` | how loudly a refusal, or what waits for an answer, is [announced](notify) (a bare mode) |
| `--nixpkgs <ref>` | `SBX_NIXPKGS` | the nixpkgs channel or revision |
| `--bind <path[:ro\|:rw]>` | `SBX_BIND` | a host bind (read-only by default); repeatable |
| `--forward <port\|host:cage[,…]>` | `SBX_FORWARD` | host loopback TCP forward(s) into the cage: a port, or a `host:cage` remap; repeatable |
| `--limit <key>=<value>` | `SBX_LIMIT_<key>` | a cgroup limit (`memory_high`/`memory_max`/`tasks_max`) |
| `--package <package>=<backend:locator>` | `SBX_PACKAGE_<name>` | a package |
| `--seccomp <token[,token…]>` | `SBX_SECCOMP` | relax the syscall denylist ([`[seccomp]`](seccomp) grammar); repeatable |
| `--device <path>` | `SBX_DEVICE` | grant a host device node ([`[devices]`](devices)); repeatable |
| `--fs <deny=<path>\|readonly=<path>>` | `SBX_FS` | close a project path in the cage ([`[fs]`](fs)); repeatable, and it accumulates |
| `--gpu[=true\|false]` | `SBX_GPU` | the [GPU](gpu) posture (bare `--gpu` means `true`) |
| `--audio[=true\|false]` | `SBX_AUDIO` | the [audio](audio) posture: microphone and playback (bare `--audio` means `true`) |
| `--dbus[=true\|false]` | `SBX_DBUS` | the in-cage [desktop portal](dbus) (bare `--dbus` means `true`) |

```sh
sbx run --net none --limit tasks_max=8192 -- ./build.sh
sbx app run claude-code --net none        # cut the app's network for one run
sbx run --seccomp ptrace -- gdb ./a.out   # relax the denylist for one debug session
sbx run --device /dev/kvm -- ./vm.sh      # grant a device for one run
sbx run --fs deny=.env -- pytest          # close one path for one run
SBX_NET=none SBX_BIND=/opt/data:ro sbx run
```

Clearing one of these variables is how you switch it off. An `SBX_*` override that is set
but **empty** reads as **absent**, the same rule
[`SBX_DATA_DIR`](../reference/environment-variables) follows, so `SBX_NET= sbx run` launches
on whatever posture the config decides instead of refusing.

The per-key forms follow the same rule. `SBX_LIMIT_MEMORY_MAX=` leaves the limit to the config
rather than refusing the launch, and `SBX_PACKAGE_jq=` declares no package rather than warning
about one. `SBX_ENV_FOO=` leaves `FOO` to whatever sets it below, rather than emptying it in the
cage: to hand the cage an empty variable, write `--env FOO=`, or an `[env]` table in a blob.

The flag does not follow that rule: `--net ""` is a usage error (exit 2). The asymmetry is
deliberate, because the two say different things. A variable arrives from an environment
nobody re-read, where emptying it is the ordinary way to neutralise a value inherited from a
shell profile or a parent process; a flag arrives from the command line, where an empty value
is a slip worth naming rather than a posture worth launching.

#### `--fs`: the one override that adds instead of replacing

Most typed flags name a single setting, so a later tier wins and the precedence line below
settles it. `--fs` names an **entry in a list**: it adds to whatever the config files already
closed, and `SBX_FS` and `--fs` accumulate with each other rather than the flag beating the
variable. The other flags that fill a list add up in the same way, so a forgotten
`SBX_SECCOMP=ptrace` still holds under `--seccomp unshare`. What is particular to `--fs` is that a
mask can only take access away: no spelling of the flag or of the variable lifts one.

That is also why `[fs]` is the one security table honored from an untrusted project: there is
nothing to gate when a field cannot grant. The override is still the more-trusted layer, it
simply has nothing extra to say here.

The side must be named (`deny=` or `readonly=`), because the table holds two lists and a bare
path could only be guessed into one of them; guessing `readonly` where `deny` was meant leaves a
secret readable. A value naming neither is a usage error (exit 2), like any other mistyped flag,
and so is a path `[fs]` refuses (an absolute path, a `..` component): the launch would otherwise
run with that path open.

#### `--seccomp` / `--device`: relaxing the cage for one launch

A config file gates [`[seccomp]`](seccomp) and [`[devices]`](devices)
**trusted-only** (an untrusted project's is dropped). A one-shot override is **trusted by
invocation**, the person running `sbx` already commands the host process's argv and
environment, and so **outranks any config layer**. So `--seccomp`/`--device` *may* relax the
denylist and grant a device: exactly the relaxation/grant a *trusted config* can already
declare, extended to the more-trusted invoker (parity with the trusted config: not the
`--net`/`--bind` axis). Note relaxing the denylist re-permits a syscall whose only
containment was the filter, widening the **in-cage kernel attack surface**: so a stale
`SBX_SECCOMP` matters more than a stale `SBX_NET` (both print an ambient-source notice).
`--device` takes one path per flag (not comma-split). A bad token or a non-`/dev/` path is
warned and skipped (less relaxation/no device: fail-closed), never fatal. Granting a device
node exposes it; it does not confer a Linux capability, so a device that needs one (a VPN
tun) is not made *usable* this way.

[`[ssh_agent]`](ssh-agent) rides the same parity rule with no flag of its own: there is
no `--ssh-agent`, but a `--config` blob's `[ssh_agent] allow` is honored for one launch and
unions onto the configured grant, like `--device`. An unmatchable entry is warned and
skipped, never fatal.

#### `--proc`: the exec posture for one launch

`--proc` sets only the [exec](proc) **mode** (`off`/`observe`/`enforce`/`ask`), the bare-string
form of the `proc` field. Because an override is trusted by invocation, it may raise, lower, or
**disable** enforcement for one run regardless of the config or app layers: so `--proc off`
turns off a trusted project's `enforce` for a single launch (top authority, the same as
`--gpu=false`), and `--proc enforce` stands enforcement up where a project set none. A mistyped
mode is a **hard error** (like `--gui`/`--net`): keeping the baseline could leave *less*
enforcement than you asked for, a fail-open a security posture must not have.

The one-shot **allow/deny lists** are not on this flag: set them in a `--config` blob's `[proc]`
table (`sbx run --config 'proc = { mode = "enforce", deny = ["curl"] }' -- …`), or add them live to a
running session with [`sbx proc allow`/`deny --session`](proc). A bare `--proc <mode>` **replaces
the whole policy** (mode *and* any lists), and `sbx` names each `deny` rule it leaves behind, so put the mode and its lists **together in one `--config`
blob**: do **not** split them across `--proc enforce` + `--config 'proc.deny=[…]'`, as the typed
`--proc` beats the blob wholesale and would silently discard the deny list (leaving you with
enforce-*nothing*, a fail-open).

#### `--notify`: how loudly one launch speaks

`--notify` sets one [notification](notify) **mode** (`off`/`once`/`always`) for **every**
event, the bare-string form of the `notify` field. It is the flag for the two moments the
baseline is wrong for the run in front of you: `--notify off` for a batch job whose refusals you
will read in the logs, and `--notify always` to watch a single launch closely when the global
config has gone quiet. A mistyped mode is a **hard error**, like `--proc`: falling back to the
baseline could run the launch *quieter* than you asked, and a refusal nobody hears is what this
feature exists to prevent.

The **per-event table** and `repeat_after` are not on this flag: set them in a `--config` blob's
`[notify]` table:

```bash
sbx run --config '[notify]
mode = "always"
repeat_after = "30s"
[notify.events]
task = "off"' -- ./agent
```

A bare `--notify <mode>` sets **every event's mode** and says nothing about the period, so a
`repeat_after` configured in a file below is **kept**: turning the announcements up for one launch
does not silently remove the spacing that made them bearable.

Within the override itself the ordinary rule still applies: the typed flag replaces a `--config`
blob's `[notify]` table wholesale, period included. So do **not** split one intent across
`--notify always` + `--config 'notify.repeat_after=…'`; put both in the blob.

#### The `--net` posture

`--net` takes two kinds of value. A **bare posture** is one of the five words the
config's `network = "…"` string takes, meaning exactly what it means there:

```sh
sbx run --net none    # empty network namespace
sbx run --net shared  # the host network, no proxy
sbx run --net deny    # deny-by-default, no rules of its own
sbx run --net allow   # allow-by-default, an empty deny list
sbx run --net ask     # park every undecided request, with no timeout
```

A bare posture **replaces the whole `network` field**, its lists included, exactly as
`--proc <mode>` replaces the whole `[proc]` policy. So `--net deny` does not tighten a
project's curated allowlist for the run: it discards it and leaves the filtering
default, which reaches only the [built-in self-equip
set](../networking/modes#the-built-in-self-equip-set). Bare `ask` likewise carries no
`ask_timeout`, so a parked request waits **indefinitely**. To bound `ask`, put the mode and
its table together in one `--config` blob.

What a replacing posture keeps is the
[`shared_credential`](network#hosts-that-are-one-service-shared_credential) groups, when it
declares none of its own. A group opens no host; it only says which hosts are one service,
so that the credential an app signed in with is not refused as a leak on its way to another
of them. Dropped, the leak tripwire under `--net allow` was stricter than under the
configuration it replaced, and an app's own authenticated traffic was refused.

To add to the configured policy rather than replace it, give `--config` a `[network]` table
that names **no `mode`**. It amends the policy below, as a project's mode-less
[app overlay](network#the-one-table-that-amends-a-mode-less-app-overlay) does: its lists are
appended, and a setting it leaves out keeps the configured value. Over `none` it opens nothing,
and a warning names what has no effect; over `shared`, which reads no rule, it filters under
`deny`. This is the one-launch way to watch the traffic of an app that filters without changing
what it may reach:

```sh
sbx app run my-app --config 'network.capture = "headers"'
```

Combined with a typed `--net`, the table is gone again: the flag is the higher tier and
replaces the blob's `network` whole, the rule `[notify]` follows above. Put the mode in the
blob instead (`network.mode = "allow"`).

sbx says so at the launch that does it, counting what goes:

```text
sbx: warning: a bare network posture replaces the whole `[network]` table, so its rules are
dropped for this launch (11 allow, 2 deny, 16 mute): restate any you still need through `--config`
```

The settings the configured `[network]` carried (`capture`, `ca_roots`, `websocket_secret`, …) go
with its rules, and a second line names them
([what a table does not inherit](network#what-a-table-does-not-inherit)).

The first line appears only when a rule is actually lost: a bare posture over a project with no
rules of its own says nothing. Without it the first symptom was a refusal naming a host the
app's own rules had covered, which reads as a fault in the app instead of the consequence of the
flag just typed.

A value that brings rules of its own, a list shorthand below or a `--config` blob whose table
names a `mode`, is a deliberate swap rather than a silent loss, so its lists go unremarked, except the
`deny` rules it leaves behind: each is a host the configuration closed and this launch may
reach, so they are named, as a config layer's replacing table names them. With
`deny = ["tracker.example.com"]` in the configuration and `--net deny=ads.example.com`:

```text
sbx: warning: override: this `network` posture replaces the one below it rather than adding to it, so `deny` rules the layer below carried do not apply to this launch: `https://tracker.example.com`. To keep them for this launch, restate them through `--config`
```

A rule the override restates, or covers with a wider `deny`, is not named, nor anything under
`none`, where nothing reaches.

The `allow=`/`deny=` **list shorthands** build the common one-shot egress shapes:

- `allow=host1,host2` → a default-**deny** allowlist: `host1,host2` and the read-only
  [built-in self-equip set](../networking/modes#the-built-in-self-equip-set) reach, which a `deny`
  rule can carve back out.
- `deny=host1,host2` → a default-**allow** denylist (everything except `host1,host2`).

The list is split on commas, so a rule that holds one of its own (several verbs, several ports, a
regex with a `{n,m}` quantifier) is refused, and
[goes through `--config`](../networking/modes#opening-the-network-wide) instead.

The bare word and the list form of the same word therefore mean the **opposite** of
each other: `--net allow` opens by default, `--net allow=host1` restricts egress to `host1` and the
built-in set. This is the config's own collision (`mode = "allow"` versus `allow = […]` in a
`[network]` table), kept rather than respelled so one vocabulary covers both surfaces.

Because the posture exists on the flag, a catch-all is never needed to open a run:
`--net allow` reaches what `--net 'allow=re:.*'` reaches, and `sbx net logs` records the
two alike. An `allow=` naming **no** host stays a hard error rather
than a silent all-deny. Carve-out lists on top of a posture need a `--config` blob's
`[network]` table.

An entry in either list may be an [`@<group>` reference](../networking/groups):

```bash
sbx run --net allow=@ci-hosts,api.example.com -- ./build.sh
```

The name resolves against the groups the **global** config declares, the same vocabulary
[`sbx net groups`](../cli/net) prints. An override defines no group of its own, so this
grants nothing new: the invoker could always have typed the hosts out. What it buys is
that a one-shot widening names the set the policy already names, which is what makes the
launch line readable against it afterwards. A name no group defines is dropped with a
warning, so an `allow` list built on a typo opens nothing; in a `deny=` list it refuses the
launch, like any restriction an override carries and sbx cannot apply.

#### The `--bind` mode

The mode is the suffix after the **last** `:`, and only when it is exactly `ro` or
`rw`, so `/my:dir` is not mis-parsed as a mode. Read-only by default.

## Precedence: four tiers

Lowest to highest:

```
SBX_CONFIG  <  SBX_* typed (env)  <  --config (cli blob)  <  --* typed (cli)
```

The **command line always beats the environment**, and a **typed flag beats the
blob**. Within that, an override beats the trusted project config and the app overlay.

```mermaid
flowchart LR
    D["<b>built-in defaults</b>"] --> G["<b>global sbx.toml</b><br/><i>trusted by location</i>"]
    G --> P["<b>project .sbx.toml</b><br/><i>security fields only if trusted</i>"]
    P --> A["<b>app overlay</b><br/><i>[app.name] or a profile</i>"]
    A --> E1["<b>SBX_CONFIG</b><br/><i>env blob</i>"]
    E1 --> E2["<b>SBX_* typed</b><br/><i>env</i>"]
    E2 --> C1["<b>--config</b><br/><i>cli blob</i>"]
    C1 --> C2["<b>--* typed</b><br/><i>cli</i>"]

    classDef hs fill:#F4E4DA,stroke:#B4552F,stroke-width:1.5px,color:#7E3B1F
    classDef cs fill:#EDF1E0,stroke:#8FA557,stroke-width:1.5px,color:#4A5A24
    class D,G,P,A cs
    class E1,E2,C1,C2 hs
```

The four highlighted tiers are the override itself, trusted by invocation. Each arrow
means "beats", and what "beating" does depends on the field: a scalar is **replaced**,
a collection is **unioned** (see below).

## The merge rule

One uniform rule across all four tiers:

- **Scalars** (`nixpkgs`, `timezone`, `network`, `gui`, `gpu`, `audio`, `dbus`, `proc`,
  `notify`, `allow_insecure_http`, `[redact] min_len`, `[observe] record`) are
  **replaced** by the highest tier that sets them.
- **Collections** (`env`, `packages`, `binds`, `forward`, `limits`, `seccomp`,
  `devices`, `[fs]`, `open`, `service`, `ssh_agent`, `secret`) are **unioned**, the higher tier winning per key/entry: so `--bind` *adds*
  to whatever the blobs bound, and `--limit tasks_max=…` tunes one limit without dropping
  a blob's `memory_max`.

`secret` is keyed by destination host, so two tiers naming different hosts both apply and
a tier naming a host another already declared replaces that one entry. Its `defaults`
sub-table (the resolver order and per-resolver bindings) is the exception and is replaced
outright: two orders are not additive, and interleaving them would make the answer depend
on which tier was written first rather than on which one ranks higher.

An override's secrets are resolved through the override's own `defaults` alone. Those of the
config files do not carry into it, unlike a project's, which start from the global ones: a
secret copied from a file into `--config` may need the `type`, the `header` or the resolver it
took from there. One that misses any of them is left out, and the configured credential it would
have replaced goes with it; a warning names what to add. With a `by_other` other than `"bare"`, the
launch is refused instead ([`[secret]`](secret#a-secret-entrys-fields)). So write them on the entry:

```sh
sbx run --config 'secret."api.example.com" = { from = "env://TOKEN", header = "Authorization", type = "bearer" }'
```

`forward` is keyed by its **cage** port, the one the caged service listens on. Naming a cage
port the config already forwards moves it to your host port instead of opening a second hole,
which is what lets `--forward 9200:9119` resolve a host-port collision rather than add to it.
Naming one it does not forward adds it. Either way no cage port a config layer published
stops being published: an override moves a forward, it never closes one. See
[forward](../networking/forward#one-shot-override).

`[fs]` is the one collection where the union is not just a merge convention but the whole
guarantee: an override can close *more* of the project for one launch
(`--config 'fs.deny = ["scratch.key"]'`), and there is no spelling that reopens what a
config layer closed. Its `scan_max_kb` ceiling folds the same way between override tiers:
the larger window wins. `git_writable` is a setting rather than a list: the higher tier
decides when it says anything, so `--config 'fs.git_writable = true'` lets one launch
write `.git/hooks/` and `.git/config`, which the cage otherwise gets read-only.

## Fail-closed on an invalid value

An override is the final word, so a mistake must never silently launch a *different*
posture:

- A **set-but-invalid** security value (a `--net nonee` typo, a `--gui bogus`, a
  `--proc enfroce`, a `--notify alwyas`, a bad `[limits]` value, a `[redact] min_len = 0`,
  a bad `nixpkgs`) is a
  **hard error, exit 2, no launch**. Silently keeping the baseline could leave a *wider*
  posture, or, for `--notify`, a *quieter* one, than the mistyped intent.
- A **structural** error (a `--limit` with no `=`, a `--bind` with an empty path, an
  `--env` with an empty name, a `--package` with an empty name or locator, a bad `--net`
  keyword, an unknown limit key) is likewise a hard error. An empty part is refused at the
  flag because nothing downstream could make a value of nothing.
- A value that is **not UTF-8 text** is refused too, in a flag as in any of the `SBX_*`
  variables above, whatever the field. The refusal names the variable, never its value.
- The **additive** fields (`env`/`binds`/`packages`/`seccomp`/`devices`) fail
  *closed* by dropping an entry that has every part but a bad value (a missing bind or
  tool, an unknown syscall token, a malformed device path: less capability/relaxation,
  never a wider posture), so they warn and skip.
- `--forward` is the exception among them: a malformed value (`9200:nope`,
  `9200:9119:8787`, or a port of `0`, alone or on either side of a remap) is a **hard
  error**. A flag has nothing else to save, and the alternative is worse than a dropped
  entry: the launch would come up with the forward silently missing and the port you meant
  to publish answering nothing. A bad entry in a config *file*, or in a `--config` blob, still
  warns and skips, because there one typo must not void a whole layer.

## Environment footgun notice

The override variables are read by `sbx run`, `sbx app run`, `sbx test`, `sbx secret`,
`sbx net rules` and `sbx config show`. `sbx mise` and `sbx upgrade` take no override and say nothing
of one: to install a tool under another posture for once, write
`sbx run --net <posture> -- mise install <tool>`.

The environment *can* set security fields, but each security field sourced from the
**environment** prints a stderr notice: guarding against a stale `SBX_NET=shared` in
your shell rc silently widening every launch. The command line is silent (it is
explicit per-invocation).

Every field an override carries is either noticed or deliberately not, and the two
lists are exhaustive: `nixpkgs`, `network`, `gui`, `proc`, `notify`, `gpu`, `audio`,
`dbus`, `secret`, `redact`, `observe`, `allow_insecure_http`, `fs`, `binds`, `packages`,
`limits`, `forward`, `seccomp`, `devices`, `ssh_agent`, `open` and `service` are
named; `env` is folded without a word, since each `SBX_ENV_<KEY>` names the variable it sets,
and `timezone` is not a security field.

## What `sbx config show` reflects

`sbx config show` reflects the **ambient** override (the `SBX_*` environment, not the
CLI flags, which are per-command), tagging affected values `(override)`. A set-but-invalid
ambient override surfaces as an error note (the baseline stands for display), and one that does not
parse at all (the case a launch refuses outright) says so rather than rendering the baseline as if
the variable were not set. The per-app view (`--app <name>`) folds it in too, in the order a launch
does: after the app's own layer. A field or an entry both set shows the override's value. In both
views, each variable, bind, package, credential, link handler or service an override sets or
replaces carries the same `(override)` tag. So `config show` never lies about what a launch in this
environment would do.

## Residuals

- Overriding an app's `network` drops the app's read-by-default
  [`default_methods`](network#default_methods-apps) → all-verbs (an override posture
  is Mode-A-like). Scope it with `{GET,HEAD}` rules in a `--config` `[network]` if you
  need to keep the read-only default.
- A `groups` table under `[network]`, and `[app.*]`, are ignored in an override with a
  notice (they are not single-launch concepts). An override *references* a global group
  with `@<name>`; it defines none. Every other ignored declaration is noticed the same way,
  so a blob is never silently a no-op.

---
description: "Inspect and edit the configuration for the current project, with each value tagged by the layer it came from."
---

# `sbx config`

```
sbx config <subcommand>
```

Inspect or edit the configuration for the current project.

See also: [Configuration overview](../configuration/) · [The trust gate](../concepts/trust) · [Directory layout](../concepts/directory-layout).

## Subcommands

| Subcommand | Purpose |
|---|---|
| [`show`](#sbx-config-show) | the resolved, trust-gated configuration a launch would use |
| [`check`](#sbx-config-check) | whether a launch would refuse the configuration, as an exit code |
| [`get`](#get-set-add-rm-unset) | read a value from a single layer file |
| [`set`](#get-set-add-rm-unset) | set a value, or a whole list, in a layer file (comments preserved) |
| [`add`](#get-set-add-rm-unset) | add one entry to a list field |
| [`rm`](#get-set-add-rm-unset) | remove one entry from a list field |
| [`unset`](#get-set-add-rm-unset) | remove a key from a layer file |
| [`path`](#sbx-config-path) | the config files in resolution order, or one scope's path |
| [`edit`](#sbx-config-edit) | open a config file in your editor |

## `sbx config show`

```
sbx config show [--json] [--details] [-a|--app <name>] [-g|--global|-l|--local|-d|--default]
```

Prints the resolved configuration: the layered global and project environment, binds,
packages, tools, network, GUI, secrets, the closed and read-only project paths, the
declared operations, and app profiles, after the trust gate has dropped anything an
untrusted project may not set. Each value is tagged with where it
came from, `(default)`, `(global)`, or `(project)`, colored by level. Warnings
explain what was dropped and why. No launch, no nix, no network.

Every value is printed as text, so a file nobody has approved yet cannot drive the terminal it is
read in. A control character, a character that reorders a line or a line separator is written
out as an escape (`\x1b`, `\u{202e}`, `\u{2028}`, a line break as `\x0a`), or replaced by a
space in an operation's description, which is cut at 200 characters. An environment value or a
`[fs]` entry is shown whole, however long, though a warning that quotes one is a single line
cut at 512. `--json` keeps the bytes the file holds.

One field is laid out instead: an app's command, which is often an inline script. The roster names
such a command by its shape (`bash -c (62 lines)`), because printing it whole would put a page of
escaped line breaks on the row; `--details` prints the display whole on one line, and
`--app <name>` keeps the script's line breaks, each line indented under the `cmd:` label.

The declared operations are the **static** view of `[task.<name>]`, and the one place to
confirm a block survived validation without launching anything:

```
  tasks (declared operations a cage may run):
    build  Build the project  (project)
    fmt    (project)
```

Name, description, and the layer that declared it. This section holds the ones every cage of the
project offers, from the `project` and the `global` config. An operation of an app, or of a bundle
it uses, is offered in that app's cage alone, so it is shown with the app: counted on its `tasks`
line, listed there under `--details`, and named by `--app <name>`, as `app:<name>` or
`bundle:<name>`. The command is not shown: an operation is a fixed
command plus a credential the caller never holds, and [`sbx task show`](task) is where that
whole contract is read. `[task]` is trust-gated, so an untrusted project shows none.
[`sbx task ls`](task) answers a different question, about a session that is running now.

| Option | Meaning |
|---|---|
| `--json` | the resolved model as JSON (warnings included) |
| `--details` | expand what each app overlay's entries *are* (env values, package backend lines, credential shapes, the full text of a command carrying an inline script), plus the postures left at their default and the allowlist machinery |
| `-a, --app <name>` | one app's **effective** config, each field tagged `default`, `inherited`, `app:global`/`app:project`, or `override` |
| `-g, --global` | only what the global config (and imported profiles) contributes |
| `-l, --local` | only what the project `.sbx.toml` contributes |
| `-d, --default` | the built-in defaults alone |

The single-source flags are mutually exclusive and do not combine with `--app`. Note
`-d` is `--default`, so `--details` has no short form.

`--local` still reads the [bundle](../configuration/bundles) and
[egress-group](../networking/groups) files the project's `use` and `@<name>` references
name, so they resolve as they do at launch rather than being reported as undeclared. What
depends on a posture, such as a bundle's `deny` entries with no table to land in, is
weighed over the built-in defaults there, since the global config is not read: the full
view is the one a launch follows.

### What `--app` shows, and what it leaves out

The per-app view answers one question: what would this app launch with, and who decided.
So each field carries one of four tags. `app:global` / `app:project` means the app
declaration set it. `inherited` means a config layer set it and the app takes that value.
`default` means no layer set it at all: the value is sbx's own. `override` means an
[`SBX_*` variable](../configuration/overrides#what-sbx-config-show-reflects) of this shell set it,
over whatever the app declares.

A field tagged `default` is not printed. It would say the same thing for every app on the
machine, and there are enough of them to bury the few fields that tell this app from the next
one. They are named together on a single line instead:

```
  at their default: proc, notify, gui, gpu, allow_insecure_http, audio, dbus, limits, forward, seccomp, devices, distro, timezone, redact, observe, stats, [apps] — see --details
```

Nothing is dropped without being listed, and `--details` prints every one of them back in
place. The line disappears when there is nothing to fold.

Some of what an app launches with is not its own to declare: the
[distribution](../configuration/distro) and the time zone, `[redact]`, `[observe]`, the
`stats` of a filtering network, the `[broker.<name>]` and `[plugin.<name>]` tables and the two
install pools of [`[apps]`](../configuration/apps). The view shows them as well, so they read
`inherited`, `override` or `default` there, never `app:`. Under a distribution the clock is
[the image's](../configuration/distro#settings-a-declared-image-takes-over), so no time zone is
shown unless a layer named one. The rules of `[apps.network]` are not listed apart: they are
among the app's own, under `network:`.

Two things stay in `sbx config show` alone, and are the same for every app of the directory: the
tools of the project's mise files, which an app installs too, and the channel of the mise engine
that installs them.

What the app *adds* is named rather than counted, for the same reason: `1 own` is true of
half the catalogue and says nothing about this app.

```
  env:     ANTHROPIC_MODEL  · inherits 2 baseline
  binds:   /srv/workspace (rw)
  packages: chromium (nix), cursor (deb)
  nixpkgs: nixos-unstable @ 0e251e2  (default)
  secrets: (none)
```

The tail counts what comes from the baseline, because those entries are one hop away in
`sbx config show`; it disappears when there are none. An entry an `SBX_*` variable set or replaced
is listed after the app's own, marked `(override)`. `--details` expands each entry to
what it *is*: an env value, a package's full backend line, a credential's shape,
sources and the programs it is kept to. Under a prebuilt package it writes what the package's own
[table](../configuration/packages) says: `main`, `libs`, and the `resolve` command that finds its
newest release. They are keys of the package in the `--json` document, each absent where the table
does not set it.

The `nixpkgs` line sits beside the packages because it is what they resolve against: the
channel your `nix:` packages and the cage's base userland are built from. It is the one
field of this view that the **directory** decides rather than the app. A launch reads the
channel from the working directory, so the same app run from a project carrying a trusted
`nixpkgs` pin builds against that pin, and run from anywhere else builds against the
global channel. That is why the origin tag matters here as much as the value: `project
pin`, `global` or `default` tells you which of the two you are looking at.

```
$ cd ~/work/pinned-project && sbx config show --app cursor | grep nixpkgs
  nixpkgs: nixos-24.11  (project pin)

$ cd ~ && sbx config show --app cursor | grep nixpkgs
  nixpkgs: nixos-unstable @ 0e251e2  (default)
```

The app is the same in both, and so is its home. Only the directory changed.

The allow and deny rules are listed too, one per line, since a rule is a whole clause
(verbs, scheme, host pattern) and nineteen of them joined on one line would be
unreadable. What stays behind `--details` is the machinery that decides nothing about
reachability: muted hosts (they only keep a denied request out of the default log),
HTTP/2 designations (a transport choice), and the always-allowed built-in set (identical
for every app). The compact view counts the first two instead. The `[proc]` rules are behind
`--details` too, one per line, with their count shown either way.

## `sbx config check`

```
sbx config check [--strict] [--json]
```

Resolves the configuration a launch from this directory reads (the project's `.sbx.toml`,
the global config, the imported profiles, [bundles](../configuration/bundles) and
[egress groups](../networking/groups)) and prints what that launch would say. No launch, no
nix, no network, and nothing is written.

```
$ sbx config check
  [FAIL] .sbx.toml: cannot apply `[fs] deny` entry `../x` (must not contain a `..` component), and a launch stops rather than leave that path open to the cage
  [warn] .sbx.toml: ignoring unknown key `netwrok` — sbx does not know this field (check the spelling; a newer sbx's fields are ignored here on purpose)

1 error, 1 warning
```

| Finding | What it is |
|---|---|
| `[FAIL]` | what stops a launch: a file that cannot be read or parsed, a restriction that cannot be applied, a posture sbx does not know, two packages [rooted under one name](../configuration/packages), one host port [forwarded twice](../networking/forward), a NUL byte in an `[env]` value. One that names an app stops that app alone |
| `[warn]` | what a launch says and goes on from: a value or an unknown key it leaves out, and also a remark on a setting that does apply, such as a syscall [`[seccomp] allow`](../configuration/seccomp) reopens, or on what an installed plugin is loaded without here, such as a path under an unset [`$XDG_RUNTIME_DIR`](../plugins/manifest) |

| Option | Meaning |
|---|---|
| `--strict` | exit 1 on a `[warn]` too |
| `--json` | the findings as a JSON document |

The exit code is 1 when there is a `[FAIL]` and 0 otherwise. A mistyped key is a `[warn]`,
since a launch ignores it and goes on, so a CI job that must catch one passes `--strict`. The
price is that a remark on a deliberate setting, or on a plugin installed there, then fails the job
as well.

A project is checked as it applies once [`sbx trust`](trust) approves it. A launch of an
unapproved project leaves its security fields out without reading what is in them, so a check
under that verdict would pass a fresh checkout, where nothing is approved, whatever those
fields hold. The verdict the file has on this machine is told in a note and does not change the
exit code. Neither does a file [`mise_files`](../concepts/trust#other-mise-files-mise_files) lists
and the project does not have, which is told in a note of its own. The check approves nothing.

Two answers are the machine's rather than the file's: a [bind](../configuration/binds) whose path
does not exist here, and a credential whose [resolver plugin](../secrets/resolvers#binding-a-resolver-plugin) is not installed
here, are each a `[warn]`. The `SBX_*` variables of a
[one-shot override](../configuration/overrides) are not read, since the check is of the files;
[`sbx config show`](#sbx-config-show) folds them in.

The document `--json` prints holds `ok` (true when the command exits 0), `errors` and
`warnings`, each finding with its `message` and the `app` it concerns (`null` for any launch),
and `project`: the `path` of the `.sbx.toml`, its `trust` on this machine (`trusted`,
`untrusted`, `changed`, or `null` when the file, or one its trust covers, cannot be read) and, in
`mise_files_absent`, the listed mise files that are not there. `project` is `null` where the
directory has no `.sbx.toml`, and the check is then of the global configuration alone. A job that
means to check a project tests it, so that a wrong directory does not pass:

```sh
sbx config check --strict --json | jq -e '.ok and .project != null'
```

## get, set, add, rm, unset

```
sbx config get <key> [-l|-g|-c <file>] [-a|--app <name>]
sbx config set <key> <value> [-l|-g|-c <file>] [-a|--app <name>] [--trust]
sbx config add <key> <entry> [-l|-g|-c <file>] [-a|--app <name>] [--trust]
sbx config rm <key> <entry> [-l|-g|-c <file>] [-a|--app <name>] [--trust]
sbx config unset <key> [-l|-g|-c <file>] [-a|--app <name>] [--trust]
```

These edit **one layer file**, preserving its other keys, its comments and its
formatting. `get` reads the raw declared value in that file (an unset key exits 1);
for the effective value
across layers, use [`show`](#sbx-config-show). Its output goes to a program as the file
holds it, so `$(sbx config get <key>)` reads the value itself; on a terminal, a control
character, a character that reorders a line or a line separator is written out as an escape
(`\x1b`, `\u{202e}`, `\u{2028}`, a line break as `\x0a`), since the file read by default is
the project's `.sbx.toml`, trusted or not.

| Verb | What it edits |
|---|---|
| `set` | one value, or a whole list when the value is written as a TOML array |
| `add` | one entry of a list, leaving the other entries alone |
| `rm` | one entry of a list |
| `unset` | the key itself, list or not |

A key that `unset` removes goes with the comment written right above it. One that a blank line sets
apart, such as the header of the file, stays in place. The same holds for a list that loses its last
entry to `sbx net unallow`, `sbx proc unallow` or their siblings, and goes with it.

What a verb adds goes below the comments of what comes before it: under the header of the file, and
under a setting kept in reserve at the end of a table, such as `# B = "2"` in `[env]`, which stays
in that table. A comment that touches the next header stays above that header.

```sh
sbx config set gpu true                        # boolean, written as one
sbx config set limits.tasks_max 4096           # integer
sbx config set fs.deny '[".env", "secrets/"]'  # the whole list
sbx config add fs.deny .env                    # one entry, rest untouched
sbx config rm fs.deny .env
```

The difference is what survives. On a file that already reads `fs.deny = [".env"]`:

```sh
sbx config set fs.deny '["secrets/"]'    # → fs.deny = ["secrets/"]          ".env" is gone
sbx config add fs.deny .env              # → fs.deny = ["secrets/", ".env"]  both kept
sbx config set fs.deny .env              # → refused: a single value for a list
sbx config add fs.deny .env              # → already there: no change, no trust lost
```

`set` is a statement: "this is the whole value now". `add` is a suggestion:
"one more entry", and it never touches the rest.

`set` writes the value in the type the schema expects: `true`/`false` become booleans
and a bare number an integer, so `set network.stats false` writes a real boolean rather
than a string, which the loader would drop with a warning. Handing a list a single
value is refused instead of dropping its other entries, and the error names the three
ways to say what you meant.

Most values the loader would drop are refused here instead, so that a write that reports
success is one the next launch honours. That covers the egress and `proc` rule lists,
`forward` remaps, the `[fs]` entries and patterns, `[devices] allow`, `[ssh_agent] allow`,
the `[network]` table's `http2` and `shared_credential` lists, a `binds` path, an `[open]`
key, the entries of `[packages]` and of the tables beside it (`[flakes]`, `[tarball]`,
`[deb]`, `[appimage]` and `[binary]`), an `[env]` variable, an entry of a project's
`mise_files`, and `[seccomp] allow`: a name that is not in sbx's denylist is refused at the
write rather than committed and dropped, since a config claiming a syscall is reopened and a
kernel that still denies it is the worst of the two outcomes. It also covers the values read
out of a fixed set: a `network`, `proc`, `gui` or `notify` posture and an app's
`home_scope`, so `set network.mode bogus` is refused rather than written for the next launch
to stop on. A write to a global app's profile (`--app <name> -g`) is also held to how the
loader reads a profile, one app whole or not at all, so a value that would make it drop the
profile, such as a malformed `contract`, is refused instead of costing you the app.

`add` and `rm` are the safe half: they never restate a list, so nothing is lost by
omission. Adding an entry already present, or removing one that is not there, changes
nothing and says so. That matters beyond tidiness: an unchanged file keeps its trust
marker, so repeating a command cannot disarm a trusted config's security fields.
Removing the last entry leaves `deny = []` rather than deleting the key, because "nothing
is closed here" and "this layer says nothing" are different claims. Use `unset` for the
second.

### Which key takes which verb

The fields most often edited this way, and the verb for each. The
[field map](../configuration/#the-fields) lists them all, and any key of the schema takes the verb
of its shape. `<name>` is yours to choose.

**Single values, edited with `set`:**

| Key | Value |
|---|---|
| `nixpkgs` | a channel or revision |
| `network` | a posture: `none`, `shared`, `deny`, `allow`, `ask` |
| `network.mode` | the same postures, in the table form |
| `network.stats`, `network.pool`, `network.ask_notice` | booleans |
| `network.capture` | `off`, `headers`, `bodies` |
| `network.capture_max_kb`, `network.dns_cache_ttl` | numbers |
| `network.ask_timeout` | a duration, e.g. `30s` |
| `proc`, `proc.mode` | `off`, `observe`, `enforce`, `ask` |
| `notify`, `notify.mode` | `off`, `once`, `always` |
| `notify.repeat_after` | a duration |
| `gui` | `none`, `offscreen`, `wayland` |
| `gpu`, `audio`, `dbus` | booleans |
| `limits.memory_high`, `limits.memory_max`, `limits.tasks_max` | a size, a percentage, or a count |
| `ssh_agent.confirm` | a boolean |
| `env.<KEY>` | one cage environment variable |
| `packages.<name>` | one `<backend>:<locator>`, e.g. `nix:hello` |
| `app.<name>.home_scope` | `project` or `global` |
| `task.<name>.description`, `.timeout`, `.max_output`, `.stdout`, `.stderr` | one value each |

**Lists, edited with `add` / `rm` (or `set` with a TOML array):**

| Key | Entries |
|---|---|
| `fs.deny`, `fs.readonly` | project paths to close or protect |
| `seccomp.allow` | syscall tokens re-permitted for the cage |
| `devices.allow` | host device paths, e.g. `/dev/kvm` |
| `ssh_agent.allow` | agent key names the cage may sign with |
| `forward` | host loopback ports |
| `binds` | host paths; `add` writes the read-only form, and a read-write one goes through `set binds '[{ path = "/opt/data", mode = "rw" }]'` |
| `entries` in a group's own file, named with `-c ~/.config/sbx/net-groups/<name>.toml` | egress entries of a [reusable group](../networking/groups) |
| `network.http2` | hosts |
| `app.<name>.network.default_methods` | HTTP verbs; an app's only, ignored elsewhere |
| `app.<name>.use` | bundle names the app folds in |
| `task.<name>.cmd`, `.unmask`, `.env_allow`, `.network`, `.packages`, `.spawn` | the operation's own lists (`allow` and `deny` are [not task controls](../configuration/task) and a declaration carrying either is refused) |
| `allow`, `deny`, `mute` in a bundle's own file, named with `-c ~/.config/sbx/bundles/<name>.toml` | the bundle's egress entries (`bundle.<name>.…` is refused in a config, which reads no inline bundle) |

**Lists with a posture, added through their own verb:**

| Key | Add with | Remove with |
|---|---|---|
| `network.allow`, `network.deny` | [`sbx net allow` / `deny`](net) | [`sbx net unallow` / `undeny`](net) or `sbx config rm` |
| `network.mute` | [`sbx net mute`](net) | [`sbx net unmute`](net) or `sbx config rm` |
| `proc.allow`, `proc.deny` | [`sbx proc allow` / `deny`](proc) | [`sbx proc unallow` / `undeny`](proc) or `sbx config rm` |

`[network]` and `[proc]` gate their rules behind a posture, and those verbs carry the
matrix: they bootstrap the restrictive posture when there is none, refuse a rule that
would sit inert under the current mode, and never flip a deliberate `shared` or `none`.
`sbx config add` would write a rule that looks set and decides nothing, so it refuses and
names the verb. Removal is not redirected: taking a rule out cannot leave an inert one.
`sbx config rm` is the generic removal route; the dedicated verbs
([`sbx net unallow` / `undeny`](net), [`sbx proc unallow` / `undeny`](proc)) do the same
through the posture-aware surface.

**Records, one field at a time with `set`:** a table's own keys are reachable through the
dotted path, so nothing needs an editor just for being nested. A key that itself contains a
dot (every secret, since it is keyed by host) is **quoted**:

```sh
sbx config set 'secret."api.example.com".from' 'env://API_KEY'
sbx config set 'secret."api.example.com".header' Authorization
sbx config set 'task.build.params.file' '^[a-z]+\.enc$'
sbx config set 'task.build.inject.TOKEN.from' 'env://API_KEY'
```

[`edit`](#sbx-config-edit) is for what a command line handles badly rather than for what
it cannot reach: a multi-line inline flake (`flakes.<name>`), or a record you would rather
read whole than assemble field by field.

| Scope | Meaning |
|---|---|
| `-l, --local` | the project `.sbx.toml` (the default) |
| `-g, --global` | the global `sbx.toml` |
| `-c, --config <file>` | an explicit config file |
| `-a, --app <name>` | address the key under that app (`app.<name>.<key>` inline, or `-g` its profile) |

Writing a trusted project file re-arms its [trust gate](../concepts/trust), and a launch
stops until it is re-approved; pass `--trust` to re-trust in one step. On a file that had already
changed since it was trusted, a launch was stopping before the write: the command says that too,
unless the write gives the file back the contents that were approved. A command that
changes nothing writes nothing, and so re-arms nothing: setting a key to the value it
already holds, adding an entry a list already carries, removing one it does not, or
unsetting a key that was never set all report `no change` and leave the file (and its
trust) exactly as it was. The global config and app profiles are trusted by location, so
a write there needs no trust; a `timezone` or a mask of `[fs]` needs none either.

A write puts a new file in the place of the old one, with its mode, its group, its line endings and
its comments. Another name of the same file (a hard link) keeps the text it had. Where you may not
give the new file that group, the group is given no right to it.

sbx writes no config over a link: a file of its own in the link's place would leave the file
the link leads to, the one a launch reads, as it was. So these verbs refuse a config that is
a link, with exit code 1 and nothing written, naming the command that writes the file it
leads to by name, with `-c` and the key as that file holds it. When the
global config, a profile, a bundle or an egress group is a link, into a dotfiles checkout
say, `-c` naming the file it reaches writes that entry, whether that file exists yet or
not: by the entry's rules, under its name, and trusted by location, since a launch reads
the file through the link. When the `.sbx.toml` of the directory you stand in is a link,
`-c` naming the file it reaches is a write to that project's config: the gate the write
re-arms, the trust a security field waits for and the one `--trust` records are those of
the `.sbx.toml`, and the messages name it. No trust is
recorded for any other file `-c` names, unless it is called `.sbx.toml`: a launch reads a
[trust marker](../concepts/trust#trusted-by-location-vs-trusted-by-content) only for a
project's `.sbx.toml`, and one that names the file, as `sbx run --config @<file>` does,
applies it as written. A security field written to such a file says so, and `--trust`
there records nothing.

`--trust` blesses the **whole current file**, which is why these four verbs refuse it on
a file that was never trusted, or that changed since you trusted it. Blessing it would
activate every security field in the file, including ones you have not read: a
`[network] mode = "shared"` you never saw takes the cage out of its own network
namespace, and with it the allowlist, the filtering proxy, and the egress log. The rule
the writing verbs share is that sbx blesses the delta it wrote, never bytes you have not
approved. The refusal lands before the write, so the file is left alone, and it names the
two ways through: review it and run `sbx trust`, or use `sbx config edit --trust`, which
shows you what trusting it grants first.

A file you trusted and then hand-edited is refused for the same reason, and says so in its
own words rather than claiming it is untrusted: the edit is exactly what `--trust` would
bless unread. The scope decides this, not the verb, so a `.sbx.toml` that `-c` names,
another project's config, is admitted the same way; the exempt ones are those with no
marker at all: the global config, the app profiles, and any other `-c` file. A file that
does not exist yet is written and trusted, since sbx's own write is then the whole content.

`--trust` also refuses, with exit code 1 and nothing written, an edit that would have the
trust cover a mise or sops file you have not approved, such as `add mise_files dev.toml` or
a value of `sops://s.yaml#key`: the file's contents were never shown to you. Make the edit
without `--trust`, then run `sbx trust`. An edit that lets go of such a file goes through.

A project config, here or named by `-c`, whose path is not UTF-8 text can record no
trust, and `sbx trust` refuses that path too. There `--trust` is refused before anything
is written, by these four verbs and by [`sbx config edit`](#sbx-config-edit) before the
editor opens, with exit code 1. The refusal names the two ways that work: the same command
without `--trust`, which is all a removal or a free field needs, and `--global` for a
security field, which a file at such a path never applies.

Without `--trust` nothing changes: the write goes through, and a security key is reported
as applying only once the file is trusted, or, where its path is not UTF-8 text, as never
applying from it.

A write that would leave the layer unparseable is refused and the file is left
byte-for-byte alone. This is fail-closed on purpose: a launch refuses to start on a layer it
cannot parse.

## `sbx config path`

```
sbx config path [-l|-g|-c <file>]
```

With no scope flag, lists every config layer in resolution order (global then project)
and whether each exists, a control character, a character that reorders a line or a line
separator in a path written out as an escape. With a scope flag, prints just that file's path, as it is (for
scripting and for locating the global config).

## `sbx config edit`

```
sbx config edit [-l|-g|-c <file>] [--trust [--yes]]
```

Opens the target file in `$VISUAL` / `$EDITOR` (falling back to `vi`): the way to edit
fields `set` does not handle as a single value: [`binds`](../configuration/binds),
an [allowlist](../configuration/network), [secrets](../configuration/secret), or
[app](../configuration/apps) tables. An editor writes through a link, so a config that is
one is edited where it is kept. A file that does not exist yet is created `0600`, whatever
your umask, and removed again if you save nothing in it. So is the file a global config
links to, with the directory it is kept in; a project's `.sbx.toml` that links to a file
not there yet is left to your editor.

A `binds` entry is an absolute host path, bound read-only by default; write it as a
table `{ path = "/abs/path", mode = "rw" }` to bind it read-write (the cage writes
through to the host path). A leading `~`, `$HOME`, or `$XDG_RUNTIME_DIR` is expanded
from your environment, so a portable config need not hard-code an absolute home path;
any other `$VAR` is refused. `binds` is a security field, honored only from a trusted
source. sbx's own state (its data, trust, and config directories) is protected either
way: a read-write bind aimed at or inside one of them is forced read-only with a
warning, while a broad read-write bind that merely contains them (e.g. `mode = "rw"`
on your whole home) stays read-write with those directories pinned read-only in place
and the rest of the tree is writable, but the agent still cannot alter what sbx runs or
trusts.

An edit that changes a trusted file re-arms its trust gate, and a launch stops until it
is re-approved. `--trust` re-approves it as the editor closes: sbx shows what the file
grants, as [`sbx trust`](trust) does (the lines changed since it was last approved, or
every line when nothing was), and asks you to confirm. Without a terminal it refuses
unless `--yes` is given. What is trusted is the contents it showed, so a change made after
that is not; a file that already matches its approval is re-recorded without a question.

An editor that fails ends the command with exit code 1, and nothing is trusted. It may have
saved the file first, so sbx says whether the file was changed.

All of this is about a gated file. The global config is trusted by location, exactly as
it is for the writing verbs above: it carries no marker, so there is none to re-arm and
none to write, and `--trust` there answers that it is not needed rather than storing
something nothing reads back. The same holds of a `-c` file no trust is recorded for, and
an edit that leaves a security field in one says why.

This is also the one verb whose `--trust` blesses a file that was never trusted, where
`set`, `add`, `rm` and `unset` refuse. The difference is the review: what is blessed is
what sbx showed you and you confirmed. It is the way through the other four verbs point at.

Two limits worth knowing. Your editor runs on the host with your own privileges and the
environment you invoked `sbx` with: it is not sandboxed, and this verb is not a
confinement boundary. And the file is edited in place, so sbx neither stages a copy nor
replaces it atomically; an editor killed mid-write can leave a truncated file, and a launch then
stops until you repair it and trust it again.

## Examples

```sh
sbx config show
sbx config show --app claude-code
sbx config show --json
sbx config check --strict
sbx config set nixpkgs nixos-23.11 --trust
sbx config set fs.deny '[".env", "secrets/"]' --trust
sbx config add fs.deny .env --trust
sbx config rm fs.deny .env --trust
sbx config get env.RUST_LOG
sbx config edit --trust
sbx config path
```

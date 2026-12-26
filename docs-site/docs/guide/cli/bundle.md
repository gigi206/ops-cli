---
description: "List, export, import and remove the reusable tool bundles an app names with `use`."
---

# `sbx bundle`

```
sbx bundle [<name>...] [--json]
sbx bundle export [<name>...] [-o|--out <file>] [--out-dir <dir>]
sbx bundle import <file> [--as <new-name>] [-f|--force]
sbx bundle rm <name>...
```

The reusable-tool-bundle surface. Host-side: no launch, no nix. `import` and `rm` change the global
config; the listing and `export` only read it.

A bundle is everything one tool needs to be installed and to reach its own
services: its `packages`, the `env` it reads, its `allow`/`deny`/`mute` egress rules and
its `[secret]` credential. It may also carry what **runs**: a `provision` command that finishes the
install and a `service` run beside the app, both in the cage of an app that names it, and
`[task.<name>]` operations. Read a bundle file before importing it
([what a bundle may carry](../configuration/bundles#what-a-bundle-may-carry-and-what-it-may-not)).
An app names one with `use = ["<name>"]`. Bundles are
**global-only**, so these commands have no scope flag: they always read the global
config.

See also: [Tool bundles](../configuration/bundles) · [Apps](../configuration/apps) · [`sbx net groups`](net#sbx-net-groups).

## Subcommands

| Subcommand | Purpose |
|---|---|
| [(none)](#sbx-bundle-1) | list every bundle, or show named ones in full |
| [`export`](#sbx-bundle-export) | write bundles out as portable files |
| [`import`](#sbx-bundle-import) | file a bundle under `bundles/<name>.toml` |
| [`rm`](#sbx-bundle-rm) | delete `bundles/<name>.toml` |

## `sbx bundle`

```sh
sbx bundle                 # every bundle, with what it contributes
sbx bundle claude-code     # one bundle, in full
sbx bundle --json
```

With no name, one line per bundle summarising what using it would pull in: packages,
environment entries, egress rules, credentials: so the listing answers "how much does
this bring?" without printing everything.

With names, each bundle's contents print in full: its packages, the **keys** of its
environment, each egress rule, each credential's destination host, and what its
[`[secret.defaults]`](../configuration/secret#secretdefaults) sets, since its order and resolver
bindings also say where an app that has none reads its own credentials. They print as
text: an imported bundle is a file someone else wrote, so a control character, a
character that reorders a line or a line separator, in any value, is written out as an
escape (`\x1b`, `\u{202e}`, `\u{2028}`, a line break as `\x0a`) on the line it belongs to.
`--json` keeps the bytes, but gives the credentials as a count and the install step as a boolean:
read the text form for their hosts and its command.

Environment **values** are not printed here: the listing answers "what does using this
bring in?", not "what is in it". That is not redaction: `sbx bundle export` writes the
values in full, because the export is the portable artifact. A bundle holds no plaintext
credential in any case, a `[secret]` names a *source* (`env://`, `sops://`), and the
real value is read on the host at launch and never enters the cage.

A key sbx does not know, at the top of a bundle or in one of its tables, is named in a
warning, whether an app uses the bundle or not: a misspelled `libs` is ignored wherever it is
read, and a `[secret]` entry that holds such a key is left out.

A name that matches no bundle is an error naming what *is* declared, never a blank
success. `export`, `import` and `rm` are reserved subcommand verbs, so a bundle named
`export` is listable and usable in a `use` list but not resolvable by bare name here.

## `sbx bundle export`

```sh
sbx bundle export claude-code            # one bundle, to stdout
sbx bundle export claude-code -o cc.toml # to a file
sbx bundle export --out-dir ./bundles    # every bundle, one file each
```

Writes each bundle in the portable form `import` reads: its fields at the top level,
its name carried by the file. Stdout is the default for a single bundle: composable and
clobber-safe. A file holds one bundle, so exporting several needs `--out-dir <dir>`.
Source comments are not carried (a bundle is data). The inverse of `import`.

## `sbx bundle import`

```sh
sbx bundle import claude-code.toml
sbx bundle import frag.toml --as claude-code
sbx bundle import claude-code.toml --force
```

`--as <new-name>` may be written `--as=<new-name>`, and a `--` ends the flags, so a file whose name
begins with `-` can still be read. Its bundle is named with `--as`: a bundle name is 1–64
characters of `[A-Za-z0-9._-]`, is not `.`/`..`, and does not begin with `-`, which every
`sbx bundle` verb reads as an option. Nor is it `.sbx`: a `.sbx.toml` is a project's config
wherever it sits, and no bundle is read from it.

Copies the file into `bundles/<name>.toml`, where the loader reads it. The name comes
from the file: its own stem, or `--as <new-name>`. The bytes are copied verbatim, so the
author's comments survive. Bundles are global-only, and that directory is trusted by its
location: the deliberate command **is** the consent (an agent inside the cage cannot run
it), so there is no prompt.

A name that already exists is refused unless `--force`, and nothing is written when it
is. A bundle file that is a link is refused, `--force` or not, since the file it leads to
would stay as it was: remove the link to import there. An app *profile* handed here is
refused too: a bundle carries no `cmd`, so the wrong
file is named rather than filed as a toolless bundle.

A forced overwrite is the one import that can lose work, since a declared bundle may carry
an entry added by hand on this machine. So it keeps the file it replaced beside it as
`<name>.toml.replaced`, and names both sides of the change: what the incoming bundle no
longer declares, and what it declares on top (a widening is as worth reading as a loss). An entry of
a list is named with its list, so a host that goes from `deny` to `allow` shows on both sides, and a
list whose entries are in another order is named too.

```
sbx: warning: replaced bundle `demo`: the new one no longer declares 1 setting
     (`allow: "{GET} https://local.example.org"`) — the previous one is kept at
     ~/.config/sbx/bundles/demo.toml.replaced, so a per-machine entry can be read back
     from there
```

Putting the entry back is `sbx bundle import --force ~/.config/sbx/bundles/demo.toml.replaced`:
the copy is filed under the name it was kept from, and keeps in its turn the bundle it replaces.
It goes away with `sbx bundle rm demo`. A re-import that changes nothing keeps no copy and reports
no loss.

Because an import is the one moment you consciously take in another author's data, a
bundle that would grant anything beyond the tools it installs and their environment
(**egress, a credential, an install step**, a declared operation, and so on) is named right
after the import:

```
imported bundle `claude-code` into ~/.config/sbx/bundles/claude-code.toml
sbx: warning: an app that names these gains everything they declare:
     claude-code (6 egress rule(s)) — inspect with `sbx bundle <name>`
```

Inspect it before an app uses it. An imported bundle is **inert** until an app names it
in `use`.

The file is copied as its author wrote it, so the import also warns of what a launch will not
read in it: an egress rule that does not parse, a `deny` rule or a reservation that names an
[egress group](net#sbx-net-groups) not there yet, a credential with no source, a declared
operation the launch would drop, a key sbx does not know inside one of its tables. (A key it does
not know at the top level is refused outright, and nothing is written.) Any of these but an unknown key outside
a `[secret]` entry makes `sbx config` refuse a write to the file that repairs nothing in it; importing the missing group
repairs it too. The warning names the first one and the commands to repair it with. A file that
holds several is repaired one at a time, in any order: each write that takes one out is made, and
names what is left. Another warning lists every egress group the bundle references that is not there
yet, an `allow` or a `mute` entry's included, with the command that imports it.

```
sbx: warning: ~/.config/sbx/bundles/demo.toml is refused as it stands (`task.build.stdout`:
     unknown `stdout` `bogus` …): a write that repairs nothing in it is refused;
     `sbx config unset <key> -c ~/.config/sbx/bundles/demo.toml` takes the value at fault
     out, and `sbx config edit -c ~/.config/sbx/bundles/demo.toml` changes it
```

### The launches an import stops

A file that is right on its own can still stop the launch of an app that relies on it: a
bundle that gains a `deny` entry under an app whose `network` is written as a string, with no
table for the entry to land in, or an egress group that loses an entry a `deny` names. The
import goes through, then names each app it stops and why, in the words the launch would use:

```
imported bundle `demo` into ~/.config/sbx/bundles/demo.toml
sbx: warning: app `my`: uses a bundle whose `deny` entries (`evil.example`) have no table to
     land in: …
```

It names the same way each credential, and each task that uses one, that the load now leaves out of
an app ([a secret entry's fields](../configuration/secret#a-secret-entrys-fields)).

`sbx app import` and `sbx net groups import` do the same. The apps weighed are the ones a launch
from the current directory reads: every app profile, and the apps the project there declares. An
app that was already stopped for the same reason is not named again, except the one whose
profile is being imported.

An app *profile* is a different artifact: import that with
[`sbx app import`](app); the error message says so if you mix them up.

## `sbx bundle rm`

```
sbx bundle rm <name>...
```

Delete `bundles/<name>.toml`, the removal half of the cycle `import` opens. A bundle is one entry
in one file named by that file, so removing the bundle is removing the file, and nothing is left
behind to reclaim.

```sh
sbx bundle rm demo
sbx bundle rm demo other      # several at once
```

There is no `--purge`/`--gc` pair here, unlike [`sbx app rm`](app#removing-an-app), and the difference
is structural. An app owns runtime state: a home, and the tools its backends installed into it. A
bundle owns none: it is a declaration that contributes packages, environment and rules to the apps
that name it. Whatever those apps provisioned belongs to **them**, and is reclaimed with
[`sbx app rm --purge`](app#removing-an-app) or [`sbx gc`](gc).

An app profile that still names the bundle in `use` is **reported, not refused**. The removal is
what you asked for, and that app's launch refuses from then on, naming the `use` that names
nothing; saying it at the moment of removal says it while the decision can still be changed:

```
removed bundle 'demo'
sbx: warning: app profile(s) still name `demo` in `use`: claude-code — none of them launches
  until the bundle is imported again or dropped from its `use`. A project's own
  `[app.<name>] use` is not searched here.
```

Only the global app profiles are searched. A project's own `[app.<name>] use` is not, since there
is no register of every project on the machine. A profile that cannot be read or parsed is not
searched either: the removal names it, and says that an app it holds may still name the bundle,
so an answer that names no app is not taken for one that found none.

## Examples

The full round trip: inspect what a bundle would bring in, use it from an app, then
move it to another machine.

```sh
sbx bundle                             # what is declared, and how much each brings
sbx bundle claude-code                 # one in full: packages, env keys, egress, credentials
sbx bundle --json | jq -r '.bundles[].name'
```

A bundle is inert until an app names it, and the naming is what grants its egress and
credentials:

```toml
# ~/.config/sbx/apps/my-agent.toml
cmd = ["claude"]
use = ["claude-code"]                  # folds in its packages, env, egress rules, secret

[network]
mode = "deny"                          # the table the bundle's egress rules land in
```

```sh
sbx net rules -a my-agent              # the egress the bundle contributed, now effective
sbx secret list -a my-agent            # …and the credentials it carries
sbx app run my-agent
```

Moving it:

```sh
sbx bundle export claude-code --out claude-code.toml   # on the source machine
sbx bundle import claude-code.toml                     # on the target
sbx bundle import claude-code.toml --force             # …overwriting an existing name
sbx bundle claude-code                                 # inspect before an app uses it
```

An import that would grant egress or a credential says so in its output; that warning
is the moment to run `sbx bundle <name>` before wiring it into an app.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | success |
| 1 | the source file cannot be read, the name exists already and `--force` is not given, the bundle file in place is a link, the write or the removal failed, or there was nothing to export |
| 2 | usage error, an unknown bundle name, an invalid name, or a file that is not a bundle |

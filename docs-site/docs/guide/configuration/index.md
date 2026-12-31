---
sidebar_label: "Overview"
description: "How `.sbx.toml` is layered and trusted, the split between free and security fields, and a map of every field."
---

# Configuration overview

A project is configured by an optional `.sbx.toml` in its root. There is also a
**global** config at [`~/.config/sbx/sbx.toml`](../concepts/directory-layout). Both
use the **same schema**: the difference is only how they are trusted.

See also: [The trust gate](../concepts/trust) · [Directory layout](../concepts/directory-layout) · [One-shot overrides](overrides).

## Layering

A launch resolves the configuration by overlaying, low to high:

```
built-in defaults  <  global sbx.toml  <  project .sbx.toml
```

Plus, for [`sbx app run <name>`](../apps/), the app's own overlay on top, and
then a [one-shot override](overrides) as the final word. Use
[`sbx config show`](../cli/config) to see the resolved result, with each value
tagged by the layer it came from.

Every field has a form in the [web console](../cli/web), `sbx web`, which writes the same files.

## Global defaults: what applies everywhere

The **global** config (`~/.config/sbx/sbx.toml`) is the one place to declare
something **once** and have it apply to every launch: every project, and every
app (an app resolves `global → project → app`, inheriting the layers below it).
So "make tool X available everywhere" is a [`[packages]`](packages) declaration
in the global config:

```toml
# ~/.config/sbx/sbx.toml: applies to every project and every app
[packages]
ast-grep = "nix:ast-grep"
```

```sh
sbx run -- ast-grep --version  # any project
sbx app run review             # any app: ast-grep is on PATH there too
sbx config show -g             # what the global layer contributes
sbx config show -a review      # the app's effective config: "inherits 1 baseline" counts ast-grep
```

Two tables compose differently, and it is worth knowing before relying on a global setting: a
[`[network]`](network#what-a-table-does-not-inherit) or a [`[proc]`](proc#layering) table
**replaces** the one of the layer below it, `allow` and `deny` lists included, rather than adding to
it. A global `deny`, `capture` or `ca_roots` therefore stops applying to a project that declares its
own table, which [`sbx net allow --local`](../cli/net) does for you. Only the mode is inherited, and
sbx names on stderr whatever stopped applying.

By contrast, a project's mise files ([`[tools]`](tools)) are **project-local by
design**: declare a tool there and it equips that project only. The usual split
is a global `[packages]` for tools you want everywhere, plus the project's mise
file for its own toolchain. Note that the global config is **trusted by
location**, so its `[packages]` apply regardless of any project's trust state.

## Free fields vs security fields

The schema is split by the [trust gate](../concepts/trust), not by two schemas:

- **The free field**, [`timezone`](timezone), applies from any project. It reads nothing from
  the host and names no program and no file: it says what the cage's own clock looks like.
- **Security fields**, almost everything else, apply only from a **trusted** source (the
  global config, an app profile, or a project you have run [`sbx trust`](../cli/trust)
  on).
- **[`[fs]`](fs)** sits outside the split, and it is the only field that does. Every other
  table can grant something, which is what the gate is there to decide; the masks of `[fs]`
  can only close a path of the project it is declared in, so they apply from any source.
  Dropping them from an untrusted project would leave open exactly the file that project
  asked to close. Its two keys that widen instead, `scan_max_kb` and `git_writable`, are
  gated like security fields.

The global config, imported app profiles, bundles and egress groups are **trusted by
location**; a project `.sbx.toml` is **trusted by content**.

## The fields

| Field | Kind | Page |
|---|---|---|
| `env` | security | [env](env) |
| `timezone` | free | [timezone](timezone) |
| `binds` | security | [binds](binds) |
| `packages` | security | [packages](packages) |
| `[flakes.<name>]` | security | [packages](packages#flakes-an-inline-nix-flake) |
| `[tarball.<name>]`, `[deb.<name>]`, `[appimage.<name>]`, `[binary.<name>]` (auto-upgrade resolvers) | security | [packages](packages#tarball-a-prebuilt-application-tarball) |
| `accepts_fresh_releases` | security | [packages](packages#accepts_fresh_releases-when-the-vendor-publishes-faster-than-the-delay) |
| `allow_insecure_http` | security | [packages](packages#plaintext-sources-and-the-one-switch-that-admits-them) |
| `[apps]` `share_install_pools` | security, project only | [packages](packages#apps-share_install_pools-when-two-apps-in-one-project-equip-the-same-tool) |
| `[apps]` `read_project_pool` | security, project only | [packages](packages#apps-read_project_pool-when-an-app-needs-the-tools-the-projects-shell-installed) |
| `[apps.network]` | security, project only | [network](network#rules-every-app-of-the-project-shares-appsnetwork) |
| `nixpkgs` | security | [nixpkgs](nixpkgs) |
| `distro` | security | [distro](distro) |
| `[mise]` (`engine`) | security, global only | [nixpkgs](nixpkgs#mise-engine-the-engines-own-source) |
| `mise_files` | covered by trust, project only | [The trust gate](../concepts/trust#other-mise-files-mise_files) |
| `[limits]` | security | [limits](limits) |
| `[seccomp]` | security | [seccomp](seccomp) |
| `[devices]` | security | [devices](devices) |
| `[fs]` | ungated masks; `scan_max_kb` and `git_writable` are security | [fs](fs) |
| `[ssh_agent]` | security | [ssh-agent](ssh-agent) |
| `gui` | security | [gui](gui) |
| `gpu` | security | [gpu](gpu) |
| `audio` | security | [audio](audio) |
| `dbus` | security | [dbus](dbus) |
| `network` | security | [network](network) |
| `[proc]` | security | [proc](proc) |
| `forward` | security | [forward](../networking/forward) |
| `[notify]` | security | [notify](notify) |
| `[service]` | security | [service](service) |
| `[open]` | security | [open](open) |
| `[broker.<name>]` | security; `socket` and `secret` global only | [broker](broker) |
| `[secret]` | security | [secret](secret) |
| `[redact]` | security | [redaction](../secrets/redaction#the-length-floor) |
| `[observe]` | security | [observe](observe) |
| `[task.<name>]` | security | [task](task), and [Declared operations](../tasks/) |
| `[app.<name>]` | security overlay | [apps](apps) |
| `[plugin.<name>]` | security | [`[plugin.<name>]`](../plugins/configuring) |
| egress groups, one file per group under `net-groups/` | security (global-only) | [Egress groups](../networking/groups) |
| tool bundles, one file per bundle under `bundles/` | security (global-only) | [bundles](bundles) |
| `[bundle.<name>]` written inline here | ignored, with a warning naming it; `sbx config set` and `add` refuse to write one | [bundles](bundles) |
| `use` | security | [bundles](bundles) |

A project's mise files (`[tools]`, `.tool-versions`) are a related input: see
[`[tools]`](tools).

## Forward compatibility

The schema is **additive**: every field is optional, and a field `sbx` does not know is
ignored, with a warning naming it. A config written for a newer `sbx` still loads on an
older one, save where skipping a field would let the file allow more than it says: a key
under `[fs]` this `sbx` does not know, and a posture value it does not know (a `network`
or `proc` mode, a `gui` posture, `gpu = "auto"`), stop a launch instead, as the paragraphs
below describe, and one in a [`[secret]`](secret#a-secret-entrys-fields) entry drops that
entry. A config file that is malformed (or fails the
[safety gate](../concepts/trust#the-safety-gate)) refuses a launch (exit 2) rather
than letting it run without what the file says, and so does a project changed since you
[trusted](../concepts/trust) it, whose security fields are held back until it is
re-approved. The global config carries `[proc]`, `[network]` and `[fs]`, whose built-in
defaults are the permissive end of each; a project's `.sbx.toml` may be what closed its
paths or narrowed its network, and the layers below it are not what it wrote. That holds
for a project you have not trusted too, since its `[fs]` applies without trust. An app
profile that is there and cannot be loaded stops that app alone, even when the project
declares an app of the same name: what the project wrote does not run in its place.
Read-only commands such as `sbx config show` still work, set the file aside, and say
why. A config that is a link whose target is missing, a directory of dotfiles that is not
mounted for one, is there and cannot be read, and is refused the same way.
[`sbx config check`](../cli/config#sbx-config-check) turns all of this into an exit
code without launching.

A value of the **wrong type** costs that value, not the file. `allow = "github.com"`
where a list belongs is named in a warning with its line and dropped, and everything
else the file says (the `mode` beside it, `[env]`, `[packages]`, every app) still
applies. The limit, since it is worth knowing rather than discovering: the value at
fault is found by removing one key and seeing whether the file then parses, so a file
with **two** mistyped values is not recovered and is dropped whole, with the parser's
own message. The search is bounded too: every key it tries re-reads the whole file,
and it gives up after 4 MiB re-read, so a mistake in a file too large to search within
that is not recovered either and costs the file the same way. Nothing is ever dropped
silently: one warning names the value, the other names the file.

A value that **restricts** is not dropped on its own, because the file without it
would allow more than it says. `proc.deny`, `fs` and its `deny`, `readonly` and
`scan`, `network.deny`, `network.reserve` and each destination in it,
`network.websocket_secret`, `ssh_agent.confirm`, a task's `spawn`, its `exec` and each section
of it, and the task defaults' `nonce`, at the top of the file or under an app, would each fall
back to the permissive end: nothing denied, no path closed, a reserved destination open to every
program, a secret relayed out through a WebSocket, signing without a prompt, a task command free
to run anything, placeholders a command could forge. So would the `deny` of `[apps.network]`, and
an app's `use`, whose [bundles](bundles) may carry a `deny`.

`binds` may make read-only a path a layer below mounts writable. An entry whose `mode` is a
word sbx does not know is bound read-only, and the file loads; one whose `mode` is not a
string costs the file, like any other entry of the list that cannot be read.

A posture would fall back to the layer below or to its default, which may be the wider:
`network` and `proc` with their `mode`, `gui`, `gpu`, `audio`, `dbus`, `allow_insecure_http`,
`fs.git_writable`, `observe.record`, `apps.read_project_pool`, `network.capture`,
`network.default_methods` and a [broker](broker)'s `allow` and `secret`. A project's
`gpu = "no"` over a global `gpu = true` would leave the render node open, and its
`git_writable = "no"` over a global `true` would leave the cage writing the hooks your git runs.

One mistyped value in any of them costs the file, as two mistakes do, and the message
names it. A launch is then refused until the value is fixed, whichever file it is in.
So does the table that holds one of them written as something else than a table, with
everything it says: `[[proc]]`, which is a list of tables, where `[proc]` belongs,
`broker.<name> = false`, or a `[secret]`, a `[task]` or one of their entries, which may narrow
what a layer below declares.

A restriction on one entry costs that entry, and the rest of the file loads: a credential whose
`by`, `by_other` or `sign` is mistyped is [not used](secret), and neither is a [task](task) whose
`stdout` or `stderr` is. The declaration of a layer below that the entry was written to replace is
not used either, since it does not carry the restriction.

The same holds for a restriction of the right type that sbx cannot apply: an `[fs]` entry or
`scan` pattern it refuses or an `[fs]` key it does not know, a `network.deny` entry it cannot
classify or that names a group nobody defined, a `network` or `proc` mode or a `gui` posture it
does not know, a [bundle](bundles)'s `deny` entry an app has no table to take under a posture
that filters, and a `use` that names no bundle. Each is named, and each stops a launch rather
than letting it run without the restriction; one under `[app.<name>]` stops that app alone. An
`allow` entry sbx cannot read only narrows, so it stays a warning. A trusted project that writes
a posture of its own for the app replaces the profile's network whole, rules included, so what
the profile's bundle could not take no longer stops it there, and each `deny` it drops is named
instead: the bundle page says how.

Note the direction, if you knew the old behaviour: a file that used to vanish now
applies. A trusted project writing `mode = "allow"` beside a mistyped `allow` list
used to fall back to whatever the global config said, which could be `deny`; now the
project's own `mode` takes effect, because that is what the project wrote and what
you trusted. The mistyped value itself is still dropped, and still named.

## A worked example

```toml
# extra environment (security: needs trust)
[env]
RUST_LOG = "info"

# tools from nixpkgs (security: needs trust)
[packages]
jq   = "nix:jq"
node = "nix:nodejs"

# egress: deny-by-default, only these hosts reach (security)
[network]
mode  = "deny"
allow = ["api.github.com", "*.nixos.org"]

# a named launcher with a posture of its own (security overlay)
[app.repl]
cmd     = "node"
network = "none"
```

```sh
sbx trust                 # bless the security fields
sbx config show           # verify the resolved result
sbx run -- jq --version   # jq is on PATH
sbx app run repl          # node, with no network at all
```

An agent takes more than a command: its package, the hosts it downloads from and those it talks to.
The [shipped profiles](../apps/catalog) carry them.

## Editing the config

- [`sbx config show`](../cli/config): the resolved, trust-gated view.
- [`sbx config check`](../cli/config#sbx-config-check): whether a launch would refuse the
  configuration, as an exit code for a script or a CI job.
- [`sbx config set`/`unset`/`get`](../cli/config): one key, a whole list included when it is
  written as a TOML array.
- [`sbx config add`/`rm`](../cli/config): one entry of a list.
- [`sbx config edit`](../cli/config): open the file in your editor.
- [`sbx config path`](../cli/config): where the files are.

Editing a trusted project file re-arms its [trust gate](../concepts/trust), and a launch
stops until it is re-approved; pass `--trust` to re-trust in one step.

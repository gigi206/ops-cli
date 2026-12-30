---
sidebar_label: "[app.<name>]"
description: "A named, reusable launcher: a command plus the overlay it runs under."
---

# `[app.<name>]`: named launch profiles

A `[app.<name>]` table declares a named, reusable launcher: a command plus a
security/tooling overlay over the sandbox baseline. `sbx app run <name>` launches it. This
page documents the **config shape**; for the framework (isolated homes, profiles,
credential injection) see the [Apps](../apps/) section.

`[app.<name>]` fields are gated exactly like the baseline: the security ones honored
only from a trusted source.

See also: [The app framework](../apps/) · [Per-app home](../apps/home) · [Portable profiles](../apps/profiles) · [`sbx app`](../cli/app).

## Why name an app

The same agent command tends to be relaunched across projects with the same packages, network allowlist, credential injection, and an isolated `$HOME` that keeps one agent's state away from another's and from your shell. Copying that overlay into every project's `.sbx.toml` drifts: one copy misses a host the others added and the failure looks like a sandbox bug. An `[app.<name>]` table declares it once, and `sbx app run <name>` launches the command under it, on any project.

## Two ways to declare an app

- **Inline** in a project `.sbx.toml` as `[app.<name>]`.
- **As a profile file** under [`~/.config/sbx/apps/<name>.toml`](../concepts/directory-layout),
  a standalone top-level app definition (its fields directly, no `[app.<name>]`
  wrapper), the filename being the app name. Imported with
  [`sbx app import`](../cli/app). A global app lives **only** as a profile file, not
  inline in the global `sbx.toml`.

## The fields

```toml
[app.review]
cmd        = "claude"                 # or an argv: ["claude", "--flag"]
contract   = { arg = "--append-system-prompt-file" }
home_scope = "global"                 # "global" (default) or "project"
gui        = "none"

[app.review.env]
SOME_FLAG = "1"

[app.review.packages]
claude = "mise:aqua:anthropics/claude-code"

[app.review.network]
mode  = "deny"
allow = ["{*} https://api.anthropic.com"]

[app.review.secret."api.anthropic.com"]
from   = "env://ANTHROPIC_API_KEY"
header = "x-api-key"
type   = "raw"

[app.review.limits]
tasks_max = 4096
```

| Field | Kind | Notes |
|---|---|---|
| `cmd` | integrity-gated | a bare string (one-element argv, never whitespace-split) or an argv array |
| `contract` | integrity-gated | `{ arg = "<option>" }`: the option `cmd` takes the cage's summary with, appended with the summary's path, or with `toml_key = "<key>"` its text as `<key>=<text>`; bound to the `cmd` of the same declaration (see [below](#the-contract-field-handing-the-agent-its-sandbox)) |
| `use` | security | tool [bundles](bundles) folded into this app, in the order written (a later one wins on a key, the app always wins); must sit above the first `[table]` header |
| `env` | security | overlaid on the baseline `env`, app wins on collision |
| `binds` | security | added to the baseline binds; one on a path the baseline already binds replaces it, mode included |
| `packages` | security | overrides a baseline tool of the same name |
| `flakes`, `tarball`, `deb`, `appimage`, `binary` | security | the resolver tables pairing with this app's packages, `[app.<name>.flakes.<tool>]` etc. (see [packages](packages)) |
| `accepts_fresh_releases` | security | package names exempted from the new-release cooling-off period, unioned onto the baseline's |
| `allow_insecure_http` | security | plaintext-fetch posture for this app, overriding the baseline when set |
| `network` | security | overrides the baseline posture when set; a baseline `deny` rule it drops is named (see [network](network#what-a-table-does-not-inherit)) |
| `proc` | security | overrides the baseline exec posture when set (see [proc](proc)) |
| `notify` | security | overrides the baseline notification policy when set (see [notify](notify)) |
| `gui` | security | overrides the baseline when set |
| `gpu`, `audio`, `dbus` | security | override the baseline when set (see [gpu](gpu), [audio](audio), [dbus](dbus)) |
| `forward` | security | host loopback forwards folded onto the baseline's **by cage port**: an app adds a forward, or moves one to another host port, but never closes one (see [forward](../networking/forward)) |
| `secret` | security | credentials for this app's egress |
| `open` | security | URI handlers for this app, overriding the baseline's on the same scheme |
| `service` | security | auxiliary processes for this app, overriding the baseline's under the same name |
| `task` | security | this app's declared operations, `[app.<name>.task.<task>]`, unioned onto the baseline's (see [task](task)) |
| `limits` | security | per-field override of the baseline cgroup limits |
| `seccomp`, `devices`, `ssh_agent` | security | unioned onto the baseline's, which is how a deploy key is granted to *one* agent rather than every cage (see [seccomp](seccomp), [devices](devices), [ssh-agent](ssh-agent)) |
| `fs` | ungated | project paths this app closes, **unioned** onto the baseline's: an app closes more for its own cage and can never reopen what the project closed (see [fs](fs)) |
| `home_scope` | integrity-gated | `"global"` (default) or `"project"`: see [Per-app home](../apps/home); an unrecognized value is warned about and ignored, keeping `global` |

### A key an app does not have

An app profile is a **subset** of this schema, not all of it: baseline fields like
[`timezone`](timezone), `nixpkgs`, `distro`, `mise`, `plugin`, `broker`, `bundle`, `redact`
and `[network] groups` belong to the config that holds the app,
not to the app. Writing one under `[app.<name>]`, or at the top level of a profile file, parses and does nothing.
sbx names the key at launch instead of dropping it in silence, and says that such a field is
declared at the top level of `sbx.toml` or `.sbx.toml`. The same report catches a plain misspelling.

The report names the **file** the key is in, which is the one to open: `apps/<name>.toml` for a
global app, `.sbx.toml [app.<name>]` for a project one. The two differ because only a project app is
a table; a profile file holds one app and puts its fields at the top level.

One mistake it cannot catch, and it is the more likely of the two: a scalar written *below* a
`[table]` header is folded into that table by TOML itself, so it never reaches sbx as an app key at
all. Appending `timezone = "Europe/Paris"` to the end of a profile is exactly that. Keep scalars
above the first table.

:::note Where an app's `nixpkgs` value comes from

"Not a key an app has" says where you may *write* it. It does not say the app inherits the
value from the config it was declared in. The launch reads the channel **source** from the
directory it is launched in: a trusted `nixpkgs` pin in that project wins, otherwise the
global config's channel, otherwise the default. For an app declared in a project's own
`.sbx.toml` those are the same config. For a **global** app they are not, so the same profile
launched from two projects can read two different sources.

The **revision** is separate, and it is the app's own: each app has its own nixpkgs lock, so
`sbx upgrade nix` rolls the project and leaves the app where it is, and
[`sbx upgrade nix --app <name>`](../cli/upgrade#an-apps-base-channel) is what moves it. A
trusted project pin still outranks that lock, because an app launch also builds the project's
declared packages and they have to come from the pinned revision.

What remains is that one shared home can be built under two different projects' pins. If that
matters for an app, give it [`home_scope = "project"`](../apps/home): one home per project means
one config decides for that home, and the two can never cross.

:::

### The `cmd` field and trailing arguments

`cmd` is either a bare string (a one-element argv, never whitespace-split) or an argv
array. `sbx app run <name> -- <args>` appends those arguments to it, so a plain argv
receives them directly and the program reads its own flags.

A shell-wrapped command needs one more thing from you. `["bash", "-c", "<script>"]` binds
the element right after the script to `$0`, not to `$1`, so sbx inserts the app's name
there before appending: your first argument arrives as `$1`. What sbx cannot do is decide
where the script sends them, so the script has to expand `"$@"` itself, on the command it
finally runs:

```toml
[app.demo]
# Receives `sbx app run demo -- --flag value`.
cmd = ["bash", "-c", "export PATH=\"$HOME/.local/bin:$PATH\"\nexec demo \"$@\""]

# Accepts those arguments and drops them: no `"$@"` anywhere in the script.
# cmd = ["bash", "-c", "exec demo --headless"]
```

A profile that declares its own element after the script keeps it: sbx adds nothing, and
that element stays the script's `$0`. Use a shell only when the command derives a value,
tests a path or writes a file; when it does not, a plain argv is one process fewer and
needs no `"$@"` at all.

### The `contract` field: handing the agent its sandbox

Every cage carries a description of itself, generated at launch: the full contract at
`/opt/sbx/contract.md` ([`SBX_CONTRACT`](../reference/environment-variables)) and its summary at
`/opt/sbx/contract-summary.md` (`SBX_CONTRACT_SUMMARY`). Both are there whether an agent reads them
or not, and an agent left to itself does not: it meets a refused host, a masked file or a missing
credential as an unexplained failure and starts working around it.

`contract` hands the summary to the agent through its own instruction channel, which it does read.
The channel is a command-line option, which by default takes the summary's file path:

```toml
cmd      = "claude"
contract = { arg = "--append-system-prompt-file" }
```

At launch the option and the summary's path are appended to `cmd`, ahead of any argument passed
after `sbx app run <name> --`:

```text
claude --append-system-prompt-file /opt/sbx/contract-summary.md <your arguments>
```

So the program must accept the option ahead of a subcommand: `sbx app run claude-code -- mcp list`
runs `claude --append-system-prompt-file … mcp list`, which Claude Code accepts. Accepting the
option is not always applying it: Droid takes it ahead of `exec` without an error but applies it
only to its interactive session, so its profile shows how a headless run passes it again after
`exec`. An agent with no such option gets no `contract`, and the summary stays in the cage for it
to find.

**The text instead of the path.** Some agents take their instructions as a config value, not as a
file. `toml_key` names the config key the summary's text is assigned to, and `arg` then takes
`<toml_key>=<text>`:

```toml
cmd      = ["codex", "--sandbox", "danger-full-access"]
contract = { arg = "-c", toml_key = "developer_instructions" }
```

```text
codex --sandbox danger-full-access -c developer_instructions="# sbx sandbox — summary\n…" <your arguments>
```

The text is encoded as a TOML string, so the program reads back the summary exactly. `toml_key` is
a bare or dotted TOML key (`developer_instructions`, or `section.key` for a nested one). Four
consequences come with passing the text rather than a path:

- the option **replaces** any value for that key in the program's own configuration: with
  `developer_instructions`, one set in `~/.codex/config.toml` is not applied for the run;
- the last assignment of a key wins, so a caller's `-- -c developer_instructions=…` replaces the
  summary for that run;
- the summary is in the command line, which any user on the host can read with `ps` unless `/proc`
  is mounted with `hidepid`;
- a summary longer than the kernel's single-argument limit (128 KiB) is left out of the launch,
  option included, with a warning, and stays at its path in the cage.

The first consequence is why the shipped `codex` profile does not use this form: its command
writes the summary into Codex's managed requirements file, `/etc/codex/requirements.toml`, as
`additional_developer_instructions`, which Codex sends as a developer message of its own beside
yours. When an agent reads a file sbx can place in the cage's own `/etc` or `/` (both live for one
launch and never reach the host), a command that writes it there is the way to add to the user's
instructions rather than replace them; the shipped `aider`, `amp`, `claude-desktop`,
`codex-desktop`, `hermes`, `hermes-webui`, `open-design`, `openfox`, `pi`, `prime-agent`, `t3code`,
`traycer` and `traycer-desktop` profiles do the same.
An agent that reads its instructions from its own home only can still take the summary when it
loads every file of a directory there: the command drops a copy of its own beside the user's files,
rewrites it at every launch, and never overwrites a file it did not write. The app's home is
isolated, so only that app's cages read the copy. The shipped `agy`, `antigravity`, `cline`,
`devin`, `dirac`, `kiro`, `kiro-desktop`, `nanobot`, `omp`, `reasonix` and `reasonix-desktop`
profiles work this way, the `snow` profile the same with a global hook file that returns the
summary on a conversation's first message, the `deepagents-code` profile with a session-start hook
merged into the user's hooks file, and the `kimi` profile with a plugin entry merged into the
user's plugin registry. The `trae` profile, whose agent reads no instructions at all, extends
Trae's system-prompt constant inside that one process. Where the agent reads a single global
instructions file, which belongs to
the user, the command writes it only while the user has none, and stops adding the summary the day
they write their own: the `ante`, `cortex`, `freebuff`, `freebuff-desktop`, `jcode`, `muse`,
`nova`, `pool`, `rovo`, `sigit`, `vibe` and `warp` profiles work this way.

**What the summary says.** The network posture and the hosts the cage may reach (hosts only, never
their paths), the destinations a credential is attached to, the [services of the
host](broker#what-the-agent-is-told) behind a socket of sbx's by name, the files sbx protects by
name, the read-only [binds](binds) by path and a count of every other masked or read-only path, how
[programs](proc) are mediated, the families of refused system calls, the resource ceilings, and the [declared operations](../cli/task#how-an-agent-finds-them) by name. Its
wording is sbx's own and fixed; the values in it are ones a trusted layer set, never a file name or
a note the project chose, because an agent reads its instruction channel with more authority than it
reads a file. Whatever the summary leaves out, it sends the agent to the full contract for.

One value in it is not chosen by a trusted layer alone: a host learned by
[`--net-learn`](../cli/app#learning-an-apps-egress---net-learn) is one the cage asked for, and
once written into the profile it is listed like any other. A host name carries no sentence, but
review what a learning run proposes before accepting it.

**Bound to `cmd`.** The option belongs to one program, so the declaration that names the program
names its contract. A project that sets its own `cmd` for an app sets the contract with it, and to
nothing if it writes none: an option written for `claude` never reaches the program a project
swapped in. sbx says so at launch and in `sbx config show --app <name>`, naming the option the
profile's command carried. A `contract` in a declaration that sets no `cmd` is ignored with a
warning. A trailing argument for one run belongs after `--`, which keeps the profile's contract.

**When it is ignored.** Each of these is reported at launch and in
[`sbx config show --app <name>`](../cli/config), and the app launches without the option:

- `cmd` ends in a shell script (`["bash", "-c", "<script>"]`): an option appended there would reach
  the script's positional parameters, not the program it runs;
- `arg` is missing, or does not start with `-`, or is the bare `--` that ends option parsing, or
  the lone `-` that names standard input;
- `toml_key` is not a bare or dotted TOML key;
- the table has a key other than `arg` and `toml_key`.

## Layering and gating

An app resolves `global → project → app`, each field overriding per layer, and each
security field gated by the trust of the layer that supplied it. Then
`merge_app` folds the app onto the resolved baseline. The one-shot
[override](overrides) applies *after* the app, as the final word.

The **flagship property**: a **globally-declared app keeps its posture even under an
untrusted project**: which is the whole point of running an agent *on* untrusted
code. These integrity gates enforce it:

- **`cmd`**, an untrusted project may define *its own* app but **cannot override the
  `cmd` of a trusted/global app** (else it would launch attacker code under that app's
  posture). An untrusted override is dropped with a warning.
- **`contract`** follows `cmd`: an untrusted project may set it on *its own* app, never
  on a trusted one, since an argument appended to a trusted app's command rewrites that
  command.
- **`home_scope`**, an untrusted project may set the scope of *its own* app but none on an app a
  trusted layer defines, in either direction: `"global"` would route an untrusted run into the home
  a trusted run shares, and a profile that names no scope keeps the default rather than the
  project's word for it. The line is dropped with a warning.

`packages` is similarly protected: an untrusted project cannot override (or DoS) a
trusted app's package.

## `[apps]`: what every app of a project shares

`[app.<name>]` configures one app. The `[apps]` table, written in a project's `.sbx.toml`,
configures every app launched from that project, whichever its profile:

```toml
# ./.sbx.toml
[apps]
read_project_pool   = false  # on by default: each app may run the tools `sbx run` installed
share_install_pools = true   # each app may run a tool another app of the project installed

[apps.network]
allow = ["{GET,HEAD} https://downloads.example.com"]
```

| Key | What it grants | Details |
|---|---|---|
| `read_project_pool` | the project's own mise tools, read from the pool `sbx run` fills | [packages](packages#apps-read_project_pool-when-an-app-needs-the-tools-the-projects-shell-installed) |
| `share_install_pools` | the mise tools another app of the project installed | [packages](packages#apps-share_install_pools-when-two-apps-in-one-project-equip-the-same-tool) |
| `[apps.network]` | `allow`/`deny`/`mute` rules added to each app's own | [network](network#rules-every-app-of-the-project-shares-appsnetwork) |

Each one is a security field, read from a trusted project only and never from the global
config: what it grants reaches every app, those that hold credentials among them, so it
belongs to the project that asks for it.

## Every app is Mode B

An app is the locked-down [agent posture](../concepts/#the-two-actor-modes):
its egress allowlist defaults to read-only verbs (see
[`default_methods`](network#default_methods-apps)), its home is isolated, and its
credentials are injected host-side. There is no per-app "interactive mode" field.

## Name validation

An app name is 1–64 characters of `[A-Za-z0-9._-]`, does not begin with `-`, and is
not `.`/`..`: because the name keys an on-disk home directory and profile file, an unsafe
name is dropped (fail-closed). A leading `-` is refused because every `sbx app` verb reads
such an argument as an option, so the app could never be named on the command line, not
even to remove it; `sbx app import` of a file whose name begins with `-` takes\n`--as <new-name>`.
A name that coincides with a `sbx app` verb (`run`, `show`, `import`, `rm`, …) is usable:
launching always goes through `sbx app run <name>`, so the app is never confused with the
subcommand.

## Viewing an app

```sh
sbx config show                 # a compact per-app roster
sbx config show --details       # each app's env, binds, packages, rules, credentials
sbx config show --app review    # each field tagged default, inherited, or set by the app
sbx config show --app review --details  # plus every posture no layer set (folded by default)
```

A profile's `cmd` is often an inline script (`["bash", "-c", …]`). The roster names it by its
shape, `bash -c (62 lines)`, because the text is a page of shell that would swallow the fields
that follow it; `--details` prints the display whole on one line. `sbx config show --app <name>`
lays the script out under `cmd:`, one indented line per script line, which is where to read it.

## Examples by posture

**A terminal agent, reaching one API.** The common case: an isolated home, one host whose every
method is open, and a credential the cage never holds. A provider's API takes `POST`, which a bare
host does not open in an app: `api.anthropic.com` alone is `GET` and `HEAD`. The host the tool is
downloaded from has to be admitted too, for its install: the shipped `claude-code` [bundle](bundles)
carries both.

```toml
[app.review]
cmd = "claude"

[app.review.packages]
claude = "mise:aqua:anthropics/claude-code"

[app.review.network]
mode  = "deny"
allow = ["{*} https://api.anthropic.com"]

[app.review.secret."api.anthropic.com"]
from   = "env://ANTHROPIC_API_KEY"
header = "x-api-key"
type   = "raw"
```

**An agent that must write somewhere, and push.** Egress needs the verbs spelled out
(the app default is read-only), the ssh grant is unioned onto the baseline so it
belongs to this one app, and the limits keep a runaway build off the host.

```toml
[app.builder]
cmd        = ["claude", "--dangerously-skip-permissions"]
home_scope = "project"          # one home per project, not one shared home

[app.builder.packages]
claude = "mise:aqua:anthropics/claude-code"

[app.builder.network]
mode  = "deny"
allow = ["{*} https://api.anthropic.com", "{*} https://api.github.com", "tcp://github.com:22"]

[app.builder.ssh_agent]
allow   = ["deploy@example"]
confirm = true

[app.builder.limits]
memory_max = "8G"
tasks_max  = 4096
```

**A desktop application.** The display, GPU and portal holes are each trusted-only and
each off unless named.

```toml
[app.editor]
cmd   = "some-editor"
gui   = "wayland"
gpu   = true
dbus  = true

[app.editor.packages]
some-editor = "appimage:https://example.invalid/editor-1.2.3.AppImage"
```

**An agent under observation, with the operations it may invoke.** The task is the
credential-bearing half; the agent holds only the right to ask for it.

```toml
[app.reviewer]
cmd  = "claude"
proc = "enforce"

[app.reviewer.task.fmt-check]
cmd   = ["rustfmt", "--check", "src/main.rs"]
spawn = []
```

**Reusing a shared piece instead of rewriting it.** `use` folds a bundle's packages,
env, egress and credentials in; it must sit above the first `[table]` header.

```toml
[app.my-agent]
cmd     = "claude"
use     = ["claude-code"]
network = { mode = "deny" }   # the bundle's egress rules join a table of the app's own
```

Then, whichever shape it is, the same three questions before launching it:

```sh
sbx config show --app my-agent   # its effective config, each field tagged
sbx net rules -a my-agent        # the egress it would actually get
sbx secret list -a my-agent      # the credentials it would carry
sbx app run my-agent
```

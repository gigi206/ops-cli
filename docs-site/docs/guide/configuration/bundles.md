---
sidebar_label: "Tool bundles"
description: "Everything one tool needs to be installed and to reach its services, declared once in its own file and named with `use`."
---

# Tool bundles

A bundle is **everything one tool needs to be installed and to reach its own
services**, declared once beside the global config and folded into any app that names
it in `use`.

Each bundle is a file under `bundles/`, and **the file name is the bundle name**: the
same rule an [app profile](apps) follows.

```toml
# ~/.config/sbx/bundles/claude-code.toml
packages = { claude-code = "mise:aqua:anthropics/claude-code" }
env      = { CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC = "1" }
allow    = [
  "{*,WS} https://api.anthropic.com",
  "{*} https://platform.claude.com",
  "{GET} https://storage.googleapis.com:443/claude-code-dist-.../*",
]
```

```toml
# an app profile names it, and states nothing about that tool itself
cmd = "orchestrate"
use = ["claude-code"]

[network]
mode  = "deny"
allow = ["{*} https://orchestrator.example.com"]
```

See also: [Apps](apps) · [`[packages]`](packages) · [Egress groups](../networking/groups) · [`sbx bundle`](../cli/bundle).

## What it is for

Some apps drive **other agents' CLIs**: an orchestrator that spawns `claude`,
`codex` or `opencode` as a subprocess. Each such app needs that tool's package, its
environment, its egress hosts and its credential, all of which the tool's *own*
profile already states. Copied by hand, the two drift: the copy misses a host the
original added, and the sub-agent fails at runtime in a way that looks like a sandbox
bug.

A bundle is the one declaration both read. An [egress group](../networking/groups)
already does this for egress entries, which are list items a `@<name>` reference can
expand into;
`packages` and `env` are **maps**, with no slot for such a reference: so a bundle is
the map-side companion, and it carries the egress along.

## What a bundle may carry, and what it may not

| Carries | Deliberately not |
| --- | --- |
| `packages` | `cmd` |
| `env` | `binds`, `fs`, `forward`, `devices`, `ssh_agent`, `seccomp`, `limits` |
| `allow`, `deny`, `mute` | `network` mode, `gui`, `gpu`, `audio`, `dbus`, `proc`, `notify`, `home_scope`, `contract`, `allow_insecure_http` |
| `secret` | another bundle (`use`) |
| `shared_credential` (the hosts of this tool that are one service) | |
| `reserve` (destinations of this tool held for the programs that need them, [`[network.reserve]`](network#destinations-reserved-for-named-programs-reserve)) | |
| `task` (declared operations, `[task.<task>]`) | |
| `service` (an auxiliary process run beside the app, `[service.<svc>]`) | |
| `flakes`, `tarball`, `deb`, `appimage`, `binary` (the resolver tables that pair with a package) | |
| `open` (the `<tool>://` callback a sign-in redirects to, `[open]`) | |
| `provision` (the one-time step that finishes an install) | |
| `accepts_fresh_releases` (the freshness delay lifted for a package it names) | |

The line is the design, not a shortlist. A bundle describes **a tool**; it says
nothing about **the shape of the cage**. So using one can add a tool, its
environment, its egress and its credential: it can never widen what the cage exposes
of your host, and it can never silently switch on a microphone or a display because
the tool it packages can use one. There is no `cmd` because an app's command is its
identity: inheriting one would be an integrity hijack.

Writing one of those fields here anyway is the mistake this design invites, so it is
reported rather than dropped: an unknown key in a bundle is named at launch, against the
app that used it, with a reminder that a command and a posture belong to the app.

### The install step

`provision` is the one thing a bundle carries that is a **command**, and it is not an
exception to that rule: it is the step that finishes installing the tool, it runs
before the app's own command, and it can never replace it. It exists because a bundle
could describe what a tool needs but not the act of installing it when that act is a
command, which left a consuming app with a package it cannot start and an install step
to hand-copy. Declared as an argv, like `cmd`:

```toml
# ~/.config/sbx/bundles/demo.toml
packages  = { demo = "mise:npm:demo" }
provision = ["bash", "-c", "npm rebuild demo-addon"]
```

A `provision` that names no program (`[]`, or an empty first element) is ignored with a
note, the way an empty [`[service]`](service) command is.

What using it grants is stated where the decision is made: `sbx bundle` counts it in
the summary and prints the command verbatim when a bundle is named,
`sbx bundle import` says an install step arrived alongside the egress and credential
counts, and [`sbx config show --app <name>`](../cli/config) renders it beside that
app's command, naming the bundle it came from. A command that will run in your cage is
not something to discover at the next launch.

Steps are **carried, not merged**: two bundles each finish their own tool, so both run,
in the order the app named them in `use`. A bundle named by two layers contributes
once. And like everything else a bundle brings, a step arrives only from a trusted
layer: an untrusted project's `use` is dropped whole, with the same per-app note it
already gets.

They run **before the app's command, in the same cage**, under that launch's posture and
allowlist: a step that downloads needs its host in the bundle's own `allow`, and a step
that fails stops the launch with its own exit status, so nothing reaches an agent whose
install did not finish. The command then runs as `exec`, keeping the process, its signals
and its exit status.

### A step runs on every launch, so write it idempotent

sbx does not remember that a step succeeded. It cannot: what proves an install finished is
a path only the step knows (a rebuilt addon under a package's install directory, a binary
under the app's home), and sbx would have to be told which, which is a second field that
says what the step already knows. So the guard stays in the step, in the shape bundles
already use:

```toml
provision = ["bash", "-c", "[ -e \"$HOME/.local/bin/tool\" ] || install-tool"]
```

Without that guard the step repeats on every launch: harmless for a rebuild that checks
its own output, wasteful for a download, and slow either way. The guard also self-heals,
which a remembered flag would not: delete what it guards and the next launch puts it
back.

This is the one part sbx does not own, and it would take one thing to change that: a way
for a step to state the path it produces. Until then, the step owns its guard.

### Rolling an install step forward

A step's guard is what keeps a launch from re-installing, which also means the agent it
installs never moves. One rule runs it again anyway, in the app's own cage and with
`SBX_UPGRADE=1` set: naming a single app, as
[`sbx app upgrade <name>`](../cli/app#advancing-an-app) or
[`sbx upgrade --app <name>`](../cli/upgrade#rolling-one-app), or asking for every app in the
project with [`sbx upgrade provision`](../cli/upgrade). So the guard is written to yield to
it:

```toml
provision = ["bash", "-c", "[ -e \"$HOME/.local/bin/tool\" ] && [ -z \"${SBX_UPGRADE:-}\" ] || install-tool"]
```

The app's command never runs during a roll: the install is the point. A step that ignores
the variable is still reported as `re-installed`: sbx reads the exit status, not what the step did.
The step's own output, printed under that line, is what tells the two apart. `SBX_UPGRADE`
is set by sbx, and an untrusted project cannot raise it and turn every launch into a
re-download, since none of its [`env`](env) applies.

`sbx upgrade all` runs these steps too, and the difference is `SBX_UPGRADE`. Under `all`
it is **not** set, so each step's own guard decides: one that compares the upstream release
to what is installed re-installs exactly when something moved, and costs a channel read of
a few bytes when nothing did. Naming what to install sets it, so the install runs regardless:
the `provision` verb, or a single app through `-a`.

That is the split worth understanding when you write a guard. A guard that can only ask
whether the agent is installed at all will never advance under `all`, because it has
nothing to compare: a checkout of a branch is the honest example, and it moves only when
someone asks for `sbx upgrade provision`. A guard that reads a version, on either side,
turns `sbx upgrade` into the command that keeps that agent current.

Guard on what has to **work**, not on what has to exist. A step's own guard is the only thing
standing between a launch and a re-install, so it decides what counts as installed, and a path
is a weak answer whenever the thing behind it points into the nix store. A Python virtualenv is
the clear case: its `bin/python` is a symlink into the store, so an interpreter that moves, which
is what `sbx upgrade nix` does, leaves the directory in place around a dead link. A guard keyed on
the directory then passes forever while every install below it fails, and no roll repairs it. A
guard that runs the interpreter covers the absent, the half-created and the stale tree at once:

```toml
provision = ["bash", "-c", "if ! .venv/bin/python -c '' 2>/dev/null; then rm -rf .venv; python -m venv .venv; fi"]
```

When such a rebuild empties what a later step installed, the stamp that records the install goes
with it. A stamp left behind would skip the install and leave the app importing what is no longer
there.

A tree **copied** out of the store fails the same way for a different reason, and the copy is what
hides it. Nothing in it is a symlink, so nothing looks stale: the files are real, present and
executable. What they carry are the store paths of the revision they were copied from, in a binary's
ELF interpreter and in the shebangs of the scripts beside it. Roll the channel, reclaim the old
revision, and the tree is intact and cannot run. Key the guard on running the program the copy exists
to provide, never on the copy's name or its modes, since neither of those moves on that event. This
holds wherever the staging runs, in a `provision` step or in an app's own `cmd`.

Repairing a copy also means removing it, and a copy that kept the store's own modes cannot be
removed: `rm -rf` does not unlink inside a directory it may not write, so the repair fails on exactly
the state it exists to fix. Make the tree writable before replacing it.

The roll that moves the store [says so as it closes](../cli/upgrade#after-a-roll-that-moved-the-store),
naming the apps whose steps build against those paths. That announcement is what tells you a
repair is pending; whether the repair actually happens is decided here, by the guard you wrote.

One shape stays outside the channel, and outside that announcement: an app that installs
itself from its own `cmd`. A `provision` is a bundle's field, so hosting one means owning a
bundle, and here a bundle belongs to the agent it packages; a profile that consumes
**another** agent's bundle has nowhere of its own to put a step. Two shipped profiles are in
that position, and both consume `opencode`, which carries no step at all: `open-design`,
which clones its own source, and `aionui`, which stages a read-only runtime out of the store
into its home.

For those two `sbx upgrade provision` has nothing to run, and what a roll that moved the store
says depends on the rest of the project. Declare one of the eight bundles that do carry a step
and the note prints, names those apps, and leaves these two out; declare neither and it does
not print at all, so the roll closes without a word.

Each repairs itself from the guard in its own `cmd`, but only one of them tells you. `aionui`'s
guard runs the staged binary, so a store move trips it and it says on stderr that it is restaging.
`open-design`'s install is keyed on the checked-out commit, which a store move does not change, and
that key fits what it guards: the workspace it installs carries no store path of its own. What its
home does carry is Corepack's shims, which are symlinks into the store, and its launch rewrites
those every time, first dropping any that the reclaimed revision left resolving nowhere. So on a
store move it re-installs nothing, repairs the one thing that moved, and says nothing about either.
Read the announcement above as bounded by what a step declares.
`open-design` also advances deliberately, with
`sbx app run open-design --env OPEN_DESIGN_SBX_UPDATE=1`.

`task` folds like the rest: a tool that ships a brokered operation (a fixed command
run with a credential the caller never holds, see [`[task.<name>]`](task)) carries
it into any app that names the bundle, exactly as its packages and credentials do.
Each folded operation is stamped with the bundle it came from, so the origin reads
`bundle:<name>` in the `DECLARED IN` column of [`sbx task list`](../cli/task) (and
in [`sbx task show`](../cli/task)): the fold makes the entry look like the app's
own, and the bundle is where a reader would go to change it.

A bundle cannot name another bundle. There is no `use` field on a bundle, so nesting, and with it any cycle: is impossible by construction, exactly as an egress-group
entry may not be a `@other` reference. A bundle's `allow`/`deny`/`mute` entries **may**
be `@group` references: those are reference sites like an app's own lists, and the
bundle is folded in before classification, so group expansion still runs once.

## Precedence

Bundles apply **in the order written**, and the app always wins:

```toml
use = ["a", "b"]        # b overrides a on a key both declare
[packages]
shared-lib = "nix:ripgrep"   # and this overrides whatever either bundle said
```

A bundle named twice in one `use` counts once, at the last place it is named.

Egress entries **union** rather than override: a duplicate is not repeated. So a
profile can adopt a bundle wholesale and still pin one of its packages. A `reserve`
entry is keyed by its destination, like a package by its name: a later bundle's
reservation of the same destination overrides an earlier one's, and the app's own
`[network.reserve]` entry overrides both. The destination is compared by host and port, so two
spellings of one (`codeload.github.com` and `https://codeload.github.com`) are one entry.

A bundle's [`[secret.defaults]`](secret#secretdefaults) is overridden by field. Its `header` and
`type` say how the tool's service takes a credential, so the bundle's own credentials keep them,
whatever another bundle or the app sets, and lend them to no other credential. `order` and the resolver bindings say where a credential
is read on this machine: a later bundle's override an earlier one's, the app's override both, and
the app is told when one that a bundle set is replaced by another.

```toml
# bundles/git-tools.toml
allow = ["*.example.com"]

[reserve."git.example.com"]
by = ["git-remote-http"]           # the program git runs to speak HTTPS
```

## Global-only, and `use` is a security field

Bundles are honored **only from the `bundles/` directory beside the global config**
(trusted by its location), like egress groups. A project's `[bundle]` is ignored with a
warning, and so is an inline `[bundle.<name>]` in `sbx.toml` (one name, one file).

`use` is a **security field**. A bundle carries egress rules and credentials, so an
untrusted project naming one would be choosing which trusted reach to graft onto an
app it controls. An untrusted layer's `use` is therefore dropped with a per-app note,
exactly like `network`:

```
note: .sbx.toml [app.sneaky]: ignoring `use` of bundle(s) `claude-code` (untrusted — run `sbx trust`)
```

Run [`sbx trust`](../cli/trust) to apply it. A profile under `~/.config/sbx/apps/`
is trusted by location, so its `use` always applies.

A `use` entry that names no bundle, a typo or a bundle not imported yet, **stops that
app's launch**, naming it: what the bundle carried is not known, and it may have been a
`deny` entry.

## An app with no `[network]` table

A bundle's egress entries are unioned into the app's **own** `[network]` table. An app
that declares none, or that writes its posture as a string (`network = "allow"`), has no
table to take them, so they are left out.

What that costs depends on the entry. An `allow` or `mute` entry left out only narrows
the app or logs more, and a `shared_credential` group left out refuses a credential it
would have let travel: the app still launches, and is told so. A `deny` entry left out
would open the host its bundle closed wherever the app's posture filters: under `allow`,
and under `deny` or `ask` too, where it carved an exception out of an `allow` rule. A
`reserve` entry left out would leave its destination open to every program a wider rule
admits. Under a filtering posture either one **stops the app's launch**, naming the
entry. Either way, sbx names what to write
instead:

- for a string posture, the table of the same mode, which changes nothing else:

  ```toml
  [network]
  mode = "allow"   # was: network = "allow"
  ```

- for no table at all, a table of the app's own with the mode it runs under now and the
  rules it relies on, since a table replaces the policy the app inherits.

sbx does not write that table for you. A table replaces the policy the app inherits, and
one with no `mode` inherits only a `deny` or `ask` parent: under an `allow` one it falls
back to `deny`. Writing one would move the app's posture behind your back, and a bundle
must never move a posture in either direction.

Under an app that runs `shared` or `none`, a `deny` or `reserve` entry changes nothing: that posture
is already wider, or admits nothing at all. An app that writes either as a string is told
nothing, since no entry of a bundle changes what it reaches.

A trusted project that writes a posture of its own for the app, a `network` string in its
`[app.<name>]` or an `[app.<name>.network]` table with a `mode`, replaces the network the
profile declared, and drops the entries of a table the profile wrote as well. What the
profile could not take is then the project's to answer for: the app runs under the
project's posture, sbx does not ask for a profile table that would change nothing, and a
`deny` entry among it is named against the project, since the host it closed may now be
reached. A `deny` rule of the profile's own table is named the same way, as
[the network page](network#the-one-table-that-amends-a-mode-less-app-overlay) shows. A
project table with no `mode` adds to the profile's posture instead, so what the profile
could not take still counts there.

## The shipped bundles

The repository ships one bundle per tool (a CLI, a desktop build, a web UI's engine) under
`examples/bundle/`, each the single source of truth for what that agent needs: the namesake profile in
`examples/app/` names it with `use` rather than restating the requirements, and the two are held
in agreement. From [a copy of the repository](../apps/#get-the-shipped-profiles):

```sh
sbx bundle import examples/bundle/opencode.toml
```

A bundle may itself reference shared egress groups with `@name` (its header then opens with
`REQUIRES egress groups`): import those too, from
`examples/net-groups/`,
with `sbx net groups import`.

The 69 shipped bundles, and what each carries:

| Bundle | Packages | Also carries | Requires groups |
|---|---|---|---|
| `agy` | 1 (`mise:`) | 9 egress entries, a shared-credential group | none |
| `atomic-agent` | 1 (`tarball:`) | 6 egress entries, 2 env vars, a `tarball:` resolver | `huggingface-hub` |
| `aider` | 4 (`mise:`, `nix:`) | 2 egress entries | `pypi` |
| `amp` | 2 (`mise:`, `nix:`) | 5 egress entries, 1 env var, a freshness exemption | `npm-audit`, `npm-jsr`, `npm-registry` |
| `ante` | 1 (`mise:`) | 3 egress entries | `huggingface-hub` |
| `antigravity` | 2 (`nix:`, `tarball:`) | 21 egress entries, a shared-credential group, a `tarball:` resolver | `chromium-background`, `chromium-spellcheck`, `google-signin-incage` |
| `auggie` | 2 (`mise:`, `nix:`) | 7 egress entries, 2 env vars | `npm-audit`, `npm-jsr`, `npm-registry` |
| `autohand` | 2 (`mise:`, `nix:`) | 6 egress entries | `github-install`, `npm-audit`, `npm-jsr`, `npm-registry` |
| `claude-code` | 1 (`mise:`) | 6 egress entries, 3 env vars | none |
| `claude-desktop` | 2 (`deb:`, `nix:`) | 29 egress entries, a shared-credential group, 3 env vars, 1 `deb:` library attribute | `chromium-background`, `chromium-spellcheck`, `google-signin-incage` |
| `cline` | 3 (`mise:`, `nix:`) | 8 egress entries, 1 env var | `models-catalog`, `npm-audit`, `npm-jsr`, `npm-registry` |
| `codebuddy` | 2 (`mise:`, `nix:`) | 5 egress entries, 2 env vars | `npm-audit`, `npm-jsr`, `npm-registry` |
| `codex` | 1 (`mise:`) | 6 egress entries | none |
| `codex-desktop` | 4 (`deb:`, `nix:`) | 24 egress entries, 4 `deb:` library attributes | `chromium-background`, `chromium-spellcheck` |
| `command-code` | 2 (`mise:`, `nix:`) | 14 egress entries | `github-install`, `npm-audit`, `npm-jsr`, `npm-registry` |
| `copilot` | 1 (`mise:`) | 6 egress entries | none |
| `cortex` | 2 (`mise:`, `nix:`) | 6 egress entries | none |
| `crush` | 1 (`mise:`) | 4 egress entries, 2 env vars | `github-install` |
| `cursor` | 2 (`deb:`, `nix:`) | 32 egress entries, a shared-credential group, 1 env var, a `deb:` resolver | `chromium-background`, `chromium-spellcheck`, `google-signin-incage` |
| `cursor-agent` | 1 (`tarball:`) | 4 egress entries, a shared-credential group, 1 env var, a `tarball:` resolver | none |
| `deepagents-code` | 4 (`mise:`, `nix:`) | 1 egress entry | `pypi` |
| `deepseek-harness` | 2 (`mise:`) | 5 egress entries, 1 env var, a freshness exemption | `npm-audit`, `npm-jsr`, `npm-registry` |
| `devin` | 1 (`tarball:`) | 4 egress entries, a `tarball:` resolver | none |
| `dirac` | 3 (`mise:`, `nix:`) | 6 egress entries | `npm-audit`, `npm-jsr`, `npm-registry` |
| `droid` | 2 (`mise:`, `nix:`) | 10 egress entries, a shared-credential group, 1 env var | `npm-audit`, `npm-jsr`, `npm-registry` |
| `freebuff` | 2 (`mise:`, `nix:`) | 9 egress entries | `npm-audit`, `npm-jsr`, `npm-registry` |
| `freebuff-desktop` | 2 (`appimage:`, `nix:`) | 25 egress entries, a shared-credential group, an `appimage:` resolver | `chromium-background`, `chromium-spellcheck`, `github`, `github-api`, `google-signin-incage`, `npm-audit`, `npm-jsr`, `npm-registry` |
| `goose` | 1 (`mise:`) | 2 env vars | none |
| `goose-desktop` | 1 (`deb:`) | 1 egress entry, 2 env vars | `chromium-spellcheck` |
| `grok` | 1 (`binary:`) | 3 egress entries, 1 env var, a `binary:` resolver | none |
| `hermes` | 2 (`flake:`, `nix:`) | 10 egress entries, 1 env var | `huggingface-hub`, `models-catalog`, `npm-audit`, `npm-jsr`, `npm-registry` |
| `hermes-desktop` | 4 (`flake:`, `mise:`, `nix:`) | 21 egress entries, a shared-credential group, 1 env var, an install step | `chromium-background`, `chromium-spellcheck`, `google-signin-incage`, `huggingface-hub`, `models-catalog`, `npm-audit`, `npm-jsr`, `npm-registry` |
| `jcode` | 1 (`mise:`) | 1 egress entry, 2 env vars | none |
| `junie` | 2 (`mise:`, `nix:`) | 8 egress entries, 1 env var, an install step | `npm-audit`, `npm-jsr`, `npm-registry` |
| `kilocode` | 1 (`mise:`) | 4 egress entries | `models-catalog` |
| `kimi` | 2 (`mise:`, `nix:`) | 9 egress entries | `models-catalog`, `npm-audit`, `npm-jsr`, `npm-registry` |
| `kiro` | 2 (`nix:`) | 34 egress entries, a shared-credential group, 2 env vars, an install step | `chromium-background`, `chromium-spellcheck`, `google-signin-incage` |
| `kiro-desktop` | 2 (`nix:`, `tarball:`) | 34 egress entries, a shared-credential group, 1 env var, a `tarball:` resolver | `chromium-background`, `chromium-spellcheck`, `google-signin-incage` |
| `mimo` | 4 (`mise:`, `nix:`) | 8 egress entries | `models-catalog`, `npm-audit`, `npm-jsr`, `npm-registry` |
| `muse` | none | 4 egress entries, 1 env var, an install step | none |
| `nanobot` | 3 (`mise:`, `nix:`) | 1 egress entry | `pypi` |
| `nova` | 2 (`mise:`, `nix:`) | 5 egress entries | `npm-audit`, `npm-jsr`, `npm-registry` |
| `odysseus` | 6 (`nix:`) | 7 egress entries, 3 env vars, an install step, a background service | `huggingface-hub`, `npm-audit`, `npm-jsr`, `npm-registry`, `pypi` |
| `omp` | 1 (`mise:`) | 1 egress entry | none |
| `openclaude` | 2 (`mise:`, `nix:`) | 3 egress entries | `npm-audit`, `npm-jsr`, `npm-registry` |
| `openclaw` | 2 (`mise:`, `nix:`) | 4 egress entries, 1 env var | `npm-audit`, `npm-jsr`, `npm-registry` |
| `opencode` | 1 (`tarball:`) | 5 egress entries, a `tarball:` resolver | `models-catalog`, `npm-audit`, `npm-jsr`, `npm-registry` |
| `opencode-v2` | 1 (`tarball:`) | 5 egress entries, a `tarball:` resolver | `models-catalog`, `npm-audit`, `npm-jsr`, `npm-registry` |
| `opencode-desktop` | 1 (`deb:`) | 7 egress entries, a `deb:` resolver | `chromium-spellcheck`, `models-catalog`, `npm-audit`, `npm-jsr`, `npm-registry` |
| `opencode-v2-desktop` | 1 (`deb:`) | 7 egress entries, a `deb:` resolver, 5 `deb:` library attributes | `chromium-spellcheck`, `models-catalog`, `npm-audit`, `npm-jsr`, `npm-registry` |
| `openfox` | 2 (`mise:`, `nix:`) | an install step | none |
| `openwork` | 1 (`appimage:`) | 14 egress entries, an `appimage:` resolver | `chromium-spellcheck`, `models-catalog`, `npm-audit`, `npm-jsr`, `npm-registry` |
| `pi` | 1 (`mise:`) | 1 egress entry | none |
| `pool` | 1 (`tarball:`) | 1 egress entry, a `tarball:` resolver | none |
| `prime-agent` | 7 (`nix:`) | 6 egress entries, 1 env var, an install step | `npm-audit`, `npm-jsr`, `npm-registry`, `pypi` |
| `qoder` | 3 (`mise:`, `nix:`) | 7 egress entries | `npm-audit`, `npm-jsr`, `npm-registry` |
| `qwen-code` | 2 (`mise:`, `nix:`) | 5 egress entries | `npm-audit`, `npm-jsr`, `npm-registry` |
| `reasonix` | 2 (`mise:`, `nix:`) | 5 egress entries, 1 env var | `npm-audit`, `npm-jsr`, `npm-registry` |
| `reasonix-desktop` | 1 (`deb:`) | 3 egress entries, a `deb:` resolver | `chromium-spellcheck` |
| `rovo` | 1 (`nix:`) | 12 egress entries | none |
| `sigit` | 2 (`mise:`, `nix:`) | 7 egress entries, 1 env var | `huggingface-hub`, `npm-audit`, `npm-jsr`, `npm-registry` |
| `snow` | 2 (`mise:`, `nix:`) | 3 egress entries | `npm-audit`, `npm-jsr`, `npm-registry` |
| `stakpak` | 1 (`mise:`) | 5 egress entries | `models-catalog` |
| `trae` | 2 (`nix:`) | 2 egress entries, an install step | `pypi` |
| `traycer` | 2 (`mise:`, `nix:`) | 8 egress entries | `github-install`, `npm-audit`, `npm-jsr`, `npm-registry` |
| `traycer-desktop` | 2 (`deb:`, `nix:`) | 11 egress entries, 1 env var, a `deb:` resolver | `chromium-background`, `chromium-spellcheck`, `github-install` |
| `vibe` | 4 (`mise:`, `nix:`) | 13 egress entries | `chromium-background`, `chromium-spellcheck`, `google-signin-incage`, `pypi` |
| `vtcode` | 3 (`mise:`, `nix:`) | none | none |
| `warp` | 1 (`tarball:`) | 6 egress entries, a `tarball:` resolver | none |

None of them carries a `cmd` or a posture (`network` mode, `gui`, `gpu`, …): a bundle states
what a tool *needs*, and the consuming app keeps its own command and its own posture. See
[What a bundle may carry](#what-a-bundle-may-carry-and-what-it-may-not).

Every shipped profile names a bundle with `use`: 69 of the 76 name their own, and the
other 7 consume **another** agent's, because nothing would ever compose them in turn:
`t3code` names `claude-code`; `aionui`, `opencode-web`, `open-design` and `orca-desktop`
name `opencode`; `hermes-web` and `hermes-webui` name `hermes`. No shipped profile is a
one-step import: importing one alone leaves its bundle (and any group that bundle
REQUIRES) undeclared, and the launch is refused.

Eight bundles carry an **install step** (`provision`), because their agent is finished by a command
rather than by unpacking: `junie`, `odysseus`, `openfox` and `trae` build or
extend what a backend delivered; `muse` and `prime-agent` are vendor bootstraps
whose installer script is the only way the agent arrives at all, which is why `muse` is the one
bundle that names no package; and `kiro` and `hermes-desktop` state in the app's home a preference
the agent reads at startup (telemetry off, the install method it was delivered by). sbx runs the
step before the consuming app's own command, so naming one of these bundles gets the agent, not
just the hosts it reaches, and [`sbx upgrade provision`](../cli/upgrade) is what rolls it forward.

What such an app still owes is its own `cmd`. A step is a separate process, so nothing it exports
survives into the launch: an installer that writes into a prefix under the app's home leaves the
launch to put that prefix back on PATH, and anything the cage rebuilds per launch (`muse`'s
`/etc/localtime` links) cannot be laid down by a step that exited at all.

## Managing bundles

```sh
sbx bundle                              # list every bundle and what it contributes
sbx bundle claude-code                  # show one in full
sbx bundle export claude-code > c.toml  # write one out, in its portable form
sbx bundle export --out-dir ./bundles   # every bundle, one file each
sbx bundle import c.toml                # file it under bundles/c.toml
```

An imported bundle is **inert** until an app names it in `use`. See
[`sbx bundle`](../cli/bundle) for the full command surface.

## Portability

A bundle is a file of its own, so a profile that names one is **not
self-contained**: sharing that profile means sharing the bundle file too
(`sbx bundle export` / `sbx bundle import`), the same two-step
[`sbx net groups`](../cli/net) uses. A profile that states everything itself stays
one portable file, the trade is fewer copies against fewer moving parts, and it is
yours to make per profile.

---
description: "Why a binary update moves no version, what each backend does on `sbx upgrade`, and the lock model behind it."
---

# Upgrading toolchains

`sbx` treats the versions of your toolchain as **data-directory state**, not something
baked into the binary. Versions move **only** when you run `sbx upgrade`: never on an
`sbx` binary update. This is the "seeded not baked" contract.

See also: [`sbx upgrade`](../cli/upgrade) · [Provisioning](../concepts/provisioning) · [`nixpkgs`](../configuration/nixpkgs) · [`packages`](../configuration/packages).

## Why versions do not move on a binary update

A project's base userland and tools are pinned by **locks** in the data directory (see
[Directory layout](../concepts/directory-layout)):

- `<data>/nixpkgs.lock`: the global base channel revision.
- `<data>/mise-engine.lock`: the mise engine revision (independent of the base).
- `<data>/projects/<id>/nixpkgs.lock`: a project's own channel pin.
- `<data>/projects/<id>/nixpkgs-override.lock`: what a [one-shot `--nixpkgs`](../configuration/nixpkgs#one-shot-override) last resolved in the project. No `sbx upgrade` moves it.
- `<data>/apps/<name>/nixpkgs.lock`: one app's own base channel revision.
- `<data>/projects/<id>/tools.lock`: resolved `nix:` mise tools.
- `<data>/projects/<id>/flake-packages.lock`: pinned `flake:` packages.
- `<data>/projects/<id>/deb-packages.lock`, pinned `deb:` packages (declared source → content hash, plus the resolved download URL for a `deb:resolve` package).
- `<data>/projects/<id>/appimage-packages.lock`, pinned `appimage:` packages (declared source → content hash, plus the resolved download URL for an `appimage:resolve` package).
- `<data>/projects/<id>/tarball-packages.lock`, pinned `tarball:` packages (declared source → content hash, plus the resolved download URL for a `tarball:resolve` package).
- `<data>/projects/<id>/binary-packages.lock`, pinned `binary:` packages (declared source → content hash, plus the resolved download URL for a `binary:resolve` package).
- `<data>/distro.lock` or `<data>/projects/<id>/distro.lock`: the digest of the [`distro`](../configuration/distro) image declared globally or by the project.
  With `run` commands, it is the key of what they build on that image, and an upgrade writes the
  image's digest to `distro-base.lock` beside it, so the next launch builds on the one it named.

A launch reads these locks; it does not re-resolve. So updating the `sbx` binary leaves
your versions exactly where they were. `sbx upgrade` is the one place that rewrites a
lock. Its `self` target is the binary update itself, and rewrites none.

## The upgrade targets

```sh
sbx upgrade [all|nix|mise|distro|provision|self] [-a <name>] [-n]
```

| Target | Rolls forward |
|---|---|
| `all` | every backend below (the default), plus the bundles' install steps under their own guards |
| `nix` | the nixpkgs channel: the base userland and native `nix:` packages |
| `mise` | the mise engine, the project's mise tools (`nix:` and the rest), `mise:` packages, and the declared operations' tool pool |
| `distro` | the declared [`distro`](../configuration/distro) image, re-resolved to the digest the registry serves now |
| `provision` | re-runs the apps' bundle install steps in-cage, one cage per app, regardless of their guards |
| `self` | no lock: the `sbx` binary, replaced with what its release serves now, and never part of `all` (see [Upgrading sbx itself](../cli/upgrade#upgrading-sbx-itself)) |

The package backends (`flake:`, `deb:`, `appimage:`, `tarball:`, `binary:`) have **no
target of their own**. `all` rolls every one of them, and to advance a single app you
name the app rather than its backend:

```sh
sbx upgrade --app <name>
```

That narrows the roll to the app's own layer across every backend it rides, and leaves
what belongs to the project alone: the mise engine, the project's `nix:` tools, the task
pool, the baseline's packages, and the image. A `mise:` package of the baseline is the exception:
the app's cage equips it too, so the copy in the app's home rolls. What each backend does when a roll reaches
it is the table in [What each backend does on upgrade](#what-each-backend-does-on-upgrade).

Each cage a roll starts serves its app's own declarations and nothing else. The tools the
project's mise file declares from another backend than `nix:` (`npm:`, `aqua:`, `cargo:`…)
are rolled apart, under their own heading, `project mise tools`.

### The project's own mise tools

A launch installs a tool of the project's mise file only when no installed version satisfies
it, and never moves one (see [Non-`nix:` backends](../configuration/tools#non-nix-backends-auto-equipped-in-cage)).
`sbx upgrade mise` is what moves them: it runs mise's own `upgrade` on them, within the range
the file declares, and installs a declared tool the home does not hold yet. The file itself
is never written; a `mise.lock` beside it, if the project keeps one, is updated as mise
updates it.

Every cage of the project keeps its own copy, so the roll walks the same homes: the
project's (`sbx run`) and each app's. An app that reads the pool `sbx run` fills
([`[apps] read_project_pool`](../configuration/packages#apps-read_project_pool-when-an-app-needs-the-tools-the-projects-shell-installed),
on by default) is rolled only for the tools it keeps a copy of itself, which is the copy it runs
under `latest`: one it installed before `sbx run` did, or one whose shared copy
[cannot run there](../configuration/packages#apps-share_install_pools-when-two-apps-in-one-project-equip-the-same-tool).
The project's roll moves every other one, and an app that keeps none is named as following the
project's pool. A home that never equipped the project's tools, an app never
launched from this project, is named and left alone: its first launch installs what is missing,
and a roll does not install a whole toolchain into it. `--app <name>` rolls that app's home only. Each home is rolled
under its own egress, so an app that keeps a copy of a tool and whose egress refuses the tool's
host fails there, and says so. The roll is trusted-only, like the project's `nix:` tools.
`--dry-run` names what each home would install and installs nothing.

See [`sbx upgrade`](../cli/upgrade) for the flags (`-a <name>`, `--project <path>`,
`-n, --dry-run`) and the per-target behavior. `--dry-run` reports what a roll would move
and writes no lock; [Checking before rolling](../cli/upgrade#checking-before-rolling)
says what each channel can and cannot report that way.

The three are **decoupled**: `sbx upgrade nix` leaves `mise-engine.lock` untouched, and
`sbx upgrade mise` leaves `nixpkgs.lock` intact.

## Context-aware

`sbx upgrade` re-resolves the source the **current directory** tracks and rewrites *that*
lock:

- In a project with a trusted [`nixpkgs`](../configuration/nixpkgs) pin, it rewrites
  the per-project lock, the only way a *channel* pin (`nixos-23.11`) advances within
  itself.
- With `--app <name>` and no such pin, it rewrites that app's lock and nothing else.
- Otherwise it rolls the global channel, which no app follows.

A *revision* pin refreshes to itself (a reported no-op). A pin in a project you never approved is
dropped, so `upgrade` rolls the global channel and prints the config warning. In a project that
changed since its approval no channel is rolled, and the run exits 1 (see
[`sbx upgrade`](../cli/upgrade#behavior)).

## What each backend does on upgrade

| Backend | On `sbx upgrade` | Lock file rewritten |
|---|---|---|
| `nix:` | re-resolves the channel (and floating `nix:` tool pins) | the base lock |
| `mise:` | runs an in-cage `mise upgrade` per home | none (versions live in the home) |
| `flake:` | re-pins each declared flake ref (`nix flake metadata`) | `flake-packages.lock` |
| `deb:` | re-resolves each source to its current `.deb` URL + content hash | `deb-packages.lock` |
| `appimage:` | the same, for a prebuilt `.AppImage` | `appimage-packages.lock` |
| `tarball:` | the same, for a prebuilt `.tar.gz` | `tarball-packages.lock` |
| `binary:` | the same, for a program downloaded as itself | `binary-packages.lock` |

Re-resolution follows a `…/releases/latest/…` redirect, and re-queries the release list or
the apt index for the `github:` / `apt:` locator forms (`nix store prefetch-file`). An
`appimage:github:` locator likewise re-reads the latest release asset.

For every backend but `mise:`, a changed hash **rebuilds host-side at the next launch**,
re-pointing the package's name-keyed out-link at the new build. Rewriting a lock rebuilds nothing.
A roll that needs a cage (`mise:` packages, the project's own mise tools, the install steps)
prepares it as a launch would, so it downloads and builds then what that cage's locks name.

### The newest eligible release, not the newest release

For `mise:` packages there is one more filter between "what upstream published" and "what the roll
pins". mise holds a release back until it has been public for a while, a supply chain protection
against an artefact replaced moments ago. sbx neither sets that delay nor overrides it, so a roll
advances a pin to the newest release that has cleared it. When a newer one exists but is still
inside the window, mise says so and the pin stays where it is:

```
newer npm:cline release 3.0.56 ignored by minimum_release_age; latest eligible release is 3.0.55
```

That is the roll working, not failing. It has one sharp edge: a vendor that publishes several times
a day never has an eligible release at all, so the package resolves to no version and can be neither
equipped nor rolled. The cure is per package and is declared where the package is, in
[`accepts_fresh_releases`](../configuration/packages#accepts_fresh_releases-when-the-vendor-publishes-faster-than-the-delay).

### `mise:` and the allowlist

The fetch rides the app's [egress allowlist](../networking/modes), so a home whose
profile sets `network = "none"` is skipped.

A credential the app declares is resolved for the roll's cage like it is for any launch, but an
unresolvable one costs less here. A launch refuses to start; a roll denies that credential's
destination for the run and rolls the app anyway, naming what it denied. The header a destination
was declared to carry is still never omitted from a request (the destination simply becomes
unreachable), so the roll cannot reach it bare. The reasoning is that a roll fetches packages,
while a credential is for the traffic the app makes when it actually runs: an API token that is
briefly unavailable should not decide whether the app's tools can move forward.

### When a roll does not move forward

`--bump` takes whatever version the backend resolves as newest, and a backend resolves it from the
upstream's own tags. A tag from another release line can sort ahead of the one in use, so a roll can
land on an *earlier* version, or on an artefact from a different line altogether.

sbx does not silently call that an upgrade. Each `<old> → <new>` step is read back, and two shapes
are reported apart from the rest:

- **downgraded**: the two versions rank, and the new one ranks below the old.
- **changed release line**: they cannot be ranked *and* they do not share a shape, so the new
  version names a different line rather than a later release of the same one (`7.4.17` against
  `jetbrains/v7.1.2`).

Such a group is coloured as a warning, listed under `not forward` in the closing recap instead of
among the rolled, and named there so it does not have to be found by re-reading the lines above.
The exit status does not change: the roll did what it was asked, and what to do about the version it
landed on is a decision about the declaration, not about the command.

A pair that simply cannot be ranked while keeping its shape (`0.preview.70` → `0.preview.91`) is an
ordinary roll and is reported as one: only the digits moved.

### The `resolve` forms

`deb:`, `appimage:`, `tarball:` and `binary:` each accept a `resolve` form, for a vendor that offers a
download API but no `latest`/apt/`github:` locator. On upgrade, `sbx` re-runs the package's
`[deb.<name>]` / `[appimage.<name>]` / `[tarball.<name>]` / `[binary.<name>]` `resolve` command
**in a hermetic sandbox** to discover the current download URL, so those packages still roll forward. The
heavy artifact is re-fetched only when that URL actually changed.

The pin belongs to the package's name **and** to that command. Two apps of one project that
give the same name to two commands each keep their own pin, and each launches the program its
own command names; two that share a command share its pin. Editing the command starts a new
pin: the next launch runs it and takes the version it names then, without waiting for an
upgrade, as editing a direct URL does. The pin it replaces leaves the lock at the next
`sbx upgrade` that names no app.

A direct `tarball:<url>` (no `resolve`) re-resolves the same URL, so a version-stamped one is
effectively frozen: its path names the version.

## The fresh-release hold (`mise:` packages)

mise applies a built-in **`minimum_release_age`** (24 hours by default): it will not
install an upstream release until it has been public for a day, so a release that is
compromised or broken and then yanked within hours is never picked up. This is mise's own
supply-chain safety default: `sbx` does not set it, and it is in none of your configs.

So `sbx upgrade mise` can report a newer version yet leave the tool where it is:

```text
mise WARN  newer npm:cline release 3.0.38 … ignored by minimum_release_age (24h); latest eligible release is 3.0.37
mise All tools are up to date
```

This is not an error. The tool is up to date **relative to eligible (≥ 24 h old)
releases**, and a held version installs on the next `sbx upgrade` once it crosses the
delay: the warning even prints the exact eligibility time.

### Installing the newest release immediately

A cage does **not** inherit your host environment, and `sbx upgrade` takes no override
flags, so exporting `MISE_MINIMUM_RELEASE_AGE` on the host has no effect. The only channel
that reaches the in-cage mise is a trusted [`env`](../configuration/env) entry. Set it
in your **global** config (`sbx/sbx.toml`) to lift the hold for every app:

```toml
[env]
MISE_MINIMUM_RELEASE_AGE = "0"
```

The same entry can be written from the CLI (see [`sbx config`](../cli/config)): pass
the bare `0`, since an `env` value is always stored as a string:

```sh
sbx config set --global env.MISE_MINIMUM_RELEASE_AGE 0   # every app
sbx config set --local env.MISE_MINIMUM_RELEASE_AGE 0    # this project only
```

Read it back with `sbx config get --global env.MISE_MINIMUM_RELEASE_AGE`, or remove it
with `sbx config unset --global env.MISE_MINIMUM_RELEASE_AGE`.

Use a shorter duration (`"6h"`, `"1h"`) to soften the delay rather than remove it; delete
the line to restore mise's default. The variable also applies to normal launches, but
there `mise use -g` is a warm no-op, so the effect is concentrated on `sbx upgrade`.

> **Trade-off:** lifting the hold removes mise's supply-chain delay: a freshly published
> release is installed without the window that lets a bad one be caught first.

### Silencing mise's install statistics

Installing a tool, mise `POST`s to `mise-versions.jdx.dev/api/tools/<tool>` what its own
setting calls anonymous download statistics. The [built-in self-equip
set](../networking/modes#the-built-in-self-equip-set) opens that host for `{GET,HEAD}`
only, so the report is refused and, being a refusal no rule mutes, announced. Nothing
needs it: the tool installs whether or not the report lands.

The setting that produces it reaches the in-cage mise through the same channel as the one
above:

```toml
[env]
MISE_USE_VERSIONS_HOST_TRACK = "0"
```

Leave `MISE_USE_VERSIONS_HOST` alone. That is the other half of the same host and it is
the one doing work: it serves the version lists and the public GitHub release metadata, so
turning it off sends every lookup to GitHub's API and into the anonymous rate limit a cage
has no token to escape. Only the statistics are being declined here.

This is preferable to opening the host for `POST`. That lane is unioned into **every**
policy, trusted project or not, and it is scoped to read verbs on purpose: a write verb
there would give any cage an outbound body to a third party that no profile declared.
Silencing the report at the source leaves the lane as it is and makes the refusal stop
happening rather than stop being heard.

## Locks are written atomically

A lock is rewritten atomically (temp + rename), so a concurrent reader sees old-or-new,
never a torn file, and a failed resolution returns before the write rather than
truncating a known-good lock.

A launch that provisions a distribution image while `sbx upgrade distro` rolls it does not
put the older digest back: it checks the lock again before pinning what it unpacked, and a
lock that moved in the meantime is left as the upgrade wrote it. The launch says so and
runs on the tree it provisioned; the next launch takes the newer one.

## Examples

```sh
sbx upgrade              # roll everything the current context tracks
sbx upgrade --dry-run    # what that roll would move, writing no lock
sbx upgrade --app kiro   # roll one app, whatever backends it rides
sbx upgrade nix          # just the nixpkgs channel
sbx upgrade mise         # the mise engine + this project's mise-managed tools
sbx upgrade distro       # re-resolve the declared image's tag
```

After a `flake:` upgrade, launch once, then run [`sbx gc --prune`](gc) to reclaim the build the
roll superseded: it is the new build, made at that launch, that moves the name-keyed out-link off
the old one.

## Reclaiming superseded builds

A roll is what eventually supersedes a build (an old base revision, a rebuilt tool, a
rolled-forward app), and those accumulate in the project's store. `sbx upgrade` therefore
ends by reporting how many superseded builds the current project's store is holding, when
any are:

```
3 superseded build(s) in this project's store are reclaimable — run `sbx gc --prune`.
```

The check is a cheap filesystem read (no provisioning, no nix) and stays silent when there
is nothing to reclaim. It only reports: reclaiming is always the explicit, irreversible
[`sbx gc --prune`](gc).

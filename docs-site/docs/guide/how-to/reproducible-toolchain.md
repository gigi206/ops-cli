---
sidebar_label: "Reproducible toolchain"
description: "Declare a project's tools with `packages` and mise, pin them, upgrade deliberately, and reclaim the space."
---

# Give a project a reproducible toolchain

The goal: every launch of this project gets the same tools at the same versions,
without touching the host OS, with upgrades done deliberately rather than by drift.

Prerequisites: `sbx` installed ([installation](../getting-started/installation)).

## 1. Declare the tools

`.sbx.toml` names tools; sbx resolves them per backend:

```toml
[packages]
jq       = "nix:jq"                        # host-side nix store, shared across projects
ripgrep  = "mise:aqua:BurntSushi/ripgrep"  # installed in-cage by mise
fzf      = "flake:github:owner/repo#default" # a flake output
```

These are security fields: a launch withholds them until you approve the file with
[`sbx trust`](../cli/trust), and refuses a file that changed since its approval. Each backend
differs in where it installs and what tracks upstream: [`packages`](../configuration/packages) is
the full reference.

## 2. Pin the base channel

The `nix:` backend builds against a nixpkgs revision recorded in a lock file: global
by default, one per app when a profile pins its own. `nixpkgs` is a scalar, taking either
a channel name or an exact 40-hex revision. Write it at the top of the file, before the first table:
below `[packages]` it would be read as a package of that name. Pin the revision when reproducibility
matters more than freshness:

```toml
# a channel: tracks it, and moves only on `sbx upgrade nix`
nixpkgs = "nixos-24.11"

# an exact revision: byte-reproducible, and moves for nobody
# nixpkgs = "3e0ce8c5d4a1f5f6b8a1a1a1a1a1a1a1a1a1a1a1"
```

A pinned project downloads its own base closure on its first launch, which is the whole
cost. What lives where: [Directory layout](../concepts/directory-layout); the field:
[`nixpkgs`](../configuration/nixpkgs).

## 3. Let the project's mise toolchain come along

A project that already carries a `.mise.toml` keeps working once it has a `.sbx.toml` beside it,
even an empty one, and you approve the project with `sbx trust`: sbx reads the mise file as the
project's toolchain and equips it inside the cage. That table is **mise's**, in the mise file, not a
section of `.sbx.toml`:

```toml
# .mise.toml
[tools]
"nix:nodejs" = "20"                        # pinned host-side, offline-reusable
"aqua:BurntSushi/ripgrep" = "latest"       # equipped in-cage at launch
```

A `nix:` entry there is pinned in the project's `tools.lock`; every
other backend is fetched upstream at launch, so it is fresher and needs the network the
first time. Reference: [`[tools]`](../configuration/tools); running mise explicitly:
[`sbx mise`](../cli/mise).

## 4. Upgrade deliberately

Nothing moves on its own: launches read the lock, never the channel head.

```sh
sbx upgrade nix              # roll the global base channel forward
sbx upgrade nix --app webui  # roll one app's pinned channel only
sbx upgrade mise             # advance the mise-installed tools
```

`sbx upgrade nix` rewrites the lock of the channel it rolls. `sbx upgrade mise` rewrites those of
the mise engine and of the project's `nix:` tools, and moves the other tools in the home that holds
them, where no lock of sbx records them. The lock model and its per-target rules: [Upgrading toolchains](../housekeeping/upgrade),
reference: [`sbx upgrade`](../cli/upgrade).

## 5. Reclaim superseded builds

Rolling leaves the previous builds in the store until you ask:

```sh
sbx store         # see what sbx occupies before deciding
sbx gc            # preview what nothing references any more
sbx gc --prune    # reclaim it
```

Reference: [`sbx gc`](../cli/gc), [`sbx store`](../cli/store).

## Where to go next

- [Choose the tools an agent cage needs](recommended-tools): which tools are worth
  declaring, and in which tier.
- [Upgrading toolchains](../housekeeping/upgrade): the lock model behind `sbx upgrade`,
  and what each backend does.
- [Garbage collection](../housekeeping/gc): what `sbx gc` reclaims, and what it will not
  touch.

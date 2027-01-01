---
sidebar_label: "[tools]"
description: "Honoring a project's mise configuration as its per-project dev toolchain, auto-equipped at launch."
---

# `[tools]`: a project's mise toolchain

`sbx` honors a project's [mise](https://mise.jdx.dev/) configuration
(`.mise.toml` / `mise.toml` / `.tool-versions`, and the other names
[the trust gate](../concepts/trust) covers) as its per-project dev toolchain.
Like the [`[packages]`](packages) field it is trusted-only. What sets `[tools]` apart
is its scope: it is the project's own toolchain, installed for that project alone.

See also: [`packages`](packages) · [Provisioning](../concepts/provisioning) · [`sbx mise`](../cli/mise) · [`sbx upgrade mise`](../housekeeping/upgrade).

## The `nix:` prefix: an exact, pinned dev toolchain

A tool prefixed `nix:` in a mise `[tools]` table is resolved to the nixpkgs revision
that shipped that version and realised through `sbx`'s own store:

```toml
# .mise.toml
[tools]
"nix:nodejs" = "20"
"nix:jq"     = "latest"
```

The part after `nix:` **is** the nixhub package name (there is no `node → nodejs`
alias table). Each pinned tool can resolve to its *own* nixpkgs revision: a nix-built tool names its
own loader and glibc by store path, so it runs beside a base userland on another glibc. Resolution
is cached in a per-project `tools.lock` so nixhub is queried once, not per launch.

A project's `nix:` tools are host-provisioned and **trusted-only** (like
`[packages]`); an untrusted project's `nix:` tools are withheld with a warning.

## Non-`nix:` backends: auto-equipped in-cage

A project's non-`nix:` mise tools (`aqua:`, `github:`, `npm:`, `cargo:`, a plain
registry token, …) are **auto-installed in-cage at launch**, so `sbx run`
/ `sbx app` start with them on `PATH` without a manual `sbx mise install`:

```toml
# .mise.toml
[tools]
"aqua:BurntSushi/ripgrep" = "latest"
node                       = "20"
```

It is **trusted-only**, like the `nix:` tools: the launch of an untrusted project installs none of
them and names them in a warning. To install a tool mise reads the whole file, and runs the hooks,
the `_.source` scripts and the templates it holds, before anything is fetched, so the network policy
is no gate on that. Once the project is trusted, the install is skipped with a by-name warning under
`network = "none"`, and under a filtering posture the fetch rides the allowlist. A project that
changed since its approval does not launch at all until it is approved again
(see [The trust gate](../concepts/trust)).

A launch installs only what is **missing**: a tool an installed version already satisfies is
left as it is, so `node = "20"` keeps running the 20.x it has when a newer 20.x is published.
mise resolves a tool handed to `install` by name against the newest release, so each one is
first asked of `mise where`, which answers from what is installed, in the cage's own pool and in
any pool it reads (see [`[apps] read_project_pool`](packages#apps-read_project_pool-when-an-app-needs-the-tools-the-projects-shell-installed)); only the tools it does not
resolve reach `mise install`, and a launch where none is missing runs no install at all. A copy
found in a pool the cage only reads is installed again in its own, at the same version, when its
commands [cannot run there](packages#apps-share_install_pools-when-two-apps-in-one-project-equip-the-same-tool).
A launch therefore never moves a version: [`sbx upgrade mise`](../housekeeping/upgrade#the-projects-own-mise-tools)
does, in each home that keeps a copy.

When an entry lists several versions of a tool, sbx equips the first one only, for a `nix:` tool as
for the others.

A tool the cage's `MISE_DISABLE_TOOLS` names is not equipped. mise honours that variable when it
reads the file, but installs a tool it is handed by name regardless, so sbx leaves it out: a
project that brings `rust` through its own rustup and sets `MISE_DISABLE_TOOLS = "rust"` in the
[`[env]`](env) of its `.sbx.toml` sees no launch try to fetch the toolchain it opted out of. The
same line in the mise file's own `[env]` does not have that effect.

A non-`nix:` tool fetches upstream at first install, so a first launch offline starts
**without it**: the install fails and the command still runs. A `nix:` tool is a requirement
instead: one that cannot be resolved or built stops the launch, and one already provisioned needs no
network.

## Trust and mise files

The trust gate hashes a project's mise files **together** with `.sbx.toml`, so editing
either re-arms it (see [The trust gate](../concepts/trust)). `sbx` reads their `[env]` in
a cage of its own that holds exactly the hashed files. In the cage your command runs in,
the whole project is there, and mise is held to the **names** of the covered files: a
parent-directory or user-global config never reaches it, while a `sub/mise.toml` is read by
a `mise` that runs in `sub`, though no approval covers it.

A project with mise files and no `.sbx.toml` has nothing to anchor them on, so sbx ignores them and
says so. The in-cage mise is kept off the whole project directory then: a mise file in a
subdirectory, or under a name sbx does not look for, is not read either, and a `mise` command that
writes the project's own file is refused by mise. `mise use -g` is not affected. Add a `.sbx.toml`,
which may be empty, and approve it with `sbx trust` to use them.

In the cage, mise is told to trust the files of a project you approved, whether or not they
declare a tool, so an interactive shell does not ask for a `mise trust` on top of your approval.

A trusted project's mise `[env]` also maps into the cage, extracted by provenance so
only variables whose source is an authorized mise file are kept. One whose name is empty, or holds
a `=` or a control character, is left out with a warning, as it is from an [`env`](env) of sbx's.

An untrusted project's mise files are withheld whole. The `[env]` is not mapped, no tool is
installed, and the in-cage mise is kept off the project directory as it is for a project with no
`.sbx.toml`: neither an interactive shell, nor a shim, nor an `sbx mise` there reads them. The
launch says so in a warning, and `sbx trust` puts them in effect. No `[env]` undoes it, your global
config's included: a `MISE_IGNORED_CONFIG_PATHS` you set there is kept, with the project added to
it. The exception is a project whose path cannot go in that list (it is not UTF-8 text, holds a `:`
or contains the cage's home): a key of yours that names one of its files outright, such as
`MISE_GLOBAL_CONFIG_FILE`, still has mise read it. A tool named on the command line is another
matter: [`sbx mise`](../cli/mise) installs it either way.

## `[tools]` vs `[packages]`

| | `[tools]` (mise file) | [`[packages]`](packages) |
|---|---|---|
| Scope | project-local (`mise install`) | global/durable (`mise use -g`, `nix:` store, `flake:` build) |
| `nix:` tools | trusted-only, host-side, pinned | trusted-only, host-side |
| non-`nix:` tools | trusted-only, auto-equipped at launch | trusted-only, in-cage |
| Reproducible-in-git | yes (committed mise file) | yes (committed `.sbx.toml`) |

## Self-equipping from inside the cage

An agent can equip tools live with [`sbx mise`](../cli/mise):

```sh
sbx mise install nix:jq                 # build into the project's own store
sbx mise use -g aqua:BurntSushi/ripgrep # activate (auto-on-PATH next launch)
```

A tool the agent **activates** (`mise use`) is auto-on-`PATH` in later launches of the same home: an
app has [a home of its own](../cli/mise) and does not see what `sbx mise` activates. A bare
`mise install` (not activated) stays reachable via `mise exec`/`mise which`. See
[`sbx mise`](../cli/mise) and [Provisioning](../concepts/provisioning).

## Examples

A polyglot project, mixing the two backends deliberately: `nix:` where the version
must be exact and reproducible offline, a registry backend where freshness matters
more.

```toml
# .mise.toml
[tools]
"nix:nodejs"              = "20"        # pinned, host-provisioned, offline-reusable
"nix:python"              = "3.12"
"nix:jq"                  = "latest"
"aqua:BurntSushi/ripgrep" = "latest"    # auto-equipped in-cage at launch
"npm:prettier"            = "3"
```

```sh
sbx run -- node --version      # the toolchain is already on PATH
sbx run -- rg --version
sbx config show                # what survived the trust gate
```

Untrusted, the same file has no effect, and visibly so: every tool is withheld by name.

```sh
sbx trust                      # …then the next launch provisions and equips them
```

Equipping a tool from inside the cage, which is the path this field exists for:

```sh
sbx mise install nix:jq                   # build it into this project's own store
sbx mise use -g aqua:BurntSushi/ripgrep   # activate it: on PATH from the next launch
sbx mise ls                               # what this project has
sbx mise exec -- jq --version             # run one that is installed but not activated
```

And the upgrade path, which is a separate verb because a binary update does not move
a pinned toolchain:

```sh
sbx upgrade mise               # move this mise file's tools and the [packages] mise: tools
sbx upgrade nix                # move the base userland's channel
```

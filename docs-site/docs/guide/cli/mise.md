---
description: "Pass arguments through to the in-cage mise, so an agent can self-equip a project's tools."
---

# `sbx mise`

```
sbx mise <args...>
```

Pass arguments through to the [mise](https://mise.jdx.dev/) that runs **inside the
cage**, so an agent can self-equip a project's tools into the project's **own** store.

See also: [`[tools]` (mise)](../configuration/tools) · [`packages`](../configuration/packages) · [Provisioning](../concepts/provisioning) · [`sbx upgrade`](upgrade).

## Behavior

- The in-cage mise builds a `nix:` tool into the **per-project** writable store (never
  the host), or installs any other mise backend.
- **Open by design**: a tool you name on the command line is installed whether or not the
  project is trusted (the documented Mode-B self-equip inversion), unlike `sbx run`'s
  host-side `nix:` provisioning which is trusted-only.
- **The project's own mise files wait for `sbx trust`**: until then the in-cage mise does
  not read them, so `sbx mise install` with no argument installs nothing from them, and a
  command that writes one, such as `sbx mise use` without `-g`, is refused by mise. See
  [Trust and mise files](../configuration/tools#trust-and-mise-files).
- For mise's own help, run `sbx mise help`. Only a **leading** `sbx mise --help` / `-h`
  shows sbx's own page; a `--help` further along is passed through to the in-cage mise.

## Install vs activate

- `sbx mise install <token>`: builds/installs the tool. A bare install (not
  activated) stays reachable via `mise exec`/`mise which`; with shims on `PATH` it
  reports `No version is set`, pointing you to `mise use`.
- `sbx mise use -g <token>` **activates** the tool in the home `sbx run` uses, so it is
  auto-on-`PATH` in later `sbx run` launches (via shims, or `mise activate` for an interactive one).
  An app has a home of its own and does not see it: declare the tool in the app's
  [`[packages]`](../configuration/packages), or in the project's mise file.

## Examples

```sh
sbx mise install nix:jq                       # build jq into the project's store
sbx mise use -g aqua:BurntSushi/ripgrep       # activate ripgrep for later `sbx run` launches
sbx mise ls                                    # what is installed
sbx mise exec -- jq --version                  # run an installed-but-not-activated tool
```

A tool activated with `sbx mise use` persists across launches (the per-project store
and mise data dir are durable). To make a toolchain reproducible in git instead, put
the tool in the project's mise [`[tools]`](../configuration/tools) file.

---
description: "Print where sbx keeps its config, data and state on this machine."
---

# `sbx path`

```
sbx path [--json]
```

Prints where sbx keeps its state on this machine: the three `<xdg>/sbx` roots it
owns, the **data root** (per-project trees, app homes, the shared nix store, the
embedded engines), the **config root** (the profiles directory and its siblings),
and the **state root** (the trust markers).

Read-only and free: a path listing. No nix, no network, no sandbox.

`--json` prints the same view as JSON. A base that resolves to no directory has a `null` root,
and every entry under it a `null` path; the text render marks that base `no base` and lists no
entries under it. That happens when neither the base's variables nor `$HOME` name an absolute
directory, and for the data base also when sbx refused the directory it resolved (a relative or
overlong `$SBX_DATA_DIR`, a relative `$HOME`, a volume pointer that cannot be read, a volume
that could not be mounted, a directory too long for the sockets sbx binds under it): the refusal
prints its own diagnostic, and `sbx path` then exits non-zero.

A data directory that a symbolic link leads to is shown at the place the link leads to.

See also: [`sbx store`](store) · [`sbx projects`](projects) · [`sbx storage`](storage) · [Directory layout](../concepts/directory-layout).

## What it prints

```console
$ sbx path
sbx on-disk locations (grouped by XDG base)

data:    ~/.local/share/sbx  (present)  $SBX_DATA_DIR, else $XDG_DATA_HOME/sbx (else ~/.local/share/sbx)
  store/         ~/.local/share/sbx/store  (present)  shared daemonless nix store (the `nix --store` target)
  engine/        ~/.local/share/sbx/engine  (present)  embedded engines and the exec shim sbx materializes
  plugins/       ~/.local/share/sbx/plugins  (present)  installed resolver plugins (one directory each)
  …
  sessions/      ~/.local/share/sbx/sessions  (present)  session registry read by `sbx session ls`
  …
  logs/          ~/.local/share/sbx/logs  (present)  detached sessions' output, read by `sbx session logs` (newest 100 kept)
  projects/      ~/.local/share/sbx/projects  (present)  per-project runtime trees (store, home, locks)
    fedf617023b39e1b  ~/.local/share/sbx/projects/fedf617023b39e1b  (idle)  2026-08-02  ~/src/demo-app  *
    a09391eaba715387  ~/.local/share/sbx/projects/a09391eaba715387  (dead)  2026-07-28  ~/src/gone
  apps/          ~/.local/share/sbx/apps  (present)  global app homes (one per app, shared across projects)
    claude-code  ~/.local/share/sbx/apps/claude-code

config:  ~/.config/sbx  (present)  $XDG_CONFIG_HOME/sbx (else ~/.config/sbx)
  sbx.toml     ~/.config/sbx/sbx.toml  (present)  global config (trusted by location)
  apps/        ~/.config/sbx/apps  (present)  imported app profiles (one file per app)
    claude-code  ~/.config/sbx/apps/claude-code.toml
  bundles/     ~/.config/sbx/bundles  (present)  bundles an app names in `use` (one file per bundle)
    rust  ~/.config/sbx/bundles/rust.toml
  net-groups/  ~/.config/sbx/net-groups  (absent)  host groups a rule names as `@<name>` (one file per group)

state:   ~/.local/state/sbx  (present)  $XDG_STATE_HOME/sbx (else ~/.local/state/sbx)
  trusted/  ~/.local/state/sbx/trusted  (present)  trust markers (one per trusted config file, with the contents it approved)

for the config files in resolution order, see `sbx config path`.
```

The listing is abridged: each `…` stands for entries of the data base left out here, where
`sbx path` prints every directory sbx owns under its data root, in a fixed order. Each
`projects/` row carries a liveness state and the last-used date. The `*` marks
the tree for the current directory, `dead` means the project directory itself is
gone (sweepable with [`sbx projects rm --dead`](projects)). The project path on a row is the
one the tree's marker records, written as [`sbx config show`](config) writes a value: a control
character, a character that reorders a line or a line separator is written out as an escape, and
`--json` keeps the path as it is. An `(absent)` on an
entry simply means nothing has needed it yet. An `(unreadable)` one means sbx could not tell,
because a directory above it refuses the lookup; the reason is printed on the next line, and
the same line follows an entry that is present but could not be listed whole (a directory that
cannot be opened, or that may be read but not searched), whose rows are then only those that
could be read. In `--json`, such an entry has a `null` `exists` and carries the reason in
`unreadable`, so `select(.exists == false)` lists only what is really absent. Two more bases
follow the `data` one:
`config:` (the profiles directory and its siblings) and `state:` (the trust
markers).

## Examples

```sh
sbx path                                   # every root, with its liveness annotations
sbx path --json | jq -r '.bases[0].root'   # the data root, for a script
sbx path --json | jq '.bases[] | select(.label=="state")'   # where the trust markers live
cd "$(sbx path --json | jq -r '.bases[0].entries[] | select(.label=="store/") | .path')"
```

`sbx path` answers "where does sbx put things", including before the directory
exists. For where a *config file* is read from, in resolution order, use
[`sbx config path`](config#sbx-config-path) instead; for the size of what is in
those trees, [`sbx store`](store) and [`sbx projects list`](projects).

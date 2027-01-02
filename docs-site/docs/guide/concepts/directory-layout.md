---
description: "Where sbx keeps config, data, state and trust records, following the XDG base-directory convention."
---

# Directory layout

`sbx` follows the [XDG base-directory](https://specifications.freedesktop.org/basedir-spec/latest/)
convention. It keeps three trees: **config** (what you declare), **data** (what it
provisions and runs), and **state** (the trust records). A relative `XDG_*` value is
ignored, as the spec requires, and `sbx` falls back to `$HOME`.

See also: [The trust gate](trust) · [Provisioning](provisioning) · [Configuration overview](../configuration/).

## Config: what you declare

`$XDG_CONFIG_HOME/sbx/` (else `$HOME/.config/sbx/`):

| Path | Contents |
|---|---|
| `sbx.toml` | the **global** config: [trusted by location](trust) |
| `apps/<name>.toml` | imported **app profiles**: trusted by location |
| `bundles/<name>.toml` | imported [bundles](../configuration/bundles), one file per bundle, named by the file: trusted by location |
| `net-groups/<name>.toml` | imported [egress groups](../networking/groups), one file per group, named by the file: trusted by location |

A project's `.sbx.toml` lives in the project directory itself, not here, and is
[trusted by content](trust).

## Data: what sbx provisions and runs

`$SBX_DATA_DIR`, else a volume adopted on first launch or with
[`sbx storage use`](../cli/storage), else `$XDG_DATA_HOME/sbx/` (else `$HOME/.local/share/sbx/`).
Owner-only.

This is the tree that grows: the store, the per-project runtime trees and the app homes
all live here. [`sbx store`](../cli/store) reports its size and inode count.
With a volume, the plain directory keeps `storage.toml`, naming the image (`sbx-storage.btrfs`
beside that directory by default), and `.storage-offered`, an empty file that records that the
first launch has settled where the data lives. Without `storage.toml`, sbx no longer knows about
the volume. The plain directory also holds, in `web/`, the socket of a running
[`sbx web`](../cli/web): in the volume, it would keep it from being detached.
On a fresh install that can mount one, the first interactive launch puts it in a compressed
volume that sbx mounts by itself, and [`sbx storage`](../cli/storage) moves an existing one there
whole; [`SBX_DATA_DIR`](../reference/environment-variables#sbx_data_dir) relocates it for a
one-off.

The directory may also be moved elsewhere and a symbolic link left in its place, or in the place of
a directory above it. The `store/` inside it may not: nix uses no store that a link leads to, and
sbx refuses to start on one. Another entry may, but a launch whose cage could write what the link
leads to [does not start](security-model#the-control-plane-is-pinned).

The important subtrees:

| Path | Contents |
|---|---|
| `store/` | the **shared** user-owned nix store (`store/nix/store`), read-only to a cage |
| `engine/` | the bundled `nix` / `bwrap` engines a self-contained release materializes |
| `gcroots/` | gcroots keeping provisioned closures alive (base, mise, gui, per-project; an app's under `projects/<id>/apps/<name>/`) |
| `projects/<id>/` | the **per-project** writable store, the isolated `$HOME` of `sbx run` there (and, under `apps/<name>/home/`, of an app scoped to the project), and its locks: see [`sbx projects`](../cli/projects) |
| `projects/<id>/apps/<name>/mise/` | a global app's **per-project mise pool**: its `nix:`-via-mise self-equips, kept `/nix`-aligned |
| `apps/<name>/home/` | an app's persistent isolated `$HOME` (`home_scope = "global"`) |
| `apps/<name>/nixpkgs.lock` | that app's own base channel revision, rolled by [`sbx upgrade nix --app <name>`](../cli/upgrade#an-apps-base-channel) |
| `sessions/` | the daemonless session registry ([`sbx session ls`](../housekeeping/sessions)) |
| `logs/` | detached sessions' captured output, read by [`sbx session logs <id>`](../cli/session#logs); the hundred most recent are kept, and [`sbx gc --logs`](../cli/gc#session-logs) removes them sooner |
| `egress/` | per-launch egress proxy sockets and CA material, and the decision counters [`sbx net stats`](../cli/net#sbx-net-stats) reads |
| `proc/` | per-launch exec-enforcement sockets |
| `fs/` | per-launch filesystem plumbing: the observation socket, and `mask-<pid>/` holding the two decoys an [`[fs]`](../configuration/fs) policy mounts |
| `tasks/` | per-launch declared-operation sockets (one directory per session), and `sweep.lock`, which keeps the cleanup of crashed sessions' directories from removing one a launch is creating |
| `etc/` | per-launch synthetic `/etc` files, in-cage contract and URL router (one directory per cage) |
| `broker/` | per-launch broker-plugin sockets and their record |
| `signer/` | per-launch signer-plugin record sockets |
| `ssh-agent/` | per-launch ssh-agent fence sockets and their record |
| `web/` | the socket each running [`sbx web`](../cli/web) is asked to open its page through, when a [notification](../configuration/notify#what-waits-for-your-answer) is clicked; in a volume, a link to the one the plain directory keeps |
| `forward/` | per-launch inbound port-forward sockets |
| `distro/` | unpacked distribution root filesystems (one per image digest) |
| `portal/` | per-launch in-cage desktop portal state |
| `audio/` | generated ALSA config for the audio hole |
| `fontconfig/` | generated fontconfig for the Wayland hole |
| `mise/`, `mise-plugin/` | the host-side mise home and the embedded `nix:` backend plugin |
| `mise-stage/` | staging area for a mise engine being provisioned |
| `flake-inline/` | staged inline `[flakes.*]` sources, one content-keyed directory each |
| `plugins/` | installed [plugins](../plugins/), and their recorded origins under `plugins/.origins/` |
| `plugin-state/<name>/` | the private writable directory a plugin declaring [`state = true`](../plugins/manifest) is given, one per plugin, owner-only and never bound into an agent's cage |
| `stores/<name>/` | cached, verified remote [plugin stores](../plugins/) |
| `storage-tools/` | the `btrfs-progs` sbx provisions to [format a volume](../cli/storage) on a host without `mkfs.btrfs`, removed once the volume is formatted; `storage-tools.lock` beside it has two such formats take turns |
| `apt-keys/` | signing keys pinned for [`deb:apt:` repositories](../configuration/packages#signed-apt-indexes), one per repository |
| `nixpkgs.lock` | the global base channel revision (see [Upgrading](../housekeeping/upgrade)) |
| `mise-engine.lock` | the mise engine revision, independent of the base channel |
| `distro.lock` | the digest of a globally declared [`distro`](../configuration/distro) image, or the key of the userland its `run` commands build on it; `distro-base.lock` beside it has the digest the last `sbx upgrade distro` resolved for that key |

The **per-project** directory `projects/<id>/` holds the project's own writable nix
store (seeded from the shared store) plus its resolution locks: `nixpkgs.lock` (a project pin),
`nixpkgs-override.lock` (what a [one-shot `--nixpkgs`](../configuration/nixpkgs#one-shot-override)
last resolved there), `tools.lock` (resolved `nix:` mise tools), `flake-packages.lock` (pinned `flake:` packages), one
`<backend>-packages.lock` per prebuilt backend (`deb`, `appimage`, `tarball`, `binary`), and
`distro.lock` with its `distro-base.lock` (the project's own [`distro`](../configuration/distro)
image). It also holds, under `apps/<name>/mise/`, a
global app's [per-project mise pool](../apps/home#two-mise-pools-keep-a-global-apps-self-equips-aligned)
(its `nix:`-via-mise self-equips, kept aligned with this project's store). Beside the store,
`store.lock` has a launch of the project and its
[`sbx gc`](../cli/gc#a-launch-and-sbx-gc-at-the-same-time) take turns on it. See
[Provisioning](provisioning) for how the per-project store works.

Beside each resolution lock above, here and at the top of the data directory, sbx keeps an empty
`<lock>.write-lock` file that the lock's writers take turns on. A launch recording a lock's first
revision and an `sbx upgrade` rolling it write one at a time, and a writer that has to wait says
which file it is waiting for. A writer of a lock in `projects/<id>/` also holds that tree's
`store.lock`, shared as a launch does, so `sbx gc`, `sbx projects rm` and an app purge working
on the tree wait for the write, and a write waits for them.

## State: the trust records

`$XDG_STATE_HOME/sbx/trusted/` (else `$HOME/.local/state/sbx/trusted/`): one marker
per trusted project config, holding the SHA-256 of the file's contents, keyed by the
config's canonical path, and beside it (`<marker>.approved`) the bytes that hash was taken
over, which `sbx trust` diffs against on the next approval. See [The trust gate](trust).

Under it, `write-locks/` holds one empty file per config file sbx has edited, keyed the same
way. An edit (`sbx config set`, a rule `sbx net allow` saves, the rules a learning run writes)
holds that file's lock from the moment it reads the config to the moment it has re-trusted what
it wrote, so two edits of one file take turns instead of the later one writing back a copy that
lacks the earlier one's change. A second edit waits, and says which file it waits for.

The trust store dir is required to be an **absolute** path: a relative base would
let a cloned repository pre-approve itself.

## Why the control plane is under `$HOME`

All three trees live under your home directory by default, which means a broad read-write
[`binds`](../configuration/binds) could in principle expose them to a cage. `sbx`
prevents that: a read-write bind at or inside one of these directories is forced
read-only, and a broad bind that merely contains them keeps each pinned read-only in
place, shown empty. The image of a [storage volume](../cli/storage), which is a file beside the
data directory unless you put it elsewhere, is held the same way. See
[Security model](security-model#the-control-plane-is-pinned).

## Locating the files from the CLI

```sh
sbx config path           # list every config layer in resolution order
sbx config path -g        # just the global config path
sbx doctor                # reports the store location and channel revision
```

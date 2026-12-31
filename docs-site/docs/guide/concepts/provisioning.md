---
description: "The rolling nix channel, the per-project store, and how a cage equips itself without touching the host."
---

# Provisioning

`sbx` runs tools inside a hermetic cage that has **no host `/usr`** and **no host
`/nix`**. Everything the cage needs (the base userland, the tools a project
declares, and the tools an agent installs for itself) is provisioned by
**daemonless [nix](https://nixos.org/)** into a store `sbx` owns, and bound into the
cage. This page explains that store model and how it stays reproducible.

A trusted layer can replace the base userland with a published distribution image, which
[`distro`](../configuration/distro) covers. The store model below is unchanged by that: the
image supplies `/usr` and the loader, `/nix` is still `sbx`'s own and still bound in, and a
project's declared tools are still provisioned the way this page describes. What is never
the host's is the same either way.

See also: [Directory layout](../concepts/directory-layout) · [`packages`](../configuration/packages) · [Upgrading](../housekeeping/upgrade).

## nix as a rolling OS on a channel

Think of the base userland as a **rolling distribution pinned as data**. `sbx`
tracks the `nixos-unstable` channel by default, but the exact revision it uses is
**data-dir state**, recorded in `nixpkgs.lock`, not baked into the `sbx` binary.

The consequence is the property the design calls **"seeded, not baked"**:

> Tool versions move **only** on an explicit `sbx upgrade`. Updating the `sbx`
> binary never changes what versions your projects get.

`sbx upgrade` with `all`, `nix`, `mise` or `distro` re-resolves the relevant channel and
rewrites its lock; a launch reads the lock that `upgrade` wrote. Its other two targets
rewrite no channel lock: `provision` re-runs the apps' bundle install steps, and `self` replaces the
`sbx` binary. See
[Upgrading](../housekeeping/upgrade) and the [`sbx upgrade` reference](../cli/upgrade).

## The shared store

`sbx` drives nix **daemonlessly**: no host `/nix`, no `nix-daemon`, no multi-user
setup. It provisions the base userland (glibc, the C++ runtime, bash, coreutils, and more; no compiler) into
its own user-owned store at `<data>/store/nix/store`, keeps each output alive with a
gcroot, and binds that store **read-only** into a cage as `/nix`.

Because provisioning runs *outside* the cage (where capabilities are available),
from-source builds run with nix's own build sandbox on; only *inside* the cage is
nix's sandbox forced off (see [Enforcement](enforcement)). A signed,
cache-substituted path is safe to share across projects; the only unsigned paths are
**trusted** local builds you have vouched for, which is why declared
[`packages`](../configuration/packages) are a trust-gated security field.

## The per-project writable store

A read-only shared store cannot host an agent that installs its own tools. So each
project also gets its **own real nix store** under `<data>/projects/<id>/`, and the
cage's `/nix` is a **read-write bind of that per-project store**: the Mode-B
inversion. This is **default-on and never a configurable field**: an untrusted
project cannot keep the shared store mounted or widen its access.

The per-project store is **seeded from the shared store** by reflink-or-copy
(`FICLONE`): copy-on-write where the filesystem supports it (near-free), a full copy
on ext4. Each seeded path is a **physically independent inode**. A hard link was
deliberately rejected, a same-uid write through a hard link would poison the shared
base for every other project: so the seed gives each project a private copy that an
in-cage write can only affect locally.

**Disk cost, in practice.** On a copy-on-write filesystem (btrfs, or xfs with
reflinks) the seed shares blocks with the shared store, so a project's store costs
almost nothing on disk until the cage writes into it: many projects seeded from the
same base together take roughly one copy of it. On **ext4** (no reflinks) each
project's store is a full, byte-for-byte copy of its closure, so *N* projects that
share a base each carry their own copy of it. Reclaim a project's store with
[`sbx gc`](../cli/gc); if per-project duplication matters on your host, putting
`<data>` on a CoW filesystem makes every new per-project seed near-free.

```mermaid
flowchart LR
    subgraph hostside["<b>host side, outside the cage</b>"]
        direction TB
        NIX["<b>nix, daemonless</b><br/><i>builds with its own sandbox on</i>"]
        SHARED["<b>shared store</b><br/><i>&lt;data&gt;/store · immutable · gcrooted</i>"]
        NIX --> SHARED
    end

    P1["<b>project A's store</b><br/><i>&lt;data&gt;/projects/&lt;id&gt;/</i>"]
    P2["<b>project B's store</b>"]

    SHARED -- "<b>seed: reflink or copy</b><br/><i>never a hard link</i>" --> P1
    SHARED -- "<b>seed</b>" --> P2

    P1 -- "<b>read-write bind as /nix</b>" --> CAGE["<b>cage · project A</b><br/><i>the agent self-equips here</i>"]

    classDef hs fill:#F4E4DA,stroke:#B4552F,stroke-width:1.5px,color:#7E3B1F
    classDef cs fill:#EDF1E0,stroke:#8FA557,stroke-width:1.5px,color:#4A5A24
    class NIX,SHARED,P1,P2 hs
    class CAGE cs
```

The net effect:

> An agent that self-equips writes **only** into its project's own store. The shared
> store stays immutable, and one project's installs never touch another's.

**Declared packages land there too, not just self-equips.** A store is keyed by the
project directory and holds whatever is built for a cage launched in it, so an app's
[`packages`](../configuration/packages) go into the store of whichever project you run
that app in. A project that declares nothing of its own still accumulates the payload of
every app launched there, and the same app launched in a second project builds its
payload again in that project's store. [`sbx projects show <id>`](../cli/projects) names
what a store actually holds and which backend put each root there. The disk arithmetic
above is what decides whether that matters: on a copy-on-write filesystem the second copy
shares blocks with the first, and on ext4 it does not.

The per-project directory also holds that project's resolution locks: `nixpkgs.lock` (a project
channel pin), `nixpkgs-override.lock` (what a
[one-shot `--nixpkgs`](../configuration/nixpkgs#one-shot-override) last resolved there), `tools.lock` (resolved `nix:` mise tools), `flake-packages.lock` (pinned `flake:`
packages), one `<backend>-packages.lock` per prebuilt backend (`deb`, `appimage`, `tarball`,
`binary`), and `distro.lock` (the project's own [`distro`](../configuration/distro) image), with
`distro-base.lock` beside it when the image has `run` commands. See
[Directory layout](../concepts/directory-layout).

## nix and mise in the cage: the agent self-equips

The base userland carries **nix and [mise](https://mise.jdx.dev/) themselves**, so
an agent can equip a project's toolchain from inside the cage, building into the
project's own writable store rather than mutating the host:

```sh
sbx mise install nix:jq                 # build jq into the project's store
sbx mise use -g aqua:BurntSushi/ripgrep # install and activate a tool (on PATH at the next `sbx run`)
```

A tool installed with `mise use` is auto-on-PATH in later `sbx run` launches, not in an app's, which
has a home of its own; a bare
`sbx mise install` installs it but leaves it reachable only through `mise exec`. See
[`tools` configuration](../configuration/tools) and the
[`sbx mise` reference](../cli/mise).

## Hermetic TLS

The cage has no host `/etc/ssl`, so `sbx` provisions its **own** CA certificate
bundle (`cacert`) into the base userland and binds it read-only at **both**
conventional certificate paths: `ca-bundle.crt` (nix's libcurl default) and
`ca-certificates.crt` (the OpenSSL / reqwest spelling). Both are needed because the
two TLS clients in the cage disagree on where the bundle lives. In-cage TLS
therefore never depends on the host having a CA bundle.

## Data the cage cannot ask the host for

Three of the base provisions carry no program at all, only files a hermetic cage would
otherwise have nowhere to read: the CA bundle above, a compiled UTF-8 **locale archive**
(so accented text and filenames render instead of being byte-escaped), and the IANA
**zone database** with an `/etc/localtime` pointing into it (so a program that resolves
the local zone gets an answer rather than an error). None of them puts anything on the
cage's `PATH`. The locale archive carries the host's own language beside English (see
[`env`](../configuration/env)). The other two disclose nothing about the host: which zone the link
names is the [`timezone`](../configuration/timezone) field's answer, and it reads `UTC` until you
set it.

## A curated base toolset

The base userland ships a small everyday CLI set: `curl`, `git`, `less`, `grep`,
`rg`, `sed`, `awk`, `find`, `fd`, `jq`, `yq`, `which`: provisioned into `sbx`'s store
and **sharing the base glibc**. An agent gets the ordinary tools without declaring
them, and the in-cage mise plugin has `find` available for its own flake and
extension lookups.

The fast searchers sit **beside** their POSIX elders, they do not replace them.
`grep`, `sed` and `find` stay because third-party code the cage runs assumes them:
a vendor install script piped into a shell, a `configure`, an npm postinstall.
`rg` and `fd` are there because an agent harness looks them up on `PATH` before
falling back to downloading its own copy. `yq` is the YAML and TOML counterpart of
`jq`, and it is the Go implementation, so the base carries no language runtime for
it.

## The nix-ld shim for cross-glibc tools

A nix-built tool names its own loader and glibc by store path, so one pinned to a *different*
nixpkgs channel runs beside the base: nothing puts a glibc on a global `LD_LIBRARY_PATH`, which
would break it.

A **foreign** binary (an npm or pip artefact, a vendor's build) hard-codes the standard loader path
instead, `/lib64/ld-linux-x86-64.so.2` on x86_64 and `/lib/ld-linux-aarch64.so.1` on aarch64. The
base userland provides a **nix-ld shim** there, which re-execs the real base loader named in
`NIX_LD`, with the base libraries offered via `NIX_LD_LIBRARY_PATH`. A foreign binary therefore runs
on the base's glibc, whichever channel [`nixpkgs`](../configuration/nixpkgs) names.

## Engine independence (release option)

A release build can be made **self-contained**, embedding its own static engines so
it does not depend on host-installed ones. Behind the `bundled-nix` and
`bundled-bwrap` features, `sbx` embeds a static `nix` (2.34.x) and `bwrap` (0.11.x),
materializes them under `<data>/engine/`, and drives its own store with no host nix.
The default build is unchanged and uses the host engines.

The two engines differ in how complete the independence is:

- **nix, total.** When the bundled engine is present, `sbx` uses it in preference
  to a host nix.
- **bwrap: partial.** On a host where
  `kernel.apparmor_restrict_unprivileged_userns` is set, only a binary carrying an
  AppArmor profile that allows `userns` may create an unprivileged user namespace,
  and where the release ships one for bubblewrap, that profile is attached by path to
  the host's `/usr/bin/bwrap`. So on a
  restricted host `sbx` keeps the host `/usr/bin/bwrap` (the only bwrap that can
  create the namespace); on an unrestricted host the bundled engine leads. This
  choice is non-regressive by construction. The `sbx` binary itself carries no
  such profile, so on a restricted host a launch proves the boundary through that
  `bwrap` rather than through a namespace of its own. It needs none for the network
  namespace it configures for the capture tap and graphical apps either: that one is
  `bwrap`'s, which `sbx` joins rather than creates (see
  [Troubleshooting](../getting-started/troubleshooting#a-launch-warns-about-its-network-namespace)).

`sbx doctor` reports which engine it would use and why. See
[`sbx doctor`](../getting-started/doctor).

## See also

- [Directory layout](../concepts/directory-layout): where the stores and locks live
- [`packages` configuration](../configuration/packages): declaring `nix:` / `mise:` / `flake:` tools,
  and the four prebuilt backends
- [`nixpkgs` configuration](../configuration/nixpkgs): pinning the channel
- [`tools` configuration](../configuration/tools): mise `[tools]` and self-equip
- [Upgrading](../housekeeping/upgrade): how versions actually move
- [`sbx mise` reference](../cli/mise) · [`sbx upgrade` reference](../cli/upgrade)
- [Enforcement stack](enforcement): the always-on layers the cage runs behind

---
description: "What `sbx gc` reclaims, what it refuses to touch, and why a dry run is the default."
---

# Garbage collection

`sbx` provisions a per-project nix store and, over time, leaves reclaimable residue, superseded closures and the builds of removed packages. `sbx gc` reclaims the nix
store; whole per-project runtime **trees** (for projects that no longer exist) are removed
by [`sbx projects rm`](../cli/projects).

See also: [`sbx gc`](../cli/gc) · [`sbx store`](../cli/store) · [`sbx projects`](../cli/projects) · [Provisioning](../concepts/provisioning) · [Directory layout](../concepts/directory-layout).

## Dry run by default

Reclamation is **irreversible**, so `sbx gc` is a **dry run by default**: it lists what
*would* be reclaimed, and removes nothing from a store but what nix removes on any collection
(see [`sbx gc`](../cli/gc#when-the-store-holds-an-entry-nix-did-not-make)). Pass `--prune` to
actually reclaim:

```sh
sbx gc                    # dry run: what this project's store would reclaim
sbx gc --prune            # reclaim this project's store
```

Deduplication (`--optimise`) is the exception: it deletes nothing, so it applies
immediately. See [Deduplication](../cli/gc#deduplication).

## Scope

| Invocation | What it sweeps |
|---|---|
| `sbx gc` | the **current project's** store (dry run) |
| `sbx gc --prune` | the current project's store (reclaim) |
| `sbx gc --all` | also the **shared** store's orphaned closures, the unpacked distribution trees nothing names, and the runtime files of launches that are gone (dry run) |
| `sbx gc --all --prune` | the above, collected under an exclusive lock |
| `sbx gc --logs` | what the **ended detached sessions** of this project [printed](../cli/gc#session-logs), and no store (dry run) |

### The build of a removed package

Delete a `nix:`/`flake:`/`deb:`/`appimage:`/`tarball:`/`binary:` entry from a project's (or an
app's) `[packages]` and the per-project sweep drops its data-directory out-link and reclaims its
per-project store copy (a full closure on a filesystem without reflink support), which was
otherwise held until the whole project tree was removed. Each launch's out-links are judged by
what that launch declares: the project's own by its `[packages]`, an app's (under
`projects/<id>/apps/<name>/`) by the project's and the app's together. An app the project no
longer has keeps none, and its directory goes once empty.

A `mise:` tool instead lives in the app home, reclaimed by
[`sbx app prune`](../cli/app); an inline `[flakes]` build is reclaimed once its name
leaves the config.

### Superseded builds

`sbx` roots every version it provisions into a project's store, and a newer build's root
never displaces the older one. So old base-channel revisions, rebuilt tools, rolled-forward
`flake:` builds (each [`sbx upgrade`](upgrade) re-points the name-keyed out-link,
leaving the old build) and rolled-forward GUI app builds (multiple
`chromium`/`electron`/desktop versions) pile up, and a plain sweep, seeing them all rooted,
frees nothing.

The sweep therefore reconciles those seed roots against what the project's **current**
out-links reference: it keeps the current version of each and collects the superseded ones.
A live package's `<name>-man` / `<name>-dev` sibling outputs are kept with it, and a pruned
prebuilt root takes its `.expr` stamp with it. The keep-set also covers
`projects/<id>/nix-tools/*` (the `nix:`-via-mise tools) and each app's
`projects/<id>/apps/<name>/*`. A launch drops the out-link of a
`nix:` tool the project's mise files no longer declare, and [`sbx upgrade`](upgrade) its pin;
while one of those files cannot be read as a mise file (not TOML, or not UTF-8), neither drops
anything, since what it declares is unknown: the launch warns, and the upgrade names the file
and exits non-zero.
It is conservative: if the base or mise out-links for the current revision are missing it
skips rather than risk dropping a live build, so an over-eager prune only ever costs a
re-provision on the next launch.

### The shared store (`--all`)

`--all` collects the closures no live project or locked channel revision still roots, under
an exclusive lock so a concurrent launch cannot race it.

A channel revision roots its **own package-set source** as well as the tools built from it:
resolving the channel materializes that source (a few hundred MiB), so collecting it would
only mean rewriting it on the next command that resolves the channel. It is reclaimed with
the rest of its revision once no project pins that channel any more.

### Distribution image trees (`--all`)

`--all` also reports the root filesystems a [`distro`](../configuration/distro) declaration
unpacked that no lock names and no live session holds, and `--prune` removes them. They are
not nix paths, so the store collection never sees them, and they are usually the largest
thing a reclaim frees. See [Distribution image trees](../cli/gc#distribution-image-trees).

### Per-launch runtime files (`--all`)

`--all` also sweeps the egress MITM CA and its proxy/control sockets, the ssh-agent,
broker-plugin and signer sockets, the inbound forwarder's and in-cage portal's runtime
directories, the process- and filesystem-observation sockets with the decoys an
[`[fs]`](../configuration/fs) policy mounts, and the declared-operations plane's socket
directories.

A clean exit unlinks them, and so does [`sbx session stop`](../cli/session#stop). A launch that ends
on a signal of its own (Ctrl-C, its terminal closed, a `kill`) does not run that cleanup. A leftover
is identified by its launcher pid: gone, it is removed; still live, it is never touched. Every
launch already runs this sweep before adding its own files, so `--all` matters for a data directory
nothing launches from any more.

Per-session **egress statistics are folded, never swept**: they outlive their session by
design, as the data [`sbx net stats`](../cli/net) aggregates, so `--all --prune` adds the finished
sessions' files together into one file per project and app and removes the originals, leaving the
totals unchanged; a dry run counts the files it would fold (`sbx net stats --reset` is their
purge).

`sbx gc` also drops the records of sessions that are gone from the session registry, even in a dry
run. The sweep of this project's store does it without a word. Where that sweep does not run, as in
a directory with no store, `--all` does it, and when it drops any it says how many on stderr
(`sbx: note: pruned <n> stale session record(s); <m> live.`).

### Whole project trees

Removing a whole per-project runtime tree is [`sbx projects rm`](../cli/projects); its
store closures are then reclaimed by `sbx gc --all --prune`, or in one step,
`sbx projects rm <id> --gc`.

## Examples

```sh
sbx gc                    # see what's reclaimable in this project
sbx gc --prune            # free this project's residue
sbx gc --all --prune      # + collect the shared store
```

Re-seeding heals what a sweep removes: a launch re-seeds the project store from the
shared store, so `gc` is safe to run: the cost is a re-fetch/re-seed on the next launch,
not lost work.

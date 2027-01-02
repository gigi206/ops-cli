---
description: "Reclaim the space sbx's per-project nix stores leave behind."
---

# `sbx gc`

```
sbx gc [--all] [--prune] [--optimise|--optimize]
sbx gc --logs [--all] [--prune]
```

Reclaim `sbx`'s nix store space. By default it sweeps the **current project's**
store. Reclamation is irreversible, so the destructive form is opt-in: without
`--prune` it is a **dry run**, which removes nothing from a store but what nix removes on any
collection (see
[When the store holds an entry nix did not make](#when-the-store-holds-an-entry-nix-did-not-make)).

| Option | Meaning |
|---|---|
| `--all` | also collect the **shared** store across every project (orphaned closures), and sweep the unpacked [distribution images](#distribution-image-trees) nothing names any more and the runtime files of launches that are gone |
| `--prune` | actually reclaim (default is a dry run) |
| `--optimise`, `--optimize` | **deduplicate** the store afterwards: replace identical files by hardlinks to one copy |
| `--logs` | remove the [logs of detached sessions](#session-logs) that ended, and nothing else |

Removing whole per-project runtime **trees** (a project whose directory is gone, or a
markerless legacy tree) is a separate command: [`sbx projects rm`](projects).

The [web console](web#free-room) runs the same sweeps from a page.

See also: [`sbx store`](store) · [`sbx projects`](projects) · [Garbage collection](../housekeeping/gc) · [Directory layout](../concepts/directory-layout) · [Provisioning](../concepts/provisioning).

## Behavior

- Without flags: a **dry run** listing what the current project's store would reclaim
  (including builds a `flake:`/`nix:` roll or a removed package superseded).
- `--prune`: performs the reclamation.
- `--optimise`: deduplicates rather than collects: see [Deduplication](#deduplication) below.
- `--all`: also collects the shared store: the closures no live project or locked
  channel revision still roots: under an exclusive lock, and sweeps the **unpacked distribution
  images** nothing names any more, the **per-launch runtime files** of launches that are gone,
  and what [an unfinished removal](#unfinished-removals) or an
  [unfinished volume creation](#unfinished-volume-creations) left (see below).

Before it collects, `sbx gc` provisions what the project declares, as a launch does, so that the
sweep keeps it. A package declared since the last launch is downloaded or built, in a dry run too,
and one that cannot be fails the collection of this project's store. Only a package whose address a
`resolve` command gives is left for the next launch. A project with no store yet has nothing to
collect, and nothing is provisioned there.

## What the exit code says

A collection of this project's store that could not run, or that failed, exits non-zero. Under
`--all` it does not when the shared store was collected: the line on stderr says which store was
left out. A shared store that could not be collected is named on stderr and does not fail the run by
itself, and with this project's store not collected either the run fails. A directory with no store
of its own counts as collected, so there only the line on stderr says it. A deduplication that fails
is named on stderr and does not change the exit code.

`sbx gc` does not collect the store of a project whose launch would be refused, because its config
changed since it was trusted or a configuration file cannot be read. That exits 2, except under
`--all` as above. Approve the config again with [`sbx trust`](trust), or fix the file, first.

## When the session registry cannot be read

Both sweeps below are gated on which sessions are live, and an unreadable registry is not
an empty one. Nor is one whose listing stops partway, or that holds a running session's
record nobody can read, a shorter one. So `sbx gc` fails closed, differently per scope,
and says which on stderr:

- **this project's store**: the collection is refused outright, because a live sandbox
  holding this project cannot be ruled out. The same refusal appears when a sandbox really
  is running here: stop it first, see [`sbx session`](session).
- **`--all`**: the per-launch runtime files, the distribution trees and what an unfinished
  removal or volume creation left stay where they are, for the same reason. The **shared** store is
  still collected, because it is keyed by what the nix roots hold rather than by which project is
  live.

The verbs that only report are not gated: [`sbx projects`](projects) still lists every
tree, with the state `unknown` in place of a `live`/`idle` finding nothing established.

## When a channel lock cannot be read

What the collections keep is every revision a channel lock pins: the global one, the mise
engine's, each project's and each app's. A lock that is there and cannot be read, or that
names no revision, would leave its revision out of that set, so `sbx gc` fails closed on it
and names the file on stderr: `--all` skips the shared-store collection, and `--prune`
removes no superseded build from this project's store. A directory of the out-links that say
which builds are current, or an out-link in it, that cannot be read is met the same way:
`--prune` removes no superseded build and names it. What each app declares is read the same
way: while a profile is there and could not be loaded, the profiles directory cannot be read,
or an app's bundle cannot be resolved, `--prune` drops the root of no package or inline
flake that would read as removed. A distribution lock is read the same
way: while one cannot be read, `--all` frees no unpacked distribution tree, and still sweeps
what an unpack or a removal that did not finish left, which no lock names.

## A launch and `sbx gc` at the same time

A launch of a project and `sbx gc` on it take turns on its store. A collection that ran
while a launch copies the store's paths in would delete what the launch has copied and not
yet registered, and the cage it then starts would run on a store being collected. So a
launch that starts while `sbx gc` works on its project waits for it to finish, and says so.
The other way round, `sbx gc` waits for a launch that is still preparing the store, then
finds its session and refuses, as above. It also waits for an [`sbx upgrade`](upgrade)
step running in a cage of the project, which records no session, and for one writing one of
the project's locks; such a write that starts during the collection waits for it. Launches of
one project do not wait for each other. `sbx gc --all` also tries, without waiting, the store
lock of a project whose marker it finds under a distribution tree, and with `--prune` keeps it
while it removes that tree, so a launch of that project that starts meanwhile waits too. The
side that waits names the lock file,
`<data>/projects/<id>/store.lock`: a cage whose project or a configured bind lies at or under
sbx's data directory sees read-only what that shows of it, which is enough to hold the file
when it is shown, and would keep both sides waiting while it runs. A project that only
contains the data directory sees an empty directory in its place.

The shared store takes turns the same way, on `<data>/store-gc.lock`. A launch holds it while
it copies paths from the shared store into its project's, and the collection of the shared
store (`--all`) holds it for the whole collection: a launch waits for a collection that has
started, the collection waits for the launches still copying, and the side that waits names
that file too.

A launch then registers what it copied in the project's own database, still holding that lock. A
session of the project that is writing there makes it wait: the launch says so after ten seconds,
and stops after ten minutes, naming the directory to remove when no session holds it.

[`sbx storage use`](storage) and `sbx storage migrate`, which switch the whole data directory, wait
for none of these locks and keep none: they refuse while one is held.

A session counts as live for as long as the process its record names runs: the sbx that
supervises the cage, or bubblewrap itself when sbx handed the launch over to it. A cage that
outlives that process, its launcher killed while the cage runs on, holds no session and no
lock, so `sbx gc` collects its project's store as if nothing ran there. Where sbx runs its
cages in systemd scopes, a launch and `sbx gc`, in a dry run too, first ask systemd to stop such a
cage, whichever project it belongs to, once the bubblewrap process that supervised it is gone as
well. `systemctl --user list-units 'sbx-*.scope'` lists the ones still there.

## When the store holds an entry nix did not make

A project's store is writable from inside its cage, and `nix-store` runs on it at each
launch and in `sbx gc`, always in a cage of its own that sees nothing of the host's but that
store, so a link inside the store leads nowhere on the host: the registration of the seed,
and `sbx gc`'s collection and deduplication. Either way, before `nix-store` starts, what it
writes to is checked: its database directory, its lock, root and profile directories, its
temporary roots and its deduplication pool must be real directories, and the database files,
its locks and the temporary roots must be regular files. A symlink or anything else in their
place stops the launch or the collection with that entry's path, and `nix-store` does not
run. One of those directories that its owner can no longer write to or enter, such as a
deduplication pool made read-only, gets those permissions back first, since `nix-store`
fails on it otherwise. The check runs again when the registration fails, so an entry a running cage of the
project put there in the meantime is reported the same way. The copy of the seed creates
each of its entries afresh, and one already at its name is reported by its path too. The
entry is left where it is, so you can see it: remove it by hand, then run again.

The collection's cage does not see the project either. Some of the store's roots lead out of
it, such as the `result` link a `nix build` in the cage leaves in the project, and what nix
asks of the host about them (whether the link is there, and what it points to) is answered
on the host and staged in the cage, so a build such a link still points to is kept, as it
was when the collection ran on the host. A root it cannot answer for that way refuses the
collection with that root's path rather than collecting a build still in use: one leading
under `/proc`, `/dev`, `/bin`, `/lib`, `/lib64` or to `/etc/ld.so.cache`, one below another
root's target that is a link on the host, one on the way to what the cage mounts that is not
a directory on the host, one whose target the host cannot look at, roots
leading to more than 1024 places outside the store, and root directories holding more than
65 536 entries or nested more than 16 deep. Like nix
on the host, even a dry run removes a `gcroots/auto` link whose target is gone, and an entry
of the store directory nix has no record of, such as the half-copied tree a seed killed
part-way leaves. The
collection reads none of the host's nix configuration (`/etc/nix/nix.conf`, `NIX_CONFIG`),
so a setting there such as `keep-outputs` applies to the shared store and not to a
project's.

The shared store's collection runs on the host. What it keeps is what the links under
`<data>/gcroots/` point to, wherever the data directory was when they were made: one moved into a
[volume](storage), or on a volume mounted under another name, keeps its builds. A directory there that
cannot be read stops the collection, with its path.

## Runtime files

A launch stands up per-launch plumbing under the data directory: the egress MITM CA and
its proxy/control sockets, the inbound forwarder's and the in-cage portal's runtime
directories, the process-observation sockets, the declared-operations plane's socket
directory, the two decoys an [`[fs]`](../configuration/fs) policy mounts over the
project paths it closes, and the files of the cage's synthetic `/etc`. All but the decoys and
the `/etc` files are removed when the launch exits
cleanly, or is ended by [`sbx session stop`](session#stop). One that ends on a **signal** of its own
(Ctrl-C, its terminal closed, a `kill`) does not run that cleanup.

So every launch first sweeps whatever its predecessors left, identifying a leftover by
its launcher pid: an entry whose pid is gone is removed, one whose pid is still live is
never touched. `sbx gc --all` runs the same sweep, for a data directory nothing launches
from any more. It also prunes the session records whose session is gone. The sweep of this project's
store does that first, without a word; `--all` says how many it pruned where that sweep did not run.

**Per-session egress statistics are folded, never swept.** They outlive their session by
design, they are the data [`sbx net stats`](net) aggregates, so removing them would
throw away counters you still want. But one file per session, kept forever, is a directory
that only grows, and nothing ever reads a *single* session's numbers: every consumer sums
them.

So the finished ones are added together into one file per project (and app), and the
originals go. The totals are identical before and after; what changes is how many files
hold them. A running session's file is left alone, since it is still being written.
`sbx net stats --reset` remains the way to actually discard counters.

## Session logs

What a [detached session](session#logs) printed stays in `<data>/logs` once the session is gone, and
opening a new log removes the oldest beyond a hundred. `sbx gc --logs` removes them sooner. It
collects no store, and a collection removes no log.

```sh
sbx gc --logs                 # dry run: how many, and how much they hold
sbx gc --logs --prune         # remove those of this project
sbx gc --logs --all --prune   # remove those of every project
```

The log of a session still running stays, whether or not sbx could
[record that session](../housekeeping/sessions#which-launches-register). When the kernel gives the
PID of an ended session to another process, the log it names stays too, until that process ends.

Without `--all`, a log goes only when sbx wrote this project in the header of every session it
holds. One whose first line is no such header stays, and so does one that two projects' sessions
wrote to, the kernel having given one PID to both. An agent can print a line that looks like a
header, which can only leave its own log out. `--all` removes all of them.

A log that cannot be removed is named on stderr, and the run exits non-zero once it has tried the
others.

## Unfinished removals

[`sbx projects rm`](projects#rm) and [`sbx app rm --purge`](app#removing-an-app) empty large
trees, and either can fail part-way or be cut short. Each first renames every directory at the top
of the tree to `.sbx-removing-<number>`, then removes them there. So a directory still at its own
name is whole, and a launch never takes a store path or a tool that is half gone for a complete one.

What such a removal leaves is removed by the next launch of that project, which reads none of it,
or by running the removal again. `sbx gc --all` counts what is left in every project and app, and
`--prune` removes it. A tree a launch or a removal is working on is passed over.

## Unfinished volume creations

On a host without `mkfs.btrfs`, creating a [volume](storage) provisions `btrfs-progs` in
`<data>/storage-tools`, and removes it once the volume is formatted. Interrupted before that, by a
Ctrl-C during the first launch for example, it leaves a few hundred megabytes that only the next
creation would clear. `sbx gc --all` counts them and `--prune` removes them, unless a creation is at
work there.

## Distribution image trees

A [`distro`](../configuration/distro) declaration unpacks a whole root filesystem under the
data directory, keyed by the image's digest. It is not a nix path, so the store collection
above never sees it, and it is the largest single thing a reclaim can free.

A reclaim reads those trees and never makes one. It prepares the project to re-root the
tools it is about to collect, and that preparation stops short of the userland: no image is
fetched, nothing is unpacked, and no `run` list is executed, because what follows is decided
by the locks on disk and the sessions that are live rather than by a tree.

`sbx gc --all` reports the trees nothing names any more, and `--prune` removes them. A tree
is kept when either of two things still points at it:

- **a lock names its digest**, whether the shared one or a project's. That is the tree the
  next launch of that scope wants, and freeing it would make that launch fetch an image it
  already had.
- **a live session holds it**, whatever the locks now say. A running cage executes out of
  that tree; freeing it leaves the cage mounted on nothing, and its own shell disappears
  mid-command. A launch records a marker under the tree it uses, and a marker is read
  against the set of live sessions, so one left by a cage that crashed holds nothing and is
  swept on the same pass. A launch that has not recorded its session yet holds its project's
  store lock, and its marker holds the tree for as long as it does. A launch whose tree a
  reclaim freed while it prepared, before it took that lock, stops and says so rather than
  starting a cage on nothing.

A tree is kept, and `sbx gc` says why on stderr, when its markers cannot be read, or not all
of them, or when the lock of a project one names or the session registry read again cannot
be: the marker it could not judge may be a live session's.

The consequence worth stating: rolling an image with [`sbx upgrade distro`](upgrade) during
a long session never puts that session at risk. The tree it moved past is freed by the
first reclaim after the session ends.

A directory left by an interrupted unpack is swept by the pid its name carries, on the same
rule the runtime files use. A tree being freed is first renamed to such a directory: a reclaim
stopped part-way leaves no half-emptied tree a launch could start on, and the next
`sbx gc --all --prune` removes the rest.

## Examples

```sh
sbx gc                    # dry run: what this project would reclaim
sbx gc --prune            # reclaim this project's store
sbx gc --all --prune      # also collect the shared store
```

To reclaim a removed project tree's store closures, run `sbx gc --all --prune` after
`sbx projects rm`, or do both at once with `sbx projects rm <id> --gc`.

See [Garbage collection](../housekeeping/gc) for the details.

## Deduplication

`--optimise` reclaims a different kind of waste: **duplication**, not garbage.

A per-project store is *seeded* from the shared store by **copy** (or reflink, where the
filesystem supports it): never by hardlink, because a same-uid write inside the cage would
otherwise reach through the link and corrupt the shared copy. So every seeded file arrives
as its own inode, and identical content is held several times over. The shared store
deduplicates as it is built only where the host's nix configuration sets `auto-optimise-store`;
a seeded store never does.

```sh
sbx gc --optimise             # deduplicate this project's store
sbx gc --all --prune --optimise   # collect everything, then deduplicate both stores
```

It reports what it reclaimed, in **bytes and inodes**:

```
sbx gc: this project's store — deduplicated: freed 21.7 MiB across 2002 inode(s).
```

Running it again is a no-op (`already deduplicated, nothing to reclaim`).

### Why it is safe

Deduplicating **within one store** is sound where linking *across* stores is not: nix keeps
its `.links` pool under the store root it is given, so files can only ever be linked to
others in the **same** store. A cage that writes to one of them is writing into its own
store, something it is already free to do; no other project's store, and not the shared
store, can be reached through such a link. Files that are writable are skipped by nix as
"suspicious", so anything deliberately mutable stays separate.

### Notes

- Unlike a collection, this **deletes nothing**, so it applies immediately rather than
  defaulting to a dry run: asking for it is the consent.
- Run it **after** a `--prune` so nothing about to be collected is deduplicated first;
  passing both flags does this in the right order.
- Scope follows `sbx gc`: this project's store, plus the shared store under `--all`.
- What the stores occupy before and after is [`sbx store`](store).

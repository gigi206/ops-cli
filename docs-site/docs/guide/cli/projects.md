---
description: "List, inspect and remove the per-project runtime trees."
---

# `sbx projects`

```
sbx projects list [--json]
sbx projects show <id> [--json]
sbx projects rm <id>... [--dead] [--markerless] [--dry-run|-n] [--yes|-y] [--gc] [--force|-f]
```

List, inspect, and remove the **per-project runtime trees**: the directories under
`<data>/projects/<id>` that hold each project's writable nix store, isolated home, and
locks. `sbx projects list` shows them; `sbx projects show` details one; `sbx projects rm`
removes them. Bare `sbx projects` prints this page. `sbx project` is an alias.

Removing a tree is host-side only (no sandbox, no nix). Its nix store closures are left for
[`sbx gc`](gc) to reclaim, or add `--gc` to do both at once.

The [web console](web#storage) lists the trees with their sizes, and removes them.

See also: [`sbx gc`](gc) · [`sbx path`](path) · [Garbage collection](../housekeeping/gc) · [Directory layout](../concepts/directory-layout).

## `list`

Lists every runtime tree with its id, state, own size, last-used date, and
recorded project path, richer than [`sbx path`](path)'s `projects/` section, which omits
the size. The tree of the directory you are in is marked `*`. `sbx projects ls` is an
accepted alias.

When `projects/` cannot be read or listed whole, or an entry of it cannot be looked at, the
listing names the place and fails, rather than show a table with trees missing from it and from
its total.

The project path is the one the tree's marker records, and a directory can be named anything.
The listing, `show`, and the `rm --dead` and `--markerless` sweeps write it as
[`sbx config show`](config) writes a value: a control character, a character that reorders a
line or a line separator is written out as an escape (`\x1b`, `\u{202e}`, `\u{2028}`). `--json`
keeps the path as it is.

:::warning What the size column counts, and what it leaves out
A tree's store is **seeded from the shared one**, path for path, and on a filesystem that
shares blocks (btrfs, or xfs with reflinks) the seed shares them instead of copying. So
removing a tree does not free its store: nearly all of it is storage the shared store still
holds. The column therefore leaves the seeded part out, and counts only what the tree holds
on its own: its apps' mise pools and homes, its home, its store's own database, and whatever was **built
into** its store rather than seeded there (a local `flake:`, or an in-cage
`sbx mise install nix:` the shared store never had). The header prints both figures, so the number including the store is still
there to read. On a filesystem that cannot share blocks (ext4), the seed is a real copy and a
removal frees it, so there the column counts the whole tree. The seed records which of the two
it did, so the listing reads that record rather than testing the filesystem. `sbx projects rm` announces the
same figure the column shows.

The column counts file data, and the space a removal really returns differs from it in both
directions. A volume with compression enabled stored those bytes smaller, so freeing them
returns fewer blocks; the filesystem's own metadata for the tree's files is freed as well and
is not counted, which on a seeded store of many thousand files can outweigh the data; and on
an image, the freed blocks return to the host only after a discard. Plan against
[`sbx storage status`](storage), which reports the volume's own numbers, and reclaim the
closures a removal orphans with [`sbx gc`](gc).
:::

A directory in a tree can refuse to be read, a cage having taken the permission off one in its
home. Its bytes are missing then, so the size is given as a minimum (`at least 12.0 KiB`), the
totals of the header with it, and a line below the table counts the entries that could not be
read. `show` marks the figures of the part that holds them the same way.

Each tree's **state**:

| State | Meaning |
|---|---|
| `live` | a running session holds it |
| `idle` | its project directory still exists, just not active, or it went together with the directory that held it |
| `dead` | the project directory is gone, and the directory that held it is still there: removable with `rm --dead` |
| `markerless` | a legacy tree pre-dating marker recording (its project path is unknown) |
| `unknown` | the session registry could not be read, so no tree's liveness was established |
| `unreadable` | its marker is there and cannot be read, or names no usable path (empty, relative, holding a NUL byte), so its project is unknown; or its project cannot be looked at (under a directory closed to you, on a mount that does not answer), so whether it is gone is: no sweep removes it |

A project on a disk that is not mounted reads `dead` too when it sat right under the mount point and
that directory is still there. Its homes go with the tree, so mount the disk, or read the preview,
before `rm --dead --yes`.

`--json` emits the trees as a JSON array for scripting. `unreadable` on each counts the entries
its sizes leave out.

## `show`

`sbx projects show <id>` reports one tree's realized detail. Its `disk` line follows the same
rule as the listing: it leads with what the tree holds on its own, broken down by apps, home
and the rest, then reports the store separately with the part built into it rather than seeded:

- its **state** and **size**, the own figure broken down `apps` / `home` / `other`, with the
  store reported beside it. `apps` is what the apps launched there keep in the tree: a global
  app's mise pool, and the home of an app scoped to the project;
- the **nixpkgs** channel or per-project pin it resolves against;
- the **store roots** built in its store, grouped by backend (`nix`, `deb`, `appimage`,
  `tarball`, `binary`); a host-side `flake:` build is provisioned like a `nix:` one, so it
  appears under `nix`. The store is **shared** by the project and every app launched in it, so
  the roots include app packages. An app's launch roots its builds apart, so they do not count
  as built for the project's own declarations below;
- the **mise tools** in the project's own home;
- when the project directory still exists, the project's declared packages/tools that are
  **not built yet**. An untrusted declaration is flagged `withheld` (a launch would not
  provision it), distinct from a trusted one simply not equipped yet. A `nix:` tool whose name
  or version is malformed is `ignored` until it is fixed (`malformed` in `--json`). A refused
  `[packages]` entry is in no list: it is in what reading the configuration warned of, written
  to stderr as a launch writes it, and under `warnings` in `--json`. With any warning, the page
  says that what was read is built, and not that everything declared is. A dead tree shows
  realized state only.

  A file that declares them and cannot be read (the global config, the project's `.sbx.toml`,
  a mise file) is named with the reason, under `unread` in `--json`: what it declares is
  unknown, so the tree is not said to hold all of it.

  What the project's files declare is written as text, as [`sbx config show`](config) writes
  it: a control character, a character that reorders a line or a line separator, in a mise
  tool's name or version, is written out as an escape (`\x1b`, `\u{202e}`, `\u{2028}`, a line
  break as `\x0a`).

Read-only (no sandbox, no nix, no network). `--json` emits the same model, with the bytes the
files hold. A tree whose store roots cannot be read is not reported as one with none: `show`
names the directory and exits 1. For an app rather
than a tree, see [`sbx app show`](app).

## `rm`

`sbx projects remove` is an accepted alias.

| Option | Meaning |
|---|---|
| `<id>...` | remove one or more named trees (the id `sbx projects list` shows) |
| `--dead` | sweep every `dead` tree; one whose project was removed together with its parent directory reads `idle`, and goes by its id |
| `--markerless` | also sweep markerless legacy trees (no deadness proof) |
| `--dry-run`, `-n` | preview a targeted removal instead of removing |
| `--yes`, `-y` | apply a `--dead` / `--markerless` sweep (they preview by default) |
| `--gc` | collect the shared store's orphaned closures once the removal is applied, whether or not a tree went; a collection that fails is named on stderr and leaves the exit code as it is |
| `--force`, `-f` | allow removing the current project's own tree |

A named `rm <id>` removes **immediately**: you named it, so it is not an accident; pass
`--dry-run` to preview first. An id that is a path rather than a tree's name (`../x`, `/etc`)
is a usage error (exit 2), and it stops the whole batch before any tree goes. The bulk selectors `--dead` and `--markerless` **preview by
default** and require `--yes` to apply, since they act on more than one tree at once. An id
named beside one of them previews with the sweep, and `--yes` applies both. `--dry-run` and
`--yes` together are contradictory and refused as a usage error (exit 2).

Two trees are always protected:

- a tree a **live session** holds is refused: stop it with [`sbx session stop`](session#stop) first;
- the **current project's** own tree is refused without `--force`, and so is every named tree
  when the working directory cannot be resolved, since the current project cannot then be
  told apart from the others. A `--markerless` sweep leaves them the same way. `--dead` has nothing
  to leave: the project you are standing in is there.

A named removal first waits for any launch of that project still setting up. Such a launch holds
the project's store lock until its session is recorded, so the removal never deletes a tree a
launch is provisioning, and once it has the lock it sees that launch's session, if one started.
A launch of the project that starts during the removal waits for it to end, then sets the
project up anew. An `sbx upgrade` writing one of the project's locks, its channel pin, tools,
image or package locks, holds the same lock while it writes: the removal waits for that write,
and a write that comes during the removal waits for it, then writes into the tree set up anew.

An applied sweep does not wait. A tree whose store lock is held when the sweep comes to it, by a
launch setting the project up, by `sbx upgrade` writing one of its locks, or by a cage shown the
lock file, is kept and named, and the next
sweep looks at it again. A tree whose lock the sweep takes is judged again under it, from the
session registry and the tree's marker, before it goes.

Which trees a session holds is read from the session registry. When it cannot be read, a removal
and an applied sweep refuse, since a live session cannot be ruled out. A preview still names the
trees, each one removable *unless a session holds it*.

## Examples

```sh
sbx projects list                    # list every runtime tree with its state and size
sbx projects list --json             # the same, as JSON
sbx projects show 1a2b3c4d5e6f7a8b   # one tree's realized detail (store roots, tools, size)

sbx projects rm 1a2b3c4d5e6f7a8b     # remove one named tree now
sbx projects rm 1a2b… --dry-run      # preview it first

sbx projects rm --dead               # preview the trees whose project is gone
sbx projects rm --dead --yes         # reap them
sbx projects rm --dead --yes --gc    # + collect the freed shared-store closures
```

A removal that could not finish names what stopped it and exits 1. What still has its own name in
the tree is whole, and [the rest](gc#unfinished-removals) goes with the next removal or launch.

The next launch in a removed tree's project sets it up again: its store is seeded from the shared
one, and what was built into it is built again. What its homes held does not come back. The tree
keeps the project's own home, and the home of each app launched there with
`home_scope = "project"`: their caches, their settings, and the logins they keep.

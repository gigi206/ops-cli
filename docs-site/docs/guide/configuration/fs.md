---
sidebar_label: "[fs]"
description: "Closing a project path off inside the cage: the one table whose masks apply from an untrusted source, because they only take away."
---

# `[fs]`: closing project paths off inside the cage

A project usually holds a few files the agent working in it has no business reading: a
`.env`, a private key, a certificate, a token. Moving them out of the tree is one answer,
but often they belong exactly where they are: the build reads them, git tracks the
directory, a colleague's checkout expects them. `[fs]` is the other answer. It closes a
path **inside the cage** and leaves the file untouched on your disk.

```toml
[fs]
deny     = ["prod.key", "certs/*.pem", "secrets/"]
readonly = ["Cargo.lock", "docs/generated/"]
```

What the cage sees:

```
$ ls -l
----------  0  prod.key         # the name is still there
-rw-rw-r--  5  Cargo.lock
$ cat prod.key
cat: prod.key: Permission denied
$ ls secrets/
                                # empty, whatever is really in it
$ echo x >> Cargo.lock
sh: Cargo.lock: Read-only file system
```

The name stays visible on purpose. Removing it would change the shape of the project the
agent is working in, and a tool that expects the file to exist would fail in a way nobody
can read. Only the *content* is closed.

`[fs]` is the one table whose **masks** are honored from any source, an untrusted project
included. Every other security field can grant something, so an untrusted project may not
set it; a mask here can only take access away from the cage the project itself declares,
and there is no syntax for reopening anything. Layers **union**: a project adds to what the
global config closed, an app adds to what the project closed, and no layer can undo one
below it.

Two keys are the exception, and they are gated like any other security field, because each
widens what the cage may do. `scan_max_kb` (see [`scan`](#scan-closing-a-file-by-what-it-holds))
is a ceiling on how much of a file is *read*, not a mask, so lowering it closes fewer files.
`git_writable` (see [below](#read-only-without-an-entry-the-project-config-and-git)) lifts the
read-only default on `.git/hooks/` and `.git/config`. An untrusted project setting either,
whether on the project itself or on an app it declares, is refused and told so; the masks and
scan patterns it listed still apply.

See also: [Declared operations](../tasks/) · [`binds`](binds) · [The trust gate](../concepts/trust) · [Enforcement stack](../concepts/enforcement)

## `deny` and `readonly`

| | What the cage sees | What it is for |
|---|---|---|
| `deny` on a file | the name, and `EACCES` on open. `stat` reports size 0 and mode 000 | a key, a token, a `.env` |
| `deny` on a directory | an empty directory; everything inside is `ENOENT` | a whole `secrets/` tree |
| `readonly` | the real content, and `EROFS` on write | a lockfile, a generated file |

Both work by mounting over the path inside the cage. Your file is never modified, moved or
copied, and the rest of the project stays writable. Removing a masked path from inside the
cage fails with `EBUSY` (it is a mount point), and hard-linking around one fails with
`EXDEV` (the link would cross the mask's own mount boundary), so in-cage code cannot take a
mask apart. Neither can it unmount one: `umount2`, `mount` and `unshare` are refused by the
[mandatory seccomp filter](seccomp), and the cage holds no capability in its user namespace.

Nor can it move a mask by moving a directory above it. Every directory between the project
root and a masked path is held in place the same way, so the path a mask was placed on names
the file it protects for the whole session, for your own tools afterwards, and at the next
launch, which resolves `[fs]` again by that path. The directories stay writable inside;
renaming or removing one of them fails with `EBUSY`, and a `rename` across one's boundary fails
with `EXDEV`, which `mv` answers by copying instead. Each held directory is a mount, and counts
toward the same ceiling as the masks. The directories above the project are held too when a
read-write [bind](binds#layering-with-the-structural-mounts) contains it, outside that ceiling. This holds when you launch from your home as well, where
`sbx` [pins its own directories](../concepts/security-model#the-control-plane-is-pinned) under
`.config` and `.local`: those pins are laid around the masks, never over them.

### When your side replaces a masked file

Many programs write a file by putting a new one in its place, your git among them: `git config`,
`git remote add` and `git push -u` all replace `.git/config`. The kernel then takes the mask off, in
the cage, along with the file it was on. It does so for whatever you replace, rename or remove from
outside the cage, a directory included.

`sbx` watches for this for as long as the cage runs, and puts the mask back on what the path names
now, usually well under a millisecond later. For what you replace as the session starts, that is
once the watch has reached the cage, a moment after its command begins. A file you remove is masked
again when one of that name returns. So what you write to a masked path during a session is masked
as well, with one limit: a program in the cage that tries the path over and over can open it in
between, and keeps what it opened. Once the cage has exited, `sbx` names each file that was
replaced, so that you can decide:

- for `deny`, whether what it holds may have been read;
- for `readonly`, and for the files `sbx` [holds without an
  entry](#read-only-without-an-entry-the-project-config-and-git), whether it holds what you wrote.
  `sbx` says how many lines it did not have at launch and which keys those set, never their values,
  and does not name a file that holds what it held then, nor one that holds what you approved with
  [`sbx trust`](../concepts/trust), as `.sbx.toml` does after a rule you save during the session.
  Look at the file before your own tools read it: a program the cage named in `.git/config` runs on
  your host at your next git command.

A detached session writes this to its log. A session whose `sbx` is killed first, or ended along with
its terminal, cannot write it at all. [`sbx session stop`](../cli/session#stop) leaves it the time to.

A `readonly` path you replace with a symbolic link is not protected again, and is named with the
reason. A [task](../tasks)'s own cage has the masks of the denied paths there are as it starts, and
keeps those until it ends: a denied file you replace while a task runs is open to that task, and so
is one that comes back after the task started without it.

This takes Linux 5.12 or later, and a bubblewrap that is not setuid. Without them a file you replace
is open to the cage from then on, and the end of every session with a mask says so, unless it ended
within a couple of seconds.

It also takes inotify watches, which the kernel counts for all your programs together
(`fs.inotify.max_user_watches`, `fs.inotify.max_user_instances`). When none is left, `sbx` looks at
the masked paths five times a second in place of being told, and the end of the session says so: a
file you removed and made again can stay open to the cage for that long.

### Links

A **symbolic link** is the exception to all of this. An entry that names one, or a path through one,
masks what the link leads to, and nothing holds the link itself: the cage can put another file in
its place. The launch warns about each such entry, and names the path the link leads to:

- For `deny`, that path stays closed for the session, and the next launch would close the
  replacement and leave it open. Add the path to `deny` as well, and it is closed whatever becomes
  of the link. The name the link has can still be given to another file, which your own tools would
  read.
- For `readonly`, your own tools and the next launch would read the replacement under that name.
  Put the file itself there instead of a link.

A link inside a directory that an entry closes or protects cannot be replaced, and earns no warning.

### Entries that overlap

An entry inside a denied **directory** is dropped, with a warning: the directory is already empty
inside the cage, so there is nothing left for a second mask to cover. This includes a `readonly`
entry, since `deny` closing a path outright beats `readonly` protecting it.

The other direction works and is a real policy: `readonly = ["config/"]` alongside
`deny = ["config/prod.key"]` leaves the directory readable, refuses every write in it, and closes
the one file inside it that the cage may not read.

Be careful pointing `readonly` at `.git/` itself, though: git needs to write `.git/index.lock` to
commit, so `readonly = [".git/"]` leaves `git log`, `git status` and `git diff` working while making
every `git add` and `git commit` fail. The two files that matter, `.git/config` and `.git/hooks/`,
are already read-only [without an entry](#read-only-without-an-entry-the-project-config-and-git).

### Read-only without an entry: the project config and git

One protection needs no `[fs]` line. When the project has a `.sbx.toml`, it is read-only in
every agent cage, and so is each [mise file the trust gate hashes](../concepts/trust) beside
it (`mise.toml`, `.mise.toml`, `.tool-versions` and the rest) that is present at launch. The
effect is exactly a `readonly` entry: the real content, `EROFS` on write, `EBUSY` on removal
or rename.

These are the files that govern the cage, sitting in a tree the cage can write. A write to
one does not grant anything by itself, since the trust gate drops a changed file's security
fields, but it asks you to re-approve, and a re-approval made to silence a warning is how an
addition you never wrote gets granted. Refusing the write takes that step away from the
agent. A file the cage *creates* cannot be protected this way (a mount needs something to
land on), which is why [`sbx trust`](../cli/trust) shows the diff of what it approves.

Without a `.sbx.toml`, sbx honors no mise file, so nothing is protected and a project that
only uses mise keeps writing its own config. The verbs that edit `.sbx.toml` for you
(`sbx net allow`, `sbx config set`, …) run on the host and are unaffected; a cage already
running keeps seeing the contents it started with.

The same holds, with or without a `.sbx.toml`, for **`.git/hooks/` and `.git/config`** when the
project's `.git` is a directory. A hook, or a key of the config that names a program
(`core.hooksPath`, `core.fsmonitor`, `core.pager`, a filter, an alias), runs on the host at
your next git command, outside any cage: it is the sharpest of the carriers in [where the
protection stops](../concepts/security-model#where-the-protection-stops). The hooks
*directory* is protected, so a hook created halfway through the session is refused too.

The hooks directory is the one git will run hooks from: `.git/hooks`, and also the directory
`core.hooksPath` names when the cage writes it, in the project or in a read-write bind ([where
the cage writes](#where-the-cage-writes)). husky, for one, points it at `.husky/_`, a
directory git ignores, where a rewritten hook would not even show in `git status`. A relative
value is resolved against the top of the work tree git runs in, so each work tree of the
repository has its own, and each one the cage writes is held ([other work
trees](#where-the-cage-writes)). The value
is read from your host's own `git` at launch, so an include file or your global config counts;
a directory the cage does not write is left alone, and with no `git` on the host there is
nothing to ask and no hook to run. Each value an included file sets is held beside the one in
force, whether or not the condition of its `includeIf` holds today, since the cage could check
out the branch that has your `git` run hooks from there; and so is a value marked
`:(optional)`, which counts for `git` as soon as the directory exists. While that directory is
absent your `git` runs the hooks in `.git/hooks`, and creating it to hold it would silence them, so
a launch that finds one there **refuses** instead: create the directory with the hooks you want, or
remove the setting. A launch asks your `git` a few questions about each
repository it protects, the project's and each submodule's. One left without an answer for
10 seconds stops git and **refuses** the launch, naming the question, since a FIFO among the
files the configuration includes, which the cage can plant in a repository it made, would hold
git for good, and a slow file system holds it too. While your `git` answers, the launch goes
on, waiting 60 seconds at most for all the answers together: past that it **refuses** too,
saying that git was slow rather than held. A question your `git`
cannot answer **refuses** the launch as well, naming it: a configuration file it cannot
parse, a `~user/` path naming no user, or a `git` older than 2.18, which lacks the `--type`
option some of the questions use. A hooks directory that does not exist yet is **created
empty at launch** and then protected, which is what `git init` makes: otherwise the cage could
create it and fill it. It is made one component at a time, and a symbolic link found on the
way refuses the launch rather than being followed. A `core.hooksPath` that names a **file**
the cage writes refuses the launch instead: the file runs no hook, but the cage could replace
it with a directory of hooks, and sbx cannot hold a directory in place of a file. One that names
the top of the project itself, or of a read-write bind, cannot be held without making the whole tree
read-only: sbx warns, and those hooks stay writable to the cage.

A file the configuration **includes** is configuration too: an `include.path` or
`includeIf.<condition>.path` that names a file the cage writes (from `.git/config`, from your
global config, or from an included file) makes that file read-only as well, whether or not the
condition holds today, and so are the files it includes in turn, at every level git follows:
the cage writes `HEAD`, so it decides an `onbranch:` condition. The list is the one your host's
`git` reports, paths read as it reads them (`~/`, `~user/`, `%(prefix)/`; it takes an
`:(optional)` there for a part of the name). An include that names
such a file that does not exist **refuses the launch**, naming the file: the cage could create
it and git would read it, and sbx does not write a configuration file into your tree. Create
it (empty is enough), remove the include, or set `git_writable`. One that names a directory the cage
writes refuses too, since the cage could put a file in its place. sbx follows no more than 256
included files, those of your global config and of every repository it protects counted once
each, whether or not the cage writes them, and **refuses the launch** past that, naming the first
one: a project handed over could otherwise include thousands, each a question to your `git`. The
different `core.hooksPath` values the included files set are held to 256 for each repository in the
same way. Resolving the paths your `git` reads for the project, those settings, its submodules and
its worktrees, is bounded as a whole too, whether or not anything is there: every directory and link
on the way counts, and more for a long path. Thousands of ordinary paths stay well within it; past
it the launch is refused, naming the path it stopped at. sbx reads no more than 1 MiB of any one
answer of your `git`, and refuses a longer one.

A repository with no `config` of its own, where the cage writes, refuses the launch the way an
include that does not exist does: git reads one whenever it is there, and there is nothing to
hold until it is.

A git directory the cage writes that your `git` does **not read as a repository** refuses the
launch too: a `HEAD` it cannot parse, no `objects` or `refs`, or an extension your `git` does
not know. Asked about such a directory, git answers from your global config alone, as if the
repository set nothing, so `core.hooksPath` and the includes it names would go unprotected; and
`.git/HEAD` is the cage's to write, so one session could leave the next one in that state and
mend it from inside. Repair the repository or move it aside, or set `git_writable`.

A configuration your `git` cannot read refuses the launch under its own cause, whether or not
the cage writes the repository: a global or system file, the repository's own `config`, or a
file they include, that it cannot parse. git then fails every question about the repository,
so what it would read there is not known. `git config --list --show-origin`, run in the
project, names the file to fix.

The files git reads **beside** `.git/config` are configuration as well.
`.git/config.worktree` is read-only whenever it is there. git reads it when `.git/config`
sets `extensions.worktreeConfig` (git honors that setting from `.git/config` alone, not from
your global config or an included file), and then an absent one refuses the launch the way a
missing include does. Each linked worktree's own `config.worktree`, `commondir` and `gitdir`,
under `.git/worktrees/`, are read-only too, so `git worktree remove`, `prune`, `move` and
`repair` cannot change, from inside the cage, a worktree that existed at launch: run them on the
host. A worktree's `commondir` names the repository whose configuration and hooks your git reads
in that worktree, so one that names any other directory than the repository holding it, or a
missing one, which has git read the worktree's own directory as a repository the cage could
fill, refuses the launch where the cage writes it. A
symbolic link at any of these paths, or in place of `.git/worktrees`, refuses the launch,
since the cage could point it elsewhere during the session.

A **`.git/commondir`** in the project's own `.git` refuses the launch, naming it. git writes
that file only for a linked worktree; in a main repository it makes your git read its
configuration from the directory it names instead of `.git/config`. Nothing can hold its
place while it is absent, since git refuses to run with an empty file or a directory there,
so a cage could create one during a session. sbx therefore looks again once the cage has
exited, and names a `.git/commondir`, a `config.worktree`, a submodule's repository or a
worktree that appeared during the session, or a link where the launch refuses one, before your
own git reads them; the next launch
refuses on a `.git/commondir` too. Check what it names and remove it. To be there when the
cage exits, sbx stays its parent whenever `.git` is protected, and whenever the project's root
holds no repository or one sbx does not hold (both below), which the default network posture
already does. The cages of `sbx upgrade` are looked at the same way. A detached session writes the
warning to its log, and a session whose `sbx` is killed first, or ended along with its terminal,
cannot write it at all: the next launch is then what catches a `.git/commondir`.

Your git reads `.git` only while it recognizes it, and `.git/HEAD` is the cage's to write. With
that file broken, git reads the project's root itself when it has the shape of a git directory: a
`HEAD` with `objects` and `refs`, or with a `commondir`. What `.git` protects is then not what your
git reads. sbx names that shape **beside a `.git`** once the cage has exited, at the root, in a
repository below it and in another checkout held in a read-write bind, whether or not `.git` is
mended by then, and a launch that finds it at the root warns.

:::warning Your git while a cage runs

All of this is named once the cage has **exited**. While it runs, a git command on your side, a
`git status` included, can already read what the cage put there, a `.git/commondir`, a repository
beside `.git` or a submodule added to the index, and run the program its configuration names. An
editor or a shell prompt that asks git for the state of the project does the same without you. In
a project where a cage you do not trust is running, ask git from a cage: `sbx run -- git status`.

:::

A project with **no repository at its root**, a directory of a larger repository or a tree not
yet under version control, has no git file for sbx to hold, and the cage can make it one: a
`.git`, or the `HEAD`, `objects` and `refs` of a bare repository, or a `HEAD` beside a
`commondir` naming the directory git reads the rest from. A git command you run in that
directory then reads the repository the cage made, its configuration and its hooks, instead of
the one above it, and `git init` there keeps the configuration it finds. sbx names such a
repository once the cage has exited, as it names a `.git/commondir`; nothing refuses the next
launch, since a repository you create there yourself looks the same. Run sbx from the root of
the repository to have its files held.

A project whose **root is itself a git directory**, a bare repository or the inside of a `.git`,
is not held either. sbx goes by the shape, a `HEAD` beside `objects` and `refs` or beside a
`commondir`, which a directory your git does not read as a repository can have too, so it
neither refuses the launch nor creates anything there: it warns, and once the cage has exited it
names the `config`, `config.worktree`, `commondir`, hooks, and todo list or merge strategy of a
stopped operation that changed during the session, and a `.git` the cage left there, which your
git would read first. A file the cage removed or moved away is not named. To have a bare repository's files held, run sbx from a work tree of it
(`git worktree add`), or name them yourself:

```toml
[fs]
readonly = ["config", "hooks/"]
```

Both must exist, and then the warning is not printed. A directory `core.hooksPath` names inside
the repository needs an entry of its own.

The same holds, in any project, for a **repository below the root** that is no submodule: one
the cage leaves in a subdirectory, a `.git` or a bare repository (the directory a `commondir`
names is compared with it), and one already there that the
index does not name, an ignored clone or an untracked one. A git command run from inside that
subdirectory reads it, and sbx holds none of its files: that would take a few mounts per
repository at every launch, and a launch from a directory holding many repositories would reach
the mount ceiling. Once the cage has exited, sbx walks the project
instead and names each such repository whose configuration, `config.worktree`, `commondir`,
hooks directory or hooks, or the todo list or merge strategy of a stopped operation changed
during the session, or that appeared then, and a `.git` file that was repointed. It compares ctimes, which the cage cannot
set back, against a file it created at the project's root at launch, so the time is the file
system's own, a network server's included. Working in such a repository, committing or running
`git status` there, changes none of these and is not named. What a repository's configuration
names elsewhere, an included file or a `core.hooksPath` outside its git directory, is not
followed.

A repository moved as it is keeps its files' ctimes, so sbx walks the project at launch too,
before the cage runs, and notes which files, by device and inode, git reads in each repository
there. The end of the session names a repository that is not the one it found at that path: one
moved there by its `.git` or with a directory above it, one put in the place of another, a
directory that lacked only a `HEAD` and was given one, or a stopped rebase moved into a
repository that was there. A directory you had renamed during the session is named the same way
when it holds a repository; one moved out of the project, or removed, is not. The walk at
launch lasts 500 milliseconds at most. A repository it did not reach, as from a home directory, in
a directory it could not list or in a cache it had no time to finish, is judged by ctimes alone,
and the end of the session says that it had not looked at it.

A `commondir` there that sbx cannot read, one past 1 MiB for instance, is named at the end of
every session, since it hides which directory git reads.

The walk goes below a bare repository too, and stops at a `.git`. It ends after 250,000
directories or 3 seconds, and says so: a launch from your home directory reaches that bound. It
says as well when it could not list a directory whose permissions the cage took away. An empty
`.git` file, which git refuses to run beside, is not named.

A directory tagged as a cache, by the `CACHEDIR.TAG` of the Cache Directory Tagging convention
(cargo's `target/`, a virtual environment uv made, pytest's and ruff's caches), is walked after all
the others, so that a large one keeps no repository among your sources from being found, and for
100 milliseconds at most at launch. The end of the session names a cache it had no time to finish,
where a repository the cage planted may not be named. A tag the cage writes during the session, or
moves in with the directory it tags, is not honored.

For a bare repository, your own git can refuse it outright:
`git config --global safe.bareRepository explicit` has git read a bare repository only when
named with `--git-dir`, which the cage cannot turn off from the repository's configuration,
while submodules and worktrees keep working. That covers one beside a `.git` too, during the session
as after it; it does not cover a `.git/commondir` or a submodule added to the index.

A **symbolic link** on the way to any of these refuses the launch, naming the link, wherever it
leads: `.git` itself, `.git/hooks`, `.git/config`, a directory above the one `core.hooksPath`
names, a directory on the way to a file git includes, or one on the way to what a file git
reads a repository's place from names: the `gitdir:` of a `.git` file, a linked worktree's
`commondir` and its `gitdir`. sbx protects each of these paths by laying a read-only mount on
what it resolves to at launch, and a link where the cage writes, in the project or in a
read-write bind, is a name the cage could point elsewhere during the session, after which your
git would read what the link names instead. The refusal names a form sbx holds in place: for a
linked worktree's `commondir` and for the `.git` file of another worktree, the value git writes
there, `../..` and `gitdir:` followed by the worktree's directory under `.git/worktrees`.
For a hooks directory kept in the tree, remove the `.git/hooks` link and
point `core.hooksPath` at the directory (`git config core.hooksPath .githooks`). For a
configuration file kept in the tree, give the repository a `.git/config` of its own that
includes it (`git config include.path ../repo.gitconfig`). `git_writable` lifts this along
with the rest.

A path that **climbs with `..`** out of a directory it names where the cage writes refuses the
launch the same way: `core.hooksPath = a/../hooks`, a file git includes by such a path, or such a
path in a file git reads a repository's place from, the `gitdir:` of a `.git` file (the
project's, a submodule's or a worktree's) and a linked worktree's `commondir` and `gitdir`.
Nothing holds `a` in place, so the cage could replace it with a link during the session and move
where your git resolves the path. A `..` out of the directory the value is read against is not
judged: the top of the working tree for `core.hooksPath`, the directory of the file that holds
an include or a path, as in the `../repo.gitconfig` above and in each relative path git writes in
those files itself.

sbx reads each of those three files the way git does, blank lines after the path included, and
spaces and tabs in a `gitdir`, up to 1 MiB, git's own bound for a `.git` file. Where the cage
writes, a larger one **refuses the launch**, as does one whose path is longer than the kernel
resolves: git sets no bound for a `commondir` or a `gitdir` and would still read what sbx left
unprotected.

A **submodule** is a repository of its own that your git reads too: a `git status` in the
superproject reads the configuration of every submodule the index names, whether or not
`.gitmodules` lists it, and of that submodule's own submodules. So each one is protected the way
the project's repository is, its configuration, its hooks directory and the files that
configuration includes, and the `.git` file in its directory that points at it is read-only
as well. That covers a submodule's repository under `.git/modules/`, one in a read-write bind,
and a repository embedded in the tree and added to the index. The submodules are found in the
index, which sbx reads itself, a split index together with the shared index it names. An
index it cannot read in full refuses the launch, whether or not the repository shows
submodules, since a gitlink needs no `.gitmodules`: one past its size bound of 64 MiB, some
650,000 tracked files, which your git still reads, one whose paths together spell more than
sixteen times its size or one of them more than 4096 bytes, which a version-4 index the cage
writes can do in a few MiB, or a split index whose shared index is missing. A sparse index
refuses too, since a directory it keeps in place of its files can hide a submodule: if you turned
it on yourself, `git sparse-checkout reapply --no-sparse-index` writes it in full, and the sparse
checkout stays. So does an index the cage wrote for your git to read other entries from than those that follow one
another in it, or a submodule named by a path git never writes, absolute or with a `..`. So does
a link where a submodule's `.git` is looked for, or anything there that is neither a directory nor a
file, which the cage could replace with a repository. Holding a submodule's configuration costs what holding `.git/config` costs:
`git submodule update` rewrites the submodule's configuration every time it runs and is
refused, as are `git submodule sync`, `git config` and `git remote add` inside a submodule, and
`git mv` or `git rm` of a submodule's directory, which is held in place. The commits, branches
and checkouts inside a submodule work, and `git submodule foreach -q 'git checkout -q $sha1'`
puts each submodule on the commit the superproject records, which is what `update` does.

The directory git keeps submodules' repositories in, **`.git/modules/`**, is read-only as a
whole, and sbx creates it empty when it is absent so it can hold it. `git submodule update
--init` reuses a repository it finds there rather than cloning one, so a repository the cage
left under the name of a submodule nobody initialized, or in place of one put away with
`git submodule deinit`, would run its configuration and its hooks at your next git command in
that submodule. The repository of each submodule initialized at launch is writable again inside
it, its configuration and hooks excepted, so the cage keeps committing in it; initializing one
from the cage was already refused, since it writes `.git/config`. The same holds for the
`modules` directory of each submodule's repository and of each worktree.

Each submodule adds a few mounts to the ceiling `[fs]` counts, so a superproject with many of
them can reach it; the refusal says so. sbx also looks at no more than 256 submodules whose
directory holds a `.git`, nested ones included, and refuses the launch past that, even where a
directory `[fs]` closes already covers their files and they cost no mount, and it refuses a
submodule nested eight deep. Finding them costs a look at every submodule the indexes name, checked
out or not, and past 20,000 of those, all the indexes counted together, the launch is refused as
well. What no mount can hold is a repository that appears during the session in a gitlink's
directory: one the cage creates there, or adds to the index, is read by your next `git status` in
the superproject. sbx names it once the cage has exited, as it names a `.git/commondir`, and so does
an index the cage leaves in a form sbx cannot read in full, since the repositories it names can then
not be listed; the next launch refuses on that index.

A **rebase that stopped**, on a conflict or an `edit`, keeps the commands it has left in
`.git/rebase-merge/git-rebase-todo`, and `git rebase --continue` runs each `exec` line there in
a shell, on the host when you continue it there. git rewrites that list at each step of a
rebase run in the cage, so it stays writable. sbx names instead the `exec` lines written in it
during the session once the cage has exited, and every launch warns while it holds any, in the
project's repository, its worktrees and its submodules. Of a list that held more than 1,000
different ones at launch, sbx says that it changed and not which lines are new. Check them with
`git rebase --edit-todo` before you continue such a rebase outside the cage. A cherry-pick or a
revert that stops keeps a list of its own, where git refuses any command but its own.

A rebase and a cherry-pick also keep the **merge strategy** they were started with, in
`.git/rebase-merge/strategy` or `.git/sequencer/opts`, and continuing one runs the program
`git-merge-<strategy>` for one git does not have, a name with a `/` leading to a file of your work
tree. sbx names a strategy that is not one of git's the same way: at launch while it is there, and
once the cage has exited when it was written during the session.

**What this does not close: a remote your configuration does not define.** For a remote with no
`remote.<name>.url`, git reads the address from `.git/remotes/<name>` or `.git/branches/<name>`,
with a warning that it is to stop doing so, and a command that names no remote asks for `origin`
the same way. The cage can write both directories, and sbx neither holds them nor names what was
left there. An address the configuration gives wins, and the configuration is held: define there
each remote you use.

**What this does not close: the hooks a project already has run its code.** The protection
closes the hooks git would run without a trace: an untracked script in the hooks directory, a
configuration key that names a program. It cannot close the hooks a project already uses,
because they run the project's own code: husky's `.husky/pre-commit` running `npm test`, a
pre-commit `repo: local` entry, a lefthook `run:` line, lint-staged and a linter's JavaScript
configuration, a test suite's `conftest.py`. The agent writes that code as part of its work,
and the hook runs it on the host at your next `git commit`, and `post-checkout` or
`post-merge` at your next `git switch` or `git pull`. It is the same carrier as `npm install`
or `make` in [where the protection stops](../concepts/security-model#where-the-protection-stops),
and no mount can close it without closing the work. What keeps those hooks off the host is
how you run git on the agent's work:

| How git runs on the agent's work | Hooks that run |
|---|---|
| `git commit --no-verify`, on the host | `post-commit` still runs: not enough |
| `git -c core.hooksPath=/dev/null commit`, on the host (the same `-c` before `switch`, `pull`, `merge`) | none |
| `sbx run -- git commit …` | all of them, inside a cage |

A commit from a cage works with `.git` protected. The cage's git needs an identity, which
`git config --global user.name …` inside the cage records in the cage's own home.

Everyday git keeps working: `status`, `add`, `commit`, `switch`, `stash`, `tag`, `fetch`,
`pull` and `push` with their arguments, and a worktree created inside the cage. What writes
the config is refused: `git remote add`, `git config user.*`, and the upstream a
`push -u` (or `switch` to a remote branch) records. The push itself succeeds, and git
prints `could not write config file .git/config`. So that a bare `git push` still works
without that upstream, sbx gives the cage's git `push.autoSetupRemote=true` through the
environment (`GIT_CONFIG_COUNT`, after any pair a trusted `[env]` passes, and never over a
value it sets for that key): a branch is pushed to its namesake, and nothing is written to
the repository. A bare `git pull` still asks for the remote and branch
(`git pull origin <branch>`). Installing a hook from inside the cage (husky,
`pre-commit install`, `lefthook install`) is refused. So is `git submodule absorbgitdirs`,
with nothing changed: it moves a submodule's repository into `.git`, which is held in place so
that `.git/config` and `.git/hooks/` keep naming the protected ones.

A project that needs those opens them from a trusted layer:

```toml
[fs]
git_writable = true
```

`sbx config set fs.git_writable true`, run in the project, writes that line into its
`.sbx.toml`, and `--global` writes it into the global config instead. Each refusal about git's
files ends by naming that command.

It is the one key in `[fs]` that opens rather than closes, so it is honored only from a
trusted project (where it appears in the diff [`sbx trust`](../cli/trust) shows), from the
global config, or from an app profile; from an untrusted project it is dropped with a warning.
A layer above decides in either direction: `git_writable = false` in a trusted project
restores the protection the global config lifted. A `.git` that is a **file** (a linked
worktree, or a submodule opened on its own) is read-only itself, and the repository it names is
protected like a `.git` directory wherever the cage writes it: the directory a relative
`core.hooksPath` names in the project, and, when a read-write bind carries the main repository,
its configuration, its hooks, the worktree's own files and the repository's other work trees
([where the cage writes](#where-the-cage-writes)). Where no bind shows the repository, git
inside the cage finds none and nothing it does is lost. A `.git` file that names a repository
inside the project refuses the launch, a layout sbx does not hold: move the repository into
`.git` in place of the file. So does a `commondir` in the repository it names that git would
not have written: git writes one only in `.git/worktrees/<name>/`, naming the repository that
holds it, and any other would have your git read its configuration from elsewhere.

[`sbx test fs`](#seeing-what-is-closed) reports all of these as `READ-ONLY`, protected by sbx
itself, and [`sbx config show`](../cli/config) prints `fs git: writable` when a layer lifted
the git pair.

### Where the cage writes

The cage writes more than the project. Each read-write [bind](binds) is written at its own
path, so what your git reads there is held as it is in the project: the directory
`core.hooksPath` names in a bind, a file git includes from one, and a submodule's repository
there are read-only in the cage, and a symbolic link in the bind on the way to one refuses the
launch. The directories between the bind and each of them are held in place, so the cage can no
longer rename or remove them (`EBUSY`). The rest of a read-write bind stays writable, since that
is what the bind grants, another repository in it included. A read-only bind is not written,
nor is a read-only bind of a directory inside a read-write one listed after it, and nothing is
added there.

A **linked worktree** is the common case: to let git work inside the cage, bind its main
repository read-write. Its `.git/config` and `.git/hooks/`, and the worktree's `commondir` and
`config.worktree` under `.git/worktrees/`, are then read-only in the cage, while commits,
branches, checkouts and `git worktree list` work, and a bare `git push` pushes a branch to its
namesake as it does in a `.git` directory.

The repository's **other work trees** are held where the cage writes them, since your git runs
in each: the main checkout, and every linked worktree `git worktree list` shows, one kept inside
the project as much as one in a read-write bind. Each keeps read-only
what git reads for it alone: the directory a relative `core.hooksPath` names in it, its `.git`
file, the file its own `config.worktree` includes, and the repositories of the submodules its
index names. A worktree whose `.git` does not name back the entry under `.git/worktrees/` that
lists it refuses the launch, naming both. If the path is still that worktree, `git worktree
repair <path>` points its `.git` back, and also writes into the repository a wrong file names,
so check that one first; if it is no longer that worktree (a clone made at the same path, say),
remove the entry, which `git worktree prune` keeps while the path exists. A bare repository has
no checkout, and git resolves a relative `core.hooksPath` against the repository itself when you
run git there (`git -C repo.git`), so that directory is held inside it, created empty when it is
absent. A worktree added during the session holds what the cage wrote, its `.git` file included,
so sbx names it once the cage has exited: check it before running git there. Each worktree held
this way adds a few mounts to the ceiling `[fs]` counts ([prefer a
directory](#prefer-a-directory)), so a repository with many of them can reach it; the warning
and the refusal say so, and removing the worktrees you no longer use lowers it.

A worktree you **moved by hand** is not where git lists it, and sbx protects it nowhere, though
git still works in it. The launch warns when the listing names a place with no worktree: `git
worktree repair <new path>` has git list one that was moved, and `git worktree prune` drops one
that is gone (run `git worktree unlock` first if it is locked).

What sbx cannot find is a work tree git records nowhere: the checkout of a repository made with
`--separate-git-dir`, which git lists as the repository itself, and the top of a work tree that
`core.worktree` moves, where git then resolves a relative `core.hooksPath`. Nor does it hold the
directory a bare repository resolves a relative `core.hooksPath` against when git runs there with
`--git-dir` from another directory, which is that other directory.

A read-write bind that holds your **global git configuration** (`~/.gitconfig`,
`~/.config/git/config`, or the file `GIT_CONFIG_GLOBAL` names), such as a bind of your whole
home, is the exception. The cage can name a program there that your git runs in every
repository, this project included, so holding git's other files in that bind would protect
nothing: none is held there, nothing it names refuses the launch, and the launch warns, naming
the bind and the file. Bind a narrower directory, or that one read-only, to keep them held.

A global git configuration inside the project, which a launch in your home or a
`GIT_CONFIG_GLOBAL` naming a project file makes, is held instead: it is read-only in the cage,
like `.git/config`. git reads a relative `GIT_CONFIG_GLOBAL` from the top of the work tree it
runs in, so for this project that is a file of the project. One reached through a symbolic link
in the project refuses the launch, wherever the link points, as an include does: the cage could
point it elsewhere. One that is absent there is not created: the launch warns that the cage
could create it, and pointing `GIT_CONFIG_GLOBAL` outside the project closes it.

sbx's own data directory is written too, under other names: the cage's home at
`/home/sandbox`, its store at `/nix` and the install pools all live in it. A read-only mount at
the host path would hold nothing there, so a hooks directory, an included file or a repository
your git reads in it refuses the launch, naming it.

[`sbx test fs`](#seeing-what-is-closed) answers for a path in a read-write bind as it does for
one in the project.

## The grammar

Each entry is a path **relative to the project root**:

| Entry | Matches |
|---|---|
| `prod.key` | that file |
| `config/prod.key` | that file |
| `secrets/` | that directory, and everything in it |
| `certs/*.pem` | the `.pem` files directly in `certs/` |
| `*.key` | the `.key` files at the project root |

The rules, and why each one is there:

- **A wildcard may appear only in the last component.** `certs/*.pem` is fine, `*/prod.key`
  is not. Every component above the last being a literal name is what lets a match read one
  directory instead of walking the project.
- **The wildcards are `*`, `?` and `[...]`.** `?` is one byte, and `[...]` one of a set, with ranges
  (`[a-z]`), negated by a leading `!` or `^`. A `]` written first in the set, or a `-` first or
  last, is one of its bytes. A name that really holds a bracket is therefore read as a set:
  `[id].key` names `i.key` and `d.key`. Write `[[]id].key` for the file `[id].key`, and close a
  directory above it when the bracket is in a directory's name.
- **`**` is refused.** A recursive match walks the whole tree: on a large repository that is
  9 to 23 seconds of launch time, against hundredths of a second for an anchored pattern.
  Name the directory instead, which is also the stronger answer (see below).
- **An absolute path is refused.** What the cage sees of the host outside the project is
  [`binds`](binds), a trusted field with its own gate. An `[fs]` mask is honored from any source, so
  letting it name a path outside the project would make it a second way to reach one.
- **A `..` component is refused.**
- **An entry that resolves outside the project through a symlink is warned about, not
  refused.** The launch goes on and that path stays open to the cage, so read the warning and
  fix the entry.
- **A control character, or a character that reorders a line, is refused.** An entry is printed
  back by `sbx config show` and by the launch warnings, and such a character there rewrites what
  the terminal shows: a newline forges a line, an escape sequence erases one, and a right-to-left
  override lays the entry out as another path.
- **A trailing `/` means "this is a directory"**, and an entry that ends in one but names a
  file closes nothing. It is warned about in the same way, and the file stays open until the
  entry drops its `/`.
- **An entry matching nothing is a warning**, never a failed launch: a profile may name a
  file only some checkouts carry. As with every warning about an entry, the launch names the first
  five it is true of and counts the others.
- **An entry that cannot be looked at stops the launch**, which is a different answer from
  matching nothing. The cage runs as your own uid and holds the project writable, so it can
  close a directory of its own and have the next launch read its masked path as absent: the
  entry would match nothing, the warning would read like a stale config line, no mount would
  be laid, and the session after that could put the mode back and read the file. So "not
  there" is the only error that warns. Every other one refuses, whether it came from the
  entry itself, from listing the directory a pattern sits in, or from following a link.
- **A `*` also matches a name starting with a dot**, unlike a shell glob. `secrets/*` covers
  `secrets/.env`. The difference is deliberate: for a mask, covering more is the safe direction.

A refused entry **stops the launch**, naming it: left out, it would leave the path open.
`sbx config show` still lists the entries beside it and names the refused one. An entry an
app declares stops that app's launch alone.

So does a key `[fs]` does not know, such as a misspelled `denny`. Elsewhere in a config an
unknown key is named and ignored, or costs the [`[secret]`](secret) entry it is in, so that a
file written for a newer sbx still loads; here the table only closes paths, and whatever the
key meant is a restriction this sbx cannot apply.

The config verbs refuse to write either one: `sbx config add fs.deny /etc/shadow` and
`sbx config set fs.denny '[".env"]'` name what is wrong and leave the file as it was. In a file
that already holds one, edited by hand, they refuse every edit that repairs nothing: the entry
is repaired with `sbx config rm`, or a `set` of the whole list, the key with
`sbx config unset fs.denny`. A file that holds several is repaired one at a time, in any order,
and each repair names what is left. `sbx config edit` stays open either way, and the refusal
names both commands for the file it was given, `-g` or `-c <file>` included. Once the editor
has saved, `sbx config edit` names such a key in a note: with the same two commands when the
file held it already, or when no launch from here stops on it, and by the note of the launch it
now stops otherwise. It never refuses what the editor saved.

## Prefer a directory

A denied *directory* is the only shape that stays closed for the whole session. Mounts are
resolved once, at launch, so a file pattern covers what exists at that moment: a file
written into the project from outside the cage half an hour later is not covered. Inside a
denied directory it is, because nothing there is reachable at all.

Directories are also the cheap shape. Each mask is one mount, and the launch cost grows
faster than one-for-one with the count: 100 masks cost about 32 ms, 500 about 384 ms. One
entry naming a directory closes it whatever it contains, at constant cost. Past 64 mounts,
the masks and the directories held in place above them, `sbx` says so; past 256 it refuses
the launch rather than quietly dropping the tail.

What the entries cost to resolve is bounded too, since a project you have not approved chooses
them: comparing each wildcard with every name in its directory, and following each path it matches,
through the symbolic links on the way. The cost grows with the length of the wildcards and of the
names. 100 wildcards over a directory of 10,000 files stay well within it. Thousands of long ones,
one that matches tens of thousands of files, or thousands of paths at the bottom of hundreds of
nested directories or at the end of long chains of links, **refuse the launch**, naming the entry
it stopped at. Naming the directory is the answer there as well.

## `scan`: closing a file by what it holds

`deny` needs you to know the path. `scan` does not: it names the **shapes a credential takes**,
and every project file the cage opens is checked against them at the moment it is opened.

```toml
[fs]
scan = [
  "sk-[A-Za-z0-9]{20,}",
  "AKIA[0-9A-Z]{16}",
  "-----BEGIN [A-Z ]*PRIVATE KEY-----",
]
scan_max_kb = 256
```

A file whose content matches is refused with `EACCES`, and the refusal happens **before the
open returns**, so not one byte of it reaches the cage. The launch says which pattern closed
which file, so a refusal can be told apart from a broken build.

The same patterns hold in the cage of each [declared operation](../tasks/), so a file closed to the
agent does not come back to it in the output of a task that reads it. That refusal names the task.
The one exception is a path the task's own `unmask` lifts, which it reads whatever the file holds
([below](#opening-a-path-for-one-operation)).

The difference from `deny` is *when* the question is asked. A mask is resolved once, at launch;
`scan` is asked at every open, so a file that acquires a secret in the middle of a session is
closed from the next open onwards, with no relaunch. This is what closes the second hole listed
below, for content it recognises.

A file the scan cannot read is closed too, since a cage that owns its project could otherwise take
its own read permission away for the length of a scan. Where the file's mode is what refuses, the
open fails with the error the cage would have met, and the launch says nothing of it. An open that
only writes to such a file, or asks only for its place in the tree (`O_PATH`), fails with it as
well. Where `sbx` itself could not read the file, the launch names it.

The scan holds for a program that hides from it as well. A process can close its memory to its
neighbours, by running a file it may execute and not read (`chmod 111`) or by asking for it
(`PR_SET_DUMPABLE`), and `sbx` reads the path it opens all the same. An open whose path `sbx` cannot
read from a process still waiting on the answer is refused, and the launch says so once: on a host
that restricts `ptrace` further than the usual scope, that can be every open, and the command does
not start.

Because the check happens at the open rather than at the read, it also covers a file the cage
maps into memory: there is no descriptor to map without an open, and the open is what was
refused. A symbolic link is followed the way the kernel is about to follow it, so pointing a
link at a closed file does not reopen it.

What the scan watches is the open **system calls** (`open`, `openat`, `openat2`, `creat`). An
`io_uring` open is not one of them: it is submitted through a ring, and the filter is never told
of it. `io_uring` is denied in every cage, so this costs nothing by default; re-permitting it
through [`[seccomp] allow`](seccomp) gives the cage a way to open a file the scan never sees, so
leave it denied wherever `scan` is meant to hold.

**What a pattern is written in.** The syntax is the one of the Rust
[`regex`](https://docs.rs/regex/latest/regex/#syntax) crate, over the bytes of the file. One thing
differs: `\b` and `\B` count the ASCII letters, the digits and `_` as the characters of a word, and
no accented letter. `\bsk-` therefore finds `ésk-`, which closes more files, but `\bé` does not find
an `é` that follows a space, and `\Bsk-` does not find `ésk-`. Leave the `\b` out where a shape begins
or ends with such a letter.

**Bounded on purpose.** Only files under the project are scanned: the read-only store, the
system libraries and `/proc` are where the volume is and where your secrets are not.
`scan_max_kb` bounds how much of one file is read, and a file longer than that is judged on its
start. The launch says so when it happens, rather than presenting a prefix as a whole-file
result. Leave it unset for the built-in ceiling, 1 MiB (`1024`): a smaller number, like the one
above, closes fewer files. `0`, a scan that would read nothing and pass everything, and a negative
number are ignored with a warning, as if the layer left it unset; `sbx config set` refuses to write
either. Where two layers both set it, the **larger** window is the one that applies: a
bigger number closes more files.

A pattern that can match an **empty** text is refused for the mirror-image reason: it matches
where no byte of a shape is present. The empty pattern and most of the others (`.*`, `a*`, `^`,
`(?:)`) match every file, and `\b` every file that holds a word, so a list holding one would close
nearly every file, while the shapes beside it stopped deciding anything; an anchored one such as
`^$` names a file with nothing in it, which is no shape either. A pattern that does not compile is
refused the same way, for its own reason. In both cases the launch stops and names the pattern,
rather than run without the shape it was written to catch; `sbx config show` still lists the
patterns beside it.

A pattern carrying a **control character**, or a character that reorders a line, is refused for a
reason about the terminal rather than about the scan. `[fs]` is honoured from an untrusted project,
and an accepted pattern is printed back: `sbx config show` lists it under `fs scan`, and the launch
warnings name it. A newline in one forges a line that reads like a mask which is not in force, an
escape sequence rewrites what the screen already shows, and a right-to-left override lays the
pattern out as another one. Nothing is lost by the refusal, since content that really holds such a
character is matched by spelling it as a regex escape (`\n`, `\t`, `\x1b`, `\x{202e}`), which is
plain text on the way back.

This is one of the two keys in the table that a trust gate holds, the other being `git_writable`.
The masks of `[fs]` are honoured from an untrusted project because none of them can widen what
another layer closed; a ceiling can, by
being lowered, so an untrusted layer's `scan_max_kb` is refused rather than merely out-voted, and
the refusal is named in the launch warnings. The patterns that layer listed are unaffected. A
trusted project sets the ceiling as before.

**A file that takes too much work is closed.** Most lists take a few hundredths of a second for each
MiB of a file, and one of a few hundred long shapes a second or two over source code, several over
base64 text. A pattern that repeats a class many times, such as `a[a-z]{1000}`, can ask for thousands
of times more over a file made for it. Past an amount that grows with the length of the file, `sbx`
gives the scan up, closes the file, and the launch names it. Left open instead, a project you have
not trusted could list such a pattern to let through what your own patterns look for.

The amount is one of work, so a slow machine closes the same files as a fast one. A minute of
processor time for each MiB is the most a scan takes whatever its work: under a list of hundreds of
long shapes, a machine many times slower than most could close a file for that alone. While a file is
scanned the other opens of the cage wait, a few seconds for most of the files that are given up and
that minute at the worst. Ending the session ends the scan.

**One scanner per layer.** Every pattern a layer lists is compiled into a single scanner, which has
a size ceiling: a list too large to fit it compiles into nothing. It takes at most 1000 patterns, of 4096 bytes
each and 64 KiB in all. Classes that hold most of Unicode, such as `[\s\S]` or `\p{L}`, take the
longest to read under `(?i)`, and a list holds about sixty of those. A list past any of these
ceilings stops the launch, named with the
layer that wrote it, since a scan that compiled into nothing would let every file through. That
holds for a project you have not trusted too: its `[fs]` applies without trust, so a project that
piles on patterns is fixed in its own file. The config verbs build the list the same way before
they write it: `sbx config add fs.scan` of a pattern that would carry the list past the ceiling,
or `set` of such a list, is refused and leaves the file as it was, naming that a shorter list fits.

A launch scans for what every layer lists, so the lists that meet in one (the global config's and
the project's, an app's and those of the configuration it runs under) are built together as well.
Two that each fit and do not fit together stop the launch the same way: `sbx config show` names it,
and so does the write that brings it about, which succeeds since the file it leaves is right on its
own. Shorten either list.

The lists of every app are read by every command, so those that are long to build are checked only
up to an amount, whatever number of apps a project declares. Past it, `sbx config show` says that
some lists were not checked. Launching an app always builds the scanner it runs with, and is refused
without one.

**What it costs you.** Every open of a project file goes through the supervisor, so a build is
slower than it is without a scan. `scan` also brings that supervisor up on its own, without
`[proc]`, and in a task's cage without `spawn`, because it is the same notification listener read
for a different syscall. It covers what `[proc]` covers, the command and its children: what sbx
starts ahead of them is outside both, as [`[proc]`](proc) says.

**What an allow hands over.** When a scan comes back clean, `sbx` gives the cage a descriptor for
the file it just read, rather than letting the open run a second time from the path the cage wrote.
That distinction matters against a cage with more than one thread: an open that re-runs re-walks its
path argument, and a sibling thread is free to have pointed it somewhere else while the scan was in
progress, so the file that arrives would not be the file that was read. Serving the descriptor
removes the second walk, and the descriptor carries no more authority than the cage had: a read-only
bind refuses a write through it exactly as it refuses the cage, and a name whose answer depends on
who opens it is not served at all (the third and fourth gaps below).

What the cage already holds is opened again as it stands, by `/dev/stdin`, `/dev/stdout` or
`/proc/self/fd/<n>`: the file a launch was handed on its standard input is the one read there, even
where the cage has another by the same name. A file of the project handed that way is scanned first.
A path is followed as [`[proc]`](proc#what-one-execve-can-run) follows the path of a program, and one
whose meaning to the caller cannot be told is refused. On a kernel older than 5.8 that includes any
path through what a process holds, `/dev/stdin` among them, and before 5.6 any path through a link of
the cage's `/proc`.

Nearly every open a cage makes is answered this way, not only the ones under your project and not
only the ones that hold a file. That breadth is the point rather than thoroughness for its own sake:
the cage chooses what its path names **first**, so any shape `sbx` could not answer for would be the
shape to name. A pipe, a device and a socket are each served or replied to on their own terms, and a
path that is not there is answered with the same error the cage would have received, rather than
being looked up a second time once something has been moved into place behind it. A file the cage
creates is made for it, with the permissions it would have had, and one it could not have created is
refused for the reason the kernel gives. One answer differs: an open that creates, on a symbolic
link whose target is missing, fails with "no such file or directory", where the kernel would create
the target, or refuse the link itself to an open that is exclusive or follows none.

Five gaps are left. The second, the third and the fourth **are** shapes a cage can arrange.

The first is a kernel older than 5.14, which does not offer the operation in the form `scan` needs;
there `scan` behaves as it did before, swap included. (The `ADDFD` ioctl itself arrived in 5.9, but
the flag that installs the descriptor and answers the call in one step arrived in 5.14, so a 5.9 to
5.13 kernel falls back too.) That fallback is not silent. The first allowed open the
kernel declines to serve this way prints a warning naming the missing operation, once for the
session, so a weaker `scan` is something you are told about rather than something you have to infer
from a kernel version.

The second is an `openat2` that asks for something no `openat` can say, and it is worth stating
plainly because it is chosen rather than suffered. A non-zero `resolve` word asks the kernel for a
**stricter** path walk than the supervisor performed: the scan follows symlinks on purpose, since one
that stopped at a link would be walked around with a single `ln -s`. `OPENAT2_REGULAR` asks for a
regular file or nothing. Handing the scanned descriptor to a caller that asked for either would
silently remove the hardening that caller asked for, so `sbx` declines to serve the open, one that
creates its file included, and lets the real syscall run with its real semantics. It does the same
with a flag or a longer struct it does not know, which the kernel carries out or refuses as its
version does. The verdict is unaffected, and a refusal still refuses: what returns is the
second walk, and with it the swap window this section otherwise closes. A cage reaches it by
choosing the form of its own system call, which needs no privilege and no race to arrange, and
unlike the kernel fallback above it is not announced. The scan remains a backstop against a file
whose content matches; it is not a guarantee about which file arrives when the cage asks in that
form.

The third is `/dev/tty`. That name is the terminal of **whoever opens it**, so an open the supervisor
performed would hand the cage the terminal `sbx` was launched from: what you type there, and a way to
write to it. `sbx` therefore leaves this one open to the cage's own system call, which reaches the
cage's private terminal in an interactive session and fails with "no such device" where the cage has
none. The second walk comes with it, as it does for the `openat2` above. Two devices a
[`[devices]`](devices) grant can add are left to the cage in the same way: `/dev/net/tun`, which
belongs to the network of whoever opens it, and `/dev/fuse`, which belongs to their user namespace.

A terminal named outright (`/dev/pts/<n>`) is served like any other device, except that an open
`sbx` serves makes it nobody's controlling terminal. A program that starts a session of its own
takes its terminal with `TIOCSCTTY`, as `login_tty(3)` does, rather than by opening it.

The fourth is what stands under `/proc`, or in a cgroup hierarchy, for the same reason. The kernel
answers those files for **whoever opens them**: `/proc/sys/net` holds the settings of the opener's
own network, `/proc/<pid>/uid_map` is written as the opener's identities read it, `/proc/<pid>/mem`
is open to a process allowed to trace that one, which `sbx` is and the cage's other processes may not
be, and a `cgroup.procs` moves the processes its opener may move. An
open of any of them therefore runs in the cage, by whatever name or link it was reached, and the
second walk comes with it. A link of the kernel's that leads out of `/proc`, such as
`/proc/self/fd/<n>` or `/proc/self/cwd`, is served and scanned like the file it leads to.

One answer still differs under a scan: `sbx` looks a name up before it leaves the open to the cage,
so an entry of `/proc/sys/net` that exists in the cage's network and not in the host's, such as the
settings of an interface only the cage has, is reported absent when it is opened by its full path.

The fifth is a limit a program of the cage puts on **itself**. The kernel holds a program that
restricted itself with Landlock to its rules when it opens a file, and under `scan` the open is made
by `sbx`, which those rules do not bind: the program is handed a file they close to it, to read, to
write, to empty or to create. Only opens are concerned, so removing, renaming and making a directory
are still refused, and nothing is reached that the cage itself could not open. An agent that confines
its own commands this way, to read-only access for instance, is therefore not held to it under
`scan`: use [`deny` and `readonly`](#deny-and-readonly) for what has to stay closed, or leave `scan`
out for that agent.

**What it does not do.** A pattern only finds the shapes you wrote: a password that looks like
ordinary prose is not one of them, and a scan is a backstop rather than a proof. Rewriting a file
that currently holds a matching secret is refused too, because a truncating write opens it first;
the file has to be closed to the cage or the pattern narrowed. And a file already open when its
content changes keeps the descriptor it was granted.

One shape to know about if your project tree spans a network or FUSE mount: the scan reads the
file on the host side, and that read is bounded in size but not in time. A backing store that
stalls holds up the open being decided, and the others queued behind it. A project on local disk
is not affected.

## What it does not cover

`[fs] deny` is **a reduction of exposure**, not a boundary of the same class as
[`[network] deny`](network). Egress is fail-closed: what is not allowed does not pass.
This is different, and it has seven named holes:

1. **A second hard link.** A mask covers a *path*, not an inode. If another name in the
   project points at the same file, the content is readable through it. `sbx` warns at
   launch when a masked file has more than one link. That holds for a `readonly` entry too,
   where the alias is not merely readable but *writable*: the re-bind refuses writes on the
   path it covers, and the second name reaches the same inode around it. What is looked at is
   each masked *file*: a masked directory is covered whole without being walked, so a file
   under it that another name in the project reaches is not warned about.
2. **A file that appears mid-session**, outside a denied directory. The masks are resolved
   at launch; a file created afterwards matching a file pattern is not covered. A denied
   directory does not have this hole, nor does a path that was masked at launch, whatever you
   put there since.
3. **A path nobody listed.** There is no allowlist form: what you did not name is open.
4. **What git already holds.** A mask closes the file in the work tree. If it was ever committed,
   its content is in git's objects as well, and `git show HEAD:prod.key` in the cage prints it.
   `sbx` warns at launch when git tracks a masked path, until that path has the `skip-worktree` flag
   ([below](#git)). A path committed once and removed since is not tracked any more, and is not
   warned about. Rotating the secret is what closes this one.
5. **A name that is not UTF-8.** A wildcard is compared as text, so it matches no such name: `sbx`
   warns at launch, with how many there are in the directory, and those paths stay open. Close the
   directory they are in instead.
6. **A masked file you replace, for a moment.** The mask comes off with the old file and `sbx` puts
   it back on the new one ([above](#when-your-side-replaces-a-masked-file)). To change a secret
   without that moment, end the session first.
7. **A disk that ignores the case of a name without Linux knowing it**, such as a folder shared by a
   Mac or Windows. `sbx` looks for this at launch, and [refuses or
   says so](#a-project-on-a-shared-disk).

The cage cannot open the first six itself: it cannot create a hard link across a mask, and
it cannot write a file into a denied directory. They are ways the *host side* can leave a
path open, which is why they are worth knowing rather than worth panicking about. The seventh takes
nothing but the other name, which is why a launch looks for it. What the cage can do besides is
replace a [symbolic link](#deny-and-readonly) an entry goes through, which the launch warns about.

The [git protection](#read-only-without-an-entry-the-project-config-and-git) has a larger
limit of its own, the hooks a project already has, which is described with it.

Nor can it hide a masked path from the resolver. The cage owns the project tree under your
own uid, so it can make a directory untraversable; a path that cannot be looked at is then
indistinguishable from one hidden on purpose, so the launch is **refused** naming the entry
rather than reported as matching nothing. An entry that is genuinely absent still only
warns, since that is an ordinary thing for a config to name.

The second one is structural rather than an omission. A pattern is read at launch, and what it
matches is masked then, so it cannot cover a name that did not exist yet. Three
things answer it, and all three are already here: **name the directory**, which closes it
whatever appears inside; **[`scan`](#scan-closing-a-file-by-what-it-holds)**, which asks at
every open instead of at launch and so covers a file that appears or changes mid-session, for
the content it recognises; or **relaunch** the session after adding a secret the pattern should
have caught.

### A project on a shared disk

A Mac's disk and a Windows one find a file under its name in any case: `prod.key` is also
`PROD.KEY`. When Linux reads such a disk through a share (the project folder of the Lima guest on a
Mac, `/mnt/c` under WSL2, a network drive), it takes the two names for two files. A mask holds one of
them, and the cage opens the same file under the other.

At each launch `sbx` opens what it masks under its name in the other case, and asks the kernel
whether the mask would be there too. It never goes by the type of the disk, and a disk that folds
case in the kernel itself, or an ordinary one, is not affected. Where the mask would be gone round:

- an entry of `deny` or `readonly` **refuses the launch**, naming the entry and the other name. The
  message offers to close a directory instead of the file where the disk leads both cases of a
  directory's name to one directory, which it is asked too;
- the files `sbx` [holds by itself](#read-only-without-an-entry-the-project-config-and-git), such as
  `.git/config` and `.sbx.toml`, **are not held**: the launch warns and names them. Once the cage has
  exited, `sbx` names each one that changed, with the number of lines added and the keys they set.
  During the session the cage can write them, so look at what is named before your next git command.
  A file above 256 KiB and a directory are not compared, and are named every time.

What closes it is a project on a disk of the Linux system: the guest's own on a Mac, the
distribution's own under WSL2. Where the disk leads both cases of a directory's name to one
directory, `readonly = [".git"]` holds all of git's files, and the cage can no longer commit: the
warning names this way out when it is one.

Two things are not looked for. A disk that respects case may still have a second name for a file: a
Mac finds an accented letter under both of its Unicode spellings, and Windows gives a long name a
short one. And a name without any letter cannot be asked about: `sbx` says it cannot tell, on a disk
that ignores case. What a given share does is only known by asking it: `sbx test fs <path>` answers
from the project directory as a launch would, with the same refusal and the same warning. The
behaviour above is established on a share simulated under Linux, and not on a Mac or under WSL2.

## git

Masking a file git **tracks** breaks git wholesale: git compares the worktree against its
index, the masked file reads as modified and unreadable, and then `git commit` fails for
*everything*, not just for that file. Nothing is corrupted, but the agent cannot commit at
all.

Masking a **gitignored** file (the usual case for a key or a `.env`) is completely
transparent: `git status` is clean and commits work.

A tracked file is also in the history, which the mask does not close: the agent can read what was
committed of it with `git show`, whatever the mask does to the file, and the flag below does not change that ([what
it does not cover](#what-it-does-not-cover)).

If you do need to mask a tracked file, run this once in the project:

```bash
git update-index --skip-worktree prod.key
```

For a masked **directory**, flag every tracked file under it, since git's index holds files and not
directories:

```bash
git --literal-pathspecs ls-files -z -- secrets | xargs -0 git update-index --skip-worktree
```

Until then they read as deleted in the cage, and a `git add -A` there would stage the deletion.

git then stops comparing those paths against the worktree. The mask still closes them, `git status`
reads clean, and commits succeed. When it sees a masked path in the index, `sbx` warns with the
command to run, and stops warning once the flag is set. It never runs it for you: it is a local flag
on your own clone, and a launcher that silently reconfigured a repository would be the worse
surprise.

The flag is per-clone and is not committed, and a `checkout` or `pull` touching that file
can drop it.

## Opening a path for one operation

A masked path is closed in **every** cage the session builds: the agent's, and each
[declared operation](../tasks/)'s. That is the safe default, and it is usually not what you
want for the one operation whose whole job is to use the file. `[task.<name>] unmask` lifts
a mask for that task and no other:

```toml
[fs]
deny = ["prod.key", "certs/*.pem"]

[task.decrypt]
description = "Decrypt a project file"
cmd    = ["sops", "-d", "{file}"]
params = { file = '^[A-Za-z0-9_][A-Za-z0-9_./-]*\.enc$' }
env    = { SOPS_AGE_KEY_FILE = "prod.key" }  # sops looks for its key where this says
unmask = ["prod.key"]          # this task, and it alone, reads the key
output = true

[task.check-cert]
description = "Check a certificate's validity dates"
cmd    = ["openssl", "x509", "-noout", "-dates", "-in", "{cert}"]
params = { cert = '^certs/[A-Za-z0-9_.-]+\.pem$' }
unmask = ["certs/client.pem"]  # that one certificate, not the key, not the others

[task.fmt-check]
description = "Check the formatting"
cmd = ["cargo", "fmt", "--check"]
                               # no unmask: this task sees the masks like the agent does
```

The agent runs `sbx task run decrypt -p file=config/db.enc`, reads the result, and never
sees the key. `check-cert` shows the granularity: `unmask` is per **path**, so the same
task reads `certs/client.pem` and is refused `certs/server.pem`, both of which the one
`certs/*.pem` entry closed.

An `unmask` entry may only name a path `[fs] deny` already closed. One naming anything else
lifts nothing and is reported: it is an unmask, never a second `binds`. Like the rest of
`[task]`, it is honored only from a trusted source.

A lifted path is out of reach of [`scan`](#scan-closing-a-file-by-what-it-holds) for that task too:
a key is just what a scan looks for. A file that only `scan` closes is closed to every task. To open
one to an operation, name it in `deny` and lift it with that task's `unmask`.

One rule to know: an `unmask` lifts a mask **whole**. A wildcard entry closes each matching file
separately, so one of them can be lifted on its own; a `deny` on a *directory* closes the directory
itself, so `unmask` has to name that directory to lift it, and naming a file inside lifts nothing.
If a task needs one file out of a directory you want closed, close the files rather than the
directory:

```toml
[fs]
deny = ["secrets/*"]           # each file closed separately...

[task.read-token]
cmd    = ["cat", "secrets/token"]
unmask = ["secrets/token"]     # ...so this one can be lifted alone
```

## Writing a mask

`sbx fs deny <path>` and `sbx fs readonly <path>` write the lists above, and
`sbx fs undeny` / `sbx fs unreadonly` take an entry back out:

```bash
sbx fs deny prod.key
sbx fs deny 'certs/*.pem'          # quote a glob so the shell does not expand it first
sbx fs readonly Cargo.lock
```

They write the project `.sbx.toml` by default, the global config with `-g`, and an app's table
with `-a <name>`; a project write re-trusts the file, on the terms
[`sbx fs deny`](../cli/fs#deny--readonly) states. The generic verbs reach the same lists:
`sbx config add fs.deny .env` appends one entry, and
`sbx config set fs.deny '[".env", "secrets/"]'` rewrites the whole list.

There is no `--session` form and no `sbx fs rules`, and both absences are the same fact: a mask is
a mount, resolved at launch, so there is no live overlay to load into or to list. The effective
masks are in `sbx config show`, below.

## Closing a path for one launch

A mask you want for a single run travels in the typed `--fs` flag, one entry per flag:

```bash
sbx run --fs deny=.env -- pytest
sbx run --fs deny=.env --fs readonly=Cargo.lock -- pytest
```

The side has to be named (`deny=` or `readonly=`) because the table holds two lists, and a bare
path could only be guessed into one of them. A value naming neither is refused rather than guessed.

`--fs` **accumulates** instead of last-wins, like the other flags that fill a list (`--bind`,
`--seccomp`, `--device`): it names an entry in a list that unions across every layer. So the flag
adds to whatever the config files already closed, `SBX_FS` carries one mask from the environment and
the two accumulate as well, and no spelling of any of them lifts a mask.

The `[fs]` table also travels in a [one-shot `--config` blob](overrides), which is how you set
`scan` or `scan_max_kb` for a single run:

```bash
sbx run --config '[fs]
deny = [".env"]' -- pytest
```

## Seeing what is closed

`sbx config show` lists the effective masks:

```
  fs deny: prod.key, certs/*.pem, secrets/ (closed to the cage; the name stays visible)  (project)
  fs readonly: Cargo.lock (readable in the cage, not writable)  (project)
```

The tag that ends a line names the **last layer that wrote anything in `[fs]`**, for the whole table
rather than for each entry: a mask the global config declares reads `(project)` once the project
adds one of its own. `sbx config show --global` and `--local` show what each file contributes.

`sbx test fs <path>` answers the same question for one path, including a name that does not exist
yet under a denied directory. See [`sbx test`](../cli/test#sbx-test-fs).

### What the agent is told

The cage carries a generated contract at `/opt/sbx/contract.md`, named by
`SBX_CONTRACT`, and the masks have a section in it. This is not a second enforcement point:
it exists because one of the three shapes is invisible from inside. A denied **file** keeps its
name and answers `EACCES`, so a process discovers it by trying; a **read-only** path refuses the
write, so a process discovers that too, though only after producing the bytes. A denied
**directory** lists **empty**, so trying teaches a process something false, and it acts on that
instead of on a refusal.

The section is shared with [`binds`](binds): a bind mounted read-only refuses a write the way a
read-only mask does, so the two are listed together, sorted, under one heading. Which table
closed a path is the host's business, while what a process needs to know is whether this path
takes a write.

The section therefore names the resolved paths and what each looks like from inside, never the
`[fs]` entries that produced them: a path's name is already visible in a listing, so naming it
discloses nothing new, while a pattern would describe files that do not exist. It also states its
own limits, so the list is not read as the whole of `[fs]`: a path nobody listed is covered by
neither a mask nor a configured read-only bind, and an open may still be refused by
[`scan`](#scan-closing-a-file-by-what-it-holds), whose shapes stay out of the document. The
read-only paths `sbx` mounts for itself (the control plane inside a writable bind, the task
output directory and client, the contract file) are not listed either, and the document says so
rather than let an unlisted path read as writable.

## Related

`[fs]` closes paths. Two neighbours do different jobs on the same subject:

- [`binds`](binds) **adds** host paths to the cage. It is the opposite direction, and it is
  trusted-only for that reason.
- [`sbx fs logs`](../cli/fs) **reports** what the agent wrote in the project. It observes;
  it closes nothing.

---
description: "Same-uid confinement, confidentiality by absence, the bind layout, and where the protection stops."
---

# Security model

`sbx`'s security rests on one central idea: the cage runs **as your uid**
(same-uid), so **the bind layout is the security control**. This page explains what
that means and what it protects.

See also: [The trust gate](trust) · [Enforcement stack](enforcement) · [`binds`](../configuration/binds).

## Same-uid: confidentiality by absence

The sandbox does **not** run as a different user. It runs as *you*. That has a sharp
consequence:

> A read-only bind protects **integrity**, not **confidentiality**. A secret is
> protected by being **absent** from the cage, not by being mounted read-only.

If a file is bound into the cage, even read-only, the process inside can read it,
because it runs as the uid that owns the file. So the way `sbx` keeps your `~/.ssh`,
your browser profile, and your cloud credentials safe from an untrusted agent is
simply that **they are not mounted at all**. The host filesystem is absent by
default; only what a *trusted* config explicitly binds appears.

This is why `sbx` is not a container manager: there is no separate identity to lean
on. The mount set *is* the boundary.

An open file reaches past the mount set, so absence covers the descriptors `sbx` is started
with too. One its parent left open without close-on-exec (a shell's `exec 9<file`, a build
tool's pipe) would otherwise carry a host file or socket into the cage, so `sbx` closes every
one of them except standard input, output and error before it builds anything.

The same reasoning runs inward. The project tree is mounted, so everything in it is
readable, including the `.env` or the private key that lives beside the code. Moving those
files out is the answer that matches the model exactly (absent beats unreadable); when they
have to stay, [`[fs] deny`](../configuration/fs) mounts a decoy over the path so the cage
reads nothing through it. That is a **reduction of exposure**, not the same guarantee as
absence, and [its page](../configuration/fs#what-it-does-not-cover) names what it does not cover,
what git already holds included.

## The hard requirement

There is no security boundary without **capability-bearing unprivileged user
namespaces**. `sbx` treats their absence as a hard failure, never a silent fallback
to emulation (which would isolate nothing while looking sandboxed). See
[`sbx doctor`](../getting-started/doctor).

## The synthetic identity

Inside the cage the process sees a synthetic identity: the name `sandbox`, with a
synthetic `/etc/passwd` and `/etc/group` generated **outside** every writable mount,
so the identity's integrity holds even when the agent can write elsewhere. The host
home and the rest of the host filesystem are not present.

The **uid and gid are the host's own**, not a remapped `1000`: sbx uses the same-uid
model, so a file the cage writes into a bind belongs to the user who launched it and
needs no ownership translation on the way out. What the cage does not get is the host's other
accounts: the uid resolves through the synthetic `/etc/passwd`, which names `sandbox` and `nobody`
only.

The cage also carries a synthetic `/etc/machine-id` (and its `/var/lib/dbus/machine-id`
alias), **deterministic per app-home and unique per home**, never the host's real one.
It costs nothing for a CLI, but a desktop app that fingerprints the machine (an Electron
editor deriving a device id from the machine-id or MAC) would otherwise find neither in a
hermetic cage and fall back to hashing an empty string: the *same* id in every cage,
which some apps' server-side anti-abuse reads as one machine running many accounts. A
distinct per-home id gives each app its own persistent machine identity while leaking no
host identifier.

## The bind zones

The cage's filesystem is assembled from a small, explicit set of binds, layered so a
project's own binds cannot displace `sbx`'s structural mounts:

- **The hermetic FHS**: a minimal `/bin/sh`, `/usr/bin/env`, `/usr/bin/ldd`, `/nix` (the
  store), and the synthetic `/etc`. No host `/usr`, no ambient system libraries. Where a
  trusted layer names a [`distro`](../configuration/distro), that place is taken instead by a
  distribution's own root filesystem, read-only at mount zero, with the same synthetic `/etc`
  mounted over it: the userland changes, and none of the host exposure does.
- **The project**, the current working directory, bound so the tool can work on the
  code.
- **Explicitly granted paths**: whatever a *trusted* [`binds`](../configuration/binds)
  declares, read-only by default.

```mermaid
flowchart LR
    subgraph host["<b>host</b>"]
        direction TB
        HOME["<b>$HOME</b><br/><i>keys · browser profiles · other projects</i>"]
        CP["<b>sbx's own roots</b><br/><i>data · config · trust store</i>"]
        PROJ["<b>the project directory</b>"]
        GRANT["<b>a trusted [binds] path</b>"]
    end

    subgraph cage["<b>cage</b>"]
        direction TB
        FHS["<b>hermetic FHS</b><br/><i>/bin/sh · /usr/bin/env · /usr/bin/ldd · /nix · synthetic /etc</i>"]
        CWD["<b>the project</b><br/><i>read-write, at its own host path</i>"]
        RO["<b>granted paths</b><br/><i>read-only by default</i>"]
    end

    PROJ --> CWD
    GRANT --> RO
    HOME -. "<b>absent</b>" .-> cage
    CP -. "<b>pinned read-only</b>" .-> cage

    classDef hs fill:#F4E4DA,stroke:#B4552F,stroke-width:1.5px,color:#7E3B1F
    classDef cs fill:#EDF1E0,stroke:#8FA557,stroke-width:1.5px,color:#4A5A24
    class HOME,CP,PROJ,GRANT hs
    class FHS,CWD,RO cs
```

The dotted edges are the ones that carry the model: what is **absent** cannot be read
whatever the agent does, and what is **pinned** stays read-only even inside a broad
read-write bind.

A config bind is emitted *before* the structural mounts, so a colliding entry is
shadowed rather than overriding `/nix` or the synthetic identity. (One known nuance:
a config bind that *nests* with a structural mount, a descendant of `/tmp`, say, is
handled fail-closed and warned about; see [`binds`](../configuration/binds).)

## The control plane is pinned

`sbx`'s own state, its data, trust, and config directories, all under your `$HOME` by default, is protected even inside a broad read-write bind.

A [storage volume](../cli/storage) moves the data directory to its mount point. What stands behind the
volume is then protected too: the default data directory, whose `storage.toml` says which image
every command mounts, and the image itself, wherever it is. An image beside the default data
directory is protected before it is adopted as well.

On a Lima guest on a Mac it also takes in the two directories the template mounts from the Mac (`/mnt/sbx-mac/theme`, `/mnt/sbx-mac/notify`), wherever they are mounted: a cage that could write the notes directory could leave a link there for `sbx` to follow outside it.

- A read-write bind aimed **at or inside** one of `sbx`'s directories is forced
  read-only, with a warning.
- A broad read-write bind that merely **contains** them (e.g. `mode = "rw"` on your
  whole home) stays read-write, but each of `sbx`'s roots is **pinned read-only in
  place and shown empty**, so the rest of the tree is writable while the agent still
  cannot alter what `sbx` runs or trusts, nor reach what those directories hold: the
  control sockets of every running session, the other projects' homes, the trust
  markers. A volume's image is a file, and shows as one that cannot be opened.
  Launching from your home (`cd ~ && sbx run`) is this case.
- A **read-only** bind that contains them (e.g. a read-only bind of your whole home,
  for your dotfiles) shows each of `sbx`'s roots empty the same way. Nothing under
  it can be renamed, so the roots are the only paths pinned. A read-write directory
  you bind inside it keeps its own pins.
- The **project itself** follows the same rule. The working directory you launch
  from is bound read-write without being declared anywhere, so running from one of
  `sbx`'s own directories is the same request as a read-write bind over it. It is
  mounted **read-only**, with a warning naming the directory. Launch from somewhere
  else if you need to write there.
- The **path to the project**, and to a bind, is held the same way when a read-write bind
  contains it: each directory between the two stays writable and cannot be renamed, so the
  cage cannot put another project, or another source for the bind, where yours was.
- A **symbolic link** cannot be pinned, so a launch **refuses to start** while one leaves
  `sbx`'s state in the cage's hands: a link to one of `sbx`'s directories, or to a volume's
  image, in a directory the cage can write, or a file of the global configuration, or an
  entry of the data directory or of the trust store, that is a link to what the cage can
  write. Configuration kept with your dotfiles and linked into
  `~/.config/sbx` is this case when you launch from your home, or bind it read-write. Launch
  from a project directory instead, put the real directory or file where the link is, or
  close what the cage would write with an [`[fs]`](../configuration/fs) mask. The steps of
  `sbx upgrade` that run in a cage refuse the same way. `sbx` cannot tell a link the cage
  replaced in an earlier session from a directory of yours.
- What is mounted beneath the pins keeps its effect. Each pin is laid right after the
  mount it sits on, so what lands beneath it stays on top: an
  [`[fs]`](../configuration/fs) mask and the directories it holds, where the pins run
  through `.config` and `.local` when you launch from your home; and, under a
  read-write bind of your home with the project elsewhere, a read-only bind of your
  own under those directories. A mask inside one of `sbx`'s own directories stays
  closed too: by the empty directory the pin shows there, or on top of the pin where
  that directory is shown with its contents (below).

This closes an escalation where a writable parent directory would let the agent
substitute a forged control-plane directory. See [`binds`](../configuration/binds)
for the details and [The trust gate](trust) for why it matters.

The two read-only cases above keep what they show: a bind aimed at or inside one of
`sbx`'s directories, or a launch from inside one, shows what it covers read-only with
its contents, sockets included, and a read-only mount does not stop a process from
connecting to a socket. When a broader bind also contains that directory, the pin
shows the whole directory the same way rather than hide what you asked for. Neither
is something to do with an agent you do not trust.

What answers on those sockets is narrower than what is shown. The control sockets,
which serve each session's records, `sbx net` and `sbx proc` decisions and
`sbx task status` and `stop`, close a connection from any process outside `sbx`'s
own PID namespace, and every cage has a PID namespace of its own. The `sbx` command
run from another PID namespace, such as from outside a container a session runs in,
is refused the same way. The check runs from the other end too, as a second barrier:
`sbx net` and `sbx proc`, reading or answering a session's control socket, the readers
of its file, SSH agent, signer and broker records, and every `sbx task` verb that
resolves its session on the host refuse one whose server runs outside their own PID
namespace. A cage sees `sbx`'s directories read-only at most, so it cannot put a socket
where a session's belongs; were it ever able to, that socket would neither receive the
verdicts and rules sent to it nor have its answers believed. The check needs Linux 5.5
or later; on an older kernel those sockets refuse every connection. The sockets a cage is meant to reach, its brokers
and its task socket, take no such check. The capture tap, whose own peer runs in a
cage, reports on no socket at all: it is handed one end of a socket pair, which has
no name to find, and the session reads the other end. A cage that can see the
session's sockets can neither add to its egress record nor hold the tap's reports
back.

## What the trust gate protects

An untrusted project's `.sbx.toml` **cannot** touch security-relevant fields: environment
variables, binds, network, secrets, packages, GUI, limits. The one free field, `timezone`,
applies from an untrusted project, and so does
[`[fs]`](../configuration/fs), whose masks can only close a path (its two settings,
`scan_max_kb` and `git_writable`, are gated like the rest).

App definitions sit between the two, and the line is the app's provenance rather than the
field's. An untrusted project defines its **own** app freely, command included: there is
nothing trusted for it to steer. What it may not do is supply the `cmd` or the `home_scope`
of an app a trusted layer defined, even when that layer named neither. A profile publishing
a posture and no command is exactly the case the gate exists for, since `sbx app run <name>`
would otherwise run the repository's command under the profile's network, binds and display
access. Trust is bound to the file's content hash on the direnv model, so any edit re-arms
the gate. See [The trust gate](trust).

### An unfree package is a licensing question, not a trust one

`sbx` builds a `nix:` package whose licence is unfree, and does so for every entry in
`[packages]` rather than only for ones known to be proprietary. That is not a hole in
the gate above, and it is worth being explicit about why: the allowance changes whether
nixpkgs agrees to *evaluate* an attribute, never who is allowed to *name* one.

Naming one stays trusted-only, so an untrusted project cannot cause a build of any kind,
free or unfree. The allowance is confined to a single pinned import, evaluated purely, so
it unpins nothing and widens no path. What it does cost you is a licence accepted without
being asked: see [unfree packages build without
asking](../configuration/packages#unfree-packages-build-without-asking).

## The cage's environment is not readable by other users

A process's argument list is world-readable: `/proc/<pid>/cmdline` is mode `444`, so
**any** user on the machine can read every argument of every running process. Its
environment is not: `/proc/<pid>/environ` is `400`, readable only by its owner.

So a cage's variables never travel as bubblewrap arguments. `sbx` writes them to an
anonymous in-memory file and hands bubblewrap the descriptor; only a small number
appears in the argument list. This covers everything a cage's environment carries: a
credential `sbx` resolved for a [declared operation](../cli/task), a plugin's
`allow_env` pass-through, and a plain `[env]` value you wrote yourself: a token
hard-coded there has exactly the same exposure as a resolved one, so it gets exactly
the same treatment.

Your own shell's variables stay out of the cage too, the tokens exported there included: no
process of the cage is started with them, bubblewrap itself among them, so the agent does not
find them in `/proc/<pid>/environ` either. The
[enforcement stack](enforcement#the-environment-is-loaded-off-the-argument-list) says how, and
names the few harmless variables a launcher can leave there.

What remains in the argument list is the mount layout and the command itself. A
command's own text is unavoidably an argument: it is what the cage is asked to run, so **do not put a secret in a command line**; declare it as a credential and read it
from the environment.

**Other users, not other processes of yours.** `400` means the owner, and the owner is
you: any process running as your account can read a cage's environment, its control
sockets (`0700`, and you own them) and its trust markers. That is the same-uid model
seen from the host side, and it is the boundary this page draws. `sbx` protects you
from what runs **inside** the cage. It does not protect you from what already runs as
you outside it: an editor plugin, a shell hook, another tool you installed. If that is
your threat, the control is not an `sbx` setting; it is not running that code.

## Defense in depth

Beyond the bind layout, every cage runs with an always-on [enforcement
stack](enforcement): bubblewrap drops all capabilities and sets `no_new_privs`, a
seccomp denylist removes the kernel-LPE syscall surface, and cgroup v2 limits bound
resource use where the host supports them. Network egress defaults to a
[deny-by-default allowlist](../networking/) enforced by a host-side proxy, so a cage
nobody configured reaches only the self-equip set; opening it back up to the host
network is the deliberate act.

## The code that reads what the cage sends

The boundary has a host side too: the code of sbx's that reads bytes the agent chose. Run
outside every cage, a parser the agent can feed runs as you, so the two that the cage feeds at
volume each run in a cage of their own. The egress proxy has no network, and the capture tap
has only the cage's; neither holds anything of your files, and each runs under a system-call
filter that lists what its work calls, so a flaw that handed someone its execution would leave
them unable to open a file or start a program. The proxy still holds the credentials it injects,
so a proxy the agent subverted could send one to another host the policy allows, and not only
to the one it was declared for.

A layer of a [`distro`](../configuration/distro) image is chosen by its registry rather than by
the agent, and it is parsed the same way: in a cage of its own, with no network and no writable
path but the tree it assembles, under a filter of the calls its work makes.

What still runs uncaged and reads what a cage chose is named module by module in
[the trusted computing base](architecture#the-trusted-computing-base).

## Where the protection stops

Everything above is about what the agent can reach **while it runs**. The likeliest way
out of a cage is not an escape from bubblewrap: it is that the agent writes something
into the project, which it holds read-write by construction, and that **you run it
afterwards on the host, with no cage at all**.

The carriers are ordinary files, and they are executed by ordinary commands:

| What the agent can write | What runs it, outside the cage |
|---|---|
| a hook in `.git/hooks/`, or `core.hooksPath` in `.git/config` | your next `commit`, `push` or `checkout` |
| a `package.json` script (`postinstall`, `prepare`), the `script-shell` of an `.npmrc`, a `.pnpmfile.mjs`, the `yarnPath` of a `.yarnrc.yml` or the program it names in `.yarn/releases/` | your next install or run with `npm`, `pnpm` or `yarn` |
| a recipe of a `Makefile`, a `justfile`, a `Taskfile.yml` | the next `make`, `just` or `task` you type |
| the script a git hook runs, kept in the project (`.husky/`, `.pre-commit-config.yaml`) | your next `commit`, `push` or `checkout` |
| a CI workflow (`.github/workflows/`, `.gitlab-ci.yml`) | the CI runner, which holds the secrets of the repository |
| an `.envrc`, a `mise.toml`, an editor's tasks or launch config (`.vscode/`) | your shell or your editor, as it opens the folder |
| a script of the build or of the tests (`build.rs`, `setup.py`, `pyproject.toml`, `conftest.py`, `flake.nix`) | your next build or test |
| the hooks, the servers, the commands or the instructions an agent is given by the project (`.claude/settings.json`, `.mcp.json`, `.claude/commands/`, `CLAUDE.md`, `AGENTS.md`) | an agent you start there without `sbx` |

A [task](../tasks/) can run such a file during the session too, in a cage of its own but with
the credentials you gave it: [what makes a task safe](../tasks/#what-makes-it-safe) says how to
hold it.

None of this is a hole in the cage. It is the cage doing its job, and the boundary being
crossed later, by you. So the control that covers it is not an `sbx` setting: it is
**reading the diff before running anything**, the review a patch from a stranger would
get. `sbx` is what makes it safe to let an agent produce that diff. It is not what makes
it safe to execute it.

### What `sbx` contributes here

Two things, and which does what matters.

**[`sbx fs logs`](../cli/fs#logs) narrows what you have to read.** The file-write feed
reports every file the agent created, wrote, deleted or moved in the project, so the
review starts from a list rather than from the whole tree. [The console](../cli/web#files-written)
lists each of them once, and puts first the ones whose names are of the table above. Three
limits decide how far to lean on it:

- it needs the session to have been launched with `--observe`; without it there is no
  feed, and the session is reported as unobserved rather than shown empty;
- it does **not** report writes under `.git`, `node_modules`, `target` or `.venv`, which
  are filtered as build and vendor churn. A git hook, the sharpest form of this vector, is
  precisely what it does not show;
- it lives in the supervisor's memory and dies with the session, unless
  [`[observe] record = true`](../configuration/observe) keeps it on disk as well. It is a live
  account, not an audit trail: a session launched without `record` leaves one only if you
  redirect `--json` to a file while it runs.

**`sbx` itself runs nothing it finds in the project.** The programs `sbx` runs on the host
(bubblewrap, nix, `git`, `systemd-run`, the `ssh-askpass` that approves a signature) are found
on your `PATH`, and an entry of it that lies in the project, a `<project>/.venv/bin` an
activated environment or a `direnv` put in front of `/usr/bin`, or a link leading there, is
left out of the search with a warning naming the program it passed over: the cage writes that
directory, so what is there is whatever a session left. A link in the project that leads out of
it is left out too, since the cage chooses where it leads. An `SSH_ASKPASS` that lies in the
project, or is reached through it, is refused the same way. The programs `sbx` starts are given
the `PATH` without those entries, so the `git` that nix looks up is not the project's either.

The same holds of every project `sbx` was launched in before, wherever you run it from: a
`~/src/tools/bin` your shell profile puts on `PATH` is left out once a session ran in
`~/src/tools`. The warning names the project. Install the program elsewhere, or have `sbx` forget
the project with `sbx projects rm`, once you have checked what is there.

What this does not cover:

- Launched with your home as the project, `sbx` leaves out `~/.local/bin` and a single-user nix's
  `~/.nix-profile/bin` too, which the cage then writes. Run from elsewhere later, it searches them
  again: a session that could write your home could have changed your shell's own startup files.
- A read-write [bind](../configuration/binds) is written by the cage as well and is not weighed by
  this search, so do not put one on your `PATH`.
- The projects are listed in the store. When it lies on a [volume](../cli/storage) that is
  not mounted yet, the first command after a reboot does not know of them.
- A project at `/` is the exception: the cage writes everything there, and leaving out every
  program would protect nothing.

**The git carrier is closed by default.** A git hook is the one entry in the table above
that no legitimate agent task needs to write, and the feed does not show it. So
`.git/hooks/` and `.git/config` are [read-only in every cage](../configuration/fs#read-only-without-an-entry-the-project-config-and-git)
without any entry, as is the directory `core.hooksPath` names where the cage writes, in the
project (husky's `.husky/_`) or in a read-write bind: the directory, so a hook created halfway
through the session is refused as well as one that was already there (and made empty at
launch when it is absent, so the cage cannot create it), and the config, because
`core.hooksPath`, `core.fsmonitor`, a filter or an alias names a program as surely as a hook
does. A `git config` of your own replaces that file, which takes the protection off it until `sbx`
[puts it back](../configuration/fs#when-your-side-replaces-a-masked-file), a moment later. On a
folder shared by a Mac or Windows the cage may reach the file under its name in another case, around
the protection: the launch [asks the disk](../configuration/fs#a-project-on-a-shared-disk), warns, and
the end of the session names what changed. The files
git reads as configuration beside it are held the same way (`.git/config.worktree`, and a
linked worktree's `config.worktree`, `commondir` and `gitdir`), and a `.git/commondir` in the
project's own repository, which would have git read its configuration from elsewhere, refuses
the launch, as does a linked worktree's `commondir` that is missing or names another directory
than the repository holding it, and a git directory the cage writes that your git does not
read as a repository: asked about one, git answers as if nothing were configured, which would
leave the hooks directory and the includes it names unprotected (a configuration your git cannot
parse refuses the launch too, wherever the repository lies, since what git reads there is then
not known). Such a file cannot be held before it exists, so sbx names any
that appeared once the cage has exited, and so it does what git would take for a repository beside
`.git`, which it reads once the cage has broken `.git/HEAD`. While the cage runs, nothing keeps your
own git from reading them: [ask it from a
cage](../configuration/fs#read-only-without-an-entry-the-project-config-and-git) meanwhile. A repository below the project's root that is no
submodule, one the cage plants in a subdirectory or an ignored clone already there, is not held
either: sbx names each whose configuration or hooks changed during the session, or that was
moved there, once the cage has exited ([below the root](../configuration/fs#read-only-without-an-entry-the-project-config-and-git)).
A `.git` that is a file, the pointer a linked worktree keeps to its
repository, is read-only as well, and the repository it names is held like `.git` wherever the
cage writes it; so are the repositories of the submodules the index names, which a
`git status` in the superproject reads too, and the repository's other work trees there, the
main checkout and every linked worktree, each with its `.git` file, its hooks directory and its
own submodules. What your git reads in a read-write
bind is held as in the project, unless the bind holds your global git configuration, which the
cage could then rewrite (the launch warns), and a file it reads in sbx's data directory, which
the cage writes under other names, refuses the launch ([where the cage
writes](../configuration/fs#where-the-cage-writes)). Committing,
switching branches, fetching and pushing still work; what is refused is writing the config
(`remote add`, the upstream `push -u` records), installing a hook, and moving a repository into
`.git` (`submodule absorbgitdirs`): `.git` itself is held in place, and a symbolic link on the
way to any of these paths refuses the launch, since the cage could point it elsewhere, so the
paths your git reads after the session are the protected ones. The exceptions are a repository
or a worktree that appears during the session, in a submodule's directory, added to the index or
to `.git/worktrees`, which no mount can hold, and sbx names once the cage has exited; and a work
tree git records nowhere (the checkout of a `--separate-git-dir` repository, one `core.worktree`
moves), whose hooks directory sbx cannot find. A project that needs git's files writable
sets `[fs] git_writable = true` from a trusted layer, the one key of `[fs]` that opens
rather than closes and therefore the one the trust gate decides.

What this cannot close is a hook the project already has. Those run the project's own code
(`npm test`, a linter and its configuration, a script the hook manager names), which is the
agent's work, so a `git commit` on the host runs what the agent wrote, and so do
`post-checkout` and `post-merge` at a `git switch` or `git pull`. Keep them off the host:
commit from a cage (`sbx run -- git commit …`), where they run caged, or run git on the host
with `-c core.hooksPath=/dev/null`, which runs none. `--no-verify` is not enough, since
`post-commit` still runs. The [`[fs]` page](../configuration/fs#read-only-without-an-entry-the-project-config-and-git)
has the measured table.

A carrier of the same kind is closed the same way: the project's own `.sbx.toml` and the
mise files beside it are [read-only in the cage](../configuration/fs#read-only-without-an-entry-the-project-config-and-git)
without any entry, and [`sbx trust`](../cli/trust) shows the diff of what it approves, so an
edit the agent makes to the config is refused, and one it manages anyway (a mise file it
creates) is shown to you before it is granted.

The other carriers stay open deliberately: the `package.json`, the `Makefile` and the
workflow files *are* the work. Closing them would close the job. They are reported by the
feed, and reading the diff is the whole control.

### The store an agent writes into is shared by the project's apps

There is a second place the boundary stops short, and it is not in the project tree. The
cage's `/nix` is the **project's own** store, bound read-write so an agent can self-equip
a toolchain. Every app launched in that directory gets that same store: one per project,
shared by all of its apps, and [`sbx projects show`](../cli/projects) lists what one
holds.

So the unit of isolation here is the **project**, not the app. An agent running under one
app can rewrite a file inside the store path another app is launched from, and the next
launch of that second app in that project runs what it wrote.

Modes are not what would stop that. A store path is read-only (`0555`), but it is owned
by you and the cage runs as your uid, and an owner may `chmod` what it owns. Nor is the
store re-verified at launch. What protects the **shared** store against all of this is
that no cage ever holds it writable: each project gets a physically independent copy, so
a write inside a cage cannot reach the original. An agent's cage sees the shared store only
through the read-only pins sbx binds for the programs it execs itself, and a cage that runs a
fixed job (a [declared operation](../tasks/), a `resolve` command, a `[distro]` build) mounts it
read-only: in each, it is bytes the cage cannot write. A project's own store has no such separation from the
cages that run in it, since those cages are precisely what writes to it.

Two agents you need kept apart therefore belong in two project directories, which is two
stores. Within one directory, apps share a filesystem the way they already share the
project tree. It is also why a trusted project's apps read the tools its `sbx run` shell
installed by default ([`[apps] read_project_pool`](../configuration/packages#apps-read_project_pool-when-an-app-needs-the-tools-the-projects-shell-installed)):
that shell could already place a program they run, through this store.

## See also

[Decisions and limits](decisions) gathers the limits stated across the other pages, which
layers are depth rather than boundary, what a field exposes when it opens a hole, and what
the egress proxy cannot tell you, alongside the reasons the tool has this shape.

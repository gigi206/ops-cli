---
description: "The content-hash trust gate on a project's config, and the split between free fields and security fields."
---

# The trust gate

Security-relevant fields in a project's `.sbx.toml` apply only once you have
**trusted** the file. Trust is bound to the file's *contents*, on the
[direnv](https://direnv.net/) model, so any edit re-arms the gate.

See also: [`sbx trust` / `untrust`](../cli/trust) · [Security model](security-model) · [Configuration overview](../configuration/).

## Free fields vs security fields

The config schema is split by the trust gate, not by two schemas:

| | Free | Closing | Security |
|---|---|---|---|
| Fields | `timezone` | `[fs]` | every other field: `env`, `binds`, `packages`, `network`, `[secret]`, `[proc]`, `[limits]`, `[seccomp]`, `[devices]`, `[ssh_agent]`, `[broker.<name>]`, `[service]`, `[notify]`, `[open]`, `gui`, `gpu`, `audio`, `dbus`, `forward`, `nixpkgs`, `[task.<name>]`, `[app.<name>]`, `[plugin.<name>]`, and the rest of [the field map](../configuration/#the-fields) |
| From an untrusted project | applied | applied | **dropped**, with a warning |
| From the global config | applied | applied | applied (trusted by location) |
| From a trusted project | applied | applied | applied¹ |
| From a project changed since it was trusted | a launch **stops** until it is re-approved² | | |

¹ Four are **global-only** rather than merely trusted-only: egress groups, tool bundles,
`[mise]`, and the `socket` and `secret` of a `[broker.<name>]` are ignored from *any* project,
trusted or not. A group and a bundle are each declared once in a file
of its own beside the global config, where the user owns it, and referenced (`@group`,
`use`) from anywhere.

² A project you approved and that changed since, its `.sbx.toml` or a mise or sops file
its trust covers, is not treated as one never approved. The `.sbx.toml` or a covered file
the [safety gate](#the-safety-gate) now refuses (made world-writable, turned into a link to nothing,
grown past the size ceiling) counts as such a change, and `sbx trust` reports it changed: it cannot be hashed, so nothing
confirms it is what you approved. Its security fields are held
back, and what would run in their place is the layers below, which are not what it
wrote: it may be what closed its paths or narrowed its network. A launch stops instead,
naming `sbx trust`, which shows what changed before re-approving it. `sbx config show`
and the other read-only verbs still answer, with the fields held back and a line saying
a launch would stop. A project you never approved, or revoked with `sbx untrust`, keeps
the row above: its security fields are dropped and the launch goes on.

[`timezone`](../configuration/timezone) is the one *free* field: it says what clock the cage
displays, reads nothing from the host, and names no program and no file. A variable of
[`env`](../configuration/env) reads nothing from the host either, but it chooses what a tool of
the cage loads and runs, in the sessions you start there yourself as in an agent's, under more
names than a list could block. So `env` waits for trust, whatever the name.

[`[fs]`](../configuration/fs) is the one *closing* field, and the only one outside the split.
It names project paths the cage may not read or may not write, so every mask **subtracts**
access and there is no syntax for granting any. The gate exists to decide who may widen what
the cage can reach; a mask can only narrow it, so there is nothing for the gate to decide, and
dropping one from an untrusted project would leave open exactly the file that project asked to
close. Layers union, so no layer can reopen a mask another declared.

Two keys of the table widen instead, and they are gated like security fields:
`scan_max_kb`, which lowers how much of a file the content scan reads, and `git_writable`,
which lifts the read-only default sbx itself puts on `.git/hooks/` and `.git/config`. An
untrusted project setting either is refused and told so; a trusted project's appears in the
diff `sbx trust` shows.

Every other field is a *security* field: it changes what the cage can see, reach, or
do, so it is honored only from a trusted source. One nuance worth knowing: `[fs]` closes a
path in **every** cage the session builds, including a declared operation's, and lifting one
for a single task ([`unmask`](../configuration/fs#opening-a-path-for-one-operation)) *is*
gated, because that one does grant.

## Trusted by location vs trusted by content

There are two ways a config is trusted:

- **Trusted by location.** The **global** `sbx.toml`
  ([`~/.config/sbx/sbx.toml`](directory-layout)), the **app profile files** under
  `~/.config/sbx/apps/`, and the imported **bundles** and **egress groups** under
  `~/.config/sbx/bundles/` and `~/.config/sbx/net-groups/` are trusted because *you*
  placed them there. They need no `sbx trust`, however their path is written.
- **Trusted by content.** A project `.sbx.toml` is trusted only when you run
  [`sbx trust`](../cli/trust), which records a hash of the file's current bytes.

Any other file has no trust of its own. A launch reads a marker only for a project's
`.sbx.toml`, keyed by that path and not by the file a link there reaches, so `sbx trust`
and `sbx untrust` record and revoke none for another file, and say so. A launch that names
the file, `--config @<file>`, applies it as written, **trusted by invocation** as a
[one-shot override](../configuration/overrides) is; a project whose `.sbx.toml` links to it
reads it under the trust of that `.sbx.toml`, and `sbx config` run from that project writes it
under the same trust.

## How content trust works

`sbx trust` records a **SHA-256 of the whole file** (not a parsed subset) under the
[trust store](directory-layout), keyed by the config's canonical path. When a
launch loads the config, it recomputes the hash of the exact bytes it parses and
compares:

- **Trusted**: the hash matches; security fields apply.
- **Changed**: a trust record exists but the file's bytes differ; a launch stops
  until you approve the file again, and the read-only verbs answer with its security
  fields held back.
- **Untrusted**: no trust record; security fields are dropped.

```mermaid
flowchart TB
    LOAD["<b>a launch loads .sbx.toml</b>"] --> GATE{"<b>safety gate</b><br/><i>plain · owner-owned · not world-writable</i>"}
    GATE -- "fails" --> CLOSED["<b>fail-closed</b><br/><i>unverifiable, reported</i>"]
    GATE -- "passes" --> HASH["<b>SHA-256 of the whole file</b><br/><i>with the mise and sops files, if any</i>"]
    HASH --> REC{"<b>a trust record?</b>"}
    REC -- "no" --> UNTRUSTED["<b>untrusted</b><br/><i>security fields dropped</i>"]
    REC -- "yes, bytes differ" --> CHANGED["<b>changed</b><br/><i>the launch stops</i>"]
    REC -- "yes, hash matches" --> TRUSTED["<b>trusted</b><br/><i>security fields apply</i>"]

    classDef hs fill:#F4E4DA,stroke:#B4552F,stroke-width:1.5px,color:#7E3B1F
    classDef cs fill:#EDF1E0,stroke:#8FA557,stroke-width:1.5px,color:#4A5A24
    class TRUSTED cs
    class CLOSED,UNTRUSTED,CHANGED hs
```

Only the `trusted` outcome applies a security field. The free field applies on all three.

The key is the directory you are standing in, not the file's target: only the parent
directories are canonicalized, never the final component. A `.sbx.toml` that is a symlink
to another project's config therefore never inherits that project's trust: the decision
stays the property of one directory.

Because the hash covers the *whole file*, any edit, even to a free field, re-arms
the gate. This is deliberate: after editing a trusted file, a launch stops until you run
`sbx trust` again.

## What a re-approval shows

The hash says *whether* the file changed, not *what* changed. So beside each trust record
sits a copy of the bytes it approved, the `.sbx.toml`, every mise file and every sops file
it names, and
`sbx trust` compares the current contents against that copy before recording anything.
It prints the lines that differ, per file, and asks for confirmation; with no copy on
record (a first approval) every line is shown, since all of it is being granted.

A diff says which lines changed, not what they open: `*.amazonaws.com` reads like any
other host, and a `[secret]` aimed at a new destination reads like a comment. So the
review leads with the grants themselves. Both versions are resolved by the engine a launch
uses, against your current global config, and compared on every field the gate holds
back: the approved contents against the new ones, or, on a first approval, the new
contents untrusted against the same contents trusted, which is exactly what the approval
adds. The tools, the
variables and the other sections of the mise files are compared the same way. Each grant is listed
with a mark for how much attention it deserves; [`sbx trust`](../cli/trust#reading-the-grants)
shows the form. Like the copy, the list informs the decision and never makes it.

This closes the loop the project tree opens. The tree is writable from the cage. A
`.sbx.toml` and the mise files present at launch are mounted read-only inside it, but a
covered file absent at launch is not, so an agent can create one (a `.tool-versions`, a
`.sbx.toml` in a project that had none), and your own edits change the file too. The
next launch stops and says why, `sbx config show` names what is held back (a bind's path,
say), and `sbx trust`, run to lift the stop, shows the changed lines before granting
them. Without the review, the one command the stop suggests would also be the one that
grants the change unseen.

The copy is a display input, never a verdict: whether a project is trusted is the hash
alone. A copy that was tampered with could mislead the diff, but cannot make anything
trusted. Without a terminal, `sbx trust` refuses unless `--yes` is given.

When a project also has mise config files, they are hashed **together** with
`.sbx.toml`, so editing either re-arms the gate and a mise `[env]` cannot change under
a trusted posture without re-trusting. The set, in mise's precedence order:

```
.mise.local.toml  mise.local.toml  .mise.toml  mise.toml
mise/config.toml  .mise/config.toml  .config/mise.toml  .config/mise/config.toml
.tool-versions
```

Four of them sit in a subdirectory of the project, which mise reads exactly as it
reads the top-level ones. mise on its own looks for more: the files of a `conf.d`
directory under `mise`, `.mise` or `.config/mise`, a `config.local.toml` beside a
`config.toml`, a few other names under `.config`, and the `mise.<env>.toml` of the
environment `MISE_ENV` selects. `sbx trust` covers none of these, so the cage's mise is
kept off them: a launch names the ones it finds, except an environment's, and what they
declare belongs in one of the files above, or in a file the project lists under
[`mise_files`](#other-mise-files-mise_files). `MISE_ENV`, `MISE_AUTO_ENV` and the variables
that rename mise's files have no effect in the `[env]` of a `.sbx.toml`, and sbx says so.
In the `[env]` of a mise file they have none on the cage's own mise either, but what it
starts gets them: a `mise` that `mise exec` or `mise run` starts then reads the files they
name, which no approval covers, and the review marks each of them for that. A parent
directory's config and the user-global one lie outside the project, so the gate does not
read them.

mise looks for these names in every directory from the one it runs in up to the project's
root. A `sub/mise.toml` is therefore read by a `mise` that runs in `sub`, though no
approval covers it; it is not read at launch, which runs from the directory you launch in.

### Other mise files: `mise_files`

A project that keeps mise configuration under another name lists the files at the top
of its `.sbx.toml`, as paths relative to the project:

```toml
mise_files = ["mise.dev.toml", "mise/conf.d/tools.toml"]
```

Each file listed is then treated as the fixed names are: hashed with `.sbx.toml`, so
`sbx trust` shows it and editing it re-arms the gate; read-only in the cage when it is
there at launch; and read by the cage's mise, under that name and no other. A file in a
`conf.d` directory ranks below the fixed names, `.tool-versions` excepted, as mise ranks such a file
below the configuration beside it; any other ranks above them, and of two such files the later in
the list wins. A file listed that is not there at launch is not read, even if it appears
during the session: there was nothing to approve. A launch does not say so, since some
checkouts may have a file others lack; [`sbx config check`](../cli/config#sbx-config-check) and
[`sbx config show`](../cli/config#sbx-config-show) name the ones that are not there, which is where
a mistyped name shows. When `sbx trust` is given the config by a path that is also the name of a
listed file, it shows that file as `<name> (a file its trust covers)`.

A name is a path inside the project that only descends: no absolute path, no `.` or
`..`, no `:` (mise's separator), no pattern, and it ends in `.toml`. A file that resolves
out of the project through a link is not read, nor is one that takes more than 4096 names
looked up to reach, through each link met. Up to sixteen files; an entry that breaks one of these
rules is ignored with a warning that names it, and past sixteen such warnings the others are counted.
The key is read from a project's
`.sbx.toml` only: the global config, an app profile and a one-shot `--config` say so and
ignore it, since the files belong to the project and to its approval. Like the fixed
names, a listed name is looked for in every directory a `mise` walks up from, so a
`sub/mise.dev.toml` is read by a `mise` run in `sub`.

That is also why a command that **writes and trusts in one step** (`sbx net allow
--local`, `sbx proc allow --local`, `sbx config set --trust`) declines to create a
project's first `.sbx.toml` when a mise file is already sitting beside it: the marker
it would write covers that file too, and sbx will not approve content it did not write
on your behalf. Create the config yourself (`touch .sbx.toml` is enough), review the
mise file, run `sbx trust .sbx.toml`, and the command proceeds. A project with no mise
file bootstraps in one step as before, and so does one whose config you already trust:
there the mise bytes are the ones your existing marker already covers.

## Sops files the config names

A [`sops://`](../secrets/resolvers#sops-a-sops-encrypted-store) source decrypts a file
host-side, and the file's metadata decides where the host's `sops` fetches the key,
with the credentials of your environment. A file in the project is one the cage can
rewrite, so every sops file the `.sbx.toml` names in the project (the file of a
`sops://` reference anywhere in it, and the `file` of a `[secret.defaults.sops]`
table) is hashed **together** with it, like the mise files. A sops file named by an
absolute path outside the project is not. A path counts as the project's when
resolving it passes through the project at any step, as a link into it does, even
where a link left there leads out again: the cage can point that one anywhere.

`sbx trust` shows such a file under `sops:<path>`, ciphertext and metadata, so a
change to the metadata is on screen before it is granted. Re-encrypting or rotating
the file (`sops edit`, `sops updatekeys`) re-arms the gate like any other edit.

At each resolution (the launch, a task run, a credential refresh), sbx re-reads the
file, checks that the project is trusted over those very bytes, and hands `sops` a
private copy of them rather than the path. A file the trust does not cover, or one
rewritten since, is refused before `sops` runs. So is one **removed** since: a named file
that is absent is otherwise no source, and a chain goes on to its next one, so reading a
removal as absence would let the cage choose which source answers. The same holds when the
`.sbx.toml` that named it can no longer be read, or is gone too, in a project you approved: a
file absent in the project is then refused, since what the config named cannot be checked. A
named file that was already absent when you approved the project stays no source, and the
chain goes on.

A named sops file passes the same [safety gate](#the-safety-gate) as the config, size
ceiling of 1 MiB included. Together, the sops files a config names in the project come
to 4 MiB at most, a file counted once for each way the config spells it: every sbx
command that loads the project's config (`sbx run`, `sbx config show`, `sbx trust`)
reads them all, before any verdict. Finding them is bounded too, at 65 536 steps in all: one
for each name looked up on the way to a file, through each symbolic link met. A file the gate
refuses, one that takes the total past 4 MiB, or names that lead further than that, makes the
project unverifiable: a project you approved reads changed, so a launch stops, and one you never
approved reads untrusted. `sbx trust` refuses too: it reads the same files. The error names the
file, or the config whose names lead too far.
Fix it or name fewer, or keep it outside the project and name it by its absolute path,
which the trust does not hash.

## Why the whole file

Hashing a parsed subset would let an attacker add a security field a later `sbx`
version understands without changing the recorded subset. Hashing the whole bytes
keeps trust independent of the schema: whatever the file says, if it changed, it must
be re-approved.

## Editing and re-trusting

The config-editing commands warn when an edit re-arms trust and offer to re-trust in
one step:

```sh
sbx config set network ask --trust     # write, then re-trust
sbx config edit --trust                # edit, then review what it grants and re-trust
```

A file trusted by location needs no re-trust when written, by `-g` or by a `-c` that names it.
A project's `.sbx.toml` waits for trust, this project's or one a `-c` names, and so does this
project's when its `.sbx.toml` links to the file a `-c` names: the command then says so, and
its `--trust` re-trusts that `.sbx.toml`. No other file has a trust of its own to wait for. See [`sbx config`](../cli/config).

## The safety gate

Before its bytes are read and hashed, a config file must pass a **safety gate**: it
must be a plain, owner-owned, non-world-writable regular file. A file that fails this
is unverifiable and treated fail-closed: `sbx trust` refuses it, and a launch refuses to
go on, naming it, rather than applying it or running without it. `sbx config show` sets
the layer aside and says why. The same gate
protects the open file descriptor whose bytes are then hashed, so the validated
metadata and the consumed bytes are one inode (no time-of-check/time-of-use window).

What the file weighs and holds is bounded too, since every command run in a project reads its
`.sbx.toml` before anyone approved it. A config file is at most 1 MiB. A project's holds at most
5 000 keys and list entries, all tables together, and at most 100 patterns: the
[`re:` rules](../networking/rules#regex) of every list and the
[parameters](../tasks/parameters) of its tasks, which also have a size they may not pass
together. A project's config past one of these bounds is one that cannot be read: a launch stops
on it, and the verbs that write one refuse to bring it there. Your global config, your profiles and
your bundles are not counted.

A short file can still ask for a lot: an app that adds to a list is given a copy of the whole of
it, so a thousand apps adding to one list hold it a thousand times. The network rules a project
gives its apps are therefore weighed together, and are at most 128 MiB, beside room for twenty
copies of the `[network]` they add to: twenty apps may add to the same list however long you made
it, and nearly fifty where it holds twenty thousand blocked hosts.

Only what is copied counts. A list an app leaves as it is stays the one of your `[network]`, so
apps that allow a host each take nothing of a long `deny`, and the rules of `[apps.network]` are
added to one copy for all the apps with no `network` of their own, each of which counts for those
rules. An app that sets `default_methods` holds a copy of the `allow` list, since its rules then
admit other verbs.

Past the bound, some apps are read without what the file gives them: a launch stops, and `sbx
trust` shows the review but records no approval, since it cannot list all it would grant. What your
global config and your profiles hold themselves is not counted, only what the project adds to them.

Every surface that reads a config passes the same gate, so they cannot disagree about
which files exist to be acted on: the layers a launch loads, the `@<file>` form of a
[one-shot override](../configuration/overrides), and the files the editing verbs
rewrite. `sbx config set` on a file a launch would drop refuses instead of reporting a
success no launch would honour. The one verb that still opens such a file is
[`sbx config edit`](../cli/config), which hands the path to your `$EDITOR` and never
reads it itself, so a file that has not been vetted stays repairable. Recording trust
afterwards is a separate step and still goes through the gate: `sbx config edit --trust`
opens and saves normally, then warns that it could not trust a file the gate refuses.

The verbs that re-trust the project config they write (`sbx net allow`, `sbx fs deny`,
`sbx config set --trust` and their siblings) refuse before writing when that config, or a mise
or sops file its trust covers, fails the gate. The refusal names the file and what is wrong with
it, and not `sbx trust`, which would refuse it as well: fix the file or remove it, then retry.
They refuse before writing too when the write itself would have the trust cover a file you have not
approved, such as `sbx config add mise_files dev.toml --trust`: make it without `--trust`, then run
`sbx trust`, which shows what the file holds. A write that lets go of a file goes through.

One further refusal has nothing to do with the file's bytes and everything to do with its
name. A recorded trust is stored under a name derived from the config's own path, so that
derivation has to tell apart every pair of paths the filesystem tells apart. A path that is
not valid UTF-8 cannot be turned into a distinguishing name without losing exactly the bytes
that distinguish it, and two projects differing only in those bytes would then share one
record. `sbx trust` refuses such a path and says so; reading a verdict for one answers
untrusted, and revoking one answers that it was not trusted.

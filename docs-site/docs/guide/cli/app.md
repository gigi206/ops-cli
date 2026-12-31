---
description: "Launch, import, export and inspect the named application profiles."
---

# `sbx app`

```
sbx app run <name> [--detach] [--observe] [--net-learn[=level]] [--proc-learn[=level]] [[-g|--global|-l|--local] [--dry-run]] [override flags] [-- <args>...]
sbx app upgrade <name> [-n]
sbx app import <file> [--as <new-name>] [-f|--force] [--with-deps]
sbx app export <name> [--out <file>]
sbx app rm <name>... [--purge] [--gc]
sbx app list [--shared] [--json]
sbx app show <name> [--json]
sbx app prune <name>|--all [--stale] [--drop <entry>]... [--reset] [-y|--yes]
```

`sbx app run <name>` launches a named application profile: a project `[app.<name>]`
overlay, or an imported `apps/<name>.toml` profile: inside the project sandbox, each
with its own persistent isolated home.

See also: [The app framework](../apps/) · [`[app.<name>]`](../configuration/apps) · [Portable profiles](../apps/profiles) · [Profile catalog](../apps/catalog).

## Launching an app

| Option | Meaning |
|---|---|
| `--detach` | launch in the background as a session [`sbx session`](session) can see |
| `--observe` | record what the app does, its processes ([`sbx proc logs`](proc#logs), also streamed inline to stderr on a non-interactive foreground run under a non-enforcing `[proc]` mode and with no `[fs] scan`) and its file writes ([`sbx fs logs`](fs#logs)); works for interactive and detached launches too, see [`sbx run`](run#observing-a-run---observe) |
| `--net-learn[=domain\|path\|exact]` | run under the app's real posture, then add the egress rules it was refused for lack of one to the app's profile (default level `domain`); see [Learning an app's egress](#learning-an-apps-egress---net-learn) |
| `--proc-learn[=name\|path]` | run under the app's real posture, then add the programs it ran to the app's `[proc] allow` list and set `mode = "ask"` (default level `name`); see [Learning what an app runs](#learning-what-an-app-runs---proc-learn) |
| `-g, --global` / `-l, --local` | with `--net-learn`/`--proc-learn`: write the learned rules to the global app profile / the project config (default local); refused without a learning flag |
| `--dry-run` | with `--net-learn`/`--proc-learn`: print the rules that would be added without writing them; refused without a learning flag |
| `--config` / `--env` / `--net` / `--gui` / `--proc` / `--notify` / `--nixpkgs` / `--bind` / `--forward` / `--limit` / `--package` / `--seccomp` / `--device` / `--fs` / `--gpu` / `--audio` / `--dbus` | typed one-shot [overrides](../configuration/overrides), applied **after** the app's overlay (the final word); value-taking flags also accept `--flag=value` |
| `-- <args>...` | appended to the app's declared command |

`--detach`, `--observe` and `--dry-run` take no value: `--detach=x` is refused (usage, exit 2).

Arguments after a `--` are appended to the app's `cmd`, so you can pass a flag to the
launched program without editing the profile: e.g. `sbx app run claude-code -- -c` runs
the profile's `claude` with `-c`. They are ordinary launch-time arguments; the app's
posture (network, binds, secrets, home) is fixed by the profile.

When the profile's `cmd` is a shell script (`["bash", "-c", "..."]`, whatever other options
the shell is given), sbx inserts the app's name as the script's `$0` before appending, so
your first argument arrives as `$1` instead of being absorbed as the shell's own name. sbx
inserts it only after `bash`, `sh`, `zsh`, `dash` and `ash`; behind any other shell it
appends your arguments as they are. The script still has to expand `"$@"` for the arguments
to reach the program it runs: see [`cmd`](../configuration/apps#the-cmd-field-and-trailing-arguments).

A one-shot override is applied after the app's overlay, so it is the final word: e.g.
`sbx app run claude-code --net none` cuts the app's network for one run. Note: overriding
an app's network drops its read-by-default verb filter (an override posture is
all-verbs); scope it with `{GET,HEAD}` rules in a `--config` `[network]` if you need to
keep it.

### Learning an app's egress (`--net-learn`)

`--net-learn` discovers an app's egress needs: it runs the app under its own (unchanged)
posture (nothing is opened, so a request the allowlist refuses stays refused), and turns
each such refusal into the allow rule that would have admitted it, writing them to the
app's profile (or, with `--dry-run`, only printing them). It needs a filtering posture
(`mode` `allow`/`deny`/`ask`); a `shared`/`none` app logs no egress to learn from. Only a
plain "not allowed yet" refusal is learned: a deliberate `deny` rule and a security
block (SSRF, host-mismatch, an outbound secret) are never turned into a rule. Run it
again after adding rules to catch a host only reachable once an earlier one is allowed.

Only the app's **own** egress is learned. A [declared task](../configuration/task) runs
behind a proxy of its own enforcing the task's `network` list, and what that list turns
down is the task's to declare, not the app's to discover, so those refusals are skipped
and counted in the run's notes rather than opened in the app's profile. A destination the
posture would have [asked](../networking/modes) a person about is skipped for the same
reason: the answer is theirs to give.

**What you refused during the run is never let in by it.** A
[`sbx net deny --session`](net#sbx-net-allow-and-deny) rule ends with the session, and a learned rule does
not, so one that would let in a request your rule refused is skipped. So is one that would let in
anything a rule still in force when the run ends names, whether the app asked for it or not. A note
says which refusal it was, and a narrower level learns what the refusal leaves out. What a `re:` rule
names cannot be read off its text, so while one is in force nothing is learned for the verbs it
refuses.

A run keeps the first 1,000 distinct destinations it was refused, whatever else it asked for. What
counts as one is what the level tells apart: a host at `domain`, an endpoint at `exact`. Past that,
a note says that the rules do not cover the whole run. A run in which your `--session` rules refused
more than 1,000 learns nothing, since a rule could let in one it no longer knows of, and a note says
so.

The level sets how wide each rule is:

| Level | Rule written |
|---|---|
| `domain` (default) | the whole host, e.g. `{*} https://host` |
| `path` | its first path section, e.g. `{*} https://host/v1/*` |
| `exact` | the one endpoint, e.g. `{POST} https://host/v1/chat` |

A refusal at the root (`/`) has no first section, so `path` opens the whole host for it
and says so in the run's notes. A path that decodes to something no rule can match on its
own (an encoded `*`, or an encoded `%` that would read back as another escape) is skipped
at `path` and `exact`, with a note quoting it.

The rules land in the project config by default (`--local`), or in the app's global
profile with `-g`. Prefer `-g` for an app that is already an imported profile: for one defined only
inline in a project `.sbx.toml`, it writes a partial `apps/<name>.toml`, which holds the rules and
no `cmd`. The project's own `network` for that app then replaces those rules when it names a `mode`,
and adds to them when it names none. Learning is foreground-only (not with `--detach`).

A project config takes a rule only once you have [trusted it](../concepts/trust), so a learning
run that would write to one you have not is refused before the app is launched, whichever flag
asked for it: a session is not spent on rules that could not be kept. Trust the config first, or
pass `-g` or `--dry-run`, which do not write there. A config that is a link, which sbx writes
no rule over, is refused before the launch in the same way, at `-g` as for the project. If a
write is refused once the app has run all the same, the refusal names the commands that write
what is left.

### Learning what an app runs (`--proc-learn`)

`--proc-learn` is the exec half of the same idea, and it reads the opposite half of a
run. Egress learning reads what was **refused**: a denied connection leaves the program
running, so one pass collects every host it wanted. A denied `execve` usually ends the
run, so learning what to allow from refusals would learn exactly one program. This
learns from what the app **ran**.

To see every exec, the run stands up the seccomp user-notification supervisor under a
denylist with nothing on it: every `execve` is notified and every one is allowed, so the
app behaves exactly as it would have. The cheap `/proc` poll behind
[`--observe`](run#observing-a-run---observe) cannot serve here. It samples, so a command
shorter than a tick is missed, and an allowlist learned from a sample parks the agent on
the first program the sample did not see.

What counts as a program the app ran is what the policy was **asked about**, which is
more than the command lines show. A `#!` script is decided against both itself and the
interpreter its first line names, and a program started through an explicitly invoked
dynamic loader is decided against what the loader would load, so running `./build.sh`
learns `build.sh` and the `sh` that runs it. Both are rules the cage needs under `ask`;
a list holding only the script would park on its interpreter.

The level sets how wide each rule is:

| Level | Rule written |
|---|---|
| `name` (default) | the program's basename, e.g. `git` |
| `path` | the whole in-cage path, e.g. `/nix/store/<hash>-git-2.51.0/bin/git` |

`name` is the default because an in-cage program does not live at a stable path. A nix
closure spells `git` as `/nix/store/<hash>-git-2.51.0/bin/git`, and that hash changes at
the next [`sbx upgrade`](upgrade), so a rule written against the path stops naming the
program the day its channel rolls. The price is stated plainly: a name rule admits that
basename wherever it is found. `path` is the strict reading, for a cage whose programs
sit where they will stay; it goes stale visibly (the exec waits for a decision) rather
than widening quietly.

**The write sets the posture.** An `allow` list does nothing under any mode but `ask`,
which is why [`sbx proc allow`](proc#allow--deny) refuses to write one elsewhere, so a learning
write sets `[proc] mode = "ask"` together with the rules and says so. That is the strict
direction: under `enforce` anything not denied runs, under `ask` anything not allowed
waits for [`sbx proc allow`/`deny`](proc#pending). A `deny` list already in the file is
left exactly as its author wrote it, and a program a `deny` rule names is never turned
into an allow: the rule would be inert beside it, and writing one would read as undoing
a refusal that was meant. In a file that has no `[proc]` yet, the table written
[replaces](../configuration/proc#layering) the posture of the layer below, so it takes
over the `deny` rules that layer enforces: a program it refuses is still refused. The
summary names them, and so does `--dry-run`. When the write is refused after the run, the
commands the refusal names include an `sbx proc deny` for each of them.

A program whose name a rule cannot spell literally is reported rather than learned. The
rule grammar has no escape, so a name carrying `*` or `?` would be written as a wildcard
(a program called `*` would become a rule admitting everything), and surrounding
whitespace is trimmed when a rule is read back, so ` git` would admit `git`. At `path`
level, a program the app started by a relative name with no `/` in it would be written
as a name rule, so it is reported too. Each such program gets a note naming it, and
stays for [`sbx proc allow`](proc#allow--deny) to decide.

**What you refused during the run is never let in by it.** A program a
[`sbx proc deny --session`](proc#allow--deny) rule refused is reported and never turned
into an allow, which would undo that refusal. So is one that ran before you gave the rule,
as long as the rule is still in force when the run ends. At `name` level, a rule also admits
every other program of that name: when one of them is a program you refused, or one a rule you
gave names, nothing is learned for that name. A note says which refusal it was, and `path` level
learns the program that ran on its own.

Every posture is learnable except `ask` itself, which is refused: under `ask` an
unmatched exec is already put to a person, and a run cannot pre-answer a question that
is theirs. Under `off` or `observe` the app's config declares no exec policy, and the
run supplies the empty denylist itself.

```bash
sbx app run claude-code --proc-learn --dry-run   # what would be allowed, nothing written
sbx app run claude-code --proc-learn             # write the list, and move to `ask`
```

Both learning flags compose. `sbx app run <name> --net-learn --proc-learn` learns an
app's egress and its programs in one launch, writing both to the same profile.

A learning run's exit status is its own, not the app's: once the app is launched, it
exits 0 unless writing what it learned failed. A run stopped before its launch (an
undeclared app, a posture the flag cannot learn under), or whose cage never started,
learned nothing and keeps the code the launch without the flag would end with;
see [Exit codes](../reference/exit-codes#a-learning-run-answers-for-its-learning).

## Advancing an app

`sbx app upgrade <name>` moves one app forward without making you work out which
channel it rides first. sbx reads what the app declares and rolls all of it. It is the
same roll as [`sbx upgrade --app <name>`](upgrade#rolling-one-app), under its own name.

| What the app declares | What `sbx app upgrade` does |
|---|---|
| `mise:` packages | rolls them, in the app's own cage |
| a bundle [install step](../configuration/bundles#the-install-step) | re-runs it, in the app's own cage, forced |
| `flake:` / `deb:` / `appimage:` / `tarball:` / `binary:` packages | re-resolves the app's own, and rewrites only their entries in the project lock |
| `nix:` packages | rolls them against the [app's own nixpkgs lock](upgrade#an-apps-base-channel) |
| an inline [`[flakes.<name>]`](../configuration/packages#flakes-an-inline-nix-flake) | nothing: it pins its inputs in its own source, so no channel advances it |

It also rolls the project's own non-`nix:` mise tools in this app's home. An app that reads the
pool `sbx run` fills is rolled only for those it keeps a copy of itself: see
[The project's own mise tools](../housekeeping/upgrade#the-projects-own-mise-tools).

What the roll does **not** touch is everything that belongs to the project rather than to
this app: the mise engine, the project's `nix:` tools, the
[task tool pool](../tasks/execution#the-task-tool-pool), the project baseline's packages,
and the [`distro`](../configuration/distro) image, which no app can declare. The base revision
is among them in a project that [pins `nixpkgs`](upgrade#an-apps-base-channel): the app inherits
the pin, so the roll says that it stays and moves the rest of the app. A `mise:` package of the
baseline is the exception: this app's cage equips it too, so the roll moves the copy in this app's
home, and leaves the one `sbx run` uses.

It also **prunes nothing**. Dropping a lock entry that no layer declares any more is a
statement about the project, and a roll narrowed to one app never makes one, so another
app's pin is never touched.

`-n, --dry-run` says what this roll would move and does none of it: no lock is written,
nothing is installed, and the install step is named rather than run. Resolving a channel or a
`flake:` still downloads that repository's source. It is
`sbx upgrade --app <name> --dry-run` under this name; [Checking before
rolling](upgrade#checking-before-rolling) lists what each channel can and cannot report
without applying.

```
sbx app upgrade claude-code --dry-run
```

This is newer than the verb. `sbx app upgrade` used to roll the two channels whose unit
of work was already the app's cage and merely **name** the rest, because a `deb:` or
`appimage:` package is pinned in a lock that belongs to the project. What removed the
limit was giving the roll a selector: it now resolves only what the named app declares
and leaves the lock's other entries alone.

A package a layer you have not trusted declared is counted rather than dropped, so an
untrusted project never reads as "nothing advances this app":

```
  2 mise: package(s) withheld (untrusted) — not rolled; run `sbx trust`.
```

### The install step runs here

An unscoped `sbx upgrade` leaves each install step's own guard in charge, because its
steps would launch one cage per app across the whole project and re-run a clone, a build
or a vendor script in each. Naming one app removes that reason: a user who typed the name
is asking for that app to be re-installed, not polled. So naming one app **forces** the
step, whichever spelling you use, and the cost is one cage, for the app you asked about.

That matters for the apps a bundle **installs** rather than pins: they ride no
`[packages]` backend, so re-running the install is the only thing that advances them.
Gating it would make the verb fail exactly the apps it exists for.

Because nothing gates it, the cost is named **before** the cage is built rather than
reported after it:

```
  the install step below re-runs in junie's own cage regardless of its guard, which downloads again — `sbx upgrade mise --app junie` rolls only its mise tools.
```

That second clause appears only for an app that has packages to roll. `sbx upgrade mise
--app <name>` refuses an app that declares none, so an app the install step is the whole
of is not sent to it.

## Managing profiles

| Subcommand | Purpose |
|---|---|
| `import <file> [--as <new-name>] [-f\|--force] [--with-deps]` | place a portable profile (trusted by location); the granted posture is printed |
| `export <name> [--out <file>]` | write a named app out as a portable profile (stdout by default) |
| `rm <name>...` | remove an **imported** profile (a project `[app.<name>]` lives in that project's `.sbx.toml`) |
| `rm <name> --purge` | also remove the app's isolated **home(s)**, the tools its `mise:` backends installed, its config, and its login state |
| `rm <name> --purge --gc` | after the purge, sweep the **current project's** nix store too (one command; requires `--purge`) |
| `list` | list the imported profiles **and** the apps with an installed home (with disk size) |

`export`/`import`/`list`/`prune`/`rm`/`run`/`show`/`upgrade` are the subcommands. Launching
always goes through `run`, so an app is never confused with a subcommand and **may be named
like one** (reached as `sbx app run <name>`). `import` is a deliberate consent act: an agent in the
cage cannot run it, and the profile stays inert until `sbx app run <name>`. See
[Portable profiles](../apps/profiles).

`import` reads the same flags as [`sbx bundle import`](bundle#sbx-bundle-import) and
`sbx net groups import`: `--as <new-name>` may be written `--as=<new-name>`, and a `--` ends the flags,
so a file whose name begins with `-` can still be read. Its app is named with `--as`, since an
app name may not begin with `-` ([name validation](../configuration/apps#name-validation)). Nor can
a profile be named `.sbx`: a `.sbx.toml` is a project's config wherever it sits, `apps/` included,
and no profile is read from it.

### What the import says you are still missing

A profile is not always self-contained, and what it can be short of is not only a tool. Both
kinds of reference resolve against the global config, and both are reported at import, when
you are holding the file and can act on it:

- a **bundle** it names in `use`, which carries the packages, environment, egress and
  credential of the tool it wraps. See [Bundles](../configuration/bundles).
- an **egress group** it references as `@<name>`, a reusable lane of allowlist entries.
  Undefined, the entries naming it are left out: the app reaches less than it names, or does
  not launch where one is a `deny` or a [reservation](../configuration/network#destinations-reserved-for-named-programs-reserve),
  since a launch stops rather than run without what they close.

```
sbx: warning: 'claude-code' names a bundle not declared here: claude-code — import it too
  (`sbx bundle import examples/bundle/claude-code.toml`, or re-run with --with-deps), or the
  app does not launch: sbx refuses to run it without what it names
```

The remedy **names the file** when one can be found: the shipped catalogue lays `app/`,
`bundle/` and `net-groups/` out as siblings, so the reference resolves to a path you can
retype. It is named only when that file really declares what is missing, so following the
suggestion always changes something; otherwise the message falls back to `<file>`. Order
does not matter, and a profile never fires until `sbx app run <name>`.

A bundle or a group file the configuration holds but cannot read, one the safety gate
refuses for instance, is not declared either. When the import names something missing, the
warnings the configuration was read with come first, so such a file is named with the reason it
was left out before the suggestion to import it.

A group referenced by a **bundle** rather than by the profile is reported by
`sbx bundle import` instead: a profile resolves nothing from disk, so it cannot see into the
bundle its `use` names.

The import warns as well of what a launch will not read in the profile itself, as
[`sbx bundle import`](bundle#sbx-bundle-import) does of a bundle, and `--with-deps` does so for
each file it writes, once all of them are there. Last, it names
[each launch it stops](bundle#the-launches-an-import-stops), which the imported app's own is when
the profile and a bundle it uses do not fit together. The fault of the profile already named is not
named again for the launch it stops.

It names as well what the profile's `network` leaves behind of the global config: the settings and
the `deny` rules it replaces, and the posture a table with no `mode` does not take up
([what a table does not inherit](../configuration/network#what-a-table-does-not-inherit)). So for
the `deny` rules its `proc` replaces ([layering](../configuration/proc#layering)).

And it names each credential of the profile, and each task that uses one, that the load leaves out
for what another file or a plugin does not answer: a `header` or a `type` no `[secret.defaults]`
gives, a scheme no installed plugin claims
([a secret entry's fields](../configuration/secret#a-secret-entrys-fields)).

### Importing what it references, in one gesture

`--with-deps` follows those references instead of naming them, taking each from the file
beside the profile in the same catalogue:

```
$ sbx app import examples/app/aider.toml --with-deps
imported app profile 'aider' -> ~/.config/sbx/apps/aider.toml
  ...
imported bundle `aider` into ~/.config/sbx/bundles/aider.toml
imported egress group `pypi` into ~/.config/sbx/net-groups/pypi.toml
sbx: warning: an app that names these gains everything they declare:
     aider (2 egress rule(s)) — inspect with `sbx bundle <name>`
```

It is a flag rather than the default because of **what it writes**. Importing a profile
places one file under `apps/`; following its references also writes one file per bundle under
`bundles/` and one per group under `net-groups/`, beside the global config. Those files are
chosen by the contents of a profile rather than named by you, and each widens what an app that
names it reaches. That is an admission, so it is asked for explicitly.

What it will and will not do:

- **Only the referenced names** are written, one file each, never anything else the
  catalogue holds.
- **Nothing already declared is replaced.** Only references nothing defines are written.
- **A group a bundle reaches** is followed too, which is where most of them live. A group
  reached through a bundle that is *already* declared is out of scope: that bundle arrived
  through `sbx bundle import`, which named the gap at the time.
- **All or nothing.** If any reference has no file behind it, or a file already sits where one
  would be written, the command refuses and writes nothing at all, profile included. Outside a
  catalogue layout there is nothing to follow, so drop the flag and the plain import will name
  what to fetch.
- The **grant** a bundle carries is announced exactly as `sbx bundle import` announces it.
  This is the one import where you did not name the bundle yourself, so it is the one where
  an unexpected credential or egress rule matters most.

Importing over a profile that already exists needs `--force`; without it the existing file
is refused, not replaced. A forced import is the one import that can lose work, since the
profile on disk may carry a rule, a credential or a package added by hand on this machine.
So it names the settings the incoming file no longer declares and those it declares on top,
an entry of a list with its list, and keeps the bytes it replaced beside the profile as
`<name>.toml.replaced`, to read a per-machine setting back from, or to put the previous
profile back by importing that file with `--force`. That copy is not itself a profile (only
`*.toml` files are read as profiles) and goes away with `sbx app rm <name>`. A re-import of
an identical file keeps no copy and reports no loss.

A profile that is a link, into a dotfiles checkout say, is not replaced, `--force` or not:
the file it leads to would stay as it was. The import is refused, naming the link to remove
to import there, and so are `sbx bundle import` and `sbx net groups import` onto a link.

### Listing apps

`sbx app list` (alias `sbx app ls`) shows one row per app with its `HOME` column: the size of
the state a `--purge` would remove, and where that state lives. `--json` emits the same rows as a
document, with the sizes in **bytes** rather than `12.4 MiB`: the human column is a rendering of
that number, and a consumer compares and sums it.

:::warning The sizes are of the data, not of the space returned
Every size sbx prints for a home, a tree or a prune is the size of the **data** it holds. The disk can get back less, for
two reasons that stack: a volume with compression enabled stored those bytes smaller, so
removing a gigabyte of data frees less than a gigabyte of blocks; and a block shared with
another tree survives until the last reference to it goes. Only the filesystem knows either
number, so read it from [`sbx storage status`](storage), which reports what the volume holds
and, on an image, how much is waiting on a discard to return to the host.
:::

A home that holds a directory sbx cannot read, a cage having taken the permission off it, has its
size given as a minimum (`at least 8.0 KiB`), the total with it. A line below the table counts the
entries that could not be read, and `unreadable` does on each app in `--json`.
[`sbx app show`](#inspecting-an-app) marks the home, the pool and the entry that hold it.

The same caveat applies to [`sbx app show`](#inspecting-an-app), [`sbx app prune`](#pruning-undeclared-tools)
and [`sbx projects`](projects).

`--shared` measures the sharing instead of warning about it. It reads every file's extents in the
data directory, the way [`sbx store --shared`](store#what-each-subtree-holds-alone---shared) does,
with each app owning the trees `--purge` removes, and adds to each row what that app holds alone:

```
  freebuff-desktop     —        7.9 GiB (global + 1 project mise pool), 7.7 GiB exclusive
  open-design          —        5.1 GiB (global), 3.2 GiB exclusive
```

`exclusive` is the file data no other tree references: what `sbx app rm <name> --purge` frees
**inside the filesystem**. Here `open-design` holds 5.1 GiB, of which 1.9 GiB is shared with other
trees and stays after a purge. The figure is before compression, it leaves the shared nix store to
[`sbx gc`](gc), and on a volume the host gets it back once the space is discarded (see
[Releasing it](storage#releasing-it)). It takes a query per file, about half a minute on a data
directory of two million inodes; with `--json` each app carries `exclusive_bytes` and the document
an `unreadable` count.

| Reads | Means |
|---|---|
| `global` | the app's single shared home `<data>/apps/<name>/home`: a `home_scope = "global"` app (the default) |
| `N project home(s)` | one isolated home per project: a [`home_scope = "project"`](../apps/home) app |
| `N project mise pool(s)` | not a home: a per-project [mise pool](../apps/home#two-mise-pools-keep-a-global-apps-self-equips-aligned) a **global** app self-equipped a tool into |

So `global + 1 project mise pool` is one home plus a pool: not two homes.

Every launch creates the pool directory, so an app that has merely *run* in a project has an
**empty** pool there; an empty pool is **not listed** (it would report per-project state the
app does not have). Only a pool holding an installed tool counts. Its size is included in the
row's total either way, since `--purge` removes it. `sbx app show <name>` breaks the sizes
down per home and per pool, empty ones included.

### Removing an app

`rm <name>` deletes only the imported profile. Without `--purge` a missing profile is
an error (a project `[app.<name>]` overlay lives in that project's `.sbx.toml`: edit it
there); with `--purge` it is tolerated, since homes may remain after the profile is gone.
To also reclaim what a launch left on
disk, add `--purge`: it removes the app's [isolated home(s)](../apps/home): the
global one and any per-project ones: which hold the tools installed by the app's
`mise:` backends, its config, and its login/session state, freed immediately. A running
session of the app is a hard stop (stop it first with [`sbx session stop`](session#stop)).

A launch of the app still setting up has no session yet, and holds its project's store lock
until it has one; an `sbx upgrade` writing one of the project's locks holds it for the write.
The purge waits for every project the app has run in, then refuses if a
session started meanwhile. It also waits for a write of the app's channel lock under way, a
launch recording its first pin or an `sbx upgrade` rolling it, and a writer that comes later
waits for the purge. A first launch of the app in a project where it has never run is
not covered: what it is creating can be removed under it, and it fails or runs on a removed
home. Launching again recreates it; what is lost is the state the purge was asked to remove.

The global home is under the data directory's `apps/`, the per-project ones in each project's
tree under its `projects/`. When one of those places, or a project's tree, cannot be read, the
purge still removes what it found elsewhere, names the place and fails: any home there, and the
login state in it, is left. So is a home in a project whose store lock was not taken, when a
place the purge read to take the locks could not be read: it is named, with that place. The
global home is removed even then, so a launch of the app that was setting up in such a project
can lose it, like the first launch above. A file where one of those directories belongs is a
place that cannot be read too: remove it, then run the purge again.
`sbx app list`, with or without `--shared`, `sbx app prune` and `sbx app show` fail the same
way, by name as with `--all`, since the installed homes they read include those.

`--purge` on its own does **not** touch the shared per-project nix store, which backs
every app in a project. Add **`--gc`** (which requires `--purge`) to sweep the **current
project's** store in the same command: equivalent to running [`sbx gc --prune`](gc)
there, reclaiming the app's now-unreferenced `nix:`/`flake:` closures. For a global app
used in several projects, run the sweep in each of them (one command covers the current
project only). Use `sbx app list` to see which apps have an installed home to purge.

`--purge` also leaves your project tree alone. An app that keys state by the directory it
runs in wrote that state at the project root, in your tree, and taking it out is yours to
do: see [what an app writes in the
project](../concepts/decisions#what-an-app-writes-in-the-project-stays-where-the-app-puts-it).

Several names may be given in one call, like [`sbx projects rm`](projects). Each app is
removed on its own: a name that fails (no profile to remove, a live session holding its
home) leaves the others removed and only makes the exit code non-zero, while an invalid
name is rejected before anything is removed at all. A name repeated in one call counts
once, and the `--gc` sweep runs once for the whole call, since the store it collects is
shared by every app in the project.

## Inspecting an app

`sbx app show <name>` reports one app's **realized-on-disk** detail: the counterpart to
[`sbx config show --app <name>`](config), which shows what the app *declares*. It lists
the profile source, the app's isolated home(s) with on-disk size and what each one is made
of, and each declared package annotated with whether it is **actually installed**:

| Package | Installed reads |
|---|---|
| `mise:` | `installed <version>` (read from the app's home) or `not installed` |
| `deb:` / `appimage:` / `tarball:` / `binary:` | `pinned in N tree(s) (<hash>)`, the build lives in the [per-project store](../concepts/directory-layout); see [`sbx projects show`](projects), or `not installed` |
| `nix:` / `flake:` | `built in N tree(s)`, the project trees where this app's launch built it, host-side into the shared store, seeded per project; or `not installed` |
| inline `[flakes.<name>]` | `built <pname-version>`, read from the out-link the build leaves in the app's home; or `not installed` |

Each package line opens on its name, `<name> -> <backend>:<locator>`, as
`sbx config show --details` writes it: two `*:resolve` packages share the locator `resolve`, and
their names tell their lines apart. In `--json`, each entry of `packages` carries it as `name`.

The trees a package is built in are read from the data directory's `projects/` and `gcroots/`.
When one of those, or a tree in it, cannot be read, `show` names it and exits 1 rather than
report a built package `not installed`.

The warnings the app's own declarations were read with come first, on stderr: a key sbx does not
know, a field dropped for want of trust, an operation that may run an interpreter.

A name nothing declares is refused with the apps that are declared, after the warnings the
configuration was read with: an app whose profile cannot be read or parsed is not declared, and
the warning says why. When such an app has a home, `show` reports it and says that no package was
read. Why a launch of the app is refused, or its profile could not be loaded, is on a `refused:`
line (`refused` in `--json`).

### What a home is made of

Under each home, `show` lists what it holds, largest first, read from the disk. It names no
directory and knows no tool: the places a program keeps disposable data are open-ended, and a
view that recognised them would be a list to keep current and would still be wrong about the
next one.

Where a single entry holds nearly all of its level, the level below it is listed too, indented
under the line it explains. Half the homes on a working machine have that shape, and a line
reading `.local  5.2 GiB  99%` says nothing a total does not.

```
    global · 5.2 GiB
      .local                                5.2 GiB  99%
        .local/share                        5.2 GiB  99%
          .local/share/open-design          3.1 GiB  60%
          .local/share/pnpm                 1.9 GiB  35%
```

Nothing here says which entries are disposable, because nothing can: an app's own data and a
package manager's downloads sit side by side under one parent, and their names do not tell them
apart. Reading them is the reader's, and so is deciding.

The agent names what its home holds, so a name is printed with each control character, and
each character that reorders a line (a bidirectional mark, override or isolate), replaced by a
space, here, in `--json`, and in what [`--reset`](#resetting-an-app) reports it took. A
name shown that way is not the name on disk, so [`--drop`](#taking-a-named-entry) cannot be
given it; `--reset` still takes it.

A package a launch would not provision because an untrusted layer declared it reads
`withheld` (distinct from `not installed`, so it is not mistaken for a failed provision).

If the home holds mise tools that **no declared package accounts for**, neither the app's nor one
of the baseline it runs over, here or in the projects that home serves: a leftover from a
removed profile, or a dependency a `mise:` backend pulled in: they are listed under
`installed (undeclared)`, named as `[packages]` would declare them (e.g. `mise:pipx:hermes-agent`,
the provider recovered from mise's metadata rather than from the directory name mise gave it), so
the report shows everything that is actually installed, not only what the profile names.

The tools of a home that [`prune`](#pruning-undeclared-tools) leaves alone, its project gone or a
configuration it is launched under unreadable, are listed apart with the reason, under
`installed (<home>, may be declared)`: what the app declares here does not name them, and what
would say the rest cannot be read.

For a `"global"`-scope app, the report also surfaces its **per-project mise pools**: where
the agent's `nix:`-via-mise self-equips and the project's own `mise.toml` tools install,
aligned with each project's `/nix` store (see
[Two mise pools](../apps/home#two-mise-pools-keep-a-global-apps-self-equips-aligned)). Each
pool appears in the `disk` breakdown as `project <id> (mise pool)`, and its tools are listed
per project under `per-project self-equips`: kept distinct from the app-global declared tools,
since they are transient per-project state, re-resolved when a project's store lacks them.

Read-only: no trust gate, no launch, no network. `--json` emits the same model for scripting.

## Pruning undeclared tools

`sbx app prune <name>` removes the `installed (undeclared)` mise tools `show` surfaces: a
tool from a former profile, or one added by hand: from every home the app has. Each is
deleted from the home's `mise/installs/` and dropped from that home's `mise/config.toml`
`[tools]` so a later launch does not re-equip it. That file is rewritten whole or not at all,
and never through a link: when it cannot be (a link in its place or on the way to it,
anything there but a file of the size mise writes, a failed write), the tools are removed all
the same and a warning names the file, since the next launch installs them again. It
**previews by default** (listing what would go, with sizes) and applies only with `-y` /
`--yes`. The app's declared tools, its login/session state, and any `nix:`/`deb:`/`flake:`
build are left untouched: to remove the whole home instead, use
[`sbx app rm --purge`](#removing-an-app).

A tool is recognised as declared by the backend token mise recorded beside it, and otherwise by
its directory name, compared with the declaration on letters and digits alone, case aside: mise
installs `github:vinhnx/VTCode` as `github-vinhnx-vt-code`, which the token does not spell. The
version and the `[options]` of a declaration are left out of both comparisons, since mise records
neither there: `mise:node@lts` accounts for the `node` of the home. Two
tools whose names differ only by punctuation and case would therefore both count as declared, and
both be kept.

`--yes` (`-y`) is **refused while a session of that app is running**: the tools are in the home
that session is using, so deleting them takes an interpreter or a `PATH` entry out from
under a command in flight, and what the agent then reports looks nothing like what
happened. Stop it with `sbx session stop` and retry. The preview deletes nothing, so
it stays available either way.

A launch of the app still setting up has no session yet, and holds its project's store lock
until it has one; an `sbx upgrade` writing one of the project's locks holds it for the write.
The applying run waits for every project the app has run in, then refuses,
or skips the app under `--all`, if a session started meanwhile. It does the same, naming the
place, when a place it reads to take those locks cannot be read. As with `sbx app rm --purge`,
a first launch of the app in a project where it has never run is not covered.

The same refusal covers the case where sbx cannot tell: if the session registry itself
cannot be read, `--yes` refuses and says so rather than treating an unreadable registry
as an empty one. Under `--all` that refuses the whole sweep, since naming the apps to skip
needs the answer the registry could not give. The preview never asks the registry, so it
keeps working.

A home is swept against what the cages that use it are given: the packages of the app and those of
the baseline it runs over, in the working directory and in the projects the home serves. The home an
app has in one project is read against that project's configuration, wherever the command runs; its
global home against those of all the projects it was launched in, approved or not. The tools the
mise files of those projects ask for count as declared too, since a launch there looks for them in
that home; a mise file that cannot be read leaves the home alone, named, and the command exits
non-zero. A home whose project is gone, or not named by its tree, is left alone and named in a note,
and [`sbx projects rm`](projects#rm) removes it with the tree. A project that is gone does not hold
back the global home.

Which tools are undeclared is read from the configuration, so the sweep is **left alone
while the configuration cannot be read whole**: a config file that exists and cannot be
read declares no tool at all, a bundle the app uses and that cannot be found leaves out the
tools it carries, a project changed since it was approved waits for its re-approval, and an
app whose profile is there but could not be loaded, or whose profiles directory cannot be
read, is missing from the configuration, or holds only what the project adds to it. Every declared
tool would otherwise read as undeclared. The preview and `--yes` both name the
reason and the apps left alone, and exit non-zero; under `--all` the apps whose own
configuration reads whole are still swept, and so are the homes other than those of a project
whose configuration is the one that cannot be read. `--stale`, `--drop` and `--reset` read the home
rather than the configuration, and go on.

### Taking a named entry

`--drop <entry>` removes one entry of each home, named relative to the home exactly as
[`show`](#what-a-home-is-made-of) lists it, on top of the undeclared mise tools `prune` sweeps
without it. The flag repeats.

```sh
sbx app prune hermes-desktop --drop .rustup --drop .npm
```

Nothing about the name is interpreted, and that is the design rather than a gap: what a
directory holds is yours to judge, because an app's own data and a package manager's
downloads sit side by side and their names do not tell them apart. sbx lists what is there
and removes what you name.

A name that resolves outside the home is skipped rather than followed, including one whose
parent turned out to be a symlink. A link that stays in the home is taken itself, at the size of a
link, and what it points at stays. A name that is not there reports nothing. It previews by
default, like every other form of `prune`.

Whichever form it takes, a prune names on stderr each entry it could not remove and each directory
it could not look into, and exits 1. A directory is renamed to `.sbx-removing-<number>`, beside
where it was, before it is emptied. So a removal refused or cut short half-way leaves no tool or
directory in part at its own name: the message says under which name the rest is, and the same
command run again takes it.

### Resetting an app

`--reset` takes everything: every home, its configuration and its login state included, and
the per-project [mise pools](../concepts/directory-layout) a global app self-equipped into.

```sh
sbx app prune hermes-desktop --reset          # what would go
sbx app prune hermes-desktop --reset --yes    # take it
```

What survives is what the app **declares**, so the next launch builds the home again from
the profile: tools reinstall, and you sign in again. That is the difference from
[`rm --purge`](#removing-an-app), which takes the declaration too and leaves nothing to
launch.

It acts on one named app rather than under `--all`, and it stands instead of the other
flags rather than beside them. A live session of the app refuses the **applying** run, the
way it refuses any applying prune; the preview stays available, since it deletes nothing.

### Sweeping every app

`--all` sweeps every app that has an installed home instead of one named. It widens the
scope the way [`sbx gc --all`](gc) does, though the two widen different things. Naming an
app **and** `--all` is refused, since neither would clearly govern. `--drop` composes with
it, so one entry can be taken from every app at once.

:::tip Start with the preview
`sbx app prune --all --drop .npm` lists what every app holds under that name, with sizes, beside its
undeclared mise tools, and removes nothing. That is the number to look at before deciding, and
[`sbx app list`](#listing-apps) shows what each app holds in total.
:::

The sizes it prints carry the same caveat as everywhere else: see
[what a size means](#listing-apps).

### Dropping stale versions

`--stale` also drops, from each of the app's pools, an installed **version** that no activation asks
for. This is a different question from an undeclared tool: the tool can be declared and current
while an older version of it sits in a per-project pool that nothing reaches. That happens
because a global app's install pool is scoped per project (see
[Two mise pools](../apps/home#two-mise-pools-keep-a-global-apps-self-equips-aligned)), so a
version equipped there stays behind when the app's own record moves on.

Two files are read to decide: the app's activation record, which is app-global and lives in its
home, and the project's mise file, where a `mise use` without `-g` writes. The pool in the app's
home answers for more than one project: a cage takes a tool from it before installing its own, so
the mise file of every project the app has a pool in is read for it too. An alias such as
`latest` or `2` is resolved **against the pool**, by following the link mise wrote beside the
version, rather than compared as text: a pool whose `latest` points at the version an activation
names is asking for it. Where the pool holds no such link, `2` keeps the versions that begin with
`2.` or `2-`. `prefix:2` is read as `2`. A version written in a form that does not say
which entry of the pool it means (`latest` with no link, `ref:main`, `sub-1:27`, a `path`, a
template) keeps every version of that tool.

Plain `prune` takes an undeclared tool out of the activation record, and `--drop` can take the
record itself. It is read before either, so a version it names is kept by this run, applied or
previewed, and a version inside a tool or an entry already taken is not counted a second time.

A third source joins them for a per-project pool: the activation record of every other app that
has run in the same project, whether or not it installed anything there. Where the project sets
[`[apps] share_install_pools`](../configuration/packages#apps-share_install_pools-when-two-apps-in-one-project-equip-the-same-tool),
a version this app equipped and no longer asks for may be the one a neighbour found here and
therefore never installed itself, and a sweep reading this app's records alone would take it out
from under a neighbour. Those records are read whether or not the project shares its pools: with
sharing off they name versions no launch resolves from this pool, so reading them can only keep a
version, never remove one. A project that does not share therefore sees `--stale` free the same
disk or a little less, never more. The neighbour most likely to rely on this pool is one that
found everything here, so it is counted even when its own pool holds nothing; and a project whose
list of apps cannot be read leaves the pool alone, as an unreadable file below does.

What it deliberately leaves alone: a tool no activation mentions at all (that may mean the file
asking for it was not among those read, and a tool the app does not declare is what plain
`prune` is for), and a pool or a per-project home whose project directory is gone, or whose tree
does not name its project. Each of those is named in a note; its tree is removed whole by
[`sbx projects rm`](projects#rm).

A pool is read below the home or the pool directory without following any symlink. The agent
writes both the pool and the activation record that decides what is stale, so a link there would
point the sweep at a directory that is not a pool. A pool reached through one is skipped, and so
is a tool directory that is a link.

Every file that says what to keep has to be read, or the pool it governs is **left alone**. An
activation record must be a regular file, not a link, and the project's mise files are read the
way [the trust gate](../concepts/trust) reads them; each is bounded in size, and a `.tool-versions`
is read in its own format. A file that is there but is something else, too large, or does not
parse is named in a note, the pool's stale versions stay, and the sweep exits non-zero. Reading it
as empty instead would narrow what is kept and delete a version that file asks for. The project's
`.sbx.toml` is held to the same, since the files it adds with
[`mise_files`](../concepts/trust#other-mise-files-mise_files) are among them. So is the record of
which project a tree belongs to: one that is there and names no project leaves the tree's pool and
the app's global home alone, until `sbx projects rm <id>` removes that tree by its id.

Under `--all`, an app whose session is running is **skipped and named** rather than refusing
the whole sweep, so one live agent does not hold up the rest; the sweep then exits non-zero
so a script notices that not everything was covered.

## Examples

The two imports read [a copy of the repository](../apps/#get-the-shipped-profiles); the launches
run from your project.

```sh
sbx bundle import examples/bundle/claude-code.toml   # what the agent requires
sbx app import examples/app/claude-code.toml
sbx app run claude-code                # launch with its own isolated home
sbx app run claude-code -- -c          # resume the previous session
sbx app run claude-code --net none     # one run with no network
sbx app run claude-code --net-learn    # learn the egress rules it actually needs
sbx app run claude-code --net-learn=exact --dry-run   # preview its exact endpoints
sbx app run claude-code --proc-learn   # learn the programs it runs, and move to `ask`
sbx app list                           # imported profiles + installed homes
sbx app list --shared                  # …and what purging each one frees
sbx app show claude-code               # what this app has actually installed on disk
sbx app prune hermes                    # preview undeclared mise tools in hermes' home
sbx app prune hermes --yes              # …and remove them
sbx app prune hermes --stale            # …and versions nothing asks for any more
sbx app prune hermes --drop .rustup     # …and one entry `sbx app show` listed
sbx app prune hermes --reset --yes      # empty its home entirely, keeping the profile
sbx app prune --all --drop .npm         # …for every app, with what each holds under that name
sbx app export claude-code > my-claude.toml
sbx app rm claude-code --purge         # remove the profile, home, and tools
sbx app rm claude-code --purge --gc    # …and sweep this project's nix store too
sbx app rm claude-code hermes --purge  # several apps in one call, each on its own
```

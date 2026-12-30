---
description: "Roll managed toolchains forward by re-resolving and rewriting their locks."
---

# `sbx upgrade`

```
sbx upgrade [all|nix|mise|distro|provision|self] [-a <name>] [--project <path>] [-n]
```

Roll managed channels forward by re-resolving and rewriting their locks, so versions
advance **only here**, never on an `sbx` binary update. `self` is that binary update: it
replaces `sbx` and rolls no channel.

| Target | Rolls |
|---|---|
| `all` | every channel, and the bundles' install steps under their own guards (the default) |
| `nix` | the nixpkgs channel (base userland + native `nix:` packages) |
| `mise` | the mise engine, the project's mise tools (`nix:` and [the rest](../housekeeping/upgrade#the-projects-own-mise-tools)), `mise:` packages, and the [task tool pool](../tasks/execution#the-task-tool-pool) |
| `distro` | the declared [`distro`](../configuration/distro) image, re-resolved to the digest the registry serves now |
| `provision` | re-run the apps' [bundle install steps](../configuration/bundles#the-install-step) in-cage, regardless of their guards |
| `self` | the `sbx` binary, replaced with what its release serves now; never part of `all` (see [Upgrading sbx itself](#upgrading-sbx-itself)) |

| Flag | Effect |
|---|---|
| `-a, --app <name>` | narrow the roll to one app, across every channel it rides (`--app=<name>` also accepted) |
| `--project <path>` | roll another project instead of the current directory (`--project=<path>` also accepted) |
| `-n, --dry-run` | say what each channel would move to, writing no lock and installing nothing (see [Checking before rolling](#checking-before-rolling)) |

The five package backends (`flake`, `deb`, `appimage`, `tarball` and `binary`) are
**not targets**. `all` rolls every one of them, and to advance a single app you name the
app rather than its backend: `sbx upgrade --app <name>`, or
[`sbx app upgrade <name>`](app#advancing-an-app), which is the same roll under its own
name. They were targets only while there was no per-app unit to narrow by, which made
advancing one app start with reading its profile to learn which backend it rode.

What stays typable is the work **no app carries**: the nixpkgs revision, the mise engine
with the project's tools and task pool, and the distribution image. Plus `provision`,
which is not a backend at all but the forcing of an install step, and `self`, which is
not a channel.

The [web console](web#upgrades) runs the same command from a page, `self` excepted.

See also: [Upgrading toolchains](../housekeeping/upgrade) · [Provisioning](../concepts/provisioning) · [`nixpkgs`](../configuration/nixpkgs) · [`packages`](../configuration/packages).

## Behavior

`sbx upgrade` is **context-aware**: it re-resolves the source the target directory
tracks and rewrites *that* lock (a trusted project pin → the per-project lock, else the
global one). This is the only way a *channel* pin (`nixos-23.11`) advances within
itself. Lock writes are atomic (a reader sees old-or-new, never torn). A write to one of the
project's own locks waits for an [`sbx gc`](gc), an [`sbx projects rm`](projects) or an app
purge working on the project's tree, and says which file it waits for.

Each source nix resolves for a roll is asked of the network afresh: the channel, a
`flake:` reference, a package index or a release, even one a launch resolved minutes ago.
Where the network does not answer, nix hands back the answer it had before and still
succeeds. A roll refuses that answer rather than reporting the lock up to date: it says
the source `could not be checked`, quoting nix's warning, keeps the lock as it was, and
exits non-zero. A launch, which may run offline, keeps the answer nix had. Asking afresh
costs one request to the GitHub API for each branch nix resolves there, counted against
the anonymous ceiling of 60 an hour per IP unless nix's own configuration gives it a token
(`access-tokens`).

`all` carries on past a channel that fails. Each one reports its own outcome, what the others
moved stays moved, and the command exits 1, so running it again retries what failed.

Two things are left out with a warning and no failure: an app whose launch is refused, and, on a
host that cannot run a cage, everything a roll does in one (`mise:` packages, the project's own mise
tools, the install steps).

A roll resolves what the configuration declares, so it leaves alone what it cannot tell. When the
global config or the project's `.sbx.toml` cannot be read, or the project changed since it was
trusted, a launch refuses; `sbx upgrade` names the parts that layer decides, leaves their locks as
they are, rolls the others and exits 1:

| Set aside | Still rolled |
|---|---|
| the global config | the channel and the image of a project that declares its own, and the project's `nix:` tools |
| the project, unreadable or changed | the mise engine |

A dry run leaves the same parts out. Fix the file, move it aside or re-approve the project with
[`sbx trust`](trust), then run it again. A project never approved is not in this case: its pin is
withheld, as at launch, and the global channel is what its cage uses.

- `sbx upgrade nix` rolls the base channel, leaving the mise engine lock untouched.
- `sbx upgrade mise` rolls the mise engine + the project's `nix:` tools + `mise:`
  packages (an in-cage `mise upgrade` per home) + the declared operations' tool pool
  (host-side, under a `task pool` line), leaving `nixpkgs.lock` intact. A declared
  `mise:` package that is still not installed once the roll has run (its first install
  failed, say on an attestation host the egress allowlist refuses) fails its home with
  mise's output, instead of being reported up to date. So does a package, or a tool of the
  project's mise file, whose registry could not be asked what is newest. Each home's line gives the versions
  it moved between, read from the pool before and after the roll where mise does not give
  them itself, as it may not for a package declared by an alias (`mise:node@lts`).
- `sbx upgrade provision` re-runs the bundle install steps, one cage per app, with
  `SBX_UPGRADE=1` so each step installs whatever its guard would have said. `all` runs
  the same steps without it, leaving each guard to decide, so an agent whose guard
  compares the upstream release advances there and one whose guard cannot tell does not.

### Checking before rolling

`-n, --dry-run` resolves every channel the roll would and writes no lock: nothing
is installed, and no install step runs. Resolving is not free: reading where a channel or a
`flake:` now points downloads that repository's source. It takes the
same target, `--app` and `--project`, so it answers for exactly the roll it precedes, in
that roll's words:

```
$ sbx upgrade --dry-run
sbx upgrade --dry-run — nix channel
  channel: nixos-unstable  (default)
  already at the latest revision 151fa4e — nothing to do.
sbx upgrade --dry-run — mise packages
  aider ......... up to date
  claude-code ... 1 would roll
       aqua:anthropics/claude-code 2.1.292 → 2.1.293 — would roll forward.
  codex ......... 1 would roll
       aqua:openai/codex 0.160.1 → 0.161.0 — would roll forward.
  2 would roll: claude-code, codex.
sbx upgrade --dry-run — deb packages
  deb:github:aaif-goose/goose: https://github.com/aaif-goose/goose/releases/download/v1.52.0/goose_1.52.0_amd64.deb → https://github.com/aaif-goose/goose/releases/download/v1.53.0/goose_1.53.0_amd64.deb — would roll forward (the new content is hashed when it is downloaded).
  deb:github:stablyai/orca: same URL — whether its content changed is only known by downloading it.
sbx upgrade --dry-run — bundle install steps
  trae: carries an install step, which records no version — not checked.
```

What a version is depends on the channel:

| Channel | What a dry run reports |
|---|---|
| `nix`, the mise engine | the nixpkgs revision, not the version of each package built from it |
| the project's `nix:` tools | the version each request resolves to |
| `mise:` packages | the installed version and the one `mise upgrade --bump` would install |
| `flake:` packages | the revision |
| `deb`, `appimage`, `tarball`, `binary` | the download URL, compared with the pinned one |
| `distro` | the image digest |
| `self` | whether the release serves another build |

**The prebuilt backends download nothing.** They pin a content hash, and only a download
computes one. A source that now names another URL (a new GitHub release asset, a new apt
index entry) is reported with both URLs; a URL that did not move is reported as
unverified, since the bytes behind a fixed address may still have changed. A
`<backend>:resolve` command that prints the URL already pinned is reported as unchanged,
which is the roll's own decision there: it does not fetch that artefact either. The
command runs with the base tools only, without the project's own packages, which a dry
run does not build. A `deb:apt:` repository met for the first time has its signature
checked as a roll checks it, with the key fetched from `keys.openpgp.org`, and that key is
named without being pinned: the roll [pins it](../configuration/packages#signed-apt-indexes).

**`mise:` packages are asked in each app's cage**, with the app's egress and environment
and without its install steps, services or equip. `mise outdated --bump` names where
`mise upgrade --bump` would go, under the same `minimum_release_age` window and the same
exemptions, so a release too fresh to install is not announced. A package declared with a
version or an alias (`mise:node@24`, `mise:node@lts`) rolls within it, to the newest release
it names, and that is the move announced: from `mise outdated` without `--bump`, or from
what is installed when the release is there already. It is a second command,
not the roll minus a write: a release that would then fail to install is still announced.
An app never launched has nothing installed and is named as such without a cage
(`never equipped — its next launch installs the latest release`); a tool
declared since the app's last launch is named as not equipped yet; a tool whose registry
refused the lookup is named as not checked rather than as current. The cage carries only the
app's `mise:` packages, so asking it builds and downloads none of the others.

A group, or a resolve command, whose cage would first pin a lock (a channel never resolved
in this project, an image never unpacked) is named as not checked, since a dry run writes
no lock. So is one in a project never launched: building its cage would first create the
project's store and fill it with the base userland, which is a launch's work.

**What a dry run cannot report, it names.** An install step records no version (it may
install the agent, rebuild part of a package or write a setting), so the apps that carry
one are listed as not checked, and `sbx upgrade provision --dry-run` is
refused. The declared operations' [tool pool](../tasks/execution#the-task-tool-pool) is
not checked either. `sbx upgrade self --dry-run` reads the release's checksum, or the
newest stable tag, and says whether another build is served, without downloading it.

### After a roll that moved the store

Three channels resolve to nix store paths, so rolling one **repoints them**: `nix` rolls
the channel, `flake` builds through `nix build`, and `mise` re-resolves the project's
`nix:` tools. An app home built against the old paths can be left holding a reference to
one that is gone: a virtualenv is the clear case, since its `bin/python` is a symlink
into the store. When such a roll replaces a revision that was locked before, the run
closes by naming the apps whose [install
steps](../configuration/bundles#the-install-step) build against those paths, and only
those: the three do not repoint the same paths. A replaced `flake:` pin reaches the apps
riding one; the project's `nix:` tools are equipped in every cage, so they reach all of
them; a base revision reaches an app only through [the lock that app
resolves](#an-apps-base-channel): its own, which an unscoped roll leaves alone, or the project's
when the project pins `nixpkgs`.

```
sbx upgrade — flake packages
  flake:github:owner/agent#desktop: 1111111 → 0e251e2 — rolled forward.
  the store paths moved: the install steps of agent-desktop build against them, so an app
  home may now hold a reference to a path that is gone. Each repairs itself at its next
  launch — or now, with `sbx upgrade provision`.
```

It is a pointer, not a failure: each home repairs itself the next time the app launches,
provided the step's guard [tests what has to work rather than what has to
exist](../configuration/bundles#rolling-an-install-step-forward). Running `sbx upgrade
provision` only brings that repair forward, which is worth doing when you would rather
find a broken build now than at the next launch.

The other channels stay silent here, and on their mechanism rather than by omission:
`deb`, `appimage`, `tarball`, `binary` and `distro` place their own content-hashed
artifacts, so none of them moves a path a home points into. Under `mise` it is the project's `nix:`
tools that qualify the channel, and only those: the engine runs host-side out of its own
private home, and `mise:` packages are downloads inside each app's home, so neither can
leave a home pointing into the store. `all` says the same thing in its own words, naming
the channel it does not roll.

A roll that fails with `403 rate limit exceeded` and `github auth: no` is not a
misconfiguration: mise's `aqua:` backend reads the GitHub API, whose anonymous ceiling is
60 requests an hour per IP, and a cage inherits no token from your shell by design. See
[authenticating the GitHub API](../configuration/secret#worked-example-authenticating-the-github-api).

### The distribution image

`distro` asks the registry what the locator resolves to now and rewrites the lock. A
moving tag advances to the digest served today; a locator that already carries a digest
resolves to itself and reports no change, which is what a pin means. Nothing is fetched
here: the new root filesystem is unpacked at the next launch, so a roll costs one request
and the download happens when you actually run something.

Which lock is rewritten follows the layer that named the image: a project that declares
its own gets a lock under that project, and a global declaration is pinned once for the
host. That is the rule the [nixpkgs channel](../configuration/nixpkgs) follows, so a
project's image and its revision move together or not at all.

A cage on the hermetic nix userland has no image, so this target reports nothing: there is
no channel to roll.

### Rolling one app

`-a, --app <name>` narrows the roll to a single app, across **every channel that app
rides**:

```
sbx upgrade --app freebuff-desktop   # everything this app declares
sbx upgrade provision --app trae     # just its install step
sbx upgrade mise --app openfox       # just its mise: packages
```

What a narrowed roll reaches is the app's own layer (its `[packages]` and the
[bundles](../configuration/bundles) folded under it), plus its install steps and the
`mise:` set its cage equips. What it leaves alone is everything project-wide: the mise
engine, the project's `nix:` tools, the task tool pool, the project baseline's packages,
and the distribution image, which no app can declare. A `mise:` package of the baseline is the
exception: the app's cage equips it too, so the copy in the app's home rolls, and the one `sbx run`
uses does not.

It also **prunes nothing**. Dropping a lock entry that no layer declares any more is a
statement about the project, and a roll narrowed to one app never makes one, so another
app's pin is never touched.

An app name that selects no work is refused with the reason: unknown, unlaunchable,
declaring nothing of its own, or not riding the channel you typed. None of them reports
a clean roll of nothing. Without a name, a roll installs nothing in the home of an app whose
launch is refused: a warning names the app and gives the reason, and the exit code answers for
the rest. What the app's packages are pinned to is in the project's locks, and rolls with them.

Naming one app also **forces** the install step, exactly as `sbx upgrade provision` does:
a user who typed the name is asking for that app to be re-installed, not polled. Only an
unscoped `all` leaves each step's own guard in charge, because forcing there would mean a
cage and a download for every app in the project.

### An app's base channel

An app does not follow the global nixpkgs channel. Its base userland and its `nix:`
packages resolve against a lock of the app's own, so:

- `sbx upgrade nix` rolls the channel for the project and leaves every app where it is, unless the
  project pins `nixpkgs`: the apps launched there follow that pin.
- `sbx upgrade nix --app <name>` rolls that one app, and nothing else.

The first time an app runs, its lock is seeded from the global channel's, so an app that
existed before this and an app created today both start where the base already is.
Nothing moves it afterwards but a roll naming it.

An unscoped roll says how many apps its revision left behind, so a run that deliberately
leaves them alone never reads as one that covered them:

```
sbx upgrade — nix channel
  channel: nixos-unstable  (default)
  rolled forward 1111111 → 0e251e2 — the new base and tools download on the next launch.
  4 app(s) are pinned on another revision and not rolled here — `sbx upgrade nix -a <name>`
  advances one.
```

An app seeded at the revision the roll confirmed is not counted: it is already where
naming it would put it, so the line is absent on an installation with nothing behind.

`sbx upgrade nix --app <name>` is refused in a project that **pins** `nixpkgs`. A pin
outranks an app's own lock, because an app launch also builds the project's declared
packages and those must come from the pinned revision. There is no app-only revision to
roll there, and rolling the pin under a per-app flag would be project-wide work. Run
`sbx upgrade nix` to roll the pin for the whole project, or launch the app from a
directory that does not pin. `sbx upgrade --app <name>` and `sbx app upgrade <name>`, which
ask for everything the app rides, say in a note that the pin stays and roll the rest, which is
nothing for an app that has `nix:` packages alone.

`sbx config show --app <name>` prints the revision that app is on, which is how you see
whether it has drifted from the project's.

An app name that selects no work is refused with the reason and, where another command does the
work, that command, as [above](#rolling-one-app).

### Targeting another project

By default a roll acts on the project in the current directory. `--project <path>` runs
the whole command against another project instead: identical to `cd <path> && sbx
upgrade`, with the same trust gate, pin, and per-project locks, even where `<path>` writes
a name in another case in a directory that folds case. The path must be an existing
directory. This matters for the per-project backends (`flake:`, `deb:`,
`appimage:`, `tarball:`, `binary:`, the `nix:` tools, and the in-cage `mise:` roll): an app's pins
and equipped tools live in the store and lock of the project it is launched from, so
rolling that project is how they advance. The host-global parts (the nixpkgs channel
when no project pin, and the mise engine) roll the same regardless.

### Upgrading sbx itself

`sbx upgrade self` replaces the `sbx` binary with what the release it was published as
serves now. A published build knows that release: [`sbx version`](version) names its tag
and commit, as in `sbx 0.1.0 (latest, 0a9ad1c)`.

- **A rolling tag is fetched again.** `latest` (and `nightly`) is republished on every
  build, so following it means fetching the same tag.
- **A version tag follows the newest stable release**, and never steps back: a build of
  `v2.1.0-rc1` stays put while the newest stable release is `v2.0.0`.

The checksum published beside the binary is read first, afresh each time. When it names
the binary running now, nothing is downloaded and the command says it is up to date. When
the network does not serve it, the command fails rather than reading nix's cached copy as
current.
Otherwise the new binary is downloaded through sbx's own nix with that digest enforced,
so a download that does not match never lands. It is written beside the old one, run
once with `--version`, and renamed over it only if that run succeeds within 30 seconds: a
binary that does not run on this machine never replaces one that does. The version it
reports must name the release it was fetched from, since the next `sbx upgrade self`
follows the release the binary names. It keeps the permissions the old one was installed
with, and when the old one was removed while the download ran, nothing is written in its
place. A checksum file that names a file, as `sha256sum` writes one, must name this
binary's asset, or nothing is downloaded.

```
$ sbx upgrade self
sbx: replaced /home/me/.local/bin/sbx: sbx 0.1.0 (latest, 4b33e68) → sbx 0.1.0 (latest, 0a9ad1c)
```

What it refuses, and what to do instead:

| Case | Why | Instead |
|---|---|---|
| a build from source | it has no release to follow | rebuild it, or install a release with the [installation script](../getting-started/installation#install-a-released-binary) |
| a binary in a directory you cannot write | it was installed by something else | replace it the way it was installed |
| the Lima guest on macOS | provisioning installs, as root at each start, the release the instance was created with | `limactl stop sbx && limactl start sbx` on the Mac, which brings a rolling release such as `latest` to its newest build |
| `--app` or `--project` beside it | the binary belongs to no app and no project | drop them |

`self` is never part of `all`, nor of a bare `sbx upgrade`: rolling the project's
channels is not a request to replace the program running them. Sessions already running
keep the `sbx` they started with until they end, since the rename gives the path a new
file and leaves the old one to whatever still runs it.

The checksum comes from the same release as the binary. It proves the download whole,
not the release genuine: a tampered release would carry a matching checksum. That is the
limit the installation script states for the same check. While `latest` is being
republished it serves neither the old build nor the new one whole, and the command then
fails and says to try again in a few minutes.

## Examples

```sh
sbx upgrade                        # roll everything, current directory
sbx upgrade --dry-run              # what `sbx upgrade` would move, writing no lock
sbx upgrade nix                    # just the nixpkgs channel
sbx upgrade mise                   # the mise engine + tools/packages
sbx upgrade --app freebuff-desktop # roll one app, whatever it rides
sbx upgrade --project ~/work/api   # roll everything for another project
sbx upgrade distro                 # re-resolve the declared image's tag
sbx upgrade self                   # replace sbx with what its release serves now
```

See [Upgrading toolchains](../housekeeping/upgrade) for the lock model and the
"seeded not baked" contract.

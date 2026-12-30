---
sidebar_label: "packages"
description: "Tools provisioned into the cage, declared by backend: `nix:`, `mise:`, `flake:` and the prebuilt resolvers."
---

# `packages`: tools by backend

Tools to provision into the sandbox, declared as `name = "<backend>:<locator>"`.

```toml
[packages]
jq       = "nix:jq"
ripgrep  = "mise:aqua:BurntSushi/ripgrep"
myagent  = "flake:github:owner/repo#default"
```

The **name** is a free label: the merge key across layers and the on-disk root name.
The **value carries a mandatory backend prefix**. `packages` is a **security field**:
honored only from a trusted source, whatever the backend.

The name is also where its build is rooted, in the project's directory under the data
directory's `gcroots/`: a `nix:` or `flake:` entry under the name itself, a prebuilt one under
`<backend>-<name>` (`deb-foo` for `foo = "deb:…"`), each beside a `<root>.expr` file that
records its build. An app's launch roots every package it provisions, the project's included,
in `apps/<app>/` of that directory, so two apps may give one name to two programs, and each
keeps its own build. A launch refuses two entries that would share one of those names, such as
a `nix:` entry named `deb-foo` beside a `deb:` one named `foo`, or `jq.expr` beside `jq`, and
an entry named `nix-tools` or `apps`, where the project's `nix:` mise tools and the apps' roots
go. It names them before anything is built: rename one.

The load drops, with a warning, an entry whose name holds anything but letters, digits, `_`,
`-` and `.`, or whose value no backend reads. `sbx config set` refuses to write either.

See also: [Provisioning](../concepts/provisioning) · [`[tools]` (mise)](tools) · [`sbx search`](../cli/search) · [`sbx upgrade`](../housekeeping/upgrade).

## Why declare tools here

A cage starts with no host `/usr` and no host `/nix`: only the base userland `sbx` provisions. A tool the project needs (a compiler, a linter, an agent CLI) therefore has to be provisioned on every launch, pinned so two machines get the same bytes, and present on `PATH` without manual steps. That is what `[packages]` is for: each entry names what to provision and which backend provisions it, the launch provisions it before the cage exists, and [`sbx upgrade`](../housekeeping/upgrade) is what moves the pin afterwards.

If what you need is not a tool, reach for the field that names it instead: [`distro`](distro) for the substrate the cage runs on (an old glibc, a vendor SDK), [`[tools]`](tools) for the project's own mise toolchain, and [bundles](bundles) plus `use` when several apps need the same tool with the same egress and credential.

Security framing: each entry is a supply-chain choice (who built the bytes the cage runs), so `[packages]` is trusted-only and an untrusted project's entries are dropped before anything is built. A tool a trusted layer declares under the same name stays as that layer declared it. Provisioning runs host-side into a shared store no cage can write, and an agent's self-equips land in its own project's copy, so one project can never poison another project's tools.

## The mandatory backend prefix

There is **no bare form**. A value with no recognized prefix is **dropped with a
warning** naming the fix: this is fail-closed, so a typo never silently mis-routes to
nix.

| Prefix | Where it is built | Freshness | Offline |
|---|---|---|---|
| `nix:<attribute>` | host-side, into the shared store | tracks the nixpkgs channel | yes (seeded, durable) |
| `mise:<token>` | in-cage, via `mise use -g` | upstream-direct, fetched at launch | first launch needs network |
| `flake:<ref>` | host-side, via `nix build` | resolved at the first build in each project, then kept until `sbx upgrade` rolls it | yes (seeded, durable) |
| `deb:<url>` · `deb:github:…` · `deb:apt:…` · `deb:resolve` (+ `[deb.<name>]`) | host-side, from a prebuilt `.deb` | pin-on-first-use, rolled by `sbx upgrade` (the `resolve` form auto-discovers the newest version) | yes (seeded, durable) |
| `appimage:<url>` · `appimage:github:…` · `appimage:resolve` (+ `[appimage.<name>]`) | host-side, from a prebuilt `.AppImage` | pin-on-first-use, rolled by `sbx upgrade` (the `resolve` form auto-discovers the newest version) | yes (seeded, durable) |
| `tarball:<url>` · `tarball:resolve` (+ `[tarball.<name>]`) | host-side, from a prebuilt `.tar.gz` | pin-on-first-use, rolled by `sbx upgrade` (the `resolve` form auto-discovers the newest version) | yes (seeded, durable) |
| `binary:<url>` · `binary:resolve` (+ `[binary.<name>]`) | host-side, from a program downloaded as itself | pin-on-first-use, rolled by `sbx upgrade` (the `resolve` form auto-discovers the newest version) | yes (seeded, durable) |

### `nix:`: a nixpkgs attribute

```toml
[packages]
node = "nix:nodejs"
jq   = "nix:jq"
```

Provisioned **host-side** from the pinned nixpkgs channel into `sbx`'s store, its
`bin/` prepended to the cage `PATH`. Durable and offline-reusable (seeded into the
per-project store). Use [`sbx search <query>`](../cli/search) to find attribute
names. Advances with [`sbx upgrade nix`](../housekeeping/upgrade).

A package must provide a `bin/`: one that ships only libraries, headers or data stops the
launch, with an error that names it.

#### Unfree packages build without asking

Some tools ship a proprietary (`unfree`) nixpkgs derivation: a vendor agent CLI whose
upstream is closed-source, or a server tool under a source-available licence. nixpkgs
refuses to evaluate those unless it is told to allow them, and `sbx` tells it to.

This is not a special case reserved for packages known to be proprietary. **Every**
`nix:` entry in `[packages]` is built with the allowance in place, because a licence
cannot be known before evaluating and an attribute is not offered twice. A free package
is unaffected: the derivation is identical either way, and the allowance shows only on
an attribute that would otherwise have been refused.

What that means for you: writing `nix:<attr>` accepts that attribute's licence on your
behalf, and `sbx` will not stop to ask. The declaration is treated as the deliberate act,
which is why it is [trusted-only](../concepts/trust): an untrusted project's `[packages]` are dropped
before anything is built, so no project can trigger a build by being opened.

**`sbx` does not report which of your packages were unfree.** To ask nixpkgs yourself:

```console
$ nix eval 'nixpkgs#vault.meta.unfree'
true
$ nix eval --raw 'nixpkgs#vault.meta.license.spdxId'
BUSL-1.1
```

The allowance is confined to this one import and is evaluated purely, so nothing is
unpinned by it: it is a *licensing* gate, orthogonal to `sbx`'s code-trust boundary. It
never reaches the in-cage `sbx mise install nix:` self-equip path, which is a different
builder.

`mise:nix:<pkg>` routes to mise's nixhub resolver: a way to get a nix package with
mise's own version selection, not a third nix path. **Prefer plain `nix:<pkg>` in an
app's `[packages]`:** a global app's `mise:nix:` tool has its install record pinned in
the app-global pool while its `/nix` store path is per-project, so it can misalign across
projects (see [Two mise pools](../apps/home#two-mise-pools-keep-a-global-apps-self-equips-aligned)).
A plain `nix:` package is host-provisioned and seeded into each project's store, aligned by
construction: sbx warns when a global app declares `mise:nix:`.

### `mise:`: a mise backend

```toml
[packages]
codex = "mise:aqua:openai/codex"
tool  = "mise:npm:some-cli"
```

Equipped **in-cage** with `mise use -g --pin <token>` at launch, fetched upstream-direct
(so it is fresher than nixpkgs but the first launch needs network). Any mise backend
works: `aqua:`, `github:`, `npm:`, `cargo:`, a plain registry token, etc. Advances
with [`sbx upgrade mise`](../housekeeping/upgrade).

The equip and the roll run mise as if started at `/`, outside the project: the tool's pool is
shared by every project the app is launched from, so the project's own `mise.toml` does not
shape it. That file still equips the project's tools in the same cage; it just does not decide,
say, which `node` an `npm:` package of the app installs with.

mise's own tool options ride the token in brackets, and a declaration may carry them:

```toml
[packages]
kilo = "mise:github:Kilo-Org/kilocode[version_prefix=v]"
```

This one matters for a repository that publishes **two release lines from one repo**: a CLI
tagged `v7.5.9` beside an IDE plugin tagged `jetbrains/v7.1.5`. Asked for the newest release,
the backend ranks every tag it finds and can land on the wrong line, which is not a version
you would have chosen and may not even carry the executable the profile names.
`version_prefix` says which line is being asked for; the tags that do not carry the prefix
stop being candidates.


**The equip pins; the roll is what moves the pin.** `--pin` writes the version it actually
installed into the cage's own mise config, in place of the floating request you wrote. This
matters because the tool on the cage's `PATH` is a mise *shim*, which re-resolves whatever
that config says on every exec. Left floating, an app launches only for as long as
upstream's current version is the one already in the pool, and stops launching the day a new
one is published, with nothing about the cage having changed.
[`sbx upgrade mise`](../housekeeping/upgrade) is the other half of the pair: it advances the pin
when you ask it to, and only then.

That holds for a version that moves upstream too: a package declared as `mise:node@lts` or
`mise:npm:some-cli@latest` stays at the version it is pinned to, and a launch does not ask what
the alias names today. **Editing the declaration is the exception**: the next launch applies the
new one, so changing `@lts` to `@22` installs a release of 22, and pins that. So is a tool
declared at two versions at once, `node@22` beside `node@lts`: `mise upgrade` does not advance
the pins of such a tool, so each launch applies both declarations anew.

**The pin covers the tools the profile declares today.** A launch rewrites the entry for
each tool it equips and leaves every other line of that config alone, including one an
earlier version of the profile wrote. A tool you have since removed from `[packages]` (or
from a [bundle](bundles) the profile stopped naming) therefore keeps its old floating entry,
and its shim stays on the cage's `PATH`. That is deliberate: an agent may equip its own
tools inside its cage, and a launch that pruned every line it did not recognise would delete
them. To clear the residue, edit `.config/mise/config.toml` in the app's home (`sbx path`
lists it) or rebuild the home from scratch with [`sbx app rm --purge`](../cli/app).

Note: an `npm:` tool needs `/usr/bin/env` (the cage provides a synthetic one) and, if
it is pure JS, a node runtime: declare `nodejs = "nix:nodejs"` alongside it.

A `pipx:` tool is installed into a virtualenv built on the Python the profile declares
(`python = "nix:python312"`), and that virtualenv links to the interpreter's store path. When
the home's [nixpkgs pin](nixpkgs) moves, the old interpreter leaves the cage, but mise still
counts the tool as installed, and a roll finds nothing to do when upstream has not released
since. So each launch checks the `pipx:` tools it equips: one whose interpreter is gone is
reinstalled at the same version before the app starts, and the launch says so
(`sbx: <tool>: the Python its environment was built on is no longer in the cage; reinstalling
it`). The reinstall fetches from PyPI, so under an allowlist it needs the same hosts as the
first install, and under `network = "none"`, where a launch equips nothing, it does not run.

**`mise:` is the one backend equipped inside the cage**: every other backend is
provisioned host-side, before the cage, so only `mise:` is governed by the cage's
[`network`](network) posture. In practice: under an allowlist the backend's
distribution host must be in `[network].allow` (e.g. `registry.npmjs.org` for `npm:`), unless the
[built-in self-equip set](../networking/modes#the-built-in-self-equip-set) already opens it. That
set reads GitHub and its release downloads, where `github:` tools and most `aqua:` ones come from,
so those need no entry. An `aqua:` tool whose release carries artifact attestations, a bare registry
name such as `yq` included when the registry maps it to `aqua:`, is verified against Sigstore's
trust root before it is installed; that host is in the same set, so a profile does not list it, and
a `deny` that carves it back out fails the install with `TUF repository load failed`. Under
`network = "none"` a declared `mise:` tool cannot be fetched and is absent (a warning, unless it was
already equipped). This is **by design**, a `mise:` tool is fetched upstream-direct at launch, which
is exactly what keeps it fresher than nixpkgs; the host-side backends trade that freshness for a
durable, network-independent store path. If you want a tool that is present regardless of the cage's
network, and it exists in nixpkgs, declare it as [`nix:`](#nix-a-nixpkgs-attribute) instead.

#### `accepts_fresh_releases`: when the vendor publishes faster than the delay

mise holds a release back until it has been public for a while. That delay is a supply chain
protection: an artefact replaced minutes ago has had no time to be noticed, and a roll that always
took the newest build would carry a compromised one the moment it appeared. sbx does not set the
delay and does not override it, so whatever mise's default is, is what governs every `mise:` package
here. One consequence is worth stating plainly: [`sbx upgrade mise`](../housekeeping/upgrade) advances a
pin to the newest **eligible** release, which is not always the newest release.

The delay has a failure mode, and it is silent. A vendor that publishes several times a day never
has a release old enough to clear it, so resolution returns **no version at all** rather than an
older one. The package cannot be equipped at first launch and cannot be rolled afterwards, and
nothing in the output says why. Naming the package lifts the delay for that package only:

```toml
accepts_fresh_releases = ["amp"]

[packages]
amp = "mise:npm:@ampcode/cli"
```

The key stands above the first table of the file: written below `[packages]`, it would be one of its
entries. The values are package names as written in `packages`, never backend locators, so the
locator stays written once and the two cannot drift. A name matching no declared package is ignored,
which is what lets a project, an app and its bundles each carry their own list; one that no package
can carry is ignored with a warning, and `sbx config` refuses to write it. What mise is told to
exempt is the tool the locator names, without its options or its version, because that is the only
form mise matches: `mise:ubi:owner/tool[exe=tool]@1.2` lifts the delay for `ubi:owner/tool`.
`sbx config show` names the packages in effect on its `accepts_fresh_releases` line, for the project
and for each app.

This is a security field, [trusted-only](#why-the-tool-sources-are-trusted-only) like `packages`
itself, and it is a real trade: it accepts a build the vendor published moments ago. Declare it per
package with the reason written beside it, never as a blanket, and remove it once the vendor's
cadence slows enough for the delay to clear on its own. A [bundle](bundles) may carry the line for
the tool it ships, which is where it belongs when the package belongs there too.

#### `[apps] share_install_pools`: when two apps in one project equip the same tool

A global app's `[packages] mise:` tools live in its own home and follow it into every project. What
the *project's* mise file declares is equipped somewhere else: a pool under the project's tree,
keyed by app. Two apps run in the same project therefore install the project's tools twice, once
each, and a third would make it three times.

Set this in the project's config and each app's pool joins the read-only fallback list of the
others:

```toml
[apps]
share_install_pools = true
```

The pools stay separate. Each app still writes only its own, and mise treats the others as a search
path it never writes to. What changes is what an app may read: the second app to want a tool the
project declares finds the first app's copy instead of fetching one.

An app's own tools win. Its pool and its home are searched before any neighbour's, so a version it
holds itself is always the one it resolves, and a neighbour supplies only a version it has nowhere
else. What an app declares in its own `[packages]` is installed in its home even when a neighbour
holds the same version, since it follows the app into projects that neighbour never ran in.

Each app sees its own pool at one path and its neighbours' at others, and mise writes the first into
some of what it installs. A launch makes the links of the pool it fills relative, so an `aqua:` tool
runs from every app that reads it. A tool whose commands still cannot run from the shared copy, such
as a `pipx:` one written in Python, whose scripts name the interpreter by its full path, is installed
again in the reading app's own pool, at the version the shared copy has and under that app's own
`[network]`. The launch says so:

```text
sbx: note: a tool installed by another sandbox of this project does not run in this one; installing its own copy
```

Where that `[network]` refuses the tool's hosts, the launch prints mise's error and the tool does
not run in that app, until its hosts are allowed there.

Only a global app has a pool of its own to share. An app declared
[`home_scope = "project"`](apps) roots its home under the project already, so its mise data has
no second pool: it neither offers a pool nor reads one.

[`sbx app prune <name> --reset`](../cli/app) empties that app's pools along with its home, and a
neighbour reading one of them loses what it was reading. It installs its own copy at the next
launch, which is what it would have done had the app never run there.

A pool is shared only while it has the shape a launch left: each directory down to its `installs`
is a real directory. A pool where one of them has been replaced by a link is left off the list,
and the app reading it installs its own copy instead. What is mounted is the neighbour's whole
pool, read-only, so the reading app also sees whatever mise keeps in its data directory beside the
installs, such as its shims, plugins and downloads. The `installs` inside it is then resolved
within the reading app's sandbox, never on the host.

This is a security field, [trusted-only](#why-the-tool-sources-are-trusted-only), and unlike the
others it cannot be set in the global config at all. The grant is about *these* apps in *this*
project, and a machine-wide default would open the pools of projects that never asked for it.

What it gives up is that a tool one app installed becomes a tool another app can run. An app that
equips the version a second app is about to ask for gets its copy run instead, and the version a
project declares is written in a file every app in it can read. The project's `/nix` store is
[already shared this way](../concepts/security-model#the-store-an-agent-writes-into-is-shared-by-the-projects-apps);
this extends the same shape to the backends that never touch the store. Leave it off unless the
apps in the project are ones you would let each other's tools run.

#### `[apps] read_project_pool`: when an app needs the tools the project's shell installed

A trusted project's own mise file is equipped in every cage launched from it, `sbx run` and each
app alike, and each fetches under its own `[network]`. An app's posture replaces the project's
rather than extending it, so a tool fetched from a host only the project allows installs in
`sbx run` and fails in every app, at every launch: an app whose egress refuses `nodejs.org` never
gets the `node` the project declares.

So each global app of a **trusted** project also reads, read-only and last, the pool `sbx run`
fills. It is on by default there, unwritten; a project withdraws it with:

```toml
[apps]
read_project_pool = false
```

An untrusted project grants it neither by default nor when it writes `true`, which is refused with
the reason. A value that is not a boolean costs the file, since dropping it would grant the pool (see
[Forward compatibility](./#forward-compatibility)). A global app that does not read the pool, and
fails to install one of these tools, says so after mise's own error:

```text
sbx: note: a tool of the project's mise file could not be installed in this app's cage; if `sbx run` installs it, this app runs that copy once the project's `[apps] read_project_pool` is not `false`
```

A tool the project's mise file asks for then resolves from that pool with no network at all,
whether it names an exact version, a range or `latest`: a launch installs only what no installed
version satisfies (see [Non-`nix:` backends](tools#non-nix-backends-auto-equipped-in-cage)), so the
version `sbx run` installed is the one the apps run until an upgrade in the project's cage moves it.
Under `latest`, an app that has a copy of its own runs that one until
[`sbx upgrade mise`](../housekeeping/upgrade#the-projects-own-mise-tools), which moves both.
A tool `sbx run` has not installed yet is fetched by the app as before, and so is one whose commands
[cannot run from the shared copy](#apps-share_install_pools-when-two-apps-in-one-project-equip-the-same-tool).

Unlike an app's pool, this one sits inside a home its cage can write. It is therefore never mounted
by its path: the launch holds it open with every link on its path refused, bubblewrap mounts the
object held (`--ro-bind-fd`), and the cage checks what it sees there against what was held before
anything runs. On a bubblewrap without `--bind-fd` the pool is not shared at all.

This is a security field, [trusted-only](#why-the-tool-sources-are-trusted-only), and project-only
like `[apps] share_install_pools`. What it gives up is that a tool the project's shell installed
becomes a tool its apps can run, so anything that runs in `sbx run` can place a program an app with
credentials will run. It is on by default because that opens nothing new: every cage of a project
already writes the project's `/nix` store, which every app of the project runs from, so the project
is the unit of isolation (see the [security model](../concepts/security-model#the-store-an-agent-writes-into-is-shared-by-the-projects-apps)).
Two agents you need kept apart belong in two project directories; `false` is for a project whose
shell you would rather its apps did not take tools from at all. `sbx trust` and `sbx config show`
name the grant whether the project writes it or not.

### `flake:`: a nix flake output

```toml
[packages]
agent = "flake:github:owner/repo#default"
```

Built **host-side** with `nix build <ref>` into `sbx`'s shared store: built once
(content-addressed, so a second project is a cache hit) and seeded into each project's
store, its `bin/` prepended to the cage `PATH`. Durable and offline-reusable, exactly
like `nix:`, and an output without a `bin/` stops the launch in the same way. The flake ref must
lead with an explicit scheme, before any `/` or `#`, and **every local-source form is rejected**
(`path:`/`git+file:`, a leading `/`·`.`·`~`, a `.` or `..` segment, the indirect `nixpkgs` bare or
as `flake:nixpkgs`, which your nix registry can point anywhere) so a config cannot aim the build at
a host path, however its scheme is capitalised. A ref starting with `-` is refused too. nix reads a
ref it cannot fetch as a path under the directory it runs in, so `sbx` builds and resolves these
refs from `/`. The build fetches its inputs over the **host** network (not the cage allowlist), so a
flake whose build self-fetches with its own HTTP client (e.g. `bun install`) builds fine: the cage
allowlist governs only the app's **runtime** egress. A ref that names no revision does not follow
its upstream from launch to launch: the first build in a project settles it, once for `sbx run` and
once for each app, and [`sbx upgrade`](../housekeeping/upgrade) is what moves it afterwards.

Resolving a `flake:` ref to its current pin (`nix flake metadata`) is bounded at **five
minutes**, and so is resolving a nixpkgs channel. That is not a target: nix fetches the
source to hash it, so a cold resolution of nixpkgs takes tens of seconds on a good link.
The bound is there so that a forge which accepts the connection and then says nothing
cannot hold a launch open indefinitely, and it fails naming the reference it was reading.

## `[flakes]`: an inline nix flake

When a tool ships **only** as a flake you author yourself, or you want to package a
one-off build without hosting a separate repo: write the whole `flake.nix` **inline** in a
`[flakes.<name>]` table instead of referencing an external `flake:<ref>`:

```toml
[flakes.mytool]
attr = "default"          # optional, the output to build (defaults to "default")
flake = '''
{
  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
  outputs = { self, nixpkgs }: {
    packages.x86_64-linux.default = nixpkgs.legacyPackages.x86_64-linux.hello;
  };
}
'''
```

sbx stages the source to a directory, binds it **read-only** into the cage, and builds
`path:<dir>#<attr>` **in-cage**. Unlike a remote `flake:` ref, which builds host-side, an inline
flake is local content you authored, and building local content host-side is exactly what
`flake:`'s scheme check refuses, so the inline case stays contained in the cage. The out-link's
`bin/` is prepended to `PATH`, and the out-link is keyed by the source's **content hash**, so
**editing the flake in the config rebuilds** at the next launch while an unchanged flake reuses the
warm build. It is folded into the same tool set as
`[packages]` (the name is the merge key), so a name declared in both `[packages]` and `[flakes]` of
one file is a mistake: sbx warns and the inline flake wins. From one layer to the next, and from a
[bundle](bundles) to the app that uses it, either one replaces the other: an app's `[packages]` line
stands over the inline flake its bundle declares under that name.

A dedicated section (not a `[packages]` value) because a full `flake.nix` is a bulky multiline
string, and TOML forbids adding scalar keys to `[packages]` once one of its subtables is opened.

An inline flake **floats**: it has no persisted lock and no `sbx upgrade` path, so **pin the inputs
inside the `flake.nix`** (e.g. `nixpkgs.url = "github:NixOS/nixpkgs/<rev>"`) for a reproducible
build. When an edited flake fails to build, the launch says so and runs the last good build; that
version is not tried again until you edit the flake, or remove the `.failed` file the message names
from inside the cage. With no earlier build the command does not run, and the next launch tries
again. Because it builds **in-cage** (unlike a host-side `flake:` ref), the first build needs network
**and** the build's own fetch hosts in the [egress allowlist](../networking/rules): a flake whose
build self-fetches with its own HTTP client is blocked under a filtering posture, so prefer a remote
`flake:<ref>` (host-side build) for those. A security field, honored only from a trusted source.

### `deb:`: a prebuilt Debian package

```toml
[packages]
opencode-desktop = "deb:https://github.com/owner/repo/releases/latest/download/app-linux-amd64.deb"
```

For a GUI/desktop app distributed **only as a `.deb`** (no release binary, no nixpkgs
attribute, no buildable flake). sbx resolves the source to a concrete `.deb`, resolves that to a
content hash (pinned in a per-project `deb-packages.lock`), and builds a generated derivation that
`dpkg-deb -x`-unpacks the `.deb` and `autoPatchelfHook`s its Electron/Chromium binaries against a
curated library set, **host-side** (like `nix:`, seeded and offline-reusable), because a `.deb`
runs no build script so evaluating it host-side is safe. The build uses the **host** network (not
the cage allowlist), and `sbx upgrade` re-resolves each source forward.

Four source forms:

| Form | Tracks |
| --- | --- |
| `deb:<https url ending in .deb>` | a fixed `.deb`. A `…/releases/latest/download/…` URL rolls forward via its redirect; a version-stamped URL does not. |
| `deb:github:<owner>/<repo>` | the repo's latest stable GitHub release (a pre-release is never picked), sbx selects its linux `.deb` asset (so a version-embedding asset name still rolls). |
| `deb:apt:<https Packages-index url>` | an apt repository's newest `.deb` **for the machine sbx runs on**, sbx reads the uncompressed `Packages` index, picks the highest version, and derives its `.deb` URL. For a vendor pool with **no `latest` alias** (e.g. `claude-desktop`). |
| `deb:resolve` (+ `[deb.<name>]`) | a `resolve` **command** you supply that prints the newest `.deb` URL, for a vendor with a download **API** but no `latest`/apt form (e.g. `cursor`). See below. |

For `deb:github:` and `deb:apt:` the URL sbx derives from the remote index/release is
**re-validated** by the same `https://`-and-`.deb` charset check a hand-written `deb:` URL passes,
so a compromised index cannot inject a URL. `deb:apt:` reads the **uncompressed** `Packages` only
and expects a **single-application** repo, not a general Debian mirror; its version order is plain
dotted-decimal (a non-numeric version is refused rather than mis-ordered). The index it reads is
checked against the repository's signed `Release`; see [Signed apt indexes](#signed-apt-indexes).

**You do not write the architecture.** A Debian repository publishes one index per architecture at
`<root>/dists/<suite>/<component>/binary-<arch>/Packages`, and that segment belongs to the layout
rather than to the vendor, so a declaration names an index and sbx reads the sibling for the
machine it is running on, exactly as `apt` itself does. The same repository, the same `Release`,
the same signing key; only the artifact changes, to the one that can run here. The URL must carry
that `/dists/` segment: it is where sbx reads the repository's root from, so an index laid out some
other way is refused when it is resolved.

Inside the index, a stanza's `Architecture:` field decides whether it is eligible to win, so a
repository that publishes several architectures in one index cannot hand back a `.deb` built for
another machine. `all` is architecture-independent and always eligible, and a stanza that declares
no architecture stays eligible too: a single-architecture index offers no choice to get wrong. A
repository that publishes nothing for this machine is refused by name rather than resolving to
bytes that cannot execute.

Pairs with [`gui = "wayland"`](gui) for the display; sbx seeds its MITM CA into the cage's NSS
store so the Chromium app trusts a filtering posture's proxy.

**A non-Electron app: `libs`.** The curated library set is shared by `deb:`, `appimage:`,
`tarball:` and `binary:` (all four accept `libs`), and it covers the Electron/Chromium shape. An
app built on something else (a Wails or GTK shell links `libwebkit2gtk`, `libsoup`,
`libjavascriptcoregtk`) has `NEEDED` entries that set does not carry. A `deb:` or `appimage:` build
fails naming them; a `tarball:` or `binary:` build succeeds, and the program reports the missing
library when it starts. Either way, add them **per package** in its table, with `libs`:

```toml
[packages]
demo-desktop = "deb:github:owner/repo"

[deb.demo-desktop]
# Unioned with the built-in set, never replacing it. A nested attribute path is allowed.
libs = ["webkitgtk_4_1", "libsoup_3", "gst_all_1.gst-plugins-base"]
```

Per package because widening the shared set would put WebKitGTK's closure (hundreds of MiB) into
every Electron app that never asked for it. The table needs no `resolve` for this: `libs` decorates
a package declared any of the ways above, and the two fields can also appear together. Each name is
interpolated into the generated derivation, so it passes the same charset check as a `nix:`
attribute; an invalid one is dropped with a warning and the rest still apply. So is a name
that carries a `+`, because this list is written inside a nix expression, where nix reads it as the
addition operator. (A `nix:` attribute that carries one is refused too, by the launch that builds
it.) No package of the pinned nixpkgs is named with one, so nothing you can install is out of reach;
the drop is warned about by name, which the build's own `syntax error` would not have been. `libs`
is a [trusted-only](../concepts/trust) field, like the package it decorates.

The package may come from a [bundle](bundles) the app uses. An app's `[deb.<name>]` with no
`resolve` replaces the `libs` or the `main` it writes and keeps the rest of the bundle's table,
its `resolve` command included, so adding a library does not mean copying the command. One that
has a `resolve` replaces the bundle's table whole. The same holds for `[tarball.<name>]`,
`[appimage.<name>]` and `[binary.<name>]`, and for a later bundle over an earlier one.

From one layer to the next, a table beside no `[packages]` line of its own dresses the package the
layer below declares: `libs` and `main` each replace what the layer below set, and one the table
does not write stays. A layer that writes the line again declares the package anew, and takes its
decoration from its own table alone. An app's table dresses only a package the app itself, or a
bundle it uses, declares: one aimed at a package of the project's or the global `[packages]` is
ignored with a warning.

For `deb:`, `appimage:` and `tarball:`, the wrapper also points `GST_PLUGIN_SYSTEM_PATH_1_0`,
`GIO_EXTRA_MODULES` and `XDG_DATA_DIRS` at every input, so a WebKit app that declares the packages
it needs actually finds their GStreamer elements, their GIO modules (the TLS support of
`glib-networking` is one) and their data files. None of these is linked, so `LD_LIBRARY_PATH` alone
never resolves them, and it is all a `binary:` package gets.

**Auto-upgrade, `deb:resolve`.** When a vendor ships a version-stamped `.deb` URL with no
`…/latest/…` alias and no apt index (so `deb:<url>` would freeze and neither `deb:github:` nor
`deb:apt:` applies), pair a `deb:resolve` sentinel with a `[deb.<name>]` table carrying a `resolve`
**command** that prints the current `.deb` URL: sbx runs it on the first launch and on `sbx upgrade`
to roll forward. This is the exact `deb:` twin of [`tarball:resolve`](#tarball-a-prebuilt-application-tarball):

```toml
[packages]
cursor = "deb:resolve"

[deb.cursor]
# A command (argv) that prints the current `.deb` URL to stdout, and nothing else. Here: query the
# vendor download API and extract its `debUrl` field.
resolve = ["sh", "-c", "curl -fsSL 'https://www.cursor.com/api/download?platform=linux-x64&releaseTrack=stable' | sed -n 's/.*\"debUrl\":\"\\([^\"]*\\)\".*/\\1/p'"]
```

The `[packages]` entry stays the canonical tool list (the `deb:resolve` sentinel is the opt-in); the
`[deb.<name>]` table, keyed by the same package name, carries the command. sbx runs it **in a
hermetic sandbox** (its own base tools, `curl`/`coreutils`/`grep`/`sed`/`awk`/`jq`, plus the `nix:`
tools of the project's and the global `[packages]`; the host network for the API, sbx's own CA
bundle for TLS), captures the URL it prints, **re-validates** it (`https://`, ending `.deb`,
injection-free) before any fetch, and pins it
+ its content hash in `deb-packages.lock`. A warm launch reuses the pin offline and does **not** run
the command; `sbx upgrade` re-runs it and re-fetches the `.deb` only when the URL actually
changed. Because the command is arbitrary code it is honored **only from a trusted source** and
**never runs for an untrusted layer**.

The network it uses is the **host's**, which is what lets it reach the vendor API, and that puts it
outside the cage's egress boundary: no `[network]` posture, allowlist rule or proxy applies to a
resolve command. See [What the posture does not cover](network#what-the-posture-does-not-cover).

### `appimage:`: a prebuilt AppImage

```toml
[packages]
t3code = "appimage:github:pingdotgg/t3code"
```

The sibling of `deb:`, for a GUI/desktop app distributed **only as an `.AppImage`**. sbx resolves
the URL to a content hash (pinned in a per-project `appimage-packages.lock`) and builds a generated
derivation that **extracts the AppImage's squashfs at build time** and `autoPatchelfHook`s its
Electron/Chromium binaries against the same curated library set, **host-side**, seeded and
offline-reusable. The AppImage is **never self-mounted at runtime**: `appimage-run`/`wrapType2`/the
raw AppImage all rely on a runtime FUSE/namespace mount that the cage's seccomp denylist blocks, so
build-time extraction is the only mechanism that runs in-cage. Two forms: a direct `https://` URL
ending in `.AppImage`, or `appimage:github:<owner>/<repo>`: which tracks the latest stable release's
linux `.AppImage` asset (so a version-embedding asset name still rolls forward, and a pre-release is
never picked). `sbx upgrade` re-resolves it. Pairs with [`gui = "wayland"`](gui),
[`gpu = true`](gpu), and [`dbus = true`](dbus) exactly like a `.deb` desktop app.

**Auto-upgrade, `appimage:resolve`.** For a vendor whose `.AppImage` URL is version-stamped with no
`…/latest/…` alias and no `github:` release to track, pair an `appimage:resolve` sentinel with an
`[appimage.<name>]` table carrying a `resolve` **command** that prints the current `.AppImage` URL, the exact `appimage:` twin of [`deb:resolve`](#deb-a-prebuilt-debian-package) /
[`tarball:resolve`](#tarball-a-prebuilt-application-tarball):

```toml
[packages]
demo-app = "appimage:resolve"

[appimage.demo-app]
# A command (argv) that prints the current `.AppImage` URL to stdout, and nothing else.
resolve = ["sh", "-c", "curl -fsSL https://updates.example.com/api | sed -n 's/.*\"url\":\"\\([^\"]*\\)\".*/\\1/p'"]
```

sbx runs it in the same hermetic sandbox as the other `*:resolve` forms (base tools + the `nix:`
tools of the project's and the global `[packages]`, host network, sbx's own CA bundle), re-validates
the printed URL (`https://`, ending `.AppImage`, injection-free) before any fetch, and pins it in
`appimage-packages.lock`. A warm launch reuses the pin offline; `sbx upgrade` re-runs the command
and re-fetches the `.AppImage` only when the URL actually changed, so a command that prints a stable
URL never rolls. Honored **only from a trusted source** and **never run for an untrusted layer**.

### `tarball:`: a prebuilt application tarball

```toml
[packages]
demo-app = "tarball:https://host/path/App.tar.gz"
```

The sibling of `deb:`/`appimage:`, for an app distributed **only as a plain `.tar.gz`** (no `.deb`,
no `.AppImage`, no nixpkgs attribute, no official flake). sbx resolves the URL to a
content hash (pinned in a per-project `tarball-packages.lock`) and
builds a generated derivation that **`tar -xz`-extracts it at build time** and `autoPatchelfHook`s
its binaries against the same curated library set, **host-side**, seeded and
offline-reusable. Pairs with [`gui = "wayland"`](gui), [`gpu = true`](gpu), and
[`dbus = true`](dbus) exactly like a `.deb` desktop app.

**Three archive shapes are understood**, tried in this order, and the first that matches wins:

- a **desktop bundle**, located by its `resources/app.asar` (or a loose `resources/app/`), whose
  launcher is then wrapped: the first executable, by name, of the directory that holds `resources/`,
  Chromium's helpers aside. This is the Electron/VS Code-fork shape the three prebuilt backends were
  built for;
- a **named binary in an FHS tree**, an executable at `*/bin/<the [packages] key>` (the shape a
  vendor `.deb` ships, where the program sits at `usr/bin/<name>` beside a CLI and an updater). It
  matches on the declared name rather than by counting, so a tree holding several binaries is not a
  problem. A `bin/<name>` at the root of the archive is the fallback: a single match deeper in the
  tree is preferred to it, and several deeper matches leave it chosen. With none at the root,
  several matches fall through to the last shape;
- a **bare binary**, an archive whose root holds exactly one executable and nothing else to choose
  from, the shape a self-contained CLI ships in. It is wrapped under the `[packages]` **key**, so
  the `cmd` a profile writes is that key whatever the vendor named the file inside the archive.

Anything else fails the build with a message naming what it found: outside a desktop bundle, two
executables at the root is an ambiguity, not a pick-the-first situation. The same three shapes apply
to `deb:` and `appimage:`, which share this install phase.

**When none of the three fits, or the wrong program was picked, name it yourself** with `main` in
the package's own table (accepted for `tarball:`, `deb:` and `appimage:`; refused for `binary:`,
whose download *is* the program):

```toml
[packages]
cursor-agent = "tarball:resolve"

[tarball.cursor-agent]
resolve = ["sh", "-c", "…"]
# Which file in the archive is the program, relative to its root (after the hoist below).
main = "cursor-agent"
```

The three shapes recognise the layouts vendors actually ship, and the refusal above is the right
answer when none matches: nothing in such an archive says which file is the program, so a build that
picked one would be guessing. But some archives are only ambiguous to the *installer*. A CLI shipped
beside its own Node runtime, an updater, a `rg` and a handful of `.node` addons is obvious to whoever
wrote the profile and unrecognisable to a search. `main` is where you say so, once, for that package.

The path is relative to the archive root, and to what that root *becomes* after the `tarball:` hoist
described below, so it is what you read out of `tar -tzf` minus any single top-level directory. It
must exist and be executable, or the build fails saying which of the two it was: a wrong `main` never
falls back to a search, because the wrapped program would then depend on the archive rather than on
your declaration. It is refused for `binary:`, whose download *is* the program. It takes a plain
relative path only (no leading `/`, no `..`, and letters, digits and `. _ - + /`), because that value
is written into the generated derivation's shell. Like `libs` it decorates a package rather than
declaring one, so it sits in the same table and works with either declaration form: a fixed URL, a
`github:` locator, or the `resolve` sentinel.

`tarball:` alone corrects one thing before those shapes are tried. An archive whose root is a
**single directory** (the platform slug, or the `<name>-<version>/` prefix a vendor commonly wraps
its tree in) is **hoisted**: its contents become the root the shapes above scan, so a program that
sits one level down is still found, together with the support files it reads beside itself. The
condition is "exactly one entry, and it is a real directory", which is unambiguous by construction,
so it needs no declaration of its own; every other root is copied unchanged. A lone root
**symlink** is one of those: it is copied as a link and never followed, because hoisting it would
install the tree it points at instead of the tree the archive ships. `atomic-agent` is the shipped
example, its release tarball unpacking into `linux-x64/`. `deb:` and `appimage:` do not hoist,
because a single directory at their root means something else.

One wrinkle is worth knowing. An archive whose *own* root is an FHS tree (the `bin/<tool>` +
`share/` layout a self-contained CLI with man pages ships in) lands its program on exactly
`$out/bin/<name>`, which is where the generated wrapper is written. Wrapping it in place would have
`makeWrapper` overwrite the binary it wraps, so the program is **moved to `$out/libexec/<name>`
first** (`$out/usr/libexec/<name>` when `bin` is a link to `usr/bin`) and wrapped from there, or kept
in its directory as `.<name>-wrapped` when the archive has a file of its own at that path. A `bin/<name>` that is a symlink into the tree is replaced by the wrapper, and
the program it leads to stays where it is. This holds for a program `main` names too. Either way the
`cmd` a profile writes is still the `[packages]` key. `devin` is the shipped example of that layout.

Two forms:

- **Direct**, `tarball:https://host/path/App.tar.gz`, a URL ending in `.tar.gz` or `.tgz`. A
  version-stamped vendor URL does not roll forward on its own (the version is in the path); `sbx
  upgrade` only re-resolves the same URL.
- **Auto-upgrade**, `tarball:resolve`, paired with a `[tarball.<name>]` table carrying a `resolve`
  **command** that prints the newest release's download URL, so `sbx upgrade` can roll the app
  forward automatically (the direct form's version-stamped URL cannot). Use this when there is no
  stable "latest" download alias:

  ```toml
  [packages]
  demo-app = "tarball:resolve"

  [tarball.demo-app]
  # A command (argv) that prints the newest `.tar.gz` download URL to stdout, and nothing else.
  resolve = ["sh", "-c", "curl -fsS https://updates.example.com/releases | grep -oE 'https://[^\"]+\\.tar\\.gz' | head -1"]
  ```

  The `[packages]` entry stays the canonical tool list (the `tarball:resolve` sentinel is the opt-in);
  the `[tarball.<name>]` table, keyed by the same package name, carries the resolver command. On the
  first launch (and on `sbx upgrade`) sbx runs that command **in a hermetic sandbox**, captures
  the URL it prints, validates it, and pins it + its content hash; a warm launch reuses the pin offline
  and does **not** run the command. An upgrade re-runs the command and re-fetches the tarball only when
  the URL actually changed: a no-op upgrade never re-downloads a large asset.

  The command works with **any** vendor's version-discovery shape (JSON, XML, a text file, a
  redirect, whatever your command can parse). It runs with sbx's own base tools on `PATH` (`curl`,
  `coreutils`, `grep`, `sed`, `awk`, `jq`, never the host's, so a command is portable by
  construction). For any other tool, declare it as a `nix:` entry in the project's or the global
  `[packages]`. A launch also offers the command the app's own `nix:` packages, but `sbx upgrade`
  does not, so a command that relies on one of those resolves once and then fails at every upgrade.
  A command that has not answered after ten minutes is killed, and the resolve fails naming it.

  Because the command is arbitrary code it is honored **only from a trusted source** and **never
  runs for an untrusted layer**; it is sandboxed (no host filesystem, no secrets) and the URL it prints
  is re-validated (`https://`, ending `.tar.gz`/`.tgz`, injection-free) before any fetch. Its network is
  the **host network, not the app's `[network]` allowlist**: the same as the host-side tarball fetch
  the resolved URL then feeds; the allowlist governs the app's *runtime* egress, not this provisioning
  step.

### `binary:`: a prebuilt program, with no archive around it

```toml
[packages]
demo-app = "binary:https://host/path/demo-1.2.3-linux-x86_64"
```

The fourth prebuilt backend, for a vendor that publishes the **program itself** at an `https://` URL:
no `.deb`, no `.AppImage`, no tarball, no nixpkgs attribute and no official flake. The other three
all unpack something, so none of them fits, and `tarball:` would try to `tar -xz` a file that is not
an archive. sbx resolves the URL to a content hash (pinned in a per-project `binary-packages.lock`)
and builds a generated derivation that installs the download at `bin/<the [packages] key>`, makes it
executable and `autoPatchelfHook`s it against the same curated library set, **host-side**, seeded and
offline-reusable, exactly like its three siblings.

The program is installed under the **`[packages]` key**, not the file name in the URL, so the `cmd` a
profile writes is that key whatever the vendor called its download.

**The direct form freezes, and more surely than elsewhere.** A bare program's URL is version-stamped
by construction: there is no archive name for the version to hide in, and no `latest` alias unless
the vendor publishes one. Use the direct form only when it does.

```toml
[packages]
demo-app = "binary:resolve"

[binary.demo-app]
# A command (argv) that prints the current download URL to stdout, and nothing else.
resolve = ["sh", "-c", "v=$(curl -fsSL https://host/path/stable); echo https://host/path/demo-$v-linux-x86_64"]
```

`binary:resolve` is therefore the form this backend is really for, and it behaves exactly like the
other `*:resolve` forms: sbx runs the command in the same hermetic sandbox (base tools plus the
`nix:` tools of the project's and the global `[packages]`, host network, sbx's CA bundle),
re-validates the printed URL before any fetch, pins it, and `sbx upgrade` re-runs the command and
rolls the pin forward. Honored **only from a trusted source** and **never run for an untrusted
layer**.

**What the URL check here can and cannot do.** The three archive backends require their extension,
which reads like a content check but is not one: a `.tar.gz` ending proves nothing about the bytes
behind it. A bare program has no extension to require, so the barrier is what it always really was,
`https://` plus an injection-free character set, and the **content hash** is what actually binds a
pin to one artefact. That hash is taken here exactly as it is for the others.

That character set is the same for the four prebuilt backends: letters, digits and
`: / . - _ ~ % + =`. A URL with a query string or a fragment is therefore refused, whether you wrote
it or a `resolve` command printed it.

## Why the tool sources are trusted-only

Loosening `packages` (or the inline `[flakes]`) to an untrusted project would let it override
a trusted app's tool and run attacker code under that app's posture: the same class of hole as
overriding a trusted app's command. So all seven `[packages]` backends **and** inline `[flakes]`
are gated. A trusted tool, an app's or one of your global `[packages]`, **survives an untrusted
project's override attempt** (the flagship "agent on untrusted code" property): the launch keeps it
and names the entry it ignored. A project's [`[tools]`](tools) are gated the same way. The
open self-equip path is [`sbx mise`](../cli/mise), for a tool named on its command line.

### The three trust states you'll see

The admission gate distinguishes three trust verdicts and reports a different message for each,
so the bootstrap story is precise (an edited-since-trusted file is not the same situation as a
never-trusted one):

| Project config state | What `[packages]` does | The launch message |
|---|---|---|
| `Trusted` | the package is honoured (built / installed) | nothing: the pin was recorded |
| `Changed` (trusted before, edited since) | **the launch stops** until the project is re-approved | ``.sbx.toml, or a file its trust covers, changed since it was trusted, so its security fields are held back: review what changed and re-approve it with `sbx trust` `` |
| `Untrusted` (never trusted) | the package is dropped, with a warning | ``.sbx.toml: withholding package(s) `<name>`, … (untrusted — run `sbx trust`)`` |

The `Changed` row is the one that surprises operators: a previously-trusted project's security
fields are held back on the first byte-edit (the gate is the direnv model: the whole file is
hashed), and rather than launch without the `[packages]` declared there, and without whatever
else the file closed, the next launch stops until you re-trust. `sbx config show` still shows
the package withheld. To get out of that state, run `sbx trust`, or `sbx config edit --trust`:
each shows what trusting the file grants before it asks.

On a file that is still trusted, `--trust` on `sbx config set` or `unset` re-blesses it in the
same step, so the next launch does not stop. On a changed one it is refused:

```sh
sbx config set packages.jq nix:jq --trust   # on a file that is still trusted
sbx config edit --trust                     # opens $EDITOR, then shows what to re-trust
```

## What attests a provisioned artefact

Trusted-only says **who may declare** a tool. It says nothing about **what proves the artefact came
from its publisher**, and the two are worth keeping apart.

One provisioning path in `sbx` carries a real signature: the [plugin catalogue](../plugins/)
is signed and verified fail-closed, so an absent or wrong signature refuses the install. The tool
backends do not, and each stops at a different place:

| Backend | What is checked | What that proves |
|---|---|---|
| `nix:` | the revision is pinned and realised as a **locked** flake, its sources fetched under nix's own integrity checks, and the revision is checked against nixpkgs history before it is pinned | the build is reproducible from that revision, and the revision is one the repository's history actually contains. *Which* revision answers your `(package, version)` still comes from the [nixhub](../reference/glossary) index, and `sbx` validates its **shape** (40 lowercase hex characters) |
| `deb:`, `appimage:`, `tarball:`, `binary:` | the URL charset, then a hash **recorded on the first fetch** and re-checked on every later one | the artefact has not changed since `sbx` first saw it. It does **not** prove that first fetch was the publisher's: the hash is whatever the download returned, and `sbx upgrade` re-resolves from the same place |
| `deb:apt:` | the above, plus the `Packages` index checked against the repository's signed `Release`, under a signing key pinned on first use | the index is the one the holder of that key published. The **first** pin is trust on first use and proves nothing on its own; from then on a re-keyed repository, or an index served by someone else, is refused |

**How much a prebuilt may unpack to.** A download's size says nothing about what it expands to, so
the ceiling is put on the **decompressed** stream: `tarball:` and `deb:` count it first, and an
archive that expands past 8 GiB fails the build with a message naming the ceiling before anything
is unpacked. Only an archive that fits is then unpacked, so nothing unpacks past the ceiling and
nothing unpacks halfway. Truncating the stream into `tar` would not be enough: a stream cut where
one member ends unpacks the members before the cut and exits successfully. The count costs a second
decompression.

Eight gibibytes is a guardrail rather than an estimate. The heaviest things these backends carry are
prebuilt Electron desktop apps, and the two largest in the shipped catalogue unpack to 559 MiB and
235 MiB, so the ceiling sits well above anything real and an order of magnitude below the 64 GiB the
[distro](distro#how-much-an-image-may-unpack-to) path allows a whole userland. A build that reaches
it has stopped being an application bundle.

Two things it does not cover, both by construction:

- **The number of members.** `tar` offers no such limit, and counting them would mean streaming the
  archive through `sbx` instead of through the builder, which is exactly what the distro path does
  and these backends do not. An archive of a million empty files stays under the byte ceiling.
- **`appimage:`.** Its extraction is nixpkgs' own `appimageTools.extract`, not a phase `sbx` writes,
  so there is nowhere to put the ceiling without reaching inside it. `binary:` unpacks nothing at
  all: the download **is** the program.

What limits the rest is who gets to name the URL, not the archive: `[packages]` is trusted-only, so
the publisher is one an approved config chose, and after the first fetch the recorded hash refuses
anything that changed. The first fetch of a compromised or simply broken artefact is the case that
is open, and it costs disk rather than reaching the cage. If a build fills the store,
[`sbx gc`](../cli/gc) reclaims it.

**Why the revision is checked.** Pinning `github:NixOS/nixpkgs/<rev>` reads like a guarantee that the
revision belongs to nixpkgs, and on its own it is not one. GitHub keeps pull request heads in the
upstream repository's own ref namespace, so a revision pushed to a fork and never merged is served in
full under the upstream name. Before pinning one, `sbx` asks GitHub whether the `master` history
contains it, and warns when it does not. The question is asked where a revision arrives as an opaque
string, which means the index's answer and a revision you write by hand into `nixpkgs`. A branch name
is not asked about: nix resolves it against the repository itself, and a branch head is in its own
history by construction.

Nothing is refused on this ground, for two reasons. A fix backported to a release branch after that
branch was cut belongs to no `master` history either, so an ordinary stable pin can read like a
hostile one. And when GitHub answers nothing at all, because you are offline or over its rate limit,
the launch goes on in silence: no answer is not evidence.

### Plaintext sources, and the one switch that admits them

Everything in the table above assumes the bytes arrived over TLS. Six source forms require it:
`deb:`, `appimage:`, `tarball:`, `binary:`, the `apt:` index a `deb:` locator tracks, and a remote
`flake:` reference. A `http://` URL in any of them is refused when the config is read, before
anything is fetched. So is a `flake:` over `git://`, the protocol git speaks with neither encryption
nor authentication; one over `git+ssh://` is accepted.

That refusal has one exception, and it is deliberate: an internal server that publishes over
plaintext. Nothing in the shipped catalogue needs it, and a public vendor URL has no reason to be
plaintext, so the switch is off unless you write it:

```toml
# sbx.toml
allow_insecure_http = true

[packages]
internal-tool = "tarball:http://packages.corp.internal/tool.tar.gz"
```

One switch covers all six, because the property it names belongs to the network your host sits on
and not to a backend. It is honored from the global config, from an imported app profile, and from a
**trusted** project; an untrusted project setting it is ignored with a warning, since a layer you
have not approved must not be able to downgrade how its own artefacts arrive.

An app can carry its own posture, which is the narrower and usually better choice: the internal
server serves one application, not every launch on the machine.

```toml
[app.internal-tool]
allow_insecure_http = true
```

One path the switch deliberately does not reach: the asset URL a `deb:github:<owner>/<repo>` or
`appimage:github:<owner>/<repo>` locator picks. That URL is a field in a release document `sbx`
fetched from `api.github.com` over TLS, so it was chosen by GitHub and not by your config, and a
plaintext value in it is an anomaly in someone else's answer rather than a posture you asked for. It
stays refused whatever the switch says.
The `apt:` index is the opposite case and shows why the two are separated: there you named the
repository root yourself, so a `.deb` URL derived from a root you wrote as `http://` follows the
choice you already made.

### What the `https://` requirement covers, and where it stops

The refusal above reads the URL **you wrote**. It does not follow that URL to see where it leads, and
for the fetches nix performs the difference is not one `sbx` can close today.

`sbx` fetches distro images itself, and there every hop is checked: a server that answers an
`https://` request with a redirect to `http://` is refused at that hop rather than followed. The
`deb:`, `appimage:`, `tarball:` and `binary:` artefacts, and a remote `flake:` reference, are
fetched by nix instead, inside its own process. nix follows such a redirect, reports the hash and the store path without naming the URL that
finally answered, and offers no setting that constrains the protocols a redirect may reach. So a
vendor whose own redirect leaves TLS takes the fetch with it, and neither the lock nor the launch
output says so: the lock records the URL `sbx` asked for.

What still holds in that case is the hash, and it holds differently depending on where the hash came
from. A `.deb` tracked through an `apt:` index carries a digest the index published, and `sbx` hands
that digest to nix before the fetch, so an artefact that is not the promised one never enters the
store. Every other backend pins on first sight, and that first sight is the fetch this section is
about: the pin then records what arrived, which is the same limit the paragraph below describes for
a URL you wrote as plaintext yourself.

Be clear about what you give up. Over plaintext, anyone on the network path can replace the artefact
in flight, and the replacement is what gets pinned, unpacked and put on the cage's `PATH`. The
content hash still does its job, and its job is narrower than it looks: it binds the pin to whatever
arrived first, which is not the same as binding it to your publisher. `sbx config show` reports the
effective value and the layer that set it, so a project that opened plaintext fetching is visible
without reading three files.

#### What the refusal covers, and what it does not

The check runs on the URL you wrote, which makes it a check on the **first hop**. If the server that
URL names answers with a redirect to `http://`, the fetch follows it and the bytes arrive in
plaintext, whatever the switch says. `sbx` cannot see this: the fetching is done by `nix`, which
offers no setting to restrict the protocols a redirect may reach and does not report the URL that
finally answered. So the lock file records the address `sbx` asked for, never the one that replied.

This is worth knowing but it is not a reason to distrust your lock. It needs a publisher whose own
redirect chain leaves TLS, which is a misconfiguration on their side rather than something an
attacker can introduce, and it costs nothing after the first fetch: the pin is a content hash, and
every later build refuses anything that does not match it. Redirects are ordinary here and are not
themselves the problem: a GitHub `latest/download` URL is one, and it stays on `https://`. The
exposure is the first fetch of a source whose publisher has that flaw, and the
`https://` requirement stays worth having, because it keeps that from being the ordinary case rather
than the rare one.

One source form is unaffected. A `deb:apt:` repository signs a `Release` covering the digest of
its index, and `sbx` checks the bytes it received against that signature, so how those bytes
travelled does not decide whether they are accepted. See [Signed apt indexes](#signed-apt-indexes)
below.

### Signed apt indexes

An apt repository signs the list of what it publishes. `deb:apt:` reads that signature.

Alongside the `Packages` index, an apt repository publishes a signed `Release`: the digest of every
index under the same suite. It comes in one of two forms, an `InRelease` that carries its own
signature, or a `Release` whose signature is in the `Release.gpg` beside it. `sbx` fetches the
`InRelease`, or the other two files where it cannot fetch that one, verifies the signature, looks up
the digest it attests for the very index just downloaded, and compares it against those bytes before
a single line of the index is read. An `InRelease` that was fetched is the one that counts: a
signature that fails in it is never a reason to read the other form.

The chain then runs one hop further, to the artifact. Each `Packages` stanza publishes the `SHA256:`
of the `.deb` it names, so once the index is attested that digest is attested with it: `sbx` hands it
to the fetch, and a `.deb` whose bytes do not match is refused before it enters the store. What the
resolve selects is therefore what the repository signed, not merely what the URL served, and that
matters because the `pool/` tree an index points into is commonly a different bucket from the signed
`dists/`. An attested index that names a file without publishing its digest is refused rather than
quietly falling back, since a signature that cannot reach the artifact is not a chain.

On the first-pin path, where no key is pinned yet and nothing is attested, the `.deb` is pinned on
what arrived, which is the trust level a plain `deb:` URL has always had.

The signing key is learned once and enforced afterwards. On a first encounter `sbx` reads the
fingerprint the signature names, fetches the matching key **from `keys.openpgp.org`**, checks that
the key really is the one that fingerprint names, and pins it under its data directory. That request
is made by `sbx` on the host, not from inside a cage, and it is the only third party involved: a
keyserver vouches for nothing, which is precisely why the fingerprint is the anchor and the material
it returns is checked against it. Once a key is pinned no keyserver is consulted again. `sbx` reports
the fingerprint when it pins:

```
sbx: note: pinned the signing key of the apt repository at https://example.com/apt/dists/stable/InRelease
(A1B2C3...); every later `sbx upgrade` must present a signature by this key
```

`sbx upgrade --dry-run` makes the same checks and pins nothing: it names the key a roll would pin.

That first pin proves nothing by itself, and it is not meant to. Whoever served the index chose both
the signature and the fingerprint in it, so a repository that was already hostile stays hostile. What
the pin buys is everything after: each later resolve, and every `sbx upgrade`, has to present a
signature by that same key. A repository that is re-keyed, or an index served by somebody else, is
**refused** rather than resolved. It is the trust model `sbx` already applies to a
[signed plugin store](../plugins/stores), for the same reason.

Two behaviours are worth knowing before you meet them.

A repository that publishes neither form, one signed in a way `sbx` does not read, one whose key
`keys.openpgp.org` does not return, or one whose key it returns as revoked, keeps the plain TLS
trust level a direct `deb:` URL has and **says so** on the resolve. Nothing is pinned, so nothing is
enforced later, and the warning returns the first time each project resolves that locator, and at
every `sbx upgrade`, since those are the times the question is actually asked. Once a key has been
pinned that latitude ends: a signature that then disappears is refused, because a missing
attestation on a repository that used to carry one is not the same event as one that never did. A
revocation published after the pin is not seen, since no keyserver is asked again, and the date a
key stops being valid is not read at all. The pin itself is not per project, so a key learned while
working on one project is enforced in all of them.

A signed `Release` may carry a `Valid-Until`, the date by which its repository means to have
republished it. Past it, `sbx` **warns** and goes on. The signature still holds; what has lapsed is
the repository's promise to keep republishing, and refusing there would strand a machine that has
merely been offline for a while. What does refuse is a signature that fails, a key that is not the
pinned one, and an index the signature does not cover.

To pin a repository again from scratch, delete its key file under `apt-keys/` in the `sbx` data
directory. The next resolve pins whatever the repository is serving then, with the same first-use
caveat as before. The file is named after the `InRelease` URL the pin was reported with, by its
SHA-256 followed by `.asc`:

```sh
printf %s 'https://example.com/apt/dists/stable/InRelease' | sha256sum
```

This is a deliberate stopping point rather than an oversight, and for most of these vendors there is
nothing published to verify against. Where it matters to you, the containment is the one the model
already gives: a tool provisioned from an unattested source still runs **inside the cage**, under its
[network posture](../networking/modes) and its filesystem confinement.

## `[packages]` vs `[tools]`

- `[packages]` is a **global, durable declaration** (`mise use -g`, `nix:` into the
  store, `flake:` build); `[flakes]` is its inline-source sibling. Both are trusted-only.
- [`[tools]`](tools) (a project mise file) is the **local, project-scoped**
  path (`mise install`), trusted-only too and auto-equipped at launch.

## Viewing the resolved set

```sh
sbx config show          # each package with its backend and gating
sbx config show --json   # machine-readable
```

## One-shot override

To add a package for a single launch without editing the file, use `--package
<package>=<backend:locator>` (repeatable) or `SBX_PACKAGE_<name>`:

```sh
sbx run --package jq=nix:jq -- ./tool
SBX_PACKAGE_ripgrep=mise:aqua:BurntSushi/ripgrep sbx run
```

The value carries the same mandatory backend prefix as the field, any of the seven
[above](#the-mandatory-backend-prefix), except the `:resolve` forms, whose command lives in a config
table. A name the config does not declare is added; one it does declare is replaced for this launch,
its `libs` and `main` included. The command line beats the environment, and both beat the config
file. See [One-shot overrides](overrides).

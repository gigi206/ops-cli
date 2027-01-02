---
sidebar_label: "distro"
description: "Running the cage on a distribution's root filesystem instead of the hermetic nix userland."
---

# `distro`: run the cage on a distribution userland

Replace the cage's hermetic nix userland with a prebuilt distribution root filesystem.

```toml
distro = "oci:docker.io/library/debian:10"
```

Unset (the ordinary case) leaves the cage on the userland `sbx` provisions from its own
store, and nothing about it changes.

`distro` is a **security field**: honored from the global config or a trusted project,
ignored from an untrusted one, because the root filesystem supplies every program the cage
runs. That is the broadest supply-chain choice a configuration can express.

See also: [Provisioning](../concepts/provisioning) · [`packages`](packages) · [`nixpkgs`](nixpkgs) · [`sbx upgrade`](../housekeeping/upgrade).

## When you want one

The nix userland is hermetic and current, which is what most projects want. A distribution
userland answers a different need: building against **that distribution's own** compiler,
headers and libraries: an old glibc a production host still runs, a vendor SDK packaged
only for one distribution, a build whose output has to link against a release's ABI rather
than the newest one.

If what you need is a tool rather than a substrate, reach for [`packages`](packages)
instead: it costs nothing, it works on either userland, and it keeps the cage hermetic.

Security framing: the image supplies every program the cage runs, which makes `distro` the broadest supply-chain choice a config can express (hence trusted-only). The tag is resolved once to a digest, checked against the bytes the registry serves, reused without re-querying the registry, and mounted read-only: choosing the userland happens where the image is named, never from inside the cage.

## What it accepts

An image locator carrying an **explicit prefix**, as every `[packages]` backend does:

```toml
distro = "oci:docker.io/library/debian:10"                 # a registry tag
distro = "oci:ghcr.io/owner/image@sha256:0123…"            # an exact image
distro = "oci:registry.example.com:8443/team/base:2024a"   # a private registry, with a port
```

The table form adds four keys: `image` for naming the image as a table value, `auth` for [a private registry](#a-private-registry), and
`from` plus `run` for [building your own userland](#building-your-own-userland).

The registry is written out. A bare `debian:10` is refused, because a reference with no
registry resolves against whatever default the client that reads it happens to carry, and
which host served your userland is not a detail to leave implicit. A reference is required
too: an image named with no tag and no digest floats, and this one names the ground every
process in the cage stands on. A tag and a digest together (`debian:12@sha256:…`) are refused as
well: write one or the other.

A refused locator does not stop the launch. `sbx` warns, and the cage runs on the global `distro`
if there is one, on `sbx`'s own userland otherwise.

The image has to be published for your host's architecture. A multi-platform reference resolves
to its `linux/amd64` entry on an x86_64 host and to its `linux/arm64` one on aarch64, and one
that lists no entry for your host is refused by name.

The prefix is what keeps a second image source additive. A locator written today keeps
meaning exactly what it means now when another one is added beside it.

## Building your own userland

`image` takes a published image as it is. `from` plus `run` derives one from it:

```toml
[distro]
from = "oci:docker.io/library/debian:12-slim"
run  = [
  "printf 'APT::Sandbox::User \"root\";\\n' > /etc/apt/apt.conf.d/00-sbx-rootless",
  "apt-get update",
  "apt-get install -y --no-install-recommends build-essential",
]

[network]
mode  = "deny"
allow = ["http://deb.debian.org", "http://security.debian.org"]
```

The first line is Debian's, not `sbx`'s, and it is here because it is the one thing that is
not obvious. A build runs as uid 0 **inside its own user namespace**, which is what `dpkg`
checks for; exactly one uid can be mapped that way without a privileged helper, so it is 0
and nothing else. Debian's `apt` drops to the `_apt` user before fetching, that uid is not
mapped, and the fetch fails with `seteuid 42 failed`. Telling apt not to drop is the fix, and
it is a line you write because you know your distribution: `sbx` neither knows it nor
supplies it.

A change of **owner** is the other thing that single id cannot express: a package script
giving a directory to a group such as `staff` (Debian's `fontconfig-config` does) would get
`Invalid argument`, since that group has no mapping. Inside a build, `sbx` answers every
`chown` with success and performs none. Nothing is lost by it: the tree is unpacked and used
by your one host uid, so no owner an image records survives into it anyway. A change of
**identity** is not treated that way, and that is why the `apt` line above is still yours to
write: a program that drops its privileges checks that it did, and telling it so falsely would
be a lie about the one thing it is checking.

The allowlist entries name the **scheme** for the reason [the recipe
below](#adding-a-package-anyway) explains: Debian fetches over plain `http`, which the egress
proxy refuses unless the entry says so. The table is the project's own, so it governs its launches
as well as the build. `mode = "deny"` opens these two hosts and the read-only
[built-in set](../networking/modes#the-built-in-self-equip-set), and nothing else; `allow` would
open every public HTTPS host to both.

`sbx` understands **none** of those commands. Each is a line handed to the image's own
`/bin/sh`, so what a command means is what that distribution means by it: there is no
package-manager knowledge here and no name translation. That is the same property the
consuming path has, and it is why both work on a distribution nobody here has heard of.

Each command runs in a cage of its own. Only what it writes to the tree reaches the next one:
`/tmp`, the working directory, exported variables and background processes do not. Chain with `&&`
inside one entry when a step needs them. The project's [`env`](env) does not reach a command either.

`image` and `from` say different things about the same field, so declaring both is refused
by name rather than resolved by precedence. `run` beside `image` is refused too: it would
read as "and also run this every launch", which is neither what it does nor something `sbx`
offers. Here too the launch warns and goes on without the table. `from` with no `run` derives
nothing, so it is simply taken as the image.

`sbx config set` refuses to write a locator that is malformed. It writes a table whose keys do not
go together, since they are set one at a time, and says that the load ignores the table until they
do.

### It is built once, and rebuilt when it should be

The result is named by the base digest and the commands **together**. Editing a command
therefore builds a different userland rather than mutating this one, and so does a base that
moved. Two projects writing the same base and the same commands share one tree.

The build runs at the first launch that needs it, like every other provisioning here, and
each command is bounded: one that waits on a prompt nobody can answer is killed after ten
minutes rather than hanging the launch for ever.

[`sbx upgrade distro`](../cli/upgrade) re-resolves the base and says which of the two moved:

```
sbx upgrade — distribution image
  image: oci:docker.io/library/debian:12-slim  (project)
  rebuilt 4a1c9e2 → 88f0b31 (the base moved bb3dc79 → e5b6442) — built on the next launch.
```

### What the build sees

The tree, writable, and the minimum around it: a `/proc`, a `/dev`, a `/tmp`, the host's
resolver configuration and `sbx`'s own certificate roots. An image that has no
`/etc/ssl/certs/ca-certificates.crt` is given one, a file of the tree that the distribution's own
`ca-certificates` package replaces when a command installs it. `/etc/resolv.conf` is mounted, so a
command that replaces that file fails. Not a home, and above all **not the
project**: a build is not a launch, and a command that could read the project could carry it
into an image other projects then share. No `[secret]` injection reaches it either. Under an
allowlist the build also has `sbx`'s store at `/nix`, read-only and off its `PATH`: the program
that carries its traffic to the proxy is in it.

A symlink the image has at one of those places is removed before the command runs, since a mount
cannot stand on a link. One *above* `/etc/resolv.conf` or `sbx`'s roots stays, and the command
runs without that mount, which the launch says: a command can put a directory there, and the next
one has the mount again.

What it does get is everything that confines a launch. The mandatory
[seccomp filter](../concepts/enforcement) is loaded here as it is everywhere, and the cage
runs inside the same [resource scope](limits) a session does. Both matter more here than on
the consuming path rather than less: what runs is the distribution's own package tooling,
mapped to uid 0 inside its namespace, on a root it may write.

The egress is the one the project declared, on the rule the
[bundles' install step](bundles#the-install-step) already follows: a command that downloads
needs its host in the project's own [allowlist](../networking/rules), visible rather than
implied. Under [`ask`](../networking/ask) a host that no rule names is refused rather than
asked about, since no `sbx net pending` lists what a build waits for. When a command fails
after such a refusal, in either mode, the error names the hosts to add to `allow`. Under an
allowlist the build gets a proxy of its own, because the userland has to
exist before the launch's proxy does, and it runs on its own control plane so a build's
refusal can never widen the agent's allowlist through `--net-learn`. One consequence worth
knowing: a `tcp://` rule does not apply to a build, since those are served by an in-cage
forwarder this cage does not carry.

A failed command fails the launch and names itself. What it had already written is removed, so a
build that stopped half way leaves nothing behind that could be mistaken for a userland.

A reclaim never builds one. [`sbx gc`](../cli/gc) prepares the project in order to
re-root the tools it is about to collect, and that preparation stops short of the userland:
it fetches no image, unpacks no tree and runs no command. It has nothing to gain by doing so,
because what it keeps is decided by the locks on disk and the sessions that are live, and a
tree it created on the way would be one more thing to reason about rather than one less. A
project whose derived userland is not built yet still has none after a reclaim.

## A private registry

The table form adds a credential:

```toml
[distro]
image = "oci:registry.example.com/team/base:2024a"
auth  = "env://REGISTRY_TOKEN"
```

`image` is the same locator the string form takes; the two spellings mean the same thing, so
a configuration that never needs a credential keeps writing `distro = "..."`.

`auth` is a **reference to a secret**, never a secret: the same schemes
[`secret`](secret) accepts (`env://VAR`, `file:///abs/path`, `sops://file#key`, a resolver
plugin's own scheme), resolved by the same resolver. A password written in a config is a
password in the shell history, the backup and the diff.

It resolves to `<username>:<password>`, which is what a registry's token service exchanges
for a token. Four properties are worth stating, because they are what the code is shaped
around:

- **Host-side.** It is resolved before the cage exists and never bound into it. A credential
  the cage could read is a credential every program in the cage has.
- **Only to ask the registry.** It is resolved when a launch has an image to fetch, or a tag no
  lock pins yet, and at each `sbx upgrade` of the image. A launch on an image already unpacked needs
  no variable set and unlocks no vault. One that does have to ask stops when the credential does not
  resolve, and never asks without it.
- **On the token request only.** Once the registry has issued a token, that token is what
  every later request carries. The credential itself never reaches the registry's blob
  storage or its CDN.
- **Never through a redirect.** A blob hand-off names a URL nobody here reviewed, and a
  credential that followed one would be handed to whoever the registry named.

The registry has to answer over TLS, with a certificate from a public authority. `sbx` checks it
against a list built into it, so a company CA installed on your host is not trusted here, and plain
`http://` is never tried. The fetch connects directly and does not read `https_proxy`.

A registry that answers with a `Basic` challenge instead of pointing at a token service, as
a self-hosted one often does, gets the credential on the request itself. That is the only
other place it goes. A registry that offers both schemes is answered through its token
service, whichever it names first, so the credential stays on the token request.

A redirect is followed only to an `https://` URL written plainly: one that carries user
information (`user@host`), an unbracketed IPv6 address, a space, a non-ASCII character or a
control byte is refused before any connection is made for it, and the refusal quotes it with
its control bytes made visible.

`sbx config show` names the *source* (`env REGISTRY_TOKEN`), never the value, so the output
stays something you can paste into a bug report.

One limit worth knowing: a resolver plugin that itself reaches a **broker** cannot serve
this. A launch starts its brokers well after the userland it is about to run on has to
exist, so there is nothing for such a plugin to reach, and it fails with its own message
rather than resolving to something unexpected.

## What the image has to supply

An image is refused, by name, unless it carries all six of these:

| Path | Why the image has to have it |
|---|---|
| `/bin/sh` | the cage's default shell |
| `/bin/bash` | the interactive shell `sbx run` starts |
| `/usr/bin/env` | what a `#!/usr/bin/env` shebang resolves through |
| `/usr/bin/ldd` | read as a literal path by tools that ask which C library they are on |
| `/etc/localtime` | the cage's timezone |
| `/lib64/ld-linux-x86-64.so.2`, or `/lib/ld-linux-aarch64.so.1` on an aarch64 host | the ELF interpreter every dynamically linked program starts through |

These are the paths `sbx` stops providing once an image is in force, and it cannot provide
them anyway: each is a symlink or the loader, and both are created at a destination inside
the image's own read-only tree, which the kernel refuses. So a missing one would leave the
cage without it, and the failure would surface much later as an exec error naming a path
nobody declared. The launch stops instead, and names every path the image lacks.

Each path is looked up as the cage will see it: a symbolic link in the image, `/lib64` pointing
at `/usr/lib64` for instance, is followed inside the image, never on your host, so the host's own
loader cannot make an image without one pass, and a link to a directory your host lacks does not
make a valid image fail. The last component may itself be a link, wherever it points. This needs
a kernel that resolves a path beneath a root (`openat2`, Linux 5.6); on an older one the image is
refused with that reason.

In practice that is a glibc userland that ships `bash` and an `/etc/localtime`: `debian:10-slim`
satisfies it, and a bare `alpine` does not, shipping neither `bash` nor a glibc loader. An image of
your own that adds what is missing is the answer there, and the refusal names exactly what to add. A
base image without `tzdata` may lack only `/etc/localtime`, which a
[`[distro] run`](#building-your-own-userland) step can add.

## What `sbx` adds to the unpacked tree

The tree a cage runs on is the image's layers, applied in order, plus the **empty**
directories and files `sbx`'s own mounts need somewhere to land: `/nix`, `/etc/machine-id`,
`/etc/resolv.conf`, `/usr/bin/xdg-open`, `/etc/ssh/ssh_config`, `/etc/asound.conf` and a few
more. A distribution carries the paths it needs, which is not the same set, and a read-only
root cannot be given a mountpoint once the cage runs on it.

Each is a name to mount over, and what the cage sees there is the mount `sbx` puts there. A
few are mounted only by a launch that needs them, for [`audio`](audio), the desktop portal or
an ssh destination, and read as empty in the others. A file or a directory the image already
carries at one of those paths is left exactly as the image left it. A symlink there is
replaced by an empty file or directory, since a mount cannot stand on a link.

A symlink *above* one of those paths is a different matter, and the unpack stops on it. An
image whose `/etc` is a link, or that a `[distro] run` step leaves as one, would have every
file `sbx` adds under it written wherever the link points, on the host and outside the tree.
The layers are already refused this for their own members, and the paths `sbx` adds get the
same answer. Most base images name these as real directories. openSUSE's does not: its
`/etc/ssl/certs` is a link, so the unpack stops there and says so. A `[distro] run` step that puts
a directory in its place gives a userland `sbx` can use. It runs without `sbx`'s roots, for the
reason [the build](#what-the-build-sees) gives:

```toml
[distro]
from = "oci:registry.opensuse.org/opensuse/tumbleweed:latest"
run  = ["rm /etc/ssl/certs && mkdir /etc/ssl/certs"]
```

### How much an image may unpack to

An image's layers together may write at most **64 GiB** and create at most **one million
entries**, an entry being a member or a directory made on the way to one. Past either,
the provision stops and names what it was writing. The fetch of each blob is bounded
separately, at 8 GiB, but a compressed layer expands, so a blob inside that bound can inflate to
orders of magnitude more, and a layer of a million empty files exhausts a filesystem's
inodes without approaching any size bound at all. A directory counts because a member
names as many as its path has components: a single member whose path is a few kilobytes
long would otherwise make close to two thousand of them. Both ceilings are far above any
userland (a full Debian with every package is under 40 GiB and around half a million
files), so an image that meets one is not a distribution.

The budget spans the image, not the layer, because the layers are applied over the same
tree.

The byte ceiling is also held to the room the store's filesystem has. Before each layer,
`sbx` reads what is free there and lets the layer write all of it but **1 GiB**, kept so the
host can still write once an image too large for the disk has been refused. The blob is held to the
same room before it is fetched: one whose manifest gives it more than that is not asked for, and
the refusal says what is free. A filesystem that cannot say what it has free leaves the image to
its 64 GiB ceiling alone. What is counted for the unpack is
an estimate both ways, since the budget counts a file's length and one 4 KiB block for every
entry: a sparse file counts whole and takes nothing, and a directory, a link or an empty file
is charged the block it takes, so a million of them count 4 GiB rather than nothing. The entry
ceiling is not compared
with the free inodes, which a filesystem that allocates them as it goes, btrfs among them,
reports as none.

The layers of an image also have **one hour** to unpack, all of them together and the
fetch of their blobs not counted. A layer still unpacking when the image's hour is spent is
stopped, its cage with it, and the provision says the image took too long. The costliest
image the two ceilings allow unpacks in well under half of that: a million entries at the
bottom of the deepest path the kernel resolves take about ten minutes (forty-five on a
kernel older than 5.6, below), and 64 GiB written at a slow disk's 100 MB/s about eleven.

Fetching an image has a time of its own, **four hours**, for its manifests and all its
layers together, the unpack between two layers not counted. Each wait for the registry
already ends after a minute, which stops a registry that goes silent but not one that
sends a byte just inside each minute; past the four hours the provision stops and says the
image took too long to fetch. The figure lets the largest image the ceilings allow, 64 GiB,
arrive at 5 MB/s (40 Mbit/s) in under four hours; an image of a few hundred megabytes takes
about a minute at that rate. The name lookup of each host is not counted, and keeps the
system resolver's own bounds.

What the unpack reads to reach each member is bounded too, at **1 MiB**: the member's
header, and the long name, long link or PAX record that describes it, which the tar reader
holds whole in memory before the member reaches the budget. Nothing honest comes near it
(a path is at most 4 KiB, an extended attribute at most 64 KiB), so a layer past it is
refused rather than held. A member's own data is not under this bound; the byte ceiling
above counts it, a sparse file at its whole length, holes included.

A member whose path is longer than the kernel resolves, **4095 bytes**, is refused too,
a whiteout or an opaque marker included: it names nothing a layer can hold, and a marker,
which creates nothing, would otherwise pass without a word. The directories on the way to
each member are checked for a symlink in one resolution by the kernel (`openat2`, Linux
5.6 and later), so a member at the bottom of a deep tree costs a few walks of its own path
rather than one walk per directory on it. A kernel older than 5.6 has no such call, and the
check then looks at one directory at a time, each from the one before it: still a walk of
the path, about four times slower, so a million entries at that depth take some forty-five
minutes there, inside the image's hour.

### What a layer may contain

Layers are read as tar, plain or gzip-compressed. An image pushed with `zstd` layers is refused by
its media type: use a tag built with gzip, or rebuild it with gzip compression.

A layer's members are applied as the image declares them: regular files (including the
contiguous and GNU sparse spellings, a sparse file's holes left as holes on disk),
directories, symlinks, hard links, and the whiteout markers that delete a path a lower
layer created. A marker reaches only what the layers below put there, wherever it stands
in its own layer, so an entry its layer wrote before it stays. A directory a marker has
emptied is not read again in that layer, since all that appears below it afterwards is the
layer's own: markers repeated over one directory cost one read of it, not one each. Each
member keeps the
modification time the image gives it, so a cache checked against its source's date, such
as Python's `.pyc`, stays valid on the read-only root rather than being recompiled on
every import. Its permissions change in two ways: the `setuid`, `setgid` and sticky bits are
dropped, and the owner can always read and write it, so `sbx` can replace and remove what it
unpacked. A whiteout that names no entry beside it (`.wh.`, `.wh..`) is refused rather than taking
its own directory with it. A device node, block or character, and a fifo are skipped: the cage
mounts its own `/dev` over whatever the image carries, and creating either unprivileged would fail
anyway. So is a PAX global header, which describes the archive rather than a member (`git archive`
writes one). Any **other** member type stops the unpack and is named, by the type flag its header
carries (a `Z`, say), rather than being dropped in silence: a member the image declares and the cage
never sees is a difference between the published image and the tree it runs on, and it would surface
much later as a missing file nobody can account for. For the same reason a sparse file in the PAX
form (GNU tar's `--sparse --format=posix`) stops it: its record names the file, and the member
itself is another name holding a map of the holes.

### Where a layer is unpacked

Each layer is unpacked by `sbx`'s own binary in a cage of its own, started once per layer:
no network, no capability, and nothing of the host but `/usr`, the loader's cache and the
`sbx` binary, read-only, and the tree being assembled, which is the one path it may write.
It runs under a system-call filter that lists the calls its work makes, so it opens no
socket, runs no program and starts no process. The checks above decide where every member
lands; the cage is what stands behind them, so a flaw in one would write inside that tree
and nowhere else. The ceilings are still counted by the unpack itself, carried from one
layer's process to the next: the cage bounds where a layer writes, not how much. How long
it runs is bounded from outside, by the process that started it: the image's hour above.

A refusal names what the image or its registry chose: a member's path, a media type, the
registry's challenge or its token service's answer. A character in it that acts on a
terminal (an escape sequence, a carriage return, one that reorders text) is printed as an
escape such as `\x1b`, both when a launch provisions the image and when
[`sbx upgrade distro`](../cli/upgrade) rolls it, so the message shows what the image
carries instead of rewriting the lines around it.

## Where the project can live

`/home`, `/opt` and `/tmp` are covered with a private tmpfs, whatever the image has there. The
first is where the cage's home and, for most installations, the project at its real path both
land. A project elsewhere is covered
the same way as long as the image leaves that directory empty (`/srv`, `/mnt`, `/media` in
a typical base image), and a top-level directory the image does not have at all is created
empty and covered.

A mount below a directory the image lacks, inside one it populated, is given that one
directory the same way. This is where your runtime directory goes: an image's `/run`
usually carries `lock` and no `user`, so `/run/user` is created empty and covered, and the
brokered sockets, the Wayland socket and the ssh agent under `/run/user/<uid>` land in the
tmpfs. The image keeps its own `/run`, and learns one directory name, never your uid.

What is refused, by name, is a mount whose destination sits **directly** inside a
directory the distribution populated: covering `/etc` to make room for a `[[binds]]` entry
at `/etc/myapp.conf` would empty the distribution's own `/etc`. So is one whose destination
is a symlink in the image. Bind such a file somewhere the image leaves free, or build an image
that carries it.

## The userland is read-only

The root filesystem is mounted **read-only**. That is the shape, not a precaution:

- The provisioned tree is shared by content, so a cage that could write to it would alter
  what every other cage reads.
- It makes the substrate's rule hold in the filesystem rather than by convention: which
  userland you run on is chosen where the image is named, never from inside the cage.

So a package manager cannot install into the system tree. `apt-get install` and its
equivalents fail, and they fail loudly rather than appearing to succeed.

### Adding a package anyway

A project that needs one library or one set of headers does not need a new image. The
distribution's own tools fetch and unpack into the project, which is writable, with no
privilege and no `sbx` feature involved:

```sh
mkdir -p /tmp/apt/lists/partial /tmp/apt/cache
apt-get -o Dir::State::Lists=/tmp/apt/lists -o Dir::Cache=/tmp/apt/cache update
apt-get -o Dir::State::Lists=/tmp/apt/lists -o Dir::Cache=/tmp/apt/cache \
        download libjq-dev libjq1 libonig5
for deb in *.deb; do dpkg -x "$deb" ./prefix; done
export CPATH=$PWD/prefix/usr/include
export LD_LIBRARY_PATH=$PWD/prefix/usr/lib/x86_64-linux-gnu
```

Two of apt's directories are redirected because its defaults live under the read-only root,
and the `partial` subdirectory is created because apt does not create it itself.

What you get is an unpacked tree, not an installed package: no maintainer scripts run and
no package database records it, so this suits a library, its headers and a self-contained
program, and does not suit anything that needs post-install configuration. You also name the
dependencies yourself, since `download` fetches what you ask for and nothing else.

The archive host has to be reachable, and **naming the host is not enough**. Debian's
`sources.list` fetches over plain `http://`, which the egress proxy refuses unless the
allowlist entry says so: apt reports `403 Forbidden [IP: 127.0.0.1]`, which is `sbx`
answering, not the archive. Name the scheme:

```toml
[network]
mode  = "deny"
allow = ["http://deb.debian.org", "http://security.debian.org"]
```

`mode = "allow"` would not spare you these entries: it opens every public HTTPS host and still
refuses plain `http://` to one that is not listed.

Apt is not less safe for it: it verifies the archive by GPG signature rather than by
transport, which is why Debian publishes over `http` in the first place.

A release that has left security support is on a different host. `debian:10` is archived, so
its entries are `http://archive.debian.org` and its `sources.list` needs rewriting to match, in a
[`[distro] run`](#building-your-own-userland) step, since the cage's own root is read-only. A
supported release needs neither.

Because it lands in the project, it survives across sessions and stays out of the shared
image, which is where a dependency belonging to one project should be.

## What `sbx` does not do

- **It does not produce images.** It fetches a published one, verifies it against its
  digest, unpacks it, and mounts it. A [derived userland](#building-your-own-userland) is a
  tree under `sbx`'s own data directory, named by what it was built from, that nothing but
  `sbx` reads and no other tool can consume; the base under it is always an image somebody
  else published. The reference class is the prebuilt `[packages]` backends (`deb:`,
  `tarball:`, `appimage:`), which consume artefacts rather than produce them.
- **It knows no package manager.** No name translation, no per-distribution catalogue. A
  package name in this world is the distribution's own name, the way a `nix:` name is a
  nixpkgs attribute.
- **It replaces the userland, not the kernel.** The cage is a set of namespaces on the host
  kernel, so a distribution userland gives you that distribution's programs and libraries,
  never its kernel behaviour.

The first of those is why any distribution works: nothing in `sbx` is specific to one.

## Living beside the nix tools

Declaring a userland does not take the [`packages`](packages) away. Tools provisioned from
nixpkgs carry their own interpreter and their own libraries, so they run beside the
distribution's without either loading the other's C library. A cage can hold a
distribution's compiler and `sbx`'s own `git`, `jq` and `rg` at once.

Where a name exists on both sides (`grep`, `sed`, `awk`, `find`), the distribution's wins.
That follows from what declaring a userland means: the distribution owns it, and `sbx` adds
what is missing rather than replacing what is there. It is also what a build expects, since
a release's own tools are part of what you came for.

The order on `PATH`, front to back, after the one-command `xdg-open` router that leads every
cage:

1. the tools your configuration declares, and the mise shims
2. `/usr/local/sbin`, `/usr/local/bin`, `/usr/sbin`, `/usr/bin`, `/sbin`, `/bin` (the image)
3. the nix base userland

So a project's own pin is never displaced by the image, the image beats the base, and both
are reachable. A fixed list rather than the image's declared `PATH`: it is what every
mainstream distribution uses, and a project that needs another one sets `PATH` through
[`env`](env), which wins over all of it.

## Settings a declared image takes over

[`timezone`](timezone) has no effect: the image supplies its own `/etc/localtime`, and `sbx`
stops emitting the link that setting writes and the `TZ` variable that goes with it. Declaring
both is reported as a warning rather than left to be discovered. A `TZ` set through
[`env`](env) still applies, to the programs that read it.

`NIX_LD` and `NIX_LD_LIBRARY_PATH` are not set either. They steer the `nix-ld` shim, which
is not mounted over an image's own loader: a foreign binary gets the distribution's loader
and the distribution's C library, which is the whole reason to declare one.

## Pinning and rolling forward

A tag is resolved once to the image's digest, and that digest is recorded in a lock. Later
launches on this machine reuse it and do not ask the registry what the tag names now. The lock is
not part of the project: a second machine resolves the tag for itself, at its own first launch.
Write `@sha256:…` in the locator when two machines must run the same image. The digest is also
checked against the bytes the registry serves, so a pin proves what it names rather than trusting
the registry's word.

[`sbx upgrade distro`](../cli/upgrade) is what moves it. A tag is re-resolved to whatever
the registry serves now, and the lock is rewritten when it differs, which is how a moving
tag like `latest` advances, and only then. A locator that already carries a digest refreshes
to itself and reports no change, exactly as a pinned revision does. Nothing is fetched by the
roll: the new root filesystem is unpacked at the next launch.

Which lock is rewritten follows the layer that named the image: a project that declares its
own gets a lock beside its other project state, and a global declaration is pinned once for
the host.

## What it costs, and how to get it back

The unpacked tree lives under `sbx`'s data directory, beside the nix store rather than in
it: it holds no nix paths and nix knows nothing about it. It is keyed by the image's
digest, so two projects on the same image share one copy and the second pays nothing. A
distribution image is larger than the tools a hermetic cage carries, and that is the price
of the userland.

[`sbx store`](../cli/store) counts it with everything else, and
[`sbx gc --all --prune`](../cli/gc) frees the trees nothing names any more: an image you
tried once, or the one a roll moved past. Two things keep a tree, and they answer different
questions. A lock naming its digest keeps it, because that is what the next launch of that
project wants. A **running** session keeps it too, whatever the locks now say, because a
cage executes out of that tree: freeing it under one leaves it mounted on nothing, and its
own shell disappears mid-command. So a roll during a long session does not put that session
at risk, and the tree it left behind is freed by the first reclaim after it ends.

## Viewing the effective value

```sh
sbx config show    # the locator in effect, which layer named it, and each `run` command
```

The line appears only when a layer named a userland, so a cage on the hermetic nix userland
shows none.

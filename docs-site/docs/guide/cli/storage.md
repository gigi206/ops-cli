---
description: "Give sbx's data directory a compressed, self-growing filesystem of its own."
---

# `sbx storage`

```
sbx storage init [--image <path>] [--size <n>] [--label <name>] [--metadata-dup]
sbx storage migrate [--image <path>] [--force]
sbx storage use [--image <path>] [--force]
sbx storage status [--image <path>] [--json]
sbx storage up [--image <path>]
sbx storage down [--image <path>]
sbx storage unuse
```

Gives sbx a filesystem of its own for its data directory: a **sparse image file carrying a
compressed btrfs filesystem**, which grows as it is written and costs the host a **single
inode** no matter how many files it holds. Each verb takes only the flags listed
above for it: a flag belonging to another verb is refused with a usage error rather than
accepted and ignored, so `sbx storage use --size 50G` says the size is not read there
instead of exiting 0 having thrown it away.

Adopted by default on a fresh install that can mount it (see
[Adopted on first launch](#adopted-on-first-launch)); everywhere else sbx keeps its data in a plain
directory: see [Directory layout](../concepts/directory-layout).

See also: [`sbx store`](store) · [`sbx gc`](gc) · [`SBX_DATA_DIR`](../reference/environment-variables#sbx_data_dir).

## Why

[`sbx store`](store) reports two numbers, and on a busy installation both get large:

```
sbx store — /home/you/.local/share/sbx (35.6 GiB, 595 678 inodes)
```

The inode count is the one that bites first. A filesystem can run out of inodes **while it
still has free space**, some fix their inode table when they are created and it cannot grow, and a nix store is inode-heavy by nature. Check yours with `df -i`.

A volume addresses both at once:

- **Inodes**: the whole tree is one host file. 595 678 becomes 1.
- **Size**: the filesystem compresses. Real stores measure around **half** their apparent size.
- **Copies become shares**: sbx seeds each per-project store from the shared one. On an
  ordinary filesystem that is a physical copy; on this one the two share their blocks. A
  second project's 616 MiB store cost 81 MiB of real growth in testing.
- **It grows on demand**, the image declares a large size but occupies only what is written,
  so a fresh volume is a few megabytes.

## Where it works, and where it does not

The whole chain runs **without root**, for two reasons:

- `mkfs.btrfs --rootdir` builds the filesystem from a seed directory and gives its root that
  directory's ownership: so you own your own volume.
- `udisks` performs the loop attach and the mount over D-Bus, and its shipped policy grants
  both to a **locally active session** without authentication.

That second point is the boundary. In a **remote (SSH), headless, CI or inactive** session,
the same policy requires administrator authentication, so the mount cannot happen unattended.
This is why a volume is never a prerequisite: sbx adopts one by itself only from a terminal on a
host that can mount it, and keeps a plain directory everywhere else. Under WSL it adopts none by
itself either, and `sbx storage init` makes one there as anywhere.

The one requirement is **`udisks2`**, and it is unavoidable: it is a system daemon, and the
privilege lives with it rather than with any binary sbx could ship.

`btrfs-progs` is **not** required. It is not installed on every distribution, so if the host has
no `mkfs.btrfs`, on `PATH` nor in `/usr/sbin` or `/sbin`, sbx provisions `btrfs-progs` and runs it
sandboxed, `init` says which it used.
The provisioned copy goes into a store set apart from sbx's own (`storage-tools` in the data
directory), which is removed once the volume is formatted: the data directory's store is never
touched, so the volume can be adopted straight after, and the nixpkgs source it is built from, a
few hundred megabytes, does not stay behind. What an interrupted creation leaves there goes with
the next one, or with [`sbx gc --all --prune`](gc#unfinished-volume-creations). The price is a
fresh download each time a volume is created. It is built from the channel the data directory's
nixpkgs lock already records, which it reads and never writes, so creating a volume never moves
that channel: only [`sbx upgrade nix`](upgrade) rolls it. Using a volume needs no `btrfs` binary
at all: compression rides an extended attribute and space accounting an ioctl. Every file created
on the volume inherits that attribute, and nix normally strips extended attributes when it
finalizes a store path, which would abort a build whose files are already read-only: so on a
btrfs-backed store sbx tells nix (host-side and in-cage alike) to leave `btrfs.compression` in
place. The data was already written compressed, so nothing is lost.

You do not have to find out the hard way. [`sbx doctor`](doctor) reports the storage line, the filesystem the data directory sits on, and whether an encapsulated volume is available,
already redundant (the data is on a copy-on-write filesystem such as btrfs or ZFS), or blocked
(and why). And `up`/`use` **fail early with a single message** naming every missing
prerequisite, rather than surfacing the first obstacle deep in the mount.

## Adopted on first launch

On the **first interactive launch** (`sbx run`, `sbx app run …`) of an eligible host, a fresh
install adopts a volume **by default**, without asking, and keeps the plain directory only when the
volume cannot be set up. It happens **once**, recorded so it never runs again, not at all once
`init`, `use`, `unuse` or `migrate` has settled where the data lives, and only when connected to a
**terminal**: an agent, a pipe, CI, a cron job or a service unit never has its
storage decided for it, and the autonomous-agent path meets no prompt at all.
[`sbx doctor`](doctor) remains the standing reminder for a data directory that kept the plain
layout.

What happens depends on what is already there:

- **A fresh install (a data directory with no store, project, app home or plugin)**: sbx creates and
  mounts a volume on the spot (there is nothing to copy) and uses it from that launch on. It says
  where the volume is mounted, that after a reboot your desktop session should be open before the
  first sbx command (see [Mounting is automatic](#mounting-is-automatic)), and that
  `sbx storage unuse` goes back to a plain directory, whose store is then downloaded again. When the
  volume cannot be set up, sbx says why, removes the image it had just created, and carries on with
  the plain directory. The directory is checked again right before the volume is recorded, so a
  launch from another terminal that filled it in the meantime makes sbx stop short of adopting. An
  image already at the default path is adopted with what it holds, rather than created again:
  removing the data directory alone does not start over, the image beside it has to go too.
- **An existing data directory**: a single, non-blocking line pointing at `sbx storage migrate`
  (which copies into the volume `sbx storage init` creates), never an inline copy: migrating is slow and can fail its own checks, and it should not hijack
  the command you actually ran.

A volume is adopted only where it is genuinely worth it: a mountable host (btrfs, loop devices
and udisks2 present), a **local session**, and a filesystem that does not already give sbx what a
volume would. A volume brings two things: it **shares blocks** between files, so seeding a
per-project store from the shared one costs almost nothing, and it **compresses**: so the question
is whether either is missing:

| Data directory on | shares blocks | compresses | adopted? |
|---|---|---|---|
| btrfs, ZFS, bcachefs | yes | yes | no, and nesting one copy-on-write filesystem in another only compounds fragmentation |
| XFS | yes (`reflink=1`) | no | yes, for the compression |
| ext2/3/4 | no | no | yes, and it relieves the fixed inode table too |
| tmpfs | n/a | n/a | no: nothing here survives a reboot |
| anything else | measured | unknown | only if it turns out not to share blocks |

For a filesystem sbx does not recognize there is no table to consult, so it **measures** block
sharing by attempting one in the data directory, and adopts a volume only on a definite "cannot",
rather than guessing about compression. Set
[`SBX_DATA_DIR`](../reference/environment-variables#sbx_data_dir) and this step is skipped
entirely: that is the invoker's explicit choice.

## Adopting a volume

You can also adopt one deliberately, at any time. Two commands, once:

```console
$ sbx storage init
creating /home/you/.local/share/sbx-storage.btrfs (200.0 GiB logical, sparse — it occupies only what is written)
  created — start using it with `sbx storage use`

$ sbx storage use
sbx now uses /run/media/you/sbx-storage
it is mounted automatically from now on — no environment variable needed.
```

`use` records the volume, and **from then on sbx mounts it whenever it needs it**: including
after a reboot. There is no variable to carry, nothing to add to a shell profile, and nothing
to run by hand.

Nothing changes until you run `use`, so upgrading sbx never alters an existing installation.

`sbx storage unuse` reverses it and goes back to the ordinary data directory, leaving the
volume and its contents untouched.

### `use` will not strand your data

Adopting a volume does not move what is already in the data directory: it hides it. So `use`
**refuses** when it finds a store, projects, app homes or plugins there:

```console
$ sbx storage use
sbx storage: /home/you/.local/share/sbx already holds store, projects, apps — adopting the
volume would leave that behind, not move it.
       `sbx storage migrate` copies it into the volume and switches over; or pass --force to
       adopt an empty volume anyway.
```

The check runs before the volume is mounted, so a refusal leaves nothing mounted behind it. It runs
again once the volume is mounted, since mounting can wait for a password and a launch in another
terminal may create a store meanwhile: `use` then unmounts the volume it mounted and switches
nothing.
`use` also refuses while a sandbox is running from the data directory sbx follows now: once the
pointer names another one, [`sbx session ls`](session) and `sbx session stop` no longer see that
sandbox. `--force` does not waive this check, and neither does a session registry that cannot be
read, which counts as a refusal rather than as "nothing running". A launch still setting up, a step
of [`sbx upgrade`](upgrade) and an [`sbx gc`](gc) record no session: `use` and `migrate` tell them by
the [store lock](gc#a-launch-and-sbx-gc-at-the-same-time) they hold, and refuse the same way, naming
its file. A launch takes that lock once it sets up its project's store: one still fetching its
engines, its channel or a distribution image before that is not seen, so let it get past them.

It refuses for the same reason when sbx **already follows another volume**. The data directory
then holds only the pointer, so the check above finds nothing at risk; the store, projects and app
homes live in the adopted volume, and repointing hides them just as silently, with `unuse`
afterwards returning to the plain directory rather than to them:

```console
$ sbx storage use --image /mnt/other.btrfs
sbx storage: sbx already uses /home/you/.local/share/sbx-storage.btrfs — adopting another volume would
leave its store, projects and app homes behind, not move them.
       `sbx storage unuse` first if you meant to switch, or pass --force.
```

The image is created **beside** the data directory (`<xdg-data>/sbx-storage.btrfs`), never
inside it, the volume is what that directory becomes. `--image <path>` puts it elsewhere, on
another disk for instance; it must be absolute, and is refused before anything mounts otherwise.
Give `use` and `migrate` the same `--image`: without it they take the image beside the data
directory, as `init` does. `status`, `up` and `down` need none once the volume is adopted: they act
on the volume sbx uses, and on the image beside the data directory while it uses none.
The image is owner-only, as the directories `init` creates on the way to it are: it is the whole
data directory, readable byte for byte by anyone who can read it. One that other accounts can
read is narrowed to owner-only the next time sbx uses it, and sbx says so.
An agent does not reach it either: a bind or a project that contains it shows it as a file that
cannot be opened, as it shows sbx's directories empty. A bind of the image itself shows it,
read-only. See
[Security model](../concepts/security-model#the-control-plane-is-pinned).
`init` formats the volume in a directory it creates beside the image, named after it (`x.btrfs.seed`
for `x.btrfs`), and the image gets its own name once it is formatted: an `init` interrupted on the
way leaves that directory, and no image. A directory already at that name is refused rather than
emptied or reused, since it may be yours; one a format that did not finish left behind is yours to
remove. Two `init`s of one image take turns: the second waits for the
first, then refuses the image it finds.

Adopting a volume records its path as one quoted line in `storage.toml`, which is read back
without unescaping. So the path may be anything absolute that is valid UTF-8 and carries no quote,
no backslash and no control character; spaces and accents are fine. Any other path is refused the
moment you pass it, with a message saying why, rather than being written and read back later
as a different path, or not at all. Edited by hand, the line may end with a `#` comment; any other
text after the closing quote, a value that is not one double-quoted path, a relative path, or a
second `image` line, makes every launch refuse until the file is fixed. A line removed, commented out or emptied names no volume at all:
sbx stops following it, as `sbx storage unuse` does, and moves nothing back.

## Choosing the size

`--size` is **optional**: `init` defaults to **200 GiB**, and takes no less than 2 GiB. Whatever you
pass, it is a *logical ceiling, not a reservation*: the image is sparse, so it occupies only the bytes actually written.
A fresh 200 GiB volume is a few megabytes on the host and grows as the store does. Set it
generously and forget it: the number costs nothing until you fill it.

Nothing is reserved on the disk either. The room a volume shows is its own ceiling: when the disk
under the image fills up first, writes into the volume fail, and its filesystem turns read-only.
It stays so once there is room again, until it is unmounted. Every command that follows the volume
warns of it, as do [`status`](#status) and [`sbx doctor`](doctor), and what only reads still works:

```sh
sbx session stop --all            # nothing may run from the volume
sbx storage down
sbx storage up
```

A filesystem turns read-only on an error it cannot write past too, which the kernel's log tells.
`use` and `migrate` refuse a volume in that state.

```console
$ sbx storage init --size 500G     # or 1T, or a plain byte count
```

You rarely need to change it afterwards, and that is fortunate, because **growing a volume in
place requires root**. Everything else sbx does is unprivileged, but a resize is the exception:
its two steps, telling the kernel the backing file has grown, and telling btrfs to use the new
room, are both privileged, and `udisks` grants neither unattended: on a real volume,
`losetup --set-capacity` and `btrfs filesystem resize` each return *Operation not permitted* for an
ordinary user.

So the size is really settled **once, at `init`**: pick it high the first time. If you
genuinely must grow an existing volume and you have root (and the host carries `util-linux` and
`btrfs-progs`), [`status`](#status) names the device and the mount point, and the manual
procedure is:

```console
$ truncate -s 500G /home/you/.local/share/sbx-storage.btrfs   # unprivileged: enlarge the file
$ sudo losetup --set-capacity /dev/loop7                      # root: let the loop see the new size
$ sudo btrfs filesystem resize max /run/media/you/sbx-storage # root: grow the filesystem onto it
```

sbx supplies `btrfs-progs` for its own use but cannot supply the privilege, so this stays a
manual escape hatch it never runs for you. Not every host even carries `losetup` or a host
`btrfs` binary: one more reason to size the volume right at `init` instead.

## One copy of the metadata, or two

`init` writes the filesystem's metadata **once**, the `single` profile. `mkfs.btrfs` on its own
writes it twice on a single device, the `DUP` profile, so that a metadata block that goes bad is
repaired from its twin instead of taking part of the filesystem with it. sbx does not take that
default, for two reasons:

- **The two copies share every point of failure but one.** They land in the same image file, on the
  same disk; they guard against a single bad block, never against the disk. An SSD may even merge
  the two identical writes into one, which `mkfs.btrfs` itself names as the case where the second
  copy protects nothing.
- **They cost a metadata-sized share of the volume.** A nix store is inode-heavy, and its metadata
  runs on the order of 8% of its data.

`--metadata-dup` keeps the two copies, for whoever prefers the redundancy over the space:

```console
$ sbx storage init --metadata-dup
```

`init` always names the profile it uses on the `mkfs.btrfs` command line, so the result is the same
whichever `btrfs-progs` performs the format. The volume sbx creates by itself on
[first launch](#adopted-on-first-launch) takes the default, `single`.

Like the size, the profile is settled **at `init`**. Converting an existing volume is a
`btrfs balance`, which requires root, and which sbx never runs for you:

```console
$ sudo btrfs balance start -mconvert=single -sconvert=single -f /run/media/you/sbx-storage  # two copies to one
$ sudo btrfs balance start -mconvert=dup -sconvert=dup -f /run/media/you/sbx-storage        # one copy to two
```

`-f` is required to act on the system block group, and to reduce redundancy. Only the metadata is
rewritten, so the balance is short. `btrfs filesystem df` on the mount point shows the profile
before and after, and needs no privilege.

**The image grows before it shrinks.** The balance writes the metadata into fresh block groups and
frees the old ones inside the filesystem, but the blocks those occupied stay in the image file:
`inside` drops while `on host` rises. They are part of [**reclaimable**](#status) from then on, and
return the way any freed space does: see [Releasing it](#releasing-it).

## Mounting is automatic

`udisks` mounts under `/run`, which is cleared on reboot: so a volume is unmounted every time
you log in. sbx mounts it on demand, so this is invisible while your desktop session is open:
udisks then mounts without a password, whether the command runs in that session or in one of your
services. After a reboot, open it before the first sbx command; where udisks would need
administrator authentication instead, see [Where it works](#where-it-works-and-where-it-does-not).

`sbx storage up` exists for the rare case where you want the mount without waiting for the
next command; it is idempotent. `sbx storage down` unmounts, but while the volume is adopted
the next sbx command simply mounts it again, and `down` says so.

**If an adopted volume cannot be mounted, sbx stops** rather than carrying on. This is
deliberate: the mount point exists only while mounted and lives on a tmpfs, so continuing
would provision gigabytes into RAM and report an empty store as the truth. The refusal says how
out: [`sbx doctor`](doctor), or any launch, run from your desktop session mounts the volume, and
`sbx storage unuse` goes back to the plain directory, leaving the volume's data in it.
An image that is not there, on a disk that is not mounted for instance, stops sbx too: the refusal
names it, and nothing mounts until it is back at that path.

A pointer (`storage.toml`) that cannot be read stops sbx the same way, but its refusal claims no
volume, since none was read: it names the pointer to repair, or to remove, which
`sbx storage unuse` does where it can.

**One image, one mount.** Two mounts of the same image write into it without knowing of each
other, which can destroy the volume. So sbx looks for the image among the attached loop devices by
the file it is, whatever name it was attached by, a hard link or a directory mounted elsewhere
included. When another tool attached it a second time, sbx goes on with the one that is mounted.
With neither mounted, or with both, it stops and names each device with the `udisksctl` commands
that leave one. It stops too when a volume with the same btrfs identifier is mounted from a file it
cannot find, since that may be this image by a name it no longer has. `udisksctl` asks for an
administrator's password to unmount or release what another account mounted or attached. A copy of
the image is a volume of its own.

The mount point is read back rather than assumed: `udisks` decides it, and it varies by version
(`/run/media` or `/media`) and gains a suffix if the label collides: so always take it from
`use` or `status`. The label is `sbx-storage` unless `init` was given another with `--label`:
letters, digits, `-` and `_`, 32 at most. A volume your host mounts `noexec` is refused, since a
store there could run nothing. sbx reads the mount point from the mount table once `udisks` has
mounted the volume. If
that table does not show the mount, because sbx runs in a mount namespace `udisks`' mounts do not
reach, the mount is undone and refused rather than written beside, on the tmpfs beneath it.

## `status`

```console
$ sbx storage status
sbx storage — /home/you/.local/share/sbx-storage.btrfs
  type        volume (btrfs)
  state       mounted
  on host     3.1 GiB of 200.0 GiB logical
  host disk   87.5 GiB left for the image to grow into
  device      /dev/loop7
  mounted at  /run/media/you/sbx-storage
  compression zstd
  inside      2.9 GiB used of 4.0 GiB the filesystem has claimed
  reclaimable 204.8 MiB the image carries beyond live data
              some of it queued for automatic return

  sbx is reading its data from this volume.
```

**type** says what the data directory is backed by right now: `volume (<fs>)` for an sbx-managed
encapsulated volume, or `local (<fs>)` when it sits directly on a host filesystem (the same line
[`sbx doctor`](doctor) leads with). A filesystem that cannot be identified reads `unknown`. `status`
mounts nothing, so an adopted volume that is not mounted yet, after a reboot for instance, reads
`local` until another command mounts it, and the closing line says it is adopted.

A volume that takes no write any more reads `mounted, read-only`, with
[what brings it back](#choosing-the-size) below; `--json` says it as `read_only`.

`$SBX_DATA_DIR` is read in place of the pointer, and `--json` carries the directory it names as
`overridden_by` whenever it is set. A volume holding that directory is the one in use, adopted or
not. When the directory is outside the volume, `status` says so instead of the last line above, and
**type** describes that directory. `use`, `unuse` and `down` say it too, after what they changed,
since it takes effect only where the variable is not set. And `migrate` refuses as long as the
variable is set, whatever it names, before it copies anything: sbx would not read the volume.

`status`, `up` and `down` warn on stderr when the volume pointer (`storage.toml`) exists but cannot
be read, rather than reporting the volume as not adopted: every launch refuses on such a pointer,
so whether sbx follows the volume is then unknown. Without `--image`, `up` and `down` refuse, since
the volume to act on is unknown too, and `status` reports on the image beside the data directory.

**host disk** is the room left on the disk that holds the image. The image is sparse, so the ceiling
it was created with promises nothing of that disk, and btrfs turns the volume
[read-only](#choosing-the-size) once a write finds no room there. `status` says so when less than a
gigabyte is left, and `--json` carries the figure as `host_free_bytes`.

**on host** is what the volume costs, against the logical ceiling it was created with. **inside**
is the filesystem's own view: what its data occupies, and how much of the ceiling it has carved
into block groups to hold it. The two are counted **the same way, as blocks on the device**, so
the subtraction between them is the third line, and whenever there is something to reclaim you can
check it yourself.

That last point is worth spelling out, because btrfs itself counts differently. A volume created
with [`--metadata-dup`](#one-copy-of-the-metadata-or-two) writes every metadata block twice, and
btrfs reports the pair as one. `inside` counts them as they are written, which is why on such a
volume it can exceed what you think you stored: a nix store's metadata runs on the order of 8% of
its data, so expect that much overhead and no surprise in it. A volume created without the flag
writes its metadata once, and the figure carries no such overhead. **Compression is not visible
here**: `used` is
already the compressed size. To see what compression and block sharing win you, compare `on host`
with the logical total [`sbx store`](store) reports.

**reclaimable** is what the image still carries beyond the data alive inside it: blocks written
once, since freed, and not yet handed back. That is the space a discard returns: see
[below](#releasing-it). Past a gigabyte, `status` also names the command that returns it.

The indented line appears when the kernel has discard work queued, which means the figure above
can fall without you doing anything. It carries **no number on purpose**: the kernel's queue counts
free space it *may* discard, including regions already punched out of the image, so it runs above
what the host would actually get back: on a volume where 800 MiB had just been deleted, the queue
read 1.1 GiB and 800 MiB came back. Only `reclaimable` tracks the return.

Right after a trim the line reads `reclaimable 0 B nothing the image can give back`. Do not expect
the two figures it comes from to meet exactly: they are independent counters, btrfs's own against
the host's accounting for the image file, and they cross by a few megabytes routinely. On an
ordinary host filesystem that crossing simply means zero.

Where the host filesystem itself compresses, the image genuinely holds more than it occupies, the
subtraction measures nothing, and the line is **absent** rather than shown as a confident zero.

`--json` emits the same data as a document.

## Releasing it

```console
$ sbx storage down
unmounted and detached /home/you/.local/share/sbx-storage.btrfs
```

`down` **refuses while a sandbox is still running** from the volume, since its store lives
there, and when the session registry cannot be read to tell. Stop them first with
[`sbx session stop --all`](session), with `SBX_DATA_DIR` naming the mount point as the refusal
writes it: `sbx session` alone reads the directory sbx follows, which need not be this volume. When
the registry cannot be read, because the volume's disk failed or filled up, the refusal gives the
`udisksctl` commands that take it down without reading it. While the volume is adopted, `down` is
temporary, the next sbx command mounts it again. Use `sbx storage unuse` to stop using it for good.

A volume that is not mounted has nothing to release: `down` says so, naming the image it read, and
exits 0.

Freed space does not leave the image the instant a file is deleted, so the `on host` figure sits
above what the data now occupies, after a large [`sbx gc`](gc), well above. It is not lost, and
[**reclaimable**](#status) says exactly how much of it is in that state.

The volume mounts `discard=async` (btrfs's default), which favours write speed over prompt
reclaim: a delete returns its blocks through a **throttled background worker**, so the image runs
*above* the real used size for a few minutes rather than shrinking on the spot. That suits sbx's
workload, a nix build churns through many small writes, and `discard=sync` would make every commit
wait on the disk's TRIM. It cannot be changed here anyway: `udisks` fixes the mount options and sbx
holds no privilege.

**Part of it comes back on its own; the rest waits for you.** The worker only knows about space
freed while the filesystem is mounted this way: that is what the indented line under
`reclaimable` announces, and it needs no help. Do not expect it to trickle down, though: it
arrives in one step, whenever the worker gets to it. Measured on a fresh 800 MiB delete, the
figure did not move for a minute and a half and then dropped all at once.

Everything *else* in the `reclaimable` figure: space freed during an earlier mount, which no
queue survived, stays in the image indefinitely. That is the part watching `status` will not make
go away, and it is why the figure rarely sits at zero.

To return it: `sudo fstrim <mount-point>`. The `FITRIM` ioctl needs root, so sbx cannot do it for
you, which is also why `status` suggests it only once the figure passes a gigabyte, rather than
sending you to a root command for a few megabytes. Some distributions run a timer that sweeps every
mounted filesystem periodically (`systemctl status fstrim.timer` says whether yours does), which
makes this happen without asking.

Do not judge the result by what `fstrim -v` prints: it reports the range it walked as free,
including parts already punched out of the image, so its total over-states the gain. The honest
measure is `on host` before and after, or `du --block-size=1` on the image. A `sudo btrfs balance`
is a different matter again: it addresses the long-term fragmentation of partly-emptied chunks, not
ordinary deletes.

## Examples

The whole life cycle of a volume, in the order you meet the commands.

Starting fresh, with nothing yet in the data directory:

```sh
sbx storage init                  # create the image (200 GiB logical, sparse)
sbx storage init --size 500G      # …or a different ceiling; it costs nothing until filled
sbx storage init --metadata-dup   # …keeping two copies of every metadata block
sbx storage use                   # adopt it; mounted automatically from now on
```

On another disk, naming the image to both:

```sh
sbx storage init --image /mnt/ssd/sbx.btrfs
sbx storage use --image /mnt/ssd/sbx.btrfs
```

Starting with an installation that already has a store, projects, or app homes: `use`
refuses, and `migrate` is the command that moves them:

```sh
sbx storage init                  # create the image migrate copies into
sbx session stop --all            # nothing may be running from the data directory
sbx storage migrate               # copy, verify, then switch over
```

`migrate` keeps the original authoritative for the whole copy and sets it aside under a
dated name rather than deleting it, so an interruption before the switch leaves the
installation exactly as it was. A sandbox running from the volume counts as much as one running
from the data directory: one can still run there after `sbx storage unuse`, and it would write
into the copy. `sbx session` does not see it then, so the refusal names the command that does.
It asks again for running sandboxes, and for a launch or an upgrade at work, right before the switch,
since one may have started during a long copy; if one has, nothing is switched. The dated name is always a new directory: should it be taken,
a `-1`, `-2`… suffix follows. A data directory that is a link to another disk is set aside there,
beside the directory it leads to.

`migrate` ends with the command that deletes what it set aside, for once you are satisfied. It opens
the directories first, since a store's are read-only and `rm -rf` alone removes nothing from them:

```sh
chmod -R u+rwX ~/.local/share/sbx.old-1767225600 && rm -rf ~/.local/share/sbx.old-1767225600
```

`sbx storage status` names what was set aside for as long as it is there (`set_aside` in its
`--json`), with that command while sbx reads its data from the volume, and [`sbx doctor`](doctor)
names it under its `storage` line. sbx never deletes it itself.

Should the old data not be set aside, it says so: sbx reads the volume all the same, and all that is
left in the data directory can go but `storage.toml`, which says where the volume is.

The copy needs room in two places, and is refused before it starts when either is short of the data's
size, or cannot be read: in the volume, and on the disk its image is on. The image is
[sparse](#choosing-the-size), so the room the volume shows says nothing of what that disk has left,
and the original stays there beside the copy. Compression makes the copy smaller than the data, about
half for a typical store, so `--force` waives the second check. The data's size is the one its files
declare, since a copy may write out what a sparse file leaves empty: when that is what is missing, the
refusal says so and names the file that declares the most, which a sandbox may have left in its home.

Files that cannot be read are looked for before the copy too, since it would stop at the first one:
a sandbox may have left some in its home. The refusal counts them, names the first ones, and gives
the command that makes them readable again.

Once copied, everything is written to the disk and counted again in the volume, against the original,
before anything is switched. A disk that filled up on the way, or an entry that did not land, stops
the migration there. The message names the file or the directory in the way when there is one.

A migration that stops leaves the original in use and clears the volume, so it can be run again.
It leaves the copy there, and says so, when the volume already held something, when a sandbox was
started from it while the copy ran, or when it could not be cleared. A disk that filled up leaves a
filesystem that takes no more writes: the volume is then released, and the message says to remove
its image and create it again.

Should the switch itself not be recorded, once the copy is verified, the original stays in use and
the copy stays in the volume. With what prevented it put right, and if no sandbox has run since,
`sbx storage use --force` takes that copy up; if one has, what it wrote is not in it: clear the
volume and migrate again. Taken up this way, the old data stays where it is, unused, for you to
remove.

Migrating into a volume that already holds a data directory (`store`, `projects`, `apps`) is refused,
unless `--force` overrides it. Even then, the
copy merges into what is there, a file replacing the one of its name, but never through a symbolic
link: a sandbox writes its home, so the volume's old tree may hold links to anywhere, and one that
does not match the original's stops the copy. What lands there cannot be told from what was there, so
it is not counted again.

Moving a volume to another disk is copying its image, which is all there is of it. The volume is
taken down first and no longer followed, so that nothing mounts it on the way:

```sh
sbx session stop --all
sbx storage down
sbx storage unuse
cp -p --sparse=always ~/.local/share/sbx-storage.btrfs /mnt/ssd/sbx.btrfs
sbx storage use --image /mnt/ssd/sbx.btrfs
```

`--sparse=always` keeps the copy to what the volume holds, where an `mv` to another disk may write
the whole [logical size](#choosing-the-size) out. Remove the first image once sbx has started from
the copy, not before, and never have both mounted: they carry the same identifier.

`migrate` copies the plain data directory, never a volume, and refuses while sbx follows one. Moving
the data into another volume, a larger one for instance, is a copy between the two:

```sh
sbx session stop --all
sbx storage init --image /mnt/ssd/sbx.btrfs --size 500G --label sbx-large
sbx storage up                                        # says where the first one is mounted
sbx storage up --image /mnt/ssd/sbx.btrfs             # and the other one
cp -a /run/media/you/sbx-storage/. /run/media/you/sbx-large/ \
  && sbx storage use --image /mnt/ssd/sbx.btrfs --force
sbx storage down --image ~/.local/share/sbx-storage.btrfs
```

`cp -a` keeps what a nix store depends on, its hard links among them, but writes out in full what
two projects share on the first volume, so size the second from what `du -sh` says of the first, not
from what `status` does. It ends with an error on a file it cannot read, which an agent may have
made in its home: `use` is not run then. Nothing checks this copy as `migrate` checks its own, so
keep the first image until your projects start from the second.

Living with it:

```sh
sbx storage status                # where it stands, and what it costs the host
sbx storage status --json | jq '.host_bytes, .reclaimable_bytes, .state'
sbx store                         # what is inside it, subtree by subtree
sbx doctor                        # the `storage` line reports the posture
```

Releasing it, temporarily or for good:

```sh
sbx storage down                  # unmount now (refuses while a sandbox runs from it)
sbx storage up                    # mount it now, rather than at the next command
sbx storage unuse                 # go back to the ordinary data directory, volume untouched
```

`down` is temporary while the volume is adopted: the next sbx command mounts it again.
`unuse` is the deliberate reversal, and it deletes nothing.

To get rid of a volume, `down` comes first, then the image can be deleted. Deleted while it is still
mounted, the image goes on living in the loop device, and what the volume holds is still under its
mount point, and nowhere else. Every sbx command that meets such a path refuses, whether or not
another image has been created there since, and names the device, the mount point and the
`udisksctl` commands that release them. Copy out what you want to keep before you run those.

For a one-off run somewhere else entirely, bypass the whole mechanism:

```sh
SBX_DATA_DIR=/tmp/sbx-scratch sbx run -- ./build.sh
```

That also skips the first-launch adoption: an explicit
[`SBX_DATA_DIR`](../reference/environment-variables#sbx_data_dir) is the invoker's own
choice about where data lives.

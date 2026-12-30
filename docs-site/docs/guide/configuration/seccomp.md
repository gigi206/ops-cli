---
sidebar_label: "[seccomp]"
description: "Relaxing the mandatory syscall denylist, from a trusted source only, and what it will never relax."
---

# `[seccomp]`: relaxing the syscall denylist

Every cage runs behind a mandatory **seccomp denylist** that refuses a set of syscalls
with no legitimate in-cage use and a history of kernel privilege-escalation (the whole
`ptrace`/`bpf`/`perf_event_open`/`userfaultfd`/keyring set, plus the mount/namespace
family), and every kind of socket but the local, internet and netlink ones. `[seccomp] allow` lets a **trusted** config re-permit a specific denied syscall
so a tool that genuinely needs it can run.

```toml
[seccomp]
allow = ["ptrace", "perf_event_open", "clone:newns"]
```

`[seccomp]` is a **security field**: honored from the global config or a trusted
project, ignored from an untrusted one: because re-permitting a denied syscall reduces
the kernel-attack-surface control. An empty or absent `allow` leaves the full mandatory
denylist (identical to a cage with no `[seccomp]` config).

See also: [Enforcement stack](../concepts/enforcement) · [The trust gate](../concepts/trust) · [`[app.<name>]`](apps).

## When you need it

The denylist is mandatory by default, so these tools do **not** run in a cage until you
re-permit the syscall they need:

| Tool / need | Syscall | `allow` entry |
|---|---|---|
| `gdb`, `strace`, `ltrace` | `ptrace` | `"ptrace"` |
| `perf` | `perf_event_open` | `"perf_event_open"` |
| CRIU, some runtimes/JITs | `userfaultfd` | `"userfaultfd"` |
| a program that talks over vsock, Bluetooth or a CAN bus | `socket` of that family | `"socket:vsock"`, `"socket:bluetooth"`, `"socket:can"` |
| an `io_uring` app | `io_uring_*` | `"io_uring_setup"`, `"io_uring_enter"`, `"io_uring_register"` |
| `bwrap`-in-`bwrap` | `unshare`, `clone(NEWUSER)`, `clone(NEWNS)`, `mount`, `umount2`, `pivot_root` | `"unshare"`, `"clone:newuser"`, `"clone:newns"`, `"mount"`, `"umount2"`, `"pivot_root"` |
| `sbx` in `sbx` | the `bwrap` row, then `setns`, `sethostname`, `setdomainname`, `chroot` | the `bwrap` row, then `"setns"`, `"sethostname"`, `"setdomainname"`, `"chroot"` |

Re-permitting `io_uring` also takes two things away, and a launch says so. A file opened through the
ring is opened without an open system call, so the
[content scan](fs#scan-closing-a-file-by-what-it-holds) never sees it. A socket made through the ring
is made without the `socket` call, so it may be of any family, one no
[`[network]`](../networking/) rule sees included.

### A nested sandbox on an AppArmor host

The tokens are necessary, and on Ubuntu not sufficient. `/usr/bin/bwrap` attaches to the AppArmor
profile `bwrap`, and everything it starts runs under `unpriv_bwrap`, which denies every capability.
The denial follows the cage into a nested user namespace, so the `uid_map` write fails and `bwrap`
reports that it cannot create a namespace, whatever `allow` says. No config field reaches this: the
host has to launch the outer cage with a `bwrap` at another path, which `SBX_BWRAP_BIN` selects (see
[`sbx doctor`](../cli/doctor)). That drops the profile from the whole cage, so set it for this one
launch rather than for every cage, and only where
`kernel.apparmor_restrict_unprivileged_userns` is `0`.

A nested `sbx` differs from one on a host in two ways: its test binary has to be static, since the
inner cage holds no loader for a dynamic one; and there is no `systemd-run`, so the inner cage carries
no resource limits of its own.

## The grammar

The grammar is **uniform**: a bare syscall name lifts the **whole** syscall; `clone`,
`ioctl` and `socket`, the three *argument-filtered* entries in the denylist, additionally accept
a `:selector` that lifts only one sub-rule and leaves the rest denied.

| Token | Effect |
|---|---|
| `"ptrace"`, `"unshare"`, `"mount"`, `"perf_event_open"`, … | lift the whole syscall |
| `"clone"` | lift **all** of `clone` (both `CLONE_NEWUSER` and `CLONE_NEWNS`) |
| `"clone:newns"` | lift only `clone(CLONE_NEWNS)` (leaves `CLONE_NEWUSER` denied) |
| `"clone:newuser"` | lift only `clone(CLONE_NEWUSER)` |
| `"ioctl"` | lift **all** of the filtered `ioctl` requests (`TIOCSTI`, `TIOCLINUX` and `TIOCSETD`) |
| `"ioctl:tiocsti"` / `"ioctl:tioclinux"` / `"ioctl:tiocsetd"` | lift only that one request |
| `"socket"` | lift **every** refused family of socket, for `socket` and `socketpair` alike |
| `"socket:alg"` / `"socket:bluetooth"` / `"socket:can"` / `"socket:packet"` / `"socket:vsock"` | lift only that one family |

A rule is **a name, not `:selector`** for everything except `clone`/`ioctl`/`socket` (the
only argument-filtered entries): a `:selector` on any other syscall is rejected.

### Comma lists

Each string may itself be a **comma-separated** list, so these are equivalent:

```toml
allow = ["ptrace", "unshare", "clone:newns"]
allow = ["ptrace,unshare,clone:newns"]
allow = ["ptrace, unshare", "clone:newns"]
```

### Unknown or malformed entries

An entry that names a syscall `sbx` does not deny, or a bad/superfluous `:selector`, is
**dropped with a warning** (fail-closed: it loosens nothing). It never fails the launch.

## Cautions

Some syscalls reopen a real escape surface, not just defense-in-depth. Lifting them is
allowed (you are the trusted operator), but `sbx` prints a **caution** naming what you
opened:

- **`clone`, `clone:newuser`, `clone3`, `unshare`** → reopens unprivileged
  **user-namespace creation**. (`clone3` cannot be argument-filtered: its flags live
  behind a struct pointer a cBPF filter cannot read: so lifting it reopens *unfiltered*
  namespace creation. Prefer `clone:newns` unless you truly need `clone3`. `unshare`
  takes no `:selector`, so the bare token is the wholesale lift and `unshare(CLONE_NEWUSER)`
  comes with it.)
- **`ioctl`, `ioctl:tiocsti`, `ioctl:tioclinux`** → reopens **terminal input injection**
  (writing into the controlling terminal's input queue).
- **`ioctl`, `ioctl:tiocsetd`** → reopens **setting a terminal's line discipline**, which
  a program such as `slattach` or `pppd` does. Where the host loads one on request
  (`dev.tty.ldisc_autoload = 1`), the cage picks which kernel module is loaded and drives it.
- **`socket`, `socket:vsock` and the other families** → reopens **a kind of socket
  [`[network]`](network) neither rules nor logs**. The network rules see the connections the
  proxy carries; a vsock reaches the machine that runs this one as a virtual machine without
  passing it. Where the host loads a protocol's module on request, the call also loads it.
- **`keyctl`, `add_key`, `request_key`** → reopens **the kernel keyring of the login session**
  `sbx` was launched from, and the keys kept there. A process is handed the session keyring of the
  one that started it, so the cage has yours and none of its own.
- **`umount2`** → reopens **tearing down a mount**, and only one made in a nested
  namespace. The cage's own mounts stay out of reach, control-plane pins and `[fs]` masks
  among them: the cage holds no capability, and a nested namespace receives them locked,
  so the kernel refuses with `EINVAL`.

Cautions are informational: the token is still applied.

## What the agent is told

The generated contract the cage reads at `/opt/sbx/contract.md` names the **families** of
call the filter still refuses: reading or patching another process, loading kernel modules,
mounting and creating namespaces, and so on. It says that the refusal is the sandbox's and
that it does not depend on how a program is invoked.

That is there because an `EPERM` on a call any program may make on an ordinary host reads as a
broken installation, and the repairs it invites (reinstalling the tool, rebuilding it, running it
under something else) are both futile and hard to tell apart from probing. The same reasoning
wrote the `ping` note one plane over.

Naming the families discloses nothing a single call would not: the refusal is static and
total, with no human decision to route around, which is what makes this different from
[`[proc]`](proc#what-the-agent-is-told), where a list of programs would name by complement
what reaches a person. The families are derived from the **effective** filter, so an `allow`
that lifts one drops it from the document rather than leaving it asserting a refusal the
cage no longer makes. One lifted in part is told by the calls still refused, by name: under
`allow = ["ptrace"]` a debugger works, and what is left is `process_vm_readv`,
`process_vm_writev` and `pidfd_getfd`. The calls answered with `ENOSYS` and the refused
kinds of socket are left out: what they answer is what a kernel without the call or the kind
answers, so a caller falls back and carries on.

## Why it stays surface-reduction, not a boundary

Blocking the mount/namespace family removes the
`userns → mount → overlayfs/pivot_root` kernel-LPE paths from the cage. Re-permitting
them reduces that *defense-in-depth*, but the boundary does not rest on it. Once the family
is lifted, a nested user namespace can be created and can map its uid to root, and the
capabilities that gives it hold over that namespace alone: the cage's own mounts stay locked
against it, so it can neither unmount an `[fs]` mask, nor bind the directory under one
without the mask, nor remount a read-only path writable. The same holds through the newer
mount calls (`open_tree`, `move_mount`, `mount_setattr`) when those are lifted too. It can
mount a cgroup2 filesystem of its own, but that view is rooted below the cgroup holding the
cage's [`[limits]`](limits), so the limits stay out of reach. What it does reach is the kernel
code behind those calls, which is the surface the denylist exists to remove. Lifting a
syscall is your informed, trusted-only choice.

Re-permitting the mount/namespace family does **not** re-enable nix's own build sandbox, `sbx` still runs in-cage `nix build` with `sandbox = false` (see
[Enforcement stack](../concepts/enforcement)).

The denylist also covers the *way* a call is made, not only which call it is. A syscall
filter sees an architecture alongside the call number, and a call arriving under an
architecture the filter was not built for is killed rather than let through. On x86_64
there is a third calling convention, `x32`, which reports itself as x86_64 while
numbering its calls differently; a cage refuses it outright, so it cannot be used to
reach a denied syscall by another route. Most kernels are built without it, which is
precisely why the refusal is unconditional rather than conditional on finding one that
is not.

That refusal is not itself a denylist entry, so an `allow` list cannot empty it out. A
configuration that re-permits every denied syscall still launches with one filter loaded,
carrying the architecture check and the x32 refusal and nothing else. What relaxes is
which calls a cage may make, never which calling conventions it may make them under.

## Per-app relaxation

An `[app.<name>.seccomp]` table (or a `[seccomp]` table in an imported profile) relaxes
the denylist **for that app's launches**, **unioned** onto the baseline and gated the
same way. An untrusted project's app `[seccomp]` is dropped: so a globally-declared
app's relaxation cannot be widened by an untrusted project (an agent runs *on* untrusted
code without that code widening the app's syscall surface).

```toml
[app.debugger.seccomp]
allow = ["ptrace"]
```

## Viewing the effective relaxation

```sh
sbx config show            # a `seccomp allow:` line only when a syscall is re-permitted
sbx config show --app dbg            # tagged default, inherited or set by the app
sbx config show --app dbg --details  # plus the relaxation no layer set (folded by default)
```

The tokens render **canonically** (sorted, `:selector` form where narrow), derived from
the same tables the parser uses: so what `sbx config show` prints is exactly what the
cage enforces.

## Scope

`[seccomp]` is a config-file field (global, project, or an app overlay). It is
also a one-shot [override](overrides): `--seccomp <token[,token…]>` (repeatable) and
`SBX_SECCOMP` relax the denylist for a single launch, following the same `allow` grammar.
An override is **trusted by invocation**: the person running `sbx` outranks any config
layer, so it may declare exactly the relaxation a *trusted* config already can, even though
an untrusted project's `[seccomp]` is dropped (parity with the trusted config, not a new
axis). Note a relaxation re-permits a syscall whose only containment was the filter, widening
the in-cage kernel attack surface: so a stale `SBX_SECCOMP` is worth checking (its ambient
use prints a notice). A bad token is warned and skipped (less relaxation, fail-closed), never
fatal.

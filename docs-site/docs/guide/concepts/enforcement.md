---
description: "Bubblewrap, seccomp, cgroups and the egress firewall: which layer refuses what, and in which order."
---

# Enforcement stack

The **primary** security control in `sbx` is the bind layout. Because the cage
runs as *your* uid (same-uid), confidentiality comes from a secret being **absent**
from the cage, not from any in-kernel permission check: see
[Security model](security-model). Everything on this page is **defense in depth
layered on top of that**: even a cage whose bind set is correct also runs behind an
always-on stack of kernel and userspace controls, so a mistake or an exploit in one
layer is not the whole boundary.

See also: [Security model](security-model) · [`limits`](../configuration/limits) · [Networking](../networking/).

Every launch, `sbx run` and `sbx app` alike, goes through the same three always-on layers:

1. **bubblewrap**: namespaces, `no_new_privs`, all capabilities dropped.
2. **seccomp**: a syscall denylist in three filters (Posture A).
3. **cgroup v2**: resource limits to bound denial-of-service, best-effort.

The first two hold for every cage `sbx` builds without exception, the `sbx doctor` smoke included.
The third is the one a cage can sit outside of, and
[which cages run inside a scope](#which-cages-run-inside-a-scope) names the ones that do not.

```mermaid
flowchart TB
    PRIMARY["<b>the bind layout</b><br/><i>a secret is absent, not merely unreadable</i>"]

    subgraph always["<b>always on, every launch</b>"]
        direction TB
        L1["<b>1 · bubblewrap</b><br/><i>all namespaces · no_new_privs · cap-drop ALL</i>"]
        L2["<b>2 · seccomp denylist</b><br/><i>three cBPF filters, Posture A</i>"]
        L3["<b>3 · cgroup v2 limits</b><br/><i>memory and task caps, best-effort</i>"]
        L1 --> L2 --> L3
    end

    OPT["<b>4 · exec enforcement</b><br/><i>opt-in, trusted-only: [proc] enforce / ask</i><br/><i>vetoes what the agent spawns</i>"]

    PRIMARY --> always --> OPT

    classDef hs fill:#F4E4DA,stroke:#B4552F,stroke-width:1.5px,color:#7E3B1F
    classDef cs fill:#EDF1E0,stroke:#8FA557,stroke-width:1.5px,color:#4A5A24
    class PRIMARY hs
    class L1,L2,L3,OPT cs
```

The order matters in one direction only: the layers below do not *replace* the bind
layout, they bound what a mistake in it can become.

Plus one **opt-in, trusted-only** layer: **exec enforcement** via
[`[proc] mode = "enforce"`/`"ask"`](../configuration/proc): a seccomp
user-notification gate that blocks a denied `execve` before it runs. It is a
**guardrail** (it vetoes what an agent *spawns*, not what it does in-process),
layered on top of the three always-on controls, not a replacement for them.

## bubblewrap hardening

The base cage is a non-setuid [bubblewrap](https://github.com/containers/bubblewrap)
process. On a modern kernel bwrap runs through unprivileged user namespaces, so
there is no setuid binary to attack. The hardening flags below are emitted
**unconditionally**, an unhardened cage is not representable, it is not a toggle:

- **All namespaces**: user, pid, mount, ipc, uts, cgroup. The user namespace is
  the enabler for the rest; `--unshare-pid` is required for same-uid to be safe.
- **`no_new_privs`** (`PR_SET_NO_NEW_PRIVS`): no setuid re-privileging, and the
  precondition for loading an unprivileged seccomp filter.
- **Drop all capabilities** (`--cap-drop ALL`): no ambient capabilities inside
  the namespace.
- **`--die-with-parent`**: the cage cannot outlive its supervisor (see the note
  below for the one launch that has no supervisor to outlive).
- **`--clearenv`**: the environment is rebuilt from empty, not inherited. bubblewrap itself is
  started without yours as well (see
  [below](#the-environment-is-loaded-off-the-argument-list)).
- **`--new-session`**: a fresh session, which blocks terminal-input injection
  (`TIOCSTI`) at the source.

> **The `--new-session` nuance.** `--new-session` is the default and is used by a
> non-interactive `sbx run`. An interactive `sbx run` (a shell, or an interactive
> command) omits it because it needs a controlling terminal for job control: the pty
> supervisor establishes the session itself and keeps the pty master, so the launching
> terminal stays unreachable either way.

> **The helpers sbx runs for itself.** The cage driving `mise` over a project's own files and the
> one formatting a storage image run a binary sbx provisioned into its own store. They are built
> by the same step as the cage above, so they carry the same baseline, the syscall denylist
> included, and any variable they set travels on a descriptor, off the world-readable argument
> list. The `mise` cage also runs inside the resource scope, since the files it reads are a
> project's choice.

> **The `--die-with-parent` nuance.** The flag arms a signal that kills the cage when the
> process supervising it dies, so it belongs on every launch that has such a process. One
> shape does not: a `--detach`ed session that needs no proxy, broker, ssh-agent, forward,
> portal, task plane, process observation, look at the project's git once the cage exits
> (which only `git_writable` leaves out) or [mask to put
> back](../configuration/fs#when-your-side-replaces-a-masked-file) (which a project with a
> `.sbx.toml` always has) has nothing to supervise it, so the daemon
> replaces itself with bwrap. The cage's parent is then the launcher that prints the session
> id and exits, which is precisely the process `--detach` exists to outlive, and the flag is
> omitted there. Every other launch, detached ones included, keeps it.
>
> The flag has one window of its own, at startup: bubblewrap re-arms the signal on the cage's
> init only at the end of that init's setup, so a supervisor killed in the first moments of a
> launch (a `kill -9`, the OOM killer) can leave the cage running without it, kept alive by
> its egress forwarder. Such a cage stays in the systemd scope named after its launcher, and
> the next launch, or `sbx gc`, stops it: a scope whose launcher is gone and whose init has
> lost the bubblewrap process that supervised it holds nothing anyone still controls.

The cage's `/dev` is also **minimal and hostless**: `null`/`zero`/`urandom`/`tty` and the
standard descriptor symlinks, never a real host device. A tool that needs KVM or a serial
adapter can bind that node with a trusted [`[devices]`](../configuration/devices) grant,
and the GPU has [`gpu = true`](../configuration/gpu). A node whose use needs a capability,
such as `/dev/fuse` or `/dev/net/tun`, is not made usable by binding it. Like the seccomp
relaxation below, a grant is trusted-only surface reduction undone, not a change to the
namespace/capability boundary.

Mounts are also what closes a path *inside* the project tree. An [`[fs]`](../configuration/fs)
entry mounts a decoy over a project path (an empty mode-000 file, or an empty directory), or
re-binds it read-only over itself. The cage cannot take one apart: removing it is `EBUSY`, and
`umount2`/`mount`/`unshare` are refused by the filter below. Its masks are **not** trust-gated,
because they can only close a path of the project they are declared in. The two keys that widen,
`git_writable` and `scan_max_kb`, are.

The absence of a capability-bearing user namespace is a **hard failure**, never a
silent fallback to a weaker engine. See [`sbx doctor`](../getting-started/doctor).

## The seccomp denylist (Posture A)

bwrap ships no default seccomp filter; `sbx` compiles its own with
[`seccompiler`](https://crates.io/crates/seccompiler) (pure Rust, so the static
binary stays self-contained) and hands it to bwrap as **three cBPF filters** via
`--add-seccomp-fd`. The policy is **default-allow with a denylist**: pragmatic for
the open-ended toolchains an agent runs, at the cost of being weaker than an
allowlist (an unknown or brand-new syscall passes). This is the accepted residual
for the agent (Mode B) threat model.

Three filters are needed because one `seccompiler` program carries one match action:

### The EPERM set

Syscalls that return `EPERM`: the historically abused set plus the mount and
namespace family:

- **ptrace family**: `ptrace`, `process_vm_readv`, `process_vm_writev`, `pidfd_getfd`
  (no memory inspection or patching of sibling processes, and no taking a descriptor
  another process opened).
- **mount / namespace family**: `unshare`, `setns`, `mount`, `umount2`,
  `pivot_root`, `chroot`.
- **kernel modules**: `init_module`, `finit_module`, `delete_module`.
- **kexec / reboot**: `kexec_load`, `kexec_file_load`, `reboot`.
- **introspection / perf**: `bpf`, `perf_event_open`.
- **`io_uring`**: `io_uring_setup`, `io_uring_enter`, `io_uring_register`
  (io_uring can create sockets and do I/O without the corresponding syscalls, so it
  would bypass a syscall-level filter; block it outright).
- **kernel keyring**: `keyctl`, `add_key`, `request_key`.
- **`userfaultfd`**.
- **misc privileged**: `swapon`, `swapoff`, `acct`, `syslog`, `sethostname`,
  `setdomainname`, `personality`, and on `x86_64`, which alone has them, `ioperm` and `iopl`.
- **argument-filtered `clone`**: denied only when arg0 carries `CLONE_NEWUSER` or
  `CLONE_NEWNS` (the independent user-namespace escape path).
- **argument-filtered `ioctl`**: `ioctl(TIOCSTI)` and `ioctl(TIOCLINUX)` (tty
  injection) and `ioctl(TIOCSETD)` (the line discipline of a terminal, whose kernel
  module a host may load on request), while a benign `ioctl` such as `TIOCGWINSZ` is untouched: the
  arg-filter is selective, not a blanket `ioctl` block.

### The ENOSYS set

A second filter returns `ENOSYS` (rather than `EPERM`) for:

- **`clone3`**, mandatory. On `ENOSYS`, glibc falls back to the older `clone`; on
  `EPERM` it would not, and **all process creation would break**. Returning
  `ENOSYS` both closes the arg-filter bypass (`clone3` could set the namespace flags
  the `clone` filter watches) and preserves `fork`.
- **the new mount API**: `open_tree`, `open_tree_attr`, `move_mount`, `fsopen`,
  `fsconfig`, `fsmount`, `fspick`, `mount_setattr`.

### The EAFNOSUPPORT set

A third filter answers `socket` and `socketpair` with `EAFNOSUPPORT` for every family of
socket but the four a cage uses: local (`AF_UNIX`), internet (`AF_INET`, `AF_INET6`) and
netlink. It is a list of what is permitted, so a family a later kernel adds is refused too.

- **Some reach past the network namespace.** `AF_VSOCK` connects a virtual machine to the
  machine that runs it. When `sbx` runs inside one, a program would have a way out that no
  [`[network]`](../networking/) rule decides and no log shows.
- **Each is kernel code the call alone brings in.** Where the host loads a protocol's module
  on request, asking for a rare family is enough to load it.

`EAFNOSUPPORT` is what a kernel built without the family answers, so a program that merely
tries one, such as a digest computed through `AF_ALG`, goes on without it.

### Why the mount / namespace block matters

Blocking the mount and namespace family makes the
`user-namespace → mount → overlayfs / pivot_root` code paths **unreachable** in the
cage. That is a real reduction of the most common Linux local-privilege-escalation
class. (A *nested* user namespace holds capabilities over itself alone, with the cage's
mounts locked against it, so this block is attack-surface reduction, not the sole
escape stop.)

### Reconciled with in-cage nix

An agent self-equips by running `nix build` / `mise install` **inside** the cage,
and nix's own build sandbox wants exactly the `unshare` / `clone(NEWNS)` / `mount` /
`pivot_root` syscalls this filter refuses. Because seccomp is process-wide and
inherited, one filter cannot allow those for nix yet deny them for the agent. So
`sbx` forces nix's `sandbox = false` and `filter-syscalls = false` (via a
`NIX_CONFIG` that an untrusted project cannot smuggle, since none of its
[`env`](../configuration/env) applies). The cage, not nix's inner build sandbox, is
the boundary, and the agent already runs arbitrary code in it, so this is within the
Mode-B threat model.

### Relaxing the denylist (trusted-only)

The denylist is mandatory by default, but a **trusted** config can re-permit a
specific denied syscall with [`[seccomp] allow`](../configuration/seccomp): so a
debugger (`ptrace`), profiler (`perf_event_open`), or nested-container tool can run in
the cage. The grammar is uniform (a bare name lifts the whole syscall; `clone`/`ioctl`/`socket`
also accept a `:selector` that lifts one sub-rule); loosening is trusted-only (an
untrusted project's relaxation is dropped), and each token that reopens a real escape
surface is surfaced with a caution. This reduces the surface reduction above: never the
namespace/capability boundary itself, and does **not** re-enable nix's inner sandbox.

### Carve-outs kept allowed

`socket(AF_UNIX)`, a `socketpair` of them, and `recvfrom` are **deliberately permitted**. The
Model-B egress forwarder (`socat`, bridging the empty network namespace to the
host-side proxy over a Unix socket) needs `AF_UNIX`, and common toolchains use
`socketpair`-based subprocess plumbing. The seccomp filters leave these three
reachable.

### Scope and fail-closed

The filters target `x86_64` and `aarch64`. On a host without `CONFIG_SECCOMP` the
filter cannot load, and the launch **fails closed**: seccomp is a mandatory control
here, not best-effort. It is loaded on every launch path, including the `sbx doctor`
smoke, so `doctor` proves the real launch path *with* the filter active.

"Every launch path" is a property of the code rather than a rule its authors follow.
There is one function that turns a sandbox description into a bubblewrap argument
list, and compiling the filters is part of what it does, so an unfiltered cage is not
something a new call site can produce by leaving a step out. The argument lists `sbx`
assembles by hand, for the helpers whose arguments are fixed rather than resolved from
a project, load the filters themselves, and a test enumerates them: one it does not
know about fails the build until it says which kind it is.

## The environment is loaded off the argument list

A process's **environment** is private (`/proc/<pid>/environ` is mode `400`, readable
only by the process's own uid), but its **arguments** are not
(`/proc/<pid>/cmdline` is mode `444`, readable by every uid on the machine). Putting
a credential in the bwrap argument list would publish it to every user for as long
as the cage runs.

So `sbx` does **not** pass the cage's environment as bwrap arguments. The flow is:

1. **The pure stage** ([`src/sandbox/argv.rs`]) builds a "skeleton" argument vector
   whose only environment-related entry is a single placeholder
   (`@sbx-env-args`) where bwrap's `--args N` flag will read the environment from.
2. **The impure stage** opens a [`memfd_create`](https://man7.org/linux/man-pages/man2/memfd_create.2.html)-backed
   in-memory file, writes the cage's environment to it in bwrap's `--args` encoding
   (NUL-separated triples for `--setenv KEY VALUE`), and replaces the placeholder
   with that file's descriptor number. The seccomp filters are compiled here too, onto
   memory files of their own, because they are descriptors as well: only a step allowed
   to create one can name it on the argument list.
3. bwrap inherits the descriptor and reads it exactly once. Every one of these files is
   created close-on-exec, and the flag is lifted only in the child process that becomes
   bwrap, so another cage starting at the same moment inherits nothing.

The result: a value in `[env]`, or a credential a [task](../tasks/) declares for its own command,
is never visible to any other uid, while the cage it is meant for still gets it on first exec. A
`[secret]` never enters the agent's cage: the proxy puts it on the wire. Failing closed:
a name or a value containing a NUL byte is **refused** at the descriptor-write step
(NUL is the separator on the wire, so a NUL-bearing value would break out of its own
argument and turn what follows it into further bwrap arguments: `--bind /home /home`
written by whoever supplied the value). Removing the byte would change the secret;
not launching is the correct outcome.

**bubblewrap is started without your environment.** It stays the first process of the cage, so
the agent can read `/proc/1/environ`, and that file keeps what bubblewrap was started with
whatever `--clearenv` does: the flag empties what the *command* inherits. `sbx` therefore starts
every cage from an empty environment. The launcher of the [resource
scope](#cgroup-v2-resource-limits-anti-dos) is handed two names, `XDG_RUNTIME_DIR` and
`DBUS_SESSION_BUS_ADDRESS`, which is how it finds your service manager, and the step between it
and a session's bubblewrap drops them. That step is absent from the cages beside the session's
(a [declared task](../tasks/), a plugin's resolver, a package install, an image build), and from a
session whose data directory is mounted `noexec`: there bubblewrap keeps those two and the unit's
`INVOCATION_ID`, none of them a credential. A test reads the environment of every process of a
session's cage and finds nothing of the host in it.

This is the only documented mode: `--clearenv` is always emitted, the cage's
environment is rebuilt from nothing on the descriptor, and the credentials, when
present, are written first so a credential that took the name of the cage's own
plumbing (`PATH`, `HOME`) loses to the plumbing. The skeleton bwrap argv is **pure**
(same `SandboxSpec` in, same argv out, no I/O), and the impure step is exactly the
descriptors: the memory files that carry the environment and the compiled filters, and the
bind sources held open for bwrap to mount. A test rejects any name or
value carrying a NUL, and asserts that credentials are spliced in declaration order
ahead of plain environment entries.

## cgroup v2 resource limits (anti-DoS)

Nothing in the namespace, seccomp, or egress layers bounds *resource consumption*, an in-cage agent could fork-bomb, exhaust memory, or peg the CPU. `sbx` wraps the
cage in a **transient systemd user scope**
(`systemd-run --user --scope`) carrying cgroup v2 limits. `systemd-run` exec-chains
into the cage (it registers the scope, moves itself in, then execs), so it behaves
like a plain argv prefix: the process tree and pty job control are unchanged.

The cage does not start in the scope's own cgroup but in one below it, named `cage`. A small
step `sbx` carries in its binary runs between `systemd-run` and bubblewrap: it creates that
cgroup, moves itself in, then execs bubblewrap in place. The reason is where the limits live.
They are files of the scope's cgroup (`memory.max`, `pids.max`), and the user manager creates
that cgroup with your ownership. bubblewrap roots the cage's cgroup namespace at the cgroup it
starts in, so a cage left in the scope's own one, once a [`[seccomp]` relaxation](../configuration/seccomp)
lets it create a user namespace and mount, could mount a cgroup2 filesystem showing that cgroup
and write the limits away. Started below it, the cage's view is rooted at a cgroup carrying no
limit file at all, while the scope above still bounds everything under it.

The step is placed in the engine directory under the data directory, beside the engines `sbx`
runs on the host, and like them it is out of every cage's reach: the data directory is never
handed to a cage writable. It is placed for the session's cage, the one a
[`[seccomp]` relaxation](../configuration/seccomp) can reach. The helper cages keep the mandatory
denylist, which refuses `mount` and every way into a user namespace, so they start in their
scope's own cgroup. Where the step cannot be placed or run, the session's cage starts there too,
still limited, and [`sbx doctor`](../cli/doctor) says so under its resource limits line.

The default profile:

| Limit | Property | Effect |
|---|---|---|
| Memory throttle | `MemoryHigh=80%` | reclaim / throttle threshold, a heavy build slows under pressure and survives, rather than being killed |
| Memory ceiling | `MemoryMax=90%` | a hard **per-cage** OOM ceiling |
| Task cap | `TasksMax=16384` | a hard **per-cage** ceiling on processes and threads: any finite bound stops a fork bomb inside its own cage, while the cap sits far above any real `make -j` |

There is **no `CPUQuota`** by design: CPU saturation is self-resolving through the
scheduler, and a hard quota would mostly just slow legitimate builds.

**Both ceilings are per cage, not for the whole machine.** `MemoryMax=90%` bounds one
cage relative to total RAM and `TasksMax=16384` the processes of one cage, so *N* cages
running at once can add up past either. The memory ceiling does not cover swap, for which sbx sets
no limit.

### Which cages run inside a scope

A launch is not the only cage `sbx` stands up. Deriving a project's userland, resolving a download
URL, driving `mise` over a project's files, running a plugin: each is a cage of its own, and which
of them a scope wraps comes down to one question. Does the cage run code `sbx` did not write?

Where it does, the cage runs inside a scope, so a runaway there is bounded exactly as a runaway in
the session would be:

| Cage | What runs in it |
|---|---|
| the session | the command you launched |
| a [task](../tasks/) | a declared operation, with its credential |
| a task pool install | `mise`, installing the tools a project's operations declared |
| a [`[distro] run`](../configuration/distro) build | a distribution's own package tooling, as uid 0 in its namespace |
| a `<backend>:resolve` command | a profile's own command, on the shared network |
| the `mise` environment resolution | `mise`, over the files a project declared |
| a [plugin](../plugins/) (resolver, broker or signer) | third-party code, which may be holding a plaintext credential |

The cages outside a scope all run `sbx`'s own fixed work rather than anything a configuration
chose:

- the [`sbx doctor`](../getting-started/doctor) smoke, which reports what the kernel granted a
  minimal cage;
- the egress proxy, which bounds [its own memory](../networking/architecture#refusal-reasons);
- the unpack of a [`[distro]`](../configuration/distro) image's layers;
- the formatting of a [storage volume](../cli/storage) on a host with no `mkfs.btrfs`. Where the
  host has one, it runs there, outside any cage.

No project's `[limits]` bounds them.

Which ceilings a cage gets follows the same reading. A cage standing up a launch takes the
configuration that launch resolved, per app and per one-shot override like the session itself. A
plugin cage takes the **global** `[limits]` instead: it is `sbx`'s own machinery rather than the
project's, it is started before a launch exists and outlives each request inside one, and a project
must not be able to say how much of the host `sbx`'s own helper may consume.

Each cage takes a transient unit of its own rather than joining the session's. `systemd-run --scope`
creates a unit, it does not join one, so a shared scope is not on offer; and a unit each is what
gives every cage the same bound plus a name that reads back to it in `systemctl --user`.

### Best-effort, never the boundary

Resource limits are hardening, not the security boundary: so unlike the
namespace / seccomp / egress layers, they **never hard-fail**. Where there is no
cgroup v2, no reachable systemd user session, no `systemd-run` (or one that does
not answer `--help`), or an undelegated controller, the cage launches **without** limits rather than refusing a
launch the host can otherwise run. `sbx doctor` reports whether it could create a limited
scope on this host.

### Overriding the limits

The default profile is overridable from a trusted `[limits]` table in the global or
a project config (and per app), tuned per field. Loosening your own anti-DoS cap
only self-harms, but it is still gated trusted/global-only. See
[`limits`](../configuration/limits).

## GUI exposure is Wayland-only

When a cage opens the optional GUI hole, exposure is **Wayland, never X11**. A
Chromium- or Electron-class app runs under the seccomp cage with its own internal
sandbox disabled (`--no-sandbox`): the bubblewrap + seccomp + empty-netns cage *is*
the boundary, replacing Chromium's redundant sandbox rather than removing a
protection. Under a compositor such as Mutter, an ordinary Wayland client is not
advertised the dangerous protocols (screen copy, virtual-keyboard input injection,
clipboard snooping, foreign-toplevel control), which is the basis for the
"Wayland, never X11" rule. That isolation is **compositor-dependent**: a compositor that
advertises those protocols to ordinary clients weakens it, and sbx cannot detect the difference.

The rule is about what this hole exposes. `network = "shared"` leaves the cage in the host's network
namespace, where an X server may listen on an abstract socket that no mount closes: see
[why Wayland only](../configuration/gui#why-wayland-only-never-x11).

## See also

- [Security model](security-model): the bind layout, the primary control
- [The trust gate](trust): what an untrusted config may not touch
- [`limits` configuration](../configuration/limits): overriding the cgroup profile
- [Networking](../networking/): the egress allowlist and host-side proxy
- [Provisioning](provisioning): the store and in-cage self-equip these layers wrap

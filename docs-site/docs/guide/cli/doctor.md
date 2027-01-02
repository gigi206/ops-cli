---
description: "Verify the runtime prerequisites, and report the store location and channel revision."
---

# `sbx doctor`

```
sbx doctor [--json]
```

Verify the runtime prerequisites before anything can run. Takes no argument other than
`--json`: anything extra is refused (usage, exit 2).

Checks the load-bearing requirements: capability-bearing unprivileged user namespaces
(the security boundary everything rests on), the bubblewrap engine, and the nix binary
that drives the user-owned store. A missing requirement is a **hard failure with a
remediation hint**: never a silent fallback to a weaker engine. `SBX_NIX_BIN` and
`SBX_BWRAP_BIN` pin the two binaries explicitly (owned by you or root, not
world-writable); unset them to let sbx resolve both itself. Also reports
best-effort resource limiting, whether a filtering launch can transparently capture a
client that ignores the proxy variables (and, where the host refuses `sbx` the network
namespace that takes, the cause and what lifts it), whether your git reads a bare repository
it finds (`safe.bareRepository`, with the command that makes it refuse one), the store
location and channel revision (a data directory sbx refused, such as one too long for the sockets
bound under it, is a failure that points at the refusal printed above it), and the **storage posture**: whether the data directory lives in an encapsulated
[volume](storage), or, when it does not, whether one is worth adopting on this host
(the filesystem it sits on, and whether btrfs, loop devices and udisks2 are present).
That line is always informational, never a failure: a volume is never a prerequisite. It does flag
one thing no volume would fix: a data directory on a **tmpfs**, where nothing survives a reboot. And
it flags a volume pointer (`storage.toml`) that cannot be read, which every launch refuses on,
rather than reporting the data directory as local, and an image the pointer names that is gone or
whose state cannot be read, rather than calling it unmounted. A volume that has turned read-only is
flagged with [what brings it back](storage#choosing-the-size), and so is one whose image sits on a
disk with less than a gigabyte left, before the volume turns read-only for want of room.

| Option | Meaning |
|---|---|
| `--json` | print the same checks as a document instead of the report |

The document holds every check with its `name`, its `status` (`ok`, `warn` or `fail`), its
`detail` and its `notes` (the context lines printed under it), plus the `remediation` hints
and a single `ok` boolean, true when there is no remediation to give. The exit status is the
same either way.

For the full explanation of each check, see
[`sbx doctor` and prerequisites](../getting-started/doctor).

## Examples

```sh
sbx doctor                     # the preflight, before anything else
sbx doctor && sbx run -- ./ci.sh   # gate a script on a usable host
sbx doctor --json | jq -e .ok > /dev/null || echo "this host cannot run sbx"
```

`doctor` exits non-zero when a load-bearing requirement is missing, so the second
form is the way to make a CI job fail on the preflight rather than mid-launch. The third
reads the same verdict from the document, which also carries what to do about it. A
run through the [sample output](../getting-started/doctor#a-passing-host) shows what
each line asserts.

See also: [Installation](../getting-started/installation) · [Security model](../concepts/security-model) · [Enforcement stack](../concepts/enforcement).

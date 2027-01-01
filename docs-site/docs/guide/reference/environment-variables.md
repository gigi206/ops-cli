---
description: "Every variable sbx reads on the host, and every one it sets inside the cage."
---

# Environment variables

The environment variables `sbx` reads (on the host) and sets (inside the cage).

See also: [One-shot overrides](../configuration/overrides) · [Directory layout](../concepts/directory-layout) · [`env`](../configuration/env).

## One-shot override variables (host)

Each mirrors a [one-shot override](../configuration/overrides) flag. The command line
beats the environment; a security field set from the environment prints a stderr notice.

| Variable | Equivalent flag | Sets |
|---|---|---|
| `SBX_CONFIG` | `--config` | a whole-schema TOML overlay |
| `SBX_ENV_<KEY>` | `--env KEY=…` | one cage environment variable |
| `SBX_NET` | `--net` | the network posture (`none`/`shared`/`ask`/`allow`/`deny`, or the `allow=…`/`deny=…` list forms) |
| `SBX_GUI` | `--gui` | the display posture (`none`/`offscreen`/`wayland`) |
| `SBX_PROC` | `--proc` | the [process/exec](../configuration/proc) posture (`off`/`observe`/`enforce`/`ask`) |
| `SBX_NOTIFY` | `--notify` | how loudly a refusal, or what waits for an answer, is [announced](../configuration/notify) (`off`/`once`/`always`) |
| `SBX_NIXPKGS` | `--nixpkgs` | the nixpkgs channel or revision |
| `SBX_BIND` | `--bind` | a host bind (`/path[:ro\|:rw]`) |
| `SBX_FORWARD` | `--forward` | host loopback TCP forward(s) into the cage, a comma-list of ports or `host:cage` remaps (`SBX_FORWARD=1455,9200:9119`) |
| `SBX_LIMIT_<key>` | `--limit key=…` | a cgroup limit (`SBX_LIMIT_tasks_max=…`) |
| `SBX_PACKAGE_<name>` | `--package name=…` | a package (`SBX_PACKAGE_hello=nix:hello`) |
| `SBX_SECCOMP` | `--seccomp` | relax the syscall denylist, a comma-list of [`[seccomp]`](../configuration/seccomp) tokens (`SBX_SECCOMP=ptrace,unshare`) |
| `SBX_DEVICE` | `--device` | grant one host [device node](../configuration/devices) (`SBX_DEVICE=/dev/kvm`) |
| `SBX_FS` | `--fs` | close one project path in the cage, `deny=<path>` or `readonly=<path>` (`SBX_FS=deny=prod.key`), per [`[fs]`](../configuration/fs) |
| `SBX_GPU` | `--gpu` | the [GPU](../configuration/gpu) posture (`true`/`false`) |
| `SBX_AUDIO` | `--audio` | the [audio](../configuration/audio) posture (`true`/`false`) |
| `SBX_DBUS` | `--dbus` | the in-cage [desktop portal](../configuration/dbus) (`true`/`false`) |

`SBX_GPU`, `SBX_AUDIO` and `SBX_DBUS` accept only `true` or `false`; any other value is a
structural error and the launch is refused (exit 2), like a mistyped flag. `SBX_BIND` and
`SBX_DEVICE` and `SBX_FS` each carry exactly one value (a list is a `--config`/`SBX_CONFIG`
concern), while `SBX_SECCOMP` and `SBX_FORWARD` take a comma-separated list in a single value.

A variable that is set but empty reads as absent, and the per-key forms follow that rule
too. So `SBX_LIMIT_<key>=` and `SBX_PACKAGE_<name>=` declare nothing, and `SBX_ENV_FOO=`
leaves `FOO` to the config rather than emptying it in the cage; `--env FOO=` does that. See
[One-shot overrides](../configuration/overrides).

Precedence, lowest to highest:
`SBX_CONFIG < SBX_* typed < --config < --* typed`.

`SBX_FS` is the exception to that last line, and the only one: a mask takes access away, so
`SBX_FS` and `--fs` **accumulate** rather than the flag beating the variable. A later tier that
silently dropped a mask would reopen a path an earlier one closed.

### Examples

One field at a time, for one launch:

```sh
SBX_NET=none sbx run -- ./build.sh                    # cut egress
SBX_NET=allow sbx run -- ./deploy.sh                  # allow-by-default for one run
SBX_NET=allow=api.example.com sbx run -- ./deploy.sh  # a one-shot allowlist
SBX_GUI=wayland sbx app run some-editor               # a display for one run
SBX_PROC=enforce sbx run -- ./untrusted.sh            # stand exec enforcement up
SBX_ENV_RUST_LOG=debug sbx run -- cargo test          # one cage variable
SBX_BIND=/opt/data:ro sbx run -- ./ingest.sh          # one read-only bind
SBX_LIMIT_tasks_max=8192 sbx run -- ./many-procs.sh
SBX_PACKAGE_jq=nix:jq sbx run -- ./report.sh
SBX_SECCOMP=ptrace sbx run -- gdb ./a.out             # relax the denylist for a debug run
SBX_DEVICE=/dev/kvm sbx run -- ./vm.sh
```

Combining them, and the whole-schema form for anything the typed variables do not
cover:

```sh
SBX_NET=none SBX_GUI=offscreen SBX_NOTIFY=off sbx run -- ./ci.sh

SBX_CONFIG='[limits]
tasks_max = 4096' sbx run -- ./build.sh

SBX_CONFIG=@ci-override.toml sbx run -- ./build.sh    # from a file
```

Two behaviours to keep in mind, both of which exist to stop a stale shell variable
from quietly widening a posture:

```sh
export SBX_NET=shared          # every later launch prints a stderr notice about it
sbx run --net none -- ./x.sh   # the command line wins: the flag beats the variable
export SBX_NET=nonee           # a typo is a hard error, exit 2, no launch
```

A variable exported in a shell rc is the case the notice is for: it applies to every `sbx run` and
`sbx app run` from that shell, long after you have forgotten it. `sbx config show` and `sbx test`
read it too. `sbx mise` and `sbx upgrade` do not: to install a tool under another posture, write
`sbx run --net … -- mise install …`.

## Engine override variables (host)

| Variable | Meaning |
|---|---|
| `SBX_NIX_BIN` | use this `nix` binary instead of the bundled/host one |
| `SBX_BWRAP_BIN` | use this `bwrap` binary instead of the bundled/host one |

These take precedence over the bundled engine and the host `PATH`. A resolved engine
must still pass an ownership/permission gate before it is executed: it has to be a
regular file, owned by you or by root, and not world-writable. A binary that is present
and fails that gate is **refused** rather than skipped, because sbx will not silently
drive the same store with a different engine. The launch stops, and `sbx doctor` reports
that engine as `refused: SBX_NIX_BIN=<path>` rather than as missing; the remedy is the
file's ownership or permissions, or unsetting the variable. The same holds for a binary
sbx cannot even look at (behind a directory it may not search), and for a sibling command
such as `nix-store` beside an accepted `SBX_NIX_BIN`. A path that does not exist at all is
treated as unset, and the next source applies. See
[Provisioning](../concepts/provisioning).

Two more are read **at build time**, not at run time, and only when the matching
[self-contained feature](../getting-started/installation#self-contained-engines-optional)
is on. Each supplies the static binary to embed, and the build verifies its SHA-256
against the pinned expectation, so a drifted engine fails the build loudly:

| Variable | Supplies | Required by |
|---|---|---|
| `SBX_BUNDLED_NIX` | the static `nix` to embed | the `bundled-nix` feature |
| `SBX_BUNDLED_BWRAP` | the static `bwrap` to embed | the `bundled-bwrap` feature |

`mise run build-bundled` sets both from the pinned engine builds; you never set them by
hand for an ordinary build.

## Directory variables (host)

`sbx` follows the XDG base-directory convention. A relative value is ignored (the spec
requires an absolute base), and `sbx` falls back to `$HOME`.

| Variable | Selects | Fallback |
|---|---|---|
| `XDG_CONFIG_HOME` | the config dir (`sbx/sbx.toml`, `sbx/apps/`) | `$HOME/.config` |
| `XDG_DATA_HOME` | the data dir (store, engines, sessions, …) | `$HOME/.local/share` |
| `XDG_STATE_HOME` | the trust store (`sbx/trusted/`) | `$HOME/.local/state` |
| `XDG_RUNTIME_DIR` | the Wayland socket (for `gui = "wayland"`) and the systemd user session | n/a |

### `SBX_DATA_DIR`

| Variable | Selects | Fallback |
|---|---|---|
| `SBX_DATA_DIR` | the data directory itself | a volume adopted on first launch or with [`sbx storage use`](../cli/storage), else `$XDG_DATA_HOME/sbx` |

The data directory is the one sbx tree that grows without bound: the shared nix store,
the per-project runtime trees and the app homes all live there, and it is routinely tens
of gigabytes across hundreds of thousands of inodes ([`sbx store`](../cli/store)
reports both). `SBX_DATA_DIR` puts it on a filesystem of your choosing.

It differs from `XDG_DATA_HOME` in two ways, because it is sbx's own variable rather than
a base shared with every application:

- It names the directory **itself**: nothing is appended. `SBX_DATA_DIR=/vol/sbx` uses
  `/vol/sbx`, where `XDG_DATA_HOME=/vol` would use `/vol/sbx`.
- A **relative** value is **refused**, not ignored: sbx reports the error and stops. A
  relative path would resolve against whatever directory sbx was launched from, so falling
  back quietly would put your projects and apps somewhere you never look. Unset or empty
  reads as absent, so clearing the variable restores the default.
- The **filesystem root** is refused as well (`/`, and spellings of it such as `/.`): sbx
  tightens its data directory to owner-only, so it must name a directory below `/`.
- A **symbolic link** on the way is followed, whichever variable the directory comes from: sbx
  uses the directory the link leads to, shows it under that path, and refuses it when that path
  is `/` or over the length limit below. A launch whose cage could
  [replace the link](../concepts/security-model#the-control-plane-is-pinned) does not start.

It also has a **length limit, 74 bytes**, and a longer path is refused with that figure in
the message. Egress filtering, the D-Bus filter, port forwarding and exec enforcement each
bind a Unix-domain socket *under* the data directory, and the kernel caps a socket path at
108 bytes. Without the check those features would fail at launch, reporting a socket
problem rather than the directory that caused it.

The **same limit applies to the directory sbx derives** when you set no `SBX_DATA_DIR`: a very
long `$HOME` or `$XDG_DATA_HOME` can push `$HOME/.local/share/sbx` past it. sbx then stops with
the same message: set `SBX_DATA_DIR` to a shorter path, or adopt a [storage volume](../cli/storage), its mount point under `/run` is short, so it clears the limit on its own. `sbx storage` keeps
working while the plain directory is over the limit, except that `init` then needs `mkfs.btrfs` on
the host, since sbx has nowhere to provision its own.

It also **overrides an adopted volume**, so it stays the way to run one-off against another
data directory. To move sbx's data permanently, [`sbx storage use`](../cli/storage) is the
better route: it needs no variable at all and mounts the volume by itself.

Pointing it at a filesystem that shares storage between files (copy-on-write) is worth
knowing about: sbx seeds each per-project store from the shared one by cloning, which on
such a filesystem shares blocks instead of copying them, and compression: where the
filesystem offers it, applies on top. `sbx store` reports which case your filesystem is.

See [Directory layout](../concepts/directory-layout).

## Editor variables (host)

[`sbx config edit`](../cli/config) opens the target file in `$VISUAL`, then
`$EDITOR`, falling back to `vi`.

## Host integration variables (host)

`sbx` reads these from its own environment, never from a config [`env`](../configuration/env),
to reach what the host already runs:

| Variable | Read for |
|---|---|
| `NIX_CONFIG` | when the store sits on btrfs, `sbx`'s host-side nix invocations append `extra-ignored-acls = btrfs.compression` to it, keeping your own settings in force. The cage's `NIX_CONFIG` is set by `sbx`, not inherited |
| `SSH_AUTH_SOCK` | the host agent an [`[ssh_agent]`](../configuration/ssh-agent) grant brokers. Unset or empty means no agent: the launch warns and the cage gets none. The cage's own `SSH_AUTH_SOCK` points at the broker's socket, never at this one |
| `SSH_ASKPASS` | the helper [`[ssh_agent] confirm`](../configuration/ssh-agent#asking-before-every-signature) prompts through, tried before `ssh-askpass` on `PATH` and OpenSSH's packaged helpers |
| `WAYLAND_DISPLAY` | under [`gui = "wayland"`](../configuration/gui#wayland), the compositor socket bound read-only into the cage: an absolute value is the socket path, any other a name under `XDG_RUNTIME_DIR`. Unset or empty, the launch warns and runs without a display |
| `DISPLAY` | set, as `WAYLAND_DISPLAY` is, on a desktop: [`sbx web`](../cli/web) then shows a notification to click, unless the session is remote |
| `GIT_CONFIG_GLOBAL` | which file is your global git configuration, for what a [writable bind that holds it](../configuration/fs#read-only-without-an-entry-the-project-config-and-git) changes |
| `NO_COLOR`, `TERM` | whether `sbx` colors its own messages: it does on a terminal, unless `NO_COLOR` is set and not empty, or `TERM` is `dumb` |
| `SSH_CONNECTION`, `SSH_TTY` | either one set, even empty, marks the session as remote: the first launch then adopts no [storage volume](../cli/storage) on its own and `sbx doctor` does not recommend one, since udisks asks for authentication over SSH |

## Development and test variables (host)

These are knobs for working **on** sbx, not for running it: the test harness reads the
first five, and the last five arm a debug dump or serve a scheduled check. None is part of
the supported surface, and no ordinary launch needs one.

| Variable | Meaning |
|---|---|
| `SBX_REQUIRE_CAPABLE` | set to a non-empty value other than `0`, a test that would skip for a missing host capability (user namespaces, bubblewrap, nix) fails instead |
| `SBX_REQUIRE_BROWSER` | set to a non-empty value other than `0`, a test of the web console that would skip for want of a Chrome on `PATH` fails instead |
| `SBX_SKIP_LOG` | a **path**, not a boolean: every skipped test appends one line to that file, so a green run can be audited for what it did not do |
| `SBX_TEST_TMPDIR` | moves the root under which the test suites build their temporary trees, a directory of `XDG_CACHE_HOME` or of `~/.cache` otherwise |
| `SBX_TEST_MICROPHONE` | set, the test of the `audio` posture records one second of the default microphone and requires sound; unset, it opens none |
| `SBX_DEBUG_RESOLVED_DUMP` | a path: appends the resolved configuration each call produced, so two runs can be compared byte for byte; a file it creates is owner-only (0600) |
| `SBX_DEBUG_SPEC_DUMP` | a path: the same, for the sandbox spec a launch builds |
| `SBX_CATALOGUE_CHECK` | set to any value (the idiom is `=1`), arms the app catalogue's freshness check; a scheduled run is what arms it, an ordinary launch never does |
| `SBX_CATALOGUE_MISE` | the `mise` binary that check uses; without one, the specs it would test are reported **unchecked**, never as passing |
| `GITHUB_TOKEN` | the token that check gives GitHub, whose anonymous quota is small; it works without one |

## Variables sbx sets inside the cage

A cage does **not** inherit your host environment. `sbx` sets a small structural set,
including:

| Variable | Meaning |
|---|---|
| `SBX_SANDBOX=1` | a marker that the process is running inside an `sbx` cage |
| `SBX_CONTRACT` | the in-cage path to the generated contract (`/opt/sbx/contract.md`): what the cage can reach, which destinations a [credential](../configuration/secret#what-the-agent-is-told) is attached to, which [services of the host](../configuration/broker#what-the-agent-is-told) answer it through a socket of sbx's, which paths an [`[fs]`](../configuration/fs) mask or a read-only [bind](../configuration/binds) covers, how execution is mediated, which [system calls](../configuration/seccomp#what-the-agent-is-told) are refused, the [resource ceilings](../configuration/limits#what-the-agent-is-told) the launch carries, and the [declared operations](../cli/task#how-an-agent-finds-them) it may invoke |
| `SBX_CONTRACT_SUMMARY` | the in-cage path to the contract's summary (`/opt/sbx/contract-summary.md`), the short form an agent is handed as an instruction. It holds only sbx's own wording and values a trusted layer set: hosts without their paths, the files sbx protects by name, a count of every other covered path, the host services and the operations by name. Everything it leaves out is in the contract |
| `no_proxy`/`NO_PROXY` | set to `localhost,127.0.0.1,::1` so in-cage loopback does not route through the egress proxy |
| `HOME`, `PATH`, `TERM`, `LANG`, `LC_ALL` | the synthetic identity's home, the tool paths, and the three passthrough values |

A configuration that declares a [task](../tasks/) adds two more, so an in-cage caller
finds the operation plane without being told where it is:

| Variable | Meaning |
|---|---|
| `SBX_TASK_CLI` | the in-cage path of the task client (`/opt/sbx/bin/sbx`), a [generated script](../cli/task#what-the-cage-actually-holds) that speaks the plane's protocol and refuses every other word |
| `SBX_TASK_SOCKET` | the in-cage path of the plane's socket (`/tmp/sbx-task.sock`), which is also how `sbx task` knows it is running inside a cage |

A roll of an app's install steps adds one, so a step can tell a first install from a
re-install. Naming a single app is one way in
([`sbx app upgrade <name>`](../cli/app#advancing-an-app) or
[`sbx upgrade --app <name>`](../cli/upgrade#rolling-one-app)), and
[`sbx upgrade provision`](../cli/upgrade) is the other, for every app in the project:

| Variable | Meaning |
|---|---|
| `SBX_UPGRADE=1` | the launch is re-running the install steps deliberately. A step whose "already installed" guard would otherwise skip the work reads this and installs anyway; see [Tool bundles](../configuration/bundles) |

Inside a **task** cage (the ephemeral sibling an invocation runs in) the set is different:

| Variable | Meaning |
|---|---|
| `SBX_TASK` | the name of the operation being run, so a command that runs both by hand and as a declared operation can tell which it is. A label, not a switch: what stops a tool from prompting is the closed stdin an invocation is given, on which a prompt reads EOF and fails fast instead of hanging until the timeout |
| `SBX_TASK_OUT` | the writable [output directory](../tasks/output#producing-a-file-output) (`/opt/sbx/out`), set only when the declaration carries `output = true`. The calling cage reads the same artifacts at `/opt/sbx/task-out/<task>/` |

A [plugin](../plugins/) runs in a cage of its own, and gets one variable no other cage
sees:

| Variable | Meaning |
|---|---|
| `SBX_PLUGIN_STATE` | the in-cage path (`/run/sbx-state`) of the private writable directory a manifest asks for with [`state = true`](../plugins/manifest). `sbx` picks the host location, one per plugin, and a plugin can neither name it nor reach another plugin's |

Under a [filtering network posture](../networking/modes), `sbx` also sets the proxy
variables (`http_proxy`/`https_proxy`) and the CA-bundle variables so in-cage tools
trust the egress proxy's per-session CA. These are managed by `sbx`; a trusted
[`env`](../configuration/env) can override a cage variable, and
[`sbx trust`](../cli/trust) marks the ones that load code or steer the proxy.

## Tool-behavior variables (in-cage, via `env`)

A trusted [`env`](../configuration/env) entry can also tune a tool `sbx` runs in the
cage. The one worth knowing:

| Variable | Effect |
|---|---|
| `MISE_MINIMUM_RELEASE_AGE` | overrides mise's built-in 24 h fresh-release hold; `"0"` installs the newest upstream release immediately. See [Upgrading toolchains](../housekeeping/upgrade#installing-the-newest-release-immediately). |

Set it in the **global** config to apply to every app: edit `sbx/sbx.toml` or run
`sbx config set --global env.MISE_MINIMUM_RELEASE_AGE 0` (`--local` for one project). A
host `export` does **not** reach the cage, and `sbx upgrade` takes no override flags: a
config `env` entry is the only channel.

## Credential variables (host, user-defined)

An app [profile](../apps/catalog) references a provider key by
[`from = "env://VAR"`](../secrets/resolvers): e.g. `ANTHROPIC_API_KEY`,
`OPENAI_API_KEY`, `OPENROUTER_API_KEY`. You export these on the host; the
[egress proxy injects](../secrets/injection) them on the wire, so they **never enter
the cage**.

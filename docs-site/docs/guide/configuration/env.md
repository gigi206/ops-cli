---
sidebar_label: "env"
description: "Extra environment variables for the cage, which a project sets once it is trusted, and the names sbx trust marks."
---

# `env`: environment variables

Extra environment variables for the sandbox.

```toml
[env]
RUST_LOG   = "info"
MY_SETTING = "value"
```

`env` is a **security** field: it applies from the global config, an app profile, or a
project you have [trusted](../concepts/trust). An untrusted project sets no variable. Its
table is held back whole, with one warning that names each variable and no value:

```
sbx: warning: .sbx.toml: ignoring `env` variable(s) `MY_SETTING`, `RUST_LOG` (untrusted — run `sbx trust`)
```

A variable chooses what a tool of the cage loads and runs, under more names than any list
holds: `RIPGREP_CONFIG_PATH`, for one, names a file whose options have `rg` start a program.
That is why no name is let through, the harmless ones included. [`timezone`](timezone) is the
one free field, and says what clock the cage reads without a variable.

See also: [The trust gate](../concepts/trust) · [Configuration overview](../configuration/) · [One-shot overrides](overrides).

## A credential does not belong here

`env` is visible inside the cage by design, so a value the agent must use but must never hold (a token, a password, a key) does not belong here. That is [`[secret]`](secret), which the proxy injects on the wire without ever placing the plaintext in the cage.

## Precedence

Inside the cage, environment values are layered:

```
structural (set by sbx)
  <  passthrough (TERM/LANG/LC_ALL)
  <  sbx's CA bundle and display variables
  <  a trusted project's mise [env]
  <  sbx's egress, ssh-agent, broker and task variables
  <  config env
```

So a config's `env` value wins over `sbx`'s own structural defaults, and a variable set both in the
project's [mise file](tools) and in any sbx `[env]`, the global one included, takes the sbx value.
An app's `[app.<name>.env]` overlays the baseline `env`, the app winning on a key collision. Two
list keys are kept rather than replaced. Under `audio = true`, a `PYTHONPATH` the config sets keeps
the directory of sbx's audio shim in front of its entries (see [Audio](audio)). An `LD_LIBRARY_PATH`
it sets keeps its own directories first and the ones sbx put there after them, the audio client
libraries and a GPU bridge's (see [GPU](gpu)). Joined that way the value has no empty element, and
one with no directory of its own leaves sbx's alone; where sbx put nothing, the value is left as
written. A value the project's mise `[env]` sets for either key is kept the same way in the cage's
environment, but a program mise itself starts, through a shim or `mise exec`, is handed mise's value
alone, which the launch says in a note: set these two in `.sbx.toml` rather than in mise's `[env]`.
A mise file the launch withholds, in a project you have not trusted, reaches neither the cage's
environment nor the cage's own mise. Every other key a config sets replaces sbx's value whole, lists
among them: the GPU driver paths (`LIBGL_DRIVERS_PATH`, `__EGL_VENDOR_LIBRARY_DIRS`,
`VK_DRIVER_FILES` and the rest of that group below) and `NIX_LD_LIBRARY_PATH`, the base libraries a
foreign binary is offered, become exactly what the config says.

Bash's own `SHELLOPTS` and `BASHOPTS` do not reach the command as written. A step of sbx's that
starts ahead of it, the one that opens the way to the network for instance, is a bash: it takes
neither from the environment, and hands on the options it runs with. To have the command's shells
start with an option, set it in the file `BASH_ENV` names.

## `TZ` also moves the clock's other half

Setting `TZ` here is not only a variable. A cage answers "what zone is this?" through `TZ` **and**
through the `/etc/localtime` link an FHS resolver reads, and the two disagreeing is a wrong answer
with no error, so sbx points the link at whatever `TZ` ends up naming. A `TZ` written here
therefore outranks the [`timezone`](timezone) field, and a name the zone database does not carry
warns and leaves the cage on `UTC`. `:Europe/Paris`, the C library's other spelling, is read as
`Europe/Paris`. A value that names no zone, such as the rule `CET-1CEST` or a file's path, stays in
`TZ` for the programs that read it while the link names `UTC`, and a warning says so. The field is the clearer way to say it; this is what happens
when a config says it through `env` instead.

## The reserved names

Some names are known to choose what the cage's programs load, run or reach. A config that
applies may set them all the same: overriding `LD_PRELOAD` harms only the cage it is written for.
A [task](../tasks/)'s cage takes a few of them from it: `PATH`, `NIX_LD`, `NIX_LD_LIBRARY_PATH`,
`SSL_CERT_FILE` and `NIX_SSL_CERT_FILE`. With a directory of the project on `PATH`, the agent
chooses the program a task's `cmd` names, which then runs with the task's credentials: where you
declare tasks, leave such a directory out. Under [`[proc]`](proc) or [`[fs] scan`](fs#scan-closing-a-file-by-what-it-holds),
one that names what sbx's own steps load weakens that filter, and the launch says so.

Two readers treat them apart. [`sbx trust`](../cli/trust) lists every variable a project's approval
lets apply and marks one of these with `!`, so it stands out before you approve it. And a
[broker plugin](../plugins/broker) may not ask for one in its `cage_env`: it points a client at its
socket, and has nothing to load. The list is the glibc `AT_SECURE` loader-control set plus a few
structural names:

- Loader control: `LD_*` (e.g. `LD_PRELOAD`, `LD_LIBRARY_PATH`), `NIX_LD` and every
  `NIX_LD_*` name (`NIX_LD_LIBRARY_PATH`, and the per-system `NIX_LD_x86_64_linux` and
  `NIX_LD_LIBRARY_PATH_x86_64_linux`, which outrank the bare names), `GCONV_PATH`,
  `GLIBC_TUNABLES`, `LOCPATH`, `NLSPATH`, `RESOLV_HOST_CONF`, `HOSTALIASES`.
- Shell/exec hooks: `BASH_ENV`, `ENV`, `IFS`, and the interactive-prompt hooks
  `PROMPT_COMMAND` and `PS1` (bash evaluates `$(...)` in both before each prompt).
- Exported shell functions, whole: anything starting with `BASH_FUNC_`. Bash runs a
  `BASH_FUNC_<name>%%` definition when it starts, which is `BASH_ENV`'s hole without
  the file. A prefix rather than a name at a time, because the name half is anyone's to
  spell.
- Interpreter pre-load hooks: `NODE_OPTIONS`, `PYTHONSTARTUP`, `PERL5OPT`, `RUBYOPT`.
  Each names a file its interpreter runs before the program, so setting one runs code
  in your later `sbx run` without needing a shell startup at all.
- A command a tool runs on your behalf: `GIT_SSH_COMMAND`, `GIT_SSH`,
  `GIT_PROXY_COMMAND`, `GIT_EXTERNAL_DIFF`, `GIT_PAGER`, `GIT_EDITOR`,
  `GIT_SEQUENCE_EDITOR`, `GIT_ASKPASS`, `GIT_DIFFTOOL_EXTCMD`, `LESSOPEN`, `LESSCLOSE`,
  `SSH_ASKPASS`, `SUDO_ASKPASS`, and git's test knobs `GIT_TEST_FSMONITOR` (run by every
  `git status`) and `GIT_TEST_MAINT_SCHEDULER`. These carry an argv rather than a file to source, so
  the first `git fetch` or the first paged file runs whatever the value names.
- The same commands through git's own configuration: `GIT_CONFIG`,
  `GIT_CONFIG_GLOBAL`, `GIT_CONFIG_SYSTEM`, `GIT_CONFIG_PARAMETERS`,
  `GIT_CONFIG_COUNT` with the numbered `GIT_CONFIG_KEY_<n>` / `GIT_CONFIG_VALUE_<n>`
  pairs it counts, plus `GIT_EXEC_PATH`, `GIT_TEMPLATE_DIR`, and `GIT_DIR` and
  `GIT_COMMON_DIR`, which name a repository whose configuration git reads. A git configuration
  file carries `core.sshCommand`, `core.hooksPath`, `core.fsmonitor`, `core.pager`,
  `diff.external` and `credential.helper`, so naming one reaches every command the
  line above does and more. `sbx` itself adds one pair when the cage cannot write
  `.git/config` (`push.autoSetupRemote`, see
  [`[fs]`](fs#read-only-without-an-entry-the-project-config-and-git)), counted after the
  pairs a trusted `[env]` sets. `GIT_ALLOW_PROTOCOL` is reserved with them: it lets a
  committed `.gitmodules` run the command of an `ext::` URL, which git refuses by default.
- A module directory a desktop library loads from: `GIO_EXTRA_MODULES`,
  `GST_PLUGIN_SYSTEM_PATH_1_0`, `GST_PLUGIN_PATH`, `ALSA_PLUGIN_DIR`, `GTK_MODULES`,
  `GTK_PATH`, `QT_PLUGIN_PATH`, alongside the GPU driver paths below. `sbx` sets these
  for a cage with audio or a GUI, and a project's `[env]` has the last word over the
  layer that set them, so one can aim an app of yours at a library in the
  project tree. `XDG_DATA_DIRS` is not one of them: what is found through it is data.
- OpenSSL's configuration file, `OPENSSL_CONF`. A provider entry in it names a module
  OpenSSL loads, and the curl and git of the base userland read it at their first https
  connection, whatever the connection then does.
- mise's namespace, whole: anything starting with `MISE_`, and `CI`. The same
  namespace that carries data paths carries the keys deciding **which files mise
  executes**: `MISE_TRUSTED_CONFIG_PATHS` is mise's own trust gate, and `CI` tells
  mise to approve without asking. A project's own mise file is read in its cage once
  the project is trusted; a file under another name is read when its `.sbx.toml` lists
  it under [`mise_files`](../concepts/trust#other-mise-files-mise_files), never because
  a variable says so.
- A search path an interpreter imports from: `PYTHONPATH`, `PYTHONHOME`, `NODE_PATH`,
  `PERL5LIB`, `PERLLIB`, `GITPERLLIB` (git's spelling, read by the perl scripts git
  ships), `RUBYLIB`, `CLASSPATH`, `LUA_PATH`, `LUA_CPATH`, `GEM_PATH`, `R_LIBS`,
  `JULIA_LOAD_PATH`, `PSModulePath`. Nothing is named and nothing is executed directly;
  a module the interpreter was going to import anyway is simply answered from a
  directory the value chose (a `sitecustomize.py` on `PYTHONPATH` runs before the
  program's first line).
- A runtime that loads a hook from its options: `JAVA_TOOL_OPTIONS`, `_JAVA_OPTIONS`,
  `JDK_JAVA_OPTIONS`, `DOTNET_STARTUP_HOOKS`, each honored before `main`.
- A shell startup file by another name, and the shell itself: `ZDOTDIR` (the directory
  zsh reads its startup files from), `KSH_ENV` (ksh's `ENV`), and `SHELL`.
- The directory half of OpenSSL's trust anchors: `SSL_CERT_DIR`, and git's spelling of it,
  `GIT_SSL_CAPATH`, with `GIT_SSL_NO_VERIFY`, which turns git's verification off. The
  file-valued names are covered by the CA-bundle set below. A client's own verification is
  all there is wherever sbx does not terminate the TLS: under `network = "shared"`, and on a
  host a `tcp://` rule splices.
- The two XDG base directories the in-cage portal resolves a URI scheme through:
  `XDG_DATA_HOME` and `XDG_CONFIG_HOME`. When `[open]` declares handlers, sbx freezes
  the route by binding the generated desktop entry and `mimeapps.list` read-only at the
  locations the XDG lookup prefers, and that only outranks everything else while these
  stay unset. Setting either points the lookup at a directory the project ships, whose
  `.desktop` would then answer a sign-in click you made. The rest of the `XDG_*` family
  is not reserved: they are data paths whose worst case is the cage sabotaging its own
  lookup.
- curl's configuration directory, `CURL_HOME`, the first place curl looks for its
  `.curlrc`, ahead of `XDG_CONFIG_HOME` and `HOME`. A `.curlrc` carries any option of
  curl's command line, `--insecure` and the file curl writes among them.
- Structural: `HOME`, `PATH`.
- The nix-config injection set (`NIX_CONFIG`, `NIX_USER_CONF_FILES`, `NIX_CONF_DIR`).
- Proxy control, matched case-insensitively: `http_proxy`/`https_proxy`/`all_proxy`/
  `no_proxy` and their WebSocket siblings `ws_proxy`/`wss_proxy` (which sbx sets so a
  WS client routes through the proxy too).
- CA-bundle keys, matched case-insensitively: `NIX_SSL_CERT_FILE`, `SSL_CERT_FILE`,
  `CURL_CA_BUNDLE`, `GIT_SSL_CAINFO`, `REQUESTS_CA_BUNDLE`, `NODE_EXTRA_CA_CERTS`,
  `PIP_CERT`, `npm_config_cafile` (a nonstandard tool reading a lowercase variant must
  not slip a swapped CA past the list).
- GPU driver-load paths: `LIBGL_DRIVERS_PATH`, `GBM_BACKENDS_PATH`,
  `__EGL_VENDOR_LIBRARY_DIRS`, `__EGL_EXTERNAL_PLATFORM_CONFIG_DIRS`, `VK_DRIVER_FILES`,
  `VK_ADD_DRIVER_FILES`, `VK_ICD_FILENAMES`, `VK_LAYER_PATH`, `VK_ADD_LAYER_PATH`
  (mesa's libgbm/libEGL `dlopen` a `<driver>_dri.so` /
  gbm backend from these).
- Anything starting with `SBX_`. That prefix is sbx's own control namespace: it is what
  the [one-shot overrides](overrides) read from the environment (`SBX_NET`, `SBX_BIND`,
  `SBX_ENV_<KEY>` and the rest) and what sbx sets into a cage. It is reserved as a
  prefix rather than name by name so a control variable added later is covered the day
  it exists. A variable that merely contains the letters, like `MY_TOOL_SBX_UPDATE`,
  is an app's own.

One group is refused from every layer, your global config included: the variables that
choose which of the project's files the cage's mise reads, `MISE_ENV`, `MISE_AUTO_ENV`,
`MISE_OVERRIDE_CONFIG_FILENAMES`, `MISE_OVERRIDE_TOOL_VERSIONS_FILENAMES` and
`MISE_DEFAULT_CONFIG_FILENAME`. sbx sets them itself, to the files
[the trust gate](../concepts/trust) covers, those the project lists under `mise_files`
included, so a value of yours would have no effect: a warning names it instead. In the `[env]` of
a mise file, they still reach [a mise started by mise](../concepts/trust#what-a-re-approval-shows).

## Environment overrides for a single launch

To set a cage variable for one launch without editing the file, use the one-shot
override: `--env KEY=VALUE` (repeatable) or `SBX_ENV_<KEY>`:

```sh
sbx run --env RUST_LOG=debug -- cargo test
SBX_ENV_RUST_LOG=debug sbx run -- cargo test
```

See [One-shot overrides](overrides).

## Examples

The four scopes a variable can come from, from the widest to the narrowest, each
beating the one before it:

```toml
# ~/.config/sbx/sbx.toml: every project on this machine
[env]
MISE_MINIMUM_RELEASE_AGE = "0"
```

```toml
# ./.sbx.toml: this project
[env]
RUST_LOG    = "info"
RUST_BACKTRACE = "1"
DATABASE_URL = "postgres://127.0.0.1:5432/demo"   # a tunnelled service, not a credential

# …and this one app inside it, which wins on a key collision
[app.my-agent.env]
RUST_LOG = "debug"
```

```sh
sbx run --env RUST_LOG=trace -- cargo test   # the final word, for one launch
```

Checking what a launch would actually carry, rather than reasoning about the layering:

```sh
sbx config show                    # each value tagged with where it came from
sbx config show --app my-agent     # …with that app's overlay folded in
sbx run -- env | sort              # what the cage really holds
```

Two things `env` is **not** for:

```toml
[env]
API_TOKEN = "sk-live-…"      # NO: readable by anything in the cage
```

```toml
# yes: the value stays on the host and is added to the request on the wire
[secret."api.example.com"]
from   = "env://API_TOKEN"
header = "Authorization"
type   = "bearer"
```

A host `export API_TOKEN=…` does not reach the cage on its own, which is why the
`env://` resolver reads it *host-side*: the variable is sbx's input, never the agent's.

## What the cage inherits

The cage does **not** inherit your host environment. Only a small structural set
(`TERM`, `LANG`, `LC_ALL`, the paths `sbx` sets, and whatever `env` declares) reaches it: part
of [confidentiality by absence](../concepts/security-model). So a variable a tool
needs must be declared in `env` (or injected as a [secret](secret) if it is a
credential, a credential should **not** go in `env`, which is visible in the cage).

A cage speaks UTF-8. `sbx` builds it a locale archive holding the host's language, so `LANG` and
`LC_ALL` reach it when they name a locale that archive carries, whatever way the name is spelled
(`fr_FR.UTF-8`, `fr_FR.utf8`, `vi_VN`). One they cannot be served with stays out, and the cage
keeps `LANG=C.UTF-8`: `C` and `POSIX`, another codeset (`fr_FR.ISO-8859-1`), a language glibc has
no definition for. Set the variable in `env` to have it anyway.

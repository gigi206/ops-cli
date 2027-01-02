---
description: "Print the shell completion script for a shell, on stdout."
---

# `sbx completion`

```
sbx completion <bash|zsh>
```

Print the shell completion script for a shell, on stdout. The shell is **required**, and
one that is not supported is refused by name rather than guessed at, so you never end up
with a script that loads quietly and completes nothing.

| Argument | Meaning |
|---|---|
| `bash` | the bash completion script |
| `zsh` | the zsh completion script |

See also: [Command reference](../cli/) · [`sbx run`](run) · [Installation](../getting-started/installation).

## Install it

### bash

```sh
# just this shell
source <(sbx completion bash)

# permanently
mkdir -p ~/.local/share/bash-completion/completions
sbx completion bash > ~/.local/share/bash-completion/completions/sbx
```

The permanent form relies on the `bash-completion` package being installed and loaded
from your `~/.bashrc` (most distributions do this by default). Without it, put the
`source <(sbx completion bash)` line in `~/.bashrc` instead.

### zsh

```sh
# just this shell
source <(sbx completion zsh)

# permanently, into a directory on your $fpath
sbx completion zsh > "${fpath[1]}/_sbx"
```

zsh needs its completion system initialised before either form works. If it is not
already, add this to `~/.zshrc` **above** the line that loads the script:

```sh
autoload -U compinit && compinit
```

After installing the permanent form, start a new shell (or delete `~/.zcompdump` and run
`compinit` again) so zsh picks the new file up.

:::note
The generated script calls `sbx` by name, so the binary has to be on your `PATH`. That is
the same condition under which completion is useful at all, but it is worth knowing if you
keep several builds around: completion answers for whichever `sbx` your `PATH` resolves.
:::

## What completes

| Where | What you get |
|---|---|
| `sbx <TAB>` | every top-level command |
| `sbx app <TAB>` | that command's subcommands, at any depth |
| `sbx plugins store <TAB>` | three levels deep, same as the help tree |
| `sbx run --<TAB>` | that command's options |
| `sbx help <TAB>` | the command tree again, so `sbx help plugins store <TAB>` works |
| `sbx app run <TAB>` | the values that position takes, see below |
| `sbx run -- ls <TAB>` | nothing of sbx's: the shell completes the launched command's line |

Under zsh each candidate carries its one-line description, the same summary the help page
shows.

### Values

Where the help table says a word is a **value** rather than a command, the oracle completes
the value. Two kinds:

- **Read from this machine**, fresh on every request: the live sessions' ids, the configured
  stores and their catalogue plugins, the installed plugins, the app profiles and the apps the
  project's own config declares, the per-project trees, the `[task.<name>]` sections of the config
  files in front of you, and the keys of a config file (see below). An installed plugin is offered
  by the word its page takes: `sbx plugins info` a resolver's scheme (as `<scheme>://` when it is
  also a name) or a broker's or a signer's name, and `sbx plugins rm|upgrade|verify` the name of
  the directory it is installed in. A parked request's id is offered on the page
  that answers it, each queue on its own: `sbx proc pending allow <TAB>` offers the execs
  parked by `[proc]`, and `sbx net pending allow <TAB>` the network requests parked by the
  egress proxy.
- **Spelled out by the grammar itself**: a `bash` or `zsh` for this page, an upgrade target,
  a `--net` posture, a `--gui` or `--notify` mode, a `--verdict`, a `--limit` key.

A value is offered as many times as the page takes it. Each id of `sbx session stop <id>...`
completes like the first, while nothing is offered once a verb has all it takes:
`sbx projects list` takes no operand, and `sbx proc pending allow` takes a single id.

A **removal verb completes what it can remove**. `sbx net unallow <TAB>` offers the allow rules
already written, `undeny` the deny rules, `unmute` the mute rules, `sbx proc unallow`/`undeny` their
`[proc]` twins, and `sbx fs undeny`/`unreadonly` the path masks of `[fs]`. They are those of the one
file the removal would edit, which the flags typed before the rule name: the project's `.sbx.toml`,
the global config with `-g`, and with `--app <name>` that app's table in the first or its own
profile with `-g`. With `--session` before the rule, `sbx net` and `sbx proc` offer the rules the
project's running sessions were given, or those of every session with `--all`. The add verbs
deliberately offer none of them: `sbx net allow` takes precisely a rule that is *not* in the list
yet. A rule is inserted quoted, so `*.example.com` and `{GET,HEAD}api.test` reach the command as the
rules they are, not as the files a glob matches or as two words. A rule that holds a space, such as
`{GET} https://example.com`, or a character a shell acts on, as a `re:` pattern often does, is not
offered: type it in full, in quotes. zsh offers nothing either after a `{` or a `[` typed bare,
which it holds for an expansion or a pattern being written: press Tab before it, or type `\{` or
`\[`. After an opening quote, `'*.ex` or `"ou`, neither shell offers anything but a path: type the
word bare, and Tab writes what it inserts so that the command reads it whole.

A **`config` verb completes the keys it takes**, each written in full as a dotted key.
`sbx config get <TAB>` offers the single values the file holds, `set` those and the lists,
`add` the lists but the rule lists `sbx net` and `sbx proc` write, `rm` every list, and
`unset` every key, a table included. The keys are read in the one file the verb would read:
the project's `.sbx.toml`, or the file `-g` or `-c <file>` names, and `--app <name>` offers
the keys of that app's own table, or of its profile with `-g`, relative to it as the flag
takes them. A key the file does not hold yet is not offered, nor one with a segment that
would have to be quoted, such as an entry of `[secret]`, keyed by its host, nor one the verb
would read as a flag, such as a key `--trust` in a cloned `.sbx.toml`. What the file holds
at a key is never shown beside it. A file built to spell more keys than it holds, a long
table name over many keys, is offered only those that fit in as many bytes as a config file
may hold. After its key, `rm` completes the entries of the list there, those that are text:
`sbx config rm fs.deny <TAB>`. A scope flag written past the cursor is not read, since the shell
hands the oracle only the words before it.

Only a value sbx cannot enumerate is left to the shell: a filesystem path, and the line a
launched program receives past a `--`. There the oracle answers with a reserved marker
instead of a candidate, and the script turns it into the shell's own file completion, so a
name holding a space stays one candidate. A value that may be written out or read from a file,
the `<toml|@file>` of `--config`, completes to `@` first, then to the files behind it.

A flag may be written with its value in one word where its verb reads that form, as a launch does:
`--net=<TAB>` and `--config=@<TAB>` complete as `--net <TAB>` and `--config @<TAB>` do. Where the
verb does not read it, nothing is offered.

A few positions complete nothing on purpose, because the set they name is not one this
machine holds: a number, free text being composed, a URL or flake ref, an HTTP method, a
seccomp token. That list is pinned by a test, so a value position added later is either
completed or declared, never silently empty.

:::note
Value completion reads the registries the listing verbs read: the session registry, the
store checkouts, the profile directory, the config files. These are small, local, and
read-only, and no value position reaches for the network or the nix store. A page whose
registry cannot be read simply offers nothing there.
:::

**Past a `--`, the page decides.** On `sbx run`, `sbx app run` and `sbx session attach`, the
separator hands the rest of the line to the launched program, so `sbx run -- ls <TAB>`
completes files, not sbx's verbs. Where it only ends the options, the words after it are
still the verb's own: `sbx session stop -- <TAB>` offers the live sessions, and
`sbx net allow -- <TAB>` offers nothing, since a rule is not a file.

## How it works

The generated script holds **no copy of the command tree**. It collects the words typed so
far and asks the binary, through a hidden `__complete` verb, which candidates fit:

```
$ sbx __complete -- plugins store publ
publish	sign a store repository's plugins into its catalogue
```

One name, a tab, one description, per line. The binary answers from the very same table
that renders `sbx help`, which has two consequences worth relying on:

- **Completion cannot drift from the CLI.** A verb added to the help tree completes the day
  it lands; there is no second list to keep in step, and no generated file to refresh.
- **A stale script is not a thing.** Upgrading sbx upgrades what it completes, without
  regenerating anything. The script only ever needs rewriting if its own protocol changes.

The oracle writes nothing to stderr, and it never writes anything anywhere: it reads
registries, and answers. Both are deliberate. The script is `eval`'d at shell startup and
runs on every completion request, so a stray diagnostic would land in the middle of your
prompt, and a completion that changed state would make pressing Tab a thing you had to
think about.

A [storage volume](storage) is read the same way: the oracle follows the pointer only as
far as reading it, so a volume that is already mounted completes normally and one that is
not simply completes nothing. Pressing Tab is not what attaches a loop device and mounts a
filesystem; a command you typed is.

A command path answers from the help table alone and reads nothing. A value position reads
the registry behind it, and does so fresh rather than from a cache, so a session you just
started completes without a stale list to refresh. Where a registry is another process
rather than a file, as each session's queue of parked requests is, the oracle asks every
such process at once under one short budget they share, and drops from the menu any that
does not answer inside it: a menu one item short beats a prompt that stalls, and twenty
sessions cost a Tab no more than one.

## Adding a shell

Only bash and zsh are supported today. Because all of the logic lives in the binary, a
third shell is a small adapter (collect the words, call `sbx __complete --`, render the
lines, and insert each one quoted the way that shell reads it back) rather than a second
transcription of the command tree; `src/cli/completion.rs` holds both existing ones side
by side.

There is no `sh` script, and there cannot be one: POSIX `sh` (dash, ash) has no
programmable completion mechanism. `complete` is a bash builtin, so "sh completion" in
practice means the bash script above.

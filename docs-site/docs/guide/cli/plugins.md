---
description: "Install, inspect, verify and remove plugins, and manage the signed stores they come from."
---

# `sbx plugins`

```
sbx plugins <subcommand> [args...]
sbx plugins store <subcommand> [args...]
```

Inspect and manage **plugins** of all three kinds and the **stores** they come from.
Host-level: installed plugins are read from the data directory. `info`, `install`, `store install`
and `upgrade` also read the config of the current directory for
[`[plugin.<name>]`](../plugins/configuring), so run them from the project that declares the table. A
[resolver](../plugins/resolvers) declares a `scheme://` `sbx` can route a secret
[`from`](../configuration/secret) reference to; a [broker](../plugins/broker) and a
[signer](../plugins/signer) are reached by name instead.

The [web console](web#plugins) lists the same plugins and stores, and runs most of these verbs.

See also: [Plugins](../plugins/) · [Signed plugin stores](../plugins/stores) · [Resolvers](../secrets/resolvers) · [Secrets architecture](../secrets/).

## Plugins

| Subcommand | Purpose |
|---|---|
| `list` (alias `ls`) \[`--json`\] | list installed plugins of every kind (with their origin) and the built-in schemes |
| `info <scheme\|name>` \[`--json`\] | show a plugin's manifest, sandbox grant, and origin |
| `install <dir>` | install a local plugin directory (`<data>/plugins/<name>`); the built-in schemes are always present, not installed |
| `rm <name>...` | remove installed plugins of any kind; several names may be given, each removed on its own |
| `verify [name]` \[`--json`\] | check installed plugins against the digest recorded at install |
| `upgrade [name] [--dry-run]` \[`--json`\] | replace installed plugins with what their store lists now |

`install` is a deliberate user act (an agent in the cage cannot run it); the staged
copy is validated exactly as the launcher will and refused, fail-closed, on any flaw.
`install` and `store install` also build what `[plugin.<name>] programs` names as `nix:` for a
program the host does not have (see [Configuring plugins](../plugins/configuring)); a build that
fails makes the exit code non-zero, with the plugin already in place.

`info` on a built-in scheme (`env`, `file`, `sops`) answers
`<scheme>: a built-in resolver (compiled into sbx, not a plugin)` and exits 0.
`verify` exits 1 when a tree changed or cannot be hashed, and 2 for a name no installed plugin
has; a plugin with no recorded digest is reported as `no digest recorded` without failing.

When a plugin directory cannot be read, what is installed is not known: `list`, `verify` and
`upgrade` without a name, and `store list --installed`, answer for the others, say so and exit 1. A
name that `info`, `verify` or `upgrade` does not find among the others is then not called unknown,
and exits 1 too.

The cached catalogue of a store that cannot be read exits 1 as well for `store info`, for `store
list --installed`, and for an `upgrade` of a plugin that came from it, since what the store lists is
not known; `store list` says it and exits 0. A store whose own configuration cannot be read is left
out the same way, and `store list --installed` exits 1 for it. A plugin its store no longer lists,
one whose store was removed, or one with no recorded digest, cannot be compared either: `upgrade
<name>` exits 1 for it, and an `upgrade` of them all names it and goes on.

`info` and `verify` write what a manifest and the host's config chose as text, as
[`sbx config show`](config) writes a config: a control character, a character that reorders a
line or a line separator, in the `exec` path, a grant path, a `[broker.<name>] allow` entry, a
`[plugin.<name>] env` value or a file name an integrity error quotes, is written out as an escape
(`\x1b`, `\u{202e}`, `\u{2028}`, a line break as `\x0a`).

`--json` on `list`, `info`, `verify`, `upgrade --dry-run`, `store list` and `store info` emits a
document instead of the listing, with the exit code the listing has. `list` keeps
one array per kind rather than flattening them, because the distinction is load-bearing: a
`scheme://` reaches a resolver and never a broker. `info` carries the sandbox grant whole, which is
the reason that verb exists, and for a broker or a signer what its own page adds, under `broker` or
`signer`. Both say of each plugin whether its program can run (`healthy`, with the reason in
`unhealthy_why` when it cannot), the directory it is installed in (`dir`, the name `rm` takes), its
`origin`, and its `integrity`: `unchanged` or `modified` since the install, `unrecorded` when no
digest was kept, `unreadable` when the tree cannot be hashed. In the document of `list`, `all_read`
is false when a plugin directory could not be read, and `warnings` holds what the listing writes to
standard error: why a directory is left out, and what an installed plugin is loaded without. For a
scheme or a name several plugins claim, `info` emits `"kind": "conflict"` with their directories
under `plugins`, and exits 1.

Under `host`, `info` gives what this machine has for the plugin, apart from what its manifest asks:

| Key | Value |
|---|---|
| `programs` | each `program` the grant names, the `path` it is found at and whether that is `from` the `PATH` or `provisioned`, and the attribute the config has `configured` for it. A program found nowhere has a null `path` and a null `from`; with an attribute, it is configured and not built yet |
| `config_known` | `false` when the config could not be read: the two lists below are then empty for that reason |
| `env` | each variable of `[plugin.<name>] env`, by `name` and `value` |
| `programs_configured` | each entry of `[plugin.<name>] programs`, by `program` and `locator` |

An entry of the last two that a launch leaves out says why in `ignored`, which is null otherwise.

`verify` gives each plugin under `plugins`, by its `name`, with its `integrity` and its `origin` as
`list` has them, and in `why` the error of an `unreadable` tree. `all_read` is false when a plugin
directory could not be read.

`upgrade --dry-run` gives the same two keys, and for each plugin what an upgrade would find:

| `state` | The plugin |
|---|---|
| `installed` | is the build its store lists |
| `other-build` | would be replaced by another build, the one its store lists |
| `changed` | is the build its store lists with files changed since, and would be put back |
| `unknown` | cannot be compared, for the reason in `why` |
| `no-store` | came from no store, and has nothing to be upgraded from |

Beside it are the `store` and the revision (`rev`) it is compared with, the installed `version`
and the `listed_version`, whether its files changed (`files_changed`), and whether the store is
signed by another key now (`other_key`). `held` is true for a plugin a bare `upgrade` leaves as it
is for that key. For one that would be replaced, `gains` and `refused` are those of `store list`,
below. What was not compared is null. `--json` without `--dry-run` is refused: the document is
about what an upgrade would do, and an upgrade that does it builds programs on the way.

`store list` gives each store under `stores`, and `store info` the one it is asked for, as the
document itself. Each has its `url` and pinned `key`, and marks an unconfirmed key as a field
rather than as the `[key not confirmed elsewhere]` bracket. As in every listing, the `url` leaves out
a user name or a password it holds. It lists no stores as an empty array rather than as the line
telling you how to add one, and `--installed` keeps the entries the listing keeps. For a store
whose catalogue cannot be read, `catalogue_readable` is false, `catalogue_error` says why, and
`plugins` is empty. The plugins installed from a store that lists them no more are under `delisted`,
each with its `name`, its `version`, the bracketed words of the listing in `why`, and whether the
store is signed by another key now in `other_key`; `delisted` is null when what the store lists is
not known. Each entry of `plugins` carries a `state`, and in `why` the words the listing shows in
brackets:

| `state` | The entry |
|---|---|
| `free` | is not installed, and no installed plugin holds its name or its scheme |
| `installed` | is in place from this store |
| `other-build` | is in place from this store, as another build than the one it lists now |
| `disabled` | is in place from this store, and claims what another plugin claims too |
| `taken` | cannot be installed: another plugin holds its name or its scheme, or a link or a file sits under its name |
| `contested` | cannot be installed: several plugins claim its name or its scheme |

For an `installed` or an `other-build`, `other_key` is `true` when the store is signed by another
key than when the plugin was installed from it. For an `other-build`, `gains` lists what the listed
build may do that the installed one cannot, as `upgrade` says it. `refused` says why that build
cannot be read for them, its content not being what the signed catalogue pins or its manifest not
being valid: an upgrade refuses it too, and `gains` is null. Each is null for any other entry.

`store info <name> <plugin>` gives the document of `info`, `host` included, with the `store` and the
revision (`rev`) that list the plugin, the `sha256` its catalogue pins, and the `state`, `why`,
`other_key`, `gains` and `refused` of its entry. What is recorded at an install has no place there:
`healthy`, `unhealthy_why`, `dir`, `origin` and `integrity`.

A resolver is named by the `scheme://` it claims. A [broker](../configuration/broker)
claims none, so `info` takes the name `[broker.<name>]` binds, and its page adds the
protocol facts a launch acts on (the framing, the frame ceiling, how long `sbx` waits
on the host resource, how the cage finds the socket) plus whether the global config
binds it at all. A [signer](../plugins/signer) is named the same way,
and its page states its auth point: the headers it may set, what of the request it is
shown, whether it is handed the credential's plaintext or a marker standing in for one,
and whether sbx [holds the request body](../plugins/signer#what-a-signer-is-told-about-the-body)
to tell it a digest.

A word can be the name of a broker or a signer and a scheme too, a built-in one included. `info
<word>` then details the plugin of that name and says so, and `info <word>://` details the scheme.

A plugin's name is one namespace across **every** kind, so a broker and a signer
cannot share one, and neither can two resolvers. A resolver is reached by its
`scheme://`, so two of them are never ambiguous to the resolution path, but a name is
what a config writes: `[plugin.<name>] env` is applied to every plugin whose name
matches, so two resolvers under one name would each be handed the other's credentials.
Two plugins answering to one name are both disabled, exactly as two claimants of one
scheme are: `list` reports it under `name conflicts`, `info <name>` names every
claimant and exits non-zero, and every install path refuses a name another plugin
already holds.

Each listing reports where a plugin came from: a named store (with its URL) or a
local directory (with its path). A plugin installed before origins were recorded
reads as unknown.

Every install records the **digest of the tree it placed**. `verify` re-hashes and
compares, `list` marks a changed plugin `[modified since install]`, and `info` states
it on an `integrity:` line. This is **drift detection, not a security control**: see
[Plugins](../plugins/managing#a-plugin-edited-after-it-was-installed).

A `scheme://` belongs to **one** plugin. Every install path refuses a scheme that is
already claimed, so the only way to two claimants is to place a plugin directory by
hand, and then the scheme resolves to **nothing** and *both* are disabled. `list`
reports it under `scheme conflicts`, `info <scheme>` names every claimant and exits
non-zero, and a further install is refused too. Removing all but one restores it.

## Stores

A **remote signed store** is a git repository whose catalogue is verified against a
pinned Ed25519 public key, with anti-rollback on the revision.

```
sbx plugins store list [<name>] [--installed] [--json]
sbx plugins store add --name <n> --url <git-url> (--key <hex|@file> | --trust)
sbx plugins store update [name]
sbx plugins store install <store> <plugin>
sbx plugins store verify <name> --key <hex|@file>
sbx plugins store rekey <name> (--key <hex|@file> | --trust) [--yes]
sbx plugins store info <name> [<plugin>] [--json]
sbx plugins store rm <name>
sbx plugins store publish <dir> --key <key-file> [--rev <n>]
```

| Subcommand | Purpose |
|---|---|
| `list [--installed]` (alias `ls`) | every configured store, expanded to the plugins it lists; `--installed` keeps only what is already in place |
| `add` | configure and fetch a store; exactly one of `--key` (pin out-of-band) or `--trust` (accept the shipped key on first use) is required. With neither, sbx shows the key the store ships and stops without configuring anything |
| `update [name]` | re-fetch and re-verify one or all stores (refuses a rollback), and name what each listing gained, what it lists as another build, and what it dropped that is installed here |
| `install <store> <plugin>` | install a plugin the store lists (pinned by content hash) |
| `verify <name> --key <hex\|@file>` | confirm a store's pinned key against one obtained from a source the store does not control |
| `rekey <name> (--key \| --trust) [--yes]` | replace the pinned key when a store rotated its signing key: prints a security alert and asks a terminal to confirm |
| `info <name>` | detail a configured store, how its key was trusted, and the plugins it lists |
| `info <name> <plugin>` | detail a plugin it lists, before it is installed: its manifest and its sandbox grant |
| `rm <name>` | remove a configured store |
| `publish <dir> --key <key-file>` | **operator tool**: sign a store repository, `<dir>`, with the plugins under its `plugins/` directory. A key file that is not there is generated: check the path, since a mistyped one signs the store with a new key, which every consumer then refuses |
| `publish --rev <n>` | pin this publish at revision `n`: a non-negative integer, refused otherwise |

`info <name> <plugin>` is the page `sbx plugins info` has of an installed plugin, read from the
cached checkout: what the plugin runs, reads and reaches is known before anything of it is placed.
In the place of its origin and its integrity, it names the store that lists it, with the mark its
listing gives the plugin. A plugin an install would refuse, because its content is not what the
signed catalogue pins or is not what the catalogue says of it, is refused here too, and exits 1.

A store whose key was accepted rather than supplied is flagged
`[key not confirmed elsewhere]`, with the `verify` command to close it on the next line. The catalogue's
signature *is* verified against that key on every fetch: what is missing is a second
source for the key, since the store shipped both. Once pinned, a later key change is
refused either way. `verify` is how that flag ends: it matches the pinned key against
one you supply, and changes no enforcement: only the record of what you confirmed.

Both listings mark each entry: `[installed]` when it is in place *from that store*,
`[update available: vX → vY]` (or another wording when the versions cannot be
ordered) when the catalogue pins a **different tree** than the one installed,
`[name taken by …]` or `[scheme x:// taken by …]` when something else holds the
name or the scheme (two stores may list a plugin of the same name, but only one can
hold it), `[… in conflict …]` when the scheme is contested: the entry cannot be
installed, and an installed claimant resolves nothing, and nothing at all when it
simply installs.

What decides is the digest the catalogue pins against the one the install
recorded, never the version string: so a republish under an unchanged version is
seen. `sbx plugins upgrade` acts on it, keeping the installed plugin until the new
tree is in place. Comparisons read the *cached* catalogue: run
`sbx plugins store update` first.

`publish` is the producing counterpart of `add`; the signing key is the store's secret
and never leaves the operator's host. See
[Signed plugin stores](../plugins/stores).

## Examples

### Install a plugin from a local directory

The shortest path: a plugin directory you have on disk (a checkout of one, or one
you wrote), then the `from` reference it unlocks.

```sh
sbx plugins install ./my-pass-plugin   # the local directory is copied in
sbx plugins list                       # built-in schemes + what is now installed
sbx plugins info pass                  # its manifest, sandbox grant, and origin
```

```toml
# now usable in a trusted config
[secret."api.github.com"]
from   = "pass://github/token"
header = "Authorization"
type   = "bearer"
```

### Install from a signed store

The strong form pins the key out of band, so the store cannot vouch for itself:

```sh
sbx plugins store add --name mine --url https://git.example.com/plugins.git --key @store.pub
sbx plugins store list mine            # what one store offers, each entry marked
sbx plugins store install mine kp      # pinned by content hash; no network for the plugin itself
sbx plugins list                       # kp:// now present, origin: store 'mine'
```

Trust-on-first-use instead, then close the gap when you can get the key elsewhere:

```sh
sbx plugins store add --name mine --url https://git.example.com/plugins.git --trust
# listing shows: [key not confirmed elsewhere]
sbx plugins store verify mine --key 3f8a…   # a key obtained from a source the store does not control
```

Or inspect before committing to anything: with **neither** `--key` nor `--trust`,
`add` fetches into a throwaway clone, prints the key the store ships, and configures
nothing.

```sh
sbx plugins store add --name mine --url https://git.example.com/plugins.git
```

### Keep them current

```sh
sbx plugins store update               # re-fetch every store (refuses a rollback)
sbx plugins upgrade --dry-run          # what would change, installing nothing
sbx plugins upgrade                    # …apply it
sbx plugins upgrade kp                 # one plugin only
```

`upgrade` compares the **digest**, not the version string, and reads the *cached*
catalogue: hence `store update` first. The installed tree is kept until the new one
verifies, so a failed upgrade leaves what you had. A plugin whose files changed since it was
installed is replaced as well, by the build its store lists, and keeps its private state.

A build carries its own [grant](../plugins/manifest), so another build of a plugin may reach
more than the one you installed. `upgrade` says so under the plugin, one line for each kind of
right it gains, and `--dry-run` says it before anything is placed:

```
  kp  update available: v1.0.0 → v1.1.0 (store 'mine', rev 4)
    it could then reach the network
    it could then read `/home/you/.config/kp`
```

A change of kind or of scheme is a line too, and so is a path the manifest no longer hides. The
upgrade is not held back by any of them. A build whose content is not what the signed catalogue
pins, or whose manifest is not valid, is refused by `--dry-run` as it is by the upgrade, with exit
code 1.

A plugin follows the publisher it was installed from, which its store's key tells. Once that store
is signed by another key, because [`rekey`](../plugins/stores) replaced it or because the store was
removed and another added under its name, a bare `upgrade` names the plugin and leaves it as it is,
with exit code 0. Asked for by name, it is taken, and follows the new key from then on:

```
  kp  update available: v1.0.0 → v1.1.0; signed by another key than the one installed (store 'mine', rev 1)
    left as it is: `sbx plugins upgrade kp` takes it
```

An upgrade then builds the [programs](../plugins/configuring) configured for each plugin it
replaced. Given a name, it builds them whether or not there was anything to replace, which is how
a program configured after the install gets built.

### Audit and clean up

```sh
sbx plugins verify                     # every plugin, against the digest recorded at install
sbx plugins verify kp                  # one; exit 1 means its tree changed or cannot be read
sbx plugins rm kp                      # remove the plugin
sbx plugins rm kp pass-old             # several in one call, each removed on its own
sbx plugins store rm mine              # remove the store (installed plugins stay)
```

A `verify` failure is **drift**, not an attack signal: the digest record lives in the
same owner-only directory as the plugin, so whatever can rewrite one can rewrite the
other. It catches a plugin edited in place and forgotten.

`rm` takes several names. Each plugin is removed independently: a name that fails (not
installed, or a directory carrying no `plugin.toml`) leaves the others removed and only
makes the exit code non-zero, while an unsafe name is rejected before anything is
removed at all.

The [private state](../plugins/manifest) of a plugin declaring `state = true` goes with it, and
`rm` says so: what the plugin kept there, a single-use refresh token for one, cannot be brought
back. A plugin whose directory was deleted by hand still has its state under its name. An install
under that name is refused rather than handed it, and `rm` finishes the removal.

A command that is killed or interrupted can leave what it was copying in, or taking out, in the data
directory under a name no listing shows. The next command that changes the plugins deletes it, and
the next one that changes the stores deletes what a fetch or a store's removal left. One tree is only
named, never deleted: where the filesystem cannot exchange two directories, an upgrade cut short may
have left the plugin it was replacing at `.plugin-old-<pid>-<n>`, the only copy there is. The warning
says where it is and where it goes back.

### Resolve a scheme conflict

Two plugins claiming one scheme disable **both**, and the scheme resolves to nothing:

```sh
sbx plugins list                       # reports it under `scheme conflicts`
sbx plugins info pass                  # names every claimant, exits non-zero
sbx plugins rm pass-old                # removing all but one restores the scheme
```

Every install path already refuses a claimed scheme, so this state only arises from a
plugin directory placed by hand.

### Publish a store (operator side)

```sh
mkdir -p -m 700 ~/.config/my-store     # sbx generates the key file, not its directory
sbx plugins store publish ./my-store --key ~/.config/my-store/signing.key   # reads ./my-store/plugins/
sbx plugins store publish ./my-store --key ~/.config/my-store/signing.key --rev 7
```

The signing key is the store's secret and never leaves the operator's host;
publishing the resulting git repository is the operator's own step.

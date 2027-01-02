---
description: "A git repository of plugins verified against a pinned Ed25519 key, with anti-rollback on the revision."
---

# Signed plugin stores

This page covers configuring a store, installing from it, and what happens when it
changes; for the plugins themselves, and for installing one from a local directory, see
[Managing plugins](managing).

See also: [Plugins](./) · [`sbx plugins store`](../cli/plugins#stores) ·
[The resolver type](resolvers) · [The trust gate](../concepts/trust).

A **remote plugin store** is a git repository of plugins that `sbx` fetches on your
behalf. One store serves **every kind** ([resolvers](resolvers),
[brokers](broker) and [signers](signer)), under one key
and one catalogue: the store is not what fences a broker, since installing one grants
nothing until a global [`[broker.<name>] socket`](../configuration/broker) binds it to a
host resource. A second store would ask you to pin a second key where nothing is decided.

`--url` takes an `https://` URL or a local repository. `ssh://`, `git@host:…` and `http://` are
refused, and your git configuration is not read: no credential helper, no `insteadOf`, and no
password prompt.

Because you do not inspect what is fetched, authenticity
cannot come from the transport: git moves bytes and checks their *integrity*,
never their *origin*. It comes from a signature.

**The trust chain**, every link fail-closed:

1. The store's root carries a signed `catalogue.toml` (plus a detached
   `catalogue.toml.sig`) and the plugin directories it pins.
2. The store's configured **Ed25519 public key** verifies the catalogue
   signature.
3. The catalogue pins each plugin by a **`dir_digest`** (a `sha256` over the
   plugin's directory contents): the content hash the fetched directory must
   reproduce.
4. At install, the plugin's own `plugin.toml` is re-validated **exactly** as a
   locally installed one.

The fetch is **clone-always into private staging, then an atomic swap**: a store
is cloned fresh, verified, and the whole staged tree is `rename`d into place in
one step, no in-place `git pull`, so no merge/dirty-tree/partial-write state. A
failed or unverifiable fetch leaves any prior cache untouched. The verified cache
lives under the owner-only `<data>/stores/<name>/`. An accepted catalogue
revision is recorded, and a re-fetch **refuses a rollback**: a store cannot be
downgraded to an older, superseded catalogue (anti-rollback). A store another command
changed during the fetch is left as that command left it, and the fetch says to run it
again. The two bookkeeping
files degrade oppositely: an unreadable `store.toml` (the pinned key) is a hard
failure, while an unreadable `catalogue.lock` (the rollback floor) degrades to `0`.
A control character, a character that reorders a line (a directional mark, an
embedding, an override or an isolate) or a line separator in any field of any entry
refuses the whole catalogue, the cached copy included, since every read parses it again: no store can
smuggle a terminal escape into a display or rearrange the line it is shown on. Text
in a right-to-left script is not refused. The clone itself is bounded at five
minutes: it runs quietly, so a server that accepts the connection and then never
answers would otherwise leave `store add` waiting with nothing on screen to read.
A store is a catalogue repository fetched at depth 1, so the bound is far past any
honest fetch; a slow link is not what it stops.

Two limits of that floor are worth stating, because both are about what it does
not claim:

- It governs the **revision**, not the tree at one revision. A store that
  republishes different bytes under the same `rev` is fetched and installed like
  any other update; `store update` says the cache was refetched and the revision
  did not move. What pins a *plugin*'s bytes is the per-entry `sha256`, checked
  at every install and upgrade, on the store's copy and again on the copy about to
  be placed, so a `store update` that replaces the cache during an install places
  nothing.
- It protects the **catalogue**, not the plugins already in place. Dropping an
  entry stops it being installed again and leaves `plugins upgrade` unable to
  compare it, but the copy under `<data>/plugins/` keeps resolving. A store has
  no way to revoke what it has distributed: `store update` names the installed
  plugins its store has dropped, and `sbx plugins rm <name>` removes one.

## Managing stores

```
sbx plugins store list [<name>] [--installed]  # configured stores, plugins included
                                      #   <name> restricts it to one store
                                      #   --installed keeps only what is already in place
sbx plugins store add --name <n> --url <git-url> (--key <hex|@file> | --trust)
sbx plugins store update [name]       # re-fetch one or all; re-verify + anti-rollback + atomic swap
sbx plugins store install <store> <plugin>   # install a plugin the store lists (verifies its hash)
sbx plugins store verify <name> --key <hex|@file>   # confirm its key against one obtained elsewhere
sbx plugins store rekey <name> (--key <hex|@file> | --trust) [--yes]   # the store rotated its key
sbx plugins store info <name>         # origin URL, pinned key, accepted rev, listed plugins
sbx plugins store info <name> <plugin>   # what a plugin it lists asks for, before installing it
sbx plugins store rm <name>           # remove a configured store
sbx plugins store publish <dir> --key <key-file> [--rev <n>]   # the signer (operator tool)
```

**Both listings expand to the plugins themselves**, installed *and* not, and
mark each entry:

| Marker | What it means |
|---|---|
| *(none)* | offered: neither its name nor its scheme is taken, so it installs |
| `[installed]` | in place from a store of this name, as the very tree this one lists |
| `[update available: vX → vY]` | the catalogue pins a different tree, and the versions order that way |
| `[installed vX, the store lists a different build …]` | a different tree the versions cannot separate: a republish, or an unorderable pair |
| `[ahead of the store: …]` | you hold a newer version than the store lists (it rolled back) |
| `[…; signed by another key than the one installed]` | any of the three above, from a store whose key is not the one it had when the plugin was installed: a bare `upgrade` leaves the plugin as it is |
| `[name taken by …]` | another plugin holds the name (another store, or a local install) |
| `[name taken by a symbolic link]`, `[name taken by a file]` | no plugin, but something sits under that name in `<data>/plugins/`: sbx neither follows nor removes it, so an install is refused until you remove it by hand |
| `[scheme x:// taken by …]` | the name is free, but an installed plugin already claims that scheme |
| `[scheme x:// in conflict between …]` | several installed plugins claim it: nothing resolves it, and an install is refused all the same |
| `[installed, disabled: scheme x:// in conflict]` | in place from this store, but contesting a scheme: it resolves nothing |
| `[name in conflict between …]` | several installed plugins declare that name: all of them are disabled, and an install is refused all the same |
| `[installed, disabled: the name x claimed twice]` | in place from this store, but another plugin declares its name too: every claimant is disabled |
| `[installed, no longer listed]` | with `--installed`: in place from this store, which has withdrawn it since. It stays and has no new versions |
| `[installed, no longer listed; …]` | the same, for a plugin that is disabled, or that came under another key than the store has now |

`[name taken by …]` and `[scheme x:// taken by …]` are the **two stores, one
plugin name** case. The install namespace is flat: only one plugin can hold a
name, and only one can claim a scheme. So the second store's entry is *not*
installed, it is blocked, and the listing names what blocks it, as does the
refusal if you try:

```
sbx: cannot install plugin: a plugin named `kp` is already installed
(from store 'mine') — remove it first with `sbx plugins rm kp`
```

## What a plugin asks for, before installing it

A signature says who published a plugin, not what it reaches. `sbx plugins store info <name>
<plugin>` says that, from the checkout sbx already holds: the programs the plugin runs, the paths
and the variables it reads, whether it reaches the network or keeps a state of its own, and for a
[broker](broker) or a [signer](signer) what it is handed of a credential.

```
sbx plugins store info mine kp
```

It is the page `sbx plugins info` has of an installed plugin, and an install grants what it shows.
The content is held to the digest the signed catalogue pins before the manifest is read, as an
install holds it, so the page is about the build that would be placed or there is none.

## When the store lists something else

**The digest decides, not the version string.** A catalogue pins the `sha256` of
the tree it offers, and an install records the digest of the tree it placed: so
"do I have what this store lists?" is answered exactly, by comparing two hashes
that are both already on disk. Version numbers only *phrase* the difference.

That matters for the case a version comparison cannot see at all: a **republish
under an unchanged version**. Comparing `v1.0.0` with `v1.0.0` says "up to
date"; comparing digests says the truth.

```
[installed]                                                  the build the store lists
[update available: v1.0.0 → v1.1.0]                          a different tree, versions ordered
[installed v1.0.0, the store lists a different build of v1.0.0]   republished, same version
[ahead of the store: installed v1.1.0, listed v1.0.0]        the store rolled back
[installed v2026-08-01, the store lists v2026-08-02]         versions that cannot be ordered
```

These markers compare the build you installed. Whether its files are still those of that build is
what [`sbx plugins verify`](managing#a-plugin-edited-after-it-was-installed) answers.

Versions are ordered only when both are plainly ordered: dot-separated numbers
with an optional `-pre` suffix. A date, a git describe, a letter: `sbx` says the
two *differ* rather than inventing a direction. Guessing here would produce the
one wrong answer that matters: telling you that you are current when you are
not.

Upgrading is its own verb:

```
sbx plugins store update mine     # refresh the catalogue first: comparisons read the cache
sbx plugins upgrade --dry-run     # what would change
sbx plugins upgrade [name]        # every store-installed plugin, or one
```

`upgrade` syncs each plugin to what its store **lists**, which is not always forward: a
store that rolled back lists an older build, and the plugin follows it. That move is
reported as `downgraded` rather than `upgraded`, with the versions it moved between, so a
walk back to an earlier version is visible in the output instead of reading like progress.

A plugin whose files changed since it was installed is put back by `upgrade`, whether or not the
store lists another build: its files are replaced, `upgrade` says so, and `--dry-run` says it first.
Its private state stays, which `rm` would delete.

`upgrade` runs **every gate an install runs**: the checkout must be a real
directory, its content must reproduce the signed `sha256`, and its manifest must
agree with the catalogue's advertised name, **kind** and scheme: then stages the new tree
and swaps it in. **The installed plugin is kept until that succeeds**, so an
upgrade that cannot complete leaves what you had. Doing it by hand with
`sbx plugins rm` followed by a fresh install deletes first: if the install then
fails, you are left with nothing.

`upgrade` replaces only the build it compared. A plugin removed while it runs is
not installed again, and one installed again from elsewhere under the same name
is left as it is: both are checked right before the swap, with every other command
that changes a plugin held off, and the refusal says which one it met.

A session that is already running keeps the grants and the policy its launch read from the
old manifest, and runs the new build the next time it starts the plugin. Restart the session
for a manifest that narrows what the plugin may reach to apply.

Every comparison reads the **cached** catalogue, so it is only as fresh as your
last `sbx plugins store update`: which is why the output says so rather than
implying a currency nothing checked.

**Adding a store requires a key.** Exactly one of `--key` or `--trust` is
required, a store with no verifying key would be unsigned, and is refused
fail-closed:

- `--key <hex|@file>` **pins a public key you obtained out of band**: the strong
  form. `@file` reads the key from the file it names, through a symlink too, and
  refuses one longer than 4096 bytes rather than read it whole.
- `--trust` accepts the key the store ships **on first use** (trust-on-first-use),
  weaker; `sbx` prints the pinned key so you can compare it afterward against a
  source the store does not control.

The URL may also be the path of a repository on this machine; a relative one is recorded as an
absolute path. A value with a `:` before any `/` is always an address, whatever the directory you run
the command in holds; write `./name` for a directory of such a name. `store add` ends by saying
where the store was fetched from.

Run `store add` with **neither** flag and sbx fetches the store into a throwaway
staging clone, shows you the key it ships, and stops without configuring
anything, so the decision is made with the key in view rather than after
pinning it:

```
this store needs a trust anchor — it ships this key:

    9cda8348d36ae7533dd58831c2574d51b19291a8af81ecc5e20c9d61a5a715ff

  a key the store ships confirms nothing: whoever controls the URL controls the key
  and the signature over the catalogue alike. Accepting it only detects a LATER key change.

  if you verified this key out of band, pin it:
    sbx plugins store add --name <n> --url <git-url> --key 9cda8348…

  to accept it unverified on first use (weaker):
    sbx plugins store add --name <n> --url <git-url> --trust
```

A store whose key was accepted rather than supplied is flagged in `store list` as
`[key not confirmed elsewhere]`, with the command that closes it on the line below;
`store info` spells the same thing out under `trust:`. What is missing is a **second source** for the key,
not verification as such: the catalogue's signature *is* checked against that key
on every fetch. But the store shipped both the key and the signature over the
catalogue, so that check cannot establish whose key it is. Once pinned, a later key
change is refused either way.

When you do obtain the key from a source the store does not control, record it:

```
sbx plugins store verify sbx-plugins --key <the key you obtained>
```

A match ends the caution; a mismatch is refused and changes nothing (the store is
not the one that key belongs to). It changes **no enforcement**: the pinned key is
untouched, so it is bookkeeping that makes the display match what you know. Without
it the caution would stand forever, and a warning that can never be resolved is one
you stop reading.

## When a store changes its signing key

`update` refuses, a pinned key is the whole point, and says so precisely, naming
both keys:

```
sbx: cannot update store 'mine': the catalogue is no longer signed by the key pinned
for this store — the key this store ships has CHANGED
  pinned: d9d8e152…
  now:    8b5c482b…
  an announced rotation is legitimate; an unannounced one is what a takeover looks
  like. Confirm the new key from a source this store does not control, then:
    sbx plugins store rekey mine --key <the new key you obtained>
```

`rekey` is the deliberate way through, and it is loud: it prints a security alert
naming both keys and what the exchange means, then asks a terminal to confirm.
Without a terminal it refuses unless `--yes` says an operator meant it, so nothing
rotates a signing identity unattended. The new key must actually sign the fetched
catalogue, the **rollback floor is carried over** (a new key does not reopen a
superseded catalogue), and `--trust`: re-accepting whatever the store now ships, leaves it flagged as unconfirmed, exactly like a first-use acceptance.
Rekeying to the already-pinned key is refused (`already pinned to that key`), not a
no-op success.

A catalogue whose signature is right and that this `sbx` cannot read, such as one listing a kind of
plugin it does not know, is refused for that and blames no key: a newer `sbx` may read it.

Rotating is not the same as `store rm` + `store add`: that path also ends with a new
key pinned, but silently, which is why `rekey` exists. It forgets the rollback floor too: the
store added again has none, so whatever revision it serves is accepted.

Either way, the plugins already installed from the store keep the key they came under. sbx says so
beside each one the store lists another build of, and a bare `sbx plugins upgrade` leaves it as it
is: [upgrade it by name](../cli/plugins#keep-them-current) once you know the new key is that of a
publisher you trust.

**`store install`** uses only the cached, verified catalogue: it re-verifies the
plugin's pinned hash and places it exactly as a local install would: no network for the plugin
itself. A [`[plugin.<name>] programs`](configuring#programs-where-to-get-a-tool-this-machine-does-not-have)
entry it needs is then built, which may download.
A catalogue entry's `path` is a plain repo-relative path (no `..`, no absolute parts)
and its `sha256` exactly 64 lowercase hex characters; a character refused above,
anywhere in the catalogue, refuses the whole catalogue. A symlink at any level of a
catalogued path refuses the install: it is never followed.

**`store publish`** is the **operator/signer** counterpart of `add`, never
reachable from a cage. It takes the root of the store repository and walks its `plugins/`
directory, one plugin per subdirectory, pins each by its
`dir_digest`, and builds and signs `catalogue.toml` with `--rev` (monotonic, so
consumers refuse a rollback). A publish refuses an empty tree, a subdirectory without
a `plugin.toml`, two plugins sharing one name, an executable its owner may not execute
(git keeps that executable bit and no other, so no clone could run it), a field a
consumer would refuse (such as a description carrying one of the characters above),
named by plugin and field, and a version over 64 characters or a description over 200, which a
listing would show cut. In a git repository it also refuses the files git ignores under
`plugins/`, a `__pycache__` or an editor's leftovers: the digest would cover them and no clone
would hold them, so every consumer would refuse the plugin. A `.git` anywhere under `plugins/`, as
in a plugin cloned in place, is refused for the same reason, whether the store is in git yet or not:
git records a commit for the directory that holds one, and none of its files. Delete the `.git`. A
commit recorded before that stays, and is refused too: `git rm --cached -f plugins/<name>`, then
`git add plugins/<name>`, puts the files in its place.

A `.gitattributes` under `plugins/`, which a plugin copied from a repository of its own can bring,
has git rewrite the files it names: line ends under `text` or `eol`, an `$Id$` under `ident`, all of
a file under `filter`. A file git would hand a clone with other bytes is refused by name, and one
whose bytes come back as they are is not, whatever its attributes. Take the attribute off the file,
or write the file as git returns it. Where sbx cannot have git compare the files, it says so and
publishes.

An omitted `--rev` continues the sequence (`1`, then `+1`) from the catalogue already there, and one
that states no `rev` is refused rather than counted from zero; a `--rev` below it is stamped with a
warning. It writes `.gitattributes` (`* -text`) so the signed bytes survive a clone verbatim. The
four root files it writes (`catalogue.toml`, `catalogue.toml.sig`, `pubkey`,
`.gitattributes`) are replaced whole, never emptied first: one that is a symlink, or anything but a
regular file, is refused rather than followed, so a tree that came from someone else
cannot have a publish write over a file outside it. The refusal comes before a key is
generated or any of the four is written, so the tree is left as it was. The
**signing key is the store's secret and never leaves the operator's host**; the
public key it prints is what consumers pin with `add --key`.

The key file is an Ed25519 key in PKCS#8. One that does not exist is generated there, owner-only,
on the first publish. Check the path on every later one: a mistyped path signs the store with a new
key, and every consumer refuses the next update.

## An honest residual: the default store is not registered yet

An embedded public key for a hosted default store (so it verifies against a baked-in
key, never TOFU) needs a hosting URL and a long-term signing key, and is an operational
step still to come. Until then, a store you add today uses **trust-on-first-use**
(`--trust`) or an **out-of-band pinned key** (`--key`).

## See also

- [Plugins](./): what a store distributes, and the manifest each
  plugin carries.
- [`sbx plugins`](../cli/plugins): the command reference, including every `store`
  subcommand.
- [Security model](../concepts/security-model) /
  [The trust gate](../concepts/trust): the TCB and trust gates a store rests on.

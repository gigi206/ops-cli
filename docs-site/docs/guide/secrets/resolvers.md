---
sidebar_label: "Resolvers"
description: "The SOURCE layer: `env://`, `file://` and `sops://`, terse keys, and fallback chains."
---

# Resolvers: the SOURCE layer

A **resolver** answers one question: *where does this secret's plaintext come
from?* It turns a reference, `scheme://locator`, into the credential's bytes,
**on the host**: before the cage starts, and again when a destination answers
`401`. The resolved value is handed to the [broker](injection), which injects it
on the wire; it is never written into a cage file, a cage environment variable,
or a cage bind.

This page covers the three built-in resolver schemes and the two ways to name a
source: the verbose `from` ref and the terse `key` form expanded through
`[secret.defaults]`. Additional schemes come from [resolver
plugins](../plugins/).

## Built-in schemes

`sbx` implements three resolvers itself. A plugin can never claim these names: the built-in always wins.

### `env://`: a host environment variable

```toml
[secret."api.github.com"]
from   = "env://GITHUB_TOKEN"
header = "Authorization"
type   = "bearer"
```

`env://VAR` reads the named variable **from `sbx`'s host process environment** at
launch. The value is read host-side and never exported into the cage: the cage's
environment is built separately and does not inherit it. Use this for a token
your shell or CI runner already holds.

### `file://`: a host file

```toml
[secret."registry.example.com"]
from   = "file:///run/secrets/registry-token"
header = "Authorization"
type   = "bearer"
```

`file:///absolute/path` reads the file's contents **host-side** at launch. sbx
**never binds the path into the cage**: only the resolved value reaches the
broker, on the host. This matters: the cage cannot read the file, so even a
compromised agent cannot exfiltrate it directly; it can only ask the proxy to use
the resulting capability toward the one allowed host.

That holds only while the file is outside everything the cage is given. A path
**in the project** is refused: the project is bound into the cage read-write, so a
file there is neither hidden from the agent nor fixed, and a link the agent puts in
its place would lead the read to any other file of yours. A path counts as the
project's when resolving it passes through the project at any step, as a link into
it does. It is refused whether or not the file exists, so removing the file cannot
hand a [fallback chain](#fallback-chains) to its next source. A file under a
read-write [`binds`](../configuration/binds) you granted is in the cage as well, and
sbx does not look for that case: keep a secret file out of both.

### `sops://`: a SOPS-encrypted store

```toml
[secret."api.github.com"]
from   = "sops://secrets.enc.yaml#github.token"
header = "Authorization"
type   = "bearer"
```

`sops://<file>#<key>` decrypts an encrypted file host-side and extracts one key.
Without `#<key>`, `sops://<file>` decrypts the whole file and takes its plaintext
as the value, so it must decrypt to a single line: a multi-line plaintext is a
hard error.
The decryption uses the host-side age/KMS key material, which stays on the host,
outside the cage. This is the clean demonstration that the SOURCE layer is
distinct from the SINK: the same first-party HTTP-header broker consumes a value
that a completely different mechanism produced.

A relative `<file>` resolves against the project root, and the project tree is
writable from the cage. The ciphertext is useless there, since no decryption key
is in the cage, but the file's `sops` metadata is not inert: it tells the host's
`sops` where to fetch the key, and `sops` goes there with the credentials of your
environment. So a file **in the project** is decrypted only as the bytes
[`sbx trust`](../concepts/trust#sops-files-the-config-names) approved:

- the project's `.sbx.toml` must name the file (in a `sops://` reference or as the
  `file` of `[secret.defaults.sops]`) and be trusted, which folds the file's bytes
  into the trust hash;
- each resolution (the launch, every task run, every credential refresh) re-reads
  the file and hands `sops` a private copy of those bytes, outside the cage's view,
  never the path in the project;
- a file the trust does not cover, or one rewritten since `sbx trust`, is refused
  before `sops` runs, and the error names it.

A file outside the project, named by an absolute path, is decrypted where it is,
unless resolving that path passes through the project, as a link into it does:
such a file is the project's.
A relative sops file named only by the global config or an app profile is in the
project too, and is refused until the project's `.sbx.toml` names it and is
trusted; give such a file an absolute path outside the project instead.

A decryption that fails is a hard error carrying `sops`'s own account of why: the
key group, each key in it and the reason that key failed. That text is not
`sbx`'s, so it is shown on one line, with each line break, escape sequence or
character that reorders text replaced by a space. It is not cut to a short line
the way a plugin's is; like a plugin's, it is read to 256 KiB at most.

## Two ways to name a source

Every secret entry names its source in exactly one of two ways: `from` or
`key`: never both.

### Verbose: `from`

`from` is a full `scheme://locator` reference:

```toml
[secret."api.github.com"]
from   = "sops://secrets.enc.yaml#github.token"
header = "Authorization"
type   = "bearer"
```

### Terse: `key` + `[secret.defaults]`

When several secrets share a resolver setup, declare it once under
`[secret.defaults]` and let each entry name only its `key`:

```toml
[secret.defaults]
order  = ["env", "sops"]           # try env first, then sops
header = "Authorization"           # default header for every entry
type   = "bearer"                  # default type for every entry
[secret.defaults.sops]
file   = "secrets/prod.yaml"       # where a terse sops key reads from
[secret.defaults.env]
case   = "upper"                   # transform the key into a variable name
[secret.defaults.file]
dir    = "/run/secrets"            # base dir a terse file key reads from

# a terse entry names only its key
[secret."api.npmjs.org"]
key    = "npm_token"
```

A terse `key` is expanded through the resolver **order**, and each resolver's
per-scheme binding says how the bare key becomes a locator. A `key`, like the part of a `sops://`
ref after `#`, is made of segments of letters, digits, `_` and `-`, separated by dots:

| Resolver | Binding | A terse key `k` expands to |
|---|---|---|
| `env` | `[secret.defaults.env] case = "upper" \| "lower" \| "asis"` | `env://<case(k)>` |
| `sops` | `[secret.defaults.sops] file = "…"` | `sops://<file>#k` |
| `file` | `[secret.defaults.file] dir = "…"` | `file://<dir>/k` |
| a plugin scheme | `[secret.defaults.resolver.<scheme>] locator = "…{key}…"` | `<scheme>://<locator>` |

`case` defaults to `"asis"` (the key is used unchanged): set `"upper"` or
`"lower"` to normalize it into a conventional variable name.

The `header`/`type` defaults under `[secret.defaults]` apply to **every** entry,
verbose or terse, a `from` entry that omits `header` inherits the default just
as a `key` entry does. Only the resolver order and per-scheme bindings are
terse-only. A per-entry `header`/`type` always overrides the default.

### Binding a resolver plugin

A [resolver plugin](../plugins/) is named in `order` and pinned with `@` exactly as a
built-in is, under the **scheme** it claims. That is what a `from` ref writes
before `://`, and it is not always the plugin's name: a plugin whose name says
what it is may claim a scheme that says what it addresses.

```toml
[secret.defaults]
order  = ["vault-demo"]
header = "Authorization"
type   = "bearer"
[secret.defaults.resolver.vault-demo]
locator = "agents/{key}"

[secret."api.example.com"]
key = "api-example"                # → vault-demo://agents/api-example
[secret."api.demo-app.test"]
key = "api-demo-app"               # → vault-demo://agents/api-demo-app
```

`locator` takes one placeholder, `{key}`. With no template (or no table at all)
the key is the whole locator, `vault-demo://api-example`, which is what a vault
addressed by host or by entry name already wants. A template that never writes
`{key}` is refused: every terse key would resolve the same locator, so one
entry's credential would answer for another's. So is any other placeholder, and a
`{` that never closes: either would reach the plugin as literal braces.

This is what the terse form buys over a per-entry `from`: the vault is named
once. Moving these secrets to a different one is a single edit, not one per
entry.

:::warning An unavailable vault in `order` reaches secrets that do not live in it
A resolver reports two different outcomes, and the difference decides what a
chain does next. Finding nothing is a clean **absent**: the chain falls through
to the next source. Failing is a **hard error**: the chain stops there, the
sources behind it are deliberately not tried, and the launch aborts. That is
what keeps a broken resolver from quietly downgrading a credential to a weaker
source.

A vault that is locked, unreachable, or unauthenticated is the second kind. Put
it first in `order` and **every** terse key in the config runs through it,
including the ones whose value is sitting in `env`: the vault errors before the
fallback is reached, so secrets that have nothing to do with it fail with it.
Pinning those that do live there with `key@scheme` confines the dependency to
them.

A `sops://` store has a case of its own: only a missing file is absent. A file that exists without
the key asked for is a hard error, so put `sops` last in `order`, or pin the keys that live
elsewhere.

What pinning does not do is keep the launch alive. Every declared secret must
resolve or the launch aborts, so an entry that needs an unavailable vault stops
it either way, unless the entry is
[`optional = true`](../configuration/secret#a-secret-entrys-fields): its
destination is then denied for the run and the launch goes on. A roll of an
app's install steps does the same for every secret. The difference is whether that entry is the only one that
needed it.
:::

## Fallback chains

Two forms let a resolution try several sources in order and take the first that
succeeds: a fallback chain, not a merge.

**Explicit chain**: an array `from`:

```toml
[secret."api.github.com"]
from   = ["env://GH_TOKEN", "sops://secrets.enc.yaml#github.token"]
header = "Authorization"
type   = "bearer"
```

`sbx` tries `env://GH_TOKEN`; if that variable is unset or empty it falls back to the SOPS
key. The first ref that resolves at launch wins; the rest are fallbacks. Whatever the scheme, one
trailing line ending is dropped, an empty value counts as absent, and a value holding a line break
or another control character is a hard error. This is
how a developer's local `env://` overrides a shared `sops://` default without
editing the file.

**Terse chain**: the default `order`: a bare `key` walks the `order` list
(`["env", "sops"]` above) using each resolver's binding, first-that-resolves
wins.

**Pin one resolver**: append `@resolver` to a terse key to bypass the order:

```toml
[secret."api.npmjs.org"]
key    = "npm_token@sops"          # ignore `order`, use sops only
```

You can pin a shorter chain too: `key@resolver,resolver` restricts the fallback
to exactly those resolvers, in that order.

## Trying a reference

[`sbx secret check <ref>`](../cli/secret#check) resolves one reference the way a launch would, and
says which source answered or why none did, never the value:

```sh
sbx secret check env://GH_TOKEN
sbx secret check "sops://secrets.enc.yaml#github.token"
```

Without a reference it does the same for every credential the configuration declares.

## Everything is host-side

Whichever scheme and form you use, the resolution runs in `sbx`'s host process, never in
the cage. The plaintext stays in the host memory of the running session, where the
broker uses it, and is discarded when the session ends. It is never an argument to a
process of the agent's cage, never a file or a variable of it. A [declared
operation](../tasks/credentials) can be given one, in the environment of its own cage. A
resolver *plugin* also runs host-side (in the trusted computing base, sandboxed under
bubblewrap): see [Plugins](../plugins/). That sandbox is the one difference that shows:
the built-in resolvers run in `sbx`'s own process and therefore see your `PATH` and your
`HOME`, while a plugin gets the cage's minimal `PATH` and a private `HOME`, and reaches
only what its manifest binds. A tool `sops://` finds on your `PATH` is not automatically
within a plugin's reach.

## See also

- [Secrets architecture](../secrets/): the never-in-cage invariant and the resolver × broker
  split.
- [Injection](injection): the broker that consumes the resolved value.
- [Plugins](../plugins/): additional resolver schemes from installed plugins.
- [Signed plugin stores](../plugins/stores): where those plugins can come from.
- [`[secret]`](../configuration/secret): the full `[secret]`
  config reference.

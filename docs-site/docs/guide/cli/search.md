---
description: "Discover `nix:` tools through nixhub, before declaring one in `packages`."
---

# `sbx search`

```
sbx search <query> [--json]
```

Discover the `nix:` tools a project can declare, via [nixhub](https://www.nixhub.io/).
Host-side and read-only: it resolves nothing into the sandbox and needs no trust.
Only the first word is searched; extra words are ignored. Any other word starting with `-` is refused
(exit 2) rather than skipped.

| Option | Meaning |
|---|---|
| `--json` | print what was found as a [JSON document](#json) |

See also: [`packages`](../configuration/packages) · [`[tools]`](../configuration/tools) · [Provisioning](../concepts/provisioning).

## Two behaviors

- A **fuzzy** query lists matches (`name: summary`), capped at 25.
- A query that **names a package exactly** (case-insensitive) leads with that package's
  versions for your system (the newest 12, then a count of the older ones) and the lines to declare it in
  [`[tools]`](../configuration/tools) or [`[packages]`](../configuration/packages),
  with a `related:` footer.

Either way, what nixhub answers is checked as the resolver checks it: a name a `nix:`
declaration could not carry, or a release sbx would refuse to pin, is left out, and each
summary is shown on one line, its control and text-reordering characters turned into spaces.

## JSON

`--json` prints the same matches and the same versions as one document, for a script:

| Key | What it holds |
|---|---|
| `query` | the word that was searched |
| `system` | the system the versions are built for, such as `x86_64-linux` |
| `matches` | every package found, not only the first 25, each with its `name` and its `summary` |
| `exact` | the package the word names, or `null` |

`exact` holds the `name`, its `versions`, newest first, each with its `version`, the nixpkgs `commit`
that has it and its `attr`, and `unread`. When the versions could not be read, `versions` is empty and
`unread` says why. An empty `versions` with a null `unread` means the package has no release built
for `system`.

## Examples

```sh
sbx search ripgrep      # exact: versions + declaration lines
sbx search ripgr        # fuzzy: a capped list of matches
sbx search jq
sbx search jq --json | jq -r '.exact.versions[0].version'
```

The `[tools]`/`[packages]` lines it prints use the `nix:` backend; for the `mise:` and
`flake:` backends see [`packages`](../configuration/packages).

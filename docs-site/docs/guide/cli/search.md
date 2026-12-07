---
description: "Discover `nix:` tools through nixhub, before declaring one in `packages`."
---

# `sbx search`

```
sbx search <query>
```

Discover the `nix:` tools a project can declare, via [nixhub](https://www.nixhub.io/).
Host-side and read-only: it resolves nothing into the sandbox and needs no trust.
Only the first word is searched; extra words are ignored. The verb takes no options, so a word
starting with `-` is refused (exit 2) rather than skipped.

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

## Examples

```sh
sbx search ripgrep      # exact: versions + declaration lines
sbx search ripgr        # fuzzy: a capped list of matches
sbx search jq
```

The `[tools]`/`[packages]` lines it prints use the `nix:` backend; for the `mise:` and
`flake:` backends see [`packages`](../configuration/packages).

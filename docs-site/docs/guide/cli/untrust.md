---
description: "Revoke a config's trust, so its security fields stop applying until it is trusted again."
---

# `sbx untrust`

```
sbx untrust [path]
```

Revoke a config's trust, so its security-relevant fields stop applying until it is
trusted again.

| Operand | Meaning |
|---|---|
| `[path]` | the config to act on (default `./.sbx.toml`) |

See also: [`sbx trust`](trust) · [The trust gate](../concepts/trust).

## Example

```sh
sbx untrust               # revoke ./.sbx.toml
sbx untrust path/to/.sbx.toml
```

After `untrust`, the project's [security fields](../concepts/trust#free-fields-vs-security-fields)
(binds, network, secrets, packages, …) are dropped from a launch; the free `env` and
`timezone` fields still apply, and so does `[fs]`, which can only close a path.
Re-approve with [`sbx trust`](trust).

Three answers change nothing and exit 0. A file [trusted by location](../concepts/trust#trusted-by-location-vs-trusted-by-content)
has no marker to revoke, and the note says so:
`sbx: note: <path> is trusted by location; there is no marker to revoke`. Nor has any other
file that is no project's `.sbx.toml`, since no trust is recorded for one, and the note says
why before it ends the same way. A project config with
no marker answers `sbx: <path> was not trusted; nothing to revoke`.

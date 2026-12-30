---
title: "`anthropic`: Anthropic"
sidebar_label: "anthropic"
description: "Anthropic's Claude API."
sidebar_position: 3
---

# `anthropic`: Anthropic

Anthropic's Claude API. The mechanics, posture, and scoping are in [Secrets](../); this page only adds what is specific to Anthropic.

```toml
[secret."api.anthropic.com/v1/*"]
from   = "env://ANTHROPIC_API_KEY"
header = "Authorization"
type   = "bearer"
```

Set the key in your shell, exactly as the `from` names it:

```sh
export ANTHROPIC_API_KEY=…
```

## Specifics

- **Host:** `api.anthropic.com`, path `/v1`; the binding opencode ships is `https://api.anthropic.com/v1`.
- **Variable:** `ANTHROPIC_API_KEY`, the env var both the SDK and the docs use.
- **Header:** name the one your client sends. The API reads a key from `Authorization: Bearer` and from `x-api-key`, its reference asks for one of the two and not both, and clients differ. sbx replaces the header it injects and no other, so with the wrong one the placeholder goes out beside the real key. For a client that sends `x-api-key`, write `header = "x-api-key"` and `type = "raw"`, as the shipped app profiles do.
- **Trailing `/*` is load-bearing** (same rule as the opencode page): the real requests live below the base path, and a path rule matches exactly by default; without `/*` the block never matches anything.
- **Reference:** [https://docs.anthropic.com/en/docs/about-claude/models](https://docs.anthropic.com/en/docs/about-claude/models)

## Verifying

```sh
sbx run -- curl -sS -w '\n%{http_code}\n' https://api.anthropic.com/v1/models -H 'anthropic-version: 2026-10-21'
```

A `200` with the model listing means the header arrived. A `401` means it did not, or that the key
is not a valid one: check the filtering posture, then the key. An answer that says
`sbx egress refused this request` is sbx's own, not the service's: the allowlist does not reach
the host (see [Secrets](../)).

That command sends no key header of its own, so it does not tell which one your client sends: see **Header** above.

---

*This page is generated from `examples/secrets/anthropic/README.md`. Edit it there:
the file beside the configuration it describes is the copy people import.*

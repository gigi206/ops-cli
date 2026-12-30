---
title: "`minimax`: MiniMax"
sidebar_label: "minimax"
description: "MiniMax's hosted API."
sidebar_position: 24
---

# `minimax`: MiniMax

MiniMax's hosted API. The mechanics, posture, and scoping are in [Secrets](../); this page only adds what is specific to MiniMax.

```toml
[secret."api.minimax.io/v1/*"]
from   = "env://MINIMAX_API_KEY"
header = "Authorization"
type   = "bearer"
```

Set the key in your shell, exactly as the `from` names it:

```sh
export MINIMAX_API_KEY=…
```

## Specifics

- **Host:** `api.minimax.io`, paths `/v1` (OpenAI-compatible) and `/anthropic/v1` (Anthropic-compatible): one key, one header for both. This block covers `/v1` only: add one for `api.minimax.io/anthropic/v1/*`, with a `name` of its own, if the cage reaches it.
- **Variable:** `MINIMAX_API_KEY`, the API key from Account Management > API Keys.
- **Trailing `/*` is load-bearing** (same rule as the opencode page): the real requests live below the base path, and a path rule matches exactly by default; without `/*` the block never matches anything.
- **Reference:** [https://platform.minimax.io/docs/api-reference](https://platform.minimax.io/docs/api-reference)

## Verifying

```sh
sbx run -- curl -sS -w '\n%{http_code}\n' https://api.minimax.io/v1/models
```

A `200` with the model listing means the header arrived. A `401` means it did not, or that the key
is not a valid one: check the filtering posture, then the key. An answer that says
`sbx egress refused this request` is sbx's own, not the service's: the allowlist does not reach
the host (see [Secrets](../)).

---

*This page is generated from `examples/secrets/minimax/README.md`. Edit it there:
the file beside the configuration it describes is the copy people import.*

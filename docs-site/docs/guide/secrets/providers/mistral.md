---
title: "`mistral`: Mistral AI"
sidebar_label: "mistral"
description: "Mistral's hosted API (api.mistral.ai, their @ai-sdk/mistral base)."
sidebar_position: 25
---

# `mistral`: Mistral AI

Mistral's hosted API (api.mistral.ai, their `@ai-sdk/mistral` base). The
mechanics, posture, and scoping are in [Secrets](../); this
page only adds what is specific to Mistral.

```toml
[secret."api.mistral.ai/v1/*"]
from   = "env://MISTRAL_API_KEY"
header = "Authorization"
type   = "bearer"
```

Set the key in your shell, exactly as the `from` names it:

```sh
export MISTRAL_API_KEY=…
```

## Specifics

- **Host:** `api.mistral.ai`, OpenAI-style `/v1` layout (`/v1/chat/completions`,
  `/v1/models`, …). The `v1/*` subtree covers the API and nothing else.
- **Trailing `/*` is load-bearing** (same rule as the opencode page): the real
  requests live one segment below `/v1`, and a path rule matches exactly by
  default; without `/*` the block never matches anything.
- **Variable:** `MISTRAL_API_KEY`, Mistral's own binding (the one opencode and
  the docs both use). Mistral also offers an account login: the injected path
  is for the API **key**, not the OAuth account.

## Verifying

```sh
sbx run -- curl -sS -w '\n%{http_code}\n' https://api.mistral.ai/v1/models
```

A `200` with the model listing means the header arrived. A `401` means it did not, or that the key
is not a valid one: check the filtering posture, then the key. An answer that says
`sbx egress refused this request` is sbx's own, not the service's: the allowlist does not reach
the host (see [Secrets](../)).

---

*This page is generated from `examples/secrets/mistral/README.md`. Edit it there:
the file beside the configuration it describes is the copy people import.*

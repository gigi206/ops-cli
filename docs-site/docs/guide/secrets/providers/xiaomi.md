---
title: "`xiaomi`: Xiaomi (MiMo)"
sidebar_label: "xiaomi"
description: "Xiaomi's model API, OpenAI-compatible."
sidebar_position: 40
---

# `xiaomi`: Xiaomi (MiMo)

Xiaomi's model API, OpenAI-compatible. The shared mechanics, posture, and
scoping are in [Secrets](../); this page only adds what is
specific to Xiaomi.

```toml
[secret."api.xiaomimimo.com/v1/*"]
from   = "env://MIMO_API_KEY"
header = "Authorization"
type   = "bearer"
```

Set the key in your shell, exactly as the `from` names it:

```sh
export MIMO_API_KEY=…
```

## Specifics

- **Host:** `api.xiaomimimo.com`, OpenAI-compatible layer at `/v1`. An
  `/anthropic` variant exists on the same host: add a block for it if the cage
  reaches it.
- **Variable:** `MIMO_API_KEY`, the env var the official docs and SDKs use.
  Two credential flavours exist and must not be mixed: pay-as-you-go `sk-…`
  (`api.xiaomimimo.com`) and Token Plan `tp-…`
  (`token-plan-cn.xiaomimimo.com`, per-plan host: second block if needed).
- **Either header:** the official API accepts both `api-key: $MIMO_API_KEY`
  and `Authorization: Bearer $MIMO_API_KEY`; this page pins the standard
  `bearer`/`Authorization` shape, which the proxy prefers.
- **Trailing `/*` is load-bearing** (same rule as the opencode page): without
  it the block never matches beneath the base path.
- **Reference:** [https://mimo.mi.com/docs/en-US/api/chat/openai-api](https://mimo.mi.com/docs/en-US/api/chat/openai-api)

## Verifying

```sh
sbx run -- curl -sS -w '\n%{http_code}\n' https://api.xiaomimimo.com/v1/models
```

A `200` with the model listing means the header arrived. A `401` means it did not, or that the key
is not a valid one: check the filtering posture, then the key. An answer that says
`sbx egress refused this request` is sbx's own, not the service's: the allowlist does not reach
the host (see [Secrets](../)).

---

*This page is generated from `examples/secrets/xiaomi/README.md`. Edit it there:
the file beside the configuration it describes is the copy people import.*

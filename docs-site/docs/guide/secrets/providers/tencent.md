---
title: "`tencent`: Tencent (TokenHub Coding Plan)"
sidebar_label: "tencent"
description: "Tencent Cloud's agent-facing LLM surface (Hunyuan-la family, multi-provider merging)."
sidebar_position: 35
---

# `tencent`: Tencent (TokenHub Coding Plan)

Tencent Cloud's agent-facing LLM surface (Hunyuan-la family, multi-provider
merging). The shared mechanics, posture, and scoping are in [Secrets](../); this page only adds what is specific to Tencent.

```toml
[secret."api.lkeap.cloud.tencent.com/coding/v3/*"]
from   = "env://TENCENT_CODING_PLAN_API_KEY"
header = "Authorization"
type   = "bearer"
```

Set the key in your shell, exactly as the `from` names it:

```sh
export TENCENT_CODING_PLAN_API_KEY=…
```

## Specifics

- **Host:** `api.lkeap.cloud.tencent.com`, OpenAI-compatible coding surface at
  `/coding/v3`. A `/coding/anthropic` equivalent exists for Anthropic-format
  clients on the same host: add a block for it if the cage reaches it.
- **Variable:** `TENCENT_CODING_PLAN_API_KEY`, the Coding Plan **dedicated**
  key, prefix `sk-sp-…`, minted on the Coding Plan page. Do **not** mix it
  with the pay-as-you-go `sk-…` MaaS key on the same host: Tencent
  refuses the cross-use.
- **Trailing `/*` is load-bearing** (same rule as the opencode page): without
  it the block never matches beneath the base path.
- **Reference:** [https://cloud.tencent.com/document/product/1823/130092](https://cloud.tencent.com/document/product/1823/130092)

## Verifying

```sh
sbx run -- curl -sS -w '\n%{http_code}\n' https://api.lkeap.cloud.tencent.com/coding/v3/models
```

A `200` with the model listing means the header arrived. A `401` means it did not, or that the key
is not a valid one: check the filtering posture, then the key. An answer that says
`sbx egress refused this request` is sbx's own, not the service's: the allowlist does not reach
the host (see [Secrets](../)).

---

*This page is generated from `examples/secrets/tencent/README.md`. Edit it there:
the file beside the configuration it describes is the copy people import.*

---
title: "`alibaba`: Alibaba (Qwen)"
sidebar_label: "alibaba"
description: "Alibaba's DashScope platform."
sidebar_position: 1
---

# `alibaba`: Alibaba (Qwen)

Alibaba's DashScope platform. The mechanics, posture, and scoping are in [Secrets](../); this page only adds what is specific to Alibaba.

```toml
[secret."dashscope-intl.aliyuncs.com/compatible-mode/v1/*"]
from   = "env://DASHSCOPE_API_KEY"
header = "Authorization"
type   = "bearer"
```

Set the key in your shell, exactly as the `from` names it:

```sh
export DASHSCOPE_API_KEY=…
```

## Specifics

- **Host:** `dashscope-intl.aliyuncs.com`, path `/compatible-mode/v1` (the OpenAI-compatible surface; the platform's own schema lives at `/api/v1`: same host, same key, add the block if the cage reaches it).
- **Variable:** `DASHSCOPE_API_KEY`, the API key from your Alibaba Cloud account.
- **Trailing `/*` is load-bearing** (same rule as the opencode page): the real requests live below the base path, and a path rule matches exactly by default; without `/*` the block never matches anything.

## Verifying

```sh
sbx run -- curl -sS -w '\n%{http_code}\n' https://dashscope-intl.aliyuncs.com/compatible-mode/v1/models
```

A `200` with the model listing means the header arrived. A `401` means it did not, or that the key
is not a valid one: check the filtering posture, then the key. An answer that says
`sbx egress refused this request` is sbx's own, not the service's: the allowlist does not reach
the host (see [Secrets](../)).

---

*This page is generated from `examples/secrets/alibaba/README.md`. Edit it there:
the file beside the configuration it describes is the copy people import.*

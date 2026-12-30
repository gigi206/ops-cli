---
title: "`zhipuai`: ZhipuAI (GLM)"
sidebar_label: "zhipuai"
description: "ZhipuAI's big-model platform."
sidebar_position: 42
---

# `zhipuai`: ZhipuAI (GLM)

ZhipuAI's big-model platform. The mechanics, posture, and scoping are in [Secrets](../); this page only adds what is specific to ZhipuAI.

```toml
[secret."open.bigmodel.cn/api/paas/v4/*"]
from   = "env://ZHIPU_API_KEY"
header = "Authorization"
type   = "bearer"
```

Set the key in your shell, exactly as the `from` names it:

```sh
export ZHIPU_API_KEY=…
```

## Specifics

- **Host:** `open.bigmodel.cn`, path `/api/paas/v4` (Chinese mainland platform). The international GLM API is `api.z.ai`: see the [Z.AI page](zai), same `ZHIPU_API_KEY` works for both.
- **Variable:** `ZHIPU_API_KEY`, the API key shown in the platform console.
- **Trailing `/*` is load-bearing** (same rule as the opencode page): the real requests live below the base path, and a path rule matches exactly by default; without `/*` the block never matches anything.
- **Reference:** [https://open.bigmodel.cn/dev/howuse/glm-4](https://open.bigmodel.cn/dev/howuse/glm-4)

## Verifying

```sh
sbx run -- curl -sS -w '\n%{http_code}\n' https://open.bigmodel.cn/api/paas/v4/models
```

A `200` with the model listing means the header arrived. A `401` means it did not, or that the key
is not a valid one: check the filtering posture, then the key. An answer that says
`sbx egress refused this request` is sbx's own, not the service's: the allowlist does not reach
the host (see [Secrets](../)).

---

*This page is generated from `examples/secrets/zhipuai/README.md`. Edit it there:
the file beside the configuration it describes is the copy people import.*

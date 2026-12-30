---
title: "`baseten`: Baseten"
sidebar_label: "baseten"
description: "Baseten's model inference API."
sidebar_position: 4
---

# `baseten`: Baseten

Baseten's model inference API. The mechanics, posture, and scoping are in [Secrets](../); this page only adds what is specific to Baseten.

```toml
[secret."inference.baseten.co/v1/*"]
from   = "env://BASETEN_API_KEY"
header = "Authorization"
type   = "bearer"
```

Set the key in your shell, exactly as the `from` names it:

```sh
export BASETEN_API_KEY=…
```

## Specifics

- **Host:** `inference.baseten.co`, path `/v1`; the binding opencode ships is `https://inference.baseten.co/v1`.
- **Variable:** `BASETEN_API_KEY`, the env var both the SDK and the docs use.
- **Trailing `/*` is load-bearing** (same rule as the opencode page): the real requests live below the base path, and a path rule matches exactly by default; without `/*` the block never matches anything.
- **Reference:** [https://docs.baseten.co/inference/model-apis/overview](https://docs.baseten.co/inference/model-apis/overview)

## Verifying

```sh
sbx run -- curl -sS -w '\n%{http_code}\n' https://inference.baseten.co/v1/models
```

A `200` with the model listing means the header arrived. A `401` means it did not, or that the key
is not a valid one: check the filtering posture, then the key. An answer that says
`sbx egress refused this request` is sbx's own, not the service's: the allowlist does not reach
the host (see [Secrets](../)).

---

*This page is generated from `examples/secrets/baseten/README.md`. Edit it there:
the file beside the configuration it describes is the copy people import.*

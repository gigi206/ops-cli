---
title: "`cloudflare`: Cloudflare (Workers AI)"
sidebar_label: "cloudflare"
description: "Cloudflare's model inference on the edge (Workers AI @cf/ models and third-party models routed through AI Gateway)."
sidebar_position: 7
---

# `cloudflare`: Cloudflare (Workers AI)

Cloudflare's model inference on the edge (Workers AI `@cf/*` models and
third-party models routed through AI Gateway). The mechanics, posture, and
scoping are in [Secrets](../); this page only adds what is
specific to Cloudflare.

```toml
[secret."api.cloudflare.com/client/v4/accounts/YOUR_ACCOUNT_ID/ai/v1/*"]
from   = "env://CLOUDFLARE_API_TOKEN"
header = "Authorization"
type   = "bearer"
```

Set the token in your shell, exactly as the `from` names it:

```sh
export CLOUDFLARE_API_TOKEN=…
```

## Specifics

- **Host:** `api.cloudflare.com`, OpenAI-compatible surface at
  `/client/v4/accounts/{account_id}/ai/v1`: the **account ID lives in the
  URL**, so write yours in the key, in place of `YOUR_ACCOUNT_ID`. A `*` there
  is refused: a path rule takes one only at its end.
- **Variable:** `CLOUDFLARE_API_TOKEN`, an API token (never your Global API
  key) with **Account › Workers AI › Read** permission; a token holding only
  AI Gateway permission is refused (`401`, error `10000`).
- **Routing:** requests to
  `gateway.ai.cloudflare.com` (provider-native endpoints) are a different host:
  separate block, and there the credential travels as `cf-aig-authorization`
  (`header = "cf-aig-authorization"`, `type = "bearer"`) rather than
  `Authorization`.
- **Trailing `/*` is load-bearing** (same rule as the opencode page): without
  it the block never matches beneath the base path.
- **Reference:** [https://developers.cloudflare.com/workers-ai/configuration/open-ai-compatibility/](https://developers.cloudflare.com/workers-ai/configuration/open-ai-compatibility/)

## Verifying

```sh
sbx run -- curl -sS -w '\n%{http_code}\n' -X POST \
  https://api.cloudflare.com/client/v4/accounts/YOUR_ACCOUNT_ID/ai/v1/chat/completions \
  -H 'Content-Type: application/json' -d '{}'
```

A `401` (error `10000`) means the header did not arrive, or that the token is refused: check the
filtering posture, then the token. Any other answer of the service, here a complaint about the empty
body, means the token was accepted. An answer that says `sbx egress refused this request` is sbx's
own, not the service's: the allowlist does not admit `POST` to the host (see [Secrets](../)).

---

*This page is generated from `examples/secrets/cloudflare/README.md`. Edit it there:
the file beside the configuration it describes is the copy people import.*

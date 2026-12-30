---
title: "`kling`: Kling AI (video)"
sidebar_label: "kling"
description: "Kuaishou's video-generation API."
sidebar_position: 20
---

# `kling`: Kling AI (video)

Kuaishou's video-generation API. The shared mechanics, posture, and scoping are
in [Secrets](../); this page only adds what is specific to
Kling.

```toml
[secret."api-singapore.klingai.com/*"]
from   = "env://KLINGAI_API_KEY"
header = "Authorization"
type   = "bearer"
```

Set the key in your shell, exactly as the `from` names it:

```sh
export KLINGAI_API_KEY=…
```

## Specifics

- **Host:** `api-singapore.klingai.com`: the API-key default region prefix
  (Kuaishou serves regional prefixes per account; pick the one your console
  shows and make it the block's host).
- **Variable:** `KLINGAI_API_KEY`, the single-key scheme, which Kuaishou now
  recommends; the legacy scheme (`KLINGAI_ACCESS_KEY`/`KLINGAI_SECRET_KEY`)
  mints a short-lived JWT **per request**, which is Bedrock-style and not
  injectable, and is the reason to prefer the single key.
- **Trailing `/*` is load-bearing** (same rule as the opencode page): without
  it the block never matches beneath the base path.
- **Reference:** [https://kling.ai/document-api/](https://kling.ai/document-api/)

## Verifying

```sh
sbx run -- curl -sS -w '\n%{http_code}\n' -X POST https://api-singapore.klingai.com/v1/videos/text2video \
  -H 'Content-Type: application/json' \
  -d '{"model_name":"kling-v1","prompt":"a red cube","duration":"5s"}'
```

This asks for a real video, which the account pays for. Any answer of the service but a `401`
(generation accepted, or a quota/validation error: the key flowed) means the header arrived. A
`401` means it did not, or that the key is not a valid one: check the filtering posture, then the
key. An answer that says `sbx egress refused this request` is sbx's own, not the service's: the
allowlist does not admit `POST` to the host (see [Secrets](../)).

---

*This page is generated from `examples/secrets/kling/README.md`. Edit it there:
the file beside the configuration it describes is the copy people import.*

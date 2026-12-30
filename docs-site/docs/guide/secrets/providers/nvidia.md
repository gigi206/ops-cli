---
title: "`nvidia`: NVIDIA NIM (build.nvidia.com)"
sidebar_label: "nvidia"
description: "NVIDIA's hosted AI models (the NIM API behind build.nvidia.com): an OpenAI-compatible endpoint, one key for the whole catalogue."
sidebar_position: 27
---

# `nvidia`: NVIDIA NIM (build.nvidia.com)

NVIDIA's hosted AI models (the NIM API behind build.nvidia.com): an
OpenAI-compatible endpoint, one key for the whole catalogue. The injection
mechanics, posture, and scoping are in [Secrets](../); this
page only adds what is specific to NVIDIA.

```toml
[secret."integrate.api.nvidia.com"]
from   = "env://NVIDIA_API_KEY"
header = "Authorization"
type   = "bearer"
```

Set the key in your shell, exactly as the `from` names it:

```sh
export NVIDIA_API_KEY=nvapi-…
```

## Specifics

- **Host:** `integrate.api.nvidia.com` (path `/v1`). All NIM models are served
  from this one host, so a single block covers the whole catalogue.
- **Variable:** `NVIDIA_API_KEY`, the binding opencode and the NVIDIA docs
  both use; a key minted on build.nvidia.com (`nvapi-…`).
- **Tracking headers:** NVIDIA asks clients to send `HTTP-Referer` and
  `X-Title` for attribution; these are application-level headers, not
  credentials: they belong in the agent's config, not in `[secret]`.

## Verifying

```sh
sbx run -- curl -sS -w '\n%{http_code}\n' -X POST https://integrate.api.nvidia.com/v1/chat/completions \
  -H 'Content-Type: application/json' \
  -d '{"model":"google/gemma-3-12b-it","max_tokens":1,"messages":[{"role":"user","content":"hi"}]}'
```

A `200` with an answer means the header arrived. A `401` means it did not, or that the key is not a
valid one: check the filtering posture, then the key. An answer that says
`sbx egress refused this request` is sbx's own, not the service's: the allowlist does not admit
`POST` to the host (see [Secrets](../)). Any chat model the service still offers will do. The
model listing proves nothing here, since this service answers it without a key.

---

*This page is generated from `examples/secrets/nvidia/README.md`. Edit it there:
the file beside the configuration it describes is the copy people import.*

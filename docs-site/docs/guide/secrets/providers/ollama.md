---
title: "`ollama`: Ollama (cloud)"
sidebar_label: "ollama"
description: "Ollama's hosted cloud API."
sidebar_position: 28
---

# `ollama`: Ollama (cloud)

Ollama's hosted cloud API. The mechanics, posture, and scoping are in [Secrets](../); this page only adds what is specific to Ollama.

```toml
[secret."ollama.com/v1/*"]
from   = "env://OLLAMA_API_KEY"
header = "Authorization"
type   = "bearer"
```

Set the key in your shell, exactly as the `from` names it:

```sh
export OLLAMA_API_KEY=…
```

## Specifics

- **Host:** `ollama.com`, OpenAI-compatible layer at `/v1` (the native API lives at `/api`: same key, same header, add the block if the cage reaches it).
- **Variable:** `OLLAMA_API_KEY`, the env var the official docs and SDKs use (`Authorization: Bearer $OLLAMA_API_KEY`).
- **Local runtime:** the in-cage daemon (`localhost:11434`) needs **no** credential, the cloud model list it may proxy is covered by this host's block instead.
- **Trailing `/*` is load-bearing** (same rule as the opencode page): without it the block never matches beneath the base path.
- **Reference:** [https://docs.ollama.com/cloud](https://docs.ollama.com/cloud) · [https://ollama.com/settings/keys](https://ollama.com/settings/keys)

## Verifying

```sh
sbx run -- curl -sS -X POST https://ollama.com/v1/chat/completions \
  -H 'Content-Type: application/json' -d '{}'
```

A `401` means the header did not arrive, or that the key is not a valid one: check the filtering
posture and that the allowlist admits `POST` to the host (see [Secrets](../)). Any other answer,
here a complaint about the empty body, means the key was accepted. The model listing proves nothing
here, since this service answers it without a key.

---

*This page is generated from `examples/secrets/ollama/README.md`. Edit it there:
the file beside the configuration it describes is the copy people import.*

# `venice` — Venice AI

Venice's privacy-first API. The mechanics, posture, and scoping are in [the shared page](../README.md); this page only adds what is specific to Venice AI.

```toml
[secret."api.venice.ai/api/v1/*"]
from   = "env://VENICE_API_KEY"
header = "Authorization"
type   = "bearer"
```

Set the key in your shell, exactly as the `from` names it:

```sh
export VENICE_API_KEY=…
```

## Specifics

- **Host:** `api.venice.ai`, path `/api/v1`; the binding opencode ships is `https://api.venice.ai/api/v1`.
- **Variable:** `VENICE_API_KEY` — the env var both the SDK and the docs use.
- **Trailing `/*` is load-bearing** (same rule as the opencode page): the real requests live below the base path, and a path rule matches exactly by default — without `/*` the block never matches anything.
- **Reference:** <https://docs.venice.ai>

## Verifying

```sh
sbx run -- curl -sS -X POST https://api.venice.ai/api/v1/chat/completions \
  -H 'Content-Type: application/json' -d '{}'
```

A `402` saying `Authentication required` means the header did not arrive, or that the key is not a
valid one: check the filtering posture and that the allowlist admits `POST` to the host (see the
shared page). Any other answer, here a complaint about the empty body, means the key was accepted.
The model listing proves nothing here, since this service answers it without a key.

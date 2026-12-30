# `fireworks-ai` — Fireworks AI

Fireworks AI's serverless models. The mechanics, posture, and scoping are in [the shared page](../README.md); this page only adds what is specific to Fireworks AI.

```toml
[secret."api.fireworks.ai/inference/v1/*"]
from   = "env://FIREWORKS_API_KEY"
header = "Authorization"
type   = "bearer"
```

Set the key in your shell, exactly as the `from` names it:

```sh
export FIREWORKS_API_KEY=…
```

## Specifics

- **Host:** `api.fireworks.ai`, path `/inference/v1`; the binding opencode ships is `https://api.fireworks.ai/inference/v1/`.
- **Variable:** `FIREWORKS_API_KEY` — the env var both the SDK and the docs use.
- **Trailing `/*` is load-bearing** (same rule as the opencode page): the real requests live below the base path, and a path rule matches exactly by default — without `/*` the block never matches anything.
- **Reference:** <https://fireworks.ai/docs/>

## Verifying

```sh
sbx run -- curl -sS -w '\n%{http_code}\n' https://api.fireworks.ai/inference/v1/models
```

A `200` with the model listing means the header arrived. A `401` means it did not, or that the key
is not a valid one: check the filtering posture, then the key. An answer that says
`sbx egress refused this request` is sbx's own, not the service's: the allowlist does not reach
the host (see the shared page).

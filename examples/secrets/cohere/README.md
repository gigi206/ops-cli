# `cohere` — Cohere

Cohere's hosted API (Command models). The mechanics, posture, and scoping are in [the shared page](../README.md); this page only adds what is specific to Cohere.

```toml
[secret."api.cohere.com/v2/*"]
from   = "env://COHERE_API_KEY"
header = "Authorization"
type   = "bearer"
```

Set the key in your shell, exactly as the `from` names it:

```sh
export COHERE_API_KEY=…
```

## Specifics

- **Host:** `api.cohere.com`, path `/v2`; the binding opencode ships is `https://api.cohere.com/v2`.
- **Variable:** `COHERE_API_KEY` — the env var both the SDK and the docs use.
- **Trailing `/*` is load-bearing** (same rule as the opencode page): the real requests live below the base path, and a path rule matches exactly by default — without `/*` the block never matches anything.
- **Reference:** <https://docs.cohere.com/docs/models>

## Verifying

```sh
sbx run -- curl -sS -w '\n%{http_code}\n' https://api.cohere.com/v2/models
```

A `200` with the model listing means the header arrived. A `401` means it did not, or that the key
is not a valid one: check the filtering posture, then the key. An answer that says
`sbx egress refused this request` is sbx's own, not the service's: the allowlist does not reach
the host (see the shared page).

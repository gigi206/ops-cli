# `llama` — Meta (Llama API)

Meta's hosted Llama API. The mechanics, posture, and scoping are in [the shared page](../README.md); this page only adds what is specific to Meta.

```toml
[secret."api.llama.com/compat/v1/*"]
from   = "env://LLAMA_API_KEY"
header = "Authorization"
type   = "bearer"
```

Set the key in your shell, exactly as the `from` names it:

```sh
export LLAMA_API_KEY=…
```

## Specifics

- **Host:** `api.llama.com`, path `/compat/v1` (the OpenAI-compatible surface).
- **Variable:** `LLAMA_API_KEY` — the API key issued when you set up a Llama API account.
- **Trailing `/*` is load-bearing** (same rule as the opencode page): the real requests live below the base path, and a path rule matches exactly by default — without `/compat/v1/*` the block never matches any request.
- **Reference:** <https://ai.meta.com/llama/api>

## Verifying

```sh
sbx run -- curl -sS -w '\n%{http_code}\n' https://api.llama.com/compat/v1/models
```

A `200` with the model listing means the header arrived. A `401` means it did not, or that the key
is not a valid one: check the filtering posture, then the key. An answer that says
`sbx egress refused this request` is sbx's own, not the service's: the allowlist does not reach
the host (see the shared page).

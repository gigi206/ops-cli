---
title: "`opencode`: the OpenCode Zen and OpenCode Go gateways"
sidebar_label: "opencode"
description: "OpenCode's own pay-per-use gateways: one API key for both, giving access to the coding-optimized models on opencode's infrastructure."
sidebar_position: 30
---

# `opencode`: the OpenCode Zen and OpenCode Go gateways

OpenCode's own pay-per-use gateways: one API key for both, giving access to the
coding-optimized models on opencode's infrastructure. Both are OpenAI-compatible
endpoints that expect `Authorization: Bearer <key>`; the injection mechanics,
posture, and scoping are in [Secrets](../); this page only adds
what is specific to OpenCode.

```toml
# OpenCode Zen — the trailing `/*` is load-bearing: the API's real requests
# are `/zen/v1/…` (e.g. `/zen/v1/chat/completions`) and a path rule matches
# exactly by default, so without `/*` the block never matches anything.
[secret."opencode.ai/zen/v1/*"]
name   = "opencode-zen"
from   = "env://OPENCODE_API_KEY"
header = "Authorization"
type   = "bearer"
```

```toml
# OpenCode Go — same subtree rule, on the Go route.
[secret."opencode.ai/zen/go/v1/*"]
name   = "opencode-go"
from   = "env://OPENCODE_API_KEY"
header = "Authorization"
type   = "bearer"
```

Set the key in your shell, exactly as the `from` names it:

```sh
export OPENCODE_API_KEY=oc_…
```

## Specifics

- **Two gateways, one key.** Zen (`opencode.ai/zen/v1`) and Go
  (`opencode.ai/zen/go/v1`) both bind `OPENCODE_API_KEY`: the variable is
  opencode's own, not an sbx choice, so a single `export` authenticates both.
- **Path-scoped on purpose.** The blocks target the gateway **paths**, not the
  bare host: the key is injected only into requests to `/zen/v1/*` and
  `/zen/go/v1/*`, never into opencode's other hosts (`opencode.ai` docs/install,
  `models.opencode.ai`, …). Keep the trailing `/*`: a path rule matches its
  path **exactly**, so `…/zen/go/v1` would never match the real requests
  (`/zen/go/v1/chat/completions`, …). The egress allowlist should carry the
  same two subtree rules (plus whatever else the tool needs), so injection and
  permit scopes agree.
- **The key never enters the cage**, as with GitHub: the agent issues a plain
  request, the proxy adds the header on the wire.
- **Not under a splice.** The shipped `opencode`, `opencode-v2` and
  `opencode-web` profiles carry a commented `tcp://opencode.ai:443` line, the
  raw splice the free models need. Leave it commented with this recipe: under a
  splice the proxy never reads these requests, so the key is not injected and
  nothing warns.

## Verifying

```sh
sbx run -- curl -sS -w '\n%{http_code}\n' -X POST https://opencode.ai/zen/v1/chat/completions \
  -H 'Content-Type: application/json' \
  -d '{"model":"claude-haiku-4-5","max_tokens":1,"messages":[{"role":"user","content":"hi"}]}'
```

A `200` with an answer means the header arrived. A `401` means it did not, or that the key is not a
valid one: check the filtering posture, then the key. An answer that says
`sbx egress refused this request` is sbx's own, not the service's: the allowlist does not admit
`POST` to the path (see [Secrets](../)). Any paid model will do. The model listing and the free
models prove nothing here, since the gateway answers them without a key.

---

*This page is generated from `examples/secrets/opencode/README.md`. Edit it there:
the file beside the configuration it describes is the copy people import.*

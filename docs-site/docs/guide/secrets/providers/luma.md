---
title: "`luma`: Luma (Dream Machine)"
sidebar_label: "luma"
description: "Luma's image/video generation API (Dream Machine)."
sidebar_position: 22
---

# `luma`: Luma (Dream Machine)

Luma's image/video generation API (Dream Machine). The shared mechanics,
posture, and scoping are in [Secrets](../); this page only
adds what is specific to Luma.

```toml
[secret."api.lumalabs.ai/*"]
from   = "env://LUMA_API_KEY"
header = "Authorization"
type   = "bearer"
```

Set the key in your shell, exactly as the `from` names it:

```sh
export LUMA_API_KEY=…
```

## Specifics

- **Host:** `api.lumalabs.ai`, `dream-machine` surface at
  `/dream-machine/v1/…` (`/generations`, keyed by a generation ID: submit
  first, then poll the status).
- **Variable:** `LUMA_API_KEY`, the key mints from the Dream Machine API
  page (`lumalabs.ai/dream-machine/api/keys`, format `luma-…`) and travels as
  `Authorization: Bearer`. Newer Luma Platforms use a different portal and
  base: if yours is a platform key, point this host/block at it instead.
- **Verify note:** a `GET …/dream-machine/v1/generations` without the header
  returns `401`: with it, `200` and the (possibly empty) history: a cheap,
  side-effect-free check.
- **Trailing `/*` is load-bearing** (same rule as the opencode page): without
  it the block never matches beneath the base path.
- **Reference:** [https://docs.lumalabs.ai/docs/api](https://docs.lumalabs.ai/docs/api)

## Verifying

```sh
sbx run -- curl -sS -w '\n%{http_code}\n' https://api.lumalabs.ai/dream-machine/v1/generations
```

A `200` means the header arrived (possibly empty history). A `401` means it did not, or that the key
is not a valid one: check the filtering posture, then the key. An answer that says
`sbx egress refused this request` is sbx's own, not the service's: the allowlist does not reach the
host (see [Secrets](../)).

---

*This page is generated from `examples/secrets/luma/README.md`. Edit it there:
the file beside the configuration it describes is the copy people import.*
